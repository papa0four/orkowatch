// internal/security/checker/pathcontrol.go

package checker

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"syscall"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

type (
	// componentControl is a platform's judgment of who controls a component
	// of a path. of returns the facts that say how an account the system does
	// not trust controls step, in which sought is looked for, and none where
	// no such account does. Its error is why part of that is not known, which
	// may stand beside the facts of what is.
	componentControl interface {
		of(step fspath.Step, sought fspath.Sought) ([]finding.Fact, error)
	}

	// mountTable reads the host's mounts as its platform judges them, and is
	// not asked for a rule the platform does not define. judged is false on a
	// platform whose mounts are not read.
	mountTable func() (mounts []mount, judged bool, err error)

	// pathRules are the rules on the components of one check's paths: who
	// controls one, and which lie on a filesystem another machine serves. A
	// rule the platform does not define is the empty key.
	pathRules struct {
		controlled registry.FindingKey
		network    registry.FindingKey
	}

	// pathJudgment is what one of those rules comes to.
	pathJudgment struct {
		controlJudgment
		rule registry.FindingKey
	}

	// controlledPaths gathers the components of the paths one check reads:
	// the root directory, each directory and link met from there, and the
	// file, each once however many paths pass through it. Whoever controls
	// one decides what a program that reads the path is given, whatever the
	// file itself allows. cut is each path whose walk was cut short, with why.
	// placed are the elements judged by the mount they lie on alone, each with
	// the path read through it. passed are the directories whose own mounts
	// are not reported.
	controlledPaths struct {
		control componentControl
		mounts  mountTable
		order   []string
		met     map[string]*pathComponent
		cut     []string
		placed  []placedPath
		passed  []string
	}

	placedPath struct{ path, reading string }

	// pathComponent is one component, what is looked for in it, and the
	// paths read through it, one again for each time it was: an account can
	// make names without end for a pattern to match, and each is read through
	// the root, so none is looked for among the others until it is stated.
	pathComponent struct {
		step   fspath.Step
		sought fspath.Sought
		reads  []string
	}

	// controlJudgment is what the components came to: the evidence of each
	// another account controls, or of each mount another machine serves, in
	// the order met, and what could not be judged, empty where all was.
	controlJudgment struct {
		held   []finding.Evidence
		unread string
	}
)

// keys are the rules the platform defines.
func (p pathRules) keys() []registry.FindingKey {
	return slices.DeleteFunc([]registry.FindingKey{p.controlled, p.network}, func(rule registry.FindingKey) bool { return rule == "" })
}

// newControlledPaths returns no component yet, to be judged by control and by
// the mounts.
func newControlledPaths(control componentControl, mounts mountTable) *controlledPaths {
	return &controlledPaths{control: control, mounts: mounts, met: map[string]*pathComponent{}}
}

// judgments are what each of rules comes to. The mounts are read here, after
// the walks, since a walk is what has an automounter make one.
func (c *controlledPaths) judgments(rules pathRules) []pathJudgment {
	var judged []pathJudgment
	if rules.controlled != "" {
		judged = append(judged, pathJudgment{c.judge(), rules.controlled})
	}
	if rules.network != "" {
		judged = append(judged, pathJudgment{c.judgeMounts(), rules.network})
	}
	return judged
}

// place has path, which reading led to, judged by the mount it lies on alone.
func (c *controlledPaths) place(path, reading string) {
	c.placed = append(c.placed, placedPath{path, reading})
}

// add gathers each component of the trail that reading led through, whose
// walk ended with err. A trail that ends where nothing is, or at a link to
// nothing, goes as far as there is, and the directory the name is not in is
// one it is looked for in. One cut short by anything else has components
// that were not seen, so the path is named as not walked, and the element it
// was cut short at is judged by the mount it lies on. A file where the
// path needs a directory is a component only where it can be made to lead to
// one.
func (c *controlledPaths) add(reading string, trail fspath.Trail, err error) {
	if fspath.Unfinished(err) {
		c.cut = append(c.cut, fmt.Sprintf("%s (%v)", reading, fspath.Cause(err)))
	}
	if trail.Stopped != "" {
		c.place(trail.Stopped, reading)
	}
	for _, step := range trail.Steps {
		if mode := step.Info.Mode(); !fileCanLeadOn && errors.Is(err, syscall.ENOTDIR) && !mode.IsDir() && mode&fs.ModeSymlink == 0 {
			continue
		}
		component, met := c.met[step.Path]
		if !met {
			component = &pathComponent{step: step}
			c.met[step.Path] = component
			c.order = append(c.order, step.Path)
		}
		component.reads = append(component.reads, reading)
	}
	c.seek(trail.Absent.In, trail.Absent.Sought)
}

// addWalked gathers every path files walked under root, a volume of the host:
// each name a reader asked for and each directory it searched, whether or not
// anything was there. A directory a name led to, where the reader wanted a
// file, is no component: the account that owned one was seen to change
// nothing sshd read.
func (c *controlledPaths) addWalked(files *fspath.Files, root string) {
	for walked := range files.Walks() {
		trail := walked.Trail.OnHost(root)
		if info, reached := trail.Reached(); reached && info.IsDir() && walked.Sought == 0 {
			trail.Steps = trail.Steps[:len(trail.Steps)-1]
		}
		c.add(fspath.HostPath(root, walked.Name), trail, walked.Err)
		c.seek(trail.File, walked.Sought)
	}
}

// seek records what is looked for in the component at path, where it is a
// directory.
func (c *controlledPaths) seek(path string, sought fspath.Sought) {
	if component, met := c.met[path]; met && component.step.Info.IsDir() {
		component.sought |= sought
	}
}

// judge judges each component once.
func (c *controlledPaths) judge() controlJudgment {
	var judged controlJudgment
	var unknown []string
	for _, path := range c.order {
		component := c.met[path]
		facts, err := c.control.of(component.step, component.sought)
		if err != nil {
			unknown = append(unknown, fmt.Sprintf("%s (%v)", path, err))
		}
		if len(facts) == 0 {
			continue
		}
		facts = append([]finding.Fact{fact(finding.FactDescription, componentKind(component.step))}, facts...)
		facts = append(facts, fact(finding.FactSource, strings.Join(distinct(component.reads), ", ")))
		judged.held = append(judged.held, evidence(finding.KindFile, path, facts...))
	}
	judged.unread = c.unjudged("who controls it could not be determined: ", unknown)
	return judged
}

// unjudged says what could not be judged: each of unknown after why, and each
// path not walked to its end. It is empty where there is neither.
func (c *controlledPaths) unjudged(why string, unknown []string) string {
	var unread []string
	if len(unknown) > 0 {
		unread = append(unread, why+strings.Join(unknown, ", "))
	}
	if len(c.cut) > 0 {
		unread = append(unread, "not walked to its end: "+strings.Join(c.cut, ", "))
	}
	return strings.Join(unread, "; ")
}

// conclude records rule by the judgment: a finding where it holds evidence,
// an error where part could not be judged or a path was not walked to its
// end, and a pass where neither is so.
func (j controlJudgment) conclude(r *report, rule registry.FindingKey) {
	if len(j.held) > 0 {
		r.observed(rule, j.held...)
	}
	if j.unread != "" {
		r.inconclusive(finding.ResultError, j.unread, rule)
	}
	r.pass(rule)
}

// distinct returns each of paths once, in the order they first come.
func distinct(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	var once []string
	for _, path := range paths {
		if !seen[path] {
			seen[path] = true
			once = append(once, path)
		}
	}
	return once
}

// componentKind names what a component is, a link with what it holds.
func componentKind(step fspath.Step) string {
	switch mode := step.Info.Mode(); {
	case mode&fs.ModeSymlink != 0:
		return fmt.Sprintf("link to %s", step.Link)
	case mode.IsDir():
		return "directory"
	default:
		return "file"
	}
}
