// internal/security/checker/pathcontrol.go

package checker

import (
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// What a program looks for in a directory it goes through, beyond the next
// component of the path, which is there. Whoever can add a name decides what
// the program finds.
const (
	// seeksFile is set where a new file would be read: the program lists the
	// directory for files, or a file of the name it asks for is not there.
	seeksFile soughtIn = 1 << iota

	// seeksDirectory is set where a directory of the name the path goes on
	// from is not there.
	seeksDirectory
)

type (
	// soughtIn is what a program looks for in a directory.
	soughtIn uint8

	// componentControl is a platform's judgment of who controls a component
	// of a path. of returns the facts that say how an account the system does
	// not trust controls step, in which sought is looked for, and none where
	// no such account does. Its error is why part of that is not known, which
	// may stand beside the facts of what is.
	componentControl interface {
		of(step fspath.Step, sought soughtIn) ([]finding.Fact, error)
	}

	// controlledPaths gathers the components of the paths one check reads:
	// the root directory, each directory and link met from there, and the
	// file, each once however many paths pass through it. Whoever controls
	// one decides what a program that reads the path is given, whatever the
	// file itself allows. cut is each path whose walk was cut short, with why.
	controlledPaths struct {
		control componentControl
		order   []string
		met     map[string]*pathComponent
		cut     []string
	}

	// pathComponent is one component, what is looked for in it, and the
	// paths read through it.
	pathComponent struct {
		step   fspath.Step
		sought soughtIn
		reads  []string
	}

	// controlJudgment is what the components came to: the evidence of each
	// another account controls, in the order met, and what could not be
	// judged, empty where all was.
	controlJudgment struct {
		held   []finding.Evidence
		unread string
	}
)

// newControlledPaths returns no component yet, to be judged by control.
func newControlledPaths(control componentControl) *controlledPaths {
	return &controlledPaths{control: control, met: map[string]*pathComponent{}}
}

// add gathers each component of the trail that reading led through, whose
// walk ended with err. A trail that ends where nothing is, or at a link to
// nothing, goes as far as there is, and the directory the name is not in is
// one it is looked for in. One cut short by anything else has components
// that were not seen, so the path is named as not walked.
func (c *controlledPaths) add(reading string, trail fspath.Trail, err error) {
	if fspath.Unfinished(err) {
		c.cut = append(c.cut, fmt.Sprintf("%s (%v)", reading, fspath.Cause(err)))
	}
	for _, step := range trail.Steps {
		component, met := c.met[step.Path]
		if !met {
			component = &pathComponent{step: step}
			c.met[step.Path] = component
			c.order = append(c.order, step.Path)
		}
		if !slices.Contains(component.reads, reading) {
			component.reads = append(component.reads, reading)
		}
	}
	if absent := trail.Absent; absent.Directory {
		c.seek(absent.In, seeksDirectory)
	} else {
		c.seek(absent.In, seeksFile)
	}
}

// addWalked gathers every path files walked under root, a volume of the host:
// each name a reader asked for, whether or not it led to a file. A reader
// asks for a directory to look for files in it.
func (c *controlledPaths) addWalked(files *fspath.Files, root string) {
	for walked := range files.Walks() {
		trail := walked.Trail.OnHost(root)
		c.add(fspath.HostPath(root, walked.Name), trail, walked.Err)
		c.seek(trail.File, seeksFile)
	}
}

// seek records what is looked for in the component at path, where it is a
// directory.
func (c *controlledPaths) seek(path string, sought soughtIn) {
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
		facts = append(facts, fact(finding.FactSource, strings.Join(component.reads, ", ")))
		judged.held = append(judged.held, evidence(finding.KindFile, path, facts...))
	}
	var unread []string
	if len(unknown) > 0 {
		unread = append(unread, "who controls it could not be determined: "+strings.Join(unknown, ", "))
	}
	if len(c.cut) > 0 {
		unread = append(unread, "not walked to its end: "+strings.Join(c.cut, ", "))
	}
	judged.unread = strings.Join(unread, "; ")
	return judged
}

// conclude records rule by the judgment: a finding where another account
// controls a component, an error where that could not be determined of one
// or a path was not walked to its end, and a pass where none is so.
func (j controlJudgment) conclude(r *report, rule registry.FindingKey) {
	if len(j.held) > 0 {
		r.observed(rule, j.held...)
	}
	if j.unread != "" {
		r.inconclusive(finding.ResultError, j.unread, rule)
	}
	r.pass(rule)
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
