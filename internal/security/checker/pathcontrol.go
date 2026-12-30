//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/pathcontrol.go

package checker

import (
	"context"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// How another account controls a component of a path, as evidence states it.
const (
	controlOwner    = "not owned by root"
	controlGroup    = "group-writable"
	controlEveryone = "world-writable"
)

type (
	// pathControl judges whether an account other than root controls a
	// component of a path: the root directory, each directory and link met
	// from there, and the file. Whoever controls one decides what a program
	// that reads the path as root is given, whatever the file itself allows.
	pathControl struct {
		groups  hostGroups
		regular func(uid uint32) bool
		owner   fileOwner
		service serviceOwner
	}

	// serviceOwner is the account a program runs as, whose own
	// configuration directory, and what is under it, a system ships as that
	// account's. It controls nothing there that it was not given.
	serviceOwner struct {
		uid   uint32
		dir   string
		known bool
	}

	// controlledPaths gathers the components another account controls over
	// the paths one check reads, each component once however many paths pass
	// through it. unknown is each component whose owner could not be read,
	// and cut each path whose walk was cut short with why: neither is judged
	// in full, so neither lets the rule pass.
	controlledPaths struct {
		control pathControl
		order   []string
		held    map[string]*controlledComponent
		unknown []string
		cut     []string
	}

	// controlledComponent is one component, how it is controlled, and the
	// paths read through it.
	controlledComponent struct {
		facts []finding.Fact
		reads []string
	}
)

// hostOwner is who owns a file of the host.
func hostOwner(info fs.FileInfo) (uid, gid uint32, ok bool) {
	uid, gid, _, ok = fileIdentity(info)
	return uid, gid, ok
}

// hostPathControl judges by the host's own groups and accounts.
func hostPathControl(ctx context.Context) pathControl {
	return pathControl{groups: readHostGroups(ctx), regular: regularAccount(), owner: hostOwner}
}

// owns reports whether uid is the service account and path its directory or
// under it.
func (s serviceOwner) owns(path string, uid uint32) bool {
	return s.known && uid == s.uid && fspath.Within(path, s.dir)
}

// newControlledPaths returns no component yet, judged by control.
func newControlledPaths(control pathControl) *controlledPaths {
	return &controlledPaths{control: control, held: map[string]*controlledComponent{}}
}

// of reports how an account other than root controls what has this mode and
// owner, naming the group where it is by the group, and nothing where none
// does.
//
// The owner of anything can change its mode, so an owner that is not trusted,
// which is any but root and the service account in its own directory, has it
// whatever the mode. A group has what the mode gives it only where it
// holds a regular account. The write bits of a directory with the sticky bit
// are not counted: there an account removes, renames, and replaces only what
// it owns, so each entry is judged by its own owner. A link has no mode of
// its own to judge.
func (c pathControl) of(mode fs.FileMode, trusted bool, gid uint32) (how []string, group string) {
	if !trusted {
		how = append(how, controlOwner)
	}
	if mode&fs.ModeSymlink != 0 || mode.IsDir() && mode&fs.ModeSticky != 0 {
		return how, ""
	}
	if mode.Perm()&groupWrite != 0 {
		if held := c.groups.held(gid, c.regular); !held.trusted() {
			how, group = append(how, controlGroup), held.String()
		}
	}
	if mode.Perm()&otherWrite != 0 {
		how = append(how, controlEveryone)
	}
	return how, group
}

// add judges each component of the trail that reading led through, whose
// walk ended with err. A trail that ends where nothing is, or at a link to
// nothing, is judged as far as it goes: the components that are there decide
// who can put a file there. One cut short by anything else has components
// that were not seen, so the path is named as not walked. A component whose
// owner cannot be read is named as unread and not judged.
func (c *controlledPaths) add(reading string, trail fspath.Trail, err error) {
	if fspath.Unfinished(err) {
		c.cut = append(c.cut, fmt.Sprintf("%s (%v)", reading, fspath.Cause(err)))
	}
	for _, step := range trail.Steps {
		uid, gid, ok := c.control.owner(step.Info)
		if !ok {
			if !slices.Contains(c.unknown, step.Path) {
				c.unknown = append(c.unknown, step.Path)
			}
			continue
		}
		trusted := uid == rootUID || c.control.service.owns(step.Path, uid)
		how, group := c.control.of(step.Info.Mode(), trusted, gid)
		if len(how) == 0 {
			continue
		}
		c.hold(step.Path, reading,
			fact(finding.FactDescription, componentKind(step)),
			fact(finding.FactMode, formatMode(step.Info.Mode())),
			fact(finding.FactUID, account.FormatID(uid)),
			fact(finding.FactGroup, group),
			fact(finding.FactAccess, strings.Join(how, ", ")))
	}
}

// addWalked judges every path files walked under root, a volume of the host:
// each name a reader asked for, whether or not it led to a file.
func (c *controlledPaths) addWalked(files *fspath.Files, root string) {
	for walked := range files.Walks() {
		c.add(fspath.HostPath(root, walked.Name), walked.Trail.OnHost(root), walked.Err)
	}
}

// hold records a component, or one more path read through one already held.
func (c *controlledPaths) hold(path, reading string, facts ...finding.Fact) {
	component, held := c.held[path]
	if !held {
		component = &controlledComponent{facts: facts}
		c.held[path] = component
		c.order = append(c.order, path)
	}
	if !slices.Contains(component.reads, reading) {
		component.reads = append(component.reads, reading)
	}
}

// evidence is each component held, in the order met, with the paths it is a
// component of.
func (c *controlledPaths) evidence() []finding.Evidence {
	var entries []finding.Evidence
	for _, path := range c.order {
		component := c.held[path]
		facts := append(component.facts[:len(component.facts):len(component.facts)],
			fact(finding.FactSource, strings.Join(component.reads, ", ")))
		entries = append(entries, evidence(finding.KindFile, path, facts...))
	}
	return entries
}

// conclude records rule by what was held: a finding where another account
// controls a component, an error where an owner could not be read or a path
// was not walked to its end, and a pass where none is so.
func (c *controlledPaths) conclude(r *report, rule registry.FindingKey) {
	if held := c.evidence(); len(held) > 0 {
		r.observed(rule, held...)
	}
	if unread := c.unread(); unread != "" {
		r.inconclusive(finding.ResultError, unread, rule)
	}
	r.pass(rule)
}

// unread says which components had an owner that could not be read and
// which paths were not walked to their end, and is empty where there is
// neither.
func (c *controlledPaths) unread() string {
	var unread []string
	if len(c.unknown) > 0 {
		unread = append(unread, "the owner could not be determined of "+strings.Join(c.unknown, ", "))
	}
	if len(c.cut) > 0 {
		unread = append(unread, "not walked to its end: "+strings.Join(c.cut, ", "))
	}
	return strings.Join(unread, "; ")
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
