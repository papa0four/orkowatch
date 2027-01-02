//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/pathcontrol_unix.go

package checker

import (
	"context"
	"errors"
	"io/fs"
	"strings"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
)

// How another account controls a component of a path, as evidence states it.
const (
	controlOwner    = "not owned by root"
	controlGroup    = "group-writable"
	controlEveryone = "world-writable"
)

// fileCanLeadOn is whether an account that owns or writes a file can make it
// lead on to a directory. The owner of one was refused each way of putting a
// link or a directory in its place in a directory it cannot write.
const fileCanLeadOn = false

// hostLeads gives each path as it is: a Unix host has no other name for one.
func hostLeads(context.Context) func(path string) string {
	return func(path string) string { return path }
}

// hostSession gives each path as it is: a path names the same file to every
// process of a Unix host the audit reads.
func hostSession(context.Context) func(path string) string {
	return func(path string) string { return path }
}

// servedMount is what a mount another machine serves is called in evidence.
const servedMount = "network mount"

// errOwnerUnknown is why a component whose owner cannot be read is not
// judged.
var errOwnerUnknown = errors.New("its owner could not be read")

type (
	// pathControl judges a component by its owner and mode: whether an
	// account other than root controls it.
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

// of implements componentControl.
//
// The owner of anything can change its mode, so an owner that is not trusted,
// which is any but root and the service account in its own directory, has it
// whatever the mode. A group has what the mode gives it only where it
// holds a regular account, and is then named. In a directory with the sticky
// bit an account removes, renames, and replaces only what it owns, so its
// write bits are not counted and each entry is judged by its own owner. It
// can still add a name there, so they are counted where one is looked for. A
// link has no mode of its own to judge.
func (c pathControl) of(step fspath.Step, sought fspath.Sought) ([]finding.Fact, error) {
	uid, gid, ok := c.owner(step.Info)
	if !ok {
		return nil, errOwnerUnknown
	}
	var how []string
	var group string
	if uid != rootUID && !c.service.owns(step.Path, uid) {
		how = append(how, controlOwner)
	}
	mode := step.Info.Mode()
	sticky := mode.IsDir() && mode&fs.ModeSticky != 0 && sought == 0
	if mode&fs.ModeSymlink == 0 && !sticky {
		if mode.Perm()&groupWrite != 0 {
			if held := c.groups.held(gid, c.regular); !held.trusted() {
				how, group = append(how, controlGroup), held.String()
			}
		}
		if mode.Perm()&otherWrite != 0 {
			how = append(how, controlEveryone)
		}
	}
	if len(how) == 0 {
		return nil, nil
	}
	return []finding.Fact{
		fact(finding.FactMode, formatMode(mode)),
		fact(finding.FactUID, account.FormatID(uid)),
		fact(finding.FactGroup, group),
		fact(finding.FactAccess, strings.Join(how, ", ")),
	}, nil
}
