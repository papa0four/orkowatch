//go:build windows

// internal/security/checker/pathcontrol_windows.go

package checker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/treewalk"
)

// sidTrustedInstaller is NT SERVICE\TrustedInstaller, which owns what Windows
// installs. The SID of a service is made from its name, so it is the same on
// every host.
const sidTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

type (
	// aclControl judges a component by its owner and access control list:
	// whether an account other than the system, its administrators, and
	// TrustedInstaller controls it. ctx ends its reads.
	aclControl struct{ ctx context.Context }

	// accessRight is one right by its bit, which means one thing on a file
	// and another on a directory.
	accessRight struct {
		mask uint32
		name string
	}

	// aclJudged is what the judgment of one component returned.
	aclJudged struct {
		facts []finding.Fact
		err   error
	}
)

// The rights that let their holder change or replace a component, each as a
// standard account was seen to use it on Windows 10. One that may delete a
// file or a link removes it, and one that may delete a directory's children
// removes any of them. Writing the attributes of a file changes nothing a
// program reads from it.
var (
	rightsOnAny = []accessRight{
		{windows.DELETE, "delete it"},
		{windows.WRITE_DAC, "change its permissions"},
		{windows.WRITE_OWNER, "take ownership of it"},
	}
	rightsOnFile = []accessRight{
		{windows.FILE_WRITE_DATA, "write data"},
		{windows.FILE_APPEND_DATA, "append data"},
	}
	rightDeleteChild  = accessRight{fileDeleteChild, "delete what is in it"}
	rightAddFile      = accessRight{windows.FILE_WRITE_DATA, "add a file"}
	rightAddDirectory = accessRight{windows.FILE_APPEND_DATA, "add a directory"}

	// rightsToRedirect are those that write what a link holds. With any one
	// of them on a junction, a link, or an empty directory an account was
	// seen to have it lead to a directory of its own, and to leave an empty
	// file where a link to a file was. A directory that holds anything was
	// refused.
	rightsToRedirect = []accessRight{
		rightAddFile, rightAddDirectory, {windows.FILE_WRITE_ATTRIBUTES, "write attributes"},
	}
)

// fileCanLeadOn is whether an account that owns or writes a file can make it
// lead on to a directory. An empty file was made a symbolic link to one and
// read through. A standard account was refused for want of the privilege to
// make links, which a policy can give it.
const fileCanLeadOn = true

// hostPathControl judges by the host's own access control lists.
func hostPathControl(ctx context.Context) aclControl { return aclControl{ctx: ctx} }

// hostMounts reads no mount table: Windows defines no rule on the mounts of
// a path.
func hostMounts(context.Context) mountTable {
	return func() ([]mount, bool, error) { return nil, false, nil }
}

// of implements componentControl. The reads are held to the bound of the walk
// that met the component, a lookup of an account's name among them.
func (c aclControl) of(step fspath.Step, sought fspath.Sought) ([]finding.Fact, error) {
	judged, answered := treewalk.Within(c.ctx, treewalk.ReadBound, func(func()) aclJudged {
		sd, err := securityOf(step.Path, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return aclJudged{err: err}
		}
		facts, err := judgeACL(sd, step, sought)
		return aclJudged{facts: facts, err: err}
	})
	if !answered {
		return nil, cmp.Or(c.ctx.Err(), treewalk.ErrNoAnswer)
	}
	return judged.facts, judged.err
}

// judgeACL judges step by sd, its descriptor.
//
// An owner that is not trusted can change the permissions, unless an entry
// for OWNER RIGHTS says what it can do instead. Any other account has what
// the list gives it. An entry that holds only under a condition is not
// evaluated, which is an error where what it gives would be control.
func judgeACL(sd *windows.SECURITY_DESCRIPTOR, step fspath.Step, sought fspath.Sought) ([]finding.Fact, error) {
	rights, err := aclRightsOf(sd)
	if err != nil {
		return nil, err
	}
	if rights.open {
		return []finding.Fact{fact(finding.FactAccess, "no access control list, so everyone has "+accessFull)}, nil
	}
	counted, err := controlRights(step, sought, rights.held)
	if err != nil {
		return nil, err
	}

	var how []string
	var unknown []error
	if !trustedSID(rights.owner) && !rights.ownerNamed {
		how = append(how, "owned by "+principalOf(rights.owner).name)
	}
	for _, grant := range rights.held {
		gives := namesOf(grant.mask, counted)
		if gives == "" || trustedSID(grant.sid) {
			continue
		}
		who := principalOf(grant.sid).name
		if grant.conditional {
			unknown = append(unknown, fmt.Errorf("whether %s can %s is under a condition that was not evaluated", who, gives))
			continue
		}
		how = append(how, who+" can "+gives)
	}
	if len(how) == 0 {
		return nil, errors.Join(unknown...)
	}
	return []finding.Fact{fact(finding.FactAccess, strings.Join(how, "; "))}, errors.Join(unknown...)
}

// controlRights are the rights that are control of step, in which sought is
// looked for. Windows gives every account the right to add a directory to
// the root of the system's volume, and to add a file to ProgramData, and
// neither replaces what is there, so each counts only where what it adds
// would be found. Whether a directory is empty is asked where a right held
// turns on it, which only one something is looked for in can be: any other
// holds the next component.
func controlRights(step fspath.Step, sought fspath.Sought, held []aclRight) ([]accessRight, error) {
	switch mode := step.Info.Mode(); {
	case mode&fs.ModeSymlink != 0:
		return append(rightsOnAny[:len(rightsOnAny):len(rightsOnAny)], rightsToRedirect...), nil
	case !mode.IsDir():
		return append(rightsOnAny[:len(rightsOnAny):len(rightsOnAny)], rightsOnFile...), nil
	}
	counted := append(rightsOnAny[:len(rightsOnAny):len(rightsOnAny)], rightDeleteChild)
	if sought == 0 {
		return counted, nil
	}
	for _, grant := range held {
		if trustedSID(grant.sid) || namesOf(grant.mask, rightsToRedirect) == "" {
			continue
		}
		empty, err := emptyDirectory(step.Path)
		if err != nil {
			return nil, err
		}
		if empty {
			return append(counted, rightsToRedirect...), nil
		}
		break
	}
	if sought&fspath.SeeksFile != 0 {
		counted = append(counted, rightAddFile)
	}
	if sought&fspath.SeeksDirectory != 0 {
		counted = append(counted, rightAddDirectory)
	}
	return counted, nil
}

// namesOf says which of rights mask holds, and is empty where it holds none.
func namesOf(mask uint32, rights []accessRight) string {
	var names []string
	for _, right := range rights {
		if mask&right.mask != 0 {
			names = append(names, right.name)
		}
	}
	return strings.Join(names, ", ")
}

// trustedSID reports whether sid is the system, its administrators, or
// TrustedInstaller.
func trustedSID(sid *windows.SID) bool {
	return sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
		sid.String() == sidTrustedInstaller
}

// emptyDirectory reports whether the directory at path holds nothing.
func emptyDirectory(path string) (bool, error) {
	dir, err := os.Open(path) // #nosec G304 -- a directory of the host, to list
	if err != nil {
		return false, err
	}
	defer dir.Close() //nolint:errcheck // a directory opened to list; its close error changes nothing read
	_, err = dir.Readdirnames(1)
	if errors.Is(err, io.EOF) {
		return true, nil
	}
	return false, err
}
