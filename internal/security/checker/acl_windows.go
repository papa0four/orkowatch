//go:build windows

// internal/security/checker/acl_windows.go

// Native reads of file and directory access control lists. Grants are judged
// by the SID they name and the access mask they carry, which are the same on
// every Windows installation, where the text icacls prints is localized.

package checker

import (
	"errors"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// fileAllAccess is FILE_ALL_ACCESS: every standard and file-specific
	// right, which is what the access editor calls full control.
	fileAllAccess = 0x1F01FF

	// fileDeleteChild is the directory right to delete child objects.
	fileDeleteChild = 0x40

	// Access control entry flags from winnt.h.
	aceInheritOnly = 0x08
	aceInherited   = 0x10

	// longPathThreshold is where a path needs the extended-length prefix to
	// be accepted by the file security call.
	longPathThreshold = 248
	longPathPrefix    = `\\?\`

	// accountSIDPrefix begins the SIDs of user and group accounts issued by
	// a machine or a domain, which are the ones that can be orphaned.
	accountSIDPrefix = "S-1-5-21-"
)

// The access a grant confers, as the facts recorded about it.
const (
	accessFull   = "full control"
	accessModify = "modify"
	accessWrite  = "write"

	writeDataRights = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA
	changeRights    = writeDataRights | fileDeleteChild | windows.DELETE |
		windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL
)

type (
	// aclReader reads access control lists. descriptor is the one last read,
	// which the grants last returned point into. principals caches what each
	// account SID resolved to.
	aclReader struct {
		descriptor *windows.SECURITY_DESCRIPTOR
		broad      []broadPrincipal
		principals map[string]principal
	}

	// broadPrincipal is a well-known group that takes in accounts beyond
	// the administrators and the system.
	broadPrincipal struct {
		sid  *windows.SID
		kind windows.WELL_KNOWN_SID_TYPE
	}

	// principal is what a SID resolved to. resolved is false for a SID no
	// account answers to.
	principal struct {
		name     string
		resolved bool
	}

	// aclGrant is one allow entry of an access control list.
	aclGrant struct {
		sid   *windows.SID
		mask  uint32
		flags uint8
	}

	// aclEntry is one entry of an access control list, of the kind its header
	// states.
	aclEntry struct {
		aclGrant
		kind uint8
	}

	// aclRights is what a descriptor lets each account do, as Windows decides
	// it. open is set where there is no list, which grants everyone
	// everything, and ownerNamed where an entry for OWNER RIGHTS applies,
	// which takes from the owner what an owner otherwise has.
	aclRights struct {
		owner      *windows.SID
		held       []aclRight
		open       bool
		ownerNamed bool
	}

	// aclRight is what one entry gives a SID, less what an entry before it
	// denies. conditional is set where the entry holds under a condition.
	aclRight struct {
		sid         *windows.SID
		mask        uint32
		conditional bool
	}
)

// The kinds of entry that carry a mask and a SID and nothing between them.
// Those with a condition are given for x/sys/windows, which lacks them, from
// winnt.h.
const (
	aceAllowed            = windows.ACCESS_ALLOWED_ACE_TYPE
	aceDenied             = windows.ACCESS_DENIED_ACE_TYPE
	aceAllowedConditional = 0x9
	aceDeniedConditional  = 0xA
)

// newACLReader prepares a reader and the well-known SIDs it classifies
// grants against.
func newACLReader() (*aclReader, error) {
	reader := &aclReader{principals: make(map[string]principal)}
	for _, kind := range []windows.WELL_KNOWN_SID_TYPE{
		windows.WinWorldSid,
		windows.WinAuthenticatedUserSid,
		windows.WinBuiltinUsersSid,
	} {
		sid, err := windows.CreateWellKnownSid(kind)
		if err != nil {
			return nil, fmt.Errorf("well-known sid: %w", err)
		}
		reader.broad = append(reader.broad, broadPrincipal{sid: sid, kind: kind})
	}
	return reader, nil
}

// grants returns the allow entries of path's access control list. open
// reports a path with no list at all, which grants everyone everything. The
// returned grants point into the descriptor the reader holds and are valid
// until the next call.
//
// The list is read with GetNamedSecurityInfo, which states an entry as
// inherited wherever icacls and the access editor do. GetFileSecurity, which
// fills a buffer the caller keeps, was seen on Windows 11 to return the
// inherited entries of a descriptor without SE_DACL_AUTO_INHERITED unmarked,
// so that each was taken as set on the path. Microsoft documents neither.
func (a *aclReader) grants(path string) (grants []aclGrant, open bool, err error) {
	sd, err := securityOf(path, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, false, err
	}
	a.descriptor = sd
	entries, open, err := aclEntries(sd)
	for _, entry := range entries {
		if entry.kind == aceAllowed {
			grants = append(grants, entry.aclGrant)
		}
	}
	return grants, open, err
}

// securityOf reads what is asked for of path's descriptor. A path that is a
// link is read for itself and not for what it leads to.
func securityOf(path string, parts windows.SECURITY_INFORMATION) (*windows.SECURITY_DESCRIPTOR, error) {
	if len(path) >= longPathThreshold && !strings.HasPrefix(path, longPathPrefix) {
		path = longPathPrefix + path
	}
	return windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, parts)
}

// aclEntries are the entries of sd's access control list in their order, which
// point into it, and those of a kind not named above without a SID. open
// reports that there is no list.
func aclEntries(sd *windows.SECURITY_DESCRIPTOR) (entries []aclEntry, open bool, err error) {
	dacl, _, err := sd.DACL()
	switch {
	case errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND), err == nil && dacl == nil:
		return nil, true, nil
	case err != nil:
		return nil, false, err
	}
	entries = make([]aclEntry, 0, dacl.AceCount)
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return nil, false, fmt.Errorf("read access control entry %d: %w", i, err)
		}
		entry := aclEntry{kind: ace.Header.AceType, aclGrant: aclGrant{flags: ace.Header.AceFlags}}
		switch entry.kind {
		case aceAllowed, aceDenied, aceAllowedConditional, aceDeniedConditional:
			entry.mask = uint32(ace.Mask)
			entry.sid = (*windows.SID)(unsafe.Pointer(&ace.SidStart)) // #nosec G103 -- SID embedded in an entry GetAce validated
		}
		entries = append(entries, entry)
	}
	return entries, false, nil
}

// aclRightsOf decides sd's entries as Windows does: in their order, the first
// to grant or deny a right being the one that holds. A denial is applied to
// the SID it names and, where it names everyone, to all of them. One that
// names another group is not, since who is in the group is not read, so a
// right may be given here that Windows denies and none is left out. A
// conditional denial is not applied for the same reason. An entry that
// applies only to what is made beneath gives nothing here, and neither does
// one for CREATOR OWNER, which only stands for whoever makes that. One for
// OWNER RIGHTS is the owner's. An entry of a kind Windows does not put on a
// file is an error.
func aclRightsOf(sd *windows.SECURITY_DESCRIPTOR) (aclRights, error) {
	owner, _, err := sd.Owner()
	switch {
	case err != nil:
		return aclRights{}, err
	case owner == nil:
		return aclRights{}, errors.New("it has no owner")
	}
	entries, open, err := aclEntries(sd)
	if err != nil {
		return aclRights{}, err
	}
	rights := aclRights{owner: owner, open: open}
	denied := map[string]uint32{}
	var deniedAll uint32
	for _, entry := range entries {
		if entry.flags&aceInheritOnly != 0 {
			continue
		}
		if entry.sid == nil {
			return aclRights{}, fmt.Errorf("an access control entry of type %d, which is not read", entry.kind)
		}
		if entry.sid.IsWellKnown(windows.WinCreatorOwnerRightsSid) {
			rights.ownerNamed, entry.sid = true, owner
		}
		switch entry.kind {
		case aceDenied:
			denied[entry.sid.String()] |= entry.mask
			if entry.sid.IsWellKnown(windows.WinWorldSid) {
				deniedAll |= entry.mask
			}
		case aceAllowed, aceAllowedConditional:
			left := entry.mask &^ (denied[entry.sid.String()] | deniedAll)
			if left != 0 && !entry.sid.IsWellKnown(windows.WinCreatorOwnerSid) {
				rights.held = append(rights.held, aclRight{sid: entry.sid, mask: left, conditional: entry.kind == aceAllowedConditional})
			}
		}
	}
	return rights, nil
}

// broadGroup reports which well-known broad group sid is, if any.
func (a *aclReader) broadGroup(sid *windows.SID) (windows.WELL_KNOWN_SID_TYPE, bool) {
	for _, group := range a.broad {
		if windows.EqualSid(sid, group.sid) {
			return group.kind, true
		}
	}
	return 0, false
}

// resolve returns what sid resolves to, asking the system once per SID.
func (a *aclReader) resolve(sid *windows.SID) principal {
	key := sid.String()
	if known, seen := a.principals[key]; seen {
		return known
	}
	resolved := principalOf(sid)
	a.principals[key] = resolved
	return resolved
}

// principalOf asks the system what sid resolves to. A lookup that fails for
// any reason other than the SID being unmapped is treated as resolved, so an
// unreachable domain controller does not turn every domain account into an
// orphan.
func principalOf(sid *windows.SID) principal {
	account, domain, _, err := sid.LookupAccount("")
	resolved := principal{name: sid.String(), resolved: !errors.Is(err, windows.ERROR_NONE_MAPPED)}
	if err == nil {
		resolved.name = account
		if domain != "" {
			resolved.name = domain + `\` + account
		}
	}
	return resolved
}

// accessLevel names the access a mask confers, or returns the empty string
// for one that lets its holder change nothing.
func accessLevel(mask uint32) string {
	switch {
	case mask&windows.GENERIC_ALL != 0, mask&fileAllAccess == fileAllAccess:
		return accessFull
	case mask&changeRights == 0:
		return ""
	case mask&windows.DELETE != 0 && mask&writeDataRights != 0:
		return accessModify
	default:
		return accessWrite
	}
}

// grantScope names how an entry came to be on the object it was read from.
func grantScope(flags uint8) string {
	switch {
	case flags&aceInherited != 0:
		return "inherited"
	case flags&aceInheritOnly != 0:
		return "set here, applies to children only"
	default:
		return "set here"
	}
}
