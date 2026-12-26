//go:build windows

// internal/security/checker/acl_windows_test.go

package checker

import (
	"maps"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// grantTo is an entry that gives a SID an access, to be inherited by what is
// made beneath or not.
func grantTo(sid *windows.SID, access windows.ACCESS_MASK, inheritance uint32) windows.EXPLICIT_ACCESS {
	return windows.EXPLICIT_ACCESS{
		AccessPermissions: access, AccessMode: windows.GRANT_ACCESS, Inheritance: inheritance,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeValue: windows.TrusteeValueFromSID(sid)},
	}
}

// rewriteUnmarked writes a path's access control list back as a program of the
// older kind leaves it: each entry it inherits with no mark that it is
// inherited, one more of its own for a SID, and a descriptor that is not
// automatically inherited. It is set through a handle, which does none of the
// marking that setting it by name does.
func rewriteUnmarked(t *testing.T, path string, own *windows.SID) {
	t.Helper()
	held, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := held.DACL()
	if err != nil {
		t.Fatal(err)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceFlags&aceInherited == 0 {
			t.Fatalf("%s: entry %d is not inherited before it is rewritten, so the test shows nothing", path, i)
		}
		ace.Header.AceFlags &^= aceInherited
	}
	with, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{grantTo(own, windows.FILE_GENERIC_READ, windows.NO_INHERITANCE)}, dacl)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		t.Fatal(err)
	}
	if err := sd.SetDACL(with, true, false); err != nil {
		t.Fatal(err)
	}

	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.WRITE_DAC|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle) //nolint:errcheck // the list was written, or the test has failed
	if err := windows.SetKernelObjectSecurity(handle, windows.DACL_SECURITY_INFORMATION, sd); err != nil {
		t.Fatal(err)
	}

	after, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if control, _, err := after.Control(); err != nil || control&windows.SE_DACL_AUTO_INHERITED != 0 {
		t.Fatalf("%s: the descriptor is still automatically inherited (control %#x, %v), so the test shows nothing", path, control, err)
	}
}

// An entry a path inherits is read as inherited, and one set on the path as set
// there, though the path's descriptor is not automatically inherited and its
// entries carry no mark: a file's and a folder's, as programs of the older kind
// leave them.
func TestGrantsOfADescriptorNotAutoInherited(t *testing.T) {
	everyone, errEveryone := windows.CreateWellKnownSid(windows.WinWorldSid)
	users, errUsers := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	maker, errMaker := windows.GetCurrentProcessToken().GetTokenUser()
	if errEveryone != nil || errUsers != nil || errMaker != nil {
		t.Fatal(errEveryone, errUsers, errMaker)
	}

	// The folder is its maker's, and gives everyone read of what is made in
	// it. It takes nothing from the folder above.
	dir := t.TempDir()
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{
		grantTo(maker.User.Sid, windows.GENERIC_ALL, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT),
		grantTo(everyone, windows.GENERIC_READ, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	file, folder := filepath.Join(dir, "file"), filepath.Join(dir, "folder")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	rewriteUnmarked(t, file, users)
	rewriteUnmarked(t, folder, users)

	reader, err := newACLReader()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{users.String(): false, everyone.String(): true, maker.User.Sid.String(): true}
	for _, path := range []string{file, folder} {
		grants, open, err := reader.grants(path)
		if err != nil || open {
			t.Fatalf("%s: open %t, %v", path, open, err)
		}
		if got := inheritedBySID(grants); !maps.Equal(got, want) {
			t.Errorf("%s: read as inherited %v, want its own entry as set on it and the two it inherits as inherited: %v", filepath.Base(path), got, want)
		}
	}
}

// inheritedBySID is whether every grant of each SID is read as inherited.
func inheritedBySID(grants []aclGrant) map[string]bool {
	inherited := make(map[string]bool)
	for _, g := range grants {
		sid := g.sid.String()
		if before, seen := inherited[sid]; !seen || before {
			inherited[sid] = g.flags&aceInherited != 0
		}
	}
	return inherited
}

// An entry that denies an access is no grant of it, and is not read as one.
func TestGrantsLeaveOutDenials(t *testing.T) {
	everyone, errEveryone := windows.CreateWellKnownSid(windows.WinWorldSid)
	maker, errMaker := windows.GetCurrentProcessToken().GetTokenUser()
	if errEveryone != nil || errMaker != nil {
		t.Fatal(errEveryone, errMaker)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	denial := grantTo(everyone, windows.FILE_GENERIC_WRITE, windows.NO_INHERITANCE)
	denial.AccessMode = windows.DENY_ACCESS
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{grantTo(maker.User.Sid, windows.GENERIC_ALL, windows.NO_INHERITANCE), denial}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(file, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}

	reader, err := newACLReader()
	if err != nil {
		t.Fatal(err)
	}
	grants, open, err := reader.grants(file)
	if err != nil || open || len(grants) != 1 || !windows.EqualSid(grants[0].sid, maker.User.Sid) {
		t.Errorf("%d grants, open %t, %v; want the one of the file's maker", len(grants), open, err)
	}
}
