//go:build windows

// internal/security/checker/pathcontrol_windows_test.go

package checker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
	"github.com/papa0four/orkowatch/internal/winfolder"
)

// maximumAllowed asks AccessCheck for every right an account holds
// (MAXIMUM_ALLOWED of winnt.h).
const maximumAllowed = 0x02000000

// genericMapping is GENERIC_MAPPING of winnt.h with the rights each generic
// one is of a file.
type genericMapping struct{ read, write, execute, all uint32 }

// granted is what Windows itself says the account running the test may do
// under sd. privileges is room for the PRIVILEGE_SET the call writes, which
// is not read.
func granted(t *testing.T, sd *windows.SECURITY_DESCRIPTOR) uint32 {
	t.Helper()
	var process, as windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &process); err != nil {
		t.Fatal(err)
	}
	defer process.Close() //nolint:errcheck // a token opened to read
	if err := windows.DuplicateTokenEx(process, windows.TOKEN_QUERY|windows.TOKEN_IMPERSONATE, nil,
		windows.SecurityImpersonation, windows.TokenImpersonation, &as); err != nil {
		t.Fatal(err)
	}
	defer as.Close() //nolint:errcheck // a token opened to read

	mapping := genericMapping{windows.FILE_GENERIC_READ, windows.FILE_GENERIC_WRITE, windows.FILE_GENERIC_EXECUTE, fileAllAccess}
	var privileges [256]byte
	size := uint32(len(privileges))
	var access, allowed uint32
	ok, _, err := windows.NewLazySystemDLL("advapi32.dll").NewProc("AccessCheck").Call(
		uintptr(unsafe.Pointer(sd)), uintptr(as), maximumAllowed, uintptr(unsafe.Pointer(&mapping)),
		uintptr(unsafe.Pointer(&privileges[0])), uintptr(unsafe.Pointer(&size)),
		uintptr(unsafe.Pointer(&access)), uintptr(unsafe.Pointer(&allowed)))
	if ok == 0 {
		t.Fatalf("AccessCheck: %v", err)
	}
	return access
}

// What a descriptor is read to give an account is what Windows gives it,
// which is asked of each: the account is the one running the test, and no
// other SID it has is named but everyone's.
func TestACLRightsAgreeWithAccessCheck(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := user.User.Sid
	for name, sddl := range map[string]string{
		"a grant":                                 "O:SYG:SYD:(A;;0x2;;;ME)",
		"an owner the list does not name":         "O:MEG:SYD:(A;;FA;;;SY)",
		"an owner everyone's denial covers":       "O:MEG:SYD:(D;;FA;;;WD)",
		"an owner OWNER RIGHTS gives read":        "O:MEG:SYD:(A;;FR;;;OW)",
		"an owner OWNER RIGHTS gives write":       "O:MEG:SYD:(A;;0x2;;;OW)",
		"an owner denied what OWNER RIGHTS gives": "O:MEG:SYD:(D;;0x2;;;ME)(A;;0x6;;;OW)",
		"OWNER RIGHTS for what is made beneath":   "O:MEG:SYD:(A;OICIIO;FR;;;OW)",
		"OWNER RIGHTS denied":                     "O:MEG:SYD:(D;;WD;;;OW)",
		"OWNER RIGHTS where another owns":         "O:SYG:SYD:(A;;FA;;;OW)",
		"denied, then granted":                    "O:SYG:SYD:(D;;0x2;;;ME)(A;;FA;;;ME)",
		"granted, then denied":                    "O:SYG:SYD:(A;;FA;;;ME)(D;;FA;;;ME)",
		"everyone denied, then granted":           "O:SYG:SYD:(D;;0x10000;;;WD)(A;;FA;;;ME)",
		"denied, then everyone granted":           "O:SYG:SYD:(D;;0x2;;;ME)(A;;FA;;;WD)",
		"granted only what is made beneath":       "O:SYG:SYD:(A;OICIIO;FA;;;ME)",
		"CREATOR OWNER":                           "O:MEG:SYD:(A;;FA;;;CO)",
		"a generic right no file holds":           "O:SYG:SYD:(A;;GW;;;ME)",
		"an empty list":                           "O:SYG:SYD:",
	} {
		sd, err := windows.SecurityDescriptorFromString(strings.ReplaceAll(sddl, "ME", me.String()))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		rights, err := aclRightsOf(sd)
		if err != nil || rights.open {
			t.Fatalf("%s: open %t, %v", name, rights.open, err)
		}
		mine := map[string]uint32{}
		for _, right := range rights.held {
			mine[right.sid.String()] |= right.mask
		}
		// A denial of the account covers what everyone is granted, which is
		// what the account's own SID does not say.
		held := mine[me.String()] | mine["S-1-1-0"]
		if windows.EqualSid(rights.owner, me) && !rights.ownerNamed {
			held |= windows.WRITE_DAC
		}
		const judged = windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | writeDataRights | fileDeleteChild | windows.FILE_WRITE_ATTRIBUTES
		if name == "denied, then everyone granted" {
			// Everyone else holds it, which is what is reported.
			if held&judged != judged {
				t.Errorf("%s: %#x is read as given to everyone, want every right", name, held&judged)
			}
			continue
		}
		if got, want := held&judged, granted(t, sd)&judged; got != want {
			t.Errorf("%s: read as %#x, and Windows gives %#x", name, got, want)
		}
	}
}

// TrustedInstaller's SID is the one this host's name for it has.
func TestTrustedInstallerSID(t *testing.T) {
	sid, _, _, err := windows.LookupSID("", `NT SERVICE\TrustedInstaller`)
	if err != nil {
		t.Fatal(err)
	}
	if sid.String() != sidTrustedInstaller || !trustedSID(sid) {
		t.Errorf("TrustedInstaller is %s, want %s", sid, sidTrustedInstaller)
	}
}

// aclHost is a directory of the host that Administrators owns and nobody else
// can write to, in which the cases below are made.
type aclHost struct {
	t    *testing.T
	root string
}

func newACLHost(t *testing.T) aclHost {
	t.Helper()
	h := aclHost{t: t, root: filepath.Join(t.TempDir(), "host")}
	h.dir("", "")
	return h
}

// run runs a program of the system.
func (h aclHost) run(program string, args ...string) {
	h.t.Helper()
	path, err := winfolder.System.Path(program)
	if err != nil {
		h.t.Fatal(err)
	}
	// #nosec G204 -- a program of the system's own, and paths of a temporary directory
	if out, err := exec.Command(path, args...).CombinedOutput(); err != nil {
		h.t.Fatalf("%s %v: %v: %s", program, args, err, out)
	}
}

// grant gives path, itself where it is a link, to Administrators, with full
// control for them alone beside the entries of list, which are in the
// security descriptor definition language. Only an elevated run may give a
// file to them.
func (h aclHost) grant(path, list string) {
	h.t.Helper()
	sd, err := windows.SecurityDescriptorFromString("O:BAD:(A;;FA;;;BA)" + list)
	if err != nil {
		h.t.Fatal(err)
	}
	owner, _, errOwner := sd.Owner()
	dacl, _, errList := sd.DACL()
	if err := errors.Join(errOwner, errList); err != nil {
		h.t.Fatal(err)
	}
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, dacl, nil)
	if errors.Is(err, windows.ERROR_INVALID_OWNER) {
		h.t.Skip("only an elevated run may give a file to Administrators")
	}
	if err != nil {
		h.t.Fatalf("%s: %v", path, err)
	}
}

// users is the entry that gives Users read and rights.
func users(rights windows.ACCESS_MASK) string {
	return fmt.Sprintf("(A;;%#x;;;BU)", windows.FILE_GENERIC_READ|windows.FILE_GENERIC_EXECUTE|rights)
}

func (h aclHost) at(name string) string { return filepath.Join(h.root, filepath.FromSlash(name)) }

func (h aclHost) dir(name, list string) {
	h.t.Helper()
	if err := os.Mkdir(h.at(name), 0o700); err != nil {
		h.t.Fatal(err)
	}
	h.grant(h.at(name), list)
}

func (h aclHost) file(name, list string) {
	h.t.Helper()
	if err := os.WriteFile(h.at(name), nil, 0o600); err != nil {
		h.t.Fatal(err)
	}
	h.grant(h.at(name), list)
}

// junction makes one at name to the directory target.
func (h aclHost) junction(name, target, list string) {
	h.t.Helper()
	h.run("cmd.exe", "/c", "mklink", "/J", h.at(name), h.at(target))
	h.grant(h.at(name), list)
}

// controlled is how each component under the host's directory is controlled
// where a reader asks for what each pattern matches, and what could not be
// judged.
func (h aclHost) controlled(patterns ...string) (access map[string]string, unread string) {
	h.t.Helper()
	held := newControlledPaths(hostPathControl(h.t.Context()), hostNetwork(h.t.Context()))
	for _, pattern := range patterns {
		root, within, err := fspath.Rooted(h.at(pattern))
		if err != nil {
			h.t.Fatal(err)
		}
		files := fspath.In(fspath.Host(h.t.Context(), root))
		if _, err := files.Glob(within); err != nil {
			h.t.Fatal(err)
		}
		held.addWalked(files, root)
	}
	judged := held.judge()
	access = map[string]string{}
	for _, e := range judged.held {
		if under, err := filepath.Rel(h.root, e.Subject); err == nil && !strings.HasPrefix(under, "..") {
			access[filepath.ToSlash(under)] = factValue(e, finding.FactAccess)
		}
	}
	return access, judged.unread
}

// Each right a standard account was seen to change or replace a component
// with is reported on the component it is held on, and one it was refused
// with is not. The rights are given to Users.
func TestWindowsComponentsAnAccountControls(t *testing.T) {
	h := newACLHost(t)
	adds := users(windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES)
	h.dir("plain", users(0))
	h.file("plain/conf", users(0))
	h.dir("adds", adds)
	h.file("adds/conf", users(0))
	h.dir("deletes", users(fileDeleteChild))
	h.file("deletes/conf", users(0))
	h.dir("beneath", "(A;OICIIO;FA;;;BU)")
	h.file("beneath/conf", users(0))
	h.file("plain/written", users(windows.FILE_WRITE_DATA))
	h.file("plain/appended", users(windows.FILE_APPEND_DATA))
	h.file("plain/attributes", users(windows.FILE_WRITE_ATTRIBUTES|windows.FILE_WRITE_EA))
	h.file("plain/deleted", users(windows.DELETE))
	h.file("plain/permissions", users(windows.WRITE_DAC))
	h.file("plain/taken", users(windows.WRITE_OWNER))
	h.dir("onlyfiles", users(windows.FILE_WRITE_DATA))
	h.file("onlyfiles/held", users(0))
	h.dir("onlydirs", users(windows.FILE_APPEND_DATA))
	h.file("onlydirs/held", users(0))
	h.dir("attributes", users(windows.FILE_WRITE_ATTRIBUTES))
	h.file("attributes/held", users(0))
	h.dir("empty", users(windows.FILE_WRITE_ATTRIBUTES))
	h.dir("emptydirs", users(windows.FILE_APPEND_DATA))
	h.dir("emptyread", users(windows.FILE_WRITE_EA))
	h.junction("junction", "plain", users(0))
	h.junction("junctionwd", "plain", users(windows.FILE_WRITE_DATA))
	h.junction("junctionad", "plain", users(windows.FILE_APPEND_DATA))
	h.junction("junctionwa", "plain", users(windows.FILE_WRITE_ATTRIBUTES))
	h.junction("junctionea", "plain", users(windows.FILE_WRITE_EA))

	if err := os.Symlink(h.at("plain/conf"), h.at("link")); err != nil {
		t.Fatal(err)
	}
	h.grant(h.at("link"), users(windows.FILE_WRITE_ATTRIBUTES))

	for _, tc := range []struct{ asked, at, can string }{
		{"plain/conf", "", ""},
		{"adds/conf", "", ""},
		{"deletes/conf", "deletes", "delete what is in it"},
		{"beneath/conf", "", ""},
		{"plain/written", "plain/written", "write data"},
		{"plain/appended", "plain/appended", "append data"},
		{"plain/attributes", "", ""},
		{"plain/deleted", "plain/deleted", "delete it"},
		{"plain/permissions", "plain/permissions", "change its permissions"},
		{"plain/taken", "plain/taken", "take ownership of it"},

		// A name that is not there: only what would make it counts.
		{"onlyfiles/absent", "onlyfiles", "add a file"},
		{"onlyfiles/absent/conf", "", ""},
		{"onlydirs/absent", "", ""},
		{"onlydirs/absent/conf", "onlydirs", "add a directory"},
		{"attributes/absent", "", ""},

		// A directory files are looked for in.
		{"onlyfiles/*.conf", "onlyfiles", "add a file"},
		{"onlydirs/*.conf", "", ""},
		{"attributes/*.conf", "", ""},

		// One directories are looked for in, and one a wildcard matches.
		{"onlyfiles/*/conf", "", ""},
		{"onlydirs/*/conf", "onlydirs", "add a directory"},
		{"onlyfile*/absent", "onlyfiles", "add a file"},
		{"onlyfile*/absent/conf", "", ""},
		{"onlydir*/absent", "", ""},
		{"onlydir*/absent/conf", "onlydirs", "add a directory"},
		{"onlydir*/*/conf", "onlydirs", "add a directory"},
		{"onlyfile*/*.conf", "onlyfiles", "add a file"},

		// A file where a directory is needed can be made a link to one.
		{"plain/writte*/conf", "plain/written", "write data"},

		// One that is empty can be made a junction.
		{"empty/*", "empty", "write attributes"},
		{"empty/absent", "empty", "write attributes"},
		{"emptydirs/*", "emptydirs", "add a directory"},
		{"emptyread/*", "", ""},

		{"junction/conf", "", ""},
		{"junctionwd/conf", "junctionwd", "add a file"},
		{"junctionad/conf", "junctionad", "add a directory"},
		{"junctionwa/conf", "junctionwa", "write attributes"},
		{"junctionea/conf", "", ""},
		{"link", "link", "write attributes"},
	} {
		access, unread := h.controlled(tc.asked)
		if unread != "" {
			t.Errorf("%s: %s", tc.asked, unread)
		}
		switch got := access[tc.at]; {
		case tc.at == "" && len(access) != 0:
			t.Errorf("%s: held %v, want nothing", tc.asked, access)
		case tc.at != "" && (len(access) != 1 || !strings.HasSuffix(got, " can "+tc.can)):
			t.Errorf("%s: held %v, want %s for one who can %s", tc.asked, access, tc.at, tc.can)
		}
	}
}

// An owner that is not the system's is reported by name, and a component
// with no access control list as everyone's.
func TestWindowsComponentOwnerAndNoList(t *testing.T) {
	h := newACLHost(t)
	h.file("owned", "")
	h.run("icacls.exe", h.at("owned"), "/setowner", "*S-1-5-32-545")
	h.file("open", "")
	if err := windows.SetNamedSecurityInfo(h.at("open"), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	access, unread := h.controlled("owned", "open")
	if unread != "" || !strings.HasPrefix(access["owned"], "owned by ") || !strings.Contains(access["open"], "no access control list") {
		t.Errorf("held %v, unread %q", access, unread)
	}
}

// An entry that gives control under a condition leaves the component
// undetermined, beside what is known of it, and one that gives none does not.
func TestWindowsConditionalEntryIsNotEvaluated(t *testing.T) {
	h := newACLHost(t)
	h.file("conf", "")
	root, within, err := fspath.Rooted(h.at("conf"))
	if err != nil {
		t.Fatal(err)
	}
	trail, err := fspath.Follow(fspath.Host(t.Context(), root), within)
	if err != nil {
		t.Fatal(err)
	}
	step := trail.Steps[len(trail.Steps)-1]
	for name, tc := range map[string]struct {
		list          string
		held, unknown bool
	}{
		"write":                  {`(XA;;0x2;;;BU;(Member_of {SID(WD)}))`, false, true},
		"read":                   {`(XA;;FR;;;BU;(Member_of {SID(WD)}))`, false, false},
		"write for the system":   {`(XA;;0x2;;;SY;(Member_of {SID(WD)}))`, false, false},
		"write, beside a grant":  {`(XA;;0x2;;;BU;(Member_of {SID(WD)}))(A;;0x10000;;;BU)`, true, true},
		"write, denied outright": {`(D;;0x2;;;BU)(XA;;0x2;;;BU;(Member_of {SID(WD)}))`, false, false},
	} {
		sd, err := windows.SecurityDescriptorFromString("O:BAG:BAD:" + tc.list)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		facts, err := judgeACL(sd, step, 0)
		if (len(facts) > 0) != tc.held || (err != nil) != tc.unknown {
			t.Errorf("%s: %v, %v; want held %t and undetermined %t", name, facts, err, tc.held, tc.unknown)
		}
	}
}

// A component whose descriptor cannot be read is undetermined, and not
// passed.
func TestWindowsComponentNotRead(t *testing.T) {
	h := newACLHost(t)
	h.file("gone", "")
	root, within, err := fspath.Rooted(h.at("gone"))
	if err != nil {
		t.Fatal(err)
	}
	files := fspath.In(fspath.Host(t.Context(), root))
	files.Walk(within)
	if err := os.Remove(h.at("gone")); err != nil {
		t.Fatal(err)
	}
	held := newControlledPaths(hostPathControl(t.Context()), hostNetwork(t.Context()))
	held.addWalked(files, root)
	if unread := held.judge().unread; !strings.Contains(unread, h.at("gone")+" (") {
		t.Errorf("unread %q, want the file that was removed after the walk", unread)
	}
}

// The configuration of sshd on Windows is judged for who controls the path to
// it and to what it includes, and one whose directory is missing for who can
// make it.
func TestWindowsSSHDConfigPath(t *testing.T) {
	platform := sshdPlatformFor(registry.OSContext{Platform: registry.PlatformWindows})
	h := newACLHost(t)
	h.dir("ssh", users(0))
	h.dir("ssh/conf.d", users(windows.FILE_WRITE_DATA))
	h.file("ssh/conf.d/own.conf", users(0))
	h.file("ssh/sshd_config", users(0))
	if err := os.WriteFile(h.at("ssh/sshd_config"), []byte("Include conf.d/*.conf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.dir("shared", users(windows.FILE_APPEND_DATA))
	h.file("shared/held", users(0))
	asked := func(verdict sshdVerdict) sshdHost {
		return sshdHost{
			release: func(context.Context) (programRelease, error) { return programRelease{major: 9, minor: 5}, nil },
			accepts: func(context.Context, string) sshdVerdict { return verdict },
		}
	}
	accepted, refused := asked(sshdVerdict{}), asked(sshdVerdict{refused: "line 1: said"})
	for name, tc := range map[string]struct {
		config, at string
		host       sshdHost
	}{
		"a directory an Include lists":   {"ssh/sshd_config", "ssh/conf.d", accepted},
		"one sshd refuses to start with": {"ssh/sshd_config", "ssh/conf.d", refused},
		"no directory yet":               {"shared/ssh/sshd_config", "shared", accepted},
	} {
		r := newReport(checkIdentity{osCtx: registry.OSContext{Platform: registry.PlatformWindows}})
		checkSSHDConfig(t.Context(), r, h.at(tc.config), platform, tc.host, Listeners{})
		got := conditions(r)[ruleSSHPathControlled]
		var found bool
		for _, e := range got.Evidence {
			found = found || e.Subject == h.at(tc.at)
		}
		if got.Result != finding.ResultFail || !found {
			t.Errorf("%s: %s %q %+v, want a finding on %s", name, got.Result, got.Reason, got.Evidence, h.at(tc.at))
		}
	}
}
