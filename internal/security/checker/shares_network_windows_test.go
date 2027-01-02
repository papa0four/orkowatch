//go:build windows

// internal/security/checker/shares_network_windows_test.go

package checker

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-ole/go-ole"
	"golang.org/x/sys/windows"

	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// factsOf are the facts of one evidence entry by name.
func factsOf(entry finding.Evidence) map[finding.FactName]string {
	facts := map[finding.FactName]string{}
	for _, f := range entry.Facts {
		facts[f.Name] = f.Value
	}
	return facts
}

// A path that names a share is evidence of that share, once however its name
// is written, with the client's settings, the policy that names it, and the
// paths read through it. One on a volume that was not walked is not
// determined, one on a volume that was is this host's, and what could not be
// read of the settings is said and does not pass the share.
func TestShareJudge(t *testing.T) {
	const (
		client  = "signing is not required (RequireSecuritySignature)"
		walked  = `C:\ProgramData\ssh`
		stopped = `C:\ProgramData\ssh\conf.d`
	)
	unread := errors.New("refused")
	settings := func(err error) func() (string, error) {
		return func() (string, error) { return client, err }
	}
	policy := func(err error) func() (map[string]string, error) {
		return func() (map[string]string, error) {
			return map[string]string{`\\192.0.2.9\share`: "RequireIntegrity=1"}, err
		}
	}
	for name, tc := range map[string]struct {
		judge              shareJudge
		placed             []placedPath
		subject, protected string
		reads, unread      string
	}{
		"a share named twice": {
			judge: shareJudge{settings(nil), policy(nil)},
			placed: []placedPath{
				{`\\192.0.2.9\share\a.conf`, `\\192.0.2.9\share\a.conf`},
				{`\\192.0.2.9\SHARE\b.conf`, `C:\ProgramData\ssh\link.conf`},
			},
			subject:   `\\192.0.2.9\share`,
			protected: client + `; hardened path \\192.0.2.9\share requires "RequireIntegrity=1"`,
			reads:     `\\192.0.2.9\share\a.conf, C:\ProgramData\ssh\link.conf`,
		},
		"a drive letter": {
			judge:  shareJudge{settings(nil), policy(nil)},
			placed: []placedPath{{`Z:\x.conf`, `Z:\x.conf`}},
			unread: `whether another machine serves it could not be determined: Z:\x.conf (the filesystem at Z:\ is ` + volumeUnknown + `)`,
		},
		"the volume that was walked": {
			judge:  shareJudge{settings(unread), policy(unread)},
			placed: []placedPath{{stopped, stopped}},
		},
		"settings that could not be read": {
			judge:     shareJudge{settings(unread), policy(unread)},
			placed:    []placedPath{{`\\192.0.2.9\share\a.conf`, `\\192.0.2.9\share\a.conf`}},
			subject:   `\\192.0.2.9\share`,
			protected: "the settings of the SMB client could not be read (refused); the hardened path policy could not be read (refused)",
			reads:     `\\192.0.2.9\share\a.conf`,
		},
	} {
		paths := newControlledPaths(nil, tc.judge)
		paths.order, paths.met = []string{walked}, map[string]*pathComponent{walked: {reads: []string{walked}}}
		paths.placed = tc.placed
		judged := tc.judge.judge(paths)
		if judged.unread != tc.unread {
			t.Errorf("%s: unread %q, want %q", name, judged.unread, tc.unread)
		}
		if tc.subject == "" {
			if len(judged.held) != 0 {
				t.Errorf("%s: evidence %+v, want none", name, judged.held)
			}
			continue
		}
		if len(judged.held) != 1 {
			t.Errorf("%s: evidence %+v, want one share", name, judged.held)
			continue
		}
		held, facts := judged.held[0], factsOf(judged.held[0])
		if held.Kind != finding.KindMount || held.Subject != tc.subject || facts[finding.FactDescription] != "network share" ||
			facts[finding.FactServer] != "//192.0.2.9/share" || facts[finding.FactProtection] != tc.protected || facts[finding.FactSource] != tc.reads {
			t.Errorf("%s: evidence %+v, want %s protected by %q and read by %q", name, held, tc.subject, tc.protected, tc.reads)
		}
	}
}

// An entry of the hardened path policy names a share by itself, by its
// server, or by its name on any server, in any case, and no other entry does.
func TestHardenedFor(t *testing.T) {
	entries := map[string]string{
		`\\FILES.example\Public`: "RequireIntegrity=0",
		`\\files.example\*`:      "RequireMutualAuthentication=1, RequireIntegrity=1",
		`\\files.example`:        "RequirePrivacy=1",
		`\\*\public`:             "RequireMutualAuthentication=1",
		`\\*\NETLOGON`:           "RequireMutualAuthentication=1, RequireIntegrity=1",
		`\\other.example\public`: "RequirePrivacy=1",
	}
	const none = "no hardened path policy names it"
	for share, want := range map[[2]string][]string{
		{"files.example", "public"}: {`\\*\public`, `\\FILES.example\Public`, `\\files.example`, `\\files.example\*`},
		{"files.example", "other"}:  {`\\files.example`, `\\files.example\*`},
		{"third.example", "PUBLIC"}: {`\\*\public`},
		{"third.example", "other"}:  nil,
		{"*", "other"}:              nil,
	} {
		got := hardenedFor(entries, share[0], share[1])
		var stated []string
		for _, entry := range want {
			stated = append(stated, "hardened path "+entry+` requires "`+entries[entry]+`"`)
		}
		if wanted := strings.Join(stated, ", "); got != wanted && (len(want) > 0 || got != none) {
			t.Errorf("%v: %q, want %q", share, got, wanted)
		}
	}
	if got := hardenedFor(nil, "files.example", "public"); got != none {
		t.Errorf("no policy: %q, want %q", got, none)
	}
}

// Each setting is stated as on or off by its property, one a release of
// Windows lacks is said to be lacking, and any other failure is an error.
func TestStateSMBClient(t *testing.T) {
	refused := errors.New("refused")
	stated, err := stateSMBClient(func(property string) (any, error) {
		switch property {
		case "RequireSecuritySignature":
			return false, nil
		case "EnableInsecureGuestLogons":
			return true, nil
		}
		return nil, ole.NewError(comUnknownName)
	})
	const want = "signing is not required (RequireSecuritySignature), " +
		"guest logons without authentication are allowed (EnableInsecureGuestLogons), " +
		"this Windows has no RequireEncryption setting"
	if err != nil || stated != want {
		t.Errorf("stated %q, %v, want %q", stated, err, want)
	}

	stated, err = stateSMBClient(func(property string) (any, error) {
		if property == "RequireEncryption" {
			return nil, nil
		}
		return property == "RequireSecuritySignature", nil
	})
	const hardened = "signing is required (RequireSecuritySignature), " +
		"guest logons without authentication are refused (EnableInsecureGuestLogons), " +
		"this Windows has no RequireEncryption setting"
	if err != nil || stated != hardened {
		t.Errorf("stated %q, %v, want %q", stated, err, hardened)
	}

	if stated, err = stateSMBClient(func(string) (any, error) { return nil, refused }); !errors.Is(err, refused) || stated != "" {
		t.Errorf("stated %q, %v, want %v", stated, err, refused)
	}
}

// This host's SMB client answers for each setting, and its hardened path
// policy reads, set or not.
func TestHostSMBClientAndHardenedPaths(t *testing.T) {
	stated, err := smbClient(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, setting := range smbSettings {
		if !strings.Contains(stated, setting.property) {
			t.Errorf("%q says nothing of %s", stated, setting.property)
		}
	}
	if _, err := hardenedPaths(); err != nil {
		t.Error(err)
	}
}

// linkUnprivileged is SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE from
// winbase.h, which lets an account without the privilege make a link where
// the host is set to allow it.
const linkUnprivileged = 0x2

// fileLink makes a symbolic link to a file at target, which it does not look
// for: os.Symlink asks whether the target is a directory, and a share's
// server is asked nothing here.
func fileLink(t *testing.T, target, link string) {
	t.Helper()
	to, err := windows.UTF16PtrFromString(target)
	if err != nil {
		t.Fatal(err)
	}
	at, err := windows.UTF16PtrFromString(link)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.CreateSymbolicLink(at, to, linkUnprivileged); err != nil {
		t.Skipf("no symbolic link can be made here: %v", err)
	}
}

// A configuration that includes a file on a share, or reads one through a
// link to a share, fails the rule on the network with the share as evidence.
// One that includes a path on another drive is an error, and one that stays
// on its volume passes.
func TestSSHDConfigurationOnANetworkShare(t *testing.T) {
	const share = "//192.0.2.9/share/x.conf"
	drive := unusedDrive(t)
	windowsHost := registry.OSContext{Platform: registry.PlatformWindows}
	platform := sshdPlatformFor(windowsHost)
	for name, tc := range map[string]struct {
		include, link string
		want          finding.Result
	}{
		"a share":              {include: share, want: finding.ResultFail},
		"a link to a share":    {include: "link.conf", link: filepath.FromSlash(share), want: finding.ResultFail},
		"a drive":              {include: "/" + drive + "/x.conf", want: finding.ResultError},
		"a file on its volume": {include: "here.conf", want: finding.ResultPass},
	} {
		dir := writeConfig(t, map[string]string{"sshd_config": "Include " + tc.include + "\n", "here.conf": "PermitRootLogin no\n"})
		if tc.link != "" {
			fileLink(t, tc.link, filepath.Join(dir, "link.conf"))
		}
		host := sshdHost{
			release: func(context.Context) (programRelease, error) { return programRelease{major: 9, minor: 5}, nil },
			accepts: func(context.Context, string) sshdVerdict { return sshdVerdict{} },
		}
		r := newReport(checkIdentity{osCtx: windowsHost})
		checkSSHDConfig(t.Context(), r, filepath.Join(dir, "sshd_config"), platform, host, Listeners{})
		got := conditions(r)[sshPathRules.network]
		if got.Result != tc.want {
			t.Errorf("%s: %s, want %s: %+v", name, got.Result, tc.want, got)
		}
		if tc.want != finding.ResultFail {
			continue
		}
		if len(got.Evidence) != 1 || got.Evidence[0].Subject != `\\192.0.2.9\share` {
			t.Errorf("%s: evidence %+v, want the share", name, got.Evidence)
		}
	}
}
