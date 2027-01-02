//go:build windows

// internal/security/checker/shares_network_windows_test.go

package checker

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-ole/go-ole"
	"golang.org/x/sys/windows"

	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
	"github.com/papa0four/orkowatch/internal/winfolder"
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
	thisHost := func(server string) bool { return server == "localhost" }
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
			judge: shareJudge{settings(nil), policy(nil), thisHost},
			placed: []placedPath{
				{`\\192.0.2.9\share\a.conf`, `\\192.0.2.9\share\a.conf`},
				{`\\192.0.2.9\SHARE\b.conf`, `C:\ProgramData\ssh\link.conf`},
			},
			subject:   `\\192.0.2.9\share`,
			protected: client + `; hardened path \\192.0.2.9\share requires "RequireIntegrity=1"`,
			reads:     `\\192.0.2.9\share\a.conf, C:\ProgramData\ssh\link.conf`,
		},
		"a drive letter": {
			judge:  shareJudge{settings(nil), policy(nil), thisHost},
			placed: []placedPath{{`Z:\x.conf`, `Z:\x.conf`}},
			unread: `whether another machine serves it could not be determined: Z:\x.conf (the filesystem at Z:\ is ` + volumeUnknown + `)`,
		},
		"a share of this host that was not resolved": {
			judge:  shareJudge{settings(nil), policy(nil), thisHost},
			placed: []placedPath{{`\\localhost\share\a.conf`, `\\localhost\share\a.conf`}},
			unread: `whether another machine serves it could not be determined: \\localhost\share\a.conf (the filesystem at \\localhost\share is ` + shareUnresolved + `)`,
		},
		"the volume that was walked": {
			judge:  shareJudge{settings(unread), policy(unread), thisHost},
			placed: []placedPath{{stopped, stopped}},
		},
		"settings that could not be read": {
			judge:     shareJudge{settings(unread), policy(unread), thisHost},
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

// A path that names a share of this host is the path under the directory the
// share exports, with nothing of it reduced. It stays as it is where the
// server is not this host, the share is not listed or exports no directory,
// the listing is refused, the share is in a DFS tree, its flags cannot be
// read, or the path holds two periods.
func TestOwnSharesLocal(t *testing.T) {
	refused := errors.New("refused")
	shares := func(err error) ownShares {
		return ownShares{
			own: func(server string) bool { return strings.EqualFold(server, "localhost") },
			dirs: func() (map[string]string, error) {
				return map[string]string{"conf": `C:\exported\conf`, "c$": `C:\`, "ipc$": "", "tree": `C:\tree`, "unread": `C:\unread`}, err
			},
			flags: func(name string) (uint32, error) {
				switch strings.ToLower(name) {
				case "tree":
					return shareInDFS, nil
				case "unread":
					return 0, refused
				}
				return 0, nil
			},
		}
	}
	for path, want := range map[string]string{
		`\\localhost\conf\a.conf`:            `C:\exported\conf\a.conf`,
		`//LOCALHOST/CONF/d/*.conf`:          `C:\exported\conf\d\*.conf`,
		`\\?\UNC\localhost\conf\a.conf`:      `C:\exported\conf\a.conf`,
		`\\localhost\conf`:                   `C:\exported\conf`,
		`\\localhost\C$\ProgramData\ssh\x`:   `C:\ProgramData\ssh\x`,
		`\\localhost\conf\.\a.conf`:          `C:\exported\conf\.\a.conf`,
		`\\192.0.2.9\conf\a.conf`:            `\\192.0.2.9\conf\a.conf`,
		`\\localhost\absent\a.conf`:          `\\localhost\absent\a.conf`,
		`\\localhost\IPC$\a.conf`:            `\\localhost\IPC$\a.conf`,
		`\\localhost\tree\a.conf`:            `\\localhost\tree\a.conf`,
		`\\localhost\unread\a.conf`:          `\\localhost\unread\a.conf`,
		`\\localhost\conf\..\a.conf`:         `\\localhost\conf\..\a.conf`,
		`\\localhost\conf\d\..\..\..\a.conf`: `\\localhost\conf\d\..\..\..\a.conf`,
		`C:\ProgramData\ssh\sshd_config`:     `C:\ProgramData\ssh\sshd_config`,
		`conf.d\a.conf`:                      `conf.d\a.conf`,
	} {
		if got := shares(nil).local(path); got != want {
			t.Errorf("local(%q) = %q, want %q", path, got, want)
		}
	}
	const share = `\\localhost\conf\a.conf`
	if got := shares(refused).local(share); got != share {
		t.Errorf("with the listing refused local(%q) = %q, want it as it is", share, got)
	}
}

// The host's own names are the loopback names, its computer name, and its
// addresses, in any case, and no other name.
func TestHostNames(t *testing.T) {
	own := hostNames()
	computer, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"localhost", "LocalHost", "127.0.0.1", "--1.ipv6-literal.net", strings.ToUpper(computer), strings.ToLower(computer)} {
		if !own(name) {
			t.Errorf("%q is not taken for this host", name)
		}
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		if network, ok := address.(*net.IPNet); ok && network.IP.To4() != nil && !own(network.IP.String()) {
			t.Errorf("an address of this host is not taken for it")
		}
	}
	for _, name := range []string{"", "192.0.2.9", "127.0.0.2", "localhost.", computer + ".", "files.example"} {
		if own(name) {
			t.Errorf("%q is taken for this host", name)
		}
	}
}

// The flags of a share this host exports are read, and those of one it does
// not are an error.
func TestShareFlags(t *testing.T) {
	shares, err := sharesWithoutPaths()
	if err != nil || len(shares) == 0 {
		t.Skipf("this host lists no share: %v", err)
	}
	if _, err := shareFlags(shares[0].name); err != nil {
		t.Errorf("the flags of %s: %v", shares[0].name, err)
	}
	if flags, err := shareFlags("ow-no-such-share"); err == nil {
		t.Errorf("the flags of a share that is not there: %#x, want an error", flags)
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

// A configuration that includes a file through a share of this host, by an
// Include or by a link, is read as the file it is: its settings are judged,
// sshd is asked, and the rule on the network passes.
func TestSSHDConfigurationOnAShareOfThisHost(t *testing.T) {
	windowsHost := registry.OSContext{Platform: registry.PlatformWindows}
	platform := sshdPlatformFor(windowsHost)
	for _, by := range []string{"an Include", "a link"} {
		dir := writeConfig(t, map[string]string{"inc.conf": "PermitRootLogin yes\n"})
		volume := filepath.VolumeName(dir)
		through := `\\localhost\` + strings.TrimSuffix(volume, ":") + "$" + dir[len(volume):] + `\inc.conf`
		if hostLeads(t.Context())(through) == through {
			t.Skipf("%s is not read as a path of this host here, which takes the share of the volume and a run Windows gives its directory to", through)
		}
		include := filepath.ToSlash(through)
		if by == "a link" {
			fileLink(t, through, filepath.Join(dir, "link.conf"))
			include = "link.conf"
		}
		if err := os.WriteFile(filepath.Join(dir, "sshd_config"), []byte("Include "+include+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var asked int
		host := sshdHost{
			release: func(context.Context) (programRelease, error) { return programRelease{major: 9, minor: 5}, nil },
			accepts: func(context.Context, string) sshdVerdict { asked++; return sshdVerdict{} },
		}
		r := newReport(checkIdentity{osCtx: windowsHost})
		checkSSHDConfig(t.Context(), r, filepath.Join(dir, "sshd_config"), platform, host, Listeners{})
		got := conditions(r)
		if network, login := got[sshPathRules.network], got[ruleSSHRootLogin]; network.Result != finding.ResultPass || login.Result != finding.ResultFail || asked != 1 {
			t.Errorf("by %s: the rule on the network %s (%s), root login %s (%s), sshd asked %d times; want pass, fail, and once",
				by, network.Result, network.Reason, login.Result, login.Reason, asked)
		}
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

// A path on a drive letter is the path on the share the letter is mapped to
// where sshd's service runs as the system account and the letter's device in
// the global namespace is an SMB share's. It stays as written under another
// account, where the account or the device cannot be read, where the service
// has no such letter, and where the device is a disk's or of a form not seen.
func TestSessionLettersShare(t *testing.T) {
	refused := errors.New("refused")
	devices := map[string]string{
		"Y:": `\Device\LanmanRedirector\;Y:00000000000003e7\192.0.2.9\share`,
		"X:": `\Device\LanmanRedirector\;X:00000000000003e7\192.0.2.9\share\deep`,
		"D:": `\Device\HarddiskVolume4`,
		"W:": `\Device\WebDavRedirector\;W:00000000000003e7\192.0.2.9\share`,
		"V:": `\Device\LanmanRedirector\;Y:00000000000003e7\192.0.2.9\share`,
		"U:": `\Device\LanmanRedirector\;U:session\192.0.2.9\share`,
		"T:": `\Device\LanmanRedirector\;T:\192.0.2.9\share`,
		"S:": `\Device\LanmanRedirector\;S:00000000000003e7\192.0.2.9`,
		"R:": `\Device\LanmanRedirector\;R:00000000000003e7`,
		"P:": `P:00000000000003e7\192.0.2.9\share`,
	}
	letters := func(account string, err error) sessionLetters {
		return sessionLetters{
			account: func() (string, error) { return account, err },
			global: func(letter string) (string, error) {
				if len(letter) != len("C:") {
					t.Errorf("the device of %q was asked for, which is no drive letter", letter)
				}
				if device, mapped := devices[strings.ToUpper(letter)]; mapped {
					return device, nil
				}
				return "", windows.ERROR_FILE_NOT_FOUND
			},
		}
	}
	system := letters("localSystem", nil)
	for path, want := range map[string]string{
		`Y:\inc.conf`:        `\\192.0.2.9\share\inc.conf`,
		`y:/d/*.conf`:        `\\192.0.2.9\share\d\*.conf`,
		`X:\inc.conf`:        `\\192.0.2.9\share\deep\inc.conf`,
		`Y:inc.conf`:         `Y:inc.conf`,
		`\\?\Y:\inc.conf`:    `\\?\Y:\inc.conf`,
		`D:\inc.conf`:        `D:\inc.conf`,
		`W:\inc.conf`:        `W:\inc.conf`,
		`V:\inc.conf`:        `V:\inc.conf`,
		`U:\inc.conf`:        `U:\inc.conf`,
		`T:\inc.conf`:        `T:\inc.conf`,
		`S:\inc.conf`:        `S:\inc.conf`,
		`R:\inc.conf`:        `R:\inc.conf`,
		`P:\inc.conf`:        `P:\inc.conf`,
		`Q:\inc.conf`:        `Q:\inc.conf`,
		`\\192.0.2.9\s\a`:    `\\192.0.2.9\s\a`,
		`C:\ProgramData\ssh`: `C:\ProgramData\ssh`,
	} {
		if got := system.share(path); got != want {
			t.Errorf("%s: %s, want %s", path, got, want)
		}
	}
	for name, other := range map[string]sessionLetters{
		"another account":            letters(`NT AUTHORITY\LocalService`, nil),
		"no service":                 letters("", nil),
		"an account that is refused": letters("LocalSystem", refused),
	} {
		if got := other.share(`Y:\inc.conf`); got != `Y:\inc.conf` {
			t.Errorf("%s: %s, want the path as written", name, got)
		}
	}
}

// The system drive names a device in the global namespace that is no SMB
// share's, and a letter no drive has names none.
func TestGlobalDevice(t *testing.T) {
	system, err := winfolder.System.Path()
	if err != nil {
		t.Fatal(err)
	}
	device, err := globalDevice(filepath.VolumeName(system))
	if err != nil || !strings.HasPrefix(device, `\Device\`) || strings.HasPrefix(device, redirectorDevice) {
		t.Errorf("the system drive: %q, %v", device, err)
	}
	if device, err := globalDevice(unusedDrive(t)); !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || device != "" {
		t.Errorf("a letter no drive has: %q, %v", device, err)
	}
}

// An Include on a letter the service has mapped to a share is placed on the
// share, and named as the configuration wrote it.
func TestIncludeOnAMappedLetterIsPlacedAsWritten(t *testing.T) {
	dir := writeConfig(t, map[string]string{"sshd_config": ""})
	p, _, err := openSSHDConfig(t.Context(), filepath.Join(dir, "sshd_config"), dir)
	if err != nil {
		t.Fatal(err)
	}
	p.leads = sessionLetters{
		account: func() (string, error) { return systemAccount, nil },
		global: func(string) (string, error) {
			return `\Device\LanmanRedirector\;Y:00000000000003e7\192.0.2.9\share`, nil
		},
	}.share
	if _, err := p.within("/Y:/inc.conf"); err == nil {
		t.Error("an Include on a share was taken to be on the configuration's volume")
	}
	if got, want := p.leaves(), []placedPath{{path: `\\192.0.2.9\share\inc.conf`, reading: `Y:\inc.conf`}}; !slices.Equal(got, want) {
		t.Errorf("leaves %+v, want %+v", got, want)
	}
}

// sshd is not asked of a configuration the service reads by a drive letter
// of its own, since the audit's logon session has another letter or none
// there, even where the letter leads back onto the configuration's volume.
func TestSSHDIsNotAskedOfALetterOfTheService(t *testing.T) {
	dir := writeConfig(t, map[string]string{"sshd_config": "", "inc.conf": ""})
	drive := unusedDrive(t)
	host := sshdHost{accepts: func(context.Context, string) sshdVerdict {
		t.Error("sshd was asked")
		return sshdVerdict{}
	}}
	p, _, err := openSSHDConfig(t.Context(), filepath.Join(dir, "sshd_config"), dir)
	if err != nil {
		t.Fatal(err)
	}
	p.leads = p.sessionLeads(func(path string) string {
		if rest, on := strings.CutPrefix(path, drive); on {
			return dir + rest
		}
		return path
	}, func(path string) string { return path })
	if _, err := p.within("/" + drive + "/inc.conf"); err != nil {
		t.Fatalf("an Include that leads onto the volume: %v", err)
	}
	if verdict := p.accepted(t.Context(), host, filepath.Join(dir, "sshd_config")); !strings.Contains(verdict.undetermined, drive+`\inc.conf`) {
		t.Errorf("verdict %+v, want sshd not asked for the letter", verdict)
	}
}
