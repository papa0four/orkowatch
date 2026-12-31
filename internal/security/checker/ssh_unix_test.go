//go:build linux || freebsd

// internal/security/checker/ssh_unix_test.go

package checker

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// On a host with sshd, every rule of the SSH check rests on the package that
// installs it, naming the file its path leads to, or on the program where
// none does, whatever the rule concluded; on a host without it the rules
// rest on nothing.
func TestSSHRulesRestOnTheServer(t *testing.T) {
	osCtx := registry.DetectOS(t.Context())
	result := NewSSHChecker(osCtx, func(context.Context) Listeners { return Listeners{} }).Check(context.Background())
	if len(result.Conditions) == 0 {
		t.Fatal("no conditions")
	}
	program, err := hostcmd.Find("sshd")
	for _, condition := range result.Conditions {
		if err != nil {
			if condition.RestsOn != nil {
				t.Errorf("with no sshd, %s rests on %+v", condition.Key, condition.RestsOn)
			}
			continue
		}
		if len(condition.RestsOn) == 0 {
			t.Errorf("%s (%s) rests on nothing, want what installs %s", condition.Key, condition.Result, program)
		}
		for _, on := range condition.RestsOn {
			owned := on.Kind == finding.RestPackage && on.Name != "" && on.Manager != "" && on.File == fileOf(t, program)
			unowned := on.Kind == finding.RestProgram && on.Name == program
			if !owned && !unowned {
				t.Errorf("%s rests on %+v, want a package that installs %s or that program", condition.Key, on, program)
			}
		}
	}
	if err != nil {
		t.Skipf("this host has no sshd: %v", err)
	}
}

// An Include whose directory this account may not search leaves the
// configuration not read to the end: sshd, as root, reads what is there.
func TestIncludeFromADirectoryThatCannotBeSearched(t *testing.T) {
	dir := writeConfig(t, map[string]string{
		"sshd_config": "Include shut/*.conf\nPermitRootLogin no\n",
		"shut/a.conf": "PermitRootLogin yes\n",
	})
	shut := filepath.Join(dir, "shut")
	if err := os.Chmod(shut, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(shut, 0o700) }) //nolint:errcheck,gosec // the directory is removed with the test whether or not this succeeds
	if _, err := os.ReadDir(shut); err == nil {
		t.Skip("this account lists a directory with no permissions, as root does")
	}
	if _, err := parseIn(t, dir); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("error %v, want the directory that could not be searched", err)
	}
}

// sshPathsOf is what the rule on who controls sshd's files concludes of the
// configuration in dir on Linux.
func sshPathsOf(t *testing.T, dir string) finding.Condition {
	t.Helper()
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	r := &report{osCtx: linux, index: make(map[registry.FindingKey]int)}
	checkSSHDConfig(t.Context(), r, filepath.Join(dir, "sshd_config"), sshdPlatformFor(linux), noSSHD(), Listeners{View: loopbackSSHD()})
	at, concluded := r.index[ruleSSHPathControlled]
	if !concluded {
		t.Fatalf("%s was not concluded: %+v", ruleSSHPathControlled, r.result.Conditions)
	}
	return r.result.Conditions[at]
}

// A directory everyone can write that an included file is read from is
// reported with the file read through it, and not with the configuration
// that includes it, which is read through no part of it. The configuration
// and the included file, which everyone can write, are each reported for
// themselves, and a directory an Include is to match in is reported though
// it holds no file: whoever can write there can put one in it.
func TestSSHConfigPathControlled(t *testing.T) {
	dir := writeConfig(t, map[string]string{
		"sshd_config":      "Include open/*.conf\nInclude empty/*.conf\nPermitRootLogin no\nPasswordAuthentication no\n",
		"open/50-own.conf": "PasswordAuthentication no\n",
	})
	open, included, main := filepath.Join(dir, "open"), filepath.Join(dir, "open", "50-own.conf"), filepath.Join(dir, "sshd_config")
	empty := filepath.Join(dir, "empty")
	if err := os.Mkdir(empty, fs.ModePerm); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{open, included, main, empty} {
		if err := os.Chmod(path, fs.ModePerm); err != nil {
			t.Fatal(err)
		}
	}
	got := sshPathsOf(t, dir)
	if got.Result != finding.ResultFail {
		t.Fatalf("result %s (%s), want fail", got.Result, got.Reason)
	}
	held := map[string]finding.Evidence{}
	for _, e := range got.Evidence {
		held[e.Subject] = e
	}
	for path, want := range map[string]struct{ kind, source string }{
		open:     {"directory", open + ", " + included},
		included: {"file", included},
		main:     {"file", main},
		empty:    {"directory", empty},
	} {
		e, ok := held[path]
		if !ok || !strings.Contains(factValue(e, finding.FactAccess), controlEveryone) ||
			factValue(e, finding.FactSource) != want.source || factValue(e, finding.FactDescription) != want.kind {
			t.Errorf("%s is recorded as %+v, want a %s everyone can write that %s is read through", path, e, want.kind, want.source)
		}
	}
}

// A directory everyone can write is reported where sshd refuses what includes
// it and where reading stopped before the Include, as sshd was seen on Linux
// and FreeBSD to take the configuration again once the line was gone. The
// rules on what is set stay without a judgment.
func TestSSHConfigPathControlledWhereSSHDRefusesIt(t *testing.T) {
	refused := sshdHost{
		release: func(context.Context) (programRelease, error) { return programRelease{major: 10}, nil },
		accepts: func(context.Context, string) sshdVerdict { return sshdVerdict{refused: "line 1: said"} },
	}
	linux := registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroGeneric}}
	for name, tc := range map[string]struct {
		host sshdHost
		want finding.Result
	}{
		"refused by sshd":    {refused, finding.ResultUnknown},
		"reading it stopped": {noSSHD(), finding.ResultError},
	} {
		for _, mode := range []fs.FileMode{fs.ModePerm, 0o755} {
			dir := writeConfig(t, map[string]string{"sshd_config": "PermitRootLogin \"no\nInclude open/*.conf\n", "open/x.conf": ""})
			open := filepath.Join(dir, "open")
			if err := os.Chmod(open, mode); err != nil {
				t.Fatal(err)
			}
			r := newReport(checkIdentity{osCtx: linux})
			checkSSHDConfig(t.Context(), r, filepath.Join(dir, "sshd_config"), sshdPlatformFor(linux), tc.host, Listeners{View: loopbackSSHD()})
			got := conditions(r)
			if login := got[ruleSSHRootLogin]; login.Result != tc.want {
				t.Errorf("%s: %s is %s (%s), want %s", name, ruleSSHRootLogin, login.Result, login.Reason, tc.want)
			}
			rule := got[ruleSSHPathControlled]
			everyone := slices.ContainsFunc(rule.Evidence, func(e finding.Evidence) bool {
				return e.Subject == open && strings.Contains(factValue(e, finding.FactAccess), controlEveryone)
			})
			switch open := mode == fs.ModePerm; {
			case open && (rule.Result != finding.ResultFail || !everyone):
				t.Errorf("%s: a directory everyone can write is %s (%s) %+v", name, rule.Result, rule.Reason, rule.Evidence)
			case !open && (rule.Result == finding.ResultPass || everyone):
				t.Errorf("%s: a directory only its owner writes is %s %+v", name, rule.Result, rule.Evidence)
			case !open && os.Geteuid() == rootUID && rule.Result != tc.want:
				t.Errorf("%s: with nobody in control the rule is %s (%s), want %s", name, rule.Result, rule.Reason, tc.want)
			}
		}
	}
}

// A configuration that was not read to the end may include files that were
// not seen, so the rule does not pass on it, where one read in full does. It
// is run as root: the files any other account writes are its own, which the
// rule reports whatever was read.
func TestSSHConfigPathNotPassedOnAPartialRead(t *testing.T) {
	if os.Geteuid() != rootUID {
		t.Skip("the files of an account other than root are a finding of the rule")
	}
	whole := writeConfig(t, map[string]string{"sshd_config": "PermitRootLogin no\nPasswordAuthentication no\n"})
	if got := sshPathsOf(t, whole); got.Result != finding.ResultPass {
		t.Fatalf("the rule on a configuration read in full: %s (%s) %+v", got.Result, got.Reason, got.Evidence)
	}
	dir := writeConfig(t, map[string]string{"sshd_config": "PermitRootLogin no\nInclude\n"})
	if got := sshPathsOf(t, dir); got.Result == finding.ResultPass {
		t.Errorf("the rule passes on a configuration that was not read in full: %+v", got)
	}
}

// Two periods in an Include go up from where a link before them leads, as
// sshd was seen to read them on Linux and FreeBSD, whether the pattern is
// relative or absolute. The file their text alone names is not the one read,
// and neither is a file an Include names with a slash at its end.
func TestIncludeGoesUpFromWhereALinkLeads(t *testing.T) {
	dir := writeConfig(t, map[string]string{
		"far/x.conf":   "PermitRootLogin yes\n",
		"far/in/.keep": "",
		"x.conf":       "PermitRootLogin forced-commands-only\n",
	})
	if err := os.Symlink("far/in", filepath.Join(dir, "lnk")); err != nil {
		t.Fatal(err)
	}
	for include, want := range map[string]string{
		"lnk/../x.conf":         "yes",
		"lnk/../x.c*":           "yes",
		dir + "/lnk/../x.conf":  "yes",
		dir + "//far//x.conf":   "yes",
		dir + "/far/x.conf/":    "no",
		"far/in/../../x.conf":   "forced-commands-only",
		dir + "/absent/../x.c*": "no",
	} {
		if err := os.WriteFile(filepath.Join(dir, "sshd_config"), []byte("Include "+include+"\nPermitRootLogin no\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		config, err := parseIn(t, dir)
		if got := config.global[keywordRootLogin].value; err != nil || got != want {
			t.Errorf("Include %s: PermitRootLogin = %q, %v, want %q", include, got, err, want)
		}
	}
}
