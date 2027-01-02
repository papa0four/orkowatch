//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/users_unix_test.go

package checker

import (
	"io/fs"
	"maps"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/papa0four/orkowatch/internal/fspath"
)

// shellFile is a program of mode 0755, and shellLink a link to target.
const shellMode = 0o755

func shellLink(target string) *fstest.MapFile {
	return &fstest.MapFile{Data: []byte(target), Mode: fs.ModeSymlink | shellMode}
}

// followIn walks a path of the host in fsys, which stands for its root, and
// counts the walks in walked.
func followIn(fsys fstest.MapFS, walked *int) func(string) (fspath.Trail, error) {
	return func(name string) (fspath.Trail, error) {
		*walked++
		trail, err := fspath.Follow(fsys, fspath.FromRoot(name))
		return trail.OnHost("/"), err
	}
}

// shippedShells judges accounts on a host where each shell named is a
// program at the path that names it.
func shippedShells(accounts []userAccount) shellVerdicts {
	fsys := fstest.MapFS{}
	for _, account := range accounts {
		if filepath.IsAbs(account.shell) {
			fsys[fspath.FromRoot(account.shell)] = &fstest.MapFile{Mode: shellMode}
		}
	}
	return judgeShells(accounts, followIn(fsys, new(int)))
}

// shellHost is a host that ships the refusing programs as Debian, Alpine,
// AlmaLinux, and Ubuntu 26.04 do between them, with links another account
// could be given as a shell.
var shellHost = fstest.MapFS{
	"bin":                                 shellLink("usr/bin"),
	"sbin":                                shellLink("usr/sbin"),
	"usr/sbin/nologin":                    {Mode: shellMode},
	"usr/bin/false":                       shellLink("../lib/cargo/bin/coreutils/false"),
	"usr/lib/cargo/bin/coreutils/false":   {Mode: shellMode},
	"usr/bin/dash":                        {Mode: shellMode},
	"usr/bin/sh":                          shellLink("dash"),
	"usr/bin/busybox":                     {Mode: shellMode},
	"usr/bin/sync":                        shellLink("/bin/busybox"),
	"usr/bin/ash":                         shellLink("/bin/busybox"),
	"usr/bin/systemctl":                   {Mode: shellMode},
	"usr/sbin/halt":                       shellLink("../bin/systemctl"),
	"usr/sbin/shutdown":                   shellLink("/nowhere"),
	"usr/local/sbin/nologin":              {Mode: shellMode},
	"usr/local/bin/busybox":               {Mode: shellMode},
	"opt/l/x":                             shellLink("/sbin/nologin"),
	"opt/l/nologin":                       shellLink("/bin/dash"),
	"opt/l/false":                         shellLink("/bin/busybox"),
	"opt/l/halt":                          shellLink("/usr/local/bin/busybox"),
	"opt/l/applet":                        shellLink("/bin/busybox"),
	"opt/l/loop":                          shellLink("loop"),
	"opt/l/dir/nologin":                   {Mode: fs.ModeDir | shellMode},
	"opt/l/dir/nologin/keep":              {Mode: shellMode},
	"usr/sbin/false/keep":                 {Mode: shellMode},
	"usr/lib/cargo/bin/coreutils/nologin": shellLink("/bin/dash"),
}

// A shell is judged by the file its path leads to and by its last element:
// a refusing program refuses under any name, a program of many names as it
// is named, a path that leads nowhere gives no session, and any other file
// gives one, with where a refusing name leads stated.
func TestShellGivesSession(t *testing.T) {
	cases := map[string]shellVerdict{
		"/sbin/nologin":                        {refuses: "nologin"},
		"/usr/sbin/nologin":                    {refuses: "nologin"},
		"/usr/sbin//nologin":                   {refuses: "nologin"},
		"/opt/l/x":                             {refuses: "nologin"},
		"/bin/false":                           {refuses: "false"},
		"/bin/sync":                            {refuses: "sync"},
		"/sbin/halt":                           {refuses: "halt"},
		"/opt/l/false":                         {refuses: "false"},
		"/sbin/shutdown":                       {refuses: "shutdown", dead: true},
		"/opt/l/loop":                          {dead: true},
		"/nonexistent/sh":                      {dead: true},
		"":                                     {},
		"nologin":                              {},
		"/bin/sh":                              {},
		"/bin/ash":                             {},
		"/opt/l/applet":                        {},
		"/usr/local/sbin/nologin":              {},
		"/sbin/../tmp/nologin":                 {refuses: "nologin", dead: true},
		"/opt/l/nologin":                       {leads: "/usr/bin/dash"},
		"/opt/l/halt":                          {leads: "/usr/local/bin/busybox"},
		"/opt/l/dir/nologin":                   {},
		"/usr/sbin/false":                      {},
		"/usr/lib/cargo/bin/coreutils/nologin": {leads: "/usr/bin/dash"},
		"/usr/sbin/nologin/../../bin/sh":       {leads: "not determined: not a directory"},
	}
	var accounts []userAccount
	for shell := range cases {
		accounts = append(accounts, userAccount{shell: shell})
	}
	got := judgeShells(accounts, followIn(shellHost, new(int)))
	for shell, want := range cases {
		if got[shell] != want {
			t.Errorf("%q is judged %+v, want %+v", shell, got[shell], want)
		}
		if session := want.refuses == "" && !want.dead; got[shell].session() != session {
			t.Errorf("%q gives a session: %t, want %t", shell, got[shell].session(), session)
		}
	}
}

// A program at the path that names it is judged as the path reads: a
// refusing program in a system directory refuses, and any other gives a
// session.
func TestShellsAsShipped(t *testing.T) {
	got := shippedShells([]userAccount{{shell: "/usr/sbin/nologin"}, {shell: "/bin/sh"}, {shell: "/usr/local/sbin/nologin"}})
	want := shellVerdicts{"/usr/sbin/nologin": {refuses: nologinShell}, "/bin/sh": {}, "/usr/local/sbin/nologin": {}}
	if !maps.Equal(got, want) {
		t.Errorf("the shells are judged %+v, want %+v", got, want)
	}
}

// Many accounts name few shells, and each distinct path is walked once.
func TestEachShellIsWalkedOnce(t *testing.T) {
	const accountsPerShell = 500
	shells := []string{"/usr/sbin/nologin", "/bin/sh", "/bin/false", "/nonexistent/sh", ""}
	var accounts []userAccount
	for range accountsPerShell {
		for _, shell := range shells {
			accounts = append(accounts, userAccount{shell: shell})
		}
	}
	var walked int
	verdicts := judgeShells(accounts, followIn(shellHost, &walked))
	// The empty field is not a path and is not walked.
	if want := len(shells) - 1; walked != want || len(verdicts) != len(shells) {
		t.Errorf("%d accounts took %d walks for %d verdicts, want %d walks for %d", len(accounts), walked, len(verdicts), want, len(shells))
	}
}

// A name that reads as hidden, as a machine's, or as a test or temporary
// account is one to look at, wherever in the name the word stands.
func TestSuspiciousNames(t *testing.T) {
	cases := map[string]bool{
		".hidden": true, "host$": true, "test": true, "loadtest": true, "tmp1": true, "temp_admin": true,
		"root": false, "www": false, "a.b": false,
	}
	for name, want := range cases {
		if got := isSuspiciousUser(userAccount{username: name}); got != want {
			t.Errorf("%q is suspicious: %t, want %t", name, got, want)
		}
	}
}
