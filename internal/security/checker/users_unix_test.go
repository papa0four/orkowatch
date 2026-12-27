//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/users_unix_test.go

package checker

import "testing"

// A shell refuses a session only where it is one of the refusing programs in
// a system directory, as each supported system ships them. A program of the
// same name anywhere else, or a path that only ends like one, gives a session
// as far as can be told.
func TestShellGivesSession(t *testing.T) {
	cases := map[string]struct {
		session, nologin bool
	}{
		"/sbin/nologin":                  {nologin: true},
		"/usr/sbin/nologin":              {nologin: true},
		"/usr/bin/nologin":               {nologin: true},
		"/usr/sbin//nologin":             {nologin: true},
		"/bin/false":                     {},
		"/usr/bin/false":                 {},
		"/bin/sync":                      {},
		"/sbin/halt":                     {},
		"/usr/bin/halt":                  {},
		"/sbin/shutdown":                 {},
		"":                               {session: true},
		"/bin/sh":                        {session: true},
		"/usr/bin/git-shell":             {session: true},
		"/usr/local/sbin/nologin":        {session: true},
		"/opt/x/bin/false":               {session: true},
		"/home/a/nologin":                {session: true},
		"/usr/bin/xnologin":              {session: true},
		"/sbin/../tmp/nologin":           {session: true},
		"nologin":                        {session: true},
		"/usr/sbin/nologin/../../bin/sh": {session: true},
	}
	for shell, want := range cases {
		if got := isInteractiveShell(shell); got != want.session {
			t.Errorf("%q gives a session: %t, want %t", shell, got, want.session)
		}
		if got := shellIs(shell, nologinShell); got != want.nologin {
			t.Errorf("%q is nologin: %t, want %t", shell, got, want.nologin)
		}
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
