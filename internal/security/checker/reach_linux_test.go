//go:build linux

// internal/security/checker/reach_linux_test.go

package checker

import "testing"

// Every source of the account, group, and membership lines must be one
// getent lists in full, however the line is spaced, and a file that
// configures none of them is not judged enumerable.
func TestDatabasesEnumerable(t *testing.T) {
	for conf, want := range map[string]bool{
		"passwd: files systemd\ngroup: files\n":             true,
		"passwd:files\ngroup:files\n":                       true,
		"passwd: files ldap\ngroup: files\n":                false,
		"passwd:files ldap\ngroup: files\n":                 false,
		"passwd: files\ngroup: files\ninitgroups:winbind\n": false,
		"passwd: files [NOTFOUND=return]\ngroup: files\n":   true,
		"hosts: files dns\n":                                false,
		"":                                                  false,
	} {
		if got := databasesEnumerable([]byte(conf)); got != want {
			t.Errorf("databasesEnumerable(%q) = %t, want %t", conf, got, want)
		}
	}
}
