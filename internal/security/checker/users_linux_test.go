//go:build linux

// internal/security/checker/users_linux_test.go

package checker

import (
	"context"
	"reflect"
	"testing"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// hostContext is the platform the tests shared with FreeBSD judge accounts
// on: the rules a platform's reader names are the ones that platform defines.
var hostContext = registry.OSContext{Platform: registry.PlatformLinux, Families: []registry.Distro{registry.DistroDebian, registry.DistroGeneric}}

// The password of an account is the one pam_unix takes: that of /etc/passwd,
// unless its field says to look in the credential store. A hash there is one
// every account can read, and one that is locked still is.
func TestTakePasswdField(t *testing.T) {
	for field, want := range map[string]userAccount{
		"x":             {password: passwordLocked},
		"##alice":       {password: passwordLocked},
		"##bob":         {password: passwordSet, passwordIn: account.PasswdFile, hashExposed: true},
		"":              {password: passwordEmpty, passwordIn: account.PasswdFile},
		"*":             {password: passwordLocked, passwordIn: account.PasswdFile},
		"!":             {password: passwordLocked, passwordIn: account.PasswdFile},
		"!!":            {password: passwordLocked, passwordIn: account.PasswdFile},
		"!*":            {password: passwordLocked, passwordIn: account.PasswdFile},
		"$6$salt$hash":  {password: passwordSet, passwordIn: account.PasswdFile, hashExposed: true},
		"!$6$salt$hash": {password: passwordLocked, passwordIn: account.PasswdFile, hashExposed: true},
		"ab0123456789.": {password: passwordSet, passwordIn: account.PasswdFile, hashExposed: true},
	} {
		got := userAccount{username: "alice", password: passwordLocked}
		got.takePasswdField(field)
		if want.username = "alice"; !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %+v, want %+v", field, got, want)
		}
	}
}

// A hash or an empty field in /etc/passwd is reported, though the credential
// store could not be read, and names the file an empty one is in.
func TestPasswordsInPasswd(t *testing.T) {
	hashed, blank := userAccount{username: "hashed", uid: 1001, shell: "/bin/sh"}, userAccount{username: "blank", uid: 1002, shell: "/bin/sh"}
	hashed.takePasswdField("$6$salt$hash")
	blank.takePasswdField("")
	r := newReport(checkIdentity{osCtx: hostContext})
	accounts := []userAccount{hashed, blank}
	analyzeUsers(hostAccounts{accounts: accounts, credentialsUnread: "not read"}, shippedShells(accounts), r)
	result := r.finish(context.Background())

	want := map[registry.FindingKey]string{
		ruleHashExposed:                  "hashed ",
		platformRules.emptyPassword:      "blank " + account.PasswdFile,
		platformRules.emptyPasswordShell: "blank " + account.PasswdFile,
	}
	for _, c := range result.Conditions {
		subject, expected := want[registry.FindingKey(c.Key)]
		if !expected {
			continue
		}
		delete(want, registry.FindingKey(c.Key))
		if c.Result != finding.ResultFail || len(c.Evidence) != 1 || c.Evidence[0].Subject+" "+factValue(c.Evidence[0], finding.FactSource) != subject {
			t.Errorf("%s: %s on %+v, want it to fail on %q", c.Key, c.Result, c.Evidence, subject)
		}
	}
	if len(want) > 0 {
		t.Errorf("not concluded: %v", want)
	}
}

// The range of regular accounts is the one login.defs sets, key by key, and
// the documented default for a key it does not set or sets to something that
// is not an identifier. A file that could not be read is no content, which
// leaves both defaults.
func TestRegularUIDRange(t *testing.T) {
	for name, tc := range map[string]struct {
		conf string
		want uidRange
	}{
		"no content":   {"", uidRange{min: defaultUIDMin, max: defaultUIDMax}},
		"both set":     {"# comment\nUID_MIN\t\t 500\nUID_MAX 29999\nGID_MIN 100\n", uidRange{min: 500, max: 29999}},
		"one set":      {"UID_MIN 2000\n", uidRange{min: 2000, max: defaultUIDMax}},
		"not a number": {"UID_MIN many\nUID_MAX -1\n", uidRange{min: defaultUIDMin, max: defaultUIDMax}},
		"key alone":    {"UID_MIN\n", uidRange{min: defaultUIDMin, max: defaultUIDMax}},
	} {
		if got := regularUIDRange([]byte(tc.conf)); got != tc.want {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
}
