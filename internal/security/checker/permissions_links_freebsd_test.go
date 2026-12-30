//go:build freebsd

// internal/security/checker/permissions_links_freebsd_test.go

package checker

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/papa0four/orkowatch/internal/security/finding"
)

// A line is read as sysctl(8) reads a file.
func TestSysctlConfAssignment(t *testing.T) {
	for line, want := range map[string][2]string{
		"security.bsd.hardlink_check_uid=1":          {"security.bsd.hardlink_check_uid", "1"},
		" security.bsd.hardlink_check_uid = 1 # why": {"security.bsd.hardlink_check_uid", "1"},
		"security.bsd.hardlink_check_uid: 0":         {"security.bsd.hardlink_check_uid", "0"},
		`security.bsd.hardlink_check_gid="1"`:        {"security.bsd.hardlink_check_gid", "1"},
		"#security.bsd.hardlink_check_uid=1":         {},
		"security.bsd.hardlink_check_uid":            {},
		"=1":                                         {},
		"":                                           {},
	} {
		key, value, ok := sysctlConfAssignment(line)
		if wantOK := want != [2]string{}; ok != wantOK || ok && [2]string{key, value} != want {
			t.Errorf("%q: %q = %q, %t; want %q", line, key, value, ok, want)
		}
	}
}

// The check of the owner decides the rule: the check of the group alone
// leaves an account in a file's group able to link to it.
func TestHardLinkChecksConclude(t *testing.T) {
	const on = 1
	files := readSysctlFiles(fstest.MapFS{
		"etc/sysctl.conf":       {Data: []byte("security.bsd.hardlink_check_uid=1 # set\nsecurity.bsd.*=0\n")},
		"etc/sysctl.conf.local": {Data: []byte("security.bsd.hardlink_check_uid: 0\nsecurity.bsd.hardlink_check_gid=\"1\"\n")},
	}, freebsdSysctlPlaces, hardlinkCheckUID, hardlinkCheckGID)
	wantLines := []string{
		"security.bsd.hardlink_check_uid off 0 ",
		"security.bsd.hardlink_check_uid  1 /etc/sysctl.conf:1",
		"security.bsd.hardlink_check_uid  0 /etc/sysctl.conf.local:1",
		"security.bsd.hardlink_check_gid on 1 ",
		"security.bsd.hardlink_check_gid  1 /etc/sysctl.conf.local:2",
	}
	for name, tc := range map[string]struct {
		checks hardLinkChecks
		want   finding.Result
	}{
		"as installed":    {hardLinkChecks{}, finding.ResultFail},
		"the owner":       {hardLinkChecks{uid: on}, finding.ResultPass},
		"the group alone": {hardLinkChecks{gid: on}, finding.ResultFail},
		"both":            {hardLinkChecks{uid: on, gid: on}, finding.ResultPass},
		"another number":  {hardLinkChecks{uid: 7}, finding.ResultPass},
	} {
		r := newReport(checkIdentity{osCtx: hostContext})
		tc.checks.conclude(files, r)
		got := r.finish(t.Context()).Conditions
		if len(got) != 1 || got[0].Key != string(ruleHardLinks) || got[0].Result != tc.want {
			t.Errorf("%s: %+v, want %s", name, got, tc.want)
			continue
		}
		var said []string
		for _, e := range got[0].Evidence {
			said = append(said, strings.Join([]string{e.Subject, factValue(e, finding.FactState), factValue(e, finding.FactValue), factValue(e, finding.FactLine)}, " "))
		}
		if name == "the group alone" && !slices.Equal(said, wantLines) {
			t.Errorf("%s: evidence\n got %q\nwant %q", name, said, wantLines)
		}
		if name == "another number" && !slices.Contains(said, "security.bsd.hardlink_check_uid on 7 ") {
			t.Errorf("%s: evidence %q, want the owner's check on at 7", name, said)
		}
	}
}

// FreeBSD adds the one rule to those every Unix check judges.
func TestPlatformPermissionRules(t *testing.T) {
	if got := platformPermissionRules(hostContext); len(got) != 1 || got[0] != ruleHardLinks {
		t.Errorf("%v, want %s alone", got, ruleHardLinks)
	}
}
