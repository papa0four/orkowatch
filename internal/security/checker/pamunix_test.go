//go:build linux || freebsd

// internal/security/checker/pamunix_test.go

package checker

import (
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// deniedFS refuses to open the files named, as a host does of a file this run
// lacks the privilege to read. The file is still there to be examined.
type deniedFS struct {
	fs.FS
	denied []string
}

func (d deniedFS) Stat(name string) (fs.FileInfo, error) { return fs.Stat(d.FS, name) }

func (d deniedFS) Open(name string) (fs.File, error) {
	if slices.Contains(d.denied, name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return d.FS.Open(name)
}

// wholeWord takes nullok for the word alone, so a test of the reader does not
// rest on how one platform's module matches it.
func wholeWord(arg string) bool { return arg == nullokOption }

// debianPAM is the layout of a Debian host, and debianPolicies its policies
// as Debian 12 ships the rules of pam_unix, with a service of its own rule.
var (
	debianPAM      = pamLayout{dirs: []string{"etc/pam.d", "usr/lib/pam.d"}, conf: "etc/pam.conf", atInclude: true}
	debianPolicies = map[string]string{
		"etc/pam.d/common-auth":     "auth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so\n",
		"etc/pam.d/common-password": "password [success=1 default=ignore] pam_unix.so obscure yescrypt\n",
		"etc/pam.d/login":           "@include common-auth\n@include common-password\n",
		"etc/pam.d/su":              "auth sufficient pam_rootok.so\n@include common-auth\n",
		"etc/pam.d/vlock":           "auth required pam_unix.so\npassword required pam_unix.so nullok\n",
	}
)

// linuxHost is Linux-PAM on a host with policies, each replacing or adding
// to a file of debianPolicies.
func linuxHost(policies map[string]string) fstest.MapFS {
	fsys := fstest.MapFS{}
	for _, files := range []map[string]string{debianPolicies, policies} {
		for name, policy := range files {
			if policy == absent {
				delete(fsys, name)
				continue
			}
			fsys[name] = &fstest.MapFile{Data: []byte(policy)}
		}
	}
	return fsys
}

// The auth rules that give pam_unix nullok are read with their control,
// arguments and services, and the password rules with theirs. nullok on a
// password rule admits no one, and an auth rule without it is not listed.
func TestReadPAMUnix(t *testing.T) {
	use := readPAMUnix(newLinuxPAM(linuxHost(nil), debianPAM), wholeWord)
	if !use.policies || len(use.unseen) != 0 {
		t.Errorf("policies %v, unseen %v", use.policies, use.unseen)
	}
	admitting := []pamWire{{
		subject: "auth pam_unix.so", line: "/etc/pam.d/common-auth:1", services: "common-auth, login, su",
		file: "etc/pam.d/common-auth", facility: pamAuth, control: "success=1 default=ignore", args: []string{"nullok"},
	}}
	if !reflect.DeepEqual(use.admitting, admitting) {
		t.Errorf("admitting %+v\nwant %+v", use.admitting, admitting)
	}
	var storing []string
	for _, rule := range use.storing {
		storing = append(storing, rule.line+" "+rule.written()+" ("+rule.services+")")
	}
	want := []string{
		"/etc/pam.d/common-password:1 [success=1 default=ignore] obscure yescrypt (common-password, login)",
		"/etc/pam.d/vlock:2 required nullok (vlock)",
	}
	if !slices.Equal(storing, want) {
		t.Errorf("storing %q\nwant %q", storing, want)
	}
	if got := use.emptyAdmitted(); got != "common-auth, login, su" {
		t.Errorf("services admitting an empty password %q", got)
	}
}

// What a host with no rule of nullok says of an empty password depends on
// why none was read: no policy at all, a file that could not be opened, or
// policies that give the option nowhere.
func TestEmptyAdmittedWithNoRule(t *testing.T) {
	without := map[string]string{"etc/pam.d/common-auth": "auth required pam_unix.so\n"}
	for _, tc := range []struct {
		name string
		fsys fs.FS
		want string
	}{
		{"no policy", fstest.MapFS{}, "none: no PAM policy is installed on this host"},
		{"the option nowhere", linuxHost(without), "none: no auth rule gives pam_unix.so nullok"},
		{
			"a file not opened", deniedFS{linuxHost(without), []string{"etc/pam.d/su"}},
			"not established: part of the PAM configuration could not be read: /etc/pam.d/su could not be read: open etc/pam.d/su: permission denied",
		},
	} {
		if got := readPAMUnix(newLinuxPAM(tc.fsys, debianPAM), wholeWord).emptyAdmitted(); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A rule of nullok is a finding with where it is, what it says, who reaches
// it and whether the family ships it. With none, the rule does not apply to
// a host with no policy, is an error where a file could not be opened, and
// is left to pass otherwise. A rule that was read is reported though another
// file could not be.
func TestApplyNullok(t *testing.T) {
	ships := nullokShips{registry.DistroDebian: {"etc/pam.d/common-auth"}, registry.DistroSUSE: {}}
	apply := func(fsys fs.FS, families ...registry.Distro) hostAccounts {
		var host hostAccounts
		host.applyNullok(readPAMUnix(newLinuxPAM(fsys, debianPAM), wholeWord), ships, families)
		return host
	}
	rule := []registry.FindingKey{platformRules.nullok}

	host := apply(linuxHost(map[string]string{"etc/pam.d/sshd": "auth required pam_unix.so try_first_pass nullok\n"}), registry.DistroDebian)
	want := []observation{
		{rule: platformRules.nullok, evidence: finding.Evidence{Kind: finding.KindPAMRule, Subject: "auth pam_unix.so", Facts: []finding.Fact{
			{Name: finding.FactLine, Value: "/etc/pam.d/common-auth:1"},
			{Name: finding.FactValue, Value: "[success=1 default=ignore] nullok"},
			{Name: finding.FactServices, Value: "common-auth, login, su"},
			{Name: finding.FactShipped, Value: "debian ships this file with nullok"},
		}}},
		{rule: platformRules.nullok, evidence: finding.Evidence{Kind: finding.KindPAMRule, Subject: "auth pam_unix.so", Facts: []finding.Fact{
			{Name: finding.FactLine, Value: "/etc/pam.d/sshd:1"},
			{Name: finding.FactValue, Value: "required try_first_pass nullok"},
			{Name: finding.FactServices, Value: "sshd"},
			{Name: finding.FactShipped, Value: "the base system of debian does not ship this file with nullok"},
		}}},
	}
	if !reflect.DeepEqual(host.hostwide, want) || len(host.unjudged) != 0 || host.emptyAdmitted != "common-auth, login, sshd, su" {
		t.Errorf("rules of nullok: %+v\nunjudged %+v, admitted %q", host.hostwide, host.unjudged, host.emptyAdmitted)
	}

	// A family that was read and ships none says so of every file, and a
	// family that was not read says nothing.
	for family, shipped := range map[registry.Distro]string{registry.DistroSUSE: "the base system of suse does not ship this file with nullok", registry.DistroArch: ""} {
		host = apply(linuxHost(nil), family)
		facts := host.hostwide[0].evidence.Facts
		if got := facts[len(facts)-1]; shipped != "" && got.Value != shipped || shipped == "" && got.Name == finding.FactShipped {
			t.Errorf("%s: last fact %+v, want shipped %q", family, got, shipped)
		}
	}

	without := map[string]string{"etc/pam.d/common-auth": "auth required pam_unix.so\n"}
	host = apply(linuxHost(without))
	if len(host.hostwide) != 0 || len(host.unjudged) != 0 {
		t.Errorf("no rule of nullok: %+v %+v", host.hostwide, host.unjudged)
	}

	host = apply(fstest.MapFS{})
	if want := []unjudged{{rules: rule, result: finding.ResultNotApplicable, reason: noPAMPolicy}}; len(host.hostwide) != 0 || !reflect.DeepEqual(host.unjudged, want) {
		t.Errorf("no policy: %+v %+v", host.hostwide, host.unjudged)
	}

	host = apply(deniedFS{linuxHost(without), []string{"etc/pam.d/su"}})
	if len(host.hostwide) != 0 || len(host.unjudged) != 1 || host.unjudged[0].result != finding.ResultError ||
		!strings.Contains(host.unjudged[0].reason, "/etc/pam.d/su could not be read") {
		t.Errorf("a file not opened and no rule read: %+v %+v", host.hostwide, host.unjudged)
	}

	host = apply(deniedFS{linuxHost(nil), []string{"etc/pam.d/su"}})
	if len(host.hostwide) != 1 || len(host.unjudged) != 0 {
		t.Errorf("a file not opened and a rule read: %+v %+v", host.hostwide, host.unjudged)
	}
}

// An account with an empty password states the services that admit it, and
// the rule on its shell does not.
func TestEmptyPasswordStatesItsServices(t *testing.T) {
	r := newReport(checkIdentity{osCtx: registry.DetectOS()})
	host := hostAccounts{
		accounts:      []userAccount{{username: "alice", uid: 1001, shell: "/bin/sh", password: passwordEmpty}},
		emptyAdmitted: "login, su",
	}
	analyzeUsers(host, r)

	facts := map[string][]finding.Fact{}
	for _, condition := range r.result.Conditions {
		if condition.Result == finding.ResultFail {
			facts[condition.Key] = condition.Evidence[0].Facts
		}
	}
	services := finding.Fact{Name: finding.FactServices, Value: "login, su"}
	if !slices.Contains(facts[string(ruleEmptyPassword)], services) {
		t.Errorf("the empty password rule states %+v, want %+v among it", facts[string(ruleEmptyPassword)], services)
	}
	if shell, tripped := facts[string(ruleNoPasswordShell)]; !tripped || slices.Contains(shell, services) {
		t.Errorf("the shell rule tripped %v and states %+v, want it tripped without the services", tripped, shell)
	}
}
