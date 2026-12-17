// internal/security/audit/view_test.go

package audit

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/papa0four/orkowatch/internal/security/finding"
)

// A report states what the audit found. It has no key saying whether CVE
// data was asked for, since nothing asks.
func TestViewCarriesNoEnrichmentKey(t *testing.T) {
	view := (&Result{}).View("")

	asJSON, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	asYAML, err := yaml.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	for format, data := range map[string][]byte{"json": asJSON, "yaml": asYAML} {
		if strings.Contains(string(data), "enrich") {
			t.Errorf("%s names enrichment:\n%s", format, data)
		}
	}
}

// A condition's view carries what its rule rests on as rests_on, for a rule
// that held as for one that did not, and no key for a rule that states
// nothing.
func TestConditionViewCarriesRestsOn(t *testing.T) {
	on := []finding.RestsOn{
		{Kind: finding.RestPackage, Name: "ufw", Manager: "dpkg", File: "/usr/sbin/ufw"},
		{Kind: finding.RestComponent, Name: "netfilter", Title: "The Linux kernel's packet filter"},
	}
	const want = `"rests_on":[{"kind":"package","name":"ufw","manager":"dpkg","file":"/usr/sbin/ufw"},{"kind":"component","name":"netfilter","title":"The Linux kernel's packet filter"}]`
	for _, result := range []finding.Result{finding.ResultPass, finding.ResultFail, finding.ResultError} {
		view, shown := conditionView(finding.Condition{Key: "firewall.ufw_inactive", Result: result, RestsOn: on}, "", nil)
		encoded, err := json.Marshal(view)
		if err != nil || !shown || !strings.Contains(string(encoded), want) {
			t.Errorf("%s: %s (shown %t, %v) lacks %s", result, encoded, shown, err, want)
		}
	}
	view, _ := conditionView(finding.Condition{Key: "users.empty_password_hash", Result: finding.ResultPass}, "", nil)
	if encoded, err := json.Marshal(view); err != nil || strings.Contains(string(encoded), "rests_on") {
		t.Errorf("a rule that states nothing has the key: %s (%v)", encoded, err)
	}
}

// A rest on a file inside a snap carries the package inside the snap under
// inside, in JSON and YAML, with why it is not known where it is not, and no
// such key where no match named it.
func TestRestCarriesThePackageInsideASnap(t *testing.T) {
	on := finding.RestsOn{Kind: finding.RestPackage, Name: "core22", Manager: "snap", File: "/snap/core22/3177/usr/bin/sudo"}
	bare, err := json.Marshal(on)
	if err != nil || strings.Contains(string(bare), "inside") {
		t.Errorf("a rest no match named: %s (%v)", bare, err)
	}
	on.Inside = &finding.Inside{Package: "sudo", Version: "1.9.9-1ubuntu2.5", Release: "ubuntu 22.04"}
	if got, err := json.Marshal(on); err != nil || !strings.HasSuffix(string(got), `"inside":{"package":"sudo","version":"1.9.9-1ubuntu2.5","release":"ubuntu 22.04"}}`) {
		t.Errorf("a named rest: %s (%v)", got, err)
	}
	if got, err := yaml.Marshal(on); err != nil || !strings.HasSuffix(string(got), "inside:\n    package: sudo\n    version: 1.9.9-1ubuntu2.5\n    release: ubuntu 22.04\n") {
		t.Errorf("a named rest: %s (%v)", got, err)
	}
	on.Inside = &finding.Inside{NotKnown: "ubuntu-contents is not held"}
	if got, err := json.Marshal(on); err != nil || !strings.HasSuffix(string(got), `"inside":{"not_known":"ubuntu-contents is not held"}}`) {
		t.Errorf("a rest not known: %s (%v)", got, err)
	}
	var read finding.RestsOn
	if err := json.Unmarshal([]byte(`{"kind":"package","name":"core22","manager":"snap","inside":{"package":"sudo"}}`), &read); err != nil || read.Inside == nil || read.Inside.Package != "sudo" {
		t.Errorf("a saved rest reads as %+v (%v)", read, err)
	}
}

// The files inside snaps an audit's conditions rest on are each given once,
// in order, by the result and by its view alike, without what a package of
// another manager installs, a program, or a component.
func TestSnapFilesOfAnAudit(t *testing.T) {
	in := func(file string) finding.RestsOn {
		return finding.RestsOn{Kind: finding.RestPackage, Name: "core22", Manager: "snap", File: file}
	}
	result := &Result{Results: []finding.AuditResult{
		{Key: "permissions", Conditions: []finding.Condition{
			{Key: "permissions.suid", Result: finding.ResultPass, RestsOn: []finding.RestsOn{
				in("/snap/core22/3177/usr/bin/sudo"), in("/snap/core22/3177/usr/bin/passwd"),
				{Kind: finding.RestPackage, Name: "sudo", Manager: "dpkg", File: "/usr/bin/sudo"},
				{Kind: finding.RestProgram, Name: "/usr/local/bin/tool"},
			}},
			{Key: "permissions.sgid", Result: finding.ResultPass, RestsOn: []finding.RestsOn{in("/snap/core22/3177/usr/bin/passwd"), in("/snap/core20/2599/usr/bin/chage")}},
		}},
		{Key: "firewall", Conditions: []finding.Condition{{Key: "firewall.ufw_inactive", Result: finding.ResultPass, RestsOn: []finding.RestsOn{
			{Kind: finding.RestComponent, Name: "netfilter"}, in("/snap/core22/3177/usr/sbin/ufw"),
		}}}},
	}}
	want := []string{"/snap/core20/2599/usr/bin/chage", "/snap/core22/3177/usr/bin/passwd", "/snap/core22/3177/usr/bin/sudo", "/snap/core22/3177/usr/sbin/ufw"}
	if got := result.SnapFiles(); !slices.Equal(got, want) {
		t.Errorf("the result rests on %q, want %q", got, want)
	}
	if got := result.View("").SnapFiles(); !slices.Equal(got, want) {
		t.Errorf("the view rests on %q, want %q", got, want)
	}
	if got := (&Result{}).SnapFiles(); got != nil {
		t.Errorf("an audit that rests on no snap gives %q", got)
	}
}
