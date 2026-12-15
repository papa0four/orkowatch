// internal/security/audit/view_test.go

package audit

import (
	"encoding/json"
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
