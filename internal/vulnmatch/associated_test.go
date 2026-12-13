// internal/vulnmatch/associated_test.go

package vulnmatch

import (
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// A condition's vulnerabilities are written under their count by unit, each
// unit with its own count: a line for each with its severity, its fix or its
// status, and its ties, and under it what its sources state of a mitigation
// and a workaround. A kernel installed and not running is counted and not
// listed, and a condition that lists none writes nothing.
func TestWriteAssociated(t *testing.T) {
	path := []ConditionTie{{Kind: TieSourcePath, On: "netfilter", By: []string{"net/netfilter/core.c", "net/ipv6/netfilter.c"}}}
	listed := []Associated{
		{ID: "CVE-1", Package: "shadow", Installed: "4.13", Status: StatusFixAvailable, Fixed: "4.14", Severity: Severity{Label: "high", Level: LevelHigh},
			Ties: []ConditionTie{{Kind: TiePackage, On: "passwd"}, {Kind: TiePackage, On: "uidmap"}}},
		{ID: "CVE-2", Package: "linux", Installed: "7.0", System: true, Kernel: kernelRunning, Status: StatusUnfixed, Ties: path,
			Mitigations: []vulnrecord.Text{{Text: "block the port"}}, Workarounds: []vulnrecord.Text{{Text: "unload the module", Cut: true, Address: "https://example.test/a"}}},
		{ID: "CVE-3", Package: "linux", Installed: "7.0", System: true, Kernel: kernelRunning, Status: StatusFixUpstream, Fixed: "7.1",
			Ties: []ConditionTie{{Kind: TieComponentName, On: "windows-firewall", By: []string{"Windows Filtering Platform (WFP)"}}}},
		{ID: "CVE-2", Package: "linux", Installed: "6.8", System: true, Kernel: kernelNotRunning, Status: StatusUnfixed, Ties: path},
		{ID: "CVE-4", Package: "linux", Installed: "6.8", System: true, Kernel: kernelNotRunning, Status: StatusUnfixed, Ties: path},
		{ID: "CVE-5", Package: "zlib", Installed: "1.3", Status: StatusUnfixed, Ties: []ConditionTie{{Kind: TiePackage, On: "zlib1g"}}},
	}
	write := func(listed []Associated) string {
		var out strings.Builder
		ew := render.NewErrWriter(&out)
		WriteAssociated(ew, "  ", listed)
		if err := ew.Err(); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	high, none := severityColumn(Severity{Label: "high"}), severityColumn(Severity{})
	if high == none {
		t.Fatal("a severity stated and none stated are written alike")
	}
	want := "  Vulnerabilities in what it rests on (6):\n" +
		"    shadow 4.13: 1\n" +
		"      " + high + "CVE-1                fixed in 4.14; package passwd; package uidmap\n" +
		"    linux 7.0, kernel running: 2\n" +
		"      " + none + "CVE-2                unfixed; source path net/netfilter/core.c, net/ipv6/netfilter.c (netfilter)\n" +
		"        mitigation: block the port\n" +
		"        workaround: unload the module ... (cut; full text at https://example.test/a)\n" +
		"      " + none + "CVE-3                fixed upstream in 7.1; component name Windows Filtering Platform (WFP) (windows-firewall)\n" +
		"    linux 6.8, kernel installed, not running: 2\n" +
		"    zlib 1.3: 1\n" +
		"      " + none + "CVE-5                unfixed; package zlib1g\n"
	if got := write(listed); got != want {
		t.Errorf("wrote:\n%s\nwant:\n%s", got, want)
	}
	if got := write(nil); got != "" {
		t.Errorf("a condition that lists none wrote %q", got)
	}
}

// A vulnerability the text lists names the conditions it bears on under what
// its records state of it, each with what its rule concluded and the
// severity of its finding where it has one; one that bears on none says
// nothing of conditions.
func TestTextNamesTheConditionsAVulnerabilityBearsOn(t *testing.T) {
	found := Vulnerability{ID: "CVE-1", Detail: &vulnrecord.Detail{Files: []string{"net/netfilter/core.c"}}, Conditions: []Condition{
		{Check: "firewall", Key: "firewall.ufw_inactive", Result: finding.ResultFail, Title: "ufw is inactive", Severity: "HIGH"},
		{Check: "firewall", Key: "firewall.iptables_default_accept", Result: finding.ResultPass},
	}}
	write := func(found Vulnerability) string {
		var out strings.Builder
		writeDescribed(render.NewErrWriter(&out), found)
		return out.String()
	}
	if got, want := write(found), "      files: net/netfilter/core.c\n      bears on: firewall.ufw_inactive (FAIL, HIGH), firewall.iptables_default_accept (PASS)\n"; got != want {
		t.Errorf("wrote %q, want %q", got, want)
	}
	found.Conditions = nil
	if got := write(found); strings.Contains(got, "bears on") {
		t.Errorf("a vulnerability that bears on no condition wrote %q", got)
	}
}
