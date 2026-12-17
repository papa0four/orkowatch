// cmd/commands/security/findings_test.go

package security

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/association"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/security/audit"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/tone"
	"github.com/papa0four/orkowatch/internal/tui"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// associatedViews are an audit and a match associated: a finding and a rule
// that passed, each resting on a package the match found vulnerabilities in,
// and a rule that passed resting on nothing.
func associatedViews() (audit.View, vulnmatch.View) {
	rests := func(name string) []finding.RestsOn {
		return []finding.RestsOn{{Kind: finding.RestPackage, Name: name, Manager: "dpkg"}}
	}
	audited := audit.View{Results: []audit.CheckView{{Key: "ssh", Name: "SSH", Result: finding.ResultFail, Conditions: []audit.ConditionView{
		{Key: "ssh.root_login", Result: finding.ResultFail, RestsOn: rests("openssh-server"), Finding: &audit.FindingView{Title: "Root may log in", Severity: "high"}},
		{Key: "ssh.sudo_present", Result: finding.ResultPass, RestsOn: rests("sudo")},
		{Key: "ssh.clean", Result: finding.ResultPass},
	}}}}
	matched := vulnmatch.View{Use: dataset.Use{Provenance: dataset.Provenance{ID: "osv-ubuntu"}}, Order: "dpkg", Packages: []vulnmatch.PackageMatches{
		{Package: "openssh", Installed: "8.9", Binaries: []string{"openssh-server"}, Vulnerabilities: []vulnmatch.Vulnerability{
			{ID: "CVE-2026-1", Status: vulnmatch.StatusFixAvailable, Fixed: "9.0", Severity: vulnmatch.Severity{Label: "critical", Level: vulnmatch.LevelCritical}},
			{ID: "CVE-2026-2", Status: vulnmatch.StatusUnfixed, Severity: vulnmatch.Severity{Label: "medium", Level: vulnmatch.LevelMedium},
				Detail: &vulnrecord.Detail{Mitigations: []vulnrecord.Text{{Text: "block the port"}}}},
		}},
		{Package: "sudo", Installed: "1.9", Binaries: []string{"sudo"}, Vulnerabilities: []vulnmatch.Vulnerability{
			{ID: "CVE-2026-3", Status: vulnmatch.StatusUnfixed, Severity: vulnmatch.Severity{Label: "low", Level: vulnmatch.LevelLow}},
		}},
	}}
	return association.Associate(audited, matched)
}

// A rule that lists vulnerabilities ends its row with how many, in the tone
// of the worst, and needs attention whatever it concluded; a rule that lists
// none is as it was.
func TestRuleIsMarkedWithItsVulnerabilities(t *testing.T) {
	audited, _ := associatedViews()
	tab, ok := findingsTab(&audited, false)
	if !ok || len(tab.Records) != 3 {
		t.Fatalf("the tab is %+v, %v", tab, ok)
	}
	found, passed, clean := tab.Records[0], tab.Records[1], tab.Records[2]
	if got, want := found.Row[len(found.Row)-2:], (tui.Line{{Text: "  "}, {Text: "2 vulnerabilities", Tone: tone.Critical}}); !reflect.DeepEqual(got, want) {
		t.Errorf("a finding's row ends %+v, want %+v", got, want)
	}
	if got, want := passed.Row[len(passed.Row)-1], (tui.Span{Text: "1 vulnerability", Tone: tone.Low}); got != want {
		t.Errorf("a passed rule's row ends %+v, want %+v", got, want)
	}
	if !slices.Contains(passed.Filters[2], showAttention) {
		t.Errorf("a passed rule that lists a vulnerability falls under %q", passed.Filters[2])
	}
	if len(clean.Row) != 3 || slices.Contains(clean.Filters[2], showAttention) {
		t.Errorf("a passed rule that lists none has the row %+v under %q", clean.Row, clean.Filters[2])
	}
}

// In a report that holds the match, each vulnerability a rule lists is a
// reference to its own record of the Vulnerabilities tab, grouped by unit
// under the unit's count, and the rule has no field that states them again.
func TestRuleLeadsToItsVulnerabilities(t *testing.T) {
	audited, matched := associatedViews()
	report := BrowserReport(BrowserSource{Audit: &audited, Vulns: &matched})
	if err := report.Check(); err != nil {
		t.Fatal(err)
	}
	titles := map[string]string{}
	for _, r := range report.Tabs[slices.IndexFunc(report.Tabs, func(tab tui.Tab) bool { return tab.ID == tui.TabVulnerabilities })].Records {
		titles[r.Key] = r.Title
	}
	found, passed, clean := report.Tabs[0].Records[0], report.Tabs[0].Records[1], report.Tabs[0].Records[2]
	if len(found.References) != 1 || found.References[0].Label != "vulnerabilities in what it rests on, openssh 8.9: 2" || len(found.References[0].References) != 2 {
		t.Fatalf("a finding's references are %+v", found.References)
	}
	for i, id := range []string{"CVE-2026-1", "CVE-2026-2"} {
		ref := found.References[0].References[i]
		if ref.Tab != tui.TabVulnerabilities || titles[ref.Key] != id+"  openssh" || !strings.Contains(ref.Text, id) || !strings.HasSuffix(ref.Text, "package openssh-server") {
			t.Errorf("the reference %+v leads to %q, want the record of %s", ref, titles[ref.Key], id)
		}
	}
	if !strings.Contains(found.References[0].References[0].Text, "fixed in 9.0") {
		t.Errorf("a reference states %q", found.References[0].References[0].Text)
	}
	if len(passed.References) != 1 || titles[passed.References[0].References[0].Key] != "CVE-2026-3  sudo" || clean.References != nil {
		t.Errorf("the other rules' references are %+v and %+v", passed.References, clean.References)
	}
	if field(found, "vulnerabilities in what it rests on") != "" || slices.ContainsFunc(found.Fields, func(f tui.SummaryLine) bool { return f.Label == associatedField }) {
		t.Errorf("a finding that leads to its vulnerabilities states them again: %+v", found.Fields)
	}
}

// In a report with no Vulnerabilities tab a rule states its vulnerabilities
// in a field of lines and leads nowhere: each unit with its count, each
// vulnerability under it, and what its sources state of a mitigation under
// that. The summary names the data they were matched against.
func TestRuleStatesItsVulnerabilities(t *testing.T) {
	audited, _ := associatedViews()
	report := BrowserReport(AuditSource("owatch audit", audited, ""))
	if err := report.Check(); err != nil {
		t.Fatal(err)
	}
	found := report.Tabs[0].Records[0]
	last := found.Fields[len(found.Fields)-1]
	if found.References != nil || last.Label != "vulnerabilities in what it rests on" || len(last.Lines) != 4 {
		t.Fatalf("a finding's last field is %+v, and its references %+v", last, found.References)
	}
	if last.Lines[0] != "openssh 8.9: 2" || !strings.HasPrefix(last.Lines[1], "  ") || !strings.Contains(last.Lines[1], "CVE-2026-1") ||
		!strings.Contains(last.Lines[2], "CVE-2026-2") || last.Lines[3] != "    mitigation: block the port" {
		t.Errorf("the field's lines are %q", last.Lines)
	}
	if at := slices.IndexFunc(report.Summary, func(l tui.SummaryLine) bool { return l.Label == "vulnerability data" }); at < 0 || !strings.Contains(report.Summary[at].Value, "osv-ubuntu") {
		t.Errorf("the summary is %+v", report.Summary)
	}
	if at := slices.IndexFunc(BrowserReport(BrowserSource{Audit: rulesView()}).Summary, func(l tui.SummaryLine) bool { return l.Label == "vulnerability data" }); at >= 0 {
		t.Error("an audit associated with no match names vulnerability data")
	}
}

// A kernel installed and not running is counted and its vulnerabilities are
// not listed, in a field and among the references alike.
func TestRuleCountsAKernelNotRunning(t *testing.T) {
	_, matched := associatedViews()
	held := matched.Packages[0]
	condition := audit.ConditionView{Key: "firewall.rule", Result: finding.ResultPass, Vulnerabilities: []vulnmatch.Associated{
		{ID: "CVE-2026-1", Package: held.Package, Installed: held.Installed, Status: vulnmatch.StatusUnfixed},
		{ID: "CVE-2026-8", Package: "linux", Installed: "6.8", System: true, Kernel: "installed, not running", Status: vulnmatch.StatusUnfixed},
		{ID: "CVE-2026-9", Package: "linux", Installed: "6.8", System: true, Kernel: "installed, not running", Status: vulnmatch.StatusUnfixed},
	}}
	stated := conditionRecord(condition, false)
	if lines := stated.Fields[len(stated.Fields)-1].Lines; len(lines) != 3 || lines[2] != "linux 6.8, kernel installed, not running: 2" {
		t.Errorf("the field's lines are %q", lines)
	}
	led := conditionRecord(condition, true)
	if len(led.References) != 2 || len(led.References[0].References) != 1 || led.References[1].References != nil ||
		led.References[1].Label != "vulnerabilities in what it rests on, linux 6.8, kernel installed, not running: 2" {
		t.Errorf("the references are %+v", led.References)
	}
	if got := led.Row[len(led.Row)-1].Text; got != "3 vulnerabilities" {
		t.Errorf("the row counts %q", got)
	}
}

// A vulnerability's record leads to each audit condition it bears on: a
// reference to the rule's record of the Findings tab that states the rule,
// what it concluded, the severity of its finding, and the tie. One that
// bears on none has no references.
func TestVulnerabilityLeadsToItsConditions(t *testing.T) {
	audited, matched := associatedViews()
	matched.Packages = append(matched.Packages, vulnmatch.PackageMatches{Package: "zlib", Installed: "1.3", Vulnerabilities: []vulnmatch.Vulnerability{
		{ID: "CVE-2026-4", Status: vulnmatch.StatusUnfixed}}})
	report := BrowserReport(BrowserSource{Audit: &audited, Vulns: &matched})
	if err := report.Check(); err != nil {
		t.Fatal(err)
	}
	rules := map[string]string{}
	for _, r := range report.Tabs[0].Records {
		rules[r.Key] = r.Heading.String()
	}
	want := map[string]string{
		"CVE-2026-1  openssh": "ssh.root_login (FAIL, high); package openssh-server",
		"CVE-2026-2  openssh": "ssh.root_login (FAIL, high); package openssh-server",
		"CVE-2026-3  sudo":    "ssh.sudo_present (PASS); package sudo",
		"CVE-2026-4  zlib":    "",
	}
	records := report.Tabs[slices.IndexFunc(report.Tabs, func(tab tui.Tab) bool { return tab.ID == tui.TabVulnerabilities })].Records
	if len(records) != len(want) {
		t.Fatalf("the tab holds %d records", len(records))
	}
	for _, r := range records {
		text := want[r.Title]
		if text == "" {
			if r.References != nil {
				t.Errorf("%s bears on nothing and has the references %+v", r.Title, r.References)
			}
			continue
		}
		if len(r.References) != 1 || r.References[0].Label != "bears on" || len(r.References[0].References) != 1 {
			t.Fatalf("%s has the references %+v", r.Title, r.References)
		}
		key, _, _ := strings.Cut(text, " ")
		if ref := r.References[0].References[0]; ref.Text != text || ref.Tab != tui.TabFindings || ref.Key != key || !strings.HasSuffix(rules[ref.Key], key) {
			t.Errorf("%s has the reference %+v leading to %q, want %q to the rule %s", r.Title, ref, rules[ref.Key], text, key)
		}
	}
}

// A report whose vulnerability names a rule its audit does not hold is
// refused, so no reference on screen leads nowhere.
func TestVulnerabilityOfARuleNotHeldIsRefused(t *testing.T) {
	audited, matched := associatedViews()
	matched.Packages[0].Vulnerabilities[0].Conditions[0].Key = "ssh.not_held"
	if err := BrowserReport(BrowserSource{Audit: &audited, Vulns: &matched}).Check(); err == nil || !strings.Contains(err.Error(), "ssh.not_held") {
		t.Errorf("the report is checked as %v", err)
	}
}

// snapRuleViews are an audit whose one rule rests on a file of bash inside
// the enabled core22 and the match of snapsView naming that file's package,
// not yet associated.
func snapRuleViews() (audit.View, vulnmatch.View) {
	const file = "/snap/core22/3177/usr/bin/bash"
	audited := audit.View{Results: []audit.CheckView{{Key: "permissions", Name: "Permissions", Result: finding.ResultPass, Conditions: []audit.ConditionView{
		{Key: "permissions.suid", Result: finding.ResultPass, RestsOn: []finding.RestsOn{{Kind: finding.RestPackage, Name: "core22", Manager: softwarelist.ManagerSnap, File: file}}},
	}}}}
	matched := snapsView()
	jammy := &matched.Carried[1]
	jammy.Packages[0].Binaries = []string{"bash"}
	matched.SnapFiles = []vulnmatch.SnapFile{{File: file, Inside: finding.Inside{Package: "bash", Version: "5.1-6ubuntu1", Release: snapRelease}, Snap: "core22", Revision: "3177"}}
	return audited, matched
}

// A rule that rests on a file inside a snap leads to the records of the
// package inside the snap, which are keyed with their release, and not to
// those of the host's own package of that name and version; each of those
// records leads back to the rule. It does so in a report whose host's own
// match was not made, which holds the match of the snaps' packages alone.
func TestRuleLeadsToASnapPackagesVulnerabilities(t *testing.T) {
	audited, matched := snapRuleViews()
	for name, notDone := range map[string]string{"the host matched": "", "the host not matched": "no dataset covers this host"} {
		m := matched
		m.NotDone = notDone
		a, m := association.Associate(audited, m)
		report := BrowserReport(BrowserSource{Audit: &a, Vulns: &m})
		if err := report.Check(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		records := map[string]tui.Record{}
		for _, r := range report.Tabs[slices.IndexFunc(report.Tabs, func(tab tui.Tab) bool { return tab.ID == tui.TabVulnerabilities })].Records {
			records[r.Key] = r
		}
		rule := report.Tabs[0].Records[0]
		unit := "bash 5.1-6ubuntu1, of " + snapRelease + "; in core22 3129 (disabled), core22 3177, gnome 10: 2"
		if len(rule.References) != 1 || rule.References[0].Label != associatedField+", "+unit || len(rule.References[0].References) != 2 {
			t.Fatalf("%s: the rule's references are %+v", name, rule.References)
		}
		for _, ref := range rule.References[0].References {
			led := records[ref.Key]
			if field(led, "packages of") != snapRelease || !strings.HasSuffix(led.Title, "  bash") || !strings.HasSuffix(ref.Text, "package bash") {
				t.Errorf("%s: the reference %+v leads to %+v", name, ref, led.Title)
			}
			if len(led.References) != 1 || led.References[0].References[0].Key != "permissions.suid" || led.References[0].References[0].Text != "permissions.suid (PASS); package bash" {
				t.Errorf("%s: the record of %s leads back by %+v", name, led.Title, led.References)
			}
		}
		if slices.ContainsFunc(rule.Fields, func(f tui.SummaryLine) bool { return f.Label == associatedField }) {
			t.Errorf("%s: the rule states its vulnerabilities again", name)
		}
	}
}

// A report that holds no match, as a file may say of an audit that lists
// vulnerabilities, states them in a field and leads nowhere.
func TestRuleOfAReportWithNoMatchStatesItsVulnerabilities(t *testing.T) {
	a, _ := association.Associate(snapRuleViews())
	none := vulnmatch.View{Use: dataset.Use{NotDone: "no dataset covers this host"}}
	report := BrowserReport(BrowserSource{Audit: &a, Vulns: &none})
	if err := report.Check(); err != nil {
		t.Fatalf("a report that holds no match is refused: %v", err)
	}
	if rule := report.Tabs[0].Records[0]; rule.References != nil || len(rule.Fields[len(rule.Fields)-1].Lines) != 3 {
		t.Errorf("with no match held, the rule has the references %+v and the fields %+v", rule.References, rule.Fields)
	}
}
