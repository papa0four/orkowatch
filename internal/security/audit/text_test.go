// internal/security/audit/text_test.go

package audit

import (
	"fmt"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
)

// hostScored is a finding whose baseline is the Implementation Guide's 9.3 web
// server and whose host score is the guide's localhost example, 8.6 with MAV:L.
func hostScored() *FindingView {
	return &FindingView{
		Title:    "service exposed",
		Severity: finding.SeverityHigh,
		CVSS: &finding.CVSSScore{Version: "4.0", Vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
			Score: 9.3, Severity: finding.SeverityCritical, Source: "registry", Nomenclature: "CVSS-B",
			Basis: "baseline for the condition, not measured on this host", CalculatorURL: "https://www.first.org/cvss/calculator/4.0#baseline"},
		Host: &finding.HostScore{
			CVSS: &finding.CVSSScore{Version: "4.0", Vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MAV:L",
				Score: 8.6, Severity: finding.SeverityHigh, Source: "host evidence", Nomenclature: "CVSS-BE",
				Basis: "Modified Base metrics derived from evidence recorded on this host", CalculatorURL: "https://www.first.org/cvss/calculator/4.0#host"},
			Modified: []finding.ModifiedMetric{{Metric: "MAV", Value: "L", Fact: finding.Fact{Name: "listening", Value: "loopback-only"},
				Because: "sshd listens only on loopback addresses", Section: "Modified Attack Vector (MAV)",
				Quote: "the service is exposed locally", Carried: 1, Subjects: 1}},
			Unmodified: []finding.UnmodifiedMetric{{Metric: "MPR", Reason: "no file evidence was recorded, so PR:N stands"}},
		},
	}
}

func findingText(t *testing.T, def *FindingView) string {
	t.Helper()
	var out strings.Builder
	ew := render.NewErrWriter(&out)
	if err := writeFinding(ew, ConditionView{Key: "ssh.exposed", Result: finding.ResultFail, Finding: def}); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// The text report states a finding's techniques with their basis and
// mitigations, or the reason none applies, and neither line where the
// finding states neither.
func TestTextStatesTheTechniquesOrWhyNone(t *testing.T) {
	def := hostScored()
	if text := findingText(t, def); strings.Contains(text, "MITRE ATT&CK") {
		t.Errorf("a finding with no technique and no reason states one:\n%s", text)
	}
	def.NoTechnique = "None describes this."
	if text := findingText(t, def); !strings.Contains(text, "  MITRE ATT&CK: none. None describes this.\n") {
		t.Errorf("the reason no technique applies is not stated:\n%s", text)
	}
	def.NoTechnique = ""
	def.Attack = []finding.Technique{{ID: "T1021.004", Name: "SSH", Tactics: []string{"Lateral Movement"}, Basis: []string{"NIST CM-6 maps to this technique"},
		Mitigations: []finding.Mitigation{{ID: "M1042", Name: "Disable or Remove Feature or Program"}}}}
	text := findingText(t, def)
	for _, want := range []string{"  MITRE ATT&CK:\n    T1021.004", "      Basis: NIST CM-6 maps to this technique\n", "      Mitigations: M1042 Disable or Remove Feature or Program"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
}

// The text report shows the baseline and the score on this host, each
// labeled, and traces the host score to the fact and passage behind it.
func TestTextShowsBothScores(t *testing.T) {
	text := findingText(t, hostScored())
	for _, want := range []string{
		"  CVSS baseline: 9.3 CRITICAL  CVSS-B v4.0, baseline for the condition, not measured on this host  CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"    calculator: https://www.first.org/cvss/calculator/4.0#baseline",
		"  CVSS on this host: 8.6 HIGH  CVSS-BE v4.0, Modified Base metrics derived from evidence recorded on this host  CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MAV:L",
		"    calculator: https://www.first.org/cvss/calculator/4.0#host",
		"    MAV:L from listening loopback-only on 1 of 1 subject: sshd listens only on loopback addresses",
		"      Implementation Guide, Modified Attack Vector (MAV): \"the service is exposed locally\"",
		"    MPR not modified: no file evidence was recorded, so PR:N stands",
	} {
		if !strings.Contains(text, want+"\n") {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
}

// The text report names the weakness, then its lineage from the Pillar down
// to the weakness itself.
func TestTextShowsTheWeaknessLineage(t *testing.T) {
	def := hostScored()
	def.Weakness = &finding.Weakness{ID: "CWE-266", Name: "Incorrect Privilege Assignment", Usage: "Allowed",
		Lineage: []finding.WeaknessAncestor{
			{ID: "CWE-284", Name: "Improper Access Control", Abstraction: "Pillar"},
			{ID: "CWE-269", Name: "Improper Privilege Management", Abstraction: "Class"},
		}}
	want := "  Weakness: CWE-266 Incorrect Privilege Assignment (MITRE mapping usage: Allowed)\n" +
		"    CWE-284 Improper Access Control (Pillar)\n" +
		"    > CWE-269 Improper Privilege Management (Class)\n" +
		"    > CWE-266 Incorrect Privilege Assignment\n" +
		"  CVSS baseline:"
	if text := findingText(t, def); !strings.Contains(text, want) {
		t.Errorf("the text lacks the lineage %q:\n%s", want, text)
	}
}

// A finding the host's evidence did not modify, and one with no rule, each say
// that the baseline is the score and why.
func TestTextStatesWhenTheBaselineStands(t *testing.T) {
	kept := hostScored()
	kept.Host.CVSS, kept.Host.Modified = nil, nil
	text := findingText(t, kept)
	for _, want := range []string{
		"  CVSS on this host: none; the evidence recorded on this host modified no metric, so the CVSS-B baseline stands\n",
		"    MPR not modified: no file evidence was recorded, so PR:N stands\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("an unmodified finding's text lacks %q:\n%s", want, text)
		}
	}

	norule := hostScored()
	norule.Host = nil
	want := "  CVSS on this host: none; no rule of this finding reads the host, so the CVSS-B baseline is its only score\n"
	if text := findingText(t, norule); !strings.Contains(text, want) {
		t.Errorf("a finding with no rule lacks %q:\n%s", want, text)
	}
}

// A fact value read from the host is written safely, as evidence is.
func TestHostScoreQuotesHostText(t *testing.T) {
	def := hostScored()
	def.Host.Modified[0].Fact.Value = "loopback\x1b[31m"
	if text := findingText(t, def); strings.Contains(text, "\x1b") {
		t.Errorf("a control sequence from the host reached the text:\n%q", text)
	}
}

// The severity's basis names the host score only when the host's evidence set
// it, with the registry's rating beside it.
func TestSeverityBasis(t *testing.T) {
	if got := SeverityBasis(hostScored()); got != "the CVSS-BE severity on this host; the registry rates the rule CRITICAL" {
		t.Errorf("a modified finding's basis: %q", got)
	}
	kept := hostScored()
	kept.Host.CVSS = nil
	if got := SeverityBasis(kept); got != "the registry's rating for this rule" {
		t.Errorf("an unmodified finding's basis: %q", got)
	}
}

// The text report states what a condition rests on under the condition, for
// a finding and for a condition that is not one: a package with its manager
// and the file asked about, a program no package is known to install, and a
// component with its title. A condition that rests on nothing has no such
// lines.
func TestTextStatesWhatAConditionRestsOn(t *testing.T) {
	on := []finding.RestsOn{
		{Kind: finding.RestPackage, Name: "ufw", Manager: "dpkg", File: "/usr/sbin/ufw"},
		{Kind: finding.RestProgram, Name: "/usr/local/sbin/sshd"},
		{Kind: finding.RestComponent, Name: "netfilter", Title: "The Linux kernel's packet filter"},
	}
	write := func(write func(*render.ErrWriter, ConditionView) error, condition ConditionView) string {
		var out strings.Builder
		if err := write(render.NewErrWriter(&out), condition); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	found := write(writeFinding, ConditionView{Key: "firewall.ufw_inactive", Result: finding.ResultFail, Finding: hostScored(), RestsOn: on})
	if want := "  Rests on:\n    package ufw (dpkg), which installs /usr/sbin/ufw\n    program /usr/local/sbin/sshd, which no package is known to install\n    component netfilter: The Linux kernel's packet filter\n"; !strings.Contains(found, want) {
		t.Errorf("the finding lacks %q:\n%s", want, found)
	}
	passed := write(writeCondition, ConditionView{Key: "firewall.ufw_inactive", Result: finding.ResultPass, RestsOn: on[:1]})
	if want := "firewall.ufw_inactive\n    Rests on:\n      package ufw (dpkg), which installs /usr/sbin/ufw\n"; !strings.Contains(passed, want) {
		t.Errorf("the passing condition lacks %q:\n%s", want, passed)
	}
	if bare := write(writeCondition, ConditionView{Key: "users.empty_password_hash", Result: finding.ResultPass}); strings.Contains(bare, "Rests on") {
		t.Errorf("a condition that rests on nothing says: %s", bare)
	}
}

// The text report names the data the conditions' vulnerabilities were
// matched against, or why no match was made, and nothing where no match was
// associated; and lists a condition's vulnerabilities after what it rests
// on, for a finding and for a condition that is not one.
func TestTextListsVulnerabilitiesInWhatAConditionRestsOn(t *testing.T) {
	listed := []vulnmatch.Associated{{
		ID: "CVE-2026-0001", Package: "openssh", Installed: "9.6", Status: vulnmatch.StatusUnfixed,
		Ties: []vulnmatch.ConditionTie{{Kind: vulnmatch.TiePackage, On: "openssh-server"}},
	}}
	on := []finding.RestsOn{{Kind: finding.RestPackage, Name: "openssh-server", Manager: "dpkg", File: "/usr/sbin/sshd"}}
	v := View{Results: []CheckView{{Name: "SSH", Duration: "1s", Conditions: []ConditionView{
		{Key: "ssh.a", Result: finding.ResultFail, Finding: hostScored(), RestsOn: on, Vulnerabilities: listed, Evidence: []finding.Evidence{{Subject: "sshd_config"}}},
		{Key: "ssh.b", Result: finding.ResultPass, RestsOn: on, Vulnerabilities: listed},
		{Key: "ssh.c", Result: finding.ResultPass, RestsOn: on},
	}}}}
	text := func(v View) string {
		var out strings.Builder
		if err := WriteViewText(&out, v); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if got := text(v); strings.Contains(got, "Vulnerabilities in what conditions rest on") {
		t.Errorf("a view no match was associated with says:\n%s", got)
	}
	v.Associated = &vulnmatch.Against{Use: dataset.Use{Provenance: dataset.Provenance{ID: "debian-12"}}}
	got := text(v)
	block := "Vulnerabilities in what it rests on (1):\n%[1]s  openssh 9.6: 1\n%[1]s    " + listed[0].Text() + "\n"
	for _, want := range []string{
		"Vulnerabilities in what conditions rest on: " + v.Associated.Lines()[0] + "\n\nCheck: SSH",
		"which installs /usr/sbin/sshd\n  " + fmt.Sprintf(block, "  ") + "  Evidence (1):",
		"ssh.b\n    Rests on:\n      package openssh-server (dpkg), which installs /usr/sbin/sshd\n    " + fmt.Sprintf(block, "    "),
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the text lacks %q:\n%s", want, got)
		}
	}
	if strings.Count(got, "Vulnerabilities in what it rests on") != 2 {
		t.Errorf("a condition that lists none says so:\n%s", got)
	}
	v.Associated = &vulnmatch.Against{Use: dataset.Use{NotDone: "no dataset is held"}}
	if got := text(v); !strings.Contains(got, "Vulnerabilities in what conditions rest on: not read: no dataset is held\n") {
		t.Errorf("with no match made the text says:\n%s", got)
	}
}

// A rest on a file inside a snap ends with the package inside the snap that
// installs the file, at its version and of its release, or with why that is
// not known, and as any package's does where no match named it.
func TestTextStatesThePackageInsideASnap(t *testing.T) {
	on := finding.RestsOn{Kind: finding.RestPackage, Name: "core22", Manager: "snap", File: "/snap/core22/3177/usr/bin/sudo"}
	const stated = "package core22 (snap), which installs /snap/core22/3177/usr/bin/sudo"
	for name, c := range map[string]struct {
		inside *finding.Inside
		want   string
	}{
		"named":     {&finding.Inside{Package: "sudo", Version: "1.9.9-1ubuntu2.5", Release: "ubuntu 22.04"}, stated + ", from its package sudo 1.9.9-1ubuntu2.5 (ubuntu 22.04)"},
		"not known": {&finding.Inside{NotKnown: "ubuntu-contents is not held"}, stated + ", whose package inside the snap is not known: ubuntu-contents is not held"},
		"not asked": {nil, stated},
	} {
		on.Inside = c.inside
		if got := RestsOnText(on); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	var out strings.Builder
	on.Inside = &finding.Inside{Package: "sudo", Version: "1.9.9-1ubuntu2.5", Release: "ubuntu 22.04"}
	if err := writeCondition(render.NewErrWriter(&out), ConditionView{Key: "permissions.suid", Result: finding.ResultPass, RestsOn: []finding.RestsOn{on}}); err != nil {
		t.Fatal(err)
	}
	if want := "    Rests on:\n      " + stated + ", from its package sudo 1.9.9-1ubuntu2.5 (ubuntu 22.04)\n"; !strings.Contains(out.String(), want) {
		t.Errorf("the condition lacks %q:\n%s", want, out.String())
	}
}

// A condition that is not a finding carries the mark every view gives its
// result, so one the audit could not conclude is not marked as a note.
func TestTextMarksAConditionByItsResult(t *testing.T) {
	for _, result := range []finding.Result{
		finding.ResultPass, finding.ResultError, finding.ResultUnknown,
		finding.ResultNotApplicable, finding.ResultInformational,
	} {
		var out strings.Builder
		if err := writeCondition(render.NewErrWriter(&out), ConditionView{Key: "users.a", Result: result}); err != nil {
			t.Fatal(err)
		}
		want := "  " + finding.ResultMark(result) + " " + fmt.Sprintf("%-13s", strings.ToUpper(string(result))) + "  users.a\n"
		if got := out.String(); got != want {
			t.Errorf("%s: wrote %q, want %q", result, got, want)
		}
	}
	if mark := finding.ResultMark(finding.ResultError); mark != finding.SymbolError {
		t.Errorf("an error is marked %q, want %q", mark, finding.SymbolError)
	}
}

// A check with no findings is said to have none only where it concluded, as
// pass or as fail with its findings below the threshold. One that did not
// conclude has no findings block: its reason says why nothing is known.
func TestTextStatesNoFindingsOnlyForACheckThatConcluded(t *testing.T) {
	const stated = "Findings:\n" + finding.SymbolOK + " No findings at or above NONE severity\n"
	for _, result := range finding.Results() {
		var out strings.Builder
		check := CheckView{Name: "SSH", Result: result, Reason: "why", Duration: "1s",
			Conditions: []ConditionView{{Key: "ssh.a", Result: finding.ResultPass}}}
		if err := writeCheck(render.NewErrWriter(&out), check, finding.SeverityNone); err != nil {
			t.Fatal(err)
		}
		concluded := result == finding.ResultPass || result == finding.ResultFail
		if text := out.String(); strings.Contains(text, stated) != concluded || strings.Contains(text, "Findings:") != concluded {
			t.Errorf("%s: want no findings stated %t:\n%s", result, concluded, text)
		}
	}

	var out strings.Builder
	interrupted := CheckView{Name: "SSH", Result: finding.ResultError, Reason: "check did not complete", Duration: "1s",
		Conditions: []ConditionView{{Key: "ssh.a", Result: finding.ResultFail, Finding: hostScored()}}}
	if err := writeCheck(render.NewErrWriter(&out), interrupted, finding.SeverityNone); err != nil {
		t.Fatal(err)
	}
	if text := out.String(); !strings.Contains(text, "Findings:\n"+finding.SymbolWarning) || strings.Contains(text, "No findings") {
		t.Errorf("a check interrupted after it recorded a finding does not list it:\n%s", text)
	}
}

// forged is text a saved report may hold in any field: a line break followed
// by what would read as a line of the report, and an escape that would act on
// the terminal.
const forged = "x\n✓ PASS      forged\x1b[2J"

// unforged fails t where text holds a line forged, in either case, since a
// result is stated in upper case, or an escape.
func unforged(t *testing.T, text string) {
	t.Helper()
	if strings.Contains(text, "\x1b") {
		t.Errorf("an escape reached the text:\n%q", text)
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "✓ pass      forged") {
			t.Errorf("a saved field forged the line %q in:\n%s", line, text)
		}
	}
}

// Every field of a saved audit the text report states stays on its line: a
// check's name, description, and duration, a finding's title, severity, and
// each part of it, a rule's key, the threshold, and the summary's duration.
func TestTextKeepsEachSavedFieldToItsLine(t *testing.T) {
	v := View{
		Duration: forged, MinSeverity: forged, FindingsSuppressed: 1,
		Results: []CheckView{{Name: forged, Result: finding.ResultFail, Description: forged, Duration: forged,
			Conditions: []ConditionView{
				{Key: forged, Result: finding.ResultFail, Finding: &FindingView{Title: forged, Severity: forged,
					Categories: []string{forged}, Description: forged, Impact: forged, Resolution: forged,
					References: []finding.Reference{{Type: forged, Title: forged}}, NoTechnique: forged, NoWeakness: forged}},
				{Key: forged, Result: finding.ResultPass, Reason: forged},
			}}},
	}
	var out strings.Builder
	if err := WriteViewText(&out, v); err != nil {
		t.Fatal(err)
	}
	unforged(t, out.String())
	if !strings.Contains(out.String(), "Check: \"x\\n✓ PASS      forged\\x1b[2J\"\n") {
		t.Errorf("the check's name is not stated quoted:\n%s", out.String())
	}
}
