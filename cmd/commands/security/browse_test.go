// cmd/commands/security/browse_test.go

package security

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/security/audit"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
	"github.com/papa0four/orkowatch/internal/selection"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/tone"
	"github.com/papa0four/orkowatch/internal/tui"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// A run opens on the findings when the audit ran, and otherwise on the first
// module that did.
func TestLandingTab(t *testing.T) {
	ran := func(name string) ModuleNote { return ModuleNote{Name: name, Result: finding.ResultInformational} }
	skipped := func(name string) ModuleNote { return ModuleNote{Name: name, Result: finding.ResultNotSelected} }
	cases := []struct {
		name    string
		modules []ModuleNote
		want    string
	}{
		{"audit command, no module record", nil, tui.TabFindings},
		{"osinfo alone", []ModuleNote{ran("osinfo")}, tui.TabSystem},
		{"software alone", []ModuleNote{ran("software")}, tui.TabSoftware},
		{"all with audit and software skipped", []ModuleNote{ran("osinfo"), skipped("software"), skipped("audit")}, tui.TabSystem},
		{"all with osinfo and audit skipped", []ModuleNote{skipped("osinfo"), ran("software"), skipped("audit")}, tui.TabSoftware},
		{"all with osinfo and software skipped", []ModuleNote{skipped("osinfo"), skipped("software"), ran("audit")}, tui.TabFindings},
		{"all", []ModuleNote{ran("osinfo"), ran("software"), ran("audit")}, tui.TabFindings},
		{"all with audit skipped", []ModuleNote{ran("osinfo"), ran("software"), skipped("audit")}, tui.TabSystem},
		{"all with osinfo skipped, audit absent", []ModuleNote{skipped("osinfo"), ran("software"), skipped("audit")}, tui.TabSoftware},
		{"osinfo and audit", []ModuleNote{ran("osinfo"), skipped("software"), ran("audit")}, tui.TabFindings},
		{"module that ran and failed", []ModuleNote{{Name: "software", Result: finding.ResultError}, skipped("osinfo"), skipped("audit")}, tui.TabSoftware},
	}
	for _, c := range cases {
		if got := landingTab(c.modules); got != c.want {
			t.Errorf("%s: landed on %q, want %q", c.name, got, c.want)
		}
	}
}

// A technique's record names each finding that made it available: its
// severity and title, the rule that failed, what it found and the evidence.
func TestAttackTabTracesTechniqueToFinding(t *testing.T) {
	var evidence []finding.Evidence
	for _, who := range []string{"alice", "bob", "carol", "dave"} {
		evidence = append(evidence, finding.Evidence{Kind: "account", Subject: who})
	}
	view := &audit.View{Results: []audit.CheckView{{Conditions: []audit.ConditionView{{
		Key: "users.no_password_required", Result: finding.ResultFail, Reason: "blank password permitted",
		Evidence: evidence,
		Finding: &audit.FindingView{Title: "Account may have a blank password", Severity: "HIGH",
			Attack: []finding.Technique{{ID: "T1078.003", Name: "Local Accounts", Tactics: []string{"Persistence"}}}},
	}}}}}
	tab, ok := attackTab(view)
	if !ok || len(tab.Records) != 1 {
		t.Fatalf("no technique record: ok=%v tab=%+v", ok, tab)
	}
	var shown string
	for _, f := range tab.Records[0].Fields {
		if strings.HasPrefix(f.Label, "triggered by") {
			shown = f.Value
			if f.Label != "triggered by (1 finding)" {
				t.Errorf("one finding is counted as %q", f.Label)
			}
		}
	}
	for _, want := range []string{"HIGH  Account may have a blank password", "rule: users.no_password_required",
		"found: blank password permitted", "alice", "and 1 more evidence entry, listed"} {
		if !strings.Contains(shown, want) {
			t.Errorf("the triggering finding is missing %q:\n%s", want, shown)
		}
	}
	if strings.Contains(shown, "dave") {
		t.Errorf("a fourth evidence entry is listed, not counted:\n%s", shown)
	}
}

// A technique's record says why each finding is associated with it.
func TestAttackTabStatesTheBasis(t *testing.T) {
	view := &audit.View{Results: []audit.CheckView{{Conditions: []audit.ConditionView{{
		Key: "firewall.ufw_inactive", Result: finding.ResultFail,
		Finding: &audit.FindingView{Title: "Firewall is inactive", Severity: "HIGH",
			Attack: []finding.Technique{{ID: "T1686", Name: "Disable or Modify System Firewall",
				Basis: []string{"CWE-284 relates to CAPEC-1, which CAPEC 3.9 maps to this technique"}}}},
	}}}}}
	tab, ok := attackTab(view)
	if !ok {
		t.Fatal("no technique record")
	}
	var shown string
	for _, f := range tab.Records[0].Fields {
		if strings.HasPrefix(f.Label, "triggered by") {
			shown = f.Value
		}
	}
	if !strings.Contains(shown, "associated because: CWE-284 relates to CAPEC-1") {
		t.Errorf("the basis is not shown:\n%s", shown)
	}
}

// The Findings tab's detail of a finding carries the weakness with MITRE's
// description and the labeled CVSS, or the reason no weakness applies.
func TestFindingRecordCarriesWeaknessAndCVSS(t *testing.T) {
	cond := audit.ConditionView{Key: "permissions.world_writable_file", Result: finding.ResultFail,
		Finding: &audit.FindingView{Title: "World-writable file", Severity: "HIGH",
			Weakness: &finding.Weakness{ID: "CWE-732", Name: "Incorrect Permission Assignment for Critical Resource",
				Description: "The product specifies permissions for a security-critical resource in a way that allows it to be read or modified by unintended actors.",
				Usage:       "Allowed-with-Review", URL: "https://cwe.mitre.org/data/definitions/732.html",
				Lineage: []finding.WeaknessAncestor{
					{ID: "CWE-284", Name: "Improper Access Control", Abstraction: "Pillar"},
					{ID: "CWE-285", Name: "Improper Authorization", Abstraction: "Class"},
				}},
			CVSS: &finding.CVSSScore{Version: "4.0", Vector: "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", Score: 8.4, Severity: "HIGH",
				Source: "registry", Nomenclature: "CVSS-B", Basis: "baseline for the condition, not measured on this host"}}}
	item := conditionRecord(cond, false)
	weakness := field(item, "weakness")
	for _, want := range []string{"CWE-732 Incorrect Permission Assignment", "Allowed-with-Review",
		"\nCWE-284 Improper Access Control (Pillar)\n> CWE-285 Improper Authorization (Class)\n> CWE-732 Incorrect Permission Assignment for Critical Resource",
		"unintended actors", "cwe.mitre.org"} {
		if !strings.Contains(weakness, want) {
			t.Errorf("weakness %q lacks %q", weakness, want)
		}
	}
	if baseline := field(item, "CVSS baseline"); !strings.Contains(baseline, "8.4 HIGH") || !strings.Contains(baseline, "CVSS-B v4.0") || !strings.Contains(baseline, "not measured on this host") {
		t.Errorf("CVSS %q is not shown with its label", baseline)
	}
	if host, raised := field(item, "CVSS on this host"), field(item, "triggered by"); !strings.Contains(host, "no rule of this finding reads the host") ||
		!strings.Contains(raised, "severity  HIGH, the registry's rating for this rule") {
		t.Errorf("a finding with no rule shows host score %q and is raised by %q", host, raised)
	}
	if got := field(item, "known exploited in its class"); got != "" {
		t.Errorf("a finding whose class has no count shows %q", got)
	}
	cond.Finding.KnownExploitedInClass = 3
	if got := field(conditionRecord(cond, false), "known exploited in its class"); got != audit.ClassExploitedText(*cond.Finding) || !strings.Contains(got, "3 vulnerabilities known to be exploited are of CWE-732") {
		t.Errorf("a finding whose class counts 3 shows %q", got)
	}
	cond.Finding.KnownExploitedInClass = 0

	cond.Finding.Host = &finding.HostScore{
		CVSS: &finding.CVSSScore{Version: "4.0", Vector: "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/MPR:H", Score: 6.9,
			Severity: "MEDIUM", Source: "host evidence", Nomenclature: "CVSS-BE", Basis: "Modified Base metrics derived from evidence recorded on this host"},
		Modified: []finding.ModifiedMetric{{Metric: "MPR", Value: "H", Fact: finding.Fact{Name: "reach", Value: "root-only"},
			Because: "only root can reach the file", Carried: 2, Subjects: 2}},
	}
	cond.Finding.Severity = "MEDIUM"
	item = conditionRecord(cond, false)
	for _, want := range []string{"6.9 MEDIUM  CVSS-BE v4.0", "MPR:H from reach root-only on 2 of 2 subjects: only root can reach the file"} {
		if host := field(item, "CVSS on this host"); !strings.Contains(host, want) {
			t.Errorf("host score %q lacks %q", host, want)
		}
	}
	if raised := field(item, "triggered by"); !strings.Contains(raised, "severity  MEDIUM, the CVSS-BE severity on this host; the registry rates the rule HIGH") {
		t.Errorf("a modified finding is raised by %q", raised)
	}
	cond.Finding.Host = nil
	cond.Finding.Severity = "HIGH"

	cond.Finding.Weakness = nil
	cond.Finding.NoWeakness = "No entry describes this."
	if got := field(conditionRecord(cond, false), "weakness"); got != "none\nNo entry describes this." {
		t.Errorf("a finding with no weakness shows %q", got)
	}

	cond.Finding.Attack = nil
	cond.Finding.NoTechnique = "None describes this."
	item = conditionRecord(cond, false)
	if got := field(item, "MITRE ATT&CK, made available by this finding"); got != "none\nNone describes this." || field(item, "mitigations") != "" {
		t.Errorf("a finding no technique applies to shows %q and the mitigations %q", got, field(item, "mitigations"))
	}
}

// The summary says why the host was not identified and which rules the audit
// applied, and nothing of either where the view states neither.
func TestSummaryStatesTheRulesAndTheHost(t *testing.T) {
	values := func(view audit.View) map[string]string {
		got := make(map[string]string)
		for _, line := range summaryLines(&view) {
			got[line.Label] = line.Value
		}
		return got
	}
	fallback := audit.View{
		SystemInfoError: "osfingerprint: hostname: refused",
		Rules:           &audit.Rules{Families: []registry.Distro{registry.DistroGeneric}, Fallback: "no os-release at /etc/os-release or /usr/lib/os-release"},
	}
	got := values(fallback)
	if want := "not identified: osfingerprint: hostname: refused"; got["system"] != want {
		t.Errorf("system: %q, want %q", got["system"], want)
	}
	if want := "generic Linux rules alone: no os-release at /etc/os-release or /usr/lib/os-release"; got["rules"] != want {
		t.Errorf("rules: %q, want %q", got["rules"], want)
	}
	if got := values(audit.View{}); got["system"] != "" || got["rules"] != "" {
		t.Errorf("an empty view states %q and %q", got["system"], got["rules"])
	}
}

// The summary names the data the counts of known-exploited vulnerabilities by
// weakness class were read from, or why they were not read, and nothing for
// an audit not given them.
func TestSummaryNamesTheCatalog(t *testing.T) {
	value := func(view audit.View) string {
		for _, line := range summaryLines(&view) {
			if line.Label == "known exploited" {
				return line.Value
			}
		}
		return ""
	}
	read := dataset.Use{Provenance: dataset.Provenance{ID: "kev", Version: "2026.11.21", DataDate: "2026-11-21", State: dataset.StateCurrent}}
	notRead := dataset.Use{Provenance: dataset.Provenance{ID: "kev"}, NotDone: "kev is not held"}
	for want, view := range map[string]audit.View{
		"kev, 2026.11.21, data of 2026-11-21, current": {KnownExploited: &read},
		"not read: kev is not held":                    {KnownExploited: &notRead},
		"":                                             {},
	} {
		if got := value(view); got != want {
			t.Errorf("the summary says %q, want %q", got, want)
		}
	}
}

// The Software tab shows what a package's manager states of it, and for an
// entry with a name and a version alone shows only those.
// The System tab lists what the match found in each unit of the system
// under the unit's name and version, with the weaknesses the detail read
// states, and lists nothing of a match that found none there, was not read,
// was not made, or judged no system.
func TestSystemTabStatesTheMatch(t *testing.T) {
	system := osfingerprint.SystemView{OS: "windows", Hostname: "host", Platform: "Microsoft Windows 11 Home", PlatformVersion: "10.0.26300.10075"}
	_, v := windowsMatch(true)
	v.Packages[0].Vulnerabilities[0].Detail = &vulnrecord.Detail{CWE: []string{"CWE-416", "CWE-787"}}
	tab := systemTab(system, &v)
	if got := listed(tab.Records[0], "vulnerabilities of Microsoft Windows 11 Home 10.0.26300.10075"); got != "CVE-2026-1  "+vulnmatch.StatusUnversioned+"  Important  CWE-416, CWE-787  KB5132043" || len(tab.Records[0].References) != 1 {
		t.Errorf("the System tab lists %q in %+v", got, tab.Records[0].References)
	}
	// One weakness is listed as it is, and only a unit of the system that
	// something was found in has a group.
	v.Packages[0].Vulnerabilities[0].Detail.CWE = []string{"CWE-416"}
	v.Packages = append(v.Packages,
		vulnmatch.PackageMatches{Package: "An Application", Installed: "1.0", Vulnerabilities: v.Packages[0].Vulnerabilities},
		vulnmatch.PackageMatches{Package: "Windows Subsystem for Linux", Installed: "2.6.3", System: true})
	record := systemTab(system, &v).Records[0]
	if got := listed(record, "vulnerabilities of Microsoft Windows 11 Home 10.0.26300.10075"); got != "CVE-2026-1  "+vulnmatch.StatusUnversioned+"  Important  CWE-416  KB5132043" || len(record.References) != 1 {
		t.Errorf("the System tab lists %q in %+v", got, record.References)
	}
	_, clear := windowsMatch(false)
	for name, vulns := range map[string]*vulnmatch.View{
		"nothing found": &clear,
		"no match read": nil,
		"no match made": {Use: dataset.Use{NotDone: "msrc-windows is not held"}},
		"no system":     {Use: dataset.Use{Provenance: dataset.Provenance{ID: "osv-ubuntu"}}},
	} {
		if got := systemTab(system, vulns).Records[0].References; got != nil {
			t.Errorf("%s: the System tab lists %+v", name, got)
		}
	}
}

// Every reference of the System and Software tabs leads to the record of
// the Vulnerabilities tab that is of its vulnerability in its unit, for a
// match of packages and for one of the system, so the browser opens the
// report and enter on a reference opens that record.
func TestReferencesLeadToTheirVulnerability(t *testing.T) {
	software, system := inventory(), osfingerprint.SystemView{OS: "windows", Hostname: "host"}
	packages := matchedView()
	packages.Order = "dpkg"
	// The same vulnerability in two units is two records, each led to by
	// its own unit's reference.
	packages.Packages[0].Vulnerabilities = append(packages.Packages[0].Vulnerabilities, packages.Packages[1].Vulnerabilities[0])
	apps, windows := windowsMatch(true)
	for name, src := range map[string]BrowserSource{
		"packages": {Software: &software, Vulns: &packages},
		"system":   {System: &system, Software: &apps, Vulns: &windows},
	} {
		report := BrowserReport(src)
		if err := report.Check(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if followed := followedReferences(t, report); followed < len(src.Vulns.InOrder()) {
			t.Errorf("%s: %d references lead to a record, of a match of %d vulnerabilities", name, followed, len(src.Vulns.InOrder()))
		}
	}
}

// A vulnerability's record is named by the vulnerability, its unit's name
// and version, and whether the unit is of the system, so records that differ
// in any one of them have keys that differ.
func TestVulnerabilityKeyNamesOneRecord(t *testing.T) {
	unit := vulnmatch.PackageMatches{Package: "openssl", Installed: "3.0.2-1"}
	named, version, system := unit, unit, unit
	named.Package, version.Installed, system.System = "bash", "3.0.2-2", true
	keys := []string{vulnerabilityKey("CVE-2026-1", unit.Package, unit.Installed, unit.System), vulnerabilityKey("CVE-2026-2", unit.Package, unit.Installed, unit.System), vulnerabilityKey("CVE-2026-1", named.Package, named.Installed, named.System),
		vulnerabilityKey("CVE-2026-1", version.Package, version.Installed, version.System), vulnerabilityKey("CVE-2026-1", system.Package, system.Installed, system.System)}
	slices.Sort(keys)
	if len(slices.Compact(keys)) != 5 {
		t.Errorf("the keys are %q", keys)
	}
}

// followedReferences counts the references of report's System and Software
// tabs, each of which must lead to the record of the Vulnerabilities tab
// that names its vulnerability and the unit of the group it is listed in.
func followedReferences(t *testing.T, report tui.Report) int {
	t.Helper()
	at := slices.IndexFunc(report.Tabs, func(tab tui.Tab) bool { return tab.ID == tui.TabVulnerabilities })
	byKey := map[string]tui.Record{}
	for _, r := range report.Tabs[at].Records {
		byKey[r.Key] = r
	}
	followed := 0
	for _, tab := range report.Tabs[:at] {
		for _, r := range tab.Records {
			for _, group := range r.References {
				for _, reference := range group.References {
					id, _, _ := strings.Cut(reference.Text, "  ")
					target, held := byKey[reference.Key]
					if unit := target.Fields; reference.Tab != tui.TabVulnerabilities || !held || !strings.HasPrefix(target.Title, id+"  ") || !unitNamed(r, group, unit[0].Value) {
						t.Errorf("%q of %s, %q leads to %q", r.Title, tab.Name, reference.Text, target.Title)
					}
					followed++
				}
			}
		}
	}
	return followed
}

// unitNamed reports whether unit, the unit a record of the Vulnerabilities
// tab is of, is the one r's group lists: the unit a System group's label
// names, or the source package of a Software record, which is the record's
// own name where its manager states no source.
func unitNamed(r tui.Record, group tui.ReferenceGroup, unit string) bool {
	if strings.HasPrefix(group.Label, "vulnerabilities of ") {
		return strings.HasPrefix(group.Label, "vulnerabilities of "+unit+" ")
	}
	source := field(r, "source package")
	return unit == source || (source == "" && unit == r.Title)
}

// The System tab states the kernel installed above the running one as the
// system states it, and nothing where there is none; what a match says of a
// newer kernel is the Vulnerabilities tab's to show.
func TestSystemTabStatesTheNewerKernel(t *testing.T) {
	running := softwarelist.SoftwareEntry{Name: "kernel-core", Version: "6.19.10-300.fc44", Manager: softwarelist.ManagerRPM, Kernel: "6.19.10-300.fc44.x86_64"}
	newer := softwarelist.SoftwareEntry{Name: "kernel-core", Version: "7.3.6-200.fc44", Manager: softwarelist.ManagerRPM, Kernel: "7.3.6-200.fc44.x86_64"}
	system := osfingerprint.SystemView{OS: "linux", Hostname: "host", Platform: "fedora", PlatformVersion: "44", KernelVersion: "6.19.10-300.fc44.x86_64",
		Kernels: &osfingerprint.Kernels{Installed: []softwarelist.SoftwareEntry{running, newer}}}
	v := vulnmatch.View{Use: dataset.Use{Provenance: dataset.Provenance{ID: "fedora-updates"}}, Packages: []vulnmatch.PackageMatches{},
		Systems: []vulnmatch.System{{Name: "kernel-core", Installed: "6.19.10-300.fc44", Kernel: "6.19.10-300.fc44.x86_64",
			Newer: &vulnmatch.NewerKernel{Installed: "7.3.6-200.fc44", Fixed: []string{"FEDORA-2026-1"}}}}}
	record := systemTab(system, &v).Records[0]
	if got := field(record, "kernel awaiting a restart"); got != "kernel-core 7.3.6-200.fc44 (7.3.6-200.fc44.x86_64)" {
		t.Errorf("the System tab states %q", got)
	}
	if got := field(record, "newer kernel"); got != "" {
		t.Errorf("the System tab states the match's newer kernel: %q", got)
	}
	system.Kernels.Installed = system.Kernels.Installed[:1]
	if got := field(systemTab(system, &v).Records[0], "kernel awaiting a restart"); got != "" {
		t.Errorf("with no newer kernel, the System tab states %q", got)
	}
}

func TestSoftwareTabShowsWhatTheManagerStates(t *testing.T) {
	tab := softwareTab(softwarelist.SoftwareView{Packages: []softwarelist.SoftwareEntry{
		{Name: "bash", Version: "5.2.15-2+b13", Manager: softwarelist.ManagerDpkg, Architecture: "amd64", Source: "bash", SourceVersion: "5.2.15-2"},
		{Name: "Some Application", Version: "1.2"},
		{Name: "Example Editor", Version: "4.2.1", Publisher: "Example Software Ltd", PublisherID: "AB12CD34EF", Addresses: []string{"https://editor.example/", "https://help.example/"},
			Origin: "identified_developer", Path: "/Applications/Example Editor.app/Contents/Helper.app", Component: true},
		{Name: "core22", Version: "20261022", Manager: softwarelist.ManagerSnap, Revision: "3129", Disabled: true, Publisher: "canonical", Path: "/snap/core22/3129"},
		{Name: "core22", Version: "20261106", Manager: softwarelist.ManagerSnap, Revision: "3177", Publisher: "canonical", Path: "/snap/core22/3177"},
	}}, nil)
	if len(tab.Records) != 5 {
		t.Fatalf("%d records, want 5", len(tab.Records))
	}

	labels := func(r tui.Record) string {
		var out []string
		for _, f := range r.Fields {
			out = append(out, f.Label+"="+f.Value)
		}
		return strings.Join(out, "; ")
	}
	wantPackage := "name=bash; version=5.2.15-2+b13; architecture=amd64; package manager=dpkg; source package=bash; source version=5.2.15-2"
	if got := labels(tab.Records[0]); got != wantPackage {
		t.Errorf("a package's fields are %q, want %q", got, wantPackage)
	}
	if got := labels(tab.Records[1]); got != "name=Some Application; version=1.2" {
		t.Errorf("an application's fields are %q, want its name and version alone", got)
	}
	wantStated := "name=Example Editor; version=4.2.1; publisher=Example Software Ltd; publisher identifier=AB12CD34EF; addresses=https://editor.example/\nhttps://help.example/; " +
		"obtained from=identified_developer; path=/Applications/Example Editor.app/Contents/Helper.app; part of other software=yes"
	if got := labels(tab.Records[2]); got != wantStated {
		t.Errorf("an application's fields are %q, want %q", got, wantStated)
	}
	wantDisabled := "name=core22; version=20261022; revision=3129; disabled=yes; package manager=snap; publisher=canonical; path=/snap/core22/3129"
	if got := labels(tab.Records[3]); got != wantDisabled || tab.Records[3].Subtitle.String() != "20261022 (revision 3129), disabled" {
		t.Errorf("a disabled revision's fields are %q under %q, want %q", got, tab.Records[3].Subtitle.String(), wantDisabled)
	}
	wantInUse := "name=core22; version=20261106; revision=3177; package manager=snap; publisher=canonical; path=/snap/core22/3177"
	if got := labels(tab.Records[4]); got != wantInUse || tab.Records[4].Subtitle.String() != "20261106 (revision 3177)" {
		t.Errorf("the revision in use has fields %q under %q, want %q", got, tab.Records[4].Subtitle.String(), wantInUse)
	}
}

// A snap's record states the release of the packages it was built from and
// each of them, with its architecture where the snap states one, or that
// they are of no release it names, or why it lists none.
func TestSoftwareTabShowsWhatASnapCarries(t *testing.T) {
	snap := func(c softwarelist.Carried) softwarelist.SoftwareEntry {
		return softwarelist.SoftwareEntry{Name: "core22", Version: "20261106", Manager: softwarelist.ManagerSnap, Revision: "3177", Carries: &c}
	}
	packages := []softwarelist.SoftwareEntry{
		{Name: "adduser", Version: "3.118ubuntu5", Manager: softwarelist.ManagerDpkg},
		{Name: "libaom3", Version: "3.13.1-2ubuntu0.1", Manager: softwarelist.ManagerDpkg, Architecture: "i386"},
	}
	tab := softwareTab(softwarelist.SoftwareView{Packages: []softwarelist.SoftwareEntry{
		snap(softwarelist.Carried{Distribution: "ubuntu", Release: "22.04", Packages: packages}),
		snap(softwarelist.Carried{Packages: packages[:1]}),
		snap(softwarelist.Carried{NotListed: "its manifest lists no package"}),
	}}, nil)
	inside := func(r tui.Record) string {
		var out []string
		for _, f := range r.Fields {
			if strings.HasPrefix(f.Label, "packages inside") {
				out = append(out, f.Label+"="+f.Value+strings.Join(f.Lines, ","))
			}
		}
		return strings.Join(out, "; ")
	}
	for i, want := range []string{
		"packages inside are of=ubuntu 22.04; packages inside=adduser 3.118ubuntu5,libaom3:i386 3.13.1-2ubuntu0.1",
		"packages inside are of=a release it does not name; packages inside=adduser 3.118ubuntu5",
		"packages inside=none listed: its manifest lists no package",
	} {
		if got := inside(tab.Records[i]); got != want {
			t.Errorf("record %d states %q, want %q", i, got, want)
		}
	}
}

// A report that holds no datasets offers no Datasets tab, so every report but
// owatch data status's opens as it did; one that does offers it, and a run
// of that module alone opens on it.
func TestDatasetsTabOnlyWhenHeld(t *testing.T) {
	for _, src := range []BrowserSource{{Title: "audit"}, {Title: "all", Modules: []ModuleNote{{Name: selection.NameOS}}}} {
		for _, tab := range BrowserReport(src).Tabs {
			if tab.ID == tui.TabDatasets {
				t.Errorf("%s offers a Datasets tab", src.Title)
			}
		}
	}
	report := BrowserReport(BrowserSource{
		Datasets: &dataset.View{Store: "/store", Datasets: []dataset.Row{{Provenance: dataset.Provenance{ID: "kev", State: dataset.StateNotHeld}}}},
		Modules:  []ModuleNote{{Name: selection.NameDatasets, Result: finding.ResultInformational}},
	})
	if report.Start != tui.TabDatasets {
		t.Errorf("opens on %q, want the datasets", report.Start)
	}
	empty := datasetsTab(&dataset.View{Store: "/store"}, nil)
	if len(empty.Records) != 0 || !strings.Contains(empty.Note, "/store holds none") {
		t.Errorf("an empty store gave %+v", empty)
	}
}

// What an elevated run installed from the operator's store is the first
// record, with the same sentences the text report prints, and the tab needs
// attention when the operator has something to do. A report with the record
// and no store's datasets, as every report but status's is, offers the tab
// with the record alone; one with neither offers no tab.
func TestDatasetsTabSaysWhatWasInstalled(t *testing.T) {
	refused := &dataset.Operator{Store: "/home/a/store", Installed: []string{"kev"}, Refused: []dataset.Refusal{{ID: "epss", Reason: "it is a link"}}, Advice: "run import"}
	tab := datasetsTab(&dataset.View{Store: "/store", Datasets: []dataset.Row{{Provenance: dataset.Provenance{ID: "kev", State: dataset.StateCurrent}}}}, refused)
	if len(tab.Records) != 2 || tab.Records[0].Title != "from the operator" || tab.Records[1].Title != "kev" || !tab.Attention {
		t.Fatalf("tab %+v, want the operator's record ahead of the dataset's, needing attention", tab)
	}
	var got []string
	for _, f := range tab.Records[0].Fields {
		got = append(got, f.Value)
	}
	if !slices.Equal(got, refused.Lines()) {
		t.Errorf("the record says %q, want %q", got, refused.Lines())
	}
	if plain := datasetsTab(&dataset.View{Store: "/store", Datasets: []dataset.Row{{Provenance: dataset.Provenance{ID: "kev", State: dataset.StateCurrent}}}}, nil); len(plain.Records) != 1 || plain.Attention {
		t.Errorf("with nothing from an operator: %+v", plain)
	}

	installed := &dataset.Operator{Store: "/home/a/store", Installed: []string{"kev"}}
	for _, src := range []BrowserSource{
		{Title: "software", Operator: installed, Modules: []ModuleNote{{Name: selection.NameSoftware}}},
		AuditSource("audit", audit.View{Operator: refused}, ""),
	} {
		at := slices.IndexFunc(BrowserReport(src).Tabs, func(tab tui.Tab) bool { return tab.ID == tui.TabDatasets })
		if at < 0 {
			t.Fatalf("%s offers no Datasets tab", src.Title)
		}
		tab := BrowserReport(src).Tabs[at]
		if len(tab.Records) != 1 || tab.Records[0].Title != "from the operator" || tab.Note != "" || tab.Attention != src.Operator.NeedsAction() {
			t.Errorf("%s: Datasets tab %+v", src.Title, tab)
		}
	}
}

// A held dataset's record gives the date of its data and, after it, the
// version its source gives the data; a record whose check notes something of
// its data gives the note after the standing; and one whose data states when
// its newest record was published names its date as the newest change and
// gives the publication after it.
func TestDatasetsTabShowsTheData(t *testing.T) {
	for _, tt := range []struct {
		row  dataset.Provenance
		want string
	}{
		{dataset.Provenance{ID: "kev", State: dataset.StateCurrent, DataDate: "2026-11-23", Version: "2026.11.23"},
			"state=current; date of the data=2026-11-23; version=2026.11.23; store=/store"},
		{dataset.Provenance{ID: "msrc-windows", State: dataset.StateCurrent, Standing: "a standing", Note: "Windows 11 Version 26H2 for x64-based Systems"},
			"state=current; standing=a standing; note=Windows 11 Version 26H2 for x64-based Systems; store=/store"},
		{dataset.Provenance{ID: "osv-debian", State: dataset.StateCurrent, DataDate: "2026-11-20", NewestPublished: "2026-08-31", Version: "Debian:11"},
			"state=current; date of the data=2026-11-20 (newest change); newest record published=2026-08-31; version=Debian:11; store=/store"},
	} {
		tab := datasetsTab(&dataset.View{Store: "/store", Datasets: []dataset.Row{{Provenance: tt.row}}}, nil)
		var got []string
		for _, f := range tab.Records[0].Fields {
			got = append(got, f.Label+"="+f.Value)
		}
		if strings.Join(got, "; ") != tt.want {
			t.Errorf("%s: the record's fields are %q, want %q", tt.row.ID, strings.Join(got, "; "), tt.want)
		}
	}
}

// The System tab states the package that installs the running kernel, and how
// many install another with each of them, as the system states them, none
// counted as none, and neither of a system whose kernel packages were not
// collected or not read.
func TestSystemTabStatesTheKernelPackages(t *testing.T) {
	system := osfingerprint.SystemView{OS: "linux", Hostname: "host", PlatformVersion: "12.15", KernelVersion: "6.1.0-57-amd64"}
	record := systemTab(system, nil).Records[0]
	if pkg, others := field(record, "kernel package"), field(record, "kernels installed, not running"); pkg != "" || others != "" {
		t.Errorf("with no kernel packages collected the tab states %q and %q", pkg, others)
	}
	system.Kernels = &osfingerprint.Kernels{Installed: []softwarelist.SoftwareEntry{
		{Name: "linux-image-6.1.0-56-amd64", Version: "6.1.190-1", Kernel: "6.1.0-56-amd64"},
		{Name: "linux-image-6.1.0-57-amd64", Version: "6.1.192-3", Kernel: "6.1.0-57-amd64"},
		{Name: "linux-image-6.1.0-58-amd64", Version: "6.1.193-1", Kernel: "6.1.0-58-amd64"},
	}}
	record = systemTab(system, nil).Records[0]
	if got := field(record, "kernel package"); got != "linux-image-6.1.0-57-amd64 6.1.192-3" {
		t.Errorf("the kernel package is %q", got)
	}
	if got := field(record, "kernels installed, not running"); got != "2\nlinux-image-6.1.0-56-amd64 6.1.190-1 (6.1.0-56-amd64)\nlinux-image-6.1.0-58-amd64 6.1.193-1 (6.1.0-58-amd64)" {
		t.Errorf("the kernels not running are %q", got)
	}
	system.Kernels = &osfingerprint.Kernels{}
	if got := field(systemTab(system, nil).Records[0], "kernels installed, not running"); got != "0" {
		t.Errorf("with no kernel installed beside the running one the tab states %q", got)
	}
	system.Kernels = &osfingerprint.Kernels{NotRead: "dpkg-query: not found"}
	if got := field(systemTab(system, nil).Records[0], "kernels installed, not running"); got != "" {
		t.Errorf("with the packages not read the tab states %q", got)
	}
}

// The System tab states the support of the release as the text does: the
// release, then each phase under its own name, and the vendor's page when a
// date is an estimate, or why nothing is stated.
func TestSystemTabStatesTheSupportOfTheRelease(t *testing.T) {
	system := osfingerprint.SystemView{OS: "linux", Hostname: "h", PlatformVersion: "12",
		Support: &osfingerprint.Support{Release: "Debian 12 (Bookworm)", Phases: []osfingerprint.Phase{
			{Name: "Debian LTS", Ends: "2028-06-30", Source: "Debian's distro-info-data", By: "Debian"}}}}
	record := systemTab(system, nil).Records[0]
	if got := field(record, "release"); got != "Debian 12 (Bookworm)" {
		t.Errorf("release: %q", got)
	}
	if got := field(record, "Debian LTS"); got != "ends 2028-06-30 (from Debian)" {
		t.Errorf("Debian LTS: %q", got)
	}
	system.Support.VendorPage = "https://wiki.debian.org/DebianReleases"
	system.Support.Phases = append(system.Support.Phases, osfingerprint.Phase{Name: "ELTS", Ends: "2033-06-30", Source: "endoflife.date", Estimate: true})
	record = systemTab(system, nil).Records[0]
	if got := field(record, "ELTS"); got != "ends 2033-06-30 (estimate)" {
		t.Errorf("ELTS: %q", got)
	}
	if got := field(record, "vendor's lifecycle page"); got != "https://wiki.debian.org/DebianReleases" {
		t.Errorf("vendor's lifecycle page: %q", got)
	}
	system.Support = &osfingerprint.Support{NotStated: "lifecycle is not held"}
	if got := field(systemTab(system, nil).Records[0], "release support"); got != "not stated: lifecycle is not held" {
		t.Errorf("release support: %q", got)
	}
}

// The System tab states the repositories APT installs from in one field, one
// a line, or why APT could not be asked, and nothing on a host APT does not
// manage.
func TestSystemTabStatesThePackageRepositories(t *testing.T) {
	system := osfingerprint.SystemView{OS: "linux", Hostname: "host", Platform: "debian", PlatformVersion: "11.11",
		Repositories: &osfingerprint.Repositories{Listed: []softwarelist.Repository{
			{URI: "http://deb.debian.org/debian", Suite: "bullseye", Components: []string{"main"}},
			{URI: "https://deb.freexian.com/extended-lts", Suite: "bullseye", Components: []string{"contrib", "main", "non-free"}},
		}}}
	want := "http://deb.debian.org/debian bullseye main\nhttps://deb.freexian.com/extended-lts bullseye contrib main non-free"
	if got := field(systemTab(system, nil).Records[0], "package repositories"); got != want {
		t.Errorf("the System tab states %q", got)
	}
	system.Repositories = &osfingerprint.Repositories{NotRead: "apt-get: exit status 100"}
	if got := field(systemTab(system, nil).Records[0], "package repositories"); got != "not read: apt-get: exit status 100" {
		t.Errorf("with APT not asked, the System tab states %q", got)
	}
	system.Repositories = nil
	if got := field(systemTab(system, nil).Records[0], "package repositories"); got != "" {
		t.Errorf("with no APT, the System tab states %q", got)
	}
}

// The System tab states the releases the host's snaps list packages of in
// one field, one a line, or why the snaps could not be read, and nothing on
// a host whose snaps name none.
func TestSystemTabStatesTheSnapReleases(t *testing.T) {
	system := osfingerprint.SystemView{OS: "linux", Hostname: "host", Platform: "ubuntu", PlatformVersion: "24.04",
		Snaps: &osfingerprint.SnapReleases{Listed: []softwarelist.Release{{Distribution: "ubuntu", Release: "20.04"}, {Distribution: "ubuntu", Release: "22.04"}}}}
	if got := field(systemTab(system, nil).Records[0], "snap packages of"); got != "ubuntu 20.04\nubuntu 22.04" {
		t.Errorf("the System tab states %q", got)
	}
	system.Snaps = &osfingerprint.SnapReleases{NotRead: "snap: exit status 1"}
	if got := field(systemTab(system, nil).Records[0], "snap packages of"); got != "not read: snap: exit status 1" {
		t.Errorf("with the snaps not read, the System tab states %q", got)
	}
	system.Snaps = nil
	if got := field(systemTab(system, nil).Records[0], "snap packages of"); got != "" {
		t.Errorf("with no release named, the System tab states %q", got)
	}
}

// The System tab states the host's ESU license as the text does, and nothing
// on a host the program does not cover.
func TestSystemTabStatesTheESULicense(t *testing.T) {
	system := osfingerprint.SystemView{OS: "windows", Hostname: "host", PlatformVersion: "10.0.19045.6456", ESU: &osfingerprint.ESULicense{Licensed: []int{2}}}
	if got := field(systemTab(system, nil).Records[0], "extended security updates"); got != "licensed for year 2" {
		t.Errorf("the System tab states %q", got)
	}
	system.ESU = nil
	if got := field(systemTab(system, nil).Records[0], "extended security updates"); got != "" {
		t.Errorf("a host the program does not cover states %q", got)
	}
}

// The System tab states the FreeBSD base system as the text does, and
// nothing on another host.
func TestSystemTabStatesTheFreeBSDBase(t *testing.T) {
	system := osfingerprint.SystemView{OS: "freebsd", Hostname: "host", PlatformVersion: "15.1-release",
		FreeBSD: &osfingerprint.FreeBSDBase{Userland: "15.1-RELEASE-p8", KernelRunning: "15.1-RELEASE", KernelInstalled: "15.1-RELEASE-p8"}}
	record := systemTab(system, nil).Records[0]
	for label, want := range map[string]string{"userland": "15.1-RELEASE-p8", "kernel running": "15.1-RELEASE", "kernel installed": "15.1-RELEASE-p8"} {
		if got := field(record, label); got != want {
			t.Errorf("the System tab states %s %q, want %q", label, got, want)
		}
	}
	system.FreeBSD = nil
	if got := field(systemTab(system, nil).Records[0], "userland"); got != "" {
		t.Errorf("a host that is not FreeBSD states %q", got)
	}
}

// The System tab counts the packages a FreeBSD base system is installed as and
// lists each, or says why they were not read.
func TestSystemTabListsTheBasePackages(t *testing.T) {
	base := &osfingerprint.FreeBSDBase{Userland: "15.1-RELEASE", KernelRunning: "15.1-RELEASE", KernelInstalled: "15.1-RELEASE",
		Packages: []softwarelist.SoftwareEntry{{Name: "FreeBSD-kernel-generic", Version: "15.1", Manager: softwarelist.ManagerPkg, Source: "base/FreeBSD-kernel-generic"}}}
	system := osfingerprint.SystemView{OS: "freebsd", Hostname: "host", PlatformVersion: "15.1-release", FreeBSD: base}
	if got := field(systemTab(system, nil).Records[0], basePackagesField); got != "1\nFreeBSD-kernel-generic 15.1" {
		t.Errorf("the System tab lists %q", got)
	}
	base.Packages, base.PackagesNotRead = nil, "pkg query: exit status 1"
	if got := field(systemTab(system, nil).Records[0], basePackagesField); got != "not read: pkg query: exit status 1" {
		t.Errorf("with the packages not read the System tab states %q", got)
	}
}

// The System tab states a repository whose address held a login as the text
// does: without it, with that it held one and where it is configured.
func TestSystemTabStatesARepositorysLoginWithoutShowingIt(t *testing.T) {
	system := osfingerprint.SystemView{OS: "linux", Hostname: "host", Platform: "debian", PlatformVersion: "11.11",
		Repositories: &osfingerprint.Repositories{Listed: []softwarelist.Repository{{URI: "https://repo.example/debian/", Suite: "stable", Components: []string{"main"},
			Login: softwarelist.LoginUser, ConfiguredAt: []string{"/etc/apt/sources.list:9"}}}}}
	want := "https://repo.example/debian/ stable main; its address holds a user name, not shown, configured at /etc/apt/sources.list:9"
	if got := field(systemTab(system, nil).Records[0], "package repositories"); got != want {
		t.Errorf("the System tab states %q", got)
	}
}

// The System tab states the WSL a host runs under and its package's version
// as the text does, and nothing on a host that is not under WSL.
func TestSystemTabStatesTheWSL(t *testing.T) {
	system := osfingerprint.SystemView{OS: "linux", Hostname: "host", Platform: "ubuntu", PlatformVersion: "22.04",
		WSL: &osfingerprint.WSL{Kernel: osfingerprint.WSLKernelMicrosoft, Upstream: "6.18.58", Release: "6.18.58.1", Package: "3.0.5.0"}}
	if got := field(systemTab(system, nil).Records[0], "wsl"); got != "version 2, Microsoft's kernel, built on Linux 6.18.58" {
		t.Errorf("the System tab states %q", got)
	}
	if got := field(systemTab(system, nil).Records[0], "wsl package"); got != "3.0.5.0" {
		t.Errorf("the System tab states the package as %q", got)
	}
	system.WSL = nil
	for _, name := range []string{"wsl", "wsl package"} {
		if got := field(systemTab(system, nil).Records[0], name); got != "" {
			t.Errorf("with no WSL, the System tab states %q as %q", name, got)
		}
	}
}

// The System tab states the container a host is as the text does, and
// nothing on a host that is not told as one.
func TestSystemTabStatesTheContainer(t *testing.T) {
	system := osfingerprint.SystemView{OS: "linux", Hostname: "host", Platform: "debian", PlatformVersion: "12.15",
		Container: &osfingerprint.Container{Runtime: osfingerprint.ContainerDocker}}
	if got := field(systemTab(system, nil).Records[0], "container"); got != "Docker, which runs its host's kernel" {
		t.Errorf("the System tab states %q", got)
	}
	system.KernelBuild = &osfingerprint.KernelBuild{Distribution: osfingerprint.KernelUbuntu, Version: "7.0.0-44.44", Flavour: "generic", Upstream: "7.0.14"}
	if got := field(systemTab(system, nil).Records[0], "kernel build"); got != "Ubuntu 7.0.0-44.44, flavour generic, built on Linux 7.0.14" {
		t.Errorf("the System tab states the kernel's build as %q", got)
	}
	system.Container, system.KernelBuild = nil, nil
	for _, name := range []string{"container", "kernel build"} {
		if got := field(systemTab(system, nil).Records[0], name); got != "" {
			t.Errorf("with no container, the System tab states %q as %q", name, got)
		}
	}
}

// A condition's record carries what it rests on, worded as the text report
// words it.
func TestFindingRecordCarriesRestsOn(t *testing.T) {
	item := conditionRecord(audit.ConditionView{Key: "firewall.ufw_inactive", Result: finding.ResultPass, RestsOn: []finding.RestsOn{
		{Kind: finding.RestPackage, Name: "ufw", Manager: "dpkg", File: "/usr/sbin/ufw"},
		{Kind: finding.RestComponent, Name: "netfilter", Title: "The Linux kernel's packet filter"},
	}}, false)
	want := "package ufw (dpkg), which installs /usr/sbin/ufw\ncomponent netfilter: The Linux kernel's packet filter"
	if got := field(item, "rests on"); got != want {
		t.Errorf("rests on %q, want %q", got, want)
	}
}

// rulesView is an audit with a finding, a rule that passed, a rule that
// could not be evaluated, and a check that was excluded.
func rulesView() *audit.View {
	return &audit.View{Results: []audit.CheckView{
		{Key: "users", Name: "User accounts", Result: finding.ResultFail, Conditions: []audit.ConditionView{
			{Key: "users.no_password_required", Result: finding.ResultFail, Reason: "blank password permitted",
				Evidence: []finding.Evidence{{Subject: "alice"}},
				Finding: &audit.FindingView{Title: "Account may have a blank password", Severity: "high",
					Attack: []finding.Technique{{ID: "T1078.003", Name: "Local Accounts", Tactics: []string{"Persistence"}}}}},
			{Key: "users.root_only_uid0", Result: finding.ResultPass, Finding: &audit.FindingView{Title: "Extra UID 0 account", Severity: "critical"}},
			{Key: "users.shadow_readable", Result: finding.ResultError, Reason: "not readable"},
		}},
		{Key: "firewall", Name: "Firewall configuration", Result: finding.ResultNotSelected, Reason: "excluded by --skip-checks"},
	}}
}

// The Findings tab lists every rule the audit evaluated as a record keyed by
// its rule: a finding's row is its mark, its severity in its tone and column,
// its title, and its check, and any other rule's its result, key, check, and
// reason; the heading is the severity or the result with the check and the
// key; the detail says what the rule found and, for a finding, what raised
// it, and holds the evidence as lines of their own. A check with no
// conditions is listed too.
func TestFindingsTab(t *testing.T) {
	tab, ok := findingsTab(rulesView(), false)
	if !ok || tab.ID != tui.TabFindings || tab.Noun != "rules" || len(tab.Records) != 4 {
		t.Fatalf("the tab is %+v, %v", tab, ok)
	}
	found, passed, errored, skipped := tab.Records[0], tab.Records[1], tab.Records[2], tab.Records[3]

	symbol, _ := finding.SeverityFormat("HIGH")
	if got, want := found.Row, (tui.Line{{Text: symbol + " "}, {Text: "high          ", Tone: tone.High}, {Text: "Account may have a blank password  (users)"}}); !reflect.DeepEqual(got, want) {
		t.Errorf("a finding's row is %+v, want %+v", got, want)
	}
	if got, want := errored.Row, (tui.Line{{Text: finding.ResultMark(finding.ResultError) + " "}, {Text: "error         ", Tone: tone.Error}, {Text: "users.shadow_readable  (users)  not readable"}}); !reflect.DeepEqual(got, want) {
		t.Errorf("an errored rule's row is %+v, want %+v", got, want)
	}
	if got, want := found.Heading, (tui.Line{{Text: "HIGH", Tone: tone.High}, {Text: "  users  users.no_password_required"}}); !reflect.DeepEqual(got, want) {
		t.Errorf("a finding's heading is %+v, want %+v", got, want)
	}
	if passed.Heading[0].Text != "PASS" || passed.Title != "Extra UID 0 account" || !strings.HasPrefix(passed.Row[2].Text, "users.root_only_uid0  (users)") {
		t.Errorf("a rule that passed is headed %+v, titled %q, in the row %+v", passed.Heading, passed.Title, passed.Row)
	}
	if found.Key != "users.no_password_required" || skipped.Key != "" || found.Title != "Account may have a blank password" {
		t.Errorf("the records are keyed %q and %q", found.Key, skipped.Key)
	}

	if found.Fields[0].Label != "found" || found.Fields[0].Value != "blank password permitted" {
		t.Errorf("a finding's first field is %+v", found.Fields[0])
	}
	raised := field(found, "triggered by")
	for _, want := range []string{"rule      users.no_password_required  (users check failed)", "found     blank password permitted",
		"evidence  1 entry, listed below", "severity  HIGH", "attack    T1078.003, because this rule failed"} {
		if !strings.Contains(raised, want) {
			t.Errorf("triggered by lacks %q:\n%s", want, raised)
		}
	}
	if last := found.Fields[len(found.Fields)-1]; last.Label != "evidence" || len(last.Lines) != 1 || last.Value != "" {
		t.Errorf("a finding's evidence is the field %+v", last)
	}
	if field(passed, "triggered by") != "" || field(errored, "found") != "not readable" || field(skipped, "found") != "excluded by --skip-checks" {
		t.Errorf("the other rules' fields: %+v, %+v, %+v", passed.Fields, errored.Fields, skipped.Fields)
	}

	shared := finding.Mitigation{ID: "M1026", Name: "Privileged Account Management"}
	twice := conditionRecord(audit.ConditionView{Key: "users.two", Result: finding.ResultFail, Finding: &audit.FindingView{Title: "Two techniques", Severity: "low",
		Attack: []finding.Technique{{ID: "T1078", Mitigations: []finding.Mitigation{shared}}, {ID: "T1098", Mitigations: []finding.Mitigation{shared}}}}}, false)
	if got := strings.Count(field(twice, "mitigations"), shared.ID); got != 1 {
		t.Errorf("a mitigation two techniques name is listed %d times:\n%s", got, field(twice, "mitigations"))
	}
}

// The Findings tab's filters: a finding falls under its severity, every rule
// under its check, and what needs attention, a finding or a rule that could
// not be evaluated, under that option, which the tab opens on and a switches
// from. An audit that evaluated nothing has no tab, and a report with no
// audit has the tab with why.
func TestFindingsTabFilters(t *testing.T) {
	view := rulesView()
	tab, ok := findingsTab(view, false)
	if !ok || len(tab.Records) != 4 {
		t.Fatalf("the tab is %+v, %v", tab, ok)
	}
	found, passed, errored, skipped := tab.Records[0], tab.Records[1], tab.Records[2], tab.Records[3]

	unknown := conditionRecord(audit.ConditionView{Key: "users.unanswered", Result: finding.ResultUnknown}, false)
	for name, c := range map[string]struct {
		record tui.Record
		want   [][]string
	}{
		"a rule with no answer":      {unknown, [][]string{nil, {"users"}, {"every rule", "needs attention"}}},
		"a finding":                  {found, [][]string{{"high"}, {"users"}, {"every rule", "needs attention"}}},
		"a rule that passed":         {passed, [][]string{nil, {"users"}, {"every rule"}}},
		"a rule that errored":        {errored, [][]string{nil, {"users"}, {"every rule", "needs attention"}}},
		"a check with no conditions": {skipped, [][]string{nil, {"firewall"}, {"every rule"}}},
	} {
		if !reflect.DeepEqual(c.record.Filters, c.want) {
			t.Errorf("%s falls under %q, want %q", name, c.record.Filters, c.want)
		}
	}
	names := func(f tui.Filter) string { return f.Name + ": " + strings.Join(f.Options, ",") }
	if got := []string{names(tab.Filters[0]), names(tab.Filters[1]), names(tab.Filters[2])}; !slices.Equal(got, []string{
		"severity: all,critical,high,medium,low,none", "check: all,users,firewall", "show: needs attention,every rule"}) {
		t.Errorf("the filters are %q", got)
	}
	if tab.Filters[2].Start != "needs attention" || tab.Switch != (tui.Switch{Key: "a", Filter: "show", A: "needs attention", B: "every rule", Hint: "all rules"}) || tab.Filters[0].Tones["high"] != tone.High {
		t.Errorf("the tab opens on %q with the switch %+v", tab.Filters[2].Start, tab.Switch)
	}
	if err := BrowserReport(BrowserSource{Audit: view}).Check(); err != nil {
		t.Errorf("the report is refused: %v", err)
	}

	if _, ok := findingsTab(&audit.View{}, false); ok {
		t.Error("an audit that evaluated nothing has a Findings tab")
	}
	if tabs := BrowserReport(BrowserSource{}).Tabs; tabs[0].ID != tui.TabFindings || len(tabs[0].Records) != 0 || !strings.Contains(tabs[0].Note, "audit") {
		t.Errorf("a report with no audit opens on %+v", tabs[0])
	}
}

// TestSoftwareRecordStatesItsModule holds that a package built for a module
// stream states it in its record, after its source, and that a package of no
// module states none.
func TestSoftwareRecordStatesItsModule(t *testing.T) {
	labels := func(pkg softwarelist.SoftwareEntry) string {
		var out []string
		for _, f := range statedFields(pkg) {
			out = append(out, f.Label+"="+f.Value)
		}
		return strings.Join(out, "; ")
	}
	built := softwarelist.SoftwareEntry{Name: "nodejs", Version: "1:20.20.2-1.module+el8.10.0+90878+0d41f8c0", Manager: softwarelist.ManagerRPM,
		Architecture: "x86_64", Source: "nodejs", Module: "nodejs:20"}
	want := "name=nodejs; version=1:20.20.2-1.module+el8.10.0+90878+0d41f8c0; architecture=x86_64; package manager=rpm; source package=nodejs; module=nodejs:20"
	if got := labels(built); got != want {
		t.Errorf("a module's package states %q, want %q", got, want)
	}
	built.Module = ""
	if got := labels(built); strings.Contains(got, "module=") {
		t.Errorf("a package of no module states %q", got)
	}
}
