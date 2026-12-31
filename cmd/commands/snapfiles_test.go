// cmd/commands/snapfiles_test.go

package cmd

import (
	"context"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/cmd/commands/delivery"
	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/cmd/commands/matching"
	"github.com/papa0four/orkowatch/cmd/commands/matching/matchingtest"
	"github.com/papa0four/orkowatch/cmd/commands/refresh"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/security/audit"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/selection"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
)

// listed is matching that names files from the test file lists, the lists,
// a run's data over a store that holds them, and one over a store that
// holds nothing.
func listed(t *testing.T) (matching.Matching, *held.Run, *held.Run) {
	t.Helper()
	s := store.At(filepath.Join(t.TempDir(), "store"))
	lists := matchingtest.Files{Dataset: datasettest.Dataset{Name: "lists", Applies: true}}
	datasettest.Put(t, s.Root(), lists, datasettest.PartContent, matchingtest.Now.Add(-time.Hour), nil)
	m := matching.Matching{Host: func(context.Context) (*osfingerprint.OSInfo, error) { return matchingtest.Debian, nil }, Files: lists, Coverage: "nothing"}
	return m, matchingtest.HeldIn(s, lists), matchingtest.HeldIn(store.At(filepath.Join(t.TempDir(), "empty")), lists)
}

// restingInSnap is an audit of host whose one condition rests on the file
// of sudo inside core22.
func restingInSnap(host *osfingerprint.OSInfo) *audit.Result {
	return &audit.Result{HostInfo: host, Results: []finding.AuditResult{{Key: "permissions", Name: "Permissions", Result: finding.ResultPass, StartTime: matchingtest.Now, Duration: time.Second, Conditions: []finding.Condition{{
		Key: "permissions.suid", Result: finding.ResultPass, RestsOn: []finding.RestsOn{matchingtest.SudoRest},
	}}}}}
}

// encodedAs is view as a report of format states it.
func encodedAs(t *testing.T, view allResult, format delivery.Format) string {
	t.Helper()
	if format == delivery.FormatText {
		var text strings.Builder
		if err := writeAllText(&text, view); err != nil {
			t.Fatal(err)
		}
		return text.String()
	}
	encoded, err := delivery.Encode(view, format)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// wantEncoded holds view, as a report of each format states it, to each
// pattern wanted of that format.
func wantEncoded(t *testing.T, view allResult, wanted map[delivery.Format][]string) {
	t.Helper()
	for format, wants := range wanted {
		encoded := encodedAs(t, view, format)
		for _, want := range wants {
			if !regexp.MustCompile(want).MatchString(encoded) {
				t.Errorf("%s lacks %q:\n%s", format, want, encoded)
			}
		}
	}
}

const (
	sudoNamed    = "package core22 (snap), which installs " + matchingtest.SudoInSnap + ", from its package sudo 1.9.9-1ubuntu2.5 (ubuntu 22.04)"
	sudoNotKnown = "package core22 (snap), which installs " + matchingtest.SudoInSnap + ", whose package inside the snap is not known: "
)

// all names the package inside a snap that installs a file a condition of
// its audit rests on. Its match is made before its audit and names nothing
// then; once the audit has run the condition states the package, in JSON
// and YAML under inside and in the text, with the file lists read named in
// the audit's section and the audit's own result unchanged. Matched again,
// as r does, it names the package again from what is then held. A run that
// skipped the software module says the inventory was not read, and one with
// no audit or no match names nothing.
func TestAllNamesThePackageInsideASnap(t *testing.T) {
	m, data, empty := listed(t)
	host := *matchingtest.Debian
	result := &ScanResult{OSInfo: &host, Software: []softwarelist.SoftwareEntry{matchingtest.Core22},
		Modules: []moduleRun{inventoryModule(selection.NameOS), inventoryModule(selection.NameSoftware)}}

	matchWith(context.Background(), m, data, result)
	if result.Vulns == nil || result.Vulns.SnapFiles != nil || result.Vulns.SnapFileData != nil {
		t.Fatalf("matched before the audit, the match names %+v", result.Vulns)
	}
	result.SecurityAudit = restingInSnap(&host)
	nameSnapFiles(context.Background(), m, data, result)

	view := toAllResult(result, "")
	on := view.Security.Results[0].Conditions[0].RestsOn[0]
	if on.Inside == nil || on.Inside.Package != "sudo" || on.Inside.Version != "1.9.9-1ubuntu2.5" || on.Inside.Release != "ubuntu 22.04" {
		t.Errorf("the condition rests on %+v, inside %+v", on, on.Inside)
	}
	if result.SecurityAudit.Results[0].Conditions[0].RestsOn[0].Inside != nil {
		t.Error("the audit's own result was changed")
	}
	for format, wants := range map[delivery.Format][]string{
		delivery.FormatJSON: {`"inside": {`, `"package": "sudo"`, `"snap_file_data": {`},
		delivery.FormatYAML: {"inside:\n", "package: sudo\n", "snap_file_data:\n"},
		delivery.FormatText: {sudoNamed + "\n", "  Packages inside snaps named from lists, "},
	} {
		encoded := encodedAs(t, view, format)
		for _, want := range wants {
			if !strings.Contains(encoded, want) {
				t.Errorf("%s lacks %q:\n%s", format, want, encoded)
			}
		}
	}

	live := liveRun(refresh.Browser{}, m, result, "owatch all", "", delivery.FormatText)
	again, err := live.rematch(context.Background(), empty, &host)
	if err != nil {
		t.Fatal(err)
	}
	if want := sudoNotKnown + "lists is not held; fetch it with owatch data refresh"; !strings.Contains(again.Text, want) {
		t.Errorf("matched again without the lists, the report lacks %q:\n%s", want, again.Text)
	}

	skipped := &ScanResult{OSInfo: &host, Modules: []moduleRun{inventoryModule(selection.NameOS)}, SecurityAudit: restingInSnap(&host)}
	matchWith(context.Background(), m, data, skipped)
	if named := skipped.Vulns.SnapFiles; len(named) != 1 || named[0].Inside.NotKnown != "the installed software was not read" || skipped.Vulns.SnapFileData != nil {
		t.Errorf("with the software module skipped, the match names %+v", named)
	}
	nameSnapFiles(context.Background(), m, data, &ScanResult{SecurityAudit: restingInSnap(&host)})
	unaudited := &ScanResult{Vulns: matching.NotDone("", "not matched")}
	if nameSnapFiles(context.Background(), m, data, unaudited); unaudited.Vulns.SnapFiles != nil {
		t.Errorf("with no audit, the match names %+v", unaudited.Vulns.SnapFiles)
	}
}

// A saved report matched again names the package inside a snap again, from
// its saved inventory and the file lists held where it is opened, in place
// of what it stated when it was saved; the report as read is not changed.
func TestSavedRefreshNamesThePackageInsideASnap(t *testing.T) {
	m, data, _ := listed(t)
	stale := matchingtest.SudoRest
	stale.Inside = &finding.Inside{NotKnown: "lists is not held"}
	inventory := softwarelist.View([]softwarelist.SoftwareEntry{matchingtest.Core22})
	saved := savedRun(refresh.Browser{Planner: refresh.Planner{Now: func() time.Time { return matchingtest.Now }}}, m, "owatch-saved.json",
		allResult{
			Timestamp: "2026-11-25T12:00:00Z",
			Modules:   []moduleRun{inventoryModule(selection.NameSoftware), {Name: selection.NameAudit, Result: finding.ResultPass}},
			Software:  &inventory,
			Vulns:     matching.NotDone("", "not matched"),
			Security: &audit.View{Results: []audit.CheckView{{Key: "permissions", Name: "Permissions", Result: finding.ResultPass, Duration: "1s", Conditions: []audit.ConditionView{{
				Key: "permissions.suid", Result: finding.ResultPass, RestsOn: []finding.RestsOn{stale},
			}}}}},
		}, delivery.FormatText)
	read := saved.all

	report, err := saved.rematch(context.Background(), data, matchingtest.Debian)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{sudoNamed + "\n", "  Packages inside snaps named from lists, "} {
		if !strings.Contains(report.Text, want) {
			t.Errorf("the report matched again lacks %q:\n%s", want, report.Text)
		}
	}
	if on := read.Security.Results[0].Conditions[0].RestsOn[0]; on.Inside != stale.Inside || on.Inside.NotKnown != "lists is not held" {
		t.Errorf("the report as read was changed: %+v", on.Inside)
	}
}

// snapAudited is a run of all on a host whose core22 lists sudo and libssl3,
// matched against the test records of the packages inside snaps, audited
// with one condition resting on the file of sudo inside the snap, and named
// from the test file lists, with its matching and a run's data over a store
// that holds the records and not the lists.
func snapAudited(t *testing.T) (matching.Matching, *held.Run, *ScanResult) {
	t.Helper()
	lists := matchingtest.Files{Dataset: datasettest.Dataset{Name: "lists", Applies: true}}
	records := matchingtest.Snaps{Dataset: datasettest.Dataset{Name: "snap-records", Applies: true}}
	m := matching.Matching{Host: func(context.Context) (*osfingerprint.OSInfo, error) { return matchingtest.Debian, nil }, Files: lists, Snaps: []held.SnapSource{records}, Coverage: "nothing"}
	both, alone := store.At(filepath.Join(t.TempDir(), "both")), store.At(filepath.Join(t.TempDir(), "records"))
	datasettest.Put(t, both.Root(), lists, datasettest.PartContent, matchingtest.Now.Add(-time.Hour), nil)
	for _, s := range []store.Store{both, alone} {
		datasettest.Put(t, s.Root(), records, datasettest.PartContent, matchingtest.Now.Add(-time.Hour), nil)
	}
	data := matchingtest.HeldIn(both, lists, records)

	host := *matchingtest.Debian
	core := matchingtest.Core22
	carried := *core.Carries
	carried.Packages = append(slices.Clone(carried.Packages), softwarelist.SoftwareEntry{Name: "libssl3", Version: "3.0.2-1", Manager: softwarelist.ManagerDpkg})
	core.Carries = &carried
	result := &ScanResult{OSInfo: &host, Software: []softwarelist.SoftwareEntry{core},
		Modules: []moduleRun{inventoryModule(selection.NameOS), inventoryModule(selection.NameSoftware)}}
	matchWith(context.Background(), m, data, result)
	result.SecurityAudit = restingInSnap(&host)
	nameSnapFiles(context.Background(), m, data, result)
	return m, matchingtest.HeldIn(alone, lists, records), result
}

// all lists, on a condition of its audit that rests on a file inside a
// snap, the vulnerabilities of the package inside the snap that installs
// the file, from its match of the snap's packages, and the vulnerability
// names the condition: in JSON and YAML with the package's release and the
// revision that carries it, and in the text under the unit so named, with
// the dataset of that release's packages named in the audit's section; the
// text counts a fix published upstream and does not list it, so it names no
// condition under one. A package of the snap that installs no file the
// condition rests on is listed under none. Matched again where the lists
// are not held, the condition lists none.
func TestAllListsTheVulnerabilitiesOfThePackageInsideASnap(t *testing.T) {
	m, withoutLists, result := snapAudited(t)
	view := toAllResult(result, "")
	listedBy := view.Security.Results[0].Conditions[0].Vulnerabilities
	if len(listedBy) != 1 || listedBy[0].ID != "CVE-2026-0003" || listedBy[0].Release != "ubuntu 22.04" || len(listedBy[0].CarriedBy) != 1 || listedBy[0].CarriedBy[0].Revision != "3177" {
		t.Fatalf("the condition lists %+v", listedBy)
	}
	if len(view.Vulns.Carried) != 1 || len(view.Vulns.Carried[0].Packages) != 2 {
		t.Fatalf("the snap's packages matched are %+v", view.Vulns.Carried)
	}
	for _, pkg := range view.Vulns.Carried[0].Packages {
		bears, want := pkg.Vulnerabilities[0].Conditions, 0
		if pkg.Package == "sudo" {
			want = 1
		}
		if len(bears) != want || slices.ContainsFunc(bears, func(c vulnmatch.Condition) bool { return c.Key != "permissions.suid" }) {
			t.Errorf("the vulnerability of %s names the conditions %+v", pkg.Package, bears)
		}
	}
	if result.Vulns.Carried[0].Packages[0].Vulnerabilities[0].Conditions != nil || result.Vulns.Carried[0].Packages[1].Vulnerabilities[0].Conditions != nil {
		t.Error("the run's own match was changed")
	}
	unit := "sudo 1.9.9-1ubuntu2.5, of ubuntu 22.04; in core22 3177: 1\n"
	wantEncoded(t, view, map[delivery.Format][]string{
		delivery.FormatJSON: {`"id": "CVE-2026-0003"`, `"installed": "1\.9\.9-1ubuntu2\.5",\s+"release": "ubuntu 22\.04",\s+"carried_by": \[`, `"snap_packages_matched_against": \[`, `"key": "permissions\.suid"`},
		delivery.FormatYAML: {`- id: CVE-2026-0003\n`, `installed: 1\.9\.9-1ubuntu2\.5\n\s+release: ubuntu 22\.04\n\s+carried_by:\n`, `snap_packages_matched_against:\n`, `key: permissions\.suid\n`},
		delivery.FormatText: {regexp.QuoteMeta("Vulnerabilities in what it rests on (1):\n"), regexp.QuoteMeta(unit), "  Packages inside snaps, of ubuntu 22\\.04, matched against snap-records, "},
	})

	live := liveRun(refresh.Browser{}, m, result, "owatch all", "", delivery.FormatText)
	again, err := live.rematch(context.Background(), withoutLists, result.OSInfo)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(again.Text, sudoNotKnown+"lists is not held") || strings.Contains(again.Text, "Vulnerabilities in what it rests on") {
		t.Errorf("matched again without the lists, the report is:\n%s", again.Text)
	}
}

// Where the file lists name the package inside a snap and the records of
// the snap's packages are not held, the condition lists no vulnerability
// and the audit's section says the snap's packages were not judged and why,
// in the text and as snaps_not_judged in JSON and YAML, so a condition that
// lists none is not read as resting on a package that has none.
func TestAllSaysASnapAConditionRestsOnWasNotJudged(t *testing.T) {
	lists := matchingtest.Files{Dataset: datasettest.Dataset{Name: "lists", Applies: true}}
	records := matchingtest.Snaps{Dataset: datasettest.Dataset{Name: "snap-records", Applies: true}}
	m := matching.Matching{Host: func(context.Context) (*osfingerprint.OSInfo, error) { return matchingtest.Debian, nil }, Files: lists, Snaps: []held.SnapSource{records}, Coverage: "nothing"}
	s := store.At(filepath.Join(t.TempDir(), "lists"))
	datasettest.Put(t, s.Root(), lists, datasettest.PartContent, matchingtest.Now.Add(-time.Hour), nil)
	data := matchingtest.HeldIn(s, lists, records)

	host := *matchingtest.Debian
	result := &ScanResult{OSInfo: &host, Software: []softwarelist.SoftwareEntry{matchingtest.Core22},
		Modules: []moduleRun{inventoryModule(selection.NameOS), inventoryModule(selection.NameSoftware)}}
	matchWith(context.Background(), m, data, result)
	result.SecurityAudit = restingInSnap(&host)
	nameSnapFiles(context.Background(), m, data, result)

	view := toAllResult(result, "")
	if condition := view.Security.Results[0].Conditions[0]; condition.Vulnerabilities != nil || condition.RestsOn[0].Inside == nil || condition.RestsOn[0].Inside.Package != "sudo" {
		t.Fatalf("the condition lists %+v and rests on %+v", condition.Vulnerabilities, condition.RestsOn[0].Inside)
	}
	const why = "snap-records is not held; fetch it with owatch data refresh"
	wantEncoded(t, view, map[delivery.Format][]string{
		delivery.FormatJSON: {`"snaps_not_judged": \[\s+\{\s+"name": "core22",\s+"revision": "3177",\s+"not_judged": "` + why},
		delivery.FormatYAML: {`snaps_not_judged:\n\s+- name: core22\n\s+revision: "3177"\n\s+not_judged: '?` + why},
		delivery.FormatText: {`\n  The packages inside the snap core22 3177: not judged: ` + why},
	})
}
