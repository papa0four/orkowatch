// cmd/commands/snapfiles_test.go

package cmd

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/cmd/commands/delivery"
	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/cmd/commands/matching"
	"github.com/papa0four/orkowatch/cmd/commands/matching/matchingtest"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/security/audit"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/selection"
	"github.com/papa0four/orkowatch/internal/softwarelist"
)

// listed is matching that names files from the test file lists, the lists,
// a run's data over a store that holds them, and one over a store that
// holds nothing.
func listed(t *testing.T) (matching.Matching, *held.Run, *held.Run) {
	t.Helper()
	s := store.At(filepath.Join(t.TempDir(), "store"))
	lists := matchingtest.Files{Dataset: datasettest.Dataset{Name: "lists", Applies: true}}
	datasettest.Put(t, s.Root(), lists, datasettest.Content, matchingtest.Now.Add(-time.Hour), nil)
	m := matching.Matching{Host: func() (*osfingerprint.OSInfo, error) { return matchingtest.Debian, nil }, Files: lists, Coverage: "nothing"}
	return m, matchingtest.HeldIn(s, lists), matchingtest.HeldIn(store.At(filepath.Join(t.TempDir(), "empty")), lists)
}

// restingInSnap is an audit of host whose one condition rests on the file
// of sudo inside core22.
func restingInSnap(host *osfingerprint.OSInfo) *audit.Result {
	return &audit.Result{HostInfo: host, Results: []finding.AuditResult{{Key: "permissions", Name: "Permissions", Result: finding.ResultPass, StartTime: matchingtest.Now, Duration: time.Second, Conditions: []finding.Condition{{
		Key: "permissions.suid", Result: finding.ResultPass, RestsOn: []finding.RestsOn{matchingtest.SudoRest},
	}}}}}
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
		encoded, err := delivery.Encode(view, format)
		if format == delivery.FormatText {
			var text strings.Builder
			err = writeAllText(&text, view)
			encoded = []byte(text.String())
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range wants {
			if !strings.Contains(string(encoded), want) {
				t.Errorf("%s lacks %q:\n%s", format, want, encoded)
			}
		}
	}

	live := &liveRun{matching: m, result: result, title: "owatch all", out: textOut(t)}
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
	saved := &savedRun{matching: m, path: "owatch-saved.json", view: delivery.FormatText, now: func() time.Time { return matchingtest.Now },
		all: allResult{
			Timestamp: "2026-11-25T12:00:00Z",
			Modules:   []moduleRun{inventoryModule(selection.NameSoftware), {Name: selection.NameAudit, Result: finding.ResultPass}},
			Software:  &inventory,
			Vulns:     matching.NotDone("", "not matched"),
			Security: &audit.View{Results: []audit.CheckView{{Key: "permissions", Name: "Permissions", Result: finding.ResultPass, Duration: "1s", Conditions: []audit.ConditionView{{
				Key: "permissions.suid", Result: finding.ResultPass, RestsOn: []finding.RestsOn{stale},
			}}}}},
		}}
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
