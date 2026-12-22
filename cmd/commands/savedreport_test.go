// cmd/commands/savedreport_test.go

package cmd

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/cmd/commands/delivery"
	"github.com/papa0four/orkowatch/cmd/commands/matching"
	"github.com/papa0four/orkowatch/cmd/commands/security"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/security/audit"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/selection"
	"github.com/papa0four/orkowatch/internal/sockets"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/tui"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
)

// A saved report holds everything the projection it was written from holds:
// read back, it encodes to the bytes the run wrote. Every field of the
// projection is set here, so one added to it and not set fails this test,
// and one a saved report did not carry would differ.
func TestSavedReportHoldsTheWholeProjection(t *testing.T) {
	want := allResult{
		Timestamp: "2026-01-02T03:04:05Z",
		Duration:  "1s",
		Modules:   []moduleRun{{Name: selection.NameOS, Result: finding.ResultPass}},
		Operator:  &dataset.Operator{Store: "store", Installed: []string{"wanted"}},
		System:    &osfingerprint.SystemView{},
		Software:  &softwarelist.SoftwareView{},
		Vulns:     &vulnmatch.View{},
		Sockets:   &sockets.View{},
		Datasets:  &dataset.View{},
		Security:  &audit.View{},
		Errors:    []string{"an error the run recorded"},
	}
	fields := reflect.ValueOf(want)
	for i := range fields.NumField() {
		if fields.Field(i).IsZero() {
			t.Fatalf("the report this test saves leaves %s unset", fields.Type().Field(i).Name)
		}
	}

	for _, format := range delivery.LosslessFormats() {
		data, err := delivery.Encode(want, format)
		if err != nil {
			t.Fatal(err)
		}
		saved, err := readSaved("saved."+format.Extension(), format, data)
		if err != nil || !saved.isAll() {
			t.Fatalf("%s: read %v, an all report %v", format, err, saved.isAll())
		}
		got, err := delivery.Encode(saved.all, format)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, data) {
			t.Errorf("%s: the saved report differs from what was written\n got  %s\n want %s", format, got, data)
		}
	}
}

// What an elevated run did with the operator's datasets is shown from a saved
// report as the run showed it: in the datasets tab, which a report holding
// nothing else of the datasets still offers.
func TestSavedReportShowsTheOperator(t *testing.T) {
	want := allResult{
		Modules:  []moduleRun{{Name: selection.NameOS, Result: finding.ResultPass}, {Name: matching.Name, Result: finding.ResultPass}},
		Operator: &dataset.Operator{Store: "store", Installed: []string{"wanted"}},
	}
	for _, format := range delivery.LosslessFormats() {
		data, err := delivery.Encode(want, format)
		if err != nil {
			t.Fatal(err)
		}
		report, err := decodeReport("saved."+format.Extension(), format, delivery.FormatText, data)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		shown := false
		for _, tab := range report.Tabs {
			if tab.ID == tui.TabDatasets && len(tab.Records) == 1 && len(tab.Records[0].Fields) == 1 &&
				tab.Records[0].Fields[0].Value == want.Operator.Lines()[0] {
				shown = true
			}
		}
		if !shown {
			t.Errorf("%s: the saved report's tabs do not show what the operator's store installed: %+v", format, report.Tabs)
		}
	}
}

// A report saved while the audit still wrote enrichment_requested opens to
// the same findings as one written without it: a key no longer in the
// projection is passed over, not refused.
func TestSavedReportWithEnrichmentKeyOpens(t *testing.T) {
	view := hostScoredAudit()
	older := map[delivery.Format]func([]byte) []byte{
		delivery.FormatJSON: func(data []byte) []byte {
			return bytes.Replace(data, []byte("{"), []byte(`{"enrichment_requested": false,`), 1)
		},
		delivery.FormatYAML: func(data []byte) []byte {
			return append([]byte("enrichment_requested: false\n"), data...)
		},
	}

	for format, withKey := range older {
		data, err := delivery.Encode(view, format)
		if err != nil {
			t.Fatal(err)
		}
		current, err := decodeReport("saved."+format.Extension(), format, delivery.FormatText, data)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		saved, err := decodeReport("older."+format.Extension(), format, delivery.FormatText, withKey(data))
		if err != nil {
			t.Fatalf("%s with the key: %v", format, err)
		}
		if !reflect.DeepEqual(saved.Tabs[0], current.Tabs[0]) {
			t.Errorf("%s: the findings differ with the key present\n got  %+v\n want %+v", format, saved.Tabs[0], current.Tabs[0])
		}
	}
}

// A saved all report's own fields, its timestamp and each module's name and
// result, stay on their lines of the text report, as every module's do.
func TestAllTextKeepsEachSavedFieldToItsLine(t *testing.T) {
	const forged = "x\n✓ PASS      forged\x1b[2J"
	saved := allResult{Timestamp: forged, Modules: []moduleRun{
		{Name: forged, Result: finding.Result(forged)}, {Name: selection.NameSoftware, Result: finding.ResultInformational}}}
	var out bytes.Buffer
	if err := saved.WriteText(&out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "✓ pass      forged") || strings.Contains(line, "\x1b") {
			t.Errorf("a saved field forged the line %q in:\n%s", line, text)
		}
	}
	if !bytes.Contains(out.Bytes(), []byte("owatch all  --  \"x\\n✓ PASS      forged\\x1b[2J\"\n")) {
		t.Errorf("the timestamp is not stated quoted:\n%s", text)
	}
}

// An inventory that ran to its end and listed no packages is saved, read
// back, printed, and shown as an inventory of no packages, alone and in an
// all report, and not as a module that collected nothing.
func TestSavedInventoryOfNoPackages(t *testing.T) {
	for name, tt := range map[string]struct {
		modules []moduleRun
		text    string
	}{
		"software alone": {[]moduleRun{inventoryModule(selection.NameSoftware)}, "No packages are listed.\n"},
		"all": {[]moduleRun{inventoryModule(selection.NameSoftware), skippedModule(selection.NameListeners)},
			"Software: 0 packages installed\nNo packages are listed.\n"},
	} {
		projected := toAllResult(&ScanResult{Modules: tt.modules}, "")
		for _, format := range delivery.LosslessFormats() {
			t.Run(name+" "+format.Extension(), func(t *testing.T) { checkSavedNoPackages(t, projected, format, tt.text) })
		}
	}
}

// checkSavedNoPackages saves projected in format and reads it back, failing
// t where the inventory of no packages is not saved, read, printed as text,
// or shown in the Software tab as one.
func checkSavedNoPackages(t *testing.T, projected allResult, format delivery.Format, text string) {
	t.Helper()
	data, err := delivery.Encode(projected, format)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[delivery.Format]string{delivery.FormatJSON: `"packages": []`, delivery.FormatYAML: "packages: []"}[format]
	if !bytes.Contains(data, []byte(listed)) {
		t.Errorf("the inventory is not saved as a list of no packages:\n%s", data)
	}
	path := "saved." + format.Extension()
	saved, err := readSaved(path, format, data)
	if err != nil {
		t.Fatal(err)
	}
	if s := saved.all.Software; s == nil || s.Count != 0 || len(s.Packages) != 0 {
		t.Errorf("read back as %+v", s)
	}
	var written bytes.Buffer
	if err := saved.all.WriteText(&written); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(written.String(), text) {
		t.Errorf("the text does not state an inventory of no packages:\n%s", written.String())
	}
	report, err := savedBrowserReport(path, delivery.FormatText, saved)
	if err != nil {
		t.Fatal(err)
	}
	for _, tab := range report.Tabs {
		if tab.ID == tui.TabSoftware && tab.Note != "the inventory lists no packages" {
			t.Errorf("the Software tab says %q", tab.Note)
		}
	}
}

// Every report shows when its run began, live and saved: an all run with its
// audit, whose own start is later, and without it, a command of one module,
// and an audit.
func TestEveryReportShowsItsRunsTime(t *testing.T) {
	began := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	const stated = "2026-01-02T03:04:05Z"
	for name, result := range map[string]*ScanResult{
		"all with the audit": {Timestamp: began, SecurityAudit: &audit.Result{StartTime: began.Add(time.Minute)},
			Modules: []moduleRun{inventoryModule(selection.NameOS), {Name: selection.NameAudit, Result: finding.ResultPass}}},
		"all without the audit": {Timestamp: began,
			Modules: []moduleRun{inventoryModule(selection.NameOS), skippedModule(selection.NameAudit)}},
		"one module": {Timestamp: began, Modules: []moduleRun{inventoryModule(selection.NameSoftware)}},
	} {
		if got := (allReport{title: "owatch " + name, result: result}).Browse("").When; got != stated {
			t.Errorf("%s shows %q", name, got)
		}
		for _, format := range delivery.LosslessFormats() {
			data, err := delivery.Encode(toAllResult(result, ""), format)
			if err != nil {
				t.Fatal(err)
			}
			path := "saved." + format.Extension()
			saved, err := readSaved(path, format, data)
			if err != nil {
				t.Fatal(err)
			}
			if report, err := savedBrowserReport(path, delivery.FormatText, saved); err != nil || report.When != stated {
				t.Errorf("%s saved as %s shows %q, %v", name, format, report.When, err)
			}
		}
	}
	if got := security.BrowserReport(security.AuditSource("owatch audit", audit.View{Timestamp: stated}, "")).When; got != stated {
		t.Errorf("an audit shows %q", got)
	}
}
