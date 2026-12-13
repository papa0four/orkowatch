// cmd/commands/vulnerabilities_test.go

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/cmd/commands/delivery"
	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/cmd/commands/security"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/cvelist"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/dataset/epss"
	"github.com/papa0four/orkowatch/internal/dataset/msrc"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/dataset/vuxml"
	"github.com/papa0four/orkowatch/internal/duration"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/security/audit"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/selection"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/tui"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// testRecords is the test dataset as a source of records for Debian hosts:
// its data checked as the test dataset's, and one record of openssl given.
type testRecords struct{ datasettest.Dataset }

func (testRecords) AppliesTo(host *osfingerprint.OSInfo) bool { return host.Platform == "debian" }
func (testRecords) Manager() string                           { return softwarelist.ManagerDpkg }

// Combining is how the test records combine, as a distribution's do.
func (testRecords) Combining() vulnrecord.Combining { return vulnrecord.FixClears }

// Release is the release the test records are of, the Version a match of
// them carries.
func (testRecords) Release(*osfingerprint.OSInfo) (string, error) { return "Debian:12", nil }

// Systems is none: the test records name packages alone.
func (testRecords) Systems(*osfingerprint.OSInfo) ([]softwarelist.SoftwareEntry, []vulnmatch.System) {
	return nil, nil
}

func (r testRecords) Records(data io.Reader, host *osfingerprint.OSInfo, each func(vulnrecord.Record) error) (dataset.Facts, error) {
	facts, err := r.Check(data, host)
	if err != nil {
		return facts, err
	}
	facts.Version = "Debian:12"
	return facts, each(vulnrecord.Record{ID: "DSA-1", Vulnerabilities: []string{"CVE-2026-0001"}, Modified: "2026-11-20T00:00:00Z",
		Description: vulnrecord.Text{Text: "openssl - security update"},
		Affected:    []vulnrecord.Affected{{Package: "openssl", Ecosystem: "Debian:12", Ranges: [][]vulnrecord.Bound{{{Kind: vulnrecord.From, Version: vulnrecord.First}, {Kind: vulnrecord.Before, Version: "3.0.15-1"}}}}}})
}

var debian = &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12"}

// noting is the test records, noting in judged the system each read of them
// judges.
type noting struct {
	testRecords
	judged *[]*osfingerprint.OSInfo
}

func (n noting) Records(data io.Reader, host *osfingerprint.OSInfo, each func(vulnrecord.Record) error) (dataset.Facts, error) {
	*n.judged = append(*n.judged, host)
	return n.testRecords.Records(data, host, each)
}

// matching is inventoryMatching that knows the test records, with a run's
// data over a store in a temporary directory, read at dataNow.
func matching(t *testing.T) (inventoryMatching, *held.Run, store.Store) {
	t.Helper()
	s := store.At(filepath.Join(t.TempDir(), "store"))
	records := testRecords{datasettest.Dataset{Name: "records", Applies: true}}
	return inventoryMatching{
		host:     func() (*osfingerprint.OSInfo, error) { return debian, nil },
		matched:  []held.Source{records},
		coverage: "Debian",
	}, heldIn(s, records), s
}

// heldIn is a run's data that reads s, knowing known, at dataNow.
func heldIn(s store.Store, known ...dataset.Dataset) *held.Run {
	return held.New(func(context.Context, []dataset.Dataset, *osfingerprint.OSInfo, time.Time) (store.Store, store.Adoption, error) {
		return s, store.Adoption{}, nil
	}, known, dataNow)
}

// installed is a host with openssl at version installed.
func installed(version string) []softwarelist.SoftwareEntry {
	return []softwarelist.SoftwareEntry{{Name: "libssl3", Version: version, Manager: "dpkg", Source: "openssl", SourceVersion: version}}
}

// collected is what a run that fingerprinted system, or none when nil, and
// inventoried packages gives a match.
func collected(system *osfingerprint.OSInfo, packages []softwarelist.SoftwareEntry) judged {
	return judged{system: system, packages: packages, inventoried: true}
}

// With the dataset held, the inventory is matched and the view names the
// dataset, its release, its date, and its state; read when the run did not
// read the host.
func TestMatchingHeld(t *testing.T) {
	m, data, s := matching(t)
	datasettest.Put(t, s.Root(), datasettest.Dataset{Name: "records"}, datasettest.Content, dataNow.Add(-9*duration.Day), nil)

	v := m.run(context.Background(), data, collected(nil, installed("3.0.11-1")))
	if v.NotDone != "" || v.ID != "records" || v.Version != "Debian:12" || v.DataDate != "2026-11-20" || v.State != dataset.StateOutOfSync || v.Source == "" {
		t.Fatalf("view %+v", v)
	}
	if len(v.Packages) != 1 || len(v.Packages[0].Vulnerabilities) != 1 || v.Packages[0].Vulnerabilities[0].ID != "CVE-2026-0001" || v.Packages[0].Vulnerabilities[0].Fixed != "3.0.15-1" {
		t.Errorf("packages %+v", v.Packages)
	}
	if v := m.run(context.Background(), data, collected(debian, installed("3.0.15-1"))); v.NotDone != "" || len(v.Packages) != 0 {
		t.Errorf("the fixed version gave %+v", v)
	}
	if v.KnownExploited == nil || !strings.HasPrefix(v.KnownExploited.NotDone, "kev is not held") || v.Packages[0].Vulnerabilities[0].KnownExploited != nil {
		t.Errorf("with no catalog held the match says %+v", v.KnownExploited)
	}
}

// A match is marked from the catalog of known-exploited vulnerabilities the
// run's data holds.
func TestMatchingMarksKnownExploited(t *testing.T) {
	m, data, s := matching(t)
	datasettest.Put(t, s.Root(), datasettest.Dataset{Name: "records"}, datasettest.Content, dataNow.Add(-time.Hour), nil)
	datasettest.PutCatalog(t, s.Root(), dataNow.Add(-time.Hour), `{"cveID": "CVE-2026-0001", "dateAdded": "2026-11-20", "knownRansomwareCampaignUse": "Known"}`)

	v := m.run(context.Background(), data, collected(debian, installed("3.0.11-1")))
	found := v.Packages[0].Vulnerabilities[0]
	if found.KnownExploited == nil || found.KnownExploited.Added != "2026-11-20" || v.KnownExploited == nil || v.KnownExploited.ID != "kev" || v.Counts.KnownExploited != 1 {
		t.Errorf("the match is marked %+v, from %+v", found.KnownExploited, v.KnownExploited)
	}
}

// A match is scored from the EPSS scores file the run's data holds, keeping
// the scores of what it matched; with none held it says why and what to run.
func TestMatchingScoresFromEPSS(t *testing.T) {
	m, data, s := matching(t)
	datasettest.Put(t, s.Root(), datasettest.Dataset{Name: "records"}, datasettest.Content, dataNow.Add(-time.Hour), nil)

	v := m.run(context.Background(), data, collected(debian, installed("3.0.11-1")))
	if v.ExploitPrediction == nil || !strings.HasPrefix(v.ExploitPrediction.NotDone, "epss is not held; fetch it with owatch data refresh") || v.Packages[0].Vulnerabilities[0].ExploitPrediction != nil {
		t.Errorf("with no scores held the match says %+v", v.ExploitPrediction)
	}

	datasettest.PutScores(t, s.Root(), dataNow.Add(-time.Hour), "CVE-1999-0001,0.04753,0.921", "CVE-2026-0001,0.41012,0.9721")
	v = m.run(context.Background(), data, collected(debian, installed("3.0.11-1")))
	found := v.Packages[0].Vulnerabilities[0]
	if found.ExploitPrediction == nil || *found.ExploitPrediction != (epss.Prediction{Score: 0.41012, Percentile: 0.9721}) {
		t.Errorf("CVE-2026-0001 is scored %+v", found.ExploitPrediction)
	}
	if v.ExploitPrediction == nil || v.ExploitPrediction.ID != "epss" || v.ExploitPrediction.Version != "v2026.06.15" || v.ExploitPrediction.NotDone != "" {
		t.Errorf("the match names the scores as %+v", v.ExploitPrediction)
	}
	if x, _ := readMatched(context.Background(), data, debian, epss.Scores{}, epss.Scores{}.Read, matchedIDs(*v)); !has(x, "CVE-2026-0001") || has(x, "CVE-1999-0001") {
		t.Error("the run kept the score of a CVE it did not match, or not of one it did")
	}
}

// A match is detailed from the CVE list the run's data holds, keeping what
// it states of what was matched; with none held it says why and what to run.
func TestMatchingDetailsFromTheCVEList(t *testing.T) {
	m, data, s := matching(t)
	datasettest.Put(t, s.Root(), datasettest.Dataset{Name: "records"}, datasettest.Content, dataNow.Add(-time.Hour), nil)

	v := m.run(context.Background(), data, collected(debian, installed("3.0.11-1")))
	if len(v.Detail) != 1 || !strings.HasPrefix(v.Detail[0].NotDone, "cve-list is not held; fetch it with owatch data refresh") || v.Packages[0].Vulnerabilities[0].Detail != nil {
		t.Errorf("with no list held the match says %+v", v.Detail)
	}

	datasettest.PutList(t, s.Root(), dataNow.Add(-time.Hour),
		`{"id":"CVE-1999-0001","cwe":["CWE-20"]}`,
		`{"id":"CVE-2026-0001","files":["ssl/t1_lib.c"],"cwe":["CWE-125"],"solutions":[{"text":"Update to 3.0.15."}]}`)
	v = m.run(context.Background(), data, collected(debian, installed("3.0.11-1")))
	found := v.Packages[0].Vulnerabilities[0].Detail
	if found == nil || !slices.Equal(found.Files, []string{"ssl/t1_lib.c"}) || !slices.Equal(found.CWE, []string{"CWE-125"}) || len(found.Solutions) != 1 ||
		found.Solutions[0].Text != "Update to 3.0.15." || !strings.HasSuffix(found.Solutions[0].Address, "/cves/2026/0xxx/CVE-2026-0001.json") {
		t.Errorf("CVE-2026-0001 is detailed %+v", found)
	}
	list := cvelist.List{}
	if len(v.Detail) != 1 || v.Detail[0].ID != "cve-list" || v.Detail[0].Version != "cve_2026-11-21_0600Z" || v.Detail[0].NotDone != "" || v.Detail[0].Attribution != list.Origin(nil).Attribution {
		t.Errorf("the match names the list as %+v", v.Detail)
	}
	x, _ := readMatched(context.Background(), data, debian, list, list.Read, matchedIDs(*v))
	if _, kept := x.Detail("CVE-1999-0001"); kept {
		t.Error("the run kept the detail of a CVE it did not match")
	}
	if !slices.ContainsFunc(m.packageReads(debian), func(d dataset.Dataset) bool { return d.ID() == "cve-list" }) {
		t.Error("a run that matches does not name the CVE list among what it reads")
	}
}

// has reports whether x holds a prediction for cve.
func has(x epss.Index, cve string) bool {
	_, ok := x.Prediction(cve)
	return ok
}

// A match that cannot be made says why and what to do: no dataset for the
// host, a dataset not held, one that cannot be used, a host that cannot be
// read, and a store that cannot be read.
func TestMatchingNotDone(t *testing.T) {
	for name, tt := range map[string]struct {
		change func(*inventoryMatching, **held.Run, store.Store)
		host   *osfingerprint.OSInfo
		reason string
	}{
		"no dataset for the host": {nil, &osfingerprint.OSInfo{OS: "linux", Platform: "arch"}, "matching covers Debian"},
		"not held":                {nil, debian, "records is not held; fetch it with owatch data refresh"},
		"unusable": {func(_ *inventoryMatching, _ **held.Run, s store.Store) {
			datasettest.Put(t, s.Root(), datasettest.Dataset{Name: "records"}, "not the test dataset\n", dataNow.Add(-time.Hour), nil)
		}, debian, "records cannot be used"},
		"no host": {func(m *inventoryMatching, _ **held.Run, _ store.Store) {
			m.host = func() (*osfingerprint.OSInfo, error) { return nil, errors.New("no host") }
		}, nil, "the host could not be identified: no host"},
		"no store": {func(_ *inventoryMatching, data **held.Run, _ store.Store) {
			*data = held.New(func(context.Context, []dataset.Dataset, *osfingerprint.OSInfo, time.Time) (store.Store, store.Adoption, error) {
				return store.Store{}, store.Adoption{}, errors.New("locked")
			}, nil, dataNow)
		}, debian, "the dataset store could not be read: locked"},
	} {
		m, data, s := matching(t)
		if tt.change != nil {
			tt.change(&m, &data, s)
		}
		v := m.run(context.Background(), data, collected(tt.host, installed("3.0.11-1")))
		if !strings.Contains(v.NotDone, tt.reason) || len(v.Packages) != 0 || v.Packages == nil {
			t.Errorf("%s: %+v, want not done naming %q", name, v, tt.reason)
		}
	}
}

// The view is the software module's section of every report: JSON and YAML
// carry it under vulnerabilities, the text of all and of software alone show
// it, and a saved report reads it back.
func TestVulnerabilitiesInTheReports(t *testing.T) {
	m, reads, s := matching(t)
	datasettest.Put(t, s.Root(), datasettest.Dataset{Name: "records"}, datasettest.Content, dataNow.Add(-time.Hour), nil)
	result := &ScanResult{
		Timestamp: dataNow,
		Modules:   []moduleRun{{Name: selection.NameSoftware, Result: finding.ResultInformational}},
		Software:  installed("3.0.11-1"),
		Vulns:     m.run(context.Background(), reads, collected(debian, installed("3.0.11-1"))),
	}
	view := toAllResult(result, "")
	data, err := json.Marshal(view)
	if err != nil || !bytes.Contains(data, []byte(`"vulnerabilities":{"id":"records","state":"current","source":"https://data.example/records","data_date":"2026-11-20","version":"Debian:12"`)) {
		t.Fatalf("JSON %s, %v", data, err)
	}
	if data, err := delivery.Encode(view, delivery.FormatYAML); err != nil || !bytes.Contains(data, []byte("vulnerabilities:\n    id: records\n    state: current\n")) {
		t.Fatalf("YAML %s, %v", data, err)
	}

	var text bytes.Buffer
	if err := writeAllText(&text, view); err != nil || !strings.Contains(text.String(), "\nVulnerabilities\nMatched against records, Debian:12") ||
		!strings.Contains(text.String(), "-               CVE-2026-0001        openssl 3.0.11-1, fixed in 3.0.15-1") {
		t.Errorf("software alone wrote %q, %v", text.String(), err)
	}
	if strings.Contains(text.String(), "\x1b") {
		t.Errorf("the text report is colored: %q", text.String())
	}
	view.Modules = append(view.Modules, moduleRun{Name: selection.NameOS, Result: finding.ResultInformational})
	text.Reset()
	if err := writeAllText(&text, view); err != nil || !strings.Contains(text.String(), "\nVulnerabilities\nMatched against records") {
		t.Errorf("all wrote %q, %v", text.String(), err)
	}

	data, err = json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	report, err := decodeReport("saved.json", delivery.FormatJSON, delivery.FormatText, data)
	if err != nil || !strings.Contains(report.Text, "fixed in 3.0.15-1") {
		t.Errorf("a saved report read back %q, %v", report.Text, err)
	}

	// The saved report opens to the Vulnerabilities tab the live run showed.
	tabOf := func(r tui.Report) tui.Tab {
		for _, tab := range r.Tabs {
			if tab.ID == tui.TabVulnerabilities {
				return tab
			}
		}
		return tui.Tab{}
	}
	live := tabOf(security.BrowserReport(allSource("live", view, "")))
	if saved := tabOf(report); len(live.Records) != 1 || !reflect.DeepEqual(live.Records, saved.Records) || !reflect.DeepEqual(live.Filters, saved.Filters) {
		t.Errorf("the live tab %+v and the saved one %+v differ", live, saved)
	}
}

// The software module collects and matches nothing; the run matches what it
// collected afterwards: on any host whose inventory can be read, the run then
// carries a vulnerabilities section, a match or why none was made. The run
// reads a store of the test's own and leaves the process's store as it was:
// run elevated, the process's store installs what the account behind it
// holds, which a test must not do.
func TestSoftwareModuleMatches(t *testing.T) {
	before := storeFiles(t)
	result := &ScanResult{}
	data := heldIn(store.At(filepath.Join(t.TempDir(), "store")), held.Known()...)
	collectSoftware(context.Background(), data, result)
	if ran := result.Modules[len(result.Modules)-1]; ran.Result == finding.ResultError {
		t.Skipf("this host's inventory cannot be read: %s", ran.Reason)
	}
	if result.Vulns != nil || len(result.Modules) != 1 || result.Modules[0] != inventoryModule(selection.NameSoftware) {
		t.Fatalf("collecting the inventory left %+v and the rows %+v", result.Vulns, result.Modules)
	}
	if !matchCollected(context.Background(), data, result) || result.Vulns == nil || (result.Vulns.NotDone == "" && result.Vulns.ID == "") {
		t.Errorf("the match after collection carries %+v", result.Vulns)
	}
	if len(result.Modules) != 2 || result.Modules[1] != matchRow(result.Vulns) {
		t.Errorf("the rows after the match are %+v", result.Modules)
	}
	if after := storeFiles(t); !maps.Equal(before, after) {
		t.Errorf("the run changed the process's store: %v, then %v", before, after)
	}
}

// A command that runs the software module alone matches what the module
// collected once it has: its report carries the vulnerabilities section and
// the match's row after the module's own.
func TestModuleCommandMatchesAfterCollecting(t *testing.T) {
	module := inventory{
		name: selection.NameSoftware, mask: selection.ModuleSoftware, label: "probe",
		collect: func(_ context.Context, _ *held.Run, result *ScanResult) {
			result.Software = installed("3.0.11-1")
			result.Modules = append(result.Modules, inventoryModule(selection.NameSoftware))
		},
	}
	s := store.At(filepath.Join(t.TempDir(), "store"))
	cmd := newModuleCmd(standaloneModule{use: "probe"}, module, "probe", func() *held.Run { return heldIn(s, held.Known()...) }, func() bool { return false })
	dir := t.TempDir()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"-o", "json", "--report-file", dir})
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("the report files are %q, %v", files, err)
	}
	data, err := os.ReadFile(files[0]) // #nosec G304 -- a file the test wrote
	if err != nil {
		t.Fatal(err)
	}
	var saved allResult
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Vulns == nil || len(saved.Modules) != 2 || saved.Modules[0] != inventoryModule(selection.NameSoftware) || saved.Modules[1] != matchRow(saved.Vulns) {
		t.Errorf("the report carries the match %+v and the rows %+v", saved.Vulns, saved.Modules)
	}
}

// A run neither of whose OS fingerprint and software modules ran to its end
// has nothing to match: no match is made and no row recorded.
func TestNothingCollectedIsNotMatched(t *testing.T) {
	_, data, _ := matching(t)
	for name, rows := range map[string][]moduleRun{
		"sockets alone":   {inventoryModule(selection.NameListeners)},
		"both failed":     {erroredModule(selection.NameOS, errors.New("no hostname")), erroredModule(selection.NameSoftware, errors.New("no package manager"))},
		"both excluded":   {skippedModule(selection.NameOS), skippedModule(selection.NameSoftware)},
		"software failed": {erroredModule(selection.NameSoftware, errors.New("no package manager"))},
	} {
		result := &ScanResult{Modules: slices.Clone(rows)}
		if matchCollected(context.Background(), data, result) || result.Vulns != nil || !slices.Equal(result.Modules, rows) {
			t.Errorf("%s: matched %+v, rows %+v", name, result.Vulns, result.Modules)
		}
	}
}

// A run whose OS fingerprint module ran to its end is matched though no
// inventory was read, and so is one whose software module alone did: each
// records the match's row after its own.
func TestEitherModuleIsMatched(t *testing.T) {
	_, data, _ := matching(t)
	fingerprinted := &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12.15", KernelVersion: "6.1.0-57-amd64", Kernels: &osfingerprint.Kernels{}}
	for name, result := range map[string]*ScanResult{
		"osinfo alone":            {Modules: []moduleRun{inventoryModule(selection.NameOS)}, OSInfo: fingerprinted},
		"software alone":          {Modules: []moduleRun{inventoryModule(selection.NameSoftware)}, Software: installed("3.0.11-1")},
		"osinfo, software failed": {Modules: []moduleRun{inventoryModule(selection.NameOS), erroredModule(selection.NameSoftware, errors.New("no package manager"))}, OSInfo: fingerprinted},
	} {
		rows := len(result.Modules)
		if !matchCollected(context.Background(), data, result) || result.Vulns == nil || len(result.Modules) != rows+1 || result.Modules[rows] != matchRow(result.Vulns) {
			t.Errorf("%s: matched %+v, rows %+v", name, result.Vulns, result.Modules)
		}
	}

	// A run that fingerprinted a system no dataset names a unit of, and
	// inventoried nothing, is matched as a system alone and says so.
	freebsd := &ScanResult{Modules: []moduleRun{inventoryModule(selection.NameOS)}, OSInfo: &osfingerprint.OSInfo{OS: "freebsd", Platform: "freebsd", PlatformVersion: "15.1-RELEASE"}}
	if !matchCollected(context.Background(), data, freebsd) || freebsd.Vulns.NotDone != noSystemData {
		t.Errorf("a FreeBSD system alone: %+v", freebsd.Vulns)
	}
}

// reported records what a run tells its display.
type reported struct{ calls []string }

func (r *reported) Start(id string)         { r.calls = append(r.calls, "start "+id) }
func (r *reported) Progress(string, string) {}
func (r *reported) Finish(id string, o tui.Outcome) {
	r.calls = append(r.calls, "finish "+id+" "+string(o.Result))
}

// all shows the match as a row of its own: not at all with the OS
// fingerprint and the software modules both excluded, since either alone
// collects something to match, and as not applicable when neither was read.
func TestAllShowsTheMatch(t *testing.T) {
	_, data, _ := matching(t)
	excluded := &allCmd{skipModules: []string{selection.NameOS, selection.NameSoftware}}
	shown := &reported{}
	excluded.match(context.Background(), data, &ScanResult{}, shown)
	if len(shown.calls) != 0 {
		t.Errorf("with both excluded the display was told %q", shown.calls)
	}
	if tasks := excluded.tasks(0); !slices.ContainsFunc(tasks, func(task tui.Task) bool { return task.ID == nameVulnerabilities && task.Skipped }) {
		t.Errorf("with both excluded the tasks are %+v", tasks)
	}
	for _, one := range []string{selection.NameOS, selection.NameSoftware} {
		c := &allCmd{skipModules: []string{one}}
		if tasks := c.tasks(0); !slices.ContainsFunc(tasks, func(task tui.Task) bool { return task.ID == nameVulnerabilities && !task.Skipped }) {
			t.Errorf("with %s alone excluded the tasks are %+v", one, tasks)
		}
	}

	c := &allCmd{skipModules: []string{selection.NameOS}}
	result := &ScanResult{Modules: []moduleRun{skippedModule(selection.NameOS), erroredModule(selection.NameSoftware, errors.New("no package manager"))}}
	c.match(context.Background(), data, result, shown)
	if want := []string{"start vulnerabilities", "finish vulnerabilities " + string(finding.ResultNotApplicable)}; !slices.Equal(shown.calls, want) || result.Vulns != nil {
		t.Errorf("with nothing read the display was told %q, want %q", shown.calls, want)
	}

	// With the software module excluded, the system the run fingerprinted is
	// still matched.
	shown = &reported{}
	c = &allCmd{skipModules: []string{selection.NameSoftware}}
	result = &ScanResult{Modules: []moduleRun{inventoryModule(selection.NameOS), skippedModule(selection.NameSoftware)}, OSInfo: &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12.15"}}
	c.match(context.Background(), data, result, shown)
	if want := []string{"start vulnerabilities", "finish vulnerabilities " + string(finding.ResultInformational)}; !slices.Equal(shown.calls, want) || result.Vulns == nil {
		t.Errorf("with software excluded the display was told %q, want %q", shown.calls, want)
	}
}

// A report whose rows name one module and the match of what it collected is
// written as that module's own text, as the command that ran it alone wrote
// it, and one that names two modules as an all report.
func TestOneModuleWithItsMatchIsWrittenAlone(t *testing.T) {
	v := notDone("records", "records is not held")
	software := softwarelist.View(installed("3.0.11-1"))
	view := allResult{Modules: []moduleRun{inventoryModule(selection.NameSoftware), matchRow(v)}, Software: &software, Vulns: v}
	var text bytes.Buffer
	if err := writeAllText(&text, view); err != nil || strings.Contains(text.String(), "Modules:") || !strings.Contains(text.String(), "\nVulnerabilities\nMatching was not done: records is not held") {
		t.Errorf("software and its match wrote %q, %v", text.String(), err)
	}
	view.Modules = append(view.Modules, inventoryModule(selection.NameOS))
	text.Reset()
	if err := writeAllText(&text, view); err != nil || !strings.Contains(text.String(), "Modules:\n  software        INFORMATIONAL\n  vulnerabilities INFORMATIONAL\n  osinfo          INFORMATIONAL\n") {
		t.Errorf("two modules wrote %q, %v", text.String(), err)
	}
}

// storeFiles is each file of the process's own store with its size and when
// it was last written, or none when the store has not been made.
func storeFiles(t *testing.T) map[string]string {
	t.Helper()
	s, err := store.ForProcess(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	err = filepath.WalkDir(s.Root(), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		files[path] = fmt.Sprintf("%d %s", info.Size(), info.ModTime().Format(time.RFC3339Nano))
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return files
}

// The match's row neither passes nor fails, and says what the match found, or
// why no match was made, as the match states itself.
func TestMatchRowStatesTheMatch(t *testing.T) {
	m, reads, s := matching(t)
	datasettest.Put(t, s.Root(), datasettest.Dataset{Name: "records"}, datasettest.Content, dataNow.Add(-time.Hour), nil)
	matched := m.run(context.Background(), reads, collected(debian, installed("3.0.11-1")))
	for _, v := range []*vulnmatch.View{matched, notDone("records", "records is not held")} {
		row := matchRow(v)
		if row.Name != nameVulnerabilities || row.Result != finding.ResultInformational || row.Reason != v.Summary() {
			t.Errorf("the row is %+v for the match %q", row, v.Summary())
		}
	}
	if !strings.HasPrefix(matched.Summary(), "matched against records: ") {
		t.Errorf("the match states itself as %q", matched.Summary())
	}
}

// A Debian host's packages are matched against OSV's data for its release, a
// Fedora host's against its release's updates, a FreeBSD host's against
// VuXML, and a Windows host's build against Microsoft's Security Update
// Guide: each is a dataset owatch knows, a match of it carries the release it
// reads, and the coverage a match not made names the system among those
// matching covers.
func TestMatchingCoversItsSystems(t *testing.T) {
	for _, tt := range []struct {
		host                 *osfingerprint.OSInfo
		id, release, covered string
	}{
		{&osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12.15"}, "osv-debian", "Debian:12", "Debian"},
		{&osfingerprint.OSInfo{OS: "linux", Platform: "opensuse-leap", PlatformVersion: "15.6"}, "osv-opensuse-leap", "openSUSE:Leap 15.6", "openSUSE Leap"},
		{&osfingerprint.OSInfo{OS: "linux", Platform: "opensuse-tumbleweed", PlatformVersion: "20261128"}, "osv-opensuse-tumbleweed", "openSUSE:Tumbleweed", "openSUSE Tumbleweed"},
		{&osfingerprint.OSInfo{OS: "linux", Platform: "sles", PlatformVersion: "15.6"}, "osv-suse", "SUSE:Linux Enterprise 15 SP6", "SUSE Linux Enterprise Server"},
		{&osfingerprint.OSInfo{OS: "linux", Platform: "fedora", PlatformVersion: "44"}, "fedora-updates", "Fedora 44", "Fedora"},
		{&osfingerprint.OSInfo{OS: "freebsd", Platform: "freebsd", PlatformVersion: "15.1-RELEASE"}, "vuxml", "FreeBSD ports", "FreeBSD"},
		{windows11, "msrc-windows", "10.0.26300 x64 client", "Windows"},
		{&osfingerprint.OSInfo{OS: "darwin", Platform: "darwin", PlatformVersion: "26.1"}, "apple-macos", "macOS 26", "macOS"},
	} {
		m := hostMatching()
		if sources := m.sources(tt.host, collects{system: true}); len(sources) == 0 || sources[0].ID() != tt.id {
			t.Errorf("a %s host is matched against %v", tt.covered, sources)
			continue
		}
		if id, release, err := m.release(tt.host, collects{system: true}, ""); err != nil || id != tt.id || release != tt.release {
			t.Errorf("%s: release %q %q, %v", tt.covered, id, release, err)
		}
		if !strings.Contains(m.coverage, tt.covered) {
			t.Errorf("the coverage %q leaves %s out", m.coverage, tt.covered)
		}
		if !slices.ContainsFunc(held.Known(), func(d dataset.Dataset) bool { return d.ID() == tt.id }) {
			t.Errorf("owatch does not know %s", tt.id)
		}
	}
}

// A host no dataset covers has no release to match, for the reason a match
// not made of it gives, which names what matching covers: the systems whose
// installed software is matched, and those whose kernel, build, or release
// is.
func TestAHostNotCoveredIsToldWhatIs(t *testing.T) {
	m := hostMatching()
	openbsd := &osfingerprint.OSInfo{OS: "openbsd", Platform: "openbsd", PlatformVersion: "7.8"}
	const covered = "the installed software of AlmaLinux, Alpine, Debian, Fedora, FreeBSD, openSUSE Leap, openSUSE Tumbleweed, Red Hat Enterprise Linux, Rocky Linux, SUSE Linux Enterprise Server, and Ubuntu, " +
		"the installed applications of macOS and Windows, and the kernel, build, or release of AlmaLinux, Alpine, Debian, Fedora, FreeBSD, macOS, openSUSE Leap, openSUSE Tumbleweed, Red Hat Enterprise Linux, Rocky Linux, SUSE Linux Enterprise Server, Ubuntu, Windows, Windows Subsystem for Linux, and WSL 2 with Microsoft's kernel"
	if got := coverage(); got != covered {
		t.Errorf("matching covers %q, want %q", got, covered)
	}
	want := "no dataset owatch knows covers this host; matching covers " + covered
	if _, _, err := m.release(openbsd, collects{system: true, packages: true}, ""); err == nil || err.Error() != want {
		t.Errorf("the release of a host not covered: %v", err)
	}
	if v := m.run(context.Background(), heldIn(store.At(filepath.Join(t.TempDir(), "store"))), collected(openbsd, nil)); v.NotDone != want {
		t.Errorf("the match of a host not covered: %q", v.NotDone)
	}
}

// refreshCmdLong is the help of owatch data refresh.
func refreshCmdLong(t *testing.T) string {
	t.Helper()
	refresh, _, err := newDataCmd().Find([]string{"refresh"})
	if err != nil {
		t.Fatal(err)
	}
	return refresh.Long
}

// The help of each command says what it judges, naming the systems from the
// lists of what matching covers: owatch osinfo the kernels and the build,
// owatch software the packages alone and where the system is judged, and
// each, with owatch data and owatch browse, that r is offered on a report of
// owatch osinfo too.
func TestHelpSaysWhatEachCommandJudges(t *testing.T) {
	for name, c := range map[string]struct {
		long    string
		says    []string
		saysNot string
	}{
		"owatch software": {newSoftwareCmd().Long, []string{
			"On " + render.List(coveredSoftware) + ", the packages are then matched against the host's dataset",
			"The packages alone are judged. A package that installs a kernel is the system's: owatch osinfo and owatch all list and judge it, as they do the Windows build",
			"On Windows and macOS the entries are applications, matched against the National Vulnerability Database's CVEs of applications (nvd-applications)",
			"judged by the version its vendor releases, an upstream version match. An application tied to no product is counted as not mapped, and one that is the system's own is judged as the system.",
			"In the results browser, r refreshes the datasets the system and the packages were matched against",
		}, "it is the system's build that is matched"},
		"owatch osinfo": {newOsinfoCmd().Long, []string{
			"On " + render.List(coveredKernels) + " it is every kernel an installed package holds, the running one and those installed beside it",
			"and on " + render.List(coveredBuilds) + " the build, against Microsoft's Security Update Guide or its monthly CVRF documents",
			"A kernel installed and not running is counted on one line of the text",
			"On " + render.List(coveredBases) + " it is the base system, against VuXML's FreeBSD and FreeBSD-kernel entries as pkg's base audit reads them",
			"On " + render.List(coveredReleases) + " it is the release, at its version, as 26.1, against Apple's security releases of macOS (apple-macos)",
			"A CVE Apple fixed only in a later major release is counted in the dataset's note and not listed",
			"Before it collects anything, the command checks the datasets it reads",
			"In the results browser, r refreshes the datasets the system and the packages were matched against",
		}, "On Windows and macOS the entries are applications"},
		"owatch data":         {newDataCmd().Long, []string{"r in the results browser of owatch osinfo, owatch software, and owatch all, which refreshes through it"}, "browser of owatch software and owatch all"},
		"owatch data refresh": {refreshCmdLong(t), []string{"r in the results browser of owatch osinfo, owatch software, and owatch all, which runs its steps"}, "browser of owatch software and owatch all"},
		"owatch browse": {newBrowseCmd().Long, []string{
			"On a saved report of owatch osinfo, owatch software, or owatch all that was matched against this host's own dataset and release",
			"matches again what it holds, the system it names and its saved packages",
			"a report with no system section, as one of owatch software, has its packages alone matched",
		}, "says its system was not judged"},
	} {
		help := strings.Join(strings.Fields(c.long), " ")
		for _, says := range c.says {
			if !strings.Contains(help, says) {
				t.Errorf("the help of %s does not say %q", name, says)
			}
		}
		if strings.Contains(help, c.saysNot) {
			t.Errorf("the help of %s still says %q", name, c.saysNot)
		}
	}
}

// A Debian release past Debian's LTS is matched against Debian's own data
// and Freexian's Extended LTS tracker beside it, which one matcher judges
// together; a release Debian still covers is matched against Debian's alone.
func TestFreexianBesideDebian(t *testing.T) {
	m := hostMatching()
	for version, want := range map[string][]string{
		"9.13":  {"osv-debian", "freexian-elts"},
		"10.13": {"osv-debian", "freexian-elts"},
		"11.11": {"osv-debian", "freexian-elts"},
		"12.15": {"osv-debian"},
	} {
		host := &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: version}
		sources, notDone := m.recordSources(host, collects{system: true, packages: true})
		var ids []string
		for _, s := range sources {
			ids = append(ids, s.ID())
		}
		if notDone != nil || !slices.Equal(ids, want) {
			t.Errorf("Debian %s is matched against %v, %+v; want %v", version, ids, notDone, want)
		}
	}
}

// Every dataset matching reads is one owatch knows, and owatch lists what it
// knows in name order, the order status shows them in.
func TestKnownHoldsWhatIsMatched(t *testing.T) {
	known := held.Known()
	for _, d := range held.Matched() {
		if !slices.ContainsFunc(known, func(k dataset.Dataset) bool { return k.ID() == d.ID() }) {
			t.Errorf("%s is matched against but not known", d.ID())
		}
	}
	if !slices.IsSortedFunc(known, func(a, b dataset.Dataset) int { return strings.Compare(a.ID(), b.ID()) }) {
		t.Errorf("owatch knows its datasets out of order")
	}
}

// The units of a system are those its sources name and, on Linux, every
// kernel package the system holds of the manager the sources name, the
// running one and those installed beside it. A running kernel no such package
// installs is a unit not judged, saying why: no package installs it, one of
// another manager does, or the system's packages were not read or not
// collected. A system whose kernel is not known, or that is not Linux, has
// the sources' units alone, and a system not collected has none.
func TestSystemsOfEveryKernel(t *testing.T) {
	own := softwarelist.SoftwareEntry{Name: "the source's own", Version: "1", Manager: "dpkg"}
	sources := []held.Source{testTracking{manager: "dpkg", systems: []softwarelist.SoftwareEntry{own}}}
	running := softwarelist.SoftwareEntry{Name: "linux-image-6.1.0-57-amd64", Version: "6.1.192-3", Manager: "dpkg", Source: "linux", SourceVersion: "6.1.192-3", Kernel: "6.1.0-57-amd64"}
	beside := softwarelist.SoftwareEntry{Name: "linux-image-6.1.0-56-amd64", Version: "6.1.190-1", Manager: "dpkg", Kernel: "6.1.0-56-amd64"}
	otherManager := softwarelist.SoftwareEntry{Name: "kernel-core", Version: "6.1.0-1", Manager: "rpm", Kernel: "6.1.0-57-amd64"}
	linux := func(kernel string, kernels *osfingerprint.Kernels) *osfingerprint.OSInfo {
		return &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12.15", KernelVersion: kernel, Kernels: kernels}
	}
	holding := func(installed ...softwarelist.SoftwareEntry) *osfingerprint.Kernels {
		return &osfingerprint.Kernels{Installed: installed}
	}
	contained := func(system *osfingerprint.OSInfo) *osfingerprint.OSInfo {
		system.Container = &osfingerprint.Container{Runtime: osfingerprint.ContainerDocker}
		return system
	}
	notJudged := func(kernel, reason string) []vulnmatch.System {
		return []vulnmatch.System{{Name: "Linux kernel", Installed: kernel, NotJudged: reason}}
	}
	wsl := "6.18.58.1-microsoft-standard-WSL2"
	for _, c := range []struct {
		name         string
		system       *osfingerprint.OSInfo
		wantSystems  []softwarelist.SoftwareEntry
		wantUnjudged []vulnmatch.System
	}{
		{"every kernel of the manager", linux("6.1.0-57-amd64", holding(running, beside, otherManager)), []softwarelist.SoftwareEntry{own, running, beside}, nil},
		{"kernel not known", linux("", holding(running, beside)), []softwarelist.SoftwareEntry{own}, nil},
		{"no package installs it", linux(wsl, holding(beside)), []softwarelist.SoftwareEntry{own, beside},
			notJudged(wsl, "no installed package the inventory lists installs it")},
		{"no kernel package at all", linux(wsl, holding()), []softwarelist.SoftwareEntry{own},
			notJudged(wsl, "no installed package the inventory lists installs it")},
		{"a container", contained(linux("7.0.0-44-generic", holding())), []softwarelist.SoftwareEntry{own},
			notJudged("7.0.0-44-generic", "it is the kernel of the container's host, which no package of the container installs")},
		{"a container, kernels beside it", contained(linux("7.0.0-44-generic", holding(beside))), []softwarelist.SoftwareEntry{own, beside},
			notJudged("7.0.0-44-generic", "it is the kernel of the container's host, which no package of the container installs")},
		{"a container, packages not read", contained(linux("7.0.0-44-generic", &osfingerprint.Kernels{NotRead: "dpkg-query: exit status 2"})), []softwarelist.SoftwareEntry{own},
			notJudged("7.0.0-44-generic", "the installed packages were not read: dpkg-query: exit status 2")},
		{"a container that installs its kernel", contained(linux("6.1.0-57-amd64", holding(running))), []softwarelist.SoftwareEntry{own, running}, nil},
		{"another manager installs it", linux("6.1.0-57-amd64", holding(otherManager)), []softwarelist.SoftwareEntry{own},
			notJudged("6.1.0-57-amd64", "it is installed by a package of rpm, whose versions this match does not order")},
		{"packages not read", linux("6.1.0-57-amd64", &osfingerprint.Kernels{NotRead: "dpkg-query: exit status 2"}), []softwarelist.SoftwareEntry{own},
			notJudged("6.1.0-57-amd64", "the installed packages were not read: dpkg-query: exit status 2")},
		{"kernel packages not collected", linux("6.1.0-57-amd64", nil), []softwarelist.SoftwareEntry{own},
			notJudged("6.1.0-57-amd64", "its kernel packages were not collected")},
		{"windows", &osfingerprint.OSInfo{OS: "windows", PlatformVersion: "10.0.26300.10075", KernelVersion: "10.0.26300.10075"}, []softwarelist.SoftwareEntry{own}, nil},
		{"freebsd", &osfingerprint.OSInfo{OS: "freebsd", PlatformVersion: "15.1-RELEASE", KernelVersion: "15.1-RELEASE", Kernels: holding(running)}, []softwarelist.SoftwareEntry{own}, nil},
		{"a system not collected", nil, nil, nil},
	} {
		systems, unjudged := systemsOf(sources, c.system)
		if !slices.EqualFunc(systems, c.wantSystems, softwarelist.SoftwareEntry.Equal) || !slices.Equal(unjudged, c.wantUnjudged) {
			t.Errorf("%s: systemsOf() = %+v, %+v; want %+v, %+v", c.name, systems, unjudged, c.wantSystems, c.wantUnjudged)
		}
	}
}

// A unit a source cannot judge is stated with the source's why, on every
// system: alone where the system is not Linux, and ahead of a Linux system's
// running kernel that is not judged.
func TestSystemsOfAUnitASourceCannotJudge(t *testing.T) {
	stated := vulnmatch.System{Name: "the source's own", NotJudged: "its version was not read"}
	sources := []held.Source{testTracking{manager: "dpkg"}, testTracking{manager: "dpkg", unjudged: []vulnmatch.System{stated}}}
	kernel := vulnmatch.System{Name: "Linux kernel", Installed: "6.1.0-57-amd64", NotJudged: "its kernel packages were not collected"}
	for name, tt := range map[string]struct {
		system *osfingerprint.OSInfo
		want   []vulnmatch.System
	}{
		"linux":   {&osfingerprint.OSInfo{OS: "linux", Platform: "debian", KernelVersion: "6.1.0-57-amd64"}, []vulnmatch.System{stated, kernel}},
		"windows": {&osfingerprint.OSInfo{OS: "windows", PlatformVersion: "10.0.26300.10075"}, []vulnmatch.System{stated}},
	} {
		if systems, unjudged := systemsOf(sources, tt.system); systems != nil || !slices.Equal(unjudged, tt.want) {
			t.Errorf("%s: systemsOf() = %+v, %+v; want none, %+v", name, systems, unjudged, tt.want)
		}
	}
}

// A saved Windows report matched again judges the build it names, read back
// from its system section.
func TestSavedReportJudgesItsBuild(t *testing.T) {
	taken := *windows11
	taken.KernelVersion = taken.PlatformVersion
	view := taken.View()
	systems, unjudged := systemsOf([]held.Source{msrc.Guide{}}, view.Host())
	want := []softwarelist.SoftwareEntry{{Name: windows11.Platform, Version: "10.0.26300.9711", Manager: softwarelist.ManagerWindows}}
	if !slices.EqualFunc(systems, want, softwarelist.SoftwareEntry.Equal) || unjudged != nil {
		t.Errorf("systemsOf() = %+v, %+v; want %+v", systems, unjudged, want)
	}
}

// A match judges the system only where the run fingerprinted it and the
// packages only where it inventoried them: a system alone is judged with no
// package counted, packages alone with no unit of the system, and the two
// together each as its own.
func TestMatchJudgesWhatWasCollected(t *testing.T) {
	m, data, s := matching(t)
	datasettest.Put(t, s.Root(), datasettest.Dataset{Name: "records"}, datasettest.Content, dataNow.Add(-time.Hour), nil)
	// A kernel the test records name, as they name openssl.
	kernel := softwarelist.SoftwareEntry{Name: "linux-image-6.1.0-57-amd64", Version: "3.0.11-1", Manager: "dpkg", Source: "openssl", SourceVersion: "3.0.11-1", Kernel: "6.1.0-57-amd64"}
	system := &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12", KernelVersion: "6.1.0-57-amd64",
		Kernels: &osfingerprint.Kernels{Installed: []softwarelist.SoftwareEntry{kernel}}}
	unit := vulnmatch.System{Name: "openssl", Installed: "3.0.11-1", Kernel: "6.1.0-57-amd64", Running: true}

	alone := m.run(context.Background(), data, judged{system: system})
	if alone.NotDone != "" || !slices.Equal(alone.Systems, []vulnmatch.System{unit}) || len(alone.Packages) != 1 || !alone.Packages[0].System || alone.Counts.Packages != 0 || alone.SystemPointer() == "" {
		t.Errorf("a system alone gave %+v", alone)
	}
	packages := m.run(context.Background(), data, collected(nil, installed("3.0.11-1")))
	if packages.NotDone != "" || len(packages.Systems) != 0 || len(packages.Packages) != 1 || packages.Packages[0].System || packages.Counts.Packages != 1 || packages.SystemPointer() != "" {
		t.Errorf("packages alone gave %+v", packages)
	}
	both := m.run(context.Background(), data, collected(system, installed("3.0.12-1")))
	if both.NotDone != "" || !slices.Equal(both.Systems, []vulnmatch.System{unit}) || len(both.Packages) != 2 || !both.Packages[0].System || both.Packages[1].System || both.Counts.Packages != 1 {
		t.Errorf("a system and packages gave %+v", both)
	}
}

// A system alone that no dataset names a unit of is not matched, and says
// so; a run of it reads no dataset for it, so it is asked nothing. A run
// that inventories Windows or macOS reads the dataset of applications and
// not the system's, and one that fingerprints either reads the system's and
// not that of applications.
func TestNothingToJudgeIsSaidAndNotRead(t *testing.T) {
	mac := &osfingerprint.OSInfo{OS: "darwin", Platform: "darwin", PlatformVersion: "26.1"}
	freebsd := &osfingerprint.OSInfo{OS: "freebsd", Platform: "freebsd", PlatformVersion: "15.1-RELEASE"}
	arch := &osfingerprint.OSInfo{OS: "linux", Platform: "arch"}
	deb := &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12.15"}
	for name, host := range map[string]*osfingerprint.OSInfo{"FreeBSD's system": freebsd, "a Linux no dataset covers, its system": arch} {
		m := hostMatching()
		v := m.run(context.Background(), heldIn(store.At(filepath.Join(t.TempDir(), "store"))), judged{system: host})
		if v.NotDone != "no dataset owatch knows covers this system's kernel, build, or release" || v.ID != "" {
			t.Errorf("%s: the match says %q of %q", name, v.NotDone, v.ID)
		}
	}

	m := hostMatching()
	ids := func(reads []dataset.Dataset) string {
		var named []string
		for _, d := range reads {
			named = append(named, d.ID())
		}
		return strings.Join(named, " ")
	}
	for _, c := range []struct {
		name             string
		host             *osfingerprint.OSInfo
		system, packages string
	}{
		{"Debian", deb, "osv-debian kev epss cve-list", "osv-debian kev epss cve-list"},
		{"Windows", windows11, "msrc-windows kev epss cve-list", "nvd-applications kev epss cve-list"},
		{"FreeBSD", freebsd, "", "vuxml kev epss cve-list"},
		{"macOS", mac, "apple-macos kev epss cve-list", "nvd-applications kev epss cve-list"},
		{"a Linux no dataset covers", arch, "", ""},
		{"a host not identified", nil, "", ""},
	} {
		if got := ids(m.systemReads(c.host)); got != c.system {
			t.Errorf("%s: a run that fingerprints it reads %q, want %q", c.name, got, c.system)
		}
		if got := ids(m.packageReads(c.host)); got != c.packages {
			t.Errorf("%s: a run that inventories it reads %q, want %q", c.name, got, c.packages)
		}
	}
}

// vendorRecords is the test dataset as a source of records of manager's
// units for every host: one record, of the vendor kite's product atlas below
// 1.5.
type vendorRecords struct {
	datasettest.Dataset
	manager string
}

func (r vendorRecords) Manager() string                             { return r.manager }
func (vendorRecords) Combining() vulnrecord.Combining               { return vulnrecord.AnyRange }
func (vendorRecords) Release(*osfingerprint.OSInfo) (string, error) { return "every release", nil }
func (vendorRecords) Systems(*osfingerprint.OSInfo) ([]softwarelist.SoftwareEntry, []vulnmatch.System) {
	return nil, nil
}

func (r vendorRecords) Records(data io.Reader, host *osfingerprint.OSInfo, each func(vulnrecord.Record) error) (dataset.Facts, error) {
	facts, err := r.Check(data, host)
	if err != nil {
		return facts, err
	}
	return facts, each(vulnrecord.Record{ID: "CVE-2026-0101", Affected: []vulnrecord.Affected{{Package: "atlas", Vendor: "kite", Ecosystem: "every release",
		Ranges: [][]vulnrecord.Bound{{{Kind: vulnrecord.From, Version: vulnrecord.First}, {Kind: vulnrecord.Before, Version: "1.5"}}}}}})
}

// matchSaid is what a match says of what it read and judged, on one line:
// its dataset, order, and packages counted, each further dataset with why it
// was not read, each unit of the system with its order and why it was not
// judged, the packages not judged, and what was found.
func matchSaid(v *vulnmatch.View) string {
	if v.NotDone != "" {
		return "not done: " + v.NotDone
	}
	var parts []string
	for _, a := range v.Also {
		parts = append(parts, "also "+a.ID+" "+a.NotDone)
	}
	for _, s := range v.Systems {
		parts = append(parts, "system "+s.Order+" "+s.NotJudged)
	}
	for _, n := range v.NotJudged {
		parts = append(parts, fmt.Sprintf("not judged %d %s %s", n.Count, n.Order, n.Reason))
	}
	for _, pkg := range v.Packages {
		parts = append(parts, fmt.Sprintf("found %s system=%t", pkg.Package, pkg.System))
	}
	return fmt.Sprintf("%s %s %d: %s", v.ID, v.Order, v.Counts.Packages, strings.Join(parts, "; "))
}

// On a host whose inventory is applications, a match of the system and the
// inventory is of the applications' dataset, with the system's beside it; a
// match of either alone reads its own dataset and not the other. With the
// first dataset not read, the match is of the next of another manager: the
// applications are stated as not judged, with why, where theirs is not read,
// and the system is, where its own is not. With neither read, or the one a
// match of one part reads, no match is made, for the first's reason.
func TestMatchingJudgesApplicationsBesideTheSystem(t *testing.T) {
	applications := vendorRecords{datasettest.Dataset{Name: "applications", Applies: true}, softwarelist.ManagerApplication}
	guide := msrc.Guide{}
	var kept bytes.Buffer
	if err := guide.Keep(datasettest.Fetched([]byte(guidePage), guide.Origin(windows11).Places()[0]), windows11, &kept); err != nil {
		t.Fatal(err)
	}
	m := hostMatching()
	m.matched = []held.Source{applications, guide}
	in := func(held ...dataset.Dataset) *held.Run {
		s := store.At(filepath.Join(t.TempDir(), "store"))
		for _, d := range held {
			data := datasettest.Content
			if d.ID() == guide.ID() {
				data = kept.String()
			}
			datasettest.Put(t, s.Root(), d, data, dataNow.Add(-time.Hour), nil)
		}
		return heldIn(s, applications, guide)
	}
	apps := []softwarelist.SoftwareEntry{{Name: "Kite Atlas", Version: "1.4.0", Manager: softwarelist.ManagerApplication, Publisher: "Kite Corporation"}}
	both, software, system := collected(windows11, apps), collected(nil, apps), judged{system: windows11}
	const noApplications, noGuide = "applications is not held; fetch it with owatch data refresh, or install it with owatch data import", "msrc-windows is not held; fetch it with owatch data refresh, or install it with owatch data import"
	for _, tt := range []struct {
		name string
		data *held.Run
		what judged
		want string
	}{
		{"both, each read", in(applications, guide), both, "applications application 1: also msrc-windows ; system windows ; found Microsoft Windows 11 Pro system=true; found Kite Atlas system=false"},
		{"the inventory alone", in(applications, guide), software, "applications application 1: found Kite Atlas system=false"},
		{"the system alone", in(applications, guide), system, "msrc-windows windows 0: system  ; found Microsoft Windows 11 Pro system=true"},
		{"both, the applications' not held", in(guide), both, "msrc-windows windows 0: also applications " + noApplications + "; system  ; not judged 1 application " + noApplications + "; found Microsoft Windows 11 Pro system=true"},
		{"both, the system's not held", in(applications), both, "applications application 1: also msrc-windows " + noGuide + "; system windows " + noGuide + "; found Kite Atlas system=false"},
		{"both with no application, the applications' not held", in(guide), collected(windows11, nil), "msrc-windows windows 0: also applications " + noApplications + "; system  ; found Microsoft Windows 11 Pro system=true"},
		{"both, neither held", in(), both, "not done: " + noApplications},
		{"the inventory alone, its dataset not held", in(guide), software, "not done: " + noApplications},
		{"the system alone, its dataset not held", in(applications), system, "not done: " + noGuide},
	} {
		if got := matchSaid(m.match(context.Background(), tt.data, windows11, tt.what)); got != tt.want {
			t.Errorf("%s: %s\n\twant %s", tt.name, got, tt.want)
		}
	}
}

// A saved report is of its release where a dataset its parts are matched
// against is the one it names, and is judged by the first otherwise.
func TestReleaseIsOfTheDatasetASavedReportNames(t *testing.T) {
	m := hostMatching()
	m.matched = []held.Source{vendorRecords{datasettest.Dataset{Name: "applications", Applies: true}, softwarelist.ManagerApplication}, msrc.Guide{}}
	for _, tt := range []struct {
		of     collects
		saved  string
		wantID string
	}{
		{collects{system: true, packages: true}, "", "applications"},
		{collects{system: true, packages: true}, "msrc-windows", "msrc-windows"},
		{collects{system: true, packages: true}, "osv-debian", "applications"},
		{collects{packages: true}, "msrc-windows", "applications"},
		{collects{system: true}, "applications", "msrc-windows"},
	} {
		if id, _, err := m.release(windows11, tt.of, tt.saved); err != nil || id != tt.wantID {
			t.Errorf("the release of %+v saved as %q is of %q, %v; want %q", tt.of, tt.saved, id, err, tt.wantID)
		}
	}

	system := windows11.View()
	guide := &vulnmatch.View{Use: dataset.Use{Provenance: dataset.Provenance{ID: "msrc-windows", Version: "10.0.26300 x64 client"}}}
	for name, saved := range map[string]allResult{
		"a report of the system alone":                              {System: &system, Vulns: guide},
		"a report of both whose applications' dataset was not read": {System: &system, Software: &softwarelist.SoftwareView{}, Vulns: guide},
	} {
		if err := (&savedRun{matching: m, all: saved}).check(windows11); err != nil {
			t.Errorf("%s is refused on its own host: %v", name, err)
		}
	}
	alone := allResult{Software: &softwarelist.SoftwareView{}, Vulns: guide}
	if err := (&savedRun{matching: m, all: alone}).check(windows11); err == nil || !strings.Contains(err.Error(), "matched against applications every release") {
		t.Errorf("a report of the inventory alone that names the system's dataset: %v", err)
	}
}

// A first dataset not read is not passed over for one that names nothing of
// what was collected, nor for another of its manager, which is read beside
// it or not at all: no match is made, for the reason it was not read.
func TestNoMatchOfADatasetThatJudgesNothing(t *testing.T) {
	m, _, s := matching(t)
	beside := testRecords{datasettest.Dataset{Name: "beside", Applies: true}}
	other := vendorRecords{datasettest.Dataset{Name: "other", Applies: true}, softwarelist.ManagerAPK}
	m.matched = append(m.matched, beside, other)
	for _, d := range []dataset.Dataset{beside, other} {
		datasettest.Put(t, s.Root(), d, datasettest.Content, dataNow.Add(-time.Hour), nil)
	}
	v := m.run(context.Background(), heldIn(s, beside, other), collected(nil, installed("3.0.11-1")))
	if want := "records is not held; fetch it with owatch data refresh, or install it with owatch data import"; v.NotDone != want || v.ID != "records" {
		t.Errorf("the match says %q of %q, want %q", v.NotDone, v.ID, want)
	}
	mixed := append(installed("3.0.11-1"), softwarelist.SoftwareEntry{Name: "atlas", Version: "1.0", Manager: softwarelist.ManagerAPK})
	v = m.run(context.Background(), heldIn(s, beside, other), collected(nil, mixed))
	if v.NotDone != "" || v.ID != "other" || v.Counts.Packages != 1 || len(v.NotJudged) != 1 || v.NotJudged[0].Order != softwarelist.ManagerDpkg || v.NotJudged[0].Count != 1 ||
		len(v.Also) != 1 || v.Also[0].ID != "records" || v.Also[0].NotDone != v.NotJudged[0].Reason {
		t.Errorf("with a package the other dataset judges: %+v", v)
	}
}

// A report of the OS fingerprint module and its match is written as the
// system's own text, then the line that sends the reader to the match when it
// found a vulnerability in the system, then the match under its heading; with
// nothing found in the system the line is left out, in an all report too, and
// no structured report carries it.
func TestSystemTextPointsToTheMatch(t *testing.T) {
	system := osfingerprint.SystemView{OS: "linux", Hostname: "host", PlatformVersion: "12", Architecture: "amd64"}
	found := &vulnmatch.View{Use: dataset.Use{Provenance: dataset.Provenance{ID: "records"}}, Systems: []vulnmatch.System{{Name: "linux", Installed: "6.1.192-3", Kernel: "6.1.0-57-amd64", Running: true}},
		Packages: []vulnmatch.PackageMatches{{Package: "linux", Installed: "6.1.192-3", System: true, Vulnerabilities: []vulnmatch.Vulnerability{{ID: "CVE-2026-1", Status: vulnmatch.StatusUnfixed}}}}}
	clear := &vulnmatch.View{Use: dataset.Use{Provenance: dataset.Provenance{ID: "records"}}, Systems: found.Systems, Packages: []vulnmatch.PackageMatches{}}
	const pointer = "Vulnerabilities: found in this system; see the Vulnerabilities section\n"

	view := allResult{Modules: []moduleRun{inventoryModule(selection.NameOS), matchRow(found)}, System: &system, Vulns: found}
	var text bytes.Buffer
	if err := writeAllText(&text, view); err != nil || strings.Contains(text.String(), "Modules:") ||
		!strings.Contains(text.String(), "Architecture: amd64\n"+pointer+"\nVulnerabilities\nMatched against records") ||
		!strings.Contains(text.String(), "The system, linux 6.1.192-3, kernel running: 0 vulnerabilities with a fix available, 1 unfixed") {
		t.Errorf("osinfo and its match wrote %q, %v", text.String(), err)
	}
	view.Vulns = clear
	text.Reset()
	if err := writeAllText(&text, view); err != nil || strings.Contains(text.String(), pointer) || !strings.Contains(text.String(), "Architecture: amd64\n\nVulnerabilities\nMatched against records") {
		t.Errorf("with nothing found in the system, osinfo wrote %q, %v", text.String(), err)
	}

	view.Modules, view.Vulns = append(view.Modules, inventoryModule(selection.NameListeners)), found
	text.Reset()
	if err := writeAllText(&text, view); err != nil || !strings.Contains(text.String(), "System\nOS: linux\n") || !strings.Contains(text.String(), "Architecture: amd64\n"+pointer) {
		t.Errorf("an all report wrote %q, %v", text.String(), err)
	}
	if data, err := json.Marshal(view); err != nil || bytes.Contains(data, []byte("found in this system")) {
		t.Errorf("the JSON report carries the pointer: %s, %v", data, err)
	}
}

// testTracking is a second source of records for Debian hosts, which tracks
// CVE-2026-0002 against openssl's source and, when it fails, gives that one
// record and then stops with an error; manager is the manager it names,
// combining how its records combine, systems the units of the host's
// system it names, and unjudged those of them it cannot judge.
type testTracking struct {
	datasettest.Dataset
	manager   string
	combining vulnrecord.Combining
	fails     bool
	systems   []softwarelist.SoftwareEntry
	unjudged  []vulnmatch.System
}

func (t testTracking) Systems(*osfingerprint.OSInfo) ([]softwarelist.SoftwareEntry, []vulnmatch.System) {
	return t.systems, t.unjudged
}

func (testTracking) AppliesTo(host *osfingerprint.OSInfo) bool { return host.Platform == "debian" }
func (t testTracking) Manager() string                         { return t.manager }
func (t testTracking) Combining() vulnrecord.Combining         { return t.combining }
func (testTracking) Release(*osfingerprint.OSInfo) (string, error) {
	return "Debian:12", nil
}

func (t testTracking) Records(data io.Reader, host *osfingerprint.OSInfo, each func(vulnrecord.Record) error) (dataset.Facts, error) {
	facts, err := t.Check(data, host)
	if err != nil {
		return facts, err
	}
	err = each(vulnrecord.Record{ID: "bug-1", Vulnerabilities: []string{"CVE-2026-0002"}, Claim: vulnrecord.Tracks,
		Description: vulnrecord.Text{Text: "openssl: an overflow"},
		Affected:    []vulnrecord.Affected{{Package: "openssl", Source: true, Ranges: [][]vulnrecord.Bound{{{Kind: vulnrecord.From, Version: vulnrecord.First}}}}}})
	if err == nil && t.fails {
		err = errors.New("the tracking data is damaged")
	}
	return facts, err
}

// A host with more than one dataset matched against reads each into one
// match: the first is the one the match is of, and another adds its records
// and is named beside it, or says why it read nothing, adding none of a read
// that failed partway; a dataset of another manager is read into the match
// and judges no unit of the first's; two of one manager that combine their
// records differently are not matched together; and matching reads every one
// of them.
func TestMatchingReadsEveryDatasetOfTheHost(t *testing.T) {
	put := func(s store.Store, names ...string) {
		for _, name := range names {
			datasettest.Put(t, s.Root(), datasettest.Dataset{Name: name}, datasettest.Content, dataNow.Add(-time.Hour), nil)
		}
	}
	both := func(tracking testTracking) (inventoryMatching, *held.Run, store.Store) {
		s := store.At(filepath.Join(t.TempDir(), "store"))
		records := testRecords{datasettest.Dataset{Name: "records", Applies: true}}
		tracking.Dataset = datasettest.Dataset{Name: "tracking", Applies: true}
		return inventoryMatching{matched: []held.Source{records, tracking}, coverage: "Debian"}, heldIn(s, records, tracking), s
	}

	m, data, s := both(testTracking{manager: softwarelist.ManagerDpkg})
	put(s, "records", "tracking")
	v := m.run(context.Background(), data, collected(debian, installed("3.0.11-1")))
	if v.NotDone != "" || v.ID != "records" || len(v.Also) != 1 || v.Also[0].ID != "tracking" || v.Also[0].NotDone != "" {
		t.Fatalf("view %+v", v)
	}
	if got := statusesOf(v); !slices.Equal(got, []string{"CVE-2026-0001 fix available", "CVE-2026-0002 tracking bug open"}) {
		t.Errorf("matched %q", got)
	}
	sourced := map[string]string{}
	for _, l := range v.InOrder() {
		for _, d := range l.Vulnerability.Descriptions {
			sourced[l.Vulnerability.ID] = d.Text + " at " + d.Address
		}
	}
	if want := map[string]string{"CVE-2026-0001": "openssl - security update at https://data.example/records", "CVE-2026-0002": "openssl: an overflow at https://data.example/tracking"}; !maps.Equal(sourced, want) {
		t.Errorf("each description is sourced %q, want its own dataset's address: %q", sourced, want)
	}
	if reads := m.reads(debian, collects{system: true, packages: true}); len(reads) != 5 || reads[0].ID() != "records" || reads[1].ID() != "tracking" || reads[4].ID() != "cve-list" {
		t.Errorf("matching reads %v", reads)
	}

	m, data, s = both(testTracking{manager: softwarelist.ManagerDpkg})
	put(s, "records")
	v = m.run(context.Background(), data, collected(debian, installed("3.0.11-1")))
	if len(v.Also) != 1 || !strings.HasPrefix(v.Also[0].NotDone, "tracking is not held") || !slices.Equal(statusesOf(v), []string{"CVE-2026-0001 fix available"}) {
		t.Errorf("with the second not held: %+v, %q", v.Also, statusesOf(v))
	}

	m, data, s = both(testTracking{manager: softwarelist.ManagerDpkg, fails: true})
	put(s, "records", "tracking")
	v = m.run(context.Background(), data, collected(debian, installed("3.0.11-1")))
	if len(v.Also) != 1 || !strings.Contains(v.Also[0].NotDone, "the tracking data is damaged") || !slices.Equal(statusesOf(v), []string{"CVE-2026-0001 fix available"}) {
		t.Errorf("with the second failing partway: %+v, %q", v.Also, statusesOf(v))
	}

	m, data, s = both(testTracking{manager: softwarelist.ManagerRPM})
	put(s, "records", "tracking")
	v = m.run(context.Background(), data, collected(debian, installed("3.0.11-1")))
	if v.NotDone != "" || len(v.Also) != 1 || v.Also[0].NotDone != "" || !slices.Equal(statusesOf(v), []string{"CVE-2026-0001 fix available"}) {
		t.Errorf("with the second of another manager: %+v, %q", v, statusesOf(v))
	}

	m, data, s = both(testTracking{manager: softwarelist.ManagerDpkg, combining: vulnrecord.AnyRange})
	put(s, "records", "tracking")
	if v := m.run(context.Background(), data, collected(debian, installed("3.0.11-1"))); !strings.Contains(v.NotDone, "records and tracking cannot be matched together") {
		t.Errorf("datasets of one manager that combine differently gave %+v", v)
	}
}

// The units of the host's system every source names reach the match, each
// once, and the view names them; one no record names is not judged.
func TestMatchingGivesTheSystem(t *testing.T) {
	system := []softwarelist.SoftwareEntry{{Name: "debian", Version: "12", Manager: softwarelist.ManagerDpkg}}
	s := store.At(filepath.Join(t.TempDir(), "store"))
	records := testRecords{datasettest.Dataset{Name: "records", Applies: true}}
	one := testTracking{Dataset: datasettest.Dataset{Name: "tracking", Applies: true}, manager: softwarelist.ManagerDpkg, systems: system}
	two := testTracking{Dataset: datasettest.Dataset{Name: "tracking-two", Applies: true}, manager: softwarelist.ManagerDpkg, systems: system}
	for _, name := range []string{"records", "tracking", "tracking-two"} {
		datasettest.Put(t, s.Root(), datasettest.Dataset{Name: name}, datasettest.Content, dataNow.Add(-time.Hour), nil)
	}
	m := inventoryMatching{matched: []held.Source{records, one, two}, coverage: "Debian"}
	v := m.run(context.Background(), heldIn(s, records, one, two), collected(debian, installed("3.0.11-1")))
	if v.NotDone != "" || !slices.Equal(v.Systems, []vulnmatch.System{{Name: "debian", Installed: "12", NotJudged: "no record names it"}}) {
		t.Errorf("systems %+v, not done %q", v.Systems, v.NotDone)
	}

	// A Linux host whose running kernel no listed package installs, as WSL,
	// has it stated after the units judged.
	wsl := *debian
	wsl.KernelVersion, wsl.Kernels = "6.18.58.1-microsoft-standard-WSL2", &osfingerprint.Kernels{}
	v = m.run(context.Background(), heldIn(s, records, one, two), collected(&wsl, installed("3.0.11-1")))
	if want := []vulnmatch.System{{Name: "debian", Installed: "12", NotJudged: "no record names it"},
		{Name: "Linux kernel", Installed: wsl.KernelVersion, NotJudged: "no installed package the inventory lists installs it"}}; v.NotDone != "" || !slices.Equal(v.Systems, want) {
		t.Errorf("systems %+v, not done %q; want %+v", v.Systems, v.NotDone, want)
	}
}

// windows11 is a Windows 11 host behind the update that fixes CVE-2026-0003.
var windows11 = &osfingerprint.OSInfo{OS: "windows", Platform: "Microsoft Windows 11 Pro", PlatformVersion: "10.0.26300.9711", Architecture: "amd64",
	AdditionalInfo: map[string]string{"InstallationType": "Client"}}

// guidePage is one page in the form Microsoft's Security Update Guide
// answers, written for the tests: one CVE of windows11's product, fixed at
// build 10.0.26300.10075.
const guidePage = `{"@odata.count":1,"value":[{"id":"r1","cveNumber":"CVE-2026-0003","initialReleaseDate":"2026-11-10T08:00:00Z",` +
	`"releaseDate":"2026-11-10T08:00:00Z","product":"Windows 11 Version 26H2 for x64-based Systems","productId":1,` +
	`"baseProductVersion":"10.0.26300.0","architecture":"x64","severity":"Important","impact":"Elevation of Privilege",` +
	`"kbArticles":[{"articleName":"5070001","articleUrl":"https://support.microsoft.com/help/5070001","downloadName":"Security Update","fixedBuildNumber":"10.0.26300.10075"}]}]}`

// A Windows host is matched against Microsoft's guide among the datasets
// owatch knows: the match is of the host's product, names the system at its
// build, and finds what the build is missing under it, with the installed
// applications, whose dataset is not held, stated as not judged; the
// record that names what was found is the update that fixes it, by its KB.
func TestMatchingJudgesTheWindowsBuild(t *testing.T) {
	m := hostMatching()
	var guide held.Source
	if sources := m.sources(windows11, collects{system: true}); len(sources) > 0 {
		guide = sources[0]
	}
	if guide == nil {
		t.Fatal("no dataset owatch knows covers a Windows host")
	}
	keeper, ok := guide.(dataset.Keeper)
	if !ok {
		t.Fatalf("%s keeps what it fetches whole", guide.ID())
	}
	var kept bytes.Buffer
	if err := keeper.Keep(datasettest.Fetched([]byte(guidePage), guide.Origin(windows11).Places()[0]), windows11, &kept); err != nil {
		t.Fatal(err)
	}
	s := store.At(filepath.Join(t.TempDir(), "store"))
	datasettest.Put(t, s.Root(), guide, kept.String(), dataNow.Add(-time.Hour), nil)
	apps := []softwarelist.SoftwareEntry{{Name: "An Application", Version: "1.0", Manager: softwarelist.ManagerApplication}}
	v := m.run(context.Background(), heldIn(s, held.Known()...), collected(windows11, apps))
	if v.NotDone != "" || v.ID != "msrc-windows" || v.Version != "10.0.26300 x64 client" ||
		!slices.Equal(v.Systems, []vulnmatch.System{{Name: "Microsoft Windows 11 Pro", Installed: "10.0.26300.9711"}}) || v.Counts.Packages != 0 ||
		len(v.NotJudged) != 1 || v.NotJudged[0].Order != softwarelist.ManagerApplication || !strings.HasPrefix(v.NotJudged[0].Reason, "nvd-applications is not held") {
		t.Fatalf("the match is %+v", v)
	}
	if len(v.Packages) != 1 || !v.Packages[0].System || len(v.Packages[0].Vulnerabilities) != 1 {
		t.Fatalf("matched %+v", v.Packages)
	}
	if found := v.Packages[0].Vulnerabilities[0]; found.ID != "CVE-2026-0003" || found.Status != vulnmatch.StatusFixAvailable || found.Fixed != "10.0.26300.10075" ||
		!slices.Equal(found.Records, []string{"KB5070001"}) {
		t.Errorf("found %+v", found)
	}
	if got := m.run(context.Background(), heldIn(store.At(filepath.Join(t.TempDir(), "none")), held.Known()...), judged{system: windows11}); !strings.Contains(got.NotDone, "msrc-windows is not held") {
		t.Errorf("with the guide not held: %q", got.NotDone)
	}
}

// macOSAdvisory is Apple's advisory of macOS Tahoe 26.2 as CSAF, fixing
// CVE-2026-0006.
const macOSAdvisory = `{"document":{"category":"csaf_security_advisory","title":"About the security content of macOS Tahoe 26.2",` +
	`"tracking":{"initial_release_date":"2026-11-09T00:00:00Z","current_release_date":"2026-11-20T18:11:32Z"}},` +
	`"product_tree":{"branches":[{"category":"vendor","name":"Apple","branches":[{"category":"product_name","name":"macOS Tahoe",` +
	`"branches":[{"category":"product_version","name":"26.2","product":{"name":"macOS Tahoe 26.2","product_id":"APPLE-macos-26_2"}}]}]}]},` +
	`"vulnerabilities":[{"cve":"CVE-2026-0006","product_status":{"fixed":["APPLE-macos-26_2"]}}]}`

// A Mac is matched against Apple's security releases among the datasets
// owatch knows: the match is of the host's major release, names the system at
// its release, and finds what the release is missing under it, with the
// installed applications, whose dataset is not held, stated as not judged;
// the match carries the newest release the data names, and each
// vulnerability the address of the advisory that fixes it.
func TestMatchingJudgesTheMacOSRelease(t *testing.T) {
	m := hostMatching()
	mac := &osfingerprint.OSInfo{OS: "darwin", Platform: "darwin", PlatformVersion: "26.1"}
	var releases held.Source
	if sources := m.sources(mac, collects{system: true}); len(sources) > 0 {
		releases = sources[0]
	}
	if releases == nil {
		t.Fatal("no dataset owatch knows covers a Mac")
	}
	keeper, ok := releases.(dataset.Keeper)
	if !ok {
		t.Fatalf("%s keeps what it fetches whole", releases.ID())
	}
	fetched := dataset.Fetched{Data: strings.NewReader(macOSAdvisory), Size: int64(len(macOSAdvisory)), From: dataset.Place{URL: releases.Origin(mac).URL},
		Parts: []dataset.Part{{URL: "https://support.apple.com/content/dam/edam/applecare/images/en_US/otherassets/security/149721.json", Size: int64(len(macOSAdvisory))}}}
	var kept bytes.Buffer
	if err := keeper.Keep(fetched, mac, &kept); err != nil {
		t.Fatal(err)
	}
	s := store.At(filepath.Join(t.TempDir(), "store"))
	datasettest.Put(t, s.Root(), releases, kept.String(), dataNow.Add(-time.Hour), nil)
	apps := []softwarelist.SoftwareEntry{{Name: "An Application", Version: "1.0", Manager: softwarelist.ManagerApplication}}
	v := m.run(context.Background(), heldIn(s, held.Known()...), collected(mac, apps))
	if v.NotDone != "" || v.ID != "apple-macos" || v.Version != "macOS 26.2" ||
		!slices.Equal(v.Systems, []vulnmatch.System{{Name: "macOS", Installed: "26.1"}}) || v.Counts.Packages != 0 ||
		len(v.NotJudged) != 1 || v.NotJudged[0].Count != 1 || !strings.HasPrefix(v.NotJudged[0].Reason, "nvd-applications is not held") {
		t.Fatalf("the match is %+v", v)
	}
	if len(v.Packages) != 1 || !v.Packages[0].System || len(v.Packages[0].Vulnerabilities) != 1 {
		t.Fatalf("matched %+v", v.Packages)
	}
	if found := v.Packages[0].Vulnerabilities[0]; found.ID != "CVE-2026-0006" || found.Status != vulnmatch.StatusFixAvailable || found.Fixed != "26.2" ||
		len(found.Advisories) != 1 || found.Advisories[0].Address != "https://support.apple.com/en-us/149721" {
		t.Errorf("found %+v", found)
	}
	if got := m.run(context.Background(), heldIn(store.At(filepath.Join(t.TempDir(), "none")), held.Known()...), judged{system: mac}); !strings.Contains(got.NotDone, "apple-macos is not held") {
		t.Errorf("with Apple's releases not held: %q", got.NotDone)
	}
}

// statusesOf is each vulnerability of v with its status, in order.
func statusesOf(v *vulnmatch.View) []string {
	var out []string
	for _, l := range v.InOrder() {
		out = append(out, l.Vulnerability.ID+" "+l.Vulnerability.Status)
	}
	return out
}

// A run reads the host's inventory once: a read already made is what every
// module is given, and is left as it was. A package of it that installs a
// kernel, and one of FreeBSD's base system, is the system's: the system's
// kernel packages and base packages are those, or why the inventory was not
// read, and the software module's inventory is the rest.
func TestRunReadsItsInventoryOnce(t *testing.T) {
	kernel := softwarelist.SoftwareEntry{Name: "linux-image-6.1.0-57-amd64", Version: "6.1.192-3", Manager: "dpkg", Kernel: "6.1.0-57-amd64"}
	base := softwarelist.SoftwareEntry{Name: "FreeBSD-runtime", Version: "15.1p8", Manager: softwarelist.ManagerPkg, Source: "base/FreeBSD-runtime"}
	entries := append(installed("3.0.11-1"), kernel, base)
	result := &ScanResult{installed: inventoryRead{done: true, entries: slices.Clone(entries)}}
	collectSoftware(context.Background(), nil, result)
	if !slices.EqualFunc(result.Software, installed("3.0.11-1"), softwarelist.SoftwareEntry.Equal) || result.Modules[0] != inventoryModule(selection.NameSoftware) {
		t.Errorf("the software module collected %+v, rows %+v", result.Software, result.Modules)
	}
	if !slices.EqualFunc(result.installed.entries, entries, softwarelist.SoftwareEntry.Equal) {
		t.Errorf("the run's read of the inventory was changed: %+v", result.installed.entries)
	}
	if kernels := kernelsOf(context.Background(), &result.installed); kernels.NotRead != "" || !slices.EqualFunc(kernels.Installed, []softwarelist.SoftwareEntry{kernel}, softwarelist.SoftwareEntry.Equal) {
		t.Errorf("the system's kernel packages are %+v", kernels)
	}
	if packages, notRead := basePackagesOf(context.Background(), &result.installed); notRead != "" || !slices.EqualFunc(packages, []softwarelist.SoftwareEntry{base}, softwarelist.SoftwareEntry.Equal) {
		t.Errorf("the base system's packages are %+v, %q", packages, notRead)
	}

	failed := &ScanResult{installed: inventoryRead{done: true, err: errors.New("software enumeration failed: no package manager")}}
	if kernels := kernelsOf(context.Background(), &failed.installed); kernels.NotRead != "software enumeration failed: no package manager" || len(kernels.Installed) != 0 {
		t.Errorf("with the inventory not read the kernel packages are %+v", kernels)
	}
	if packages, notRead := basePackagesOf(context.Background(), &failed.installed); notRead != "software enumeration failed: no package manager" || packages != nil {
		t.Errorf("with the inventory not read the base packages are %+v, %q", packages, notRead)
	}
	collectSoftware(context.Background(), nil, failed)
	if failed.Modules[0].Result != finding.ResultError || failed.Software != nil {
		t.Errorf("with the inventory not read the software module recorded %+v", failed.Modules)
	}
}

// The OS fingerprint module reads the kernel packages from the run's
// inventory on a Linux host, and nothing of them on any other, whose kernel no
// package of the inventory installs; on FreeBSD it reads the packages the
// base system is installed as, and on no other host; and it asks the run's datasets what they
// state of the support of the host's release, which a store that holds none
// answers with why nothing is stated.
func TestOSModuleReadsKernelPackagesOnLinux(t *testing.T) {
	kernel := softwarelist.SoftwareEntry{Name: "linux-image-6.1.0-57-amd64", Version: "6.1.192-3", Manager: "dpkg", Kernel: "6.1.0-57-amd64"}
	base := softwarelist.SoftwareEntry{Name: "FreeBSD-runtime", Version: "15.1p8", Manager: softwarelist.ManagerPkg, Source: "base/FreeBSD-runtime"}
	result := &ScanResult{installed: inventoryRead{done: true, entries: append(installed("3.0.11-1"), kernel, base)}}
	collectOSInfo(context.Background(), heldIn(store.At(filepath.Join(t.TempDir(), "store"))), result)
	if result.OSInfo == nil {
		t.Skipf("this host cannot be identified: %v", result.Errors)
	}
	if support := result.OSInfo.Support; support == nil || support.NotStated == "" || len(support.Phases) != 0 {
		t.Errorf("with no dataset held the support of the release is %+v", support)
	}
	if freebsd := result.OSInfo.FreeBSD; (freebsd != nil) != (result.OSInfo.OS == osfingerprint.OSFreeBSD) ||
		freebsd != nil && !slices.EqualFunc(freebsd.Packages, []softwarelist.SoftwareEntry{base}, softwarelist.SoftwareEntry.Equal) {
		t.Errorf("on %s the module read the base system %+v", result.OSInfo.OS, freebsd)
	}
	kernels := result.OSInfo.Kernels
	if result.OSInfo.OS != osfingerprint.OSLinux {
		if kernels != nil {
			t.Errorf("on %s the module read the kernel packages %+v", result.OSInfo.OS, kernels)
		}
		return
	}
	if kernels == nil || !slices.EqualFunc(kernels.Installed, []softwarelist.SoftwareEntry{kernel}, softwarelist.SoftwareEntry.Equal) {
		t.Errorf("on Linux the module read the kernel packages %+v", kernels)
	}
}

// baseRecords is the test dataset as a source of records for FreeBSD hosts,
// naming the units of the base system as VuXML does, and one record of the
// kernel given, fixed at the first patch of 15.1.
type baseRecords struct{ datasettest.Dataset }

func (baseRecords) AppliesTo(host *osfingerprint.OSInfo) bool {
	return host.OS == osfingerprint.OSFreeBSD
}
func (baseRecords) Manager() string                               { return softwarelist.ManagerPkg }
func (baseRecords) Combining() vulnrecord.Combining               { return vulnrecord.AnyRange }
func (baseRecords) Release(*osfingerprint.OSInfo) (string, error) { return "FreeBSD", nil }
func (baseRecords) Systems(host *osfingerprint.OSInfo) ([]softwarelist.SoftwareEntry, []vulnmatch.System) {
	return vuxml.Document{}.Systems(host)
}

func (r baseRecords) Records(data io.Reader, host *osfingerprint.OSInfo, each func(vulnrecord.Record) error) (dataset.Facts, error) {
	facts, err := r.Check(data, host)
	if err != nil {
		return facts, err
	}
	facts.Version = "FreeBSD"
	return facts, each(vulnrecord.Record{ID: "a4e4a74c", Vulnerabilities: []string{"CVE-2026-0001"}, Modified: "2026-11-20T00:00:00Z",
		Affected: []vulnrecord.Affected{{Package: "FreeBSD-kernel", Ecosystem: "FreeBSD", Ranges: [][]vulnrecord.Bound{{{Kind: vulnrecord.From, Version: "15.1"}, {Kind: vulnrecord.Before, Version: "15.1_1"}}}}}})
}

// A FreeBSD system is matched as its base system states it: the kernel it
// runs, by the release freebsd-version gives and not the one gopsutil
// lowercases, judged and marked running beside the installed kernel a reboot
// would run, and the userland, which these records do not name, not judged;
// a jail's kernel stated as not judged, with why; and a stable branch's
// system alone stated unit by unit as not judged, not as no system covered.
func TestFreeBSDBaseSystemIsMatched(t *testing.T) {
	s := store.At(filepath.Join(t.TempDir(), "store"))
	source := baseRecords{datasettest.Dataset{Name: "base", Applies: true}}
	datasettest.Put(t, s.Root(), datasettest.Dataset{Name: "base"}, datasettest.Content, dataNow.Add(-time.Hour), nil)
	m := inventoryMatching{host: func() (*osfingerprint.OSInfo, error) { return nil, errors.New("not asked") }, matched: []held.Source{source}, coverage: "FreeBSD"}
	host := func(b osfingerprint.FreeBSDBase) *osfingerprint.OSInfo {
		return &osfingerprint.OSInfo{OS: "freebsd", Platform: "freebsd", PlatformVersion: "15.1-release", KernelVersion: "15.1-release", FreeBSD: &b}
	}

	v := m.run(context.Background(), heldIn(s, source), judged{system: host(osfingerprint.FreeBSDBase{Userland: "15.1-RELEASE-p8", KernelRunning: "15.1-RELEASE", KernelInstalled: "15.1-RELEASE-p8"})})
	states := map[string]string{}
	for _, unit := range v.Systems {
		states[unit.Label()] = unit.KernelState() + "|" + v.SystemFound(unit)
	}
	want := map[string]string{
		"FreeBSD 15.1_8":        "|not judged: no record names it",
		"FreeBSD-kernel 15.1":   "running|1 vulnerability with a fix available, 0 unfixed",
		"FreeBSD-kernel 15.1_8": "installed, not running|no vulnerability matched; this does not say it has none",
	}
	if v.NotDone != "" || !reflect.DeepEqual(states, want) {
		t.Errorf("patched and not rebooted: %q, units %v", v.NotDone, states)
	}

	v = m.run(context.Background(), heldIn(s, source), judged{system: host(osfingerprint.FreeBSDBase{Userland: "15.1-RELEASE", KernelRunning: "15.1-RELEASE", Jailed: true})})
	if at := slices.IndexFunc(v.Systems, func(unit vulnmatch.System) bool { return unit.Name == "FreeBSD-kernel" }); at < 0 || v.Systems[at].NotJudged != "a jail does not see the host's kernel" {
		t.Errorf("a jail's units are %+v", v.Systems)
	}

	v = m.run(context.Background(), heldIn(s, source), judged{system: host(osfingerprint.FreeBSDBase{Userland: "15.1-STABLE", KernelRunning: "15.1-STABLE", KernelInstalled: "15.1-STABLE"})})
	if v.NotDone != "" || len(v.Systems) != 2 || v.Systems[0].NotJudged == "" || v.Systems[1].NotJudged == "" {
		t.Errorf("a stable branch alone: %q, units %+v", v.NotDone, v.Systems)
	}
}

// wslSystem is a system under WSL 3.0.5.0 whose kernel is of kind, with the
// upstream version a kernel of Microsoft's states and Microsoft's release of
// it.
func wslSystem(platform, release, kind, upstream string) *osfingerprint.OSInfo {
	w := &osfingerprint.WSL{Kernel: kind, Upstream: upstream, Package: "3.0.5.0"}
	if kind == osfingerprint.WSLKernelMicrosoft {
		w.Release = strings.TrimSuffix(release, "-microsoft-standard-WSL2")
	}
	return &osfingerprint.OSInfo{OS: "linux", Platform: platform, PlatformVersion: "22.04", KernelVersion: release,
		Kernels: &osfingerprint.Kernels{}, WSL: w}
}

// A host's packages are what its match is of: under WSL the distribution's
// dataset comes before the kernel's own, which applies to no host whose
// kernel is not Microsoft's, and the guide's rows of WSL come last, on every
// host under WSL, so they are what a match is of only where nothing else
// applies.
func TestTheKernelsDatasetFollowsTheDistributions(t *testing.T) {
	m := hostMatching()
	ids := func(host *osfingerprint.OSInfo) []string {
		var out []string
		for _, s := range m.sources(host, collects{system: true, packages: true}) {
			out = append(out, s.ID())
		}
		return out
	}
	const microsoft = "6.18.58.1-microsoft-standard-WSL2"
	for name, tt := range map[string]struct {
		host *osfingerprint.OSInfo
		want []string
	}{
		"Ubuntu, Microsoft's kernel": {wslSystem("ubuntu", microsoft, osfingerprint.WSLKernelMicrosoft, "6.18.58"), []string{"osv-ubuntu", "osv-linux", "msrc-wsl"}},
		"Alpine, Microsoft's kernel": {wslSystem("alpine", microsoft, osfingerprint.WSLKernelMicrosoft, "6.18.58"), []string{"osv-alpine", "osv-linux", "msrc-wsl"}},
		"Arch, Microsoft's kernel":   {wslSystem("arch", microsoft, osfingerprint.WSLKernelMicrosoft, "6.18.58"), []string{"osv-linux", "msrc-wsl"}},
		"Ubuntu, a custom kernel":    {wslSystem("ubuntu", "6.12.9-mykernel", osfingerprint.WSLKernelCustom, ""), []string{"osv-ubuntu", "msrc-wsl"}},
		"Ubuntu, WSL 1":              {wslSystem("ubuntu", "4.4.0-19041-Microsoft", osfingerprint.WSLKernelNone, ""), []string{"osv-ubuntu", "msrc-wsl"}},
		"Arch, a custom kernel":      {wslSystem("arch", "6.12.9-mykernel", osfingerprint.WSLKernelCustom, ""), []string{"msrc-wsl"}},
		"Ubuntu, not under WSL":      {&osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04", KernelVersion: "6.8.0-45-generic"}, []string{"osv-ubuntu"}},
	} {
		if got := ids(tt.host); !slices.Equal(got, tt.want) {
			t.Errorf("%s: matched against %q, want %q", name, got, tt.want)
		}
	}
}

// Under WSL the running kernel is the unit the kernel's own records name
// where it is Microsoft's, at the upstream version it is built on, and is
// judged, beside the WSL package and Microsoft's own release of the kernel,
// which the guide's rows name; a custom kernel and WSL 1 are units not
// judged, each saying why, as Microsoft's is in a match that reads no dataset
// naming it.
func TestSystemsOfAKernelUnderWSL(t *testing.T) {
	m := hostMatching()
	const microsoft = "6.18.58.1-microsoft-standard-WSL2"
	notJudged := func(kernel, reason string) []vulnmatch.System {
		return []vulnmatch.System{{Name: "Linux kernel", Installed: kernel, NotJudged: reason}}
	}
	own := wslSystem("ubuntu", microsoft, osfingerprint.WSLKernelMicrosoft, "6.18.58")
	systems, unjudged := systemsOf(m.sources(own, collects{system: true, packages: true}), own)
	want := []softwarelist.SoftwareEntry{{Name: "Kernel", Version: "6.18.58", Manager: softwarelist.ManagerLinuxKernel, Kernel: microsoft},
		{Name: "Windows Subsystem for Linux", Version: "3.0.5.0", Manager: softwarelist.ManagerWSL},
		{Name: "WSL 2 kernel", Version: "6.18.58.1", Manager: softwarelist.ManagerWSL, Kernel: microsoft}}
	if !slices.EqualFunc(systems, want, softwarelist.SoftwareEntry.Equal) || unjudged != nil {
		t.Errorf("Microsoft's kernel: %+v, %+v; want %+v judged", systems, unjudged, want)
	}
	own.Kernels = nil
	if systems, unjudged := systemsOf(m.sources(own, collects{system: true, packages: true}), own); !slices.EqualFunc(systems, want, softwarelist.SoftwareEntry.Equal) || unjudged != nil {
		t.Errorf("Microsoft's kernel, no kernel packages collected: %+v, %+v; want %+v judged", systems, unjudged, want)
	}
	distribution := m.sources(wslSystem("ubuntu", "6.12.9-mykernel", osfingerprint.WSLKernelCustom, ""), collects{system: true, packages: true})[:1]
	for name, tt := range map[string]struct {
		system *osfingerprint.OSInfo
		want   []vulnmatch.System
	}{
		"a custom kernel": {wslSystem("ubuntu", "6.12.9-mykernel", osfingerprint.WSLKernelCustom, ""),
			notJudged("6.12.9-mykernel", "it is a custom kernel, whose release does not state the kernel source it was built from")},
		"WSL 1": {wslSystem("ubuntu", "4.4.0-19041-Microsoft", osfingerprint.WSLKernelNone, ""),
			notJudged("4.4.0-19041-Microsoft", "WSL 1 runs no Linux kernel")},
		"Microsoft's, no dataset naming it": {wslSystem("ubuntu", microsoft, osfingerprint.WSLKernelMicrosoft, "6.18.58"),
			notJudged(microsoft, "no dataset of this match names Microsoft's WSL 2 kernel")},
	} {
		if systems, unjudged := systemsOf(distribution, tt.system); len(systems) != 0 || !slices.Equal(unjudged, tt.want) {
			t.Errorf("%s: %+v, %+v; want %+v not judged", name, systems, unjudged, tt.want)
		}
	}
}

// A unit only a dataset that was not read judges says that dataset was not
// read, and how to get it, where it would say no record names it; a unit of
// the first dataset's manager, and one judged, are left as they are.
func TestAUnitWhoseDatasetWasNotReadSaysSo(t *testing.T) {
	kernel := []softwarelist.SoftwareEntry{{Name: "Kernel", Version: "6.18.58", Manager: softwarelist.ManagerLinuxKernel}}
	built := []softwarelist.SoftwareEntry{{Name: "Ubuntu kernel", Version: "7.0.0-44.44", Manager: softwarelist.ManagerDpkg}}
	const why = "osv-linux is not held; fetch it with owatch data refresh, or install it with owatch data import"
	units := func() []vulnmatch.System {
		return []vulnmatch.System{
			{Name: "Kernel", Installed: "6.18.58", Order: softwarelist.ManagerLinuxKernel, NotJudged: "no record names it"},
			{Name: "linux", Installed: "6.1.0-1", NotJudged: "no record names it"},
			{Name: "Kernel", Installed: "6.18.59", Order: softwarelist.ManagerLinuxKernel},
			{Name: "Ubuntu kernel", Installed: "7.0.0-44.44", NotJudged: "no record names it"},
			{Name: "Kernel", Installed: "6.18.58", NotJudged: "no record names it"},
			{Name: "Kernel", Installed: "6.18.57", Order: softwarelist.ManagerLinuxKernel, NotJudged: "no record names it"},
		}
	}
	for name, tt := range map[string]struct {
		named   []softwarelist.SoftwareEntry
		read    dataset.Use
		changed []int
	}{
		"the kernel's dataset not read":                 {kernel, dataset.Use{NotDone: why}, []int{0}},
		"the kernel's dataset read":                     {kernel, dataset.Use{}, nil},
		"a dataset of the packages' manager not read":   {built, dataset.Use{NotDone: why}, []int{3}},
		"a dataset that names no unit not read":         {nil, dataset.Use{NotDone: why}, nil},
		"a unit judged is left as it is":                {[]softwarelist.SoftwareEntry{{Name: "Kernel", Version: "6.18.59", Manager: softwarelist.ManagerLinuxKernel}}, dataset.Use{NotDone: why}, nil},
		"a unit of the name at another manager's order": {[]softwarelist.SoftwareEntry{{Name: "Kernel", Version: "6.18.58", Manager: softwarelist.ManagerRPM}}, dataset.Use{NotDone: why}, nil},
	} {
		got, want := units(), units()
		notRead(got, tt.named, softwarelist.ManagerDpkg, tt.read)
		for _, at := range tt.changed {
			want[at].NotJudged = why
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
}

// builtSystem is a container of platform whose host's kernel Ubuntu built.
func builtSystem(platform, version string) *osfingerprint.OSInfo {
	return &osfingerprint.OSInfo{OS: "linux", Platform: platform, PlatformVersion: version, KernelVersion: "7.0.0-44-generic", Kernels: &osfingerprint.Kernels{},
		Container:   &osfingerprint.Container{Runtime: osfingerprint.ContainerDocker},
		KernelBuild: &osfingerprint.KernelBuild{Distribution: osfingerprint.KernelUbuntu, Version: "7.0.0-44.44", Flavour: "generic", Upstream: "7.0.14"}}
}

// In a container whose host's kernel Ubuntu built, Ubuntu's records of that
// kernel are read after the datasets of the container's own packages, of
// whatever manager, which stay what the match is of, and alone where none
// covers them; the kernel is their unit, judged, and no unit not judged. A
// container whose kernel states no build has no such dataset, and its kernel
// is stated as its host's.
func TestTheBuiltKernelsDatasetFollowsTheContainersOwn(t *testing.T) {
	m := hostMatching()
	for name, tt := range map[string]struct {
		host *osfingerprint.OSInfo
		want []string
	}{
		"Debian": {builtSystem("debian", "12.15"), []string{"osv-debian", "osv-ubuntu-kernel"}},
		"Alpine": {builtSystem("alpine", "3.20.10"), []string{"osv-alpine", "osv-ubuntu-kernel"}},
		"Ubuntu": {builtSystem("ubuntu", "22.04"), []string{"osv-ubuntu", "osv-ubuntu-kernel"}},
		"Fedora": {builtSystem("fedora", "44"), []string{"fedora-updates", "fedora-tracking-bugs", "osv-ubuntu-kernel"}},
		"Arch":   {builtSystem("arch", "rolling"), []string{"osv-ubuntu-kernel"}},
	} {
		var got []string
		for _, s := range m.sources(tt.host, collects{system: true, packages: true}) {
			got = append(got, s.ID())
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: matched against %q, want %q", name, got, tt.want)
		}
		systems, unjudged := systemsOf(m.sources(tt.host, collects{system: true, packages: true}), tt.host)
		want := []softwarelist.SoftwareEntry{{Name: "Ubuntu kernel", Version: "7.0.0-44.44", Manager: softwarelist.ManagerDpkg, Kernel: "7.0.0-44-generic"}}
		if !slices.EqualFunc(systems, want, softwarelist.SoftwareEntry.Equal) || unjudged != nil {
			t.Errorf("%s: units %+v, not judged %+v; want %+v judged", name, systems, unjudged, want)
		}
	}
	plain := builtSystem("debian", "12.15")
	plain.KernelBuild = nil
	systems, unjudged := systemsOf(m.sources(plain, collects{system: true, packages: true}), plain)
	if len(m.sources(plain, collects{system: true, packages: true})) != 1 || len(systems) != 0 || len(unjudged) != 1 ||
		unjudged[0].NotJudged != "it is the kernel of the container's host, which no package of the container installs" {
		t.Errorf("a kernel that states no build: %+v, %+v", systems, unjudged)
	}
}

// A run's projection associates the audit it holds with its match: the
// condition lists the vulnerability in the package it rests on, the
// vulnerability lists the condition, and the audit names the data matched
// against. The run's own match is not changed, and a projection holding only
// one of the two states nothing of the other.
func TestAllAssociatesTheAuditWithTheMatch(t *testing.T) {
	audited := &audit.Result{Results: []finding.AuditResult{{Key: "ssh", Conditions: []finding.Condition{{
		Key: "ssh.root_login_permitted", Result: finding.ResultPass,
		RestsOn: []finding.RestsOn{{Kind: finding.RestPackage, Name: "libssl3", Manager: "dpkg", File: "/usr/lib/libssl.so.3"}},
	}}}}}
	matched := &vulnmatch.View{Order: "dpkg", Packages: []vulnmatch.PackageMatches{{
		Package: "openssl", Installed: "3.0.11-1", Binaries: []string{"libssl3"},
		Vulnerabilities: []vulnmatch.Vulnerability{{ID: "CVE-2026-0001", Status: vulnmatch.StatusUnfixed}},
	}}}
	matched.ID = "records"

	view := toAllResult(&ScanResult{SecurityAudit: audited, Vulns: matched}, "")
	listed := view.Security.Results[0].Conditions[0].Vulnerabilities
	if len(listed) != 1 || listed[0].ID != "CVE-2026-0001" || view.Security.Associated == nil || view.Security.Associated.ID != "records" {
		t.Errorf("the condition lists %+v, associated with %+v", listed, view.Security.Associated)
	}
	if bears := view.Vulns.Packages[0].Vulnerabilities[0].Conditions; len(bears) != 1 || bears[0].Check != "ssh" || bears[0].Key != "ssh.root_login_permitted" {
		t.Errorf("the vulnerability lists %+v", bears)
	}
	if matched.Packages[0].Vulnerabilities[0].Conditions != nil {
		t.Error("the run's own match was changed")
	}
	if alone := toAllResult(&ScanResult{SecurityAudit: audited}, ""); alone.Security.Associated != nil || alone.Vulns != nil {
		t.Errorf("an audit with no match states %+v", alone.Security.Associated)
	}
	if alone := toAllResult(&ScanResult{Vulns: matched}, ""); alone.Security != nil || alone.Vulns != matched {
		t.Error("a match with no audit is not the run's own")
	}
}
