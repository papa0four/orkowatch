// cmd/commands/matching_test.go

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/papa0four/orkowatch/cmd/commands/delivery/deliverytest"
	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/cmd/commands/matching"
	"github.com/papa0four/orkowatch/cmd/commands/matching/matchingtest"
	"github.com/papa0four/orkowatch/cmd/commands/security"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/dataset/msrc"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/security/audit"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/selection"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/tui"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
)

// debianMatching is matching that knows the test records, with a run's data
// over a store in a temporary directory.
func debianMatching(t *testing.T) (matching.Matching, *held.Run, store.Store) {
	t.Helper()
	records, data, s := matchingtest.Held(t)
	return matching.Matching{
		Host:     func(context.Context) (*osfingerprint.OSInfo, error) { return matchingtest.Debian, nil },
		Matched:  []held.Source{records},
		Coverage: "Debian",
	}, data, s
}

// collected is what a run that fingerprinted system, or none when nil, and
// inventoried packages gives a match.
func collected(system *osfingerprint.OSInfo, packages []softwarelist.SoftwareEntry) matching.Judged {
	return matching.Judged{System: system, Packages: packages, Inventoried: true}
}

// The view is the software module's section of every report: JSON and YAML
// carry it under vulnerabilities, the text of all and of software alone show
// it, and a saved report reads it back.
func TestVulnerabilitiesInTheReports(t *testing.T) {
	m, reads, s := debianMatching(t)
	datasettest.Put(t, s.Root(), datasettest.Dataset{Name: "records"}, datasettest.Content, dataNow.Add(-time.Hour), nil)
	result := &ScanResult{
		Timestamp: dataNow,
		Modules:   []moduleRun{{Name: selection.NameSoftware, Result: finding.ResultInformational}},
		Software:  matchingtest.Installed("3.0.11-1"),
		Vulns:     m.Run(context.Background(), reads, collected(matchingtest.Debian, matchingtest.Installed("3.0.11-1"))),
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
	_, report, err := openSaved("saved.json", delivery.FormatJSON, delivery.FormatText, data)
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
	data := matchingtest.HeldIn(store.At(filepath.Join(t.TempDir(), "store")), held.Known()...)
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
			result.Software = matchingtest.Installed("3.0.11-1")
			result.Modules = append(result.Modules, inventoryModule(selection.NameSoftware))
		},
	}
	s := store.At(filepath.Join(t.TempDir(), "store"))
	cmd := newModuleCmd(standaloneModule{use: "probe"}, module, "probe", func() *held.Run { return matchingtest.HeldIn(s, held.Known()...) }, func() bool { return false })
	dir, saving := deliverytest.ReportFile(t)
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(append([]string{"-o", "json"}, saving...))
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
	_, data, _ := debianMatching(t)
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
	_, data, _ := debianMatching(t)
	fingerprinted := &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12.15", KernelVersion: "6.1.0-57-amd64", Kernels: &osfingerprint.Kernels{}}
	for name, result := range map[string]*ScanResult{
		"osinfo alone":            {Modules: []moduleRun{inventoryModule(selection.NameOS)}, OSInfo: fingerprinted},
		"software alone":          {Modules: []moduleRun{inventoryModule(selection.NameSoftware)}, Software: matchingtest.Installed("3.0.11-1")},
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
	if !matchCollected(context.Background(), data, freebsd) || freebsd.Vulns.NotDone != "no dataset owatch knows covers this system's kernel, build, or release" {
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
	_, data, _ := debianMatching(t)
	excluded := &allCmd{skipped: selection.ModuleOS | selection.ModuleSoftware}
	shown := &reported{}
	excluded.match(context.Background(), data, &ScanResult{}, shown)
	if len(shown.calls) != 0 {
		t.Errorf("with both excluded the display was told %q", shown.calls)
	}
	if tasks := excluded.tasks(0); !slices.ContainsFunc(tasks, func(task tui.Task) bool { return task.ID == matching.Name && task.Skipped }) {
		t.Errorf("with both excluded the tasks are %+v", tasks)
	}
	for _, one := range []selection.CheckMask{selection.ModuleOS, selection.ModuleSoftware} {
		c := &allCmd{skipped: one}
		if tasks := c.tasks(0); !slices.ContainsFunc(tasks, func(task tui.Task) bool { return task.ID == matching.Name && !task.Skipped }) {
			t.Errorf("with %b alone excluded the tasks are %+v", one, tasks)
		}
	}

	c := &allCmd{skipped: selection.ModuleOS}
	result := &ScanResult{Modules: []moduleRun{skippedModule(selection.NameOS), erroredModule(selection.NameSoftware, errors.New("no package manager"))}}
	c.match(context.Background(), data, result, shown)
	if want := []string{"start vulnerabilities", "finish vulnerabilities " + string(finding.ResultNotApplicable)}; !slices.Equal(shown.calls, want) || result.Vulns != nil {
		t.Errorf("with nothing read the display was told %q, want %q", shown.calls, want)
	}

	// With the software module excluded, the system the run fingerprinted is
	// still matched.
	shown = &reported{}
	c = &allCmd{skipped: selection.ModuleSoftware}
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
	v := matching.NotDone("records", "records is not held")
	software := softwarelist.View(matchingtest.Installed("3.0.11-1"))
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
	m, reads, s := debianMatching(t)
	datasettest.Put(t, s.Root(), datasettest.Dataset{Name: "records"}, datasettest.Content, dataNow.Add(-time.Hour), nil)
	matched := m.Run(context.Background(), reads, collected(matchingtest.Debian, matchingtest.Installed("3.0.11-1")))
	for _, v := range []*vulnmatch.View{matched, matching.NotDone("records", "records is not held")} {
		row := matchRow(v)
		if row.Name != matching.Name || row.Result != finding.ResultInformational || row.Reason != v.Summary() {
			t.Errorf("the row is %+v for the match %q", row, v.Summary())
		}
	}
	if !strings.HasPrefix(matched.Summary(), "matched against records: ") {
		t.Errorf("the match states itself as %q", matched.Summary())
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
// each, with owatch data and owatch browse, where r is offered: on a report
// of owatch osinfo and of owatch audit too, and not on a saved audit.
func TestHelpSaysWhatEachCommandJudges(t *testing.T) {
	for name, c := range map[string]struct {
		long    string
		says    []string
		saysNot string
	}{
		"owatch software": {newSoftwareCmd().Long, []string{
			"On " + render.List(matching.CoveredSoftware) + ", the packages are then matched against the host's dataset",
			"The packages alone are judged. A package that installs a kernel is the system's: owatch osinfo and owatch all list and judge it, as they do the Windows build",
			"A snap is judged through the distribution packages it records inside it, those of an Ubuntu release on any Linux host, as a match of their own listed after the host's",
			"A fix of one is stated as fixed upstream, since the snap's publisher ships it and the host's updates do not",
			"On Windows and macOS the entries are applications, matched against the National Vulnerability Database's CVEs of applications (nvd-applications)",
			"judged by the version its vendor releases, an upstream version match. An application tied to no product is counted as not mapped, and one that is the system's own is judged as the system.",
			"In the results browser, r refreshes every dataset this version of owatch knows that applies to the host",
		}, "it is the system's build that is matched"},
		"owatch osinfo": {newOsinfoCmd().Long, []string{
			"On " + render.List(matching.CoveredKernels) + " it is every kernel an installed package holds, the running one and those installed beside it",
			"and on " + render.List(matching.CoveredBuilds) + " the build, against Microsoft's Security Update Guide or its monthly CVRF documents",
			"A kernel installed and not running is counted on one line of the text",
			"On " + render.List(matching.CoveredBases) + " it is the base system, against VuXML's FreeBSD and FreeBSD-kernel entries as pkg's base audit reads them",
			"On " + render.List(matching.CoveredReleases) + " it is the release, at its version, as 26.1, against Apple's security releases of macOS (apple-macos)",
			"A CVE Apple fixed only in a later major release is counted in the dataset's note and not listed",
			"On a Linux host with snaps, a Snap packages of line names each release the snaps list packages of, every revision counted, or says why the snaps could not be read",
			"The Target line ends with those releases, since they decide which records are fetched for the packages inside the snaps",
			"Before it collects anything, the command checks the datasets it reads",
			"In the results browser, r refreshes every dataset this version of owatch knows that applies to the host",
		}, "On Windows and macOS the entries are applications"},
		"owatch data":         {newDataCmd().Long, []string{"r in the results browser of owatch osinfo, owatch software, owatch audit, and owatch all, and of a saved report of owatch osinfo, owatch software, or owatch all in owatch browse, which refresh through it"}, "owatch software, and owatch all"},
		"owatch data refresh": {refreshCmdLong(t), []string{"r in the results browser of owatch osinfo, owatch software, owatch audit, and owatch all, and of a saved report of owatch osinfo, owatch software, or owatch all in owatch browse, which runs its steps"}, "owatch software, and owatch all"},
		"owatch browse": {newBrowseCmd().Long, []string{
			"On a saved report of owatch osinfo, owatch software, or owatch all whose system or packages were matched against a dataset, or whose packages inside snaps were",
			"matches again what it holds, the system it names and its saved packages",
			"A report can be matched again only on a host of its release and, where its system or audit names one, its architecture",
			"a report with no system section, as one of owatch software, has its packages alone matched",
			"A saved report of owatch audit holds no inventory to match again, so r is not offered on it; a saved report of owatch all holds one",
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

// A saved report is of its release where a dataset its parts are matched
// against is the one it names, and is judged by the first otherwise.
func TestReleaseIsOfTheDatasetASavedReportNames(t *testing.T) {
	m := matching.ForHost()
	m.Matched = []held.Source{matchingtest.Vendor{Dataset: datasettest.Dataset{Name: "applications", Applies: true}, Of: softwarelist.ManagerApplication}, msrc.Guide{}}
	for _, tt := range []struct {
		of     matching.Collects
		saved  string
		wantID string
	}{
		{matching.Collects{System: true, Packages: true}, "", "applications"},
		{matching.Collects{System: true, Packages: true}, "msrc-windows", "msrc-windows"},
		{matching.Collects{System: true, Packages: true}, "osv-debian", "applications"},
		{matching.Collects{Packages: true}, "msrc-windows", "applications"},
		{matching.Collects{System: true}, "applications", "msrc-windows"},
	} {
		if id, _, err := m.Release(matchingtest.Windows11, tt.of, tt.saved); err != nil || id != tt.wantID {
			t.Errorf("the release of %+v saved as %q is of %q, %v; want %q", tt.of, tt.saved, id, err, tt.wantID)
		}
	}

	system := matchingtest.Windows11.View()
	guide := &vulnmatch.View{Use: dataset.Use{Provenance: dataset.Provenance{ID: "msrc-windows", Version: "10.0.26300 x64 client"}}}
	for name, saved := range map[string]allResult{
		"a report of the system alone":                              {System: &system, Vulns: guide},
		"a report of both whose applications' dataset was not read": {System: &system, Modules: []moduleRun{inventoryModule(selection.NameSoftware)}, Software: &softwarelist.SoftwareView{}, Vulns: guide},
	} {
		if err := (&allRun{matching: m, all: saved}).check(matchingtest.Windows11); err != nil {
			t.Errorf("%s is refused on its own host: %v", name, err)
		}
	}
	alone := allResult{Modules: []moduleRun{inventoryModule(selection.NameSoftware)}, Software: &softwarelist.SoftwareView{}, Vulns: guide}
	if err := (&allRun{matching: m, all: alone}).check(matchingtest.Windows11); err == nil || !strings.Contains(err.Error(), "matched against applications every release") {
		t.Errorf("a report of the inventory alone that names the system's dataset: %v", err)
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

// read is an inventory whose read gives entries or err.
func read(entries []softwarelist.SoftwareEntry, err error) matching.Inventory {
	return matching.Inventory{Read: func(context.Context) ([]softwarelist.SoftwareEntry, error) { return entries, err }}
}

// The software module collects the packages of the run's inventory that are
// not the system's, leaving the run's read of it as it was, and records why
// where the inventory was not read.
func TestSoftwareModuleCollectsWhatIsNotTheSystems(t *testing.T) {
	kernel := softwarelist.SoftwareEntry{Name: "linux-image-6.1.0-57-amd64", Version: "6.1.192-3", Manager: "dpkg", Kernel: "6.1.0-57-amd64"}
	base := softwarelist.SoftwareEntry{Name: "FreeBSD-runtime", Version: "15.1p8", Manager: softwarelist.ManagerPkg, Source: "base/FreeBSD-runtime"}
	entries := append(matchingtest.Installed("3.0.11-1"), kernel, base)
	result := &ScanResult{installed: read(slices.Clone(entries), nil)}
	collectSoftware(context.Background(), nil, result)
	if !slices.EqualFunc(result.Software, matchingtest.Installed("3.0.11-1"), softwarelist.SoftwareEntry.Equal) || result.Modules[0] != inventoryModule(selection.NameSoftware) {
		t.Errorf("the software module collected %+v, rows %+v", result.Software, result.Modules)
	}
	if got, err := result.installed.Get(context.Background()); err != nil || !slices.EqualFunc(got, entries, softwarelist.SoftwareEntry.Equal) {
		t.Errorf("the run's read of the inventory was changed: %+v, %v", got, err)
	}

	failed := &ScanResult{installed: read(nil, errors.New("software enumeration failed: no package manager"))}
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
	result := &ScanResult{installed: read(append(matchingtest.Installed("3.0.11-1"), kernel, base), nil)}
	collectOSInfo(context.Background(), matchingtest.HeldIn(store.At(filepath.Join(t.TempDir(), "store"))), result)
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

// The help of each command that opens the results browser on findings or
// vulnerabilities says what x does there, in the browser's own words.
func TestHelpSaysWhatTheFoldKeyDoes(t *testing.T) {
	for name, long := range map[string]string{
		"owatch all":      newAllCmd().Long,
		"owatch osinfo":   newOsinfoCmd().Long,
		"owatch software": newSoftwareCmd().Long,
		"owatch browse":   newBrowseCmd().Long,
	} {
		if !strings.Contains(long, tui.FoldHelp) {
			t.Errorf("the help of %s does not say what x does", name)
		}
	}
}
