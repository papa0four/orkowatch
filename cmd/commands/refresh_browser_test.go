// cmd/commands/refresh_browser_test.go

package cmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/papa0four/orkowatch/cmd/commands/delivery"
	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/cmd/commands/matching"
	"github.com/papa0four/orkowatch/cmd/commands/matching/matchingtest"
	"github.com/papa0four/orkowatch/cmd/commands/refresh"
	"github.com/papa0four/orkowatch/cmd/commands/refresh/refreshtest"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/dataset/lifecycle"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/security/audit"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/selection"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/tui"
)

// onData is the refresh of the browser over d's state, as refresh.OnHost
// gives a host's, with nothing yet to match again.
func onData(d *dataCmd) refresh.Browser {
	return refresh.Browser{Planner: d.planner(), Open: d.open, NewRun: d.run}
}

// textOut is output flags resolved to the text format.
func textOut(t *testing.T) *delivery.Flags {
	t.Helper()
	cmd := &cobra.Command{Use: "probe"}
	out := delivery.Bind(cmd)
	if err := out.Resolve(cmd); err != nil {
		t.Fatal(err)
	}
	return out
}

// unmatched is a run on Debian whose inventory was not matched, its records
// not held, with the audit's counts read from no catalog.
func unmatched() *ScanResult {
	v := matching.NotDone("records", "records is not held; fetch it with owatch data refresh, or install it with owatch data import")
	return &ScanResult{
		Timestamp:     dataNow,
		OSInfo:        matchingtest.Debian,
		Software:      matchingtest.Installed("3.0.11-1"),
		Vulns:         v,
		Modules:       []moduleRun{inventoryModule(selection.NameSoftware), matchRow(v)},
		SecurityAudit: &audit.Result{},
	}
}

// browsing is the refresh of result's browser over a data command that
// fetches the test records into a store in a temporary directory.
func browsing(t *testing.T, result *ScanResult) (*refresh.Browser, *allRun, *refreshtest.Served) {
	t.Helper()
	d, s, origins := refreshing(t, false, "")
	m, _, _ := debianMatching(t)
	m.Matched = []held.Source{matchingtest.Source{Dataset: datasettest.Dataset{Name: "records", Applies: true, From: refreshtest.At("records")}}}
	origins.Sizes["records"] = int64(len(datasettest.Content))
	d.known = held.Datasets(m.Matched)
	d.run = func() *held.Run { return matchingtest.HeldIn(s, held.Datasets(m.Matched)...) }
	live := liveRun(onData(d), m, result, "owatch all", "", delivery.FormatText)
	if !live.offered(t.Context()) {
		t.Fatalf("no refresh for %+v", result.Vulns)
	}
	return live.browser(matchingtest.HeldIn(s, held.Datasets(m.Matched)...)), live, origins
}

// A run whose inventory was matched against a dataset offers the refresh;
// one no dataset covers, or with no inventory matched, does not.
func TestLiveRefreshOffered(t *testing.T) {
	d, _, _ := refreshing(t, false, "")
	m, data, _ := debianMatching(t)
	if liveRefreshFor(t.Context(), onData(d), m, data, unmatched(), "owatch all", "", textOut(t)) == nil {
		t.Error("a run matched against records offers no refresh")
	}
	uncovered := unmatched()
	uncovered.Vulns = matching.NotDone("", "no dataset owatch knows covers this host")
	for name, result := range map[string]*ScanResult{"no dataset covers it": uncovered, "no inventory matched": {}} {
		if liveRefreshFor(t.Context(), onData(d), m, data, result, "owatch all", "", textOut(t)) != nil {
			t.Errorf("%s: a refresh is offered", name)
		}
	}
}

// snapsAlone is a run on a host no dataset covers whose inventory is one
// snap that lists a package of a release of distribution, matched against a store that
// holds nothing, with the matching, the data command, and the origins a
// refresh of it reads: the test records of the packages inside snaps.
func snapsAlone(t *testing.T, distribution string) (*ScanResult, matching.Matching, *dataCmd, store.Store, *refreshtest.Served) {
	t.Helper()
	d, s, origins := refreshing(t, false, "")
	records := matchingtest.Snaps{Dataset: datasettest.Dataset{Name: "snap-records", From: refreshtest.At("snap-records")}}
	origins.Sizes["snap-records"] = int64(len(datasettest.PartContent))
	origins.Sends = map[string]string{"snap-records": datasettest.PartContent}
	of := softwarelist.Release{Distribution: distribution, Release: "22.04"}
	host := &osfingerprint.OSInfo{OS: "linux", Platform: "arch", Snaps: &osfingerprint.SnapReleases{Listed: []softwarelist.Release{of}}}
	m := matching.Matching{Host: func(context.Context) (*osfingerprint.OSInfo, error) { return host, nil }, Snaps: []held.SnapSource{records}, Coverage: "Debian"}
	d.known = []dataset.Dataset{records}
	d.run = func() *held.Run { return matchingtest.HeldIn(s, records) }
	result := &ScanResult{
		Timestamp: dataNow,
		Software: []softwarelist.SoftwareEntry{{Name: "core22", Version: "1", Manager: softwarelist.ManagerSnap, Revision: "3177", Carries: &softwarelist.Carried{
			Distribution: of.Distribution, Release: of.Release, Packages: []softwarelist.SoftwareEntry{{Name: "libssl3", Version: "3.0.11-1", Manager: softwarelist.ManagerDpkg}}}}},
		Modules: []moduleRun{inventoryModule(selection.NameSoftware)},
	}
	matchWith(context.Background(), m, d.run(), result)
	return result, m, d, s, origins
}

// A run on a host no dataset covers whose snaps' packages a dataset judges
// offers the refresh, which fetches that dataset and matches the snaps'
// packages again, the host's own match still saying why it was not made. A
// run there that inventoried nothing, and one whose snaps no dataset judges,
// offer none.
func TestLiveRefreshOfSnapsAlone(t *testing.T) {
	result, m, d, s, origins := snapsAlone(t, "ubuntu")
	if v := result.Vulns; v.ID != "" || v.NotDone == "" || len(v.Snaps) != 1 || !strings.Contains(v.Snaps[0].NotJudged, "snap-records is not held") || len(v.Carried) != 0 {
		t.Fatalf("before the refresh the match is %+v", v)
	}
	live := liveRun(onData(d), m, result, "owatch software", "", delivery.FormatText)
	if !live.offered(t.Context()) {
		t.Fatal("a run whose snaps' packages a dataset judges offers no refresh")
	}
	offered := live.browser(matchingtest.HeldIn(s, d.known...))
	if lines, err := offered.Plan(context.Background()); err != nil || len(lines) != 1 || !strings.HasPrefix(lines[0], "snap-records: ") {
		t.Fatalf("plan %q, %v", lines, err)
	}
	report, err := offered.Fetch(context.Background(), func(string) {})
	if err != nil || report.Refresh == nil || !refreshtest.FetchedOnly(origins.Fetched, "snap-records") {
		t.Fatalf("fetch: %v, refresh %v, fetched %q", err, report.Refresh != nil, origins.Fetched)
	}
	v := live.all.Vulns
	if v.NotDone == "" || len(v.Carried) != 1 || len(v.Carried[0].Packages) != 1 || v.Carried[0].Packages[0].Vulnerabilities[0].ID != "CVE-2026-0002" || v.Snaps[0].NotJudged != "" {
		t.Errorf("matched again: %+v", v)
	}
	if !strings.Contains(report.Text, "core22 3177: 1 package of ubuntu 22.04 judged") {
		t.Errorf("the report matched again does not state the snap judged:\n%s", report.Text)
	}

	fingerprinted := *result
	fingerprinted.Vulns = matching.NotDone("", "no dataset owatch knows covers this host")
	if liveRefreshFor(t.Context(), onData(d), m, matchingtest.HeldIn(s, d.known...), &fingerprinted, "owatch osinfo", "", textOut(t)) != nil {
		t.Error("a run that inventoried no snap offers a refresh")
	}
	other, m, d, s, _ := snapsAlone(t, "debian")
	if v := other.Vulns; len(v.Snaps) != 1 || !strings.Contains(v.Snaps[0].NotJudged, "no dataset owatch knows judges") {
		t.Fatalf("a snap of another distribution: %+v", v.Snaps)
	}
	if liveRefreshFor(t.Context(), onData(d), m, matchingtest.HeldIn(s, d.known...), other, "owatch software", "", textOut(t)) != nil {
		t.Error("a run whose snaps no dataset judges offers a refresh")
	}
}

// The plan names each dataset to fetch with its download; the fetch brings
// them into the store, matches the inventory again, recounts the audit from
// the catalog, and gives the report matched again, which offers r again. The
// run's own result is left as it was.
func TestLiveRefreshMatchesAgain(t *testing.T) {
	result := unmatched()
	l, live, origins := browsing(t, result)
	lines, err := l.Plan(context.Background())
	if err != nil || len(lines) != 1 || lines[0] != "records: 39 B, allowed 10m0s" {
		t.Fatalf("plan %q, %v", lines, err)
	}
	var progress []string
	report, err := l.Fetch(context.Background(), func(line string) { progress = append(progress, line) })
	if err != nil || report.Refresh == nil || !strings.Contains(report.Text, "CVE-2026-0001") {
		t.Fatalf("fetch: %v, refresh %v, text\n%s", err, report.Refresh != nil, report.Text)
	}
	if !refreshtest.FetchedOnly(origins.Fetched, "records") || len(progress) == 0 {
		t.Errorf("fetched %q, progress %q", origins.Fetched, progress)
	}
	matched := live.all
	if matched.Vulns.NotDone != "" || len(matched.Vulns.Packages) != 1 || matched.Vulns.Packages[0].Vulnerabilities[0].ID != "CVE-2026-0001" {
		t.Errorf("matched again: %+v", matched.Vulns)
	}
	if len(matched.Modules) != 2 || matched.Modules[0] != inventoryModule(selection.NameSoftware) || !strings.HasPrefix(matched.Modules[1].Reason, "matched against records") {
		t.Errorf("the rows are %+v", matched.Modules)
	}
	if matched.Security.KnownExploited == nil || !strings.HasPrefix(matched.Security.KnownExploited.NotDone, "kev is not held") {
		t.Errorf("the audit was not recounted: %+v", matched.Security.KnownExploited)
	}
	if result.Vulns.NotDone == "" || result.SecurityAudit.KnownExploited != nil || !strings.Contains(result.Modules[1].Reason, "not done") {
		t.Errorf("the run's own result changed: %+v, %+v", result.Vulns, result.Modules)
	}
}

// A refresh that does not bring every dataset fails with what happened to
// each, and keeps the result it had.
func TestLiveRefreshFails(t *testing.T) {
	l, live, origins := browsing(t, unmatched())
	origins.Fails["records"] = errors.New("https://data.example/records answered 404 Not Found")
	if _, err := l.Plan(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, err := l.Fetch(context.Background(), func(string) {})
	if err == nil || !strings.Contains(err.Error(), "1 of 1 dataset not refreshed") || !strings.Contains(err.Error(), "404 Not Found") {
		t.Errorf("a failed fetch gave %v", err)
	}
	if live.all.Vulns.NotDone == "" {
		t.Errorf("a failed refresh matched again: %+v", live.all.Vulns)
	}

	origins.Fails["records"] = refreshtest.Unreachable{}
	if _, err := l.Fetch(context.Background(), func(string) {}); err == nil || !strings.Contains(err.Error(), "owatch data import <directory> here") {
		t.Errorf("with no network the fetch gave %v", err)
	}
}

// Elevated, the refresh fetches nothing and builds no fetcher: it leaves the
// browser with what to run, the commands a run that does not hold its
// datasets prints, and then this command again.
func TestLiveRefreshElevated(t *testing.T) {
	l, _, _ := browsing(t, unmatched())
	l.Planner.Elevated = func() bool { return true }
	l.Planner.Fetcher = func() (refresh.Fetcher, error) {
		t.Error("an elevated refresh asked for a fetcher")
		return nil, errors.New("not built")
	}
	_, err := l.Plan(context.Background())
	var leave tui.Leave
	if !errors.As(err, &leave) || !strings.HasPrefix(leave.Text, "Run owatch data refresh. ") || !strings.HasSuffix(leave.Text, "Then run this command again.") {
		t.Errorf("elevated: %v", err)
	}
}

// The row a match records is added after the modules' rows where there was
// none, and replaces the one an earlier match recorded; the software module's
// row is left as it was.
func TestMatchRecordsItsRow(t *testing.T) {
	m, data, _ := debianMatching(t)
	software := moduleRun{Name: selection.NameSoftware, Result: "informational", Reason: "before"}
	result := &ScanResult{OSInfo: matchingtest.Debian, Software: matchingtest.Installed("3.0.11-1"), Modules: []moduleRun{software}}
	matchWith(context.Background(), m, data, result)
	if len(result.Modules) != 2 || result.Modules[0] != software || result.Modules[1] != matchRow(result.Vulns) {
		t.Errorf("with no row before: %+v", result.Modules)
	}
	result.Modules[1].Reason = "an earlier match"
	matchWith(context.Background(), m, data, result)
	if len(result.Modules) != 2 || result.Modules[0] != software || result.Modules[1] != matchRow(result.Vulns) {
		t.Errorf("with a row before: %+v", result.Modules)
	}
}

// savedFile is an all report saved on a Debian host whose packages were
// matched against the test records, with the catalog not held, and one
// finding of CWE-306 that rests on the package installed, saved before any
// association was made: written to a file in a temporary directory, with the
// data command and store a refresh of it reads, and the origins it fetches
// from.
func savedFile(t *testing.T, version string) (path string, d *dataCmd, m matching.Matching, s store.Store, origins *refreshtest.Served) {
	t.Helper()
	return savedFileOf(t, version, nil, matchingtest.Installed("3.0.11-1"))
}

// savedFileOf is savedFile of a report whose system section is system, none
// when nil, and whose inventory is entries.
func savedFileOf(t *testing.T, version string, system *osfingerprint.SystemView, entries []softwarelist.SoftwareEntry) (path string, d *dataCmd, m matching.Matching, s store.Store, origins *refreshtest.Served) {
	t.Helper()
	d, s, origins = refreshing(t, false, "")
	m, _, _ = debianMatching(t)
	m.Matched = []held.Source{matchingtest.Source{Dataset: datasettest.Dataset{Name: "records", Applies: true, From: refreshtest.At("records")}}}
	origins.Sizes["records"] = int64(len(datasettest.Content))
	d.known = held.Datasets(m.Matched)
	d.run = func() *held.Run { return matchingtest.HeldIn(s, held.Datasets(m.Matched)...) }

	datasettest.Put(t, s.Root(), datasettest.Dataset{Name: "records"}, datasettest.Content, dataNow.Add(-time.Hour), nil)
	v := m.Run(context.Background(), matchingtest.HeldIn(s, held.Datasets(m.Matched)...), matching.Judged{System: matchingtest.Debian, Packages: entries, Inventoried: true})
	v.Version = version
	view := softwarelist.View(entries)
	all := allResult{
		Timestamp: "2026-11-25T12:00:00Z",
		Modules:   []moduleRun{inventoryModule(selection.NameSoftware), matchRow(v), {Name: selection.NameAudit, Result: finding.ResultFail}},
		System:    system,
		Software:  &view,
		Vulns:     v,
		Security: &audit.View{Results: []audit.CheckView{{Key: "ssh", Name: "SSH", Result: finding.ResultFail, Duration: "1s", Conditions: []audit.ConditionView{{
			Key: "ssh.a", Result: finding.ResultFail,
			RestsOn: []finding.RestsOn{{Kind: finding.RestPackage, Name: "libssl3", Manager: "dpkg", File: "/usr/lib/libssl.so.3"}},
			Finding: &audit.FindingView{Title: "a finding", Severity: finding.SeverityHigh, Weakness: &finding.Weakness{ID: "CWE-306", Name: "a weakness"}},
		}}}}},
	}
	data, err := delivery.Encode(all, delivery.FormatJSON)
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "owatch-saved.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, d, m, s, origins
}

// openedRefresh is the refresh owatch browse offers on the saved report at
// path, or nil.
func openedRefresh(t *testing.T, path string, d *dataCmd, m matching.Matching, s store.Store) tui.Refresher {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- a file the test wrote
	if err != nil {
		t.Fatal(err)
	}
	saved, err := readSaved(path, delivery.FormatJSON, data)
	if err != nil || !saved.isAll() {
		t.Fatalf("read %v, all %v", err, saved.isAll())
	}
	return savedRefreshFor(t.Context(), onData(d), m, matchingtest.HeldIn(s, held.Datasets(m.Matched)...), path, saved.all, delivery.FormatText)
}

// A saved report matched against this host's dataset and release is matched
// again after a refresh, from its saved inventory, with no system section to
// say which host it was: the catalog held since is read, the finding's class
// count recounted from it, and the banner says the screen was matched again
// and the file is unchanged, which it is, byte for byte.
func TestSavedRefreshMatchesAgain(t *testing.T) {
	path, d, m, s, origins := savedFile(t, "Debian:12")
	before, err := os.ReadFile(path) // #nosec G304 -- a file the test wrote
	if err != nil {
		t.Fatal(err)
	}
	datasettest.PutCatalog(t, s.Root(), dataNow.Add(-time.Hour), `{"cveID": "CVE-2026-0001", "dateAdded": "2026-11-20", "knownRansomwareCampaignUse": "Known", "cwes": ["CWE-306"]}`)

	offered := openedRefresh(t, path, d, m, s)
	if offered == nil {
		t.Fatal("a saved report of this host's release offers no refresh")
	}
	if lines, err := offered.Plan(context.Background()); err != nil || len(lines) != 1 {
		t.Fatalf("plan %q, %v", lines, err)
	}
	report, err := offered.Fetch(context.Background(), func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(report.Title, "owatch-saved.json, matched again ") || !strings.HasSuffix(report.Title, "; the file is unchanged") || report.Refresh == nil {
		t.Errorf("title %q, refresh %v", report.Title, report.Refresh != nil)
	}
	if !strings.Contains(report.Text, "1 vulnerability known to be exploited") || !refreshtest.FetchedOnly(origins.Fetched, "records") {
		t.Errorf("fetched %q; the text does not mark the CVE known exploited:\n%s", origins.Fetched, report.Text)
	}
	var recounted bool
	for _, rule := range report.Tabs[0].Records {
		recounted = recounted || slices.ContainsFunc(rule.Fields, func(f tui.SummaryLine) bool {
			return f.Label == "known exploited in its class" && strings.Contains(f.Value, "1 vulnerability known to be exploited")
		})
	}
	if !recounted {
		t.Errorf("the finding was not recounted: %+v", report.Tabs[0].Records)
	}
	for _, want := range []string{"Vulnerabilities in what it rests on (1):\n    openssl 3.0.11-1: 1\n", "bears on: ssh.a (FAIL, HIGH)"} {
		if !strings.Contains(report.Text, want) {
			t.Errorf("the report matched again lacks %q:\n%s", want, report.Text)
		}
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) { // #nosec G304 -- a file the test wrote
		t.Errorf("the file changed: %v", err)
	}
}

// A saved report matched again judges the system it names, as it was taken,
// not the system the host matching it runs now: the kernel it ran is the
// running one, though the host now runs the other, here units the test
// records do not name. One that names no system has its packages alone
// matched, and says nothing of a system.
func TestSavedRefreshJudgesItsOwnSystem(t *testing.T) {
	kernel := softwarelist.SoftwareEntry{Name: "linux-image-6.1.0-57-amd64", Version: "6.1.192-3", Manager: "dpkg", Source: "linux", SourceVersion: "6.1.192-3", Kernel: "6.1.0-57-amd64"}
	newer := softwarelist.SoftwareEntry{Name: "linux-image-6.1.0-58-amd64", Version: "6.1.193-1", Manager: "dpkg", Source: "linux", SourceVersion: "6.1.193-1", Kernel: "6.1.0-58-amd64"}
	now := &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12", KernelVersion: "6.1.0-58-amd64",
		Kernels: &osfingerprint.Kernels{Installed: []softwarelist.SoftwareEntry{kernel, newer}}}
	taken := now.View()
	taken.KernelVersion = "6.1.0-57-amd64"

	for _, c := range []struct {
		name   string
		system *osfingerprint.SystemView
		want   []string
	}{
		{"its own kernel", &taken, []string{
			"The system, linux 6.1.192-3, kernel running: not judged: no record names it",
			"The system, linux 6.1.193-1, kernel installed, not running: not judged: no record names it"}},
		{"no system section", nil, nil},
	} {
		path, d, m, s, _ := savedFileOf(t, "Debian:12", c.system, matchingtest.Installed("3.0.11-1"))
		m.Host = func(context.Context) (*osfingerprint.OSInfo, error) { return now, nil }
		offered := openedRefresh(t, path, d, m, s)
		if _, err := offered.Plan(context.Background()); err != nil {
			t.Fatalf("%s: plan: %v", c.name, err)
		}
		report, err := offered.Fetch(context.Background(), func(string) {})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, want := range c.want {
			if !strings.Contains(report.Text, want) {
				t.Errorf("%s: the text lacks %q:\n%s", c.name, want, report.Text)
			}
		}
		if got := strings.Count(report.Text, "\nThe system, "); got != len(c.want) || !strings.Contains(report.Text, "fixed in 3.0.15-1") {
			t.Errorf("%s: the text states %d units of the system, want %d, or lacks the packages' match:\n%s", c.name, got, len(c.want), report.Text)
		}
	}
}

// A saved report matched against another release fetches nothing and says
// where it can be matched again; one matched against no dataset offers no
// refresh, and a matched report of a system alone, as owatch osinfo writes,
// offers one. A report whose dataset was not read offers one, judged by the
// release of the system it names, and refused, saying why, where it names
// none.
func TestSavedRefreshOfAnotherRelease(t *testing.T) {
	path, d, m, s, origins := savedFile(t, "Debian:11")
	built := false
	d.fetcher = func() (refresh.Fetcher, error) { built = true; return origins, nil }
	offered := openedRefresh(t, path, d, m, s)
	if offered == nil {
		t.Fatal("a matched report offers no refresh")
	}
	_, err := offered.Plan(context.Background())
	if err == nil || err.Error() != "This report was matched against records Debian:11; this host's packages are matched against records Debian:12, so the report can be matched again only on a host of Debian:11: open it there with owatch browse" || built || len(origins.Fetched) != 0 {
		t.Errorf("another release: %v, a fetcher built %v, fetched %q", err, built, origins.Fetched)
	}

	uncovered := allResult{Software: &softwarelist.SoftwareView{}, Vulns: matching.NotDone("", "no dataset owatch knows covers this host")}
	if savedRefreshFor(t.Context(), onData(d), m, matchingtest.HeldIn(s), path, uncovered, delivery.FormatText) != nil {
		t.Error("a report matched against no dataset offers a refresh")
	}
	system := matchingtest.Debian.View()
	matched := matching.NotDone("records", "")
	matched.Version = "Debian:12"
	if savedRefreshFor(t.Context(), onData(d), m, matchingtest.HeldIn(s), path, allResult{System: &system, Vulns: matched}, delivery.FormatText) == nil {
		t.Error("a matched report of a system alone offers no refresh")
	}

	unread := allResult{Modules: []moduleRun{inventoryModule(selection.NameSoftware)}, Software: &softwarelist.SoftwareView{}, Vulns: matching.NotDone("records", "records is not held")}
	offered = savedRefreshFor(t.Context(), onData(d), m, matchingtest.HeldIn(s), path, unread, delivery.FormatText)
	if offered == nil {
		t.Fatal("a report matched against records not held offers no refresh")
	}
	if _, err := offered.Plan(context.Background()); err == nil || err.Error() != "This report's match names records, which was not read, and the report names no system to tell its release by, so it cannot be matched again: run the command that wrote it again" {
		t.Errorf("a report of no system whose dataset was not read: %v", err)
	}
	unread.System = &system
	if lines, err := savedRefreshFor(t.Context(), onData(d), m, matchingtest.HeldIn(s), path, unread, delivery.FormatText).Plan(context.Background()); err != nil || len(lines) != 1 {
		t.Errorf("a report of this host's release whose dataset was not read plans %q, %v", lines, err)
	}
}

// A saved report taken on a host of another architecture is refused, saying
// where it can be matched again, as is one whose own packages were matched
// against no dataset on a host whose packages are; on a host no dataset
// covers either, that report is matched again.
func TestSavedRefreshRefusesAnotherHost(t *testing.T) {
	taken := matchingtest.Debian.View()
	taken.Architecture = "arm64"
	path, d, m, s, origins := savedFileOf(t, "Debian:12", &taken, matchingtest.Installed("3.0.11-1"))
	here := *matchingtest.Debian
	here.Architecture = "amd64"
	m.Host = func(context.Context) (*osfingerprint.OSInfo, error) { return &here, nil }
	_, err := openedRefresh(t, path, d, m, s).Plan(context.Background())
	if err == nil || err.Error() != "This report was taken on a host of arm64 and this host is of amd64, so the report can be matched again only on a host of arm64: open it there with owatch browse" || len(origins.Fetched) != 0 {
		t.Errorf("another architecture: %v, fetched %q", err, origins.Fetched)
	}

	snapsAlone := &allRun{matching: m, all: allResult{Modules: []moduleRun{inventoryModule(selection.NameSoftware)}, Software: &softwarelist.SoftwareView{}, Vulns: matching.NotDone("", "no dataset owatch knows covers this host")}}
	if err := snapsAlone.check(&here); err == nil || err.Error() != "This report's own packages were matched against no dataset; this host's are matched against records, so the report can be matched again only on a host no dataset covers: open it there with owatch browse" {
		t.Errorf("a host a dataset covers: %v", err)
	}
	if err := snapsAlone.check(&osfingerprint.OSInfo{OS: "linux", Platform: "arch"}); err != nil {
		t.Errorf("a host no dataset covers: %v", err)
	}
}

// A saved report's architecture is asked for only where the report names one:
// a report of an inventory alone names none, and rests on no file inside a
// snap, so it is matched again on a host of any; one whose audit names its
// host's is refused on another.
func TestSavedRefreshAsksForTheArchitectureNamed(t *testing.T) {
	path, d, m, s, _ := savedFile(t, "Debian:12")
	here := *matchingtest.Debian
	here.Architecture = "riscv64"
	m.Host = func(context.Context) (*osfingerprint.OSInfo, error) { return &here, nil }
	if lines, err := openedRefresh(t, path, d, m, s).Plan(context.Background()); err != nil || len(lines) != 1 {
		t.Errorf("a report that names no architecture plans %q, %v", lines, err)
	}

	taken := matchingtest.Debian.View()
	taken.Architecture = "arm64"
	audited := &allRun{matching: m, all: allResult{Security: &audit.View{SystemInfo: &taken}, Vulns: matching.NotDone("records", "records is not held")}}
	if err := audited.check(&here); err == nil || !strings.Contains(err.Error(), "taken on a host of arm64 and this host is of riscv64") {
		t.Errorf("a report whose audit names another architecture: %v", err)
	}
}

// A report matched again states the support of its system's release again
// from what the store then holds, a live run's and a saved report's alike,
// and leaves the report it was made from as it was.
func TestRefreshStatesTheSupportOfTheReleaseAgain(t *testing.T) {
	m, data, s := debianMatching(t)
	record, err := os.ReadFile(filepath.Join("..", "..", "internal", "dataset", "lifecycle", "testdata", "debian.json"))
	if err != nil {
		t.Fatal(err)
	}
	datasettest.Put(t, s.Root(), lifecycle.Releases{}, string(record), dataNow.Add(-time.Hour), nil)
	system := &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12", Hostname: "h", Architecture: "amd64",
		Support: &osfingerprint.Support{NotStated: "lifecycle is not held"}}

	result := &ScanResult{OSInfo: system}
	live := liveRun(refresh.Browser{}, m, result, "owatch osinfo", "", delivery.FormatText)
	report, err := live.rematch(context.Background(), data, system)
	if err != nil {
		t.Fatal(err)
	}
	if got := live.all.System.Support; got.Release != "Debian 12 (Bookworm)" || len(got.Phases) != 3 || !strings.Contains(report.Text, "Release: Debian 12 (Bookworm)") {
		t.Errorf("a live run matched again states %+v:\n%s", got, report.Text)
	}
	if result.OSInfo.Support.NotStated == "" {
		t.Errorf("the run's own result was changed: %+v", result.OSInfo.Support)
	}

	view := system.View()
	saved := savedRun(refresh.Browser{Planner: refresh.Planner{Now: func() time.Time { return dataNow }}}, m, "owatch-saved.json", allResult{System: &view}, delivery.FormatText)
	report, err = saved.rematch(context.Background(), data, system)
	if err != nil {
		t.Fatal(err)
	}
	if got := saved.all.System.Support; got.Release != "Debian 12 (Bookworm)" || !strings.Contains(report.Text, "Debian LTS: ends 2028-06-30") {
		t.Errorf("a saved report matched again states %+v:\n%s", got, report.Text)
	}
	if view.Support.NotStated == "" {
		t.Error("the report as read was changed")
	}

	skipped := &ScanResult{Modules: []moduleRun{skippedModule(selection.NameOS)}, SecurityAudit: &audit.Result{HostInfo: system}}
	live = liveRun(refresh.Browser{}, m, skipped, "owatch all", "", delivery.FormatText)
	own := system.View()
	saved = savedRun(refresh.Browser{Planner: refresh.Planner{Now: func() time.Time { return dataNow }}}, m, "owatch-saved.json",
		allResult{Modules: []moduleRun{skippedModule(selection.NameOS)}, Security: &audit.View{SystemInfo: &own}}, delivery.FormatText)
	for name, run := range map[string]*allRun{"a live run": live, "a saved report": saved} {
		if _, err := run.rematch(context.Background(), data, system); err != nil {
			t.Fatal(err)
		}
		if got := run.all.Security.SystemInfo.Support; got.Release != "Debian 12 (Bookworm)" {
			t.Errorf("%s of the audit's own system matched again states %+v", name, got)
		}
	}
	if system.Support.NotStated == "" || own.Support.NotStated == "" {
		t.Error("the audit's own system was changed")
	}
}

// A saved report of an inventory of no packages, which holds no software
// section, is matched again as an inventory, as the run that wrote it
// matched it, and not as a report that read none.
func TestSavedRefreshOfNoPackages(t *testing.T) {
	m, data, s := debianMatching(t)
	datasettest.Put(t, s.Root(), datasettest.Dataset{Name: "records"}, datasettest.Content, dataNow.Add(-time.Hour), nil)
	saved := savedRun(refresh.Browser{Planner: refresh.Planner{Now: func() time.Time { return dataNow }}}, m, "owatch-saved.json",
		allResult{Modules: []moduleRun{inventoryModule(selection.NameSoftware)}, Vulns: matching.NotDone("records", "records is not held")}, delivery.FormatText)
	if _, err := saved.rematch(context.Background(), data, matchingtest.Debian); err != nil {
		t.Fatal(err)
	}
	if v := saved.all.Vulns; v.NotDone != "" || v.ID != "records" {
		t.Errorf("an inventory of no packages matched again: %+v", v)
	}
}

// A saved report matched again gives every dataset it reads the system the
// report names, with the support of its release stated again, and not the
// host matching it: what a dataset reads of the system, as its repositories
// or its license, is the report's.
func TestSavedRefreshGivesTheDatasetsTheReportsSystem(t *testing.T) {
	s := store.At(filepath.Join(t.TempDir(), "store"))
	var judged []*osfingerprint.OSInfo
	sources := []held.Source{
		matchingtest.Noting{Source: matchingtest.Source{Dataset: datasettest.Dataset{Name: "records", Applies: true}}, Judged: &judged},
		matchingtest.Noting{Source: matchingtest.Source{Dataset: datasettest.Dataset{Name: "records-also", Applies: true}}, Judged: &judged},
	}
	for _, name := range []string{"records", "records-also"} {
		datasettest.Put(t, s.Root(), datasettest.Dataset{Name: name}, datasettest.Content, dataNow.Add(-time.Hour), nil)
	}
	this := &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12", Hostname: "this",
		Repositories: &osfingerprint.Repositories{NotRead: "this host's"}}
	m := matching.Matching{Host: func(context.Context) (*osfingerprint.OSInfo, error) { return this, nil }, Matched: sources, Coverage: "Debian"}
	taken := &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12", Hostname: "taken",
		Repositories: &osfingerprint.Repositories{NotRead: "the report's"}, Support: &osfingerprint.Support{NotStated: "as saved"}}
	view := taken.View()
	saved := savedRun(refresh.Browser{Planner: refresh.Planner{Now: func() time.Time { return dataNow }}}, m, "owatch-saved.json", allResult{System: &view}, delivery.FormatText)
	if _, err := saved.rematch(context.Background(), matchingtest.HeldIn(s, held.Datasets(sources)...), this); err != nil {
		t.Fatal(err)
	}
	if len(judged) != len(sources) {
		t.Fatalf("%d reads judged a system, want %d", len(judged), len(sources))
	}
	for i, j := range judged {
		if j.Hostname != "taken" || j.Repositories == nil || j.Repositories.NotRead != "the report's" || j.Support == nil || j.Support.NotStated == "as saved" {
			t.Errorf("read %d judged %s with repositories %+v and support %+v", i+1, j.Hostname, j.Repositories, j.Support)
		}
	}
}

// Where nothing is fetched for a dataset, the plan's line says so, and the
// fetch shows no download of it, since it asks for nothing.
func TestLiveRefreshWithNothingToFetch(t *testing.T) {
	l, _, origins := browsing(t, unmatched())
	origins.Ahead = map[string]bool{"records": true}
	lines, err := l.Plan(context.Background())
	if err != nil || len(lines) != 1 || lines[0] != "records: nothing to fetch, the copy held is current" {
		t.Fatalf("plan %q, %v", lines, err)
	}
	var progress []string
	if _, err := l.Fetch(context.Background(), func(line string) { progress = append(progress, line) }); err != nil {
		t.Fatal(err)
	}
	if len(progress) == 0 || slices.ContainsFunc(progress, func(line string) bool { return strings.Contains(line, "download") }) {
		t.Errorf("the progress is %q, want steps and no download", progress)
	}
}

// A report printed or written builds no refresh: only the browser, which
// alone has r, asks for one, so a printed report does not identify the host
// again to say whether it would be offered.
func TestRefreshBuiltOnlyForTheBrowser(t *testing.T) {
	built := 0
	report := allReport{title: "owatch software", result: &ScanResult{Timestamp: dataNow}, refresh: func() tui.Refresher {
		built++
		return nil
	}}
	if err := textOut(t).Deliver(report, selection.ModuleSoftware); err != nil {
		t.Fatal(err)
	}
	if built != 0 {
		t.Errorf("a printed report built its refresh %d times", built)
	}
	if report.Browse(""); built != 1 {
		t.Errorf("the browser built the refresh %d times, want once", built)
	}
}
