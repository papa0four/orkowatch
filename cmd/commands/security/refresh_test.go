// cmd/commands/security/refresh_test.go

package security

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/cmd/commands/matching"
	"github.com/papa0four/orkowatch/cmd/commands/matching/matchingtest"
	"github.com/papa0four/orkowatch/cmd/commands/refresh"
	"github.com/papa0four/orkowatch/cmd/commands/refresh/refreshtest"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/dataset/lifecycle"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/security/audit"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/tui"
)

// audited is the report of an audit command's run on Debian whose store
// holds no records, so its match was not made: one rule that passed, resting
// on the package the run's inventory holds, with the refresh its browser
// offers, which fetches the test records from origins into the store.
func audited(t *testing.T) (auditReport, tui.Refresher, *auditCmd, store.Store, *refreshtest.Served) {
	t.Helper()
	s := store.At(filepath.Join(t.TempDir(), "store"))
	origins := refreshtest.New()
	origins.Sizes["records"] = int64(len(datasettest.Content))
	records := []held.Source{matchingtest.Source{Dataset: datasettest.Dataset{Name: "records", Applies: true, From: refreshtest.At("records")}}}
	data := func() *held.Run { return matchingtest.HeldIn(s, held.Datasets(records)...) }

	c, cmd := newAuditCmd()
	if err := c.out.Resolve(cmd); err != nil {
		t.Fatal(err)
	}
	c.matching = matching.Matching{Host: func(context.Context) (*osfingerprint.OSInfo, error) { return nil, errors.New("the host is read again") }, Matched: records, Coverage: "Debian"}
	c.installed = matching.Inventory{Read: func(context.Context) ([]softwarelist.SoftwareEntry, error) {
		return matchingtest.Installed("3.0.11-1"), nil
	}}
	c.refresh = func() refresh.Browser {
		return refresh.Browser{
			Planner: refresh.Planner{
				Known:    held.Datasets(records),
				Now:      func() time.Time { return matchingtest.Now },
				Elevated: func() bool { return false },
				Fetcher:  func() (refresh.Fetcher, error) { return origins, nil },
			},
			Open:   func(context.Context) (store.Store, error) { return s, nil },
			NewRun: data,
		}
	}

	host := *matchingtest.Debian
	host.Support = &osfingerprint.Support{NotStated: "lifecycle is not held"}
	result := &audit.Result{HostInfo: &host, Results: []finding.AuditResult{{Key: "ssh", Name: "SSH", Result: finding.ResultPass, StartTime: matchingtest.Now, Duration: time.Second, Conditions: []finding.Condition{{
		Key: "ssh.root_login_permitted", Result: finding.ResultPass,
		RestsOn: []finding.RestsOn{{Kind: finding.RestPackage, Name: "libssl3", Manager: "dpkg", File: "/usr/lib/libssl.so.3"}},
	}}}}}
	report := c.report(result, data(), c.match(context.Background(), data(), &host))
	return report, report.refreshFor(), c, s, origins
}

// An audit whose host was matched against a dataset offers the refresh, held
// or not; one no dataset covers, one whose host could not be identified, and
// one with no match do not, and the browser of each has r as the report has
// it. One no dataset covers whose snaps' packages a dataset judges offers it,
// as owatch software and owatch all do.
func TestAuditRefreshOffered(t *testing.T) {
	report, offered, c, _, _ := audited(t)
	if report.matched.view.NotDone == "" || offered == nil {
		t.Fatalf("an audit matched against records not held offers %v: %+v", offered, report.matched.view)
	}
	if report.Browse("").Refresh == nil {
		t.Error("the browser does not offer the report's refresh")
	}
	for name, matched := range map[string]hostMatch{
		"no dataset covers it":    {view: matching.NotDone("", "no dataset owatch knows covers this host")},
		"the host not identified": {view: matching.NotDone("", "the host could not be identified: no release file")},
		"no match":                {},
	} {
		unmatched := c.report(report.result, matchingtest.HeldIn(store.Store{}), matched)
		if unmatched.refreshFor() != nil {
			t.Errorf("%s: a refresh is offered", name)
		}
		if unmatched.Browse("").Refresh != nil {
			t.Errorf("%s: the browser offers r", name)
		}
	}
	if c.report(&audit.Result{Results: report.result.Results}, matchingtest.HeldIn(store.Store{}), report.matched).refreshFor() != nil {
		t.Error("an audit of no host offers a refresh")
	}

	records := matchingtest.Snaps{Dataset: datasettest.Dataset{Name: "snap-records"}}
	of := softwarelist.Release{Distribution: "ubuntu", Release: "22.04"}
	host := &osfingerprint.OSInfo{OS: "linux", Platform: "arch", Snaps: &osfingerprint.SnapReleases{Listed: []softwarelist.Release{of}}}
	c.matching = matching.Matching{Snaps: []held.SnapSource{records}, Coverage: "Debian"}
	c.installed = matching.Inventory{Read: func(context.Context) ([]softwarelist.SoftwareEntry, error) {
		return []softwarelist.SoftwareEntry{{Name: "core22", Version: "1", Manager: softwarelist.ManagerSnap, Revision: "3177", Carries: &softwarelist.Carried{
			Distribution: of.Distribution, Release: of.Release, Packages: []softwarelist.SoftwareEntry{{Name: "libssl3", Version: "3.0.11-1", Manager: softwarelist.ManagerDpkg}}}}}, nil
	}}
	data := matchingtest.HeldIn(store.At(filepath.Join(t.TempDir(), "store")), records)
	snaps := c.report(&audit.Result{HostInfo: host, Results: report.result.Results}, data, c.match(context.Background(), data, host))
	if v := snaps.matched.view; v.ID != "" || len(v.Snaps) != 1 || snaps.refreshFor() == nil {
		t.Errorf("an audit of a host no dataset covers whose snaps' packages a dataset judges offers %v: %+v", snaps.refreshFor(), v)
	}
}

// r names each dataset with its download, fetches them, matches the
// inventory the run read again without reading it again, and gives the
// audit associated with the new match: the rule lists the vulnerability in
// what it rests on, the counts are recounted from the catalog, the support
// of the release is stated again, and the report offers r again. The run's
// own report is left as it was.
func TestAuditRefreshMatchesAgain(t *testing.T) {
	report, _, c, s, origins := audited(t)
	reads := 0
	c.installed = matching.Inventory{Read: func(context.Context) ([]softwarelist.SoftwareEntry, error) {
		reads++
		return matchingtest.Installed("3.0.11-1"), nil
	}}
	report = c.report(report.result, matchingtest.HeldIn(s), c.match(context.Background(), matchingtest.HeldIn(s), report.result.HostInfo))
	offered := report.refreshFor()
	record, err := os.ReadFile(filepath.Join("..", "..", "..", "internal", "dataset", "lifecycle", "testdata", "debian.json"))
	if err != nil {
		t.Fatal(err)
	}
	datasettest.Put(t, s.Root(), lifecycle.Releases{}, string(record), matchingtest.Now.Add(-time.Hour), nil)

	lines, err := offered.Plan(context.Background())
	if err != nil || len(lines) != 1 || lines[0] != "records: 39 B, allowed 10m0s" {
		t.Fatalf("plan %q, %v", lines, err)
	}
	var progress []string
	again, err := offered.Fetch(context.Background(), func(line string) { progress = append(progress, line) })
	if err != nil || again.Refresh != offered || again.Check() != nil {
		t.Fatalf("fetch: %v, offers r again %v, checked %v", err, again.Refresh == offered, again.Check())
	}
	if !refreshtest.FetchedOnly(origins.Fetched, "records") || len(progress) == 0 || reads != 1 {
		t.Errorf("fetched %q, progress %q, the inventory read %d times", origins.Fetched, progress, reads)
	}
	for _, want := range []string{"    Vulnerabilities in what it rests on (1):\n      openssl 3.0.11-1: 1\n", "CVE-2026-0001", "Vulnerabilities in what conditions rest on: records", "Release: Debian 12 (Bookworm)", "kev is not held"} {
		if !strings.Contains(again.Text, want) {
			t.Errorf("the report matched again lacks %q:\n%s", want, again.Text)
		}
	}
	rule := again.Tabs[0].Records[0]
	if at := slices.IndexFunc(rule.Fields, func(f tui.SummaryLine) bool { return f.Label == associatedField }); at < 0 || !strings.Contains(strings.Join(rule.Fields[at].Lines, "\n"), "CVE-2026-0001") {
		t.Errorf("the rule's record states %+v", rule.Fields)
	}

	if report.matched.view.NotDone == "" || report.result.KnownExploited != nil || report.result.HostInfo.Support.NotStated == "" {
		t.Errorf("the run's own report changed: %+v, %+v, %+v", report.matched.view, report.result.KnownExploited, report.result.HostInfo.Support)
	}
	if lines, err := again.Refresh.Plan(context.Background()); err != nil || len(lines) != 1 {
		t.Errorf("a second r plans %q, %v", lines, err)
	}
}

// A refresh that does not bring every dataset fails with what happened to
// each, and one elevated fetches nothing and builds no fetcher: it leaves
// the browser with what to run, and then this command again.
func TestAuditRefreshFailsAndRefusesElevated(t *testing.T) {
	_, offered, _, _, origins := audited(t)
	origins.Fails["records"] = errors.New("https://data.example/records answered 404 Not Found")
	if _, err := offered.Plan(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := offered.Fetch(context.Background(), func(string) {}); err == nil || !strings.Contains(err.Error(), "1 of 1 dataset not refreshed") || !strings.Contains(err.Error(), "404 Not Found") {
		t.Errorf("a failed fetch gave %v", err)
	}

	report, _, c, s, _ := audited(t)
	given := c.refresh
	c.refresh = func() refresh.Browser {
		b := given()
		b.Planner.Elevated = func() bool { return true }
		b.Planner.Fetcher = func() (refresh.Fetcher, error) {
			t.Error("an elevated refresh asked for a fetcher")
			return nil, errors.New("not built")
		}
		return b
	}
	_, err := c.report(report.result, matchingtest.HeldIn(s), report.matched).refreshFor().Plan(context.Background())
	var leave tui.Leave
	if !errors.As(err, &leave) || !strings.HasPrefix(leave.Text, "Run owatch data refresh. ") || !strings.HasSuffix(leave.Text, "Then run this command again.") {
		t.Errorf("elevated: %v", err)
	}
}
