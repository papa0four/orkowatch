// cmd/commands/security/vulnerabilities_test.go

package security

import (
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/epss"
	"github.com/papa0four/orkowatch/internal/dataset/kev"
	"github.com/papa0four/orkowatch/internal/tone"
	"github.com/papa0four/orkowatch/internal/tui"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// matchedView is a match of two packages: openssl with one vulnerability
// fixable and labeled high by its records and one unfixed labeled low, bash
// with one unfixed that states only a CVSS vector, and one pair not matched.
func matchedView() vulnmatch.View {
	v := vulnmatch.View{Use: dataset.Use{Provenance: dataset.Provenance{ID: "osv-ubuntu", Version: "Ubuntu:22.04", DataDate: "2026-11-24", State: dataset.StateCurrent}},
		Packages: []vulnmatch.PackageMatches{
			{Package: "bash", Installed: "5.1-6ubuntu1", Vulnerabilities: []vulnmatch.Vulnerability{
				{ID: "CVE-2026-3", Status: vulnmatch.StatusUnfixed, Severity: vulnmatch.Severity{Level: vulnmatch.LevelNone}, Records: []string{"UBUNTU-CVE-2026-3"},
					Advisories: []vulnmatch.Advisory{{ID: "UBUNTU-CVE-2026-3", Severity: vulnmatch.Severity{Level: vulnmatch.LevelNone}}}},
			}},
			{Package: "openssl", Installed: "3.0.2-1", Binaries: []string{"libssl3", "openssl"}, Vulnerabilities: []vulnmatch.Vulnerability{
				{ID: "CVE-2026-1", Status: vulnmatch.StatusFixAvailable, Fixed: "3.0.2-2", Severity: vulnmatch.Severity{Label: "Important", Level: vulnmatch.LevelHigh, Basis: "advisory rating"},
					Scores: []vulnrecord.Score{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N"}}, Records: []string{"UBUNTU-CVE-2026-1", "USN-1-1"},
					Advisories: []vulnmatch.Advisory{
						{ID: "UBUNTU-CVE-2026-1", Address: "https://ubuntu.com/security/CVE-2026-1", Severity: vulnmatch.Severity{Label: "medium", Level: vulnmatch.LevelMedium, Basis: "Ubuntu priority"}, Fixed: []string{"3.0.2-2"}},
						{ID: "USN-1-1", Address: "https://ubuntu.com/security/notices/USN-1-1", Severity: vulnmatch.Severity{Label: "Important", Level: vulnmatch.LevelHigh, Basis: "advisory rating"}, Fixed: []string{"3.0.2-2"}},
					}},
				{ID: "CVE-2026-2", Status: vulnmatch.StatusUnfixed, Severity: vulnmatch.Severity{Label: "low", Level: vulnmatch.LevelLow, Basis: "CVSS v3.1 base 3.1"}, Records: []string{"UBUNTU-CVE-2026-2"}},
			}},
		},
		NotMatched: []vulnmatch.NotMatched{{ID: "CVE-2026-4", Package: "nodejs", Installed: "1:20.1-1.module+el9", Reason: "a module build"}},
		Counts:     vulnmatch.Counts{Packages: 3, FixAvailable: 1, Unfixed: 2, NotMatched: 1},
	}
	return v
}

// A fix its source publishes for products of the release is shown with them:
// the vulnerability's fix with the products it is published for, and each
// record with its own fixed versions and their products; one whose source
// names no product shows none.
func TestFixShownWithProducts(t *testing.T) {
	v := matchedView()
	openssl := &v.Packages[1].Vulnerabilities[0]
	openssl.Advisories[1].Products = []vulnmatch.ProductFix{
		{Product: "SUSE:Server 15 SP6-LTSS", Fixed: []string{"3.0.2-2"}},
		{Product: "SUSE:Server for SAP Applications 15 SP6", Fixed: []string{"3.0.2-2"}},
	}
	tab := vulnerabilitiesTab(v)
	r := tab.Records[0]
	if got := field(r, "fix published for"); got != "SUSE:Server 15 SP6-LTSS\nSUSE:Server for SAP Applications 15 SP6" {
		t.Errorf("fix published for %q", got)
	}
	if got := field(r, "records"); !strings.Contains(got, "USN-1-1  Important  fixed in 3.0.2-2 for SUSE:Server 15 SP6-LTSS, SUSE:Server for SAP Applications 15 SP6") ||
		!strings.Contains(got, "UBUNTU-CVE-2026-1  medium  fixed in 3.0.2-2  https://") {
		t.Errorf("records %q", got)
	}
	if got := field(vulnerabilitiesTab(matchedView()).Records[0], "fix published for"); got != "" {
		t.Errorf("a fix no product is named for shows %q", got)
	}
	if got := texts(vulnerabilityReferences(v.Packages[1])); !strings.HasPrefix(got, "CVE-2026-1  fixed in 3.0.2-2 for SUSE:Server 15 SP6-LTSS, SUSE:Server for SAP Applications 15 SP6  Important") {
		t.Errorf("the software tab lists %q", got)
	}
}

// A fix only a subscription gives, or whose terms its vendor does not state,
// is never shown as one the host can install: the row says so after the fix,
// the status filter offers each status the match holds, each product the fix
// is published for is named with what it needs, and the Software tab counts
// and lists it so.
func TestFixNotCarriedShown(t *testing.T) {
	for _, tt := range []struct {
		status, needs, span, summary string
		counts                       vulnmatch.Counts
	}{
		{vulnmatch.StatusFixSubscription, "Available with Ubuntu Pro: https://ubuntu.com/pro", "fix 3.0.2-2, needs a subscription", "1 need a subscription",
			vulnmatch.Counts{FixSubscription: 1}},
		{vulnmatch.StatusFixUnstated, "terms not stated by its vendor", "fix 3.0.2-2, terms not stated", "1 with terms not stated",
			vulnmatch.Counts{FixUnstated: 1}},
		{vulnmatch.StatusFixUpstream, "upstream", "fix 3.0.2-2, upstream", "1 fixed upstream",
			vulnmatch.Counts{FixUpstream: 1}},
		{vulnmatch.StatusFixNotReleased, "not released for this edition", "fix 3.0.2-2, not released for this edition", "1 not released for this edition",
			vulnmatch.Counts{FixNotReleased: 1}},
	} {
		t.Run(tt.status, func(t *testing.T) {
			v := notCarriedView(tt.status, tt.needs, tt.counts)
			tab := vulnerabilitiesTab(v)
			r := tab.Records[0]
			if got := r.Subtitle.String(); got != "Important  "+tt.span {
				t.Errorf("row %q", got)
			}
			if !slices.Equal(tab.Filters[0].Options, []string{tui.All, "fix available", tt.status, "unfixed", "not matched"}) || tab.Filters[0].Start != tui.All {
				t.Errorf("status filter %+v", tab.Filters[0])
			}
			named := "Ubuntu:Pro:22.04:LTS (" + tt.needs + ")"
			if got := field(r, "fix published for"); got != named {
				t.Errorf("fix published for %q", got)
			}
			if got := field(r, "records"); !strings.Contains(got, "fixed in 3.0.2-2 for "+named) {
				t.Errorf("records %q", got)
			}
			if got := texts(vulnerabilityReferences(v.Packages[1])); !strings.HasPrefix(got, "CVE-2026-1  fixed in 3.0.2-2 for "+named) {
				t.Errorf("the software tab lists %q", got)
			}
			if got := packageSummary(v.Packages[1]).String(); !strings.HasPrefix(got, tt.summary+", 1 unfixed") {
				t.Errorf("the software tab sums %q", got)
			}
		})
	}
}

// notCarriedView is matchedView with its fixable vulnerability of openssl
// given status, its fix published for Ubuntu Pro needing needs, and counts.
func notCarriedView(status, needs string, counts vulnmatch.Counts) vulnmatch.View {
	v := matchedView()
	openssl := &v.Packages[1].Vulnerabilities[0]
	openssl.Status = status
	openssl.Advisories[0].Products = []vulnmatch.ProductFix{{Product: "Ubuntu:Pro:22.04:LTS", Fixed: []string{"3.0.2-2"}, Needs: needs}}
	v.Counts = counts
	return v
}

// field returns the value of the field labeled label in r.
// listed is the text of the references r shows under label, one a line.
func listed(r tui.Record, label string) string {
	for _, group := range r.References {
		if group.Label == label {
			return texts(group.References)
		}
	}
	return ""
}

// texts are the lines of references, in their order.
func texts(references []tui.Reference) string {
	lines := make([]string, len(references))
	for i, reference := range references {
		lines[i] = reference.Text
	}
	return strings.Join(lines, "\n")
}

func field(r tui.Record, label string) string {
	for _, f := range r.Fields {
		if f.Label == label {
			return f.Value
		}
	}
	return ""
}

// The tab lists each vulnerability of each package in the match's order, the
// most severe first, then not matched; each record falls under its status and its
// records' severity label; it opens on all; and its
// detail gives the package, what was built from it, the versions, the scores
// as the records give them, the records, and the dataset.
func TestVulnerabilitiesTab(t *testing.T) {
	tab := vulnerabilitiesTab(matchedView())
	if tab.ID != tui.TabVulnerabilities || tab.Note != "" {
		t.Fatalf("tab %q, note %q", tab.ID, tab.Note)
	}
	var rows []string
	for _, r := range tab.Records {
		rows = append(rows, r.Title+" | "+r.Subtitle.String()+" | "+r.Filters[0][0]+","+r.Filters[1][0])
	}
	want := []string{
		"CVE-2026-1  openssl | Important  fix 3.0.2-2 | fix available,high",
		"CVE-2026-2  openssl | low  unfixed | unfixed,low",
		"CVE-2026-3  bash | unfixed | unfixed,none stated",
		"CVE-2026-4  nodejs | not matched | not matched,none stated",
	}
	if !slices.Equal(rows, want) {
		t.Errorf("rows\n%s\nwant\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	if len(tab.Filters) != 2 || tab.Filters[0].Start != tui.All ||
		!slices.Equal(tab.Filters[0].Options, []string{tui.All, "fix available", "unfixed", "not matched"}) ||
		!slices.Equal(tab.Filters[1].Options, []string{tui.All, "high", "low", "none stated"}) {
		t.Errorf("filters %+v", tab.Filters)
	}

	fixable := tab.Records[0]
	for label, value := range map[string]string{
		"package":                          "openssl",
		"installed packages built from it": "libssl3, openssl",
		"installed":                        "3.0.2-1",
		"fixed in":                         "3.0.2-2",
		"severity":                         "Important, placed with high (advisory rating)",
		"scores, as the records give them": "CVSS_V3: CVSS:3.1/AV:N",
		"records": "UBUNTU-CVE-2026-1  medium  fixed in 3.0.2-2  https://ubuntu.com/security/CVE-2026-1\n" +
			"USN-1-1  Important  fixed in 3.0.2-2  https://ubuntu.com/security/notices/USN-1-1",
		"matched against": "osv-ubuntu, Ubuntu:22.04, data of 2026-11-24, current",
	} {
		if got := field(fixable, label); got != value {
			t.Errorf("%s: %q, want %q", label, got, value)
		}
	}
	if got := field(tab.Records[2], "records"); got != "UBUNTU-CVE-2026-3" {
		t.Errorf("a record that states no rating, fix, or address is listed as %q", got)
	}
	if got := field(tab.Records[3], "not matched"); got != "a module build" {
		t.Errorf("the pair not matched gives %q", got)
	}
}

// A vulnerability of the host's system names the system, not a package, and
// no installed packages built from it.
func TestVulnerabilitiesTabSystem(t *testing.T) {
	v := vulnmatch.View{Use: dataset.Use{Provenance: dataset.Provenance{ID: "msrc", DataDate: "2026-11-10", State: dataset.StateCurrent}},
		Packages: []vulnmatch.PackageMatches{{Package: "Microsoft Windows 11 Home", Installed: "10.0.26300.9711", System: true, Vulnerabilities: []vulnmatch.Vulnerability{
			{ID: "CVE-2026-1", Status: vulnmatch.StatusFixAvailable, Fixed: "10.0.26300.9974", Severity: vulnmatch.Severity{Level: vulnmatch.LevelNone}, Records: []string{"CVE-2026-1"}},
		}}},
		NotMatched: []vulnmatch.NotMatched{{ID: "CVE-2026-2", Package: "Microsoft Windows 11 Home", Installed: "10.0.26300.9711", System: true, Reason: "x"}},
		Counts:     vulnmatch.Counts{FixAvailable: 1, NotMatched: 1},
	}
	tab := vulnerabilitiesTab(v)
	for _, r := range tab.Records {
		if field(r, "system") != "Microsoft Windows 11 Home" || field(r, "package") != "" || field(r, "installed packages built from it") != "" {
			t.Errorf("%s: system %q, package %q", r.Title, field(r, "system"), field(r, "package"))
		}
	}
}

// With the catalog read, the vulnerabilities it lists come first in a band of
// their own, the most severe first and whether fixed or not, marked on the row
// with the entry and the catalog in the detail; the rest follow in theirs;
// and the tab filters by it. With the catalog not read there is no band of
// what it lists and no filter, and the detail says why.
func TestVulnerabilitiesTabKnownExploited(t *testing.T) {
	v := matchedView()
	v.Packages[1].Vulnerabilities[0].KnownExploited = &kev.Entry{Added: "2026-11-20", Due: "2026-12-11", Ransomware: "Known"}
	v.Packages[0].Vulnerabilities[0].KnownExploited = &kev.Entry{Added: "2026-11-19", Due: "2026-12-10", Ransomware: "Unknown"}
	v.KnownExploited = &dataset.Use{Provenance: dataset.Provenance{ID: "kev", Version: "2026.11.21", DataDate: "2026-11-21", State: dataset.StateCurrent, Attribution: "As the catalog asks."}}
	tab := vulnerabilitiesTab(v)

	var rows []string
	for _, r := range tab.Records {
		rows = append(rows, r.Band+" | "+r.Title+" | "+r.Subtitle.String()+" | "+r.Filters[2][0])
	}
	want := []string{
		"known exploited, confirmed | CVE-2026-1  openssl | exploited  Important  fix 3.0.2-2 | known exploited",
		"known exploited, confirmed | CVE-2026-3  bash | exploited  unfixed | known exploited",
		"confirmed | CVE-2026-2  openssl | low  unfixed | not in the catalog",
		"undetermined | CVE-2026-4  nodejs | not matched | not in the catalog",
	}
	if !slices.Equal(rows, want) {
		t.Errorf("rows\n%s\nwant\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	if len(tab.Filters) != 3 || !slices.Equal(tab.Filters[2].Options, []string{tui.All, "known exploited", "not in the catalog"}) || tab.Filters[2].Start != tui.All {
		t.Errorf("filters %+v", tab.Filters)
	}
	if tab.Alert != "known exploited, confirmed" {
		t.Errorf("the tab sets apart %q", tab.Alert)
	}
	if got := field(tab.Records[0], "known to be exploited"); got != "added to the catalog 2026-11-20\ndue date 2026-12-11\nransomware use Known" {
		t.Errorf("the entry reads %q", got)
	}
	if got := field(tab.Records[2], "known exploitation"); got != "kev, 2026.11.21, data of 2026-11-21, current\nAs the catalog asks." || field(tab.Records[2], "known to be exploited") != "" {
		t.Errorf("a vulnerability the catalog does not list reads %q", got)
	}

	v = matchedView()
	v.KnownExploited = &dataset.Use{Provenance: dataset.Provenance{ID: "kev"}, NotDone: "kev is not held"}
	tab = vulnerabilitiesTab(v)
	if len(tab.Filters) != 2 || tab.Records[0].Band != "confirmed" || tab.Alert != "" || field(tab.Records[0], "known exploitation") != "not read: kev is not held" {
		t.Errorf("with the catalog not read: filters %+v, band %q, detail %q", tab.Filters, tab.Records[0].Band, field(tab.Records[0], "known exploitation"))
	}
}

// When a publisher of a vulnerability's records states it is exploited, its
// record says who under a label of its own, the tab filters by it with
// options the catalog's filter does not use, after the catalog's filter
// where the catalog was read, and every record falls under one of them; the
// row's mark, the bands, and the alert stay the catalog's. With none stated
// there is no such filter or field.
func TestVulnerabilitiesTabStatedExploited(t *testing.T) {
	v := matchedView()
	v.Packages[1].Vulnerabilities[1].StatedExploitedBy = []string{"Microsoft", "Another"}
	v.Counts.StatedExploited = 1
	tab := vulnerabilitiesTab(v)
	var rows []string
	for _, r := range tab.Records {
		rows = append(rows, r.Band+" | "+r.Title+" | "+r.Subtitle.String()+" | "+r.Filters[len(r.Filters)-1][0]+" | "+field(r, "stated as exploited by"))
	}
	want := []string{
		"confirmed | CVE-2026-1  openssl | Important  fix 3.0.2-2 | not stated | ",
		"confirmed | CVE-2026-2  openssl | low  unfixed | stated by its publisher | Microsoft\nAnother",
		"confirmed | CVE-2026-3  bash | unfixed | not stated | ",
		"undetermined | CVE-2026-4  nodejs | not matched | not stated | ",
	}
	if !slices.Equal(rows, want) {
		t.Errorf("rows\n%s\nwant\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	if len(tab.Filters) != 3 || tab.Filters[2].Name != "stated exploitation" || !slices.Equal(tab.Filters[2].Options, []string{tui.All, "stated by its publisher", "not stated"}) ||
		tab.Filters[2].Start != tui.All || tab.Alert != "" {
		t.Errorf("filters %+v, alert %q", tab.Filters, tab.Alert)
	}
	if field(tab.Records[1], "known to be exploited") != "" {
		t.Errorf("a vulnerability a publisher states is exploited reads as the catalog's: %q", field(tab.Records[1], "known to be exploited"))
	}

	v.Packages[1].Vulnerabilities[0].KnownExploited = &kev.Entry{Added: "2026-11-20", Due: "2026-12-11", Ransomware: "Known"}
	v.KnownExploited = &dataset.Use{Provenance: dataset.Provenance{ID: "kev"}}
	tab = vulnerabilitiesTab(v)
	if len(tab.Filters) != 4 || tab.Filters[2].Name != "known exploitation" || tab.Filters[3].Name != "stated exploitation" || tab.Alert != "known exploited, confirmed" {
		t.Fatalf("with the catalog read: filters %+v, alert %q", tab.Filters, tab.Alert)
	}
	for _, r := range tab.Records {
		if len(r.Filters) != 4 {
			t.Fatalf("%s falls under %d filters of 4: %q", r.Title, len(r.Filters), r.Filters)
		}
		known, stated := r.Filters[2][0], r.Filters[3][0]
		switch {
		case strings.HasPrefix(r.Title, "CVE-2026-1 ") && (known != "known exploited" || stated != "not stated" || r.Band != "known exploited, confirmed" || !strings.HasPrefix(r.Subtitle.String(), "exploited")):
			t.Errorf("the catalog's: %q, %q, band %q, %q", known, stated, r.Band, r.Subtitle.String())
		case strings.HasPrefix(r.Title, "CVE-2026-2 ") && (known != "not in the catalog" || stated != "stated by its publisher" || r.Band != "confirmed" || strings.Contains(r.Subtitle.String(), "exploited")):
			t.Errorf("the publisher's: %q, %q, band %q, %q", known, stated, r.Band, r.Subtitle.String())
		}
	}

	if tab := vulnerabilitiesTab(matchedView()); len(tab.Filters) != 2 || len(tab.Records[0].Filters) != 2 || field(tab.Records[0], "stated as exploited by") != "" {
		t.Errorf("with none stated: filters %+v", tab.Filters)
	}
}

// With the scores read, each row carries its EPSS score after its severity,
// or a dash where the file gives none, and the detail gives a scored
// vulnerability's score and percentile as FIRST defines them, and every
// record names the file. With the scores not read no row carries a score and
// the detail says why.
func TestVulnerabilitiesTabPredicted(t *testing.T) {
	v := matchedView()
	v.Packages[1].Vulnerabilities[0].ExploitPrediction = &epss.Prediction{Score: 0.00043, Percentile: 0.12345}
	v.ExploitPrediction = &dataset.Use{Provenance: dataset.Provenance{ID: "epss", Version: "v2026.06.15", DataDate: "2026-11-23", State: dataset.StateCurrent, Attribution: "As FIRST asks."}}
	tab := vulnerabilitiesTab(v)

	var rows []string
	for _, r := range tab.Records {
		rows = append(rows, r.Title+" | "+r.Subtitle.String())
	}
	want := []string{
		"CVE-2026-1  openssl | Important  EPSS 0.043%  fix 3.0.2-2",
		"CVE-2026-2  openssl | low  EPSS -  unfixed",
		"CVE-2026-3  bash | EPSS -  unfixed",
		"CVE-2026-4  nodejs | not matched",
	}
	if !slices.Equal(rows, want) {
		t.Errorf("rows\n%s\nwant\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	if got := field(tab.Records[0], "exploit prediction"); got != "score 0.043%, the probability that it will be exploited in the wild in the next 30 days\n"+
		"percentile 12.3%, the proportion of all scored vulnerabilities with the same score or lower" {
		t.Errorf("the prediction reads %q", got)
	}
	if got := field(tab.Records[1], "exploit prediction data"); got != "epss, v2026.06.15, data of 2026-11-23, current\nAs FIRST asks." || field(tab.Records[1], "exploit prediction") != "" {
		t.Errorf("a vulnerability the file does not score reads %q", got)
	}

	v = matchedView()
	v.ExploitPrediction = &dataset.Use{Provenance: dataset.Provenance{ID: "epss"}, NotDone: "epss is not held"}
	tab = vulnerabilitiesTab(v)
	if strings.Contains(tab.Records[0].Subtitle.String(), "EPSS") || field(tab.Records[0], "exploit prediction data") != "not read: epss is not held" {
		t.Errorf("with the scores not read: subtitle %q, detail %q", tab.Records[0].Subtitle.String(), field(tab.Records[0], "exploit prediction data"))
	}
}

// A record shows its vulnerability's detail after its prediction, each kind
// under its own label and only where stated: names a line each, a weakness
// with the catalog's name, mitigations, workarounds, and solutions set apart and labeled
// by how many there are, a cut one saying so, and one that names who states
// it under a line that says who and where it is read; and every record names the
// datasets the detail is from, or why one was not read.
func TestVulnerabilitiesTabDetailed(t *testing.T) {
	v := matchedView()
	v.Packages[1].Vulnerabilities[0].Detail = &vulnrecord.Detail{Files: []string{"ssl/t1_lib.c", "ssl/d1_both.c"}, Components: []string{"tls"}, Routines: []string{"tls1_process_heartbeat"},
		CWE: []string{"CWE-125", "CWE-264"}, CAPEC: []string{"CAPEC-540"},
		Configurations: []vulnrecord.Text{{Text: "Only with heartbeats on."}}, Exploits: []vulnrecord.Text{{Text: "Exploit code is public."}, {Text: "Seen in attacks."}},
		Mitigations: []vulnrecord.Text{{Text: "Heartbeats are off by default."}, {Text: "TLS 1.3 is not affected."}},
		Workarounds: []vulnrecord.Text{{Text: "Disable the heartbeat:\n  heartbeat = off"}, {Text: "Or filter it", Cut: true, Address: "https://records.example/1"}},
		Solutions:   []vulnrecord.Text{{Text: "Update to 3.0.2-2.", By: "Red Hat, of Red Hat Enterprise Linux 9", Address: "https://access.example/CVE-2026-1"}}}
	v.Detail = []dataset.Use{
		{Provenance: dataset.Provenance{ID: "cve-list", Version: "cve_2026-11-21_0600Z", DataDate: "2026-11-21", State: dataset.StateCurrent, Attribution: "As the CVE Program asks."}},
		{Provenance: dataset.Provenance{ID: "another"}, NotDone: "another is not held"},
	}
	tab := vulnerabilitiesTab(v)
	detailed, plain := tab.Records[0], tab.Records[1]
	for label, want := range map[string]string{
		"files":           "ssl/t1_lib.c\nssl/d1_both.c",
		"components":      "tls",
		"routines":        "tls1_process_heartbeat",
		"weaknesses":      "CWE-125 Out-of-bounds Read\nCWE-264",
		"attack patterns": "CAPEC-540",
		"configuration":   "Only with heartbeats on.",
		"exploits":        "Exploit code is public.\n\nSeen in attacks.",
		"mitigations":     "Heartbeats are off by default.\n\nTLS 1.3 is not affected.",
		"workarounds":     "Disable the heartbeat:\n  heartbeat = off\n\nOr filter it ... (cut; full text at https://records.example/1)",
		"solution":        "stated by Red Hat, of Red Hat Enterprise Linux 9; read at https://access.example/CVE-2026-1\nUpdate to 3.0.2-2.",
		"detail data":     "cve-list, cve_2026-11-21_0600Z, data of 2026-11-21, current\nAs the CVE Program asks.\nnot read: another is not held",
	} {
		if got := field(detailed, label); got != want {
			t.Errorf("%s reads %q, want %q", label, got, want)
		}
	}
	var labels []string
	for _, f := range detailed.Fields {
		labels = append(labels, f.Label)
	}
	if at, after := slices.Index(labels, "files"), slices.Index(labels, "description"); at < slices.Index(labels, "scores, as the records give them") || (after >= 0 && at > after) || at > slices.Index(labels, "records") {
		t.Errorf("the detail is not between the scores and the records: %q", labels)
	}
	for _, label := range []string{"files", "components", "routines", "weaknesses", "attack patterns", "configuration", "configurations", "exploit", "exploits", "mitigation", "mitigations", "workaround", "workarounds", "solution", "solutions"} {
		if got := field(plain, label); got != "" {
			t.Errorf("a vulnerability with no detail shows %s: %q", label, got)
		}
	}
	if at := slices.Index(labels, "mitigations"); at != slices.Index(labels, "attack patterns")+3 || at != slices.Index(labels, "exploits")+1 || at != slices.Index(labels, "workarounds")-1 {
		t.Errorf("the mitigation is not after the attack patterns, the configuration, and the exploits, and before the workarounds: %q", labels)
	}
	var folding []string
	for _, f := range detailed.Fields {
		if f.Folds {
			folding = append(folding, f.Label)
		}
	}
	if want := []string{"configuration", "exploits", "mitigations", "workarounds", "solution"}; !slices.Equal(folding, want) {
		t.Errorf("the fields that fold are %q, want the prose of the detail, %q", folding, want)
	}
	if field(detailed, "workaround") != "" || field(detailed, "solutions") != "" || field(plain, "detail data") == "" {
		t.Errorf("the labels do not follow how many are stated, or a record does not name the detail's data: %q", labels)
	}

	if tab := vulnerabilitiesTab(matchedView()); field(tab.Records[0], "detail data") != "" {
		t.Errorf("a match not detailed shows detail data %q", field(tab.Records[0], "detail data"))
	}
}

// With no match made, or one that found nothing, the tab says so.
func TestVulnerabilitiesTabNotes(t *testing.T) {
	tab := vulnerabilitiesTab(vulnmatch.View{Use: dataset.Use{NotDone: "osv-ubuntu is not held; fetch it with owatch data refresh"}})
	if tab.Note != "Matching was not done: osv-ubuntu is not held; fetch it with owatch data refresh" || len(tab.Records) != 0 {
		t.Errorf("a match not made: %+v", tab)
	}
	if tab := vulnerabilitiesTab(vulnmatch.View{}); tab.Note != "none matched; this does not say the host has none" || len(tab.Records) != 0 {
		t.Errorf("a match that found nothing: %+v", tab)
	}
}

// A severity is shown with what it rests on, and with the level it is placed
// at when the source's word is another; with none stated it says so.
func TestSeverityText(t *testing.T) {
	for want, s := range map[string]vulnmatch.Severity{
		"medium (Ubuntu priority)":                       {Label: "medium", Level: vulnmatch.LevelMedium, Basis: "Ubuntu priority"},
		"Moderate, placed with medium (advisory rating)": {Label: "Moderate", Level: vulnmatch.LevelMedium, Basis: "advisory rating"},
		"high (CVSS v3.1 base 7.1)":                      {Label: "high", Level: vulnmatch.LevelHigh, Basis: "CVSS v3.1 base 7.1"},
		"none stated":                                    {Level: vulnmatch.LevelNone},
	} {
		if got := severityText(s); got != want {
			t.Errorf("%+v: %q, want %q", s, got, want)
		}
	}
}

// The tab is offered after Software by a report that holds a match, and by
// no other, so a report from before matching opens as it did.
func TestVulnerabilitiesTabOffered(t *testing.T) {
	ids := func(src BrowserSource) []string {
		var out []string
		for _, tab := range BrowserReport(src).Tabs {
			out = append(out, tab.ID)
		}
		return out
	}
	v := matchedView()
	if got := ids(BrowserSource{Vulns: &v}); !slices.Equal(got[:4], []string{tui.TabFindings, tui.TabSystem, tui.TabSoftware, tui.TabVulnerabilities}) {
		t.Errorf("with a match the tabs are %q", got)
	}
	if got := ids(BrowserSource{}); slices.Contains(got, tui.TabVulnerabilities) {
		t.Errorf("without a match the tabs are %q", got)
	}
}

// A vulnerability's subtitle colors known exploitation and the severity, each
// in its own tone, and nothing else; its severity field is in the severity's
// tone.
func TestVulnerabilityRecordTones(t *testing.T) {
	v := matchedView()
	v.Packages[1].Vulnerabilities[0].KnownExploited = &kev.Entry{Added: "2026-11-20"}
	v.KnownExploited = &dataset.Use{Provenance: dataset.Provenance{ID: "kev"}}
	r := vulnerabilitiesTab(v).Records[0]
	var toned []tui.Span
	for _, s := range r.Subtitle {
		if s.Tone != tone.Plain {
			toned = append(toned, s)
		}
	}
	want := []tui.Span{{Text: "exploited", Tone: tone.KnownExploited}, {Text: "Important", Tone: tone.High}}
	if !slices.Equal(toned, want) {
		t.Errorf("the toned words are %+v, want %+v", toned, want)
	}
	for _, f := range r.Fields {
		if f.Label == "severity" && f.Tone != tone.High {
			t.Errorf("the severity field is in tone %d", f.Tone)
		}
	}
}

// The severity filter tones each level it offers, and the status filter none.
func TestVulnerabilityFilterTones(t *testing.T) {
	tab := vulnerabilitiesTab(matchedView())
	if tab.Filters[0].Tones != nil {
		t.Errorf("the status filter has tones %v", tab.Filters[0].Tones)
	}
	if got := tab.Filters[1].Tones; got["high"] != tone.High || got["low"] != tone.Low || got["none stated"] != tone.Plain {
		t.Errorf("the severity filter's tones are %v", got)
	}
}

// A match with a tracking bug open offers it as a status to filter by and
// shows the bug's record, and a package's summary on the Software tab counts
// it apart from the unfixed.
func TestVulnerabilitiesTabTracked(t *testing.T) {
	v := matchedView()
	v.Packages = append(v.Packages, vulnmatch.PackageMatches{Package: "zstd", Installed: "1.5.7-1.fc44", Vulnerabilities: []vulnmatch.Vulnerability{
		{ID: "CVE-2026-5", Status: vulnmatch.StatusTracked, Severity: vulnmatch.Severity{Level: vulnmatch.LevelNone}, Records: []string{"rhbz#2582942"}},
	}})
	v.Counts.Tracked, v.Counts.PackagesWithTracked = 1, 1
	v.Also = []dataset.Use{{Provenance: dataset.Provenance{ID: "fedora-tracking-bugs", Version: "Fedora 44", DataDate: "2026-11-27", State: dataset.StateCurrent, Attribution: "Red Hat Bugzilla"}}}
	tab := vulnerabilitiesTab(v)
	if !slices.Equal(tab.Filters[0].Options, []string{tui.All, "fix available", "unfixed", "tracking bug open", "not matched"}) {
		t.Errorf("status options %q", tab.Filters[0].Options)
	}
	at := slices.IndexFunc(tab.Records, func(r tui.Record) bool { return strings.HasPrefix(r.Title, "CVE-2026-5") })
	if at < 0 || tab.Records[at].Filters[0][0] != "tracking bug open" || !strings.Contains(tab.Records[at].Subtitle.String(), "tracking bug open") {
		t.Fatalf("the tracking bug's record is %+v", tab.Records)
	}
	if got := field(tab.Records[at], "also matched against"); got != "fedora-tracking-bugs, Fedora 44, data of 2026-11-27, current\nRed Hat Bugzilla" {
		t.Errorf("the record names the further dataset as %q", got)
	}
	if got := packageSummary(v.Packages[len(v.Packages)-1]).String(); got != "1 with a tracking bug open" {
		t.Errorf("the package's summary is %q", got)
	}
}

// A match with a fix named and no version stated filters by that status, and
// the package's summary counts it.
func TestVulnerabilitiesTabUnversioned(t *testing.T) {
	v := matchedView()
	v.Packages = append(v.Packages, vulnmatch.PackageMatches{Package: "zstd", Installed: "1.5.7-1.fc44", Vulnerabilities: []vulnmatch.Vulnerability{
		{ID: "CVE-2026-5", Status: vulnmatch.StatusUnversioned, Severity: vulnmatch.Severity{Level: vulnmatch.LevelNone}, Records: []string{"CVE-2026-5"}},
	}})
	v.Counts.Unversioned, v.Counts.PackagesWithUnversioned = 1, 1
	tab := vulnerabilitiesTab(v)
	if !slices.Equal(tab.Filters[0].Options, []string{tui.All, "fix available", "unfixed", "no fixed version stated", "not matched"}) {
		t.Errorf("status options %q", tab.Filters[0].Options)
	}
	if got := packageSummary(v.Packages[len(v.Packages)-1]).String(); got != "1 with no fixed version stated" {
		t.Errorf("the package's summary is %q", got)
	}
}

// A vulnerability whose source names the package at no version is unconfirmed:
// the tab filters by that status, the package's summary counts it, and its
// record says what the status means.
func TestVulnerabilitiesTabUnconfirmed(t *testing.T) {
	v := matchedView()
	v.Packages = append(v.Packages, vulnmatch.PackageMatches{Package: "Kite Atlas", Installed: "1.4.0", Vulnerabilities: []vulnmatch.Vulnerability{
		{ID: "CVE-2026-5", Status: vulnmatch.StatusUnconfirmed, Severity: vulnmatch.Severity{Level: vulnmatch.LevelNone}, Records: []string{"CVE-2026-5"}},
		{ID: "CVE-2026-6", Status: vulnmatch.StatusUnconfirmed, Severity: vulnmatch.Severity{Level: vulnmatch.LevelNone}, Records: []string{"CVE-2026-6"}},
	}})
	v.Counts.Unconfirmed, v.Counts.PackagesWithUnconfirmed = 2, 1
	tab := vulnerabilitiesTab(v)
	if !slices.Equal(tab.Filters[0].Options, []string{tui.All, "fix available", "unfixed", "unconfirmed", "not matched"}) {
		t.Errorf("status options %q", tab.Filters[0].Options)
	}
	if got := packageSummary(v.Packages[len(v.Packages)-1]).String(); got != "2 unconfirmed" {
		t.Errorf("the package's summary is %q", got)
	}
	at := slices.IndexFunc(tab.Records, func(r tui.Record) bool { return r.Title == "CVE-2026-5  Kite Atlas" })
	if at < 0 {
		t.Fatal("the tab lists no CVE-2026-5")
	}
	want := "unconfirmed: product named, no version given\n" +
		"the source names the product and gives no version range, which does not say whether the version installed is affected; see the vendor's advisory for the versions"
	if got := field(tab.Records[at], "status"); got != want {
		t.Errorf("the status reads %q, want %q", got, want)
	}
	if got := tab.Records[at].Subtitle.String(); got != "unconfirmed" {
		t.Errorf("the row reads %q", got)
	}
}

// The list is in a band for each certainty, whatever the severity, those the
// catalog lists first and each certainty of them apart; the confirmed of
// those alone are drawn as the alert, and an unconfirmed one keeps its mark.
func TestVulnerabilitiesTabBandsByCertainty(t *testing.T) {
	critical := vulnmatch.Severity{Label: "critical", Level: vulnmatch.LevelCritical, Basis: "CVSS v3.1 base 9.8"}
	low := vulnmatch.Severity{Label: "low", Level: vulnmatch.LevelLow, Basis: "CVSS v3.1 base 3.1"}
	listed := &kev.Entry{Added: "2026-11-20", Due: "2026-12-11", Ransomware: "Known"}
	v := vulnmatch.View{Use: dataset.Use{Provenance: dataset.Provenance{ID: "nvd-applications"}},
		Packages: []vulnmatch.PackageMatches{{Package: "Kite Atlas", Installed: "1.4.0", Vulnerabilities: []vulnmatch.Vulnerability{
			{ID: "CVE-2026-1", Status: vulnmatch.StatusUnconfirmed, Severity: critical, KnownExploited: listed},
			{ID: "CVE-2026-2", Status: vulnmatch.StatusTracked, Severity: critical, KnownExploited: listed},
			{ID: "CVE-2026-3", Status: vulnmatch.StatusUnfixed, Severity: low, KnownExploited: listed},
			{ID: "CVE-2026-4", Status: vulnmatch.StatusUnversioned, Severity: critical},
			{ID: "CVE-2026-5", Status: vulnmatch.StatusUnconfirmed, Severity: critical},
			{ID: "CVE-2026-6", Status: vulnmatch.StatusFixAvailable, Fixed: "2", Severity: low},
		}}},
		NotMatched: []vulnmatch.NotMatched{{ID: "CVE-2026-7", Package: "Kite Atlas", Installed: "1.4.0", Reason: "x"}}}
	v.KnownExploited = &dataset.Use{Provenance: dataset.Provenance{ID: "kev"}}
	tab := vulnerabilitiesTab(v)
	var rows []string
	for _, r := range tab.Records {
		rows = append(rows, r.Band+" | "+r.Title+" | "+r.Subtitle.String())
	}
	want := []string{
		"known exploited, confirmed | CVE-2026-3  Kite Atlas | exploited  low  unfixed",
		"known exploited, unconfirmed: product named, no version given | CVE-2026-1  Kite Atlas | exploited  critical  unconfirmed",
		"known exploited, undetermined | CVE-2026-2  Kite Atlas | exploited  critical  tracking bug open",
		"confirmed | CVE-2026-6  Kite Atlas | low  fix 2",
		"unconfirmed: product named, no version given | CVE-2026-5  Kite Atlas | critical  unconfirmed",
		"undetermined | CVE-2026-4  Kite Atlas | critical  no fixed version stated",
		"undetermined | CVE-2026-7  Kite Atlas | not matched",
	}
	if !slices.Equal(rows, want) {
		t.Errorf("rows\n%s\nwant\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	if tab.Alert != tab.Records[0].Band {
		t.Errorf("the tab sets apart %q", tab.Alert)
	}
}

// The word a record marks a package with is shown with who marked it, with
// that record in the Vulnerabilities tab and with the vulnerability in the
// Software tab.
func TestMarkedInTheBrowser(t *testing.T) {
	v := matchedView()
	v.Order = "dpkg"
	v.Packages[0].Vulnerabilities[0].Advisories[0].Marked = "unimportant"
	v.Packages[0].Vulnerabilities[0].Advisories[0].MarkedBy = "Debian's security tracker"
	tab := vulnerabilitiesTab(v)
	if got := field(tab.Records[2], "records"); got != "UBUNTU-CVE-2026-3  marked unimportant by Debian's security tracker" {
		t.Errorf("the Vulnerabilities tab lists the record as %q", got)
	}
	software := softwareTab(inventory(), &v)
	if got := listed(recordOf(t, software, "bash"), "matched against osv-ubuntu, Ubuntu:22.04, data of 2026-11-24, current"); got != "CVE-2026-3  unfixed  UBUNTU-CVE-2026-3  marked unimportant by Debian's security tracker" {
		t.Errorf("the Software tab lists bash's match as %q", got)
	}
}

// A vulnerability of a kernel says in its record whether the kernel runs;
// one of a package, and one of a unit of the system that is no kernel, say
// nothing of a kernel.
func TestVulnerabilitiesTabKernelState(t *testing.T) {
	found := func(id string) []vulnmatch.Vulnerability {
		return []vulnmatch.Vulnerability{{ID: id, Status: vulnmatch.StatusFixAvailable, Fixed: "7.0.0-45.45", Severity: vulnmatch.Severity{Level: vulnmatch.LevelNone}, Records: []string{"UBUNTU-" + id}}}
	}
	v := matchedView()
	v.Systems = append(v.Systems,
		vulnmatch.System{Name: "linux", Installed: "7.0.0-43.43", Kernel: "7.0.0-43-generic"},
		vulnmatch.System{Name: "linux", Installed: "7.0.0-44.44", Kernel: "7.0.0-44-generic", Running: true},
		vulnmatch.System{Name: "Windows", Installed: "10.0.1"})
	v.Packages = append(v.Packages,
		vulnmatch.PackageMatches{Package: "linux", Installed: "7.0.0-43.43", System: true, Vulnerabilities: found("CVE-2026-9")},
		vulnmatch.PackageMatches{Package: "linux", Installed: "7.0.0-44.44", System: true, Vulnerabilities: found("CVE-2026-8")},
		vulnmatch.PackageMatches{Package: "Windows", Installed: "10.0.1", System: true, Vulnerabilities: found("CVE-2026-7")},
		vulnmatch.PackageMatches{Package: "linux", Installed: "7.0.0-44.44", Vulnerabilities: found("CVE-2026-6")})
	seen := 0
	for _, r := range vulnerabilitiesTab(v).Records {
		want := ""
		switch {
		case strings.HasPrefix(r.Title, "CVE-2026-9"):
			want, seen = "installed, not running", seen+1
		case strings.HasPrefix(r.Title, "CVE-2026-8"):
			want, seen = "running", seen+1
		}
		if got := field(r, "kernel"); got != want {
			t.Errorf("%s: kernel %q, want %q", r.Title, got, want)
		}
		// Only a kernel not running says so in its row of the list.
		if got, want := strings.HasSuffix(r.Subtitle.String(), "  kernel installed, not running"), want == "installed, not running"; got != want || strings.Contains(r.Subtitle.String(), "kernel running") {
			t.Errorf("%s: the row reads %q", r.Title, r.Subtitle.String())
		}
	}
	if seen != 2 {
		t.Errorf("the tab lists %d of the two kernels' vulnerabilities", seen)
	}
}

// A vulnerability of the running kernel that a kernel installed above it
// fixes says so in its record; one the newer kernel does not fix, and one of
// a package, do not.
func TestVulnerabilitiesTabFixedByNewerKernel(t *testing.T) {
	v := matchedView()
	v.Systems = []vulnmatch.System{{Name: "kernel-core", Installed: "6.19.10-300.fc44", Newer: &vulnmatch.NewerKernel{Installed: "7.3.6-200.fc44", Fixed: []string{"CVE-2026-10"}}}}
	v.Packages = append(v.Packages, vulnmatch.PackageMatches{Package: "kernel-core", Installed: "6.19.10-300.fc44", System: true, Vulnerabilities: []vulnmatch.Vulnerability{
		{ID: "CVE-2026-10", Status: vulnmatch.StatusFixAvailable, Fixed: "7.0.0-1.fc44", Severity: vulnmatch.Severity{Level: vulnmatch.LevelNone}, Records: []string{"FEDORA-2026-1"}},
		{ID: "CVE-2026-11", Status: vulnmatch.StatusUnfixed, Severity: vulnmatch.Severity{Level: vulnmatch.LevelNone}, Records: []string{"FEDORA-2026-2"}},
	}})
	for _, r := range vulnerabilitiesTab(v).Records {
		want := ""
		if strings.HasPrefix(r.Title, "CVE-2026-10") {
			want = "kernel-core 7.3.6-200.fc44, not running"
		}
		if got := field(r, "fixed in the kernel installed"); got != want {
			t.Errorf("%s: %q, want %q", r.Title, got, want)
		}
	}
}

// A record that refers to advisories beside its own names each on its line
// in the records field, with the advisory's address where there is one; one
// that refers to none reads as before.
func TestRecordsNameTheAdvisoriesTheyReferTo(t *testing.T) {
	v := matchedView()
	before := field(vulnerabilitiesTab(v).Records[0], "records")
	openssl := &v.Packages[1].Vulnerabilities[0]
	openssl.Advisories[1].References = []vulnrecord.Reference{
		{ID: "SA-26:77.netlink", Address: "https://www.freebsd.org/security/advisories/FreeBSD-SA-26:77.netlink.asc"}, {ID: "SA-16:07"}}
	got := field(vulnerabilitiesTab(v).Records[0], "records")
	if !strings.Contains(got, "  refers to SA-26:77.netlink https://www.freebsd.org/security/advisories/FreeBSD-SA-26:77.netlink.asc  refers to SA-16:07") ||
		strings.Count(got, "refers to") != 2 {
		t.Errorf("records %q", got)
	}
	if after := field(vulnerabilitiesTab(matchedView()).Records[0], "records"); after != before || strings.Contains(after, "refers to") {
		t.Errorf("records that refer to none read %q, before %q", after, before)
	}
}

// A record of the tab shows what the vulnerability's records state of it
// above the records that name it: one description as its text alone, with
// that it was cut and where the whole text is read under it when it was, and
// several set apart, each under the records that state it. A text is given
// as the records hold it, since the browser makes what it is given safe, and
// a vulnerability no record describes has no such field.
func TestDescriptionField(t *testing.T) {
	v := matchedView()
	openssl := v.Packages[1].Vulnerabilities
	openssl[0].Descriptions = []vulnmatch.Description{
		{Text: "A heap overflow in the handshake parser", Cut: true, Records: []string{"UBUNTU-CVE-2026-1"}, Address: "https://ubuntu.com/security/CVE-2026-1"},
		{Text: "openssl vulnerability", Records: []string{"USN-1-1", "USN-1-2"}, Address: "https://ubuntu.com/security/notices/USN-1-1"},
	}
	openssl[1].Descriptions = []vulnmatch.Description{{Text: "A stack overflow\x1b[2J", Cut: true, Records: []string{"UBUNTU-CVE-2026-2"}}}
	want := map[string]string{
		"CVE-2026-1  openssl": "UBUNTU-CVE-2026-1:\nA heap overflow in the handshake parser\ncut; full text at https://ubuntu.com/security/CVE-2026-1\n\n" +
			"USN-1-1, USN-1-2:\nopenssl vulnerability",
		"CVE-2026-2  openssl": "A stack overflow\x1b[2J\ncut",
		"CVE-2026-3  bash":    "",
	}
	seen := 0
	for _, r := range vulnerabilitiesTab(v).Records {
		text, ok := want[r.Title]
		if !ok {
			continue
		}
		seen++
		if got := field(r, "description"); got != text {
			t.Errorf("%s is described %q, want %q", r.Title, got, text)
		}
		at := slices.IndexFunc(r.Fields, func(f tui.SummaryLine) bool { return f.Label == "description" })
		switch {
		case text == "" && at >= 0:
			t.Errorf("%s has a description field with nothing stated of it", r.Title)
		case text != "" && (at < 0 || at+1 >= len(r.Fields) || r.Fields[at+1].Label != "records" || !r.Fields[at].Folds):
			t.Errorf("%s does not show its description above its records, as a text that folds: %+v", r.Title, r.Fields)
		}
	}
	if seen != len(want) {
		t.Errorf("the tab holds %d of the %d records looked for", seen, len(want))
	}
	for want, descriptions := range map[string][]vulnmatch.Description{
		"openssl vulnerability": openssl[0].Descriptions[1:],
		"openssl: an overflow\n\nlibssl: an overflow": {
			{Text: "openssl: an overflow", Records: []string{"FEDORA-2026-0123456789"}},
			{Text: "libssl: an overflow", Records: []string{"FEDORA-2026-0123456789"}}},
	} {
		single := v
		single.Packages = slices.Clone(v.Packages)
		one := openssl[0]
		one.Descriptions = descriptions
		single.Packages[1].Vulnerabilities = []vulnmatch.Vulnerability{one}
		for _, r := range vulnerabilitiesTab(single).Records {
			if r.Title == "CVE-2026-1  openssl" && field(r, "description") != want {
				t.Errorf("descriptions of the same records are shown %q, want their texts alone, %q", field(r, "description"), want)
			}
		}
	}
}

// A severity of the CVSS v2.0 scale is shown as that scale's wherever it is
// shown: a vulnerability it alone places leads with it, falls under its own
// place of the severity filter, after the general scale's, and states none
// on the general scale; one with a severity on both shows each on its own
// line; and a package it alone rates names it as its worst.
func TestSecondScaleIsShownApart(t *testing.T) {
	on2 := func(level, basis string) vulnmatch.Severity {
		return vulnmatch.Severity{Label: level, Level: level, Scale: vulnmatch.ScaleCVSS2, Basis: basis}
	}
	v := matchedView()
	bash := &v.Packages[0].Vulnerabilities[0]
	bash.Severity = on2(vulnmatch.LevelHigh, "CVSS v2.0 base 7.5")
	bash.Advisories[0].Severity = bash.Severity
	both := &v.Packages[1].Vulnerabilities[1]
	both.OtherSeverities = []vulnmatch.Severity{on2(vulnmatch.LevelMedium, "CVSS v2.0 base 5.0")}

	tab := vulnerabilitiesTab(v)
	var rows []string
	for _, r := range tab.Records {
		rows = append(rows, r.Title+" | "+r.Subtitle.String()+" | "+r.Filters[1][0])
	}
	want := []string{
		"CVE-2026-1  openssl | Important  fix 3.0.2-2 | high",
		"CVE-2026-2  openssl | low  unfixed | low",
		"CVE-2026-3  bash | CVSS 2.0 high  unfixed | CVSS 2.0 high",
		"CVE-2026-4  nodejs | not matched | none stated",
	}
	if !slices.Equal(rows, want) {
		t.Errorf("rows\n%s\nwant\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	severity := tab.Filters[1]
	if !slices.Equal(severity.Options, []string{tui.All, "high", "low", "CVSS 2.0 high", "none stated"}) || severity.Tones["CVSS 2.0 high"] != tone.High {
		t.Errorf("severity filter %+v", severity)
	}

	alone := tab.Records[2]
	if got := field(alone, "severity"); got != "none stated" {
		t.Errorf("the general severity of one the v2.0 scale alone places is %q", got)
	}
	if got := field(alone, "severity, CVSS 2.0 scale"); got != "high (CVSS v2.0 base 7.5)" {
		t.Errorf("its v2.0 severity is %q", got)
	}
	if got := field(alone, "records"); !strings.Contains(got, "UBUNTU-CVE-2026-3  CVSS 2.0 high") {
		t.Errorf("its records are %q", got)
	}
	for _, f := range alone.Fields {
		if f.Label == "severity, CVSS 2.0 scale" && f.Tone != tone.High {
			t.Errorf("its v2.0 severity has the tone %d", f.Tone)
		}
	}
	onBoth := tab.Records[1]
	if general, second := field(onBoth, "severity"), field(onBoth, "severity, CVSS 2.0 scale"); general != "low (CVSS v3.1 base 3.1)" || second != "medium (CVSS v2.0 base 5.0)" {
		t.Errorf("one with both shows %q and %q", general, second)
	}
	if got := field(tab.Records[0], "severity, CVSS 2.0 scale"); got != "" {
		t.Errorf("one with no v2.0 severity shows %q", got)
	}

	v.Order = "dpkg"
	r := recordOf(t, softwareTab(inventory(), &v), "bash")
	if got := r.Subtitle.String(); got != "5.1-6ubuntu1  1 unfixed; worst CVSS 2.0 high" {
		t.Errorf("the package's row is %q", got)
	}
	if got := listed(r, "matched against "+matchedAgainst(v)); !strings.Contains(got, "CVE-2026-3  unfixed  CVSS 2.0 high") {
		t.Errorf("the package's vulnerabilities are %q", got)
	}
}
