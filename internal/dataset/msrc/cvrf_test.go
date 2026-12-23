// internal/dataset/msrc/cvrf_test.go

package msrc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// The documents below are written for the tests in the form Microsoft's
// monthly CVRF documents take; none is a copy of Microsoft's data.

// testDoc is a monthly document: its identifier, its release, the products
// it names by identifier, and its vulnerabilities.
type testDoc struct {
	id, released string
	products     map[string]string
	vulns        []map[string]any
}

// testFix is an update a test vulnerability names: its KB, its fixed build,
// its update type, and whether the document names its article.
type testFix struct {
	kb, build, subType string
	article            bool
}

// testVuln is a vulnerability of product pid, revised first at revised,
// with severity, impact, and vector, fixed by fixes.
func testVuln(cve, revised, severity, impact, vector, pid string, fixes ...testFix) map[string]any {
	ids := []string{pid}
	var remediations []map[string]any
	for _, f := range fixes {
		remediations = append(remediations, map[string]any{"Description": map[string]string{"Value": f.kb}, "URL": "https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB" + f.kb,
			"ProductID": ids, "Type": remedyVendorFix, "SubType": f.subType, "FixedBuild": f.build})
		if f.article {
			remediations = append(remediations, map[string]any{"URL": "https://support.microsoft.com/help/" + f.kb, "ProductID": ids, "Type": remedyArticle, "SubType": f.kb})
		}
	}
	v := map[string]any{"CVE": cve, "Title": map[string]string{"Value": "Title of " + cve}, "ProductStatuses": []map[string]any{{"ProductID": ids, "Type": 3}},
		"Threats":         []map[string]any{{"Description": map[string]string{"Value": impact}, "ProductID": ids, "Type": threatImpact}, {"Description": map[string]string{"Value": severity}, "ProductID": ids, "Type": threatSeverity}},
		"Remediations":    remediations,
		"RevisionHistory": []map[string]string{{"Date": revised}}}
	if vector != "" {
		v["CVSSScoreSets"] = []map[string]any{{"Vector": vector, "ProductID": ids}}
	}
	return v
}

// documentsOf is docs as a fetch writes them, one after another.
func documentsOf(t *testing.T, docs ...testDoc) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, d := range docs {
		var names []map[string]string
		for id, name := range d.products {
			names = append(names, map[string]string{"ProductID": id, "Value": name})
		}
		slices.SortFunc(names, func(a, c map[string]string) int { return strings.Compare(a["ProductID"], c["ProductID"]) })
		doc := map[string]any{
			"DocumentTitle":    map[string]string{"Value": d.id + " Security Updates"},
			"DocumentTracking": map[string]any{"Identification": map[string]any{"ID": map[string]string{"Value": d.id}}, "InitialReleaseDate": d.released},
			"ProductTree":      map[string]any{"FullProductName": names},
			"Vulnerability":    d.vulns,
		}
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		// encoding/json writes a map's keys sorted, and a document's tracking,
		// tree, and vulnerabilities come in that order, as Microsoft writes them.
		b.Write(data)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// keepDocs is what Keep keeps of documents fetched for host from their
// listing.
func keepDocs(fetched []byte, host *osfingerprint.OSInfo) ([]byte, error) {
	var kept bytes.Buffer
	err := Guide{}.Keep(datasettest.Fetched(fetched, dataset.Place{URL: documentsListing}), host, &kept)
	return kept.Bytes(), err
}

// described is each record as one line of all it says.
func described(records []vulnrecord.Record) []string {
	var lines []string
	for _, r := range records {
		lines = append(lines, fmt.Sprintf("%s %v %s %s claim %d rating %s advisory %s described %+v scores %v affected %+v", r.ID, r.Vulnerabilities, r.Published, r.Modified, r.Claim, r.Rating, r.Advisory, r.Description, r.Scores, r.Affected))
	}
	slices.Sort(lines)
	return lines
}

// The same vulnerabilities written as the guide's pages and as monthly
// documents are kept as the same records, with the same note: each update
// a record of its own named by its KB, its kind, its article, its build, the
// vulnerability's severity and vector, and its title, read at its page in
// the guide, and one the documents name no update for counted and not given.
func TestTheDocumentsKeepWhatTheGuideKeeps(t *testing.T) {
	rows := []row{
		testRow("a1", "CVE-2026-1001", 11, update("5070001", "10.0.26300.10075", "Security Update")),
		testRow("a2", "CVE-2026-1002", 11, update("5070002", "10.0.26300.10080", "Security Hotpatch Update"), update("5070003", "10.0.26300.10085", "Security Update")),
		testRow("a3", "ADV260002", 12),
	}
	for i := range rows {
		rows[i].Released = rows[i].Initial
	}
	guide, err := keepTitled(t, client, pagesOf(t, 3, rows),
		titlesOf(t, titled{CVE: "CVE-2026-1001", Title: "Title of CVE-2026-1001"}, titled{CVE: "CVE-2026-1002", Title: "Title of CVE-2026-1002"}, titled{CVE: "ADV260002", Title: "Title of ADV260002"}))
	if err != nil {
		t.Fatal(err)
	}
	const pid = "21946"
	products := map[string]string{pid: product26300}
	revised := "2026-10-14T07:00:00"
	revisedTwice := testVuln("CVE-2026-1001", revised, "Important", "Elevation of Privilege", vector, pid, testFix{"5070001", "10.0.26300.10075", "Security Update", true})
	revisedTwice["RevisionHistory"] = []map[string]string{{"Date": "2026-11-12T08:00:00"}, {"Date": revised}}
	docs, err := keepDocs(documentsOf(t,
		testDoc{id: "2026-Nov", released: "2026-11-10T08:00:00", products: products, vulns: []map[string]any{
			testVuln("CVE-2026-1002", revised, "Important", "Elevation of Privilege", vector, pid,
				testFix{"5070002", "10.0.26300.10080", "Security Hotpatch Update", true}, testFix{"5070003", "10.0.26300.10085", "Security Update", true}),
			testVuln("ADV260002", revised, "Important", "Elevation of Privilege", vector, pid),
		}},
		testDoc{id: "2026-Oct", released: "2026-10-14T07:00:00", products: products, vulns: []map[string]any{revisedTwice}},
	), client)
	if err != nil {
		t.Fatal(err)
	}
	fromGuide, guideFacts := recordsOf(t, guide, client)
	fromDocs, docFacts := recordsOf(t, docs, client)
	if g, d := described(fromGuide), described(fromDocs); !slices.Equal(g, d) {
		t.Errorf("the guide keeps\n%s\nthe documents keep\n%s", strings.Join(g, "\n"), strings.Join(d, "\n"))
	}
	if guideFacts != docFacts {
		t.Errorf("the guide's facts %+v, the documents' %+v", guideFacts, docFacts)
	}
	want := vulnrecord.Text{Text: "Title of CVE-2026-1001", Address: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1001"}
	if at := slices.IndexFunc(fromDocs, func(r vulnrecord.Record) bool { return r.Vulnerabilities[0] == "CVE-2026-1001" }); at < 0 || fromDocs[at].Description != want {
		t.Errorf("the documents describe CVE-2026-1001 as %+v, want %+v", fromDocs, want)
	}
}

// A vulnerability a document names twice keeps the first title either entry
// states, and two titles are no conflict; one whose newest document gives it
// no title is kept without one, whatever an older document titled it; and a
// title that holds a character a terminal would act on is not kept, and the
// note counts it.
func TestTheDocumentsTitles(t *testing.T) {
	const pid = "21946"
	products := map[string]string{pid: product26300}
	revised := "2026-10-14T07:00:00"
	vuln := func(cve, title, kb string) map[string]any {
		v := testVuln(cve, revised, "Important", "Elevation of Privilege", vector, pid, testFix{kb, "10.0.26300.10075", "Security Update", true})
		v["Title"] = map[string]string{"Value": title}
		if title == "" {
			delete(v, "Title")
		}
		return v
	}
	kept, err := keepDocs(documentsOf(t,
		testDoc{id: "2026-Nov", released: "2026-11-10T08:00:00", products: products, vulns: []map[string]any{
			vuln("CVE-2026-1001", "", "5070001"), vuln("CVE-2026-1001", "The  second entry's", "5070002"), vuln("CVE-2026-1001", "A third", "5070003"),
			vuln("CVE-2026-1002", "", "5070001"),
			vuln("CVE-2026-1003", "Windows\u009b2J", "5070001"),
		}},
		testDoc{id: "2026-Oct", released: "2026-10-14T07:00:00", products: products, vulns: []map[string]any{vuln("CVE-2026-1002", "An older title", "5070001")}},
	), client)
	if err != nil {
		t.Fatal(err)
	}
	records, facts := recordsOf(t, kept, client)
	got := map[string]string{}
	for _, r := range records {
		got[r.Vulnerabilities[0]+" "+r.ID] = r.Description.Text + " at " + r.Description.Address
	}
	const first = "The second entry's at https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1001"
	want := map[string]string{"CVE-2026-1001 KB5070001": first, "CVE-2026-1001 KB5070002": first, "CVE-2026-1001 KB5070003": first,
		"CVE-2026-1002 KB5070001": " at ", "CVE-2026-1003 KB5070001": " at "}
	if !maps.Equal(got, want) {
		t.Errorf("the descriptions are %q, want %q", got, want)
	}
	if !strings.HasSuffix(facts.Note, "; "+dataset.Undescribed(1).Note()) {
		t.Errorf("the note is %q", facts.Note)
	}
}

// productsDoc is a document naming each of a set of Windows products with a
// vulnerability fixed on its builds, and a hardware lab kit product that
// states no architecture.
func productsDoc(t *testing.T) []byte {
	t.Helper()
	fix := func(kb, build string) testFix { return testFix{kb, build, "Security Update", false} }
	products := map[string]string{
		"100": "Windows 11 Version 22H2 for x64-based Systems",
		"101": "Windows 11 Version 23H2 for x64-based Systems",
		"102": "Windows 11 Version 26H2 for x64-based Systems",
		"103": "Windows 11 Version 26H2 for ARM64-based Systems",
		"104": "Windows Server 2025",
		"105": "Windows Server 2025 (Server Core installation)",
		"106": "Windows 11 HLK 23H2",
		"107": "Windows 11 version 26H1 for x64-based Systems",
		"108": "Windows 11 Version 26H1 for x64-based Systems - extra",
	}
	r := "2026-11-10T08:00:00"
	vulns := []map[string]any{
		testVuln("CVE-2026-2100", r, "Important", "Spoofing", "", "100", fix("5072100", "10.0.22621.6000"), fix("5072101", "10.0.22621.6010")),
		testVuln("CVE-2026-2101", r, "Important", "Spoofing", "", "101", fix("5072102", "10.0.22631.6000"), fix("5072103", "10.0.22631.6010"), fix("5072104", "10.0.22631.6020")),
		testVuln("CVE-2026-2111", r, "Important", "Spoofing", "", "101", fix("5072105", "10.0.22621.6030")),
		testVuln("CVE-2026-2102", r, "Important", "Spoofing", "", "102", fix("5072106", "10.0.26300.10075")),
		testVuln("CVE-2026-2103", r, "Important", "Spoofing", "", "103", fix("5072107", "10.0.26300.10075")),
		testVuln("CVE-2026-2104", r, "Important", "Spoofing", "", "104", fix("5072108", "10.0.26100.7000")),
		testVuln("CVE-2026-2105", r, "Important", "Spoofing", "", "105", fix("5072109", "10.0.26100.7000")),
		testVuln("CVE-2026-2106", r, "Important", "Spoofing", "", "106", fix("5072110", "10.0.22631.6000")),
		testVuln("CVE-2026-2107", r, "Important", "Spoofing", "", "107", fix("5072111", "10.0.28000.1000")),
		testVuln("CVE-2026-2108", r, "Important", "Spoofing", "", "108", fix("5072112", "10.0.28000.1000")),
	}
	return documentsOf(t, testDoc{id: "2026-Nov", released: r, products: products, vulns: vulns})
}

// The host's product is each product whose fixed builds are mostly on the
// host's base and whose name states its architecture and installation type:
// Windows 11 23H2 alone on its base though one of its builds is on 22H2's, a
// release named as two products both, and a product whose name states no
// architecture never.
func TestTheDocumentsPickTheHostsProduct(t *testing.T) {
	fetched := productsDoc(t)
	for name, tt := range map[string]struct {
		host    *osfingerprint.OSInfo
		product string
		cves    []string
	}{
		"23H2":        {testHost("10.0.22631.6000", "amd64", "Client", "Microsoft Windows 11 Pro"), "Windows 11 Version 23H2 for x64-based Systems", []string{"CVE-2026-2101", "CVE-2026-2111"}},
		"22H2":        {testHost("10.0.22621.6000", "amd64", "Client", "Microsoft Windows 11 Pro"), "Windows 11 Version 22H2 for x64-based Systems", []string{"CVE-2026-2100"}},
		"26H2 ARM64":  {testHost("10.0.26300.9711", "arm64", "Client", "Microsoft Windows 11 Pro"), "Windows 11 Version 26H2 for ARM64-based Systems", []string{"CVE-2026-2103"}},
		"Server":      {testHost("10.0.26100.6000", "amd64", "Server", "Microsoft Windows Server 2025 Datacenter"), "Windows Server 2025", []string{"CVE-2026-2104"}},
		"Server Core": {testHost("10.0.26100.6000", "amd64", "Server Core", "Microsoft Windows Server 2025 Datacenter"), "Windows Server 2025 (Server Core installation)", []string{"CVE-2026-2105"}},
		"26H1 as two": {testHost("10.0.28000.900", "amd64", "Client", "Microsoft Windows 11 Pro"),
			"Windows 11 Version 26H1 for x64-based Systems - extra and Windows 11 version 26H1 for x64-based Systems", []string{"CVE-2026-2107", "CVE-2026-2108"}},
	} {
		kept, err := keepDocs(fetched, tt.host)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		records, facts := recordsOf(t, kept, tt.host)
		var cves []string
		for _, r := range records {
			cves = append(cves, r.Vulnerabilities...)
		}
		slices.Sort(cves)
		if !slices.Equal(slices.Compact(cves), tt.cves) || !strings.HasPrefix(facts.Note, tt.product) {
			t.Errorf("%s: kept %q, noted %q; want %q of %q", name, cves, facts.Note, tt.cves, tt.product)
		}
	}
}

// A vulnerability named in two documents is kept from the newer, whichever
// order the documents come in.
func TestARepeatedVulnerabilityIsKeptFromItsNewestDocument(t *testing.T) {
	const pid = "21946"
	products := map[string]string{pid: product26300}
	fix := testFix{"5070301", "10.0.26300.10075", "Security Update", true}
	older := testDoc{id: "2022-Aug", released: "2022-08-09T07:00:00", products: products, vulns: []map[string]any{
		testVuln("CVE-2026-3001", "2022-08-11T00:00:00", "Important", "Spoofing", vector, pid, fix)}}
	newer := testDoc{id: "2024-Jan", released: "2024-01-09T08:00:00", products: products, vulns: []map[string]any{
		testVuln("CVE-2026-3001", "2024-01-09T08:00:00", "Important", "Spoofing", "", pid, fix)}}
	// Microsoft writes a time with no zone and, in documents of 2016 on, in
	// UTC marked Z; the newer is the newer in either form.
	zoned := func(d testDoc) testDoc {
		d.released += "Z"
		v := testVuln("CVE-2026-3001", "2024-01-09T08:00:00Z", "Important", "Spoofing", "", pid, fix)
		if d.id == older.id {
			v = testVuln("CVE-2026-3001", "2022-08-11T00:00:00Z", "Important", "Spoofing", vector, pid, fix)
		}
		d.vulns = []map[string]any{v}
		return d
	}
	for name, docs := range map[string][]testDoc{
		"older first": {older, newer}, "newer first": {newer, older},
		"the newer written with Z": {older, zoned(newer)}, "the older written with Z": {newer, zoned(older)},
	} {
		kept, err := keepDocs(documentsOf(t, docs...), client)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		records, _ := recordsOf(t, kept, client)
		if len(records) != 1 || records[0].Published != "2024-01-09T08:00:00Z" || len(records[0].Scores) != 0 {
			t.Errorf("%s: kept %+v, want the 2024-Jan entry", name, records)
		}
	}
}

// A document's time is read in either form Microsoft writes, with no zone as
// UTC and in UTC marked Z, as the same time, and any other form is refused.
func TestDocumentTimes(t *testing.T) {
	bare, err := documentTime("2016-12-13T08:00:00")
	if err != nil {
		t.Fatal(err)
	}
	zoned, err := documentTime("2016-12-13T08:00:00Z")
	if err != nil || !bare.Equal(zoned) || bare.Location() != time.UTC {
		t.Errorf("read as %v and %v, %v", bare, zoned, err)
	}
	for _, s := range []string{"2016-12-13", "2016-12-13T08:00:00+01:00", "2016-12-13 08:00:00", ""} {
		if _, err := documentTime(s); err == nil {
			t.Errorf("%q was read as a time", s)
		}
	}
}

// A vulnerability named twice in its newest document is kept whole from
// both entries: once where they are the same, with the fixes of both where
// they differ, and with each update's own severity where they rate it
// differently. Two entries that state two publish times are refused.
func TestAVulnerabilityTwiceInItsNewestDocumentIsMerged(t *testing.T) {
	const pid = "21946"
	products := map[string]string{pid: product26300}
	r := "2026-11-10T08:00:00"
	one := testFix{"5070401", "10.0.26300.10075", "Security Update", true}
	two := testFix{"5070402", "10.0.26300.10080", "Security Update", true}
	twice := func(first, second map[string]any) []byte {
		return documentsOf(t, testDoc{id: "2026-Nov", released: r, products: products, vulns: []map[string]any{first, second}})
	}
	kb := func(t *testing.T, fetched []byte) ([]string, dataset.Facts) {
		t.Helper()
		kept, err := keepDocs(fetched, client)
		if err != nil {
			t.Fatal(err)
		}
		records, facts := recordsOf(t, kept, client)
		var got []string
		for _, rec := range records {
			got = append(got, rec.ID+" "+rec.Rating)
		}
		return got, facts
	}

	same := testVuln("CVE-2026-4001", r, "Important", "Spoofing", vector, pid, one)
	if got, _ := kb(t, twice(same, same)); !slices.Equal(got, []string{"KB5070401 Important"}) {
		t.Errorf("the same entry twice kept as %q", got)
	}
	other := testVuln("CVE-2026-4001", r, "Important", "Spoofing", vector, pid, two)
	if got, _ := kb(t, twice(same, other)); !slices.Equal(got, []string{"KB5070401 Important", "KB5070402 Important"}) {
		t.Errorf("entries with different fixes kept as %q", got)
	}
	critical := testVuln("CVE-2026-4001", r, "Critical", "Spoofing", vector, pid, two)
	got, facts := kb(t, twice(same, critical))
	if !slices.Equal(got, []string{"KB5070401 Important", "KB5070402 Critical"}) || !strings.Contains(facts.Note, "1 rated differently for different updates") {
		t.Errorf("entries rating it differently kept as %q, noted %q", got, facts.Note)
	}
	later := testVuln("CVE-2026-4001", "2026-11-11T08:00:00", "Important", "Spoofing", vector, pid, two)
	if _, err := keepDocs(twice(same, later), client); err == nil || !strings.Contains(err.Error(), "two of its publish time") {
		t.Errorf("entries stating two publish times gave %v, want them refused", err)
	}

	// Two entries of an older document that disagree are not refused when a
	// newer document names the vulnerability, since the newer one stands,
	// whichever document comes first.
	older := testDoc{id: "2026-Oct", released: "2026-10-14T07:00:00", products: products, vulns: []map[string]any{
		testVuln("CVE-2026-4001", "2026-10-14T07:00:00", "Important", "Spoofing", vector, pid, one),
		testVuln("CVE-2026-4001", "2026-10-15T07:00:00", "Important", "Spoofing", vector, pid, two)}}
	newest := testDoc{id: "2026-Nov", released: r, products: products, vulns: []map[string]any{same}}
	for name, docs := range map[string][]testDoc{"older first": {older, newest}, "newer first": {newest, older}} {
		if got, _ := kb(t, documentsOf(t, docs...)); !slices.Equal(got, []string{"KB5070401 Important"}) {
			t.Errorf("%s: an older document's disagreeing entries kept as %q, want the newer document's", name, got)
		}
	}
}

// One update named with two builds is kept as two fixes, so a build between
// them has the vulnerability cleared by the lower, as FixClears settles.
func TestOneUpdateWithTwoBuildsIsKeptAsTwo(t *testing.T) {
	const pid = "21946"
	r := "2026-11-10T08:00:00"
	fetched := documentsOf(t, testDoc{id: "2026-Nov", released: r, products: map[string]string{pid: product26300}, vulns: []map[string]any{
		testVuln("CVE-2026-5001", r, "Important", "Spoofing", vector, pid,
			testFix{"5070501", "10.0.26300.10075", "Security Update", true}, testFix{"5070501", "10.0.26300.10085", "Security Update", true}),
	}})
	kept, err := keepDocs(fetched, client)
	if err != nil {
		t.Fatal(err)
	}
	records, _ := recordsOf(t, kept, client)
	var bounds []string
	for _, rec := range records {
		bounds = append(bounds, rec.ID+" "+rec.Affected[0].Ranges[0][1].Version)
	}
	if !slices.Equal(bounds, []string{"KB5070501 10.0.26300.10075", "KB5070501 10.0.26300.10085"}) {
		t.Errorf("kept %q", bounds)
	}
	if got := matchedAt(t, kept, "10.0.26300.10080"); len(got) != 0 {
		t.Errorf("a build between the two was found %+v", got)
	}
}

// What the documents name that is neither a CVE nor an advisory, and a fixed
// build that is not four numbers, are left out and counted in the note; an
// update whose document names no article is kept with none.
func TestDocumentsLeaveOutAndCount(t *testing.T) {
	const pid = "21946"
	r := "2026-11-10T08:00:00"
	fetched := documentsOf(t, testDoc{id: "2026-Nov", released: r, products: map[string]string{pid: product26300}, vulns: []map[string]any{
		testVuln("MS26-001", r, "Important", "Spoofing", vector, pid, testFix{"5070601", "10.0.26300.10075", "Security Update", true}),
		testVuln("CVE-2026-6002", r, "Important", "Spoofing", vector, pid, testFix{"5070602", "10.0.26300.\u200b10075", "Security Update", true}),
		testVuln("CVE-2026-6003", r, "Important", "Spoofing", vector, pid, testFix{"5070603", "10.0.26300.10075", "Security Update", false}),
	}})
	kept, err := keepDocs(fetched, client)
	if err != nil {
		t.Fatal(err)
	}
	records, facts := recordsOf(t, kept, client)
	if !strings.Contains(facts.Note, "; 1 left out, their identifiers neither a CVE nor an advisory; 1 fixed builds left out, not four numbers") {
		t.Errorf("note %q", facts.Note)
	}
	for _, rec := range records {
		if rec.ID == "KB5070603" && rec.Advisory != "" {
			t.Errorf("an update with no article was kept with %q", rec.Advisory)
		}
	}
}

// Documents that are not CVRF documents, name their vulnerabilities before
// their products, state no release, rate a vulnerability two ways for the
// host's product, state no revision, name no product of the host, or leave
// no vulnerability are refused, as is a download from a place that is
// neither the guide nor the documents.
func TestDocumentsKeepRefuses(t *testing.T) {
	const pid = "21946"
	products := map[string]string{pid: product26300}
	r := "2026-11-10T08:00:00"
	good := testVuln("CVE-2026-7001", r, "Important", "Spoofing", vector, pid, testFix{"5070701", "10.0.26300.10075", "Security Update", true})
	doc := func(vulns ...map[string]any) []byte {
		return documentsOf(t, testDoc{id: "2026-Nov", released: r, products: products, vulns: vulns})
	}
	twoSeverities := testVuln("CVE-2026-7002", r, "Important", "Spoofing", vector, pid, testFix{"5070702", "10.0.26300.10075", "Security Update", true})
	twoSeverities["Threats"] = append(twoSeverities["Threats"].([]map[string]any), map[string]any{"Description": map[string]string{"Value": "Critical"}, "ProductID": []string{pid}, "Type": threatSeverity})
	noRevision := testVuln("CVE-2026-7003", r, "Important", "Spoofing", vector, pid, testFix{"5070703", "10.0.26300.10075", "Security Update", true})
	noRevision["RevisionHistory"] = []map[string]string{}
	noRelease := bytes.Replace(doc(good), []byte(`"InitialReleaseDate":"`+r+`"`), []byte(`"InitialReleaseDate":""`), 1)
	vulnsFirst := []byte(`{"Vulnerability":[],"ProductTree":{"FullProductName":[]}}`)
	arm := documentsOf(t, testDoc{id: "2026-Nov", released: r, products: map[string]string{"103": "Windows 11 Version 26H2 for ARM64-based Systems"}, vulns: []map[string]any{
		testVuln("CVE-2026-7004", r, "Important", "Spoofing", vector, "103", testFix{"5070704", "10.0.26300.10075", "Security Update", true})}})
	onlyLeftOut := doc(testVuln("MS26-002", r, "Important", "Spoofing", vector, pid, testFix{"5070705", "10.0.26300.10075", "Security Update", true}))
	for name, tt := range map[string]struct {
		fetched []byte
		what    string
	}{
		"not a document":         {[]byte(`<html>`), "is not a CVRF document"},
		"vulnerabilities first":  {vulnsFirst, "names its vulnerabilities before its products"},
		"a list before one":      {append([]byte(`[]`), doc(good)...), "document 1 is not a CVRF document: it is not an object"},
		"no products before one": {append([]byte(`{}`), doc(good)...), "document 1: it names no products"},
		"no release":             {noRelease, "states no release"},
		"two severities":         {doc(good, twoSeverities), "two of its severity"},
		"no revision":            {doc(good, noRevision), "states no revision"},
		"no product of the host": {arm, "name no Windows product of this host"},
		"no vulnerability kept":  {onlyLeftOut, "give no vulnerability of this host's product"},
	} {
		if _, err := keepDocs(tt.fetched, client); err == nil || !strings.Contains(err.Error(), tt.what) {
			t.Errorf("%s: gave %v, want it refused: %s", name, err, tt.what)
		}
	}
	var kept bytes.Buffer
	fetched := doc(good)
	if err := (Guide{}).Keep(datasettest.Fetched(fetched, dataset.Place{URL: "https://elsewhere.example/data"}), client, &kept); err == nil ||
		!strings.Contains(err.Error(), "neither the guide nor Microsoft's monthly documents") {
		t.Errorf("a download from a third place gave %v", err)
	}
}

// The documents' listing names each document by its address, in the order it
// gives them; a listing of none, an entry with no address, an address named
// twice, more documents than the dataset may take, and an answer that is not
// a listing are refused.
func TestTheDocumentsListingNamesEachDocument(t *testing.T) {
	entry := func(id string) string {
		return fmt.Sprintf(`{"ID":%q,"Alias":%q,"CvrfUrl":"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/%s"}`, id, id, id)
	}
	listing := func(entries ...string) string {
		return `{"@odata.context":"x","value":[` + strings.Join(entries, ",") + `]}`
	}
	pages, err := listDocuments(strings.NewReader(listing(entry("2026-Oct"), entry("1999-Sep"), entry("2026-Nov"))), nil)
	want := []string{"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Oct", "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/1999-Sep", "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Nov"}
	if err != nil || !slices.Equal(pages, want) {
		t.Errorf("listed %q, %v", pages, err)
	}
	many := make([]string, 513)
	for i := range many {
		many[i] = entry(fmt.Sprintf("D%d", i))
	}
	for name, tt := range map[string]struct{ listing, what string }{
		"none":             {listing(), "names no document"},
		"no address":       {listing(`{"ID":"2026-Nov","CvrfUrl":""}`), "gives document 2026-Nov no address"},
		"an address twice": {listing(entry("2026-Nov"), entry("2026-Nov")), "names https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Nov twice"},
		"too many":         {listing(many...), "names 513 documents, more than the 512"},
		"not a listing":    {"<html>", "not Microsoft's listing of its documents"},
	} {
		if _, err := listDocuments(strings.NewReader(tt.listing), nil); err == nil || !strings.Contains(err.Error(), tt.what) {
			t.Errorf("%s: gave %v, want it refused: %s", name, err, tt.what)
		}
	}
}

// matchedWindows is what a match of the Windows host at build finds of
// kept, as a view.
func matchedWindows(t *testing.T, kept []byte, build string) vulnmatch.View {
	t.Helper()
	host := testHost(build, "amd64", "Client", "Microsoft Windows 11 Pro")
	judged, _ := Guide{}.Systems(host)
	m, err := vulnmatch.New(softwarelist.ManagerWindows, Guide{}.Combining(), nil, judged, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (Guide{}).Records(asRead(kept), host, m.Add); err != nil {
		t.Fatal(err)
	}
	return m.Result()
}

// A vulnerability whose newest document rates it two ways is matched with
// each update under its own rating, the most severe the vulnerability's.
func TestTwoRatingsOfOneDocumentAreMatchedApart(t *testing.T) {
	const pid = "21946"
	r := "2026-11-10T08:00:00"
	fetched := documentsOf(t, testDoc{id: "2026-Nov", released: r, products: map[string]string{pid: product26300}, vulns: []map[string]any{
		testVuln("CVE-2026-8001", r, "Important", "Spoofing", vector, pid, testFix{"5070801", "10.0.26300.10075", "Security Update", true}),
		testVuln("CVE-2026-8001", r, "Critical", "Spoofing", vector, pid, testFix{"5070802", "10.0.26300.10080", "Security Update", true}),
	}})
	kept, err := keepDocs(fetched, client)
	if err != nil {
		t.Fatal(err)
	}
	v := matchedWindows(t, kept, "10.0.26300.9711")
	if len(v.Packages) != 1 || len(v.Packages[0].Vulnerabilities) != 1 {
		t.Fatalf("matched %+v", v.Packages)
	}
	found := v.Packages[0].Vulnerabilities[0]
	var listed []string
	for _, a := range found.Advisories {
		listed = append(listed, a.ID+" "+a.Severity.Label+" "+a.Address)
	}
	want := []string{"KB5070801 Important https://support.microsoft.com/help/5070801", "KB5070802 Critical https://support.microsoft.com/help/5070802"}
	if found.Severity.Label != "Critical" || !slices.Equal(listed, want) {
		t.Errorf("severity %+v, advisories %q", found.Severity, listed)
	}
}

// A vulnerability a newer document names for other products alone is not the
// host's, whichever document comes first: Microsoft restates a vulnerability
// it named against the wrong products for those it affects. One the newer
// document still names for the host's product is kept from it.
func TestAVulnerabilityANewerDocumentNamesElsewhereIsLeftOut(t *testing.T) {
	const pid, mariner = "21946", "11111"
	products := map[string]string{pid: product26300, mariner: "CBL Mariner 2.0 x64"}
	aug, sep := "2026-08-11T07:00:00", "2026-09-08T07:00:00"
	wrong := testFix{"5070501", "10.0.26300.10075", "Security Update", true}
	kept := testFix{"5070502", "10.0.26300.10075", "Security Update", true}
	older := testDoc{id: "2026-Aug", released: aug, products: products, vulns: []map[string]any{
		testVuln("CVE-2026-5001", aug, "Important", "Spoofing", vector, pid, wrong),
		testVuln("CVE-2026-5002", aug, "Important", "Spoofing", vector, pid, kept),
	}}
	newer := testDoc{id: "2026-Sep", released: sep, products: products, vulns: []map[string]any{
		testVuln("CVE-2026-5001", aug, "Important", "Spoofing", vector, mariner),
	}}
	ids := func(t *testing.T, fetched []byte) []string {
		t.Helper()
		out, err := keepDocs(fetched, client)
		if err != nil {
			t.Fatal(err)
		}
		records, _ := recordsOf(t, out, client)
		var got []string
		for _, rec := range records {
			got = append(got, rec.ID+" "+strings.Join(rec.Vulnerabilities, ","))
		}
		slices.Sort(got)
		return got
	}
	for name, fetched := range map[string][]byte{"older first": documentsOf(t, older, newer), "newer first": documentsOf(t, newer, older)} {
		if got := ids(t, fetched); !slices.Equal(got, []string{"KB5070502 CVE-2026-5002"}) {
			t.Errorf("%s: kept %q, want only the vulnerability the newer document does not take from the product", name, got)
		}
	}
	still := newer
	still.vulns = []map[string]any{testVuln("CVE-2026-5001", aug, "Important", "Spoofing", vector, pid, wrong)}
	if got := ids(t, documentsOf(t, older, still)); !slices.Equal(got, []string{"KB5070501 CVE-2026-5001", "KB5070502 CVE-2026-5002"}) {
		t.Errorf("a vulnerability the newer document names for the product kept as %q", got)
	}
}

// An update's article is read in either form Microsoft writes it: of type
// remedyArticle named by its subtype, or of type remedyArticleDescribed with
// no subtype named by its description. An update given both keeps the first
// form's.
func TestAnArticleIsReadInEitherForm(t *testing.T) {
	const pid = "21946"
	r := "2026-11-10T08:00:00"
	described := func(kb, url string) map[string]any {
		return map[string]any{"Description": map[string]string{"Value": kb}, "URL": url, "ProductID": []string{pid}, "Type": remedyArticleDescribed}
	}
	second := testVuln("CVE-2026-6001", r, "Important", "Spoofing", vector, pid, testFix{"5070601", "10.0.26300.10075", "Security Update", false})
	second["Remediations"] = append(second["Remediations"].([]map[string]any), described("5070601", "https://support.microsoft.com/help/5070601"))
	both := testVuln("CVE-2026-6002", r, "Important", "Spoofing", vector, pid, testFix{"5070602", "10.0.26300.10075", "Security Update", true})
	both["Remediations"] = append(both["Remediations"].([]map[string]any), described("5070602", "https://support.microsoft.com/help/other"))
	fetched := documentsOf(t, testDoc{id: "2026-Nov", released: r, products: map[string]string{pid: product26300}, vulns: []map[string]any{second, both}})
	out, err := keepDocs(fetched, client)
	if err != nil {
		t.Fatal(err)
	}
	records, _ := recordsOf(t, out, client)
	var got []string
	for _, rec := range records {
		got = append(got, rec.ID+" "+rec.Advisory)
	}
	slices.Sort(got)
	want := []string{"KB5070601 https://support.microsoft.com/help/5070601", "KB5070602 https://support.microsoft.com/help/5070602"}
	if !slices.Equal(got, want) {
		t.Errorf("articles %q, want %q", got, want)
	}
}

// What is kept names each of its products once, in order, as the documents
// name one product by two identifiers; a name a terminal would act on is
// refused.
func TestProductsNamed(t *testing.T) {
	named, err := productsNamed(slices.Values([]string{product26300, "Windows 11 Version 26H1 for x64-based Systems", product26300}))
	if want := "Windows 11 Version 26H1 for x64-based Systems and " + product26300; err != nil || named != want {
		t.Errorf("named %q, %v; want %q", named, err, want)
	}
	if _, err := productsNamed(slices.Values([]string{"Windows\x1b[2J"})); err == nil {
		t.Error("a name holding a control character was kept")
	}
}
