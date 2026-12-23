// internal/dataset/msrc/msrc_test.go

package msrc

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"slices"
	"strconv"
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

// The pages below are written for the tests in the form the Security Update
// Guide answers a query of affected products; none is a copy of Microsoft's
// data.

const (
	product26300 = "Windows 11 Version 26H2 for x64-based Systems"
	vector       = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
	vector4      = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	vector2      = "AV:N/AC:L/Au:N/C:P/I:P/A:P"
)

// testHost is a Windows host at build on arch, of installation, named
// platform, whose release's security support has not ended.
func testHost(build, arch, installation, platform string) *osfingerprint.OSInfo {
	info := map[string]string{}
	if installation != "" {
		info["InstallationType"] = installation
	}
	return &osfingerprint.OSInfo{OS: "windows", Platform: platform, PlatformVersion: build, Architecture: arch, AdditionalInfo: info,
		Support: &osfingerprint.Support{Phases: []osfingerprint.Phase{{Name: "Security Support", Of: osfingerprint.PhaseSecurity, Ends: "2099-01-01"}}}}
}

// client is a Windows 11 26H2 host behind November's update.
var client = testHost("10.0.26300.9711", "amd64", "Client", "Microsoft Windows 11 Pro")

// testRow is a row of 26H2 on x64 as the guide gives it, released on day of
// November 2026, fixed by articles.
func testRow(id, cve string, day int, articles ...article) row {
	return row{ID: id, CVE: cve, Initial: "2026-10-14T07:00:00Z", Released: time.Date(2026, 11, day, 8, 0, 0, 0, time.UTC).Format(time.RFC3339),
		Product: product26300, ProductID: 12345, Base: "10.0.26300.0", Arch: "x64", Severity: "Important", Impact: "Elevation of Privilege",
		Vector: vector, Articles: articles}
}

// update is an article of kb, at build, of the update type download.
func update(kb, build, download string) article {
	return article{Name: kb, URL: "https://support.microsoft.com/help/" + kb, Download: download, Build: build}
}

// pagesOf is the pages as a fetch writes them, one answer after another,
// each stating count.
func pagesOf(t *testing.T, count int, pages ...[]row) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, p := range pages {
		if err := json.NewEncoder(&b).Encode(map[string]any{"@odata.count": count, "value": p}); err != nil {
			t.Fatal(err)
		}
	}
	return b.Bytes()
}

// titlesAt is an address the guide's titles are fetched from.
const titlesAt = "https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability?%24count=true"

// titlesOf is a page of titles as the guide answers one, counting each.
func titlesOf(t *testing.T, titles ...titled) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{"@odata.count": len(titles), "value": titles})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// fetchedOf is rows as pagesOf writes them, fetched from from, and after
// them each of pages, a page of titles, each in a part of its own address,
// as a fetch writes them.
func fetchedOf(t *testing.T, from dataset.Place, rows []byte, pages ...string) dataset.Fetched {
	t.Helper()
	var b datasettest.Buffer
	if err := datasettest.Write(&b, from.URL, string(rows)); err != nil {
		t.Fatal(err)
	}
	for _, pg := range pages {
		if err := datasettest.Write(&b, titlesAt, pg); err != nil {
			t.Fatal(err)
		}
	}
	return dataset.Fetched{Data: bytes.NewReader(b.Bytes()), Size: int64(b.Len()), From: from, Parts: b.Parts()}
}

// keepTitled is what Keep keeps for host of rows and the pages of titles
// fetched after them.
func keepTitled(t *testing.T, host *osfingerprint.OSInfo, rows []byte, pages ...string) ([]byte, error) {
	t.Helper()
	var kept bytes.Buffer
	err := Guide{}.Keep(fetchedOf(t, Guide{}.Origin(host).Places()[0], rows, pages...), host, &kept)
	return kept.Bytes(), err
}

// keep is what Keep keeps of fetched for host.
func keep(fetched []byte, host *osfingerprint.OSInfo) ([]byte, error) {
	var kept bytes.Buffer
	err := Guide{}.Keep(datasettest.Fetched(fetched, Guide{}.Origin(host).Places()[0]), host, &kept)
	return kept.Bytes(), err
}

// asRead is data read as a file is, not as a bytes.Reader, which gzip would
// read a byte at a time and so never read past its member.
func asRead(data []byte) io.Reader { return struct{ io.Reader }{bytes.NewReader(data)} }

// recordsOf is the records what was kept gives for host, and its facts.
func recordsOf(t *testing.T, kept []byte, host *osfingerprint.OSInfo) ([]vulnrecord.Record, dataset.Facts) {
	t.Helper()
	var records []vulnrecord.Record
	facts, err := Guide{}.Records(asRead(kept), host, func(r vulnrecord.Record) error {
		records = append(records, r)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return records, facts
}

// gzipped is lines, one a line, compressed as Keep writes them.
func gzipped(t *testing.T, lines ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	if _, err := io.WriteString(gz, strings.Join(lines, "\n")+"\n"); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// The guide is a dataset that keeps less than it fetches, of the host's
// Windows as one unit of its system, fetched from the guide's first row of
// the host's product in the order of product IDs, which leads to the pages of
// every product of its key, up to maxProducts products' pages.
func TestGuideStatesItself(t *testing.T) {
	g := Guide{}
	var _ dataset.Keeper = g
	if g.ID() != "msrc-windows" || !dataset.ValidID(g.ID()) || !g.AppliesTo(client) || g.AppliesTo(nil) ||
		g.Manager() != softwarelist.ManagerWindows || g.Combining() != vulnrecord.FixClears {
		t.Errorf("states %q, %q, %v", g.ID(), g.Manager(), g.Combining())
	}
	if rel, err := g.Release(client); err != nil || rel != "10.0.26300 x64 client" {
		t.Errorf("release %q, %v", rel, err)
	}
	want := []softwarelist.SoftwareEntry{{Name: "Microsoft Windows 11 Pro", Version: "10.0.26300.9711", Manager: softwarelist.ManagerWindows}}
	if got, unjudged := g.Systems(client); !slices.EqualFunc(got, want, softwarelist.SoftwareEntry.Equal) || unjudged != nil {
		t.Errorf("systems %+v, not judged %+v", got, unjudged)
	}
	o := g.Origin(client)
	u, err := url.Parse(o.URL)
	if err != nil || u.Host != "api.msrc.microsoft.com" || u.Path != "/sug/v2.0/en-US/affectedProduct" || o.Pages == nil || o.Index != nil || o.Pages.MaxPages != 128 ||
		o.Pages.Lead == nil || o.Pages.MaxAsks != 8 {
		t.Fatalf("origin %+v, %v", o, err)
	}
	if _, err := o.Hosts(); err != nil {
		t.Errorf("hosts: %v", err)
	}
	q := u.Query()
	if q.Get("$filter") != "baseProductVersion eq '10.0.26300.0' and architecture eq 'x64' and not contains(product,'Server')" || q.Get("$top") != "1" || q.Get("$count") != "true" || q.Get("$orderby") != "productId" {
		t.Errorf("the listing is %s", o.URL)
	}
	if !strings.Contains(o.License, "No license stated") || !strings.Contains(o.Attribution, "https://msrc.microsoft.com/update-guide") {
		t.Errorf("terms %q, %q", o.License, o.Attribution)
	}
	if o.MaxBytes != 512<<20 || g.FetchMaxBytes() != 1<<30 || len(o.Elsewhere) != 1 {
		t.Fatalf("the guide's place may hold %d of the %d the dataset may serve, with %d places elsewhere", o.MaxBytes, g.FetchMaxBytes(), len(o.Elsewhere))
	}
	if docs := o.Elsewhere[0]; docs.URL != "https://api.msrc.microsoft.com/cvrf/v3.0/updates" || docs.MaxBytes != 1<<30 || docs.Pages == nil ||
		docs.Pages.MaxBytes != 256<<10 || docs.Pages.MaxPages != 512 || docs.Pages.Accept != "application/json" ||
		!strings.Contains(docs.Standing, "monthly CVRF documents") || docs.License != o.License ||
		docs.Attribution != "Microsoft Security Response Center, monthly CVRF documents, https://api.msrc.microsoft.com/cvrf/v3.0/updates" {
		t.Errorf("the documents' place is %+v", docs)
	}
	linux := &osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "26.04", Architecture: "amd64"}
	if units, unjudged := g.Systems(linux); g.AppliesTo(linux) || units != nil || unjudged != nil || g.Origin(linux).URL != "" {
		t.Error("the guide applies to Linux")
	}
}

// A host's product is its base build, its architecture as the guide names
// it, and the installation type it states, or for a target, which states
// none, a client or a server as its platform says.
func TestProductOf(t *testing.T) {
	for name, tt := range map[string]struct {
		host    *osfingerprint.OSInfo
		release string
		filter  string
	}{
		"a client":    {client, "10.0.26300 x64 client", "not contains(product,'Server')"},
		"a server":    {testHost("10.0.26100.7462", "amd64", "Server", "Microsoft Windows Server 2025 Datacenter"), "10.0.26100 x64 server", "contains(product,'Server') and not contains(product,'Server Core')"},
		"Server Core": {testHost("10.0.26100.7462", "amd64", "Server Core", "Microsoft Windows Server 2025 Datacenter"), "10.0.26100 x64 server core", "contains(product,'Server Core')"},
		"a target of a server": {&osfingerprint.OSInfo{OS: "windows", Platform: "Microsoft Windows Server 2022 Standard", PlatformVersion: "10.0.20348.4529", Architecture: "amd64"},
			"10.0.20348 x64 server", "contains(product,'Server') and not contains(product,'Server Core')"},
		"a target of a client": {&osfingerprint.OSInfo{OS: "windows", Platform: "Microsoft Windows 10 Pro", PlatformVersion: "10.0.19045.6456", Architecture: "386"},
			"10.0.19045 x86 client", "not contains(product,'Server')"},
		"ARM64": {testHost("10.0.26100.7462", "arm64", "Client", "Microsoft Windows 11 Pro"), "10.0.26100 ARM client", "not contains(product,'Server')"},
	} {
		p, err := productOf(tt.host)
		if err != nil || p.release() != tt.release || !strings.HasSuffix(p.filter(), " and "+tt.filter) {
			t.Errorf("%s: %q, %q, %v", name, p.release(), p.filter(), err)
		}
	}
	for name, host := range map[string]*osfingerprint.OSInfo{
		"no host":             nil,
		"Linux":               {OS: "linux", Platform: "ubuntu", PlatformVersion: "26.04", Architecture: "amd64"},
		"a three-part build":  testHost("10.0.26300", "amd64", "Client", "Microsoft Windows 11 Pro"),
		"32-bit ARM":          testHost("10.0.26300.9711", "arm", "Client", "Microsoft Windows 11 Pro"),
		"another install":     testHost("10.0.26300.9711", "amd64", "Nano Server", "Microsoft Windows Server"),
		"an escaping install": testHost("10.0.26300.9711", "amd64", "Client\x1b[2J", "Microsoft Windows 11 Pro"),
	} {
		if _, err := productOf(host); err == nil {
			t.Errorf("%s was taken as a product", name)
		}
	}
}

// A host named by its target on another machine is the product it is at
// home: the target states the installation type, so a Server Core host's
// data is fetched for Server Core, and a target that states none is a client
// or a server as its platform says.
func TestATargetNamesTheProduct(t *testing.T) {
	core := testHost("10.0.26100.7462", "amd64", "Server Core", "Microsoft Windows Server 2025 Datacenter")
	for target, release := range map[string]string{
		core.Target():   "10.0.26100 x64 server core",
		client.Target(): "10.0.26300 x64 client",
		"windows/Microsoft Windows Server 2025 Datacenter/10.0.26100.7462/amd64": "10.0.26100 x64 server",
	} {
		host, err := osfingerprint.ParseTarget(target)
		if err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		if got, err := (Guide{}).Release(host); err != nil || got != release {
			t.Errorf("%s is %q, %v, want %q", target, got, err, release)
		}
	}
}

// The listing gives a page of 1,000 rows at a time, each in the order of the
// rows' identifiers and stating the count again, up to the pages the dataset
// may take; a listing of no rows, with no count, or of more rows than that
// is refused.
func TestListingGivesThePages(t *testing.T) {
	at, err := url.Parse(Guide{}.Origin(client).URL)
	if err != nil {
		t.Fatal(err)
	}
	pages, err := list(strings.NewReader(`{"@odata.count":2500,"value":[]}`), at)
	if err != nil || len(pages) != 3 {
		t.Fatalf("pages %q, %v", pages, err)
	}
	for i, p := range pages {
		u, err := url.Parse(p)
		if err != nil || u.Host != at.Host || u.Path != at.Path {
			t.Fatalf("page %q, %v", p, err)
		}
		q := u.Query()
		if q.Get("$filter") != at.Query().Get("$filter") || q.Get("$top") != "1000" || q.Get("$skip") != []string{"0", "1000", "2000"}[i] ||
			q.Get("$orderby") != "id" || q.Get("$count") != "true" {
			t.Errorf("page %d is %s", i, p)
		}
	}
	if pages, err := list(strings.NewReader(`{"@odata.count":128000,"value":[]}`), at); err != nil || len(pages) != 128 {
		t.Errorf("the most rows gave %d pages, %v", len(pages), err)
	}
	for name, listing := range map[string]string{
		"no rows":       `{"@odata.count":0,"value":[]}`,
		"no count":      `{"value":[]}`,
		"too many rows": `{"@odata.count":128001,"value":[]}`,
		"huge":          `{"@odata.count":4611686018427387904,"value":[]}`,
		"not JSON":      `<html>`,
	} {
		if _, err := list(strings.NewReader(listing), at); err == nil {
			t.Errorf("%s was listed", name)
		}
	}
}

// answerOf is the guide's answer of the first row of product id among count,
// or of none when id is 0.
func answerOf(count, id int) string {
	if id == 0 {
		return `{"@odata.count":0,"value":[]}`
	}
	return fmt.Sprintf(`{"@odata.count":%d,"value":[{"id":"r%d","productId":%d}]}`, count, id, id)
}

// ledBy is what the lead of p asks and gives when the guide at at names the
// products ids in their order: the query of each answer it asks, and the
// listing it gives.
func ledBy(t *testing.T, p product, at *url.URL, ids []int) ([]url.Values, *url.URL) {
	t.Helper()
	var asked []url.Values
	ask := func(address string) (io.Reader, error) {
		u, err := url.Parse(address)
		if err != nil {
			return nil, err
		}
		asked = append(asked, u.Query())
		next := 0
		if len(asked) < len(ids) {
			next = ids[len(asked)]
		}
		return strings.NewReader(answerOf(len(ids)-len(asked), next)), nil
	}
	listing, err := p.lead(strings.NewReader(answerOf(len(ids), ids[0])), at, ask)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(listing)
	if err != nil || u.Host != at.Host || u.Path != at.Path {
		t.Fatalf("the listing is %q, %v", listing, err)
	}
	return asked, u
}

// The lead asks for the product above each one the guide names until none is
// left, each ask the place's own address with the host's key and the last
// product found, and leads to the count of every row of all of them, whatever
// base each states. A key of one product asks once.
func TestTheLeadNamesEveryProduct(t *testing.T) {
	p, err := productOf(client)
	if err != nil {
		t.Fatal(err)
	}
	at, err := url.Parse(Guide{}.Origin(client).URL)
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		ids    []int
		filter string
	}{
		"one product":    {[]int{21946}, "productId eq 21946"},
		"three products": {[]int{4393, 9316, 11738}, "productId eq 4393 or productId eq 9316 or productId eq 11738"},
	} {
		asked, listing := ledBy(t, p, at, tt.ids)
		if q := listing.Query(); q.Get("$filter") != tt.filter || q.Get("$top") != "1" || q.Get("$count") != "true" || q.Get("$orderby") != "" {
			t.Errorf("%s: the listing asks %v", name, q)
		}
		if len(asked) != len(tt.ids) {
			t.Fatalf("%s: asked %d answers, want %d", name, len(asked), len(tt.ids))
		}
		for i, q := range asked {
			want := p.filter() + " and productId gt " + strconv.Itoa(tt.ids[i])
			if q.Get("$filter") != want || q.Get("$orderby") != "productId" || q.Get("$top") != "1" || q.Get("$count") != "true" {
				t.Errorf("%s: answer %d asks %v", name, i+1, q)
			}
		}
	}
}

// A key the guide names no product of, an answer out of the order of product
// IDs, each asked answer given once and none after it, one with no count, one
// that counts rows and gives none or a row of no product, and one that is not
// the guide's, are refused, as is a failure asking, which the lead returns as
// it is.
func TestTheLeadRefuses(t *testing.T) {
	p, err := productOf(client)
	if err != nil {
		t.Fatal(err)
	}
	at, err := url.Parse(Guide{}.Origin(client).URL)
	if err != nil {
		t.Fatal(err)
	}
	failed := errors.New("asked too often")
	answering := func(answer string) func(string) (io.Reader, error) {
		asked := false
		return func(string) (io.Reader, error) {
			if asked {
				return strings.NewReader(answerOf(0, 0)), nil
			}
			asked = true
			return strings.NewReader(answer), nil
		}
	}
	for name, tt := range map[string]struct {
		first string
		ask   func(string) (io.Reader, error)
		what  string
	}{
		"no product":      {answerOf(0, 0), answering(answerOf(0, 0)), "names no Windows product of this host's build"},
		"out of order":    {answerOf(2, 11931), answering(answerOf(1, 11929)), "named product 11929 after 11931"},
		"the same again":  {answerOf(2, 11931), answering(answerOf(1, 11931)), "named product 11931 after 11931"},
		"no count":        {`{"value":[]}`, answering(answerOf(0, 0)), "states no count of rows"},
		"no row":          {`{"@odata.count":3,"value":[]}`, answering(answerOf(0, 0)), "counts 3 rows and gives 0"},
		"no product ID":   {`{"@odata.count":1,"value":[{"id":"r1"}]}`, answering(answerOf(0, 0)), "row r1 names no product"},
		"not the guide's": {`<html>`, answering(answerOf(0, 0)), "not the guide's answer"},
		"a failed ask":    {answerOf(1, 21946), func(string) (io.Reader, error) { return nil, failed }, failed.Error()},
	} {
		if _, err := p.lead(strings.NewReader(tt.first), at, tt.ask); err == nil || !strings.Contains(err.Error(), tt.what) {
			t.Errorf("%s: gave %v, want it refused: %s", name, err, tt.what)
		}
	}
}

// What is kept is each vulnerability of the product named by a CVE or an
// advisory, with each update that fixes it; a row named by neither and a
// fixed build that is not four numbers are left out and counted in the note.
// An ordinary fix is a range below its build, and a vulnerability with none,
// its update's build left out among them, is a fix named with no version.
// One the guide names no update for is counted in the note and gives no
// record. The data is dated by the latest change.
func TestKeepsTheProductsVulnerabilities(t *testing.T) {
	fetched := pagesOf(t, 5, []row{
		testRow("a1", "CVE-2026-1001", 11,
			update("5070001", "10.0.26300.10075", "Security Update"),
			update("5070002", "10.0.26300.10070", "Security Hotpatch Update")),
		testRow("a2", "ADV260001", 18, update("5070001", "10.0.26300.10075", "Security Update")),
	}, []row{
		testRow("a3", "MS26-001", 12, update("5070001", "10.0.26300.10075", "Security Update")),
		testRow("a4", "CVE-2026-1004", 12, update("5070003", "10.0.26300.\u200b10075", "Security Update")),
		testRow("a5", "ADV260002", 12),
	})
	kept, err := keep(fetched, client)
	if err != nil {
		t.Fatal(err)
	}
	records, facts := recordsOf(t, kept, client)
	wantNote := product26300 + "; 1 left out, their identifiers neither a CVE nor an advisory; 1 fixed builds left out, not four numbers" +
		"; 1 not matched, Microsoft naming no update for them"
	if facts.Version != "10.0.26300 x64 client" || !facts.Date.Equal(time.Date(2026, 11, 18, 8, 0, 0, 0, time.UTC)) || facts.Note != wantNote {
		t.Errorf("facts %+v", facts)
	}
	if len(records) != 3 {
		t.Fatalf("records %+v", records)
	}
	adv, cve := records[0], records[1]
	below := [][]vulnrecord.Bound{{{Kind: vulnrecord.From, Version: vulnrecord.First}, {Kind: vulnrecord.Before, Version: "10.0.26300.10075"}}}
	if cve.ID != "KB5070001" || !slices.Equal(cve.Vulnerabilities, []string{"CVE-2026-1001"}) || cve.Claim != vulnrecord.Affects || cve.Rating != "Important" ||
		cve.Advisory != "https://support.microsoft.com/help/5070001" || !slices.Equal(cve.Scores, []vulnrecord.Score{{Type: "CVSS_V3", Score: vector}}) ||
		len(cve.Affected) != 1 || cve.Affected[0].Package != "Microsoft Windows 11 Pro" || !equalRanges(cve.Affected[0].Ranges, below) {
		t.Errorf("the CVE is %+v", cve)
	}
	if adv.ID != "KB5070001" || !slices.Equal(adv.Vulnerabilities, []string{"ADV260001"}) || len(adv.Affected) != 1 || !equalRanges(adv.Affected[0].Ranges, below) {
		t.Errorf("the advisory is %+v", adv)
	}
	if none := records[2]; none.ID != "KB5070003" || !slices.Equal(none.Vulnerabilities, []string{"CVE-2026-1004"}) || none.Claim != vulnrecord.FixUnversioned || len(none.Affected) != 1 ||
		!equalRanges(none.Affected[0].Ranges, [][]vulnrecord.Bound{{{Kind: vulnrecord.From, Version: vulnrecord.First}}}) {
		t.Errorf("the CVE with its build left out is %+v", none)
	}
}

// Each update that fixes a vulnerability is a record of its own, named by its
// KB: every ordinary update when there is one, and otherwise every update,
// each a fix named with no version.
func TestEachUpdateIsARecord(t *testing.T) {
	fetched := pagesOf(t, 2, []row{
		testRow("e1", "CVE-2026-1501", 11,
			update("5070001", "10.0.26300.10075", "Security Update"),
			update("5070004", "10.0.26300.10070", "Security Only"),
			update("5070002", "10.0.26300.10060", "Security Hotpatch Update")),
		testRow("e2", "CVE-2026-1502", 11,
			update("5070002", "10.0.26300.10060", "Security Hotpatch Update"),
			update("5070005", "10.0.26300.10050", "Servicing Stack Update")),
	})
	kept, err := keep(fetched, client)
	if err != nil {
		t.Fatal(err)
	}
	records, _ := recordsOf(t, kept, client)
	var got []string
	for _, r := range records {
		got = append(got, fmt.Sprintf("%s %s %d %d", r.ID, strings.Join(r.Vulnerabilities, ","), r.Claim, len(r.Affected)))
	}
	want := []string{
		fmt.Sprintf("KB5070001 CVE-2026-1501 %d 1", vulnrecord.Affects),
		fmt.Sprintf("KB5070004 CVE-2026-1501 %d 1", vulnrecord.Affects),
		fmt.Sprintf("KB5070002 CVE-2026-1502 %d 1", vulnrecord.FixUnversioned),
		fmt.Sprintf("KB5070005 CVE-2026-1502 %d 1", vulnrecord.FixUnversioned),
	}
	if !slices.Equal(got, want) {
		t.Errorf("records %q, want %q", got, want)
	}
}

// An ordinary update the guide states no build for is installed on a build
// at or above the lowest ordinary build published after it and above every
// one published by then; below it, its vulnerability is a fix named with no
// version, as is one with no such build. The update is dated by the latest of
// its vulnerabilities, every other by the day most of its own were published,
// the earlier on a tie, and a hotpatch's or a servicing stack update's build
// is not one of them.
func TestAnUpdateWithNoBuildIsBoundedByALaterBuild(t *testing.T) {
	on := func(published string, r row) row {
		r.Initial = published + "T07:00:00Z"
		return r
	}
	fetched := pagesOf(t, 11, []row{
		on("2026-06-09", testRow("f1", "CVE-2026-1601", 11, update("5070010", "10.0.26300.8000", "Security Update"))),
		on("2026-07-14", testRow("f2", "CVE-2026-1602", 11, update("5070011", "", "Security Update"))),
		on("2026-05-12", testRow("f3", "CVE-2026-1603", 11, update("5070011", "", "Security Update"))),
		on("2026-07-14", testRow("f4", "CVE-2026-1604", 11, update("5070017", "10.0.26300.8800", "Security Update"))),
		on("2026-09-08", testRow("f5", "CVE-2026-1605", 11, update("5070017", "10.0.26300.8800", "Security Update"))),
		on("2026-07-14", testRow("f6", "CVE-2026-1606", 11, update("5070015", "10.0.26300.9200", "Servicing Stack Update"))),
		on("2026-08-11", testRow("f7", "CVE-2026-1607", 11, update("5070012", "10.0.26300.7900", "Security Update"))),
		on("2026-08-11", testRow("f8", "CVE-2026-1608", 11, update("5070016", "10.0.26300.8900", "Security Hotpatch Update"))),
		on("2026-09-08", testRow("f9", "CVE-2026-1609", 11, update("5070013", "10.0.26300.9000", "Security Update"))),
		on("2026-10-13", testRow("f10", "CVE-2026-1610", 11, update("5070014", "10.0.26300.9500", "Security Update"))),
		on("2026-10-13", testRow("f11", "CVE-2026-1611", 11, update("5070018", "", "Security Update"))),
	})
	kept, err := keep(fetched, client)
	if err != nil {
		t.Fatal(err)
	}
	records, _ := recordsOf(t, kept, client)
	bounds := map[string][][]vulnrecord.Bound{}
	for _, r := range records {
		bounds[r.ID+" "+r.Vulnerabilities[0]] = r.Affected[0].Ranges
	}
	from := vulnrecord.Bound{Kind: vulnrecord.From, Version: vulnrecord.First}
	below := [][]vulnrecord.Bound{{from, {Kind: vulnrecord.Before, Version: "10.0.26300.9000"}}}
	for key, want := range map[string][][]vulnrecord.Bound{
		"KB5070011 CVE-2026-1602": below,
		"KB5070011 CVE-2026-1603": below,
		"KB5070018 CVE-2026-1611": {{from}},
	} {
		if !equalRanges(bounds[key], want) {
			t.Errorf("%s ranges %+v, want %+v", key, bounds[key], want)
		}
	}
	unversioned := func(kb string) found { return found{status: vulnmatch.StatusUnversioned, records: kb} }
	for build, want := range map[string]map[string]found{
		"10.0.26300.8999": {"CVE-2026-1602": unversioned("KB5070011"), "CVE-2026-1603": unversioned("KB5070011"), "CVE-2026-1611": unversioned("KB5070018")},
		"10.0.26300.9000": {"CVE-2026-1602": {}, "CVE-2026-1603": {}, "CVE-2026-1611": unversioned("KB5070018")},
	} {
		got := matchedAt(t, kept, build)
		for id, w := range want {
			if got[id] != w {
				t.Errorf("%s: %s is %+v, want %+v", build, id, got[id], w)
			}
		}
	}
}

// An update is dated by the day most of the vulnerabilities it fixes were
// published, so one an old vulnerability was revised to name is dated with
// the rest; a day is the date as its time is written, in its own zone; and a
// build-less update is dated by the latest day of its own vulnerabilities.
func TestUpdatesAreDatedByTheDayMostOfTheirVulnerabilitiesWerePublished(t *testing.T) {
	at := func(published string, r row) row {
		r.Initial = published
		return r
	}
	fetched := pagesOf(t, 7, []row{
		at("2026-07-14T00:00:00Z", testRow("g1", "CVE-2026-1701", 11, update("5070021", "", "Security Update"))),
		at("2026-05-12T00:00:00Z", testRow("g2", "CVE-2026-1702", 11, update("5070021", "", "Security Update"))),
		at("2026-10-13T00:00:00Z", testRow("g3", "CVE-2026-1703", 11, update("5070022", "10.0.26300.9900", "Security Update"))),
		at("2026-10-13T00:00:00Z", testRow("g4", "CVE-2026-1704", 11, update("5070022", "10.0.26300.9900", "Security Update"))),
		at("2026-06-09T00:00:00Z", testRow("g5", "CVE-2026-1705", 11, update("5070022", "10.0.26300.9900", "Security Update"))),
		at("2026-07-14T23:30:00-08:00", testRow("g6", "CVE-2026-1706", 11, update("5070023", "10.0.26300.8500", "Security Update"))),
		at("2026-09-08T00:00:00Z", testRow("g7", "CVE-2026-1707", 11, update("5070024", "10.0.26300.9000", "Security Update"))),
	})
	kept, err := keep(fetched, client)
	if err != nil {
		t.Fatal(err)
	}
	records, _ := recordsOf(t, kept, client)
	below := [][]vulnrecord.Bound{{{Kind: vulnrecord.From, Version: vulnrecord.First}, {Kind: vulnrecord.Before, Version: "10.0.26300.9000"}}}
	for _, r := range records {
		if r.ID == "KB5070021" && !equalRanges(r.Affected[0].Ranges, below) {
			t.Errorf("%s of %s ranges %+v, want %+v", r.ID, r.Vulnerabilities[0], r.Affected[0].Ranges, below)
		}
	}
	unversioned := found{status: vulnmatch.StatusUnversioned, records: "KB5070021"}
	for build, want := range map[string]found{"10.0.26300.8999": unversioned, "10.0.26300.9000": {}} {
		got := matchedAt(t, kept, build)
		for _, id := range []string{"CVE-2026-1701", "CVE-2026-1702"} {
			if got[id] != want {
				t.Errorf("%s: %s is %+v, want %+v", build, id, got[id], want)
			}
		}
	}
}

// equalRanges reports whether a and b are the same ranges.
func equalRanges(a, b [][]vulnrecord.Bound) bool {
	return slices.EqualFunc(a, b, func(x, y []vulnrecord.Bound) bool { return slices.Equal(x, y) })
}

// A fixed build the guide names by a release that shares the product's
// updates is kept on the product's own base with its update revision.
func TestKeepMovesBuildsOntoTheBase(t *testing.T) {
	host := testHost("10.0.22631.5300", "amd64", "Client", "Microsoft Windows 11 Pro")
	r := testRow("b1", "CVE-2026-1101", 11, update("5058405", "10.0.22621.5335", "Security Update"))
	r.Base, r.Product = "10.0.22631.0", "Windows 11 Version 23H2 for x64-based Systems"
	kept, err := keep(pagesOf(t, 1, []row{r}), host)
	if err != nil {
		t.Fatal(err)
	}
	records, _ := recordsOf(t, kept, host)
	if len(records) != 1 || len(records[0].Affected) != 1 || records[0].Affected[0].Ranges[0][1].Version != "10.0.22631.5335" {
		t.Errorf("records %+v", records)
	}
}

// Pages that do not state one count, hold a row twice, name a product none
// of whose rows is of the host's base and architecture, hold fewer rows than
// they count, name a vulnerability twice in conflict, leave no
// vulnerability, or hold a time that is not one or text a terminal would act
// on, are refused whole.
func TestKeepRefuses(t *testing.T) {
	one := func(id, cve string) row {
		return testRow(id, cve, 11, update("5070001", "10.0.26300.10075", "Security Update"))
	}
	otherBase := one("c3", "CVE-2026-1203")
	otherBase.ProductID, otherBase.Base = 99, "10.0.26100.0"
	otherArch := one("c4", "CVE-2026-1204")
	otherArch.ProductID, otherArch.Arch = 99, "x86"
	noBase := one("c5", "CVE-2026-1205")
	noBase.ProductID, noBase.Base, noBase.Arch = 99, "", ""
	republished := one("c8", "CVE-2026-1201")
	republished.Initial = "2026-10-15T07:00:00Z"
	badTime := one("c6", "CVE-2026-1206")
	badTime.Released = "yesterday"
	escaped := testRow("c7", "CVE-2026-1207", 11, update("5070001\x1b[2J", "10.0.26300.10075", "Security Update"))
	for name, tt := range map[string]struct {
		fetched []byte
		what    string
	}{
		"two counts":                {append(pagesOf(t, 2, []row{one("c1", "CVE-2026-1201")}), pagesOf(t, 3, []row{one("c2", "CVE-2026-1202")})...), "do not state one count"},
		"a row twice":               {pagesOf(t, 2, []row{one("c1", "CVE-2026-1201")}, []row{one("c1", "CVE-2026-1201")}), "row c1 is on two pages"},
		"a CVE in conflict":         {pagesOf(t, 2, []row{one("c1", "CVE-2026-1201")}, []row{republished}), "CVE-2026-1201 is named twice in the guide's rows with two of its publish time"},
		"a product of another base": {pagesOf(t, 2, []row{one("c1", "CVE-2026-1201"), otherBase}), "the rows name product 99, none of whose rows is of 10.0.26300.0 on x64"},
		"a product of another arch": {pagesOf(t, 2, []row{one("c1", "CVE-2026-1201"), otherArch}), "the rows name product 99, none of whose rows is of 10.0.26300.0 on x64"},
		"a product of no base":      {pagesOf(t, 2, []row{one("c1", "CVE-2026-1201"), noBase}), "the rows name product 99, none of whose rows is of 10.0.26300.0 on x64"},
		"rows short":                {pagesOf(t, 3, []row{one("c1", "CVE-2026-1201"), one("c2", "CVE-2026-1202")}), "hold 2 rows of the 3"},
		"no vulnerability":          {pagesOf(t, 1, []row{one("c1", "MS26-001")}), "no vulnerability named by a CVE or an advisory"},
		"a bad time":                {pagesOf(t, 1, []row{badTime}), `"yesterday" is not a time`},
		"an escape":                 {pagesOf(t, 1, []row{escaped}), "its KB holds a control character"},
		"not JSON":                  {[]byte(`<html>`), "is not the guide's answer"},
	} {
		if _, err := keep(tt.fetched, client); err == nil || !strings.Contains(err.Error(), tt.what) {
			t.Errorf("%s: gave %v, want it refused: %s", name, err, tt.what)
		}
	}
	linux := &osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "26.04", Architecture: "amd64"}
	if _, err := keep(pagesOf(t, 1, []row{one("c1", "CVE-2026-1201")}), linux); err == nil {
		t.Error("pages were kept for Linux")
	}
}

// Every row of a product the host's base names is kept, whatever base and
// architecture it states: none, 10.0.0, a release that shares the product's
// updates, whose build is moved onto the host's base, or the host's base on
// no architecture. A vulnerability named by two products the base names is
// kept once with the updates of both, each with its own severity where they
// rate it differently, modified when the later says, and the data names both
// products.
func TestKeepTakesEveryRowOfTheProducts(t *testing.T) {
	own := testRow("d1", "CVE-2026-1301", 11, update("5070301", "10.0.26300.10075", "Security Update"))
	noBase := testRow("d2", "CVE-2026-1302", 11, update("5070302", "", "Security Update"))
	noBase.Base, noBase.Arch = "", ""
	generic := testRow("d3", "CVE-2026-1303", 11, update("5070303", "10.0.26300.10070", "Security Update"))
	generic.Base = "10.0.0"
	shared := testRow("d4", "CVE-2026-1304", 11, update("5070304", "10.0.26200.10080", "Security Update"))
	shared.Base = "10.0.26200.0"
	noArch := testRow("d5", "CVE-2026-1305", 11, update("5070305", "10.0.26300.10085", "Security Update"))
	noArch.Arch = ""
	kept, err := keep(pagesOf(t, 5, []row{own, noBase, generic}, []row{shared, noArch}), client)
	if err != nil {
		t.Fatal(err)
	}
	records, facts := recordsOf(t, kept, client)
	want := map[string]string{"CVE-2026-1301": "10.0.26300.10075", "CVE-2026-1302": "", "CVE-2026-1303": "10.0.26300.10070", "CVE-2026-1304": "10.0.26300.10080", "CVE-2026-1305": "10.0.26300.10085"}
	got := map[string]string{}
	for _, r := range records {
		bound := ""
		if ranges := r.Affected[0].Ranges[0]; len(ranges) > 1 {
			bound = ranges[1].Version
		}
		got[r.Vulnerabilities[0]] = bound
	}
	if !maps.Equal(got, want) || facts.Note != product26300 {
		t.Errorf("kept %v noted %q, want %v", got, facts.Note, want)
	}

	const server = "Windows Server 2026 (Server Core installation)"
	other := testRow("e2", "CVE-2026-1301", 18, update("5070311", "10.0.26300.10090", "Security Update"))
	other.ProductID, other.Product, other.Severity = 12346, server, "Critical"
	kept, err = keep(pagesOf(t, 2, []row{own, other}), client)
	if err != nil {
		t.Fatal(err)
	}
	records, facts = recordsOf(t, kept, client)
	var kbs []string
	for _, r := range records {
		kbs = append(kbs, r.ID+" "+r.Rating+" "+r.Modified)
	}
	if want := []string{"KB5070301 Important 2026-11-18T08:00:00Z", "KB5070311 Critical 2026-11-18T08:00:00Z"}; !slices.Equal(kbs, want) ||
		!strings.HasPrefix(facts.Note, product26300+" and "+server+";") || !strings.Contains(facts.Note, "1 rated differently for different updates") {
		t.Errorf("a vulnerability of two products kept as %q, noted %q", kbs, facts.Note)
	}
}

// An update that states a severity of its own is given that severity as its
// rating, where every other update of the vulnerability carries the
// vulnerability's; the note counts the vulnerability, and a match lists each
// update with its own rating, the most severe the vulnerability's.
func TestAnUpdateStatesItsOwnSeverity(t *testing.T) {
	data := gzipped(t,
		`{"format":3,"release":"10.0.26300 x64 client","product":"Windows 11","records":1,"left_ids":0,"left_builds":0}`,
		`{"id":"CVE-2026-1801","published":"2026-10-14T07:00:00Z","modified":"2026-11-11T08:00:00Z","severity":"Important",`+
			`"fixes":[{"kb":"5070001","build":"10.0.26300.10075"},{"kb":"5070002","build":"10.0.26300.10080","severity":"Critical"}]}`)
	records, facts := recordsOf(t, data, client)
	var rated []string
	for _, r := range records {
		rated = append(rated, r.ID+" "+r.Rating)
	}
	if !slices.Equal(rated, []string{"KB5070001 Important", "KB5070002 Critical"}) {
		t.Errorf("records rated %q", rated)
	}
	if !strings.HasSuffix(facts.Note, "; 1 rated differently for different updates, each rating kept with its update") {
		t.Errorf("note %q", facts.Note)
	}
	host := testHost("10.0.26300.9711", "amd64", "Client", "Microsoft Windows 11 Pro")
	judged, _ := Guide{}.Systems(host)
	m, err := vulnmatch.New(softwarelist.ManagerWindows, Guide{}.Combining(), nil, judged, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (Guide{}).Records(asRead(data), host, m.Add); err != nil {
		t.Fatal(err)
	}
	v := m.Result()
	if len(v.Packages) != 1 || len(v.Packages[0].Vulnerabilities) != 1 {
		t.Fatalf("matched %+v", v.Packages)
	}
	found := v.Packages[0].Vulnerabilities[0]
	var listed []string
	for _, a := range found.Advisories {
		listed = append(listed, a.ID+" "+a.Severity.Label+" "+a.Severity.Level+" "+strings.Join(a.Fixed, ","))
	}
	if found.Severity.Label != "Critical" || !slices.Equal(listed, []string{"KB5070001 Important high 10.0.26300.10075", "KB5070002 Critical critical 10.0.26300.10080"}) {
		t.Errorf("severity %+v, advisories %q", found.Severity, listed)
	}
	var b strings.Builder
	if err := vulnmatch.WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "named by KB5070001 (Important), KB5070002 (Critical)") {
		t.Errorf("the text names the updates as:\n%s", b.String())
	}
}

// What was kept is refused when it is not gzip, was kept for another
// product, counts more or fewer vulnerabilities than follow, holds a field or
// a kind it does not write or a build off its base, or has anything after it.
func TestRecordsRefuse(t *testing.T) {
	const head = `{"format":3,"release":"10.0.26300 x64 client","product":"Windows 11","records":1,"left_ids":0,"left_builds":0}`
	const vuln = `{"id":"CVE-2026-1301","published":"2026-10-14T07:00:00Z","modified":"2026-11-11T08:00:00Z","fixes":[{"kb":"5070001","build":"10.0.26300.10075"}]}`
	if _, err := (Guide{}).Check(asRead(gzipped(t, head, vuln)), client); err != nil {
		t.Fatalf("the kept data written by hand is refused: %v", err)
	}
	server := testHost("10.0.26300.9711", "amd64", "Server", "Microsoft Windows Server")
	for name, tt := range map[string]struct {
		data []byte
		host *osfingerprint.OSInfo
		what string
	}{
		"not gzip":         {[]byte(head), client, "not the guide's data kept"},
		"another product":  {gzipped(t, head, vuln), server, "was kept for 10.0.26300 x64 client, not 10.0.26300 x64 server"},
		"none counted":     {gzipped(t, strings.Replace(head, `"records":1`, `"records":0`, 1)), client, "counts no vulnerability"},
		"fewer than count": {gzipped(t, strings.Replace(head, `"records":1`, `"records":2`, 1), vuln), client, "vulnerability 2 of 2 cannot be read"},
		"more than count":  {gzipped(t, head, vuln, vuln), client, "text follows the vulnerabilities"},
		"a field":          {gzipped(t, head, strings.Replace(vuln, `"fixes"`, `"summary":"x","fixes"`, 1)), client, "unknown field"},
		"a kind":           {gzipped(t, head, strings.Replace(vuln, `"kb":"5070001"`, `"kb":"5070001","kind":"preview"`, 1)), client, `its kind "preview" is not one kept`},
		"off the base":     {gzipped(t, head, strings.Replace(vuln, "10.0.26300.10075", "10.0.26100.10075", 1)), client, "is not on 10.0.26300.0"},
		"named twice":      {gzipped(t, strings.Replace(head, `"records":1`, `"records":2`, 1), vuln, vuln), client, "is named twice"},
		"a severity escaping": {gzipped(t, head, strings.Replace(vuln, `"kb":"5070001"`, `"kb":"5070001","severity":"Critical\u001b[2J"`, 1)), client,
			"its severity holds a control character"},
		"its own severity twice": {gzipped(t, head, strings.Replace(strings.Replace(vuln, `"kb":"5070001"`, `"kb":"5070001","severity":"Important"`, 1), `"fixes"`, `"severity":"Important","fixes"`, 1)), client,
			"its update 5070001 states the vulnerability's own severity as its own"},
	} {
		if _, err := (Guide{}).Check(asRead(tt.data), tt.host); err == nil || !strings.Contains(err.Error(), tt.what) {
			t.Errorf("%s: gave %v, want it refused: %s", name, err, tt.what)
		}
	}
}

// Matched, the host's build is judged against each ordinary fix in the order
// of its numbers, not of its text: a build that reaches any ordinary fix has
// the vulnerability fixed, a hotpatch's build and a servicing stack update's
// are not compared, and a vulnerability with no ordinary fix is a fix named
// with no version, whatever the build.
func TestTheHostsBuildIsMatched(t *testing.T) {
	fetched := pagesOf(t, 4, []row{
		testRow("d1", "CVE-2026-1401", 11, update("5070001", "10.0.26300.10075", "Security Update")),
		testRow("d2", "CVE-2026-1402", 11, update("5070001", "10.0.26300.10075", "Security Update"), update("5070004", "10.0.26300.10070", "Security Update")),
		testRow("d3", "CVE-2026-1403", 11, update("5070005", "10.0.26300.10070", "ServicingStackUpdate"), update("5070001", "10.0.26300.10075", "Security Update")),
		testRow("d4", "CVE-2026-1404", 11, update("5070002", "10.0.26300.10070", "SecurityHotpatchUpdate")),
	})
	kept, err := keep(fetched, client)
	if err != nil {
		t.Fatal(err)
	}
	fixAt := func(build string, records ...string) found {
		return found{vulnmatch.StatusFixAvailable, build, strings.Join(records, ",")}
	}
	unversioned := found{status: vulnmatch.StatusUnversioned, records: "KB5070002"}
	for build, want := range map[string]map[string]found{
		"10.0.26300.9711": {"CVE-2026-1401": fixAt("10.0.26300.10075", "KB5070001"), "CVE-2026-1402": fixAt("10.0.26300.10070", "KB5070001", "KB5070004"),
			"CVE-2026-1403": fixAt("10.0.26300.10075", "KB5070001"), "CVE-2026-1404": unversioned},
		"10.0.26300.10070": {"CVE-2026-1401": fixAt("10.0.26300.10075", "KB5070001"), "CVE-2026-1403": fixAt("10.0.26300.10075", "KB5070001"), "CVE-2026-1404": unversioned},
		"10.0.26300.10075": {"CVE-2026-1404": unversioned},
	} {
		got := matchedAt(t, kept, build)
		if len(got) != len(want) {
			t.Errorf("%s: found %v, want %v", build, got, want)
		}
		for id, w := range want {
			if got[id] != w {
				t.Errorf("%s: %s is %+v, want %+v", build, id, got[id], w)
			}
		}
	}
}

// found is a vulnerability a match found: its status, the build that fixes
// it, and the records that name it.
type found struct{ status, fixed, records string }

// matchedAt is what a match of the Windows host at build finds of kept, by
// vulnerability.
func matchedAt(t *testing.T, kept []byte, build string) map[string]found {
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
	got := map[string]found{}
	for _, p := range m.Result().Packages {
		if !p.System || p.Package != "Microsoft Windows 11 Pro" || p.Installed != build {
			t.Errorf("%s: matched %+v", build, p)
		}
		for _, v := range p.Vulnerabilities {
			got[v.ID] = found{v.Status, v.Fixed, strings.Join(v.Records, ",")}
		}
	}
	return got
}

// The data's newest publication is the latest time a vulnerability was first
// released, whichever was changed last, apart from the data's date, its
// newest change.
func TestNewestPublished(t *testing.T) {
	first := testRow("a1", "CVE-2026-1001", 20, update("5070001", "10.0.26300.10075", "Security Update"))
	first.Initial = "2026-09-01T07:00:00Z"
	second := testRow("a2", "CVE-2026-1002", 12, update("5070001", "10.0.26300.10075", "Security Update"))
	kept, err := keep(pagesOf(t, 2, []row{first, second}), client)
	if err != nil {
		t.Fatal(err)
	}
	_, facts := recordsOf(t, kept, client)
	if !facts.Date.Equal(time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)) || !facts.NewestPublished.Equal(time.Date(2026, 10, 14, 7, 0, 0, 0, time.UTC)) {
		t.Errorf("dated %v, newest published %v", facts.Date, facts.NewestPublished)
	}
}

// A vulnerability first released by the last day of the release's security
// support is fixed by the release's own updates; after it, by Extended
// Security Updates to that phase's end, carried by the host's own updates
// when its license is for the year it was released in and a subscription
// otherwise; and after both, or after a security support no extended phase
// follows, by a fix not released for the host's edition, published for the
// guide's product. Each kind of fix, held back or not, is judged alike, and a
// host whose support is not stated is not judged and is noted so. A check of
// the data gives no records, so its note says nothing of fixes.

// judgedAs is what judging a fix sets of the package it affects.
type judgedAs struct {
	Ecosystem string
	ByProduct bool
	Terms     vulnrecord.Terms
	Needs     string
}

func TestFixesAreJudgedByTheEndOfServicing(t *testing.T) {
	const (
		win10   = "Windows 10 Version 22H2 for x64-based Systems"
		ended10 = "; fixes released after its Security Support ended on 2025-10-14 need Extended Security Updates, to 2028-10-10; those after are not released for this edition"
	)
	vuln := func(id, published string, fixes string) string {
		return `{"id":"` + id + `","published":"` + published + `T07:00:00Z","modified":"2028-12-12T08:00:00Z","severity":"Important","fixes":[` + fixes + `]}`
	}
	data10 := gzipped(t,
		`{"format":3,"release":"10.0.19045 x64 client","product":"`+win10+`","records":7,"left_ids":0,"left_builds":0}`,
		vuln("CVE-2025-0001", "2025-09-09", `{"kb":"5060001","build":"10.0.19045.6300"}`),
		vuln("CVE-2025-0002", "2025-10-14", `{"kb":"5060002","build":"10.0.19045.6456"}`),
		vuln("CVE-2025-0003", "2025-11-11", `{"kb":"5060003","build":"10.0.19045.6575"}`),
		vuln("CVE-2025-0006", "2025-11-11", `{"kb":"5060006","kind":"hotpatch"}`),
		vuln("CVE-2026-0004", "2026-11-10", `{"kb":"5060004","build":"10.0.19045.7000"}`),
		vuln("CVE-2026-0007", "2026-11-10", `{"kb":"5060007"}`),
		vuln("CVE-2028-0005", "2028-11-14", `{"kb":"5060005","build":"10.0.19045.9000"}`))
	data11 := gzipped(t,
		`{"format":3,"release":"10.0.26300 x64 client","product":"`+product26300+`","records":2,"left_ids":0,"left_builds":0}`,
		vuln("CVE-2026-0011", "2026-10-13", `{"kb":"5070011","build":"10.0.26300.9000"}`),
		vuln("CVE-2026-0012", "2026-11-10", `{"kb":"5070012","build":"10.0.26300.9500"}`))
	support := func(phases ...osfingerprint.Phase) *osfingerprint.Support {
		return &osfingerprint.Support{Phases: phases}
	}
	security := func(ends string) osfingerprint.Phase {
		return osfingerprint.Phase{Name: "Security Support", Of: osfingerprint.PhaseSecurity, Ends: ends, Ended: true}
	}
	extended := osfingerprint.Phase{Name: "Extended Security Updates", Of: osfingerprint.PhaseExtended, Ends: "2028-10-10"}
	host := func(build, platform string, s *osfingerprint.Support, esu *osfingerprint.ESULicense) *osfingerprint.OSInfo {
		h := testHost(build, "amd64", "Client", platform)
		h.Support, h.ESU = s, esu
		return h
	}
	own := func(release string) judgedAs { return judgedAs{Ecosystem: release} }
	esu := func(terms vulnrecord.Terms) judgedAs {
		return judgedAs{Ecosystem: "Extended Security Updates", ByProduct: true, Terms: terms,
			Needs: "valid license for the Extended Security Updates is required"}
	}
	notReleased := func(product string) judgedAs {
		return judgedAs{Ecosystem: product, ByProduct: true, Terms: vulnrecord.NotReleased}
	}
	release10 := "10.0.19045 x64 client"
	for name, tt := range map[string]struct {
		data []byte
		host *osfingerprint.OSInfo
		want map[string]judgedAs
		note string
	}{
		"Windows 10 22H2 with no license": {data10, host("10.0.19045.6000", "Microsoft Windows 10 Pro", support(security("2025-10-14"), extended), &osfingerprint.ESULicense{}),
			map[string]judgedAs{"KB5060001": own(release10), "KB5060002": own(release10), "KB5060003": esu(vulnrecord.Subscription),
				"KB5060006": esu(vulnrecord.Subscription), "KB5060004": esu(vulnrecord.Subscription), "KB5060007": esu(vulnrecord.Subscription),
				"KB5060005": notReleased(win10)},
			win10 + ended10},
		"Windows 10 22H2 licensed for year 1": {data10, host("10.0.19045.6000", "Microsoft Windows 10 Pro", support(security("2025-10-14"), extended), &osfingerprint.ESULicense{Licensed: []int{1}}),
			map[string]judgedAs{"KB5060001": own(release10), "KB5060002": own(release10), "KB5060003": esu(vulnrecord.Carried),
				"KB5060006": esu(vulnrecord.Carried), "KB5060004": esu(vulnrecord.Subscription), "KB5060007": esu(vulnrecord.Subscription),
				"KB5060005": notReleased(win10)},
			win10 + ended10},
		"Windows 11 Home past its end": {data11, host("10.0.26300.8000", "Microsoft Windows 11 Home", support(security("2026-10-13")), nil),
			map[string]judgedAs{"KB5070011": own("10.0.26300 x64 client"), "KB5070012": notReleased(product26300)},
			product26300 + "; fixes released after its Security Support ended on 2026-10-13 are not released for this edition, which has no Extended Security Updates"},
		"Windows 10 22H2 whose support is not stated": {data10, host("10.0.19045.6000", "Microsoft Windows 10 Pro", &osfingerprint.Support{NotStated: "not held"}, &osfingerprint.ESULicense{}),
			map[string]judgedAs{"KB5060001": own(release10), "KB5060002": own(release10), "KB5060003": own(release10),
				"KB5060006": own(release10), "KB5060004": own(release10), "KB5060007": own(release10), "KB5060005": own(release10)},
			win10 + "; fixes not judged against the end of its servicing, the support of its release is not stated: not held"},
	} {
		records, facts := recordsOf(t, tt.data, tt.host)
		got := map[string]judgedAs{}
		for _, r := range records {
			a := r.Affected[0]
			got[r.ID] = judgedAs{Ecosystem: a.Ecosystem, ByProduct: a.ByProduct, Terms: a.Terms, Needs: a.Needs}
		}
		if !maps.Equal(got, tt.want) {
			t.Errorf("%s: judged %+v, want %+v", name, got, tt.want)
		}
		if facts.Note != tt.note {
			t.Errorf("%s: noted %q, want %q", name, facts.Note, tt.note)
		}
		if checked, err := (Guide{}).Check(asRead(tt.data), tt.host); err != nil || strings.Contains(checked.Note, "fixes") {
			t.Errorf("%s: a check, which gives no records, noted %q, %v", name, checked.Note, err)
		}
	}
}

// A match states each judged fix by its status: the release's own and a
// licensed year's fix available, an unlicensed year's needing a
// subscription, and one after Extended Security Updates not released for the
// host's edition.
func TestJudgedFixesAreMatchedByTheirStatus(t *testing.T) {
	data := gzipped(t,
		`{"format":3,"release":"10.0.19045 x64 client","product":"Windows 10 Version 22H2 for x64-based Systems","records":4,"left_ids":0,"left_builds":0}`,
		`{"id":"CVE-2025-0001","published":"2025-09-09T07:00:00Z","modified":"2028-12-12T08:00:00Z","fixes":[{"kb":"5060001","build":"10.0.19045.6300"}]}`,
		`{"id":"CVE-2025-0003","published":"2025-11-11T07:00:00Z","modified":"2028-12-12T08:00:00Z","fixes":[{"kb":"5060003","build":"10.0.19045.6575"}]}`,
		`{"id":"CVE-2026-0004","published":"2026-11-10T07:00:00Z","modified":"2028-12-12T08:00:00Z","fixes":[{"kb":"5060004","build":"10.0.19045.7000"}]}`,
		`{"id":"CVE-2028-0005","published":"2028-11-14T07:00:00Z","modified":"2028-12-12T08:00:00Z","fixes":[{"kb":"5060005","build":"10.0.19045.9000"}]}`)
	host := testHost("10.0.19045.6000", "amd64", "Client", "Microsoft Windows 10 Pro")
	host.Support = &osfingerprint.Support{Phases: []osfingerprint.Phase{
		{Name: "Security Support", Of: osfingerprint.PhaseSecurity, Ends: "2025-10-14", Ended: true},
		{Name: "Extended Security Updates", Of: osfingerprint.PhaseExtended, Ends: "2028-10-10"}}}
	host.ESU = &osfingerprint.ESULicense{Licensed: []int{1}}
	judged, _ := Guide{}.Systems(host)
	m, err := vulnmatch.New(softwarelist.ManagerWindows, Guide{}.Combining(), nil, judged, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (Guide{}).Records(asRead(data), host, m.Add); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, p := range m.Result().Packages {
		for _, v := range p.Vulnerabilities {
			got[v.ID] = v.Status
		}
	}
	want := map[string]string{"CVE-2025-0001": vulnmatch.StatusFixAvailable, "CVE-2025-0003": vulnmatch.StatusFixAvailable,
		"CVE-2026-0004": vulnmatch.StatusFixSubscription, "CVE-2028-0005": vulnmatch.StatusFixNotReleased}
	if !maps.Equal(got, want) {
		t.Errorf("matched %v, want %v", got, want)
	}
}

// rowsAt is an address the guide's rows are listed at.
func rowsAt(t *testing.T) *url.URL {
	t.Helper()
	at, err := url.Parse("https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=productId+eq+12345&%24top=1&%24count=true")
	if err != nil {
		t.Fatal(err)
	}
	return at
}

// The guide's pages, and WSL's, name further pages, four at most for each
// page of rows. Rows that name no vulnerability ask for nothing, and a page
// that is not the guide's is refused.
func TestTitlesAreAskedOfTheRows(t *testing.T) {
	for name, pages := range map[string]*dataset.Pages{"the guide": Guide{}.Origin(client).Pages, "WSL": WSL{}.Origin(wslHostAt("3.0.5.0", "")).Pages} {
		if pages.Then == nil || pages.Then.PerPage != 4 || pages.Then.List == nil {
			t.Fatalf("%s names further pages as %+v", name, pages.Then)
		}
	}
	at := rowsAt(t)
	if pages, err := listTitles(bytes.NewReader(pagesOf(t, 1, []row{testRow("c1", "Not-a-CVE", 11)})), nil, at); err != nil || len(pages.Pages) != 0 {
		t.Errorf("rows that name no vulnerability ask for %q, %v", pages.Pages, err)
	}
	if _, err := listTitles(strings.NewReader("<html>"), nil, at); err == nil || !strings.Contains(err.Error(), "a page is not the guide's answer") {
		t.Errorf("a page that is not the guide's gave %v", err)
	}
}

// The further pages are the guide's rows of the vulnerabilities the rows
// fetched name, by identifier, each once, 300 a request and in order, at the
// address beside the rows' own. An identifier that is neither a CVE nor an
// advisory is never written into an address.
func TestTheRowsNameThePagesOfTheirTitles(t *testing.T) {
	at := rowsAt(t)
	var first, second []row
	var want []string
	for i := range 301 {
		id := fmt.Sprintf("CVE-2026-%04d", 9000-i)
		want = append(want, id)
		first = append(first, testRow(strconv.Itoa(i), id, 11))
	}
	slices.Sort(want)
	want = append([]string{"ADV260002"}, want...)
	second = append(second, testRow("b1", "ADV260002", 11), testRow("b2", "CVE-2026-9000", 11), testRow("b3", "CVE-2026-1') or (1 eq 1", 11), testRow("b4", "", 11))
	further, err := listTitles(bytes.NewReader(pagesOf(t, 305, first, second)), nil, at)
	pages := further.Pages
	if err != nil || len(pages) != 2 {
		t.Fatalf("the pages are %q, %v", pages, err)
	}
	var asked []string
	for i, p := range pages {
		u, err := url.Parse(p)
		if err != nil || u.Scheme != "https" || u.Host != at.Host || u.Path != "/sug/v2.0/en-US/vulnerability" {
			t.Fatalf("page %q, %v", p, err)
		}
		q := u.Query()
		filter := q.Get("$filter")
		if len(q) != 3 || q.Get("$top") != "1000" || q.Get("$count") != "true" || !strings.HasPrefix(filter, "cveNumber in ('") || !strings.HasSuffix(filter, "')") {
			t.Fatalf("page %d asks %s", i, u.RawQuery)
		}
		ids := strings.Split(strings.TrimSuffix(strings.TrimPrefix(filter, "cveNumber in ('"), "')"), "','")
		if want := []int{300, 2}[i]; len(ids) != want {
			t.Errorf("page %d names %d vulnerabilities, want %d", i, len(ids), want)
		}
		asked = append(asked, ids...)
	}
	if !slices.Equal(asked, want) {
		t.Errorf("the pages ask for %q, want %q", asked, want)
	}
}

// A vulnerability is described by the title the guide gives it, folded, read
// at its own page in the guide, an advisory at an advisory's, and each of
// its updates' records carries it. A title too long is cut at a word, the
// first of two is kept, one for a vulnerability the rows do not name is
// passed over, and a vulnerability with no title is kept without one and not
// counted. A title that holds a character a terminal would act on is not
// kept, and the note counts it. A match shows the title once, however many
// updates fix its vulnerability.
func TestVulnerabilitiesAreDescribedByTheirTitles(t *testing.T) {
	rows := []row{
		testRow("a1", "CVE-2026-1001", 11, update("5070001", "10.0.26300.10075", "Security Update"), update("5070002", "10.0.26300.10080", "Security Update")),
		testRow("a2", "ADV260002", 11, update("5070001", "10.0.26300.10075", "Security Update")),
		testRow("a3", "CVE-2026-1003", 11, update("5070001", "10.0.26300.10075", "Security Update")),
		testRow("a4", "CVE-2026-1004", 11, update("5070001", "10.0.26300.10075", "Security Update")),
		testRow("a5", "CVE-2026-1005", 11, update("5070001", "10.0.26300.10075", "Security Update")),
	}
	const word = "title "
	kept, err := keepTitled(t, client, pagesOf(t, len(rows), rows),
		titlesOf(t, titled{CVE: "CVE-2026-1001", Title: "  Windows Kernel  Elevation of\nPrivilege Vulnerability "}, titled{CVE: "ADV260002", Title: "Latest Servicing Stack Updates"}),
		titlesOf(t, titled{CVE: "CVE-2026-1001", Title: "A second title"}, titled{CVE: "CVE-2026-1003", Title: "Windows\u009b2J"}, titled{CVE: "CVE-2026-1004", Title: strings.Repeat(word, dataset.MaxProse/len(word)+2)},
			titled{CVE: "CVE-2026-1005", Title: ""}, titled{CVE: "CVE-2026-9999", Title: "Another product's"}))
	if err != nil {
		t.Fatal(err)
	}
	records, facts := recordsOf(t, kept, client)
	got := map[string]vulnrecord.Text{}
	for _, r := range records {
		id := r.Vulnerabilities[0] + " " + r.ID
		got[id] = r.Description
		if r.Advisory == r.Description.Address {
			t.Errorf("%s is described at its update's article, %q", id, r.Advisory)
		}
	}
	const guidePages = "https://msrc.microsoft.com/update-guide/"
	kernel := vulnrecord.Text{Text: "Windows Kernel Elevation of\nPrivilege Vulnerability", Address: guidePages + "vulnerability/CVE-2026-1001"}
	want := map[string]vulnrecord.Text{
		"CVE-2026-1001 KB5070001": kernel,
		"CVE-2026-1001 KB5070002": kernel,
		"ADV260002 KB5070001":     {Text: "Latest Servicing Stack Updates", Address: guidePages + "advisory/ADV260002"},
		"CVE-2026-1003 KB5070001": {},
		"CVE-2026-1004 KB5070001": {Text: strings.TrimSuffix(strings.Repeat(word, (dataset.MaxProse+1)/len(word)), " "), Cut: true, Address: guidePages + "vulnerability/CVE-2026-1004"},
		"CVE-2026-1005 KB5070001": {},
	}
	if !maps.Equal(got, want) {
		t.Errorf("the descriptions are %+v, want %+v", got, want)
	}
	if !strings.HasSuffix(facts.Note, "; "+dataset.Undescribed(1).Note()) {
		t.Errorf("the note is %q", facts.Note)
	}
	var text strings.Builder
	if err := vulnmatch.WriteText(&text, matchedWindows(t, kept, "10.0.26300.9711")); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(text.String(), "\n      Windows Kernel Elevation of\n        Privilege Vulnerability\n"); n != 1 {
		t.Errorf("a match shows the title of a vulnerability two updates fix %d times:\n%s", n, text.String())
	}
	plain, err := keepTitled(t, client, pagesOf(t, 1, rows[:1]))
	if err != nil {
		t.Fatal(err)
	}
	if records, facts := recordsOf(t, plain, client); records[0].Description != (vulnrecord.Text{}) || strings.Contains(facts.Note, "description") {
		t.Errorf("rows fetched with no titles are described %+v and noted %q", records[0].Description, facts.Note)
	}
}

// Pages of titles are refused when one is not the guide's answer, states no
// count, or holds fewer vulnerabilities than it counts, and when a page of
// rows follows them.
func TestKeepRefusesPagesOfTitles(t *testing.T) {
	rows := pagesOf(t, 1, []row{testRow("a1", "CVE-2026-1001", 11, update("5070001", "10.0.26300.10075", "Security Update"))})
	for name, tt := range map[string]struct{ page, says string }{
		"not the guide's answer": {"<html>", "a page of titles is not the guide's answer"},
		"no count":               {`{"value":[]}`, "a page of titles holds 0 vulnerabilities, not each one the guide counts for it"},
		"fewer than counted":     {`{"@odata.count":2,"value":[{"cveNumber":"CVE-2026-1001","cveTitle":"A title"}]}`, "a page of titles holds 1 vulnerabilities"},
	} {
		if _, err := keepTitled(t, client, rows, tt.page); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: kept, %v; want a refusal saying %q", name, err, tt.says)
		}
	}
	from := Guide{}.Origin(client).Places()[0]
	var b datasettest.Buffer
	for _, part := range [][2]string{{from.URL, string(rows)}, {titlesAt, titlesOf(t)}, {from.URL, string(rows)}} {
		if err := datasettest.Write(&b, part[0], part[1]); err != nil {
			t.Fatal(err)
		}
	}
	var kept bytes.Buffer
	err := Guide{}.Keep(dataset.Fetched{Data: bytes.NewReader(b.Bytes()), Size: int64(b.Len()), From: from, Parts: b.Parts()}, client, &kept)
	parts := b.Parts()
	parts[0].URL = "https://api.msrc.example/%zz"
	unread := Guide{}.Keep(dataset.Fetched{Data: bytes.NewReader(b.Bytes()), Size: int64(b.Len()), From: from, Parts: parts}, client, &kept)
	if unread == nil || !strings.Contains(unread.Error(), "a page of the guide was fetched from an address that cannot be read") {
		t.Errorf("a page whose address cannot be read: kept, %v; want it refused as that", unread)
	}
	if err == nil || !strings.Contains(err.Error(), "a page of the guide's rows follows the pages of their titles") {
		t.Errorf("rows after titles gave %v", err)
	}
}

// What was kept is refused when it is of another form, as data kept before
// titles were, or when a description of it is not as Keep keeps one: read at
// a page that is not its vulnerability's, read nowhere, holding a character
// a terminal would act on, or cut and holding nothing.
func TestRecordsRefuseDescriptions(t *testing.T) {
	const head = `{"format":3,"release":"10.0.26300 x64 client","product":"Windows 11","records":1,"left_ids":0,"left_builds":0}`
	vuln := func(description string) string {
		return `{"id":"CVE-2026-1301","published":"2026-10-14T07:00:00Z","modified":"2026-11-11T08:00:00Z","description":` + description + `,"fixes":[{"kb":"5070001","build":"10.0.26300.10075"}]}`
	}
	const page = "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1301"
	if _, err := (Guide{}).Check(asRead(gzipped(t, head, vuln(`{"text":"A title","address":"`+page+`"}`))), client); err != nil {
		t.Fatalf("a description as Keep keeps one is refused: %v", err)
	}
	for name, tt := range map[string]struct{ head, description, says string }{
		"no format":             {strings.Replace(head, `"format":3,`, "", 1), `{"text":"A title","address":"` + page + `"}`, "kept guide data of format 0, where this version of owatch reads 3"},
		"a later format":        {strings.Replace(head, `"format":3`, `"format":4`, 1), `{"text":"A title","address":"` + page + `"}`, "kept guide data of format 4"},
		"undescribed below 0":   {strings.Replace(head, `"left_builds":0`, `"left_builds":0,"undescribed":-1`, 1), `{"text":"A title","address":"` + page + `"}`, "states a count that cannot be"},
		"another's page":        {head, `{"text":"A title","address":"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1302"}`, "which is not its page"},
		"an advisory's page":    {head, `{"text":"A title","address":"https://msrc.microsoft.com/update-guide/advisory/CVE-2026-1301"}`, "which is not its page"},
		"NVD's page":            {head, `{"text":"A title","address":"https://nvd.nist.gov/vuln/detail/CVE-2026-1301"}`, "which is not its page"},
		"no page":               {head, `{"text":"A title"}`, "which is not its page"},
		"a page with no text":   {head, `{"text":"","address":"` + page + `"}`, "holds no text and is said to be read at"},
		"a control character":   {head, `{"text":"A\u001b[2J title","address":"` + page + `"}`, "its description holds a control character"},
		"cut, with no text":     {head, `{"text":"","cut":true}`, "is said to be cut and holds no text"},
		"a field not written":   {head, `{"text":"A title","address":"` + page + `","source":"x"}`, "unknown field"},
		"text longer than kept": {head, `{"text":"` + strings.Repeat("a", dataset.MaxProse+1) + `","address":"` + page + `"}`, "its description is longer than"},
	} {
		if _, err := (Guide{}).Check(asRead(gzipped(t, tt.head, vuln(tt.description))), client); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: gave %v, want it refused: %s", name, err, tt.says)
		}
	}
}

// The guide's vector of a vulnerability is given as a score of the version
// it opens as, and one that opens as no version is given as none.
func TestGuideVectorIsOfItsVersion(t *testing.T) {
	for stated, want := range map[string][]vulnrecord.Score{
		vector:  {{Type: vulnrecord.ScoreCVSS3, Score: vector}},
		vector4: {{Type: vulnrecord.ScoreCVSS4, Score: vector4}},
		vector2: nil,
	} {
		r := testRow("a1", "CVE-2026-1001", 11, update("5070001", "10.0.26300.10075", "Security Update"))
		r.Vector = stated
		kept, err := keep(pagesOf(t, 1, []row{r}), client)
		if err != nil {
			t.Fatal(err)
		}
		if records, _ := recordsOf(t, kept, client); len(records) != 1 || !slices.Equal(records[0].Scores, want) {
			t.Errorf("%s: records %+v, want the scores %+v", stated, records, want)
		}

		w := wslRow("00000000-0000-0000-0000-000000000001", "CVE-2026-0001", fixedAt("2.7.10"))
		w.Vector = stated
		keptWSL, err := keepWSL(pagesOf(t, 1, []row{w}), wslHostAt("2.0.0", ""))
		if err != nil {
			t.Fatal(err)
		}
		given := 0
		if _, err := (WSL{}).Records(asRead(keptWSL), wslHostAt("2.0.0", ""), func(r vulnrecord.Record) error {
			if given++; !slices.Equal(r.Scores, want) {
				t.Errorf("%s: the WSL record's scores are %+v, want %+v", stated, r.Scores, want)
			}
			return nil
		}); err != nil || given == 0 {
			t.Errorf("%s: %d WSL records, %v", stated, given, err)
		}
	}
}

// A kept vulnerability with more than one fault is refused for the same one
// on every run: its severity, then its impact, then its vector.
func TestAKeptVulnerabilityOfTwoFaultsIsRefusedForTheFirst(t *testing.T) {
	for range 100 {
		k := kept{ID: "CVE-2026-0001", Published: "2026-11-27T00:00:00Z", Modified: "2026-11-27T00:00:00Z", Severity: "a\tb", Impact: "c\td", Vector: "e\tf"}
		if _, _, err := k.valid(); err == nil || !strings.Contains(err.Error(), "its severity") {
			t.Fatalf("gave %v, want it refused for its severity", err)
		}
	}
}
