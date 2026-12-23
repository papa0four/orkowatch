// internal/dataset/apple/macos_test.go

package apple

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// The pages below are written for the tests in the forms Apple's releases
// page, its advisories as CSAF and as pages, and NVD's CVE API answered on
// 2026-12-06; none is a copy of their data.

// macAt is a macOS host at version.
func macAt(version string) *osfingerprint.OSInfo {
	return &osfingerprint.OSInfo{OS: osfingerprint.OSDarwin, Platform: "darwin", PlatformVersion: version}
}

// releasesRow is a row of the releases page: a name linked to address, or
// not linked where address is empty, what it is available for, and a date.
func releasesRow(name, address, availableFor string) string {
	cell := `<p class="gb-paragraph">` + name + `</p><div class="note gb-note"><p class="gb-paragraph">This update has no published CVE entries.</p></div>`
	if address != "" {
		cell = `<p class="gb-paragraph"><a href="` + address + `" class="gb-anchor">` + name + `</a></p>`
	}
	return `<tr><td class="gb-table-cell" colspan="1" rowspan="1">` + cell + `</td><td class="gb-table-cell"><p class="gb-paragraph">` + availableFor +
		`</p></td><td class="gb-table-cell"><p class="gb-paragraph">09 Nov 2026</p></td></tr>`
}

// releases is a releases page of rows, with its header row.
func releases(rows ...string) string {
	return "\uFEFF\n<!DOCTYPE html>\n<table><tbody><tr><th>Name and information link</th><th>Available for</th><th>Release date</th></tr>" +
		strings.Join(rows, "") + "</tbody></table></html>"
}

// csafOf is advisory number as CSAF: of the release name, fixing each of
// cves, each with the notes Apple writes of one, its impact naming it and
// the version, and naming beside them a vulnerability fixed in another
// product and one named by no CVE.
func csafOf(t *testing.T, name, version string, cves ...string) string {
	t.Helper()
	product := "APPLE-macos-" + strings.ReplaceAll(version, ".", "_")
	type note struct {
		Category string `json:"category"`
		Text     string `json:"text"`
		Title    string `json:"title"`
	}
	type vuln struct {
		CVE    string `json:"cve,omitempty"`
		Notes  []note `json:"notes"`
		Status struct {
			Fixed []string `json:"fixed"`
		} `json:"product_status"`
	}
	vulns := []vuln{}
	for _, cve := range append(cves, "CVE-2026-9001", "") {
		v := vuln{CVE: cve, Notes: []note{{"summary", "Impact of " + cve + " in " + version, "Impact"},
			{"details", "A logic issue was addressed with improved checks.", "Description"}, {"general", name, "Available for"}}}
		v.Status.Fixed = []string{product}
		switch cve {
		case "CVE-2026-9001":
			v.Status.Fixed = []string{"APPLE-ios-1"}
		case "":
			v.CVE = "GHSA-0000-0000-0000"
		}
		vulns = append(vulns, v)
	}
	doc := map[string]any{
		"document": map[string]any{"category": "csaf_security_advisory", "title": titlePrefix + name + " " + version,
			"tracking": map[string]any{"initial_release_date": "2026-11-09T00:00:00Z", "current_release_date": "2026-11-20T18:11:32Z"}},
		"product_tree": map[string]any{"branches": []any{map[string]any{"category": "vendor", "name": "Apple", "branches": []any{
			map[string]any{"category": "product_name", "name": name, "branches": []any{
				map[string]any{"category": "product_version", "name": version, "product": map[string]any{"name": name + " " + version, "product_id": product}}}}}}}},
		"vulnerabilities": vulns,
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// pageOf is an advisory's page as Apple serves one: titled for the release
// name, with a heading about Apple's updates and one naming the release
// above the day it was released, released on released and revised on revised
// where it is stated, fixing each of cves under a component of its own,
// headed in each of the two ways Apple heads one, with an impact that names
// the CVE and holds an entity and a run of spaces, after a mention of
// CVE-2026-9002 that opens no paragraph.
func pageOf(name, released, revised string, cves ...string) string {
	var b strings.Builder
	b.WriteString("\uFEFF\n<!DOCTYPE html>\n<html><head></head><body><h1 class=\"gb-header\">" + titlePrefix + name + "</h1>")
	b.WriteString(`<h2 class="gb-header">About Apple security updates</h2><h2 class="gb-header">` + name + "</h2>\n")
	b.WriteString(`<div class="note gb-note"><p class="gb-paragraph">Released ` + released + `</p></div><p class="gb-paragraph">See CVE-2026-9002 elsewhere.</p>`)
	for i, cve := range cves {
		heading := `<h3 class="gb-header">Component %d</h3>`
		if i%2 == 1 {
			heading = `<p class="gb-paragraph"><b>Component %d</b></p>`
		}
		fmt.Fprintf(&b, heading+pageFix, i, cve, cve)
	}
	if revised != "" {
		b.WriteString("<time\n dateTime=" + revised + "itemprop='datePublished'>" + revised + "</time>")
	}
	b.WriteString("</body></html>")
	return b.String()
}

// pageFix is a fix as a page states one, after its component's heading: what
// it is available for, its impact, its description, and its CVE.
const pageFix = `<p class="gb-paragraph">Available for: macOS</p>
<p class="gb-paragraph">Impact: A process may be able to read  %s&rsquo;s memory</p>
<p class="gb-paragraph">Description: A test.</p><p class="gb-paragraph">%s: A Researcher</p>`

// part is a part of a fetch: where it came from, and what it holds.
type part struct{ address, body string }

// fetchedFrom is parts fetched from place, one after another.
func fetchedFrom(place string, parts ...part) dataset.Fetched {
	var data bytes.Buffer
	var at []dataset.Part
	for _, p := range parts {
		at = append(at, dataset.Part{URL: p.address, Offset: int64(data.Len()), Size: int64(len(p.body))})
		data.WriteString(p.body)
	}
	return dataset.Fetched{Data: bytes.NewReader(data.Bytes()), Size: int64(data.Len()), From: dataset.Place{URL: place}, Parts: at}
}

// advisories are four advisories of three major releases, the second of them
// read as its page: CVE-2026-0001 fixed in 15.7.4, 15.8.3, and 26.7.3;
// CVE-2026-0002 in 15.8.3; CVE-2026-0003 in 15.7.4; CVE-2026-0004 in 26.7.3;
// and CVE-2026-0005 in 27.
func advisories(t *testing.T) dataset.Fetched {
	return fetchedFrom(releasesPage,
		part{csafPrefix + "149720.json", csafOf(t, "macOS Sequoia", "15.8.3", "CVE-2026-0001", "CVE-2026-0002")},
		part{advisoryPrefix + "126349", pageOf("macOS Sequoia 15.7.4", "February 11, 2026", "September 01, 2026", "CVE-2026-0001", "CVE-2026-0003", "CVE-2026-0003")},
		part{csafPrefix + "149719.json", csafOf(t, "macOS Tahoe", "26.7.3", "CVE-2026-0001", "CVE-2026-0004")},
		part{csafPrefix + "149035.json", csafOf(t, "macOS Golden Gate", "27", "CVE-2026-0005")})
}

// keep is what Keep keeps of fetched for host.
func keep(t *testing.T, fetched dataset.Fetched, host *osfingerprint.OSInfo) []byte {
	t.Helper()
	var kept bytes.Buffer
	if err := (MacOS{}).Keep(fetched, host, &kept); err != nil {
		t.Fatal(err)
	}
	return kept.Bytes()
}

// found is what a match states of a vulnerability of macOS: its status, the
// release that fixes it, and its advisory.
type found struct{ status, fixed, advisory string }

// matched is what a match of host states of kept: each vulnerability of
// macOS by its ID, the units of the system, and the facts of the data.
func matched(t *testing.T, kept []byte, host *osfingerprint.OSInfo) (map[string]found, []vulnmatch.System, dataset.Facts) {
	t.Helper()
	judged, unjudged := MacOS{}.Systems(host)
	m, err := vulnmatch.New(softwarelist.ManagerMacOS, MacOS{}.Combining(), nil, judged, "")
	if err != nil {
		t.Fatal(err)
	}
	advisory := map[string]string{}
	facts, err := (MacOS{}).Records(bytes.NewReader(kept), host, func(r vulnrecord.Record) error {
		advisory[r.ID] = r.Advisory
		return m.Add(r)
	})
	if err != nil {
		t.Fatal(err)
	}
	v := m.Result()
	got := map[string]found{}
	for _, p := range v.Packages {
		for _, vuln := range p.Vulnerabilities {
			got[vuln.ID] = found{vuln.Status, vuln.Fixed, advisory[vuln.ID]}
		}
	}
	return got, append(v.Systems, unjudged...), facts
}

// The data is Apple's releases page, which lists the advisories fetched as
// its pages, each as CSAF and as its page where Apple publishes none, with
// NVD's CVEs Apple assigned as a second place, under Apple's terms there and
// NVD's attribution, each held to what the dataset may fetch.
func TestOrigin(t *testing.T) {
	d := MacOS{}
	o := d.Origin(macAt("15.8.3"))
	if o.URL != releasesPage || o.Pages == nil || o.Pages.List == nil || o.Pages.Otherwise == nil || o.MaxBytes > d.FetchMaxBytes() ||
		o.License != license || o.Attribution != attribution || len(o.Elsewhere) != 1 {
		t.Fatalf("the origin is %+v", o)
	}
	if got := o.Pages.Otherwise(csafPrefix + "149720.json"); got != advisoryPrefix+"149720" {
		t.Errorf("the second address of an advisory's CSAF is %q", got)
	}
	for _, page := range []string{advisoryPrefix + "149720", csafPrefix + "x.json", csafPrefix + "149720.xml", "https://elsewhere.example/149720.json"} {
		if got := o.Pages.Otherwise(page); got != "" {
			t.Errorf("%s has the second address %q", page, got)
		}
	}
	second := o.Elsewhere[0]
	at, err := url.Parse(second.URL)
	_, attribution := o.TermsAt(second)
	if err != nil || at.Host != "services.nvd.nist.gov" || at.Query().Get("sourceIdentifier") != "product-security@apple.com" ||
		!strings.Contains(second.Standing, "the CVEs of open source Apple ships, which Apple did not assign, are not there") ||
		attribution != "This product uses the NVD API but is not endorsed or certified by the NVD." || second.MaxBytes > d.FetchMaxBytes() {
		t.Errorf("NVD's place is %+v, %v", second, err)
	}
	if _, err := o.Hosts(); err != nil {
		t.Errorf("the hosts are refused: %v", err)
	}
	if !d.AppliesTo(macAt("15.8.3")) || d.AppliesTo(&osfingerprint.OSInfo{OS: osfingerprint.OSLinux}) || d.AppliesTo(nil) {
		t.Error("the dataset applies to other than macOS hosts")
	}
}

// The releases page lists each release of macOS linked to its advisory, as
// its CSAF, in the page's order, whatever it is available for, as a major
// release's first row names Macs; a release with no advisory and another
// product's release are passed over, and a page that names no advisory of
// macOS, or one twice, is refused.
func TestListsTheAdvisoriesOfMacOS(t *testing.T) {
	page := releases(
		releasesRow("macOS Golden Gate 27.2.1", advisoryPrefix+"149718", "macOS Golden Gate"),
		releasesRow("macOS Tahoe 26.3.1", "", "macOS Tahoe"),
		releasesRow("Xcode 27.2", advisoryPrefix+"149589", "macOS Tahoe 26.6 and later"),
		releasesRow("macOS Sequoia 15.8.3", advisoryPrefix+"149720", "macOS Sequoia"),
		releasesRow("macOS Sonoma 14.8.9", "https://developer.apple.com/news/148172", "macOS Sonoma"),
		releasesRow("macOS Sequoia 15", advisoryPrefix+"121238", "Mac Studio (2022 and later), and iMac Pro (2017 and later)"),
		releasesRow("macOS Monterey 12.7.3", advisoryPrefix+"120305", "macOS Monterey"))
	list := MacOS{}.Origin(nil).Pages.List
	at, err := url.Parse(releasesPage)
	if err != nil {
		t.Fatal(err)
	}
	pages, err := list(strings.NewReader(page), at)
	want := []string{csafPrefix + "149718.json", csafPrefix + "149720.json", csafPrefix + "121238.json", csafPrefix + "120305.json"}
	if err != nil || !slices.Equal(pages, want) {
		t.Fatalf("listed %q, %v; want %q", pages, err, want)
	}
	for name, tt := range map[string]struct{ page, says string }{
		"no advisory of macOS": {releases(releasesRow("Xcode 27.2", advisoryPrefix+"149589", "macOS Tahoe 26.6 and later")), "names no advisory of macOS"},
		"an advisory twice": {releases(releasesRow("macOS Sequoia 15.8.3", advisoryPrefix+"149720", "macOS Sequoia"),
			releasesRow("macOS Sequoia 15.8.3", advisoryPrefix+"149720", "macOS Sequoia")), "names advisory 149720 twice"},
	} {
		if _, err := list(strings.NewReader(tt.page), at); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: gave %v, want a refusal saying %q", name, err, tt.says)
		}
	}
}

// A host below the release of its major that fixes a vulnerability has it,
// with that release as its fix and that release's advisory; a host at it has
// none of them. A vulnerability fixed only in a later major is not the
// host's and is counted in the note, with what is read as a page and what
// was left out.
func TestAMacBelowAFixHasItAndOneAtItDoesNot(t *testing.T) {
	kept := keep(t, advisories(t), macAt("15.8.1"))
	got, units, facts := matched(t, kept, macAt("15.8.1"))
	want := map[string]found{"CVE-2026-0002": {vulnmatch.StatusFixAvailable, "15.8.3", advisoryPrefix + "149720"}}
	if !maps.Equal(got, want) {
		t.Errorf("at 15.8.1 matched %+v, want %+v", got, want)
	}
	if len(units) != 1 || units[0].Name != "macOS" || units[0].Installed != "15.8.1" || units[0].NotJudged != "" {
		t.Errorf("the units are %+v", units)
	}
	for _, says := range []string{"Apple's security releases of macOS since 2024-01-22, as its advisories state them",
		"; 1 of its 4 advisories read as their page, of which Apple publishes no CSAF", "; " + improvementsNote,
		"; 2 fixed only in a later major release, which Apple does not say whether macOS 15 is affected by",
		"; 6 left out, not CVEs or not fixed in the release their advisory is of"} {
		if !strings.Contains(facts.Note, says) {
			t.Errorf("the note %q does not say %q", facts.Note, says)
		}
	}
	if strings.Contains(facts.Note, "begin at") || facts.Version != "macOS 27" || facts.Date.Format("2006-01-02") != "2026-11-20" {
		t.Errorf("the facts are %+v", facts)
	}
	if got, _, _ := matched(t, kept, macAt("15.8.3")); len(got) != 0 {
		t.Errorf("at 15.8.3 matched %+v, want none", got)
	}
	if got, _, _ := matched(t, kept, macAt("15.7")); got["CVE-2026-0001"].fixed != "15.7.4" || got["CVE-2026-0003"].fixed != "15.7.4" || len(got) != 3 {
		t.Errorf("at 15.7 matched %+v, want each with the first fix of macOS 15", got)
	}
}

// A host below the oldest release of its major the data names is judged by
// the releases it names, and the note says where its fixes begin; a host of
// a major the data names no release of has no record, and the note says so;
// a host of a later major is judged by its own.
func TestTheReachOfTheData(t *testing.T) {
	kept := keep(t, advisories(t), macAt("15.8.3"))
	for version, tt := range map[string]struct {
		says     string
		matched  []string
		notNamed bool
	}{
		"15.0":  {says: "; its fixes of macOS 15 begin at 15.7.4, the oldest release of it the data names, so a fix in a release before it is not judged", matched: []string{"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"}},
		"12.7":  {says: "; the data names no release of macOS 12, so none of its fixes is judged", notNamed: true},
		"28.1":  {says: "; the data names no release of macOS 28, so none of its fixes is judged", notNamed: true},
		"26.0":  {says: "; its fixes of macOS 26 begin at 26.7.3, the oldest release of it the data names, so a fix in a release before it is not judged; 1 fixed only in a later major release", matched: []string{"CVE-2026-0001", "CVE-2026-0004"}},
		"10.16": {says: "; the data names no release of macOS 10", notNamed: true},
	} {
		got, units, facts := matched(t, kept, macAt(version))
		if !strings.Contains(facts.Note, tt.says) {
			t.Errorf("%s: the note %q does not say %q", version, facts.Note, tt.says)
		}
		if ids := slices.Sorted(maps.Keys(got)); !slices.Equal(ids, tt.matched) {
			t.Errorf("%s: matched %q, want %q", version, ids, tt.matched)
		}
		if tt.notNamed != (len(units) == 1 && units[0].NotJudged == "no record names it") {
			t.Errorf("%s: the units are %+v", version, units)
		}
	}
}

// macOS is a unit at the version the fingerprint states; one it states none
// of, or one that is no version of macOS, is not judged, saying which; the
// major release is what a match reads.
func TestTheSystem(t *testing.T) {
	d := MacOS{}
	if units, unjudged := d.Systems(macAt("15.8.3")); len(units) != 1 || !units[0].Equal(softwarelist.SoftwareEntry{Name: "macOS", Version: "15.8.3", Manager: softwarelist.ManagerMacOS}) || len(unjudged) != 0 {
		t.Errorf("15.8.3 is %+v, %+v", units, unjudged)
	}
	for version, why := range map[string]string{"": "its version is not stated", "26.3.1 (a)": "its version is not one Apple numbers macOS by"} {
		if units, unjudged := d.Systems(macAt(version)); len(units) != 0 || len(unjudged) != 1 || unjudged[0].NotJudged != why {
			t.Errorf("%q is %+v, %+v", version, units, unjudged)
		}
	}
	if units, unjudged := d.Systems(&osfingerprint.OSInfo{OS: osfingerprint.OSLinux, PlatformVersion: "15.8.3"}); units != nil || unjudged != nil {
		t.Error("a Linux host has a unit of macOS")
	}
	if r, err := d.Release(macAt("15.8.3")); err != nil || r != "macOS 15" {
		t.Errorf("the release is %q, %v", r, err)
	}
	if _, err := d.Release(macAt("")); err == nil {
		t.Error("a host of no version has a release")
	}
}

// Keep refuses advisories it cannot read whole: a CSAF of another product
// or of two versions, whose title and version disagree, or that names no CVE
// fixed in its release; a page with no heading naming a release of macOS or
// with two, no date, or no CVE; a part
// from anywhere else; an advisory read twice; and data from another place.
func TestKeepRefusesWhatIsNotAnAdvisory(t *testing.T) {
	sequoia := csafOf(t, "macOS Sequoia", "15.8.3", "CVE-2026-0001")
	two := strings.Replace(sequoia, `"branches":[{"category":"product_version"`, `"branches":[{"category":"product_version","name":"15.8.2","product":{"product_id":"x"}},{"category":"product_version"`, 1)
	for name, tt := range map[string]struct {
		fetched dataset.Fetched
		says    string
	}{
		"another product":      {fetchedFrom(releasesPage, part{csafPrefix + "1.json", csafOf(t, "iOS", "26.7.3", "CVE-2026-0001")}), "advisory 1: its title"},
		"two versions":         {fetchedFrom(releasesPage, part{csafPrefix + "1.json", two}), "advisory 1: it names 2 product versions"},
		"disagreeing versions": {fetchedFrom(releasesPage, part{csafPrefix + "1.json", strings.Replace(sequoia, `"name":"15.8.3"`, `"name":"15.8.2"`, 1)}), "its title names 15.8.3 and its product version 15.8.2"},
		"no CVE fixed in it":   {fetchedFrom(releasesPage, part{csafPrefix + "1.json", csafOf(t, "macOS Sequoia", "15.8.3")}), "names no CVE fixed in its release"},
		"not CSAF":             {fetchedFrom(releasesPage, part{csafPrefix + "1.json", "<html>"}), "advisory 1: not an advisory as CSAF"},
		"a page of no release": {fetchedFrom(releasesPage, part{advisoryPrefix + "1", pageOf("iOS 26.7.3", "November 9, 2026", "", "CVE-2026-0001")}), "advisory 1: its page has no heading naming a release of macOS"},
		"a page of two releases": {fetchedFrom(releasesPage, part{advisoryPrefix + "1", strings.Replace(pageOf("macOS Sequoia 15.7.4", "November 9, 2026", "", "CVE-2026-0001"), "</h2>\n", "</h2>\n<h2>macOS Sonoma 14.7.8</h2>", 1)}),
			"advisory 1: its page has 2 headings naming a release of macOS, where an advisory's has one"},
		"a page with no date":   {fetchedFrom(releasesPage, part{advisoryPrefix + "1", strings.Replace(pageOf("macOS Sequoia 15.7.4", "November 9, 2026", "", "CVE-2026-0001"), "Released", "Out", 1)}), "states no date of release"},
		"a page revised before": {fetchedFrom(releasesPage, part{advisoryPrefix + "1", pageOf("macOS Sequoia 15.7.4", "November 9, 2026", "October 01, 2026", "CVE-2026-0001")}), "is not a date after its release"},
		"a page with no CVE":    {fetchedFrom(releasesPage, part{advisoryPrefix + "1", pageOf("macOS Sequoia 15.7.4", "November 9, 2026", "")}), "its page names no CVE"},
		"a part from elsewhere": {fetchedFrom(releasesPage, part{"https://support.apple.com/de-de/1", sequoia}), "is neither an advisory nor its CSAF"},
		"an advisory twice": {fetchedFrom(releasesPage, part{csafPrefix + "1.json", sequoia},
			part{advisoryPrefix + "1", pageOf("macOS Sequoia 15.8.3", "November 9, 2026", "", "CVE-2026-0001")}), "advisory 1 was read twice"},
		"another place": {fetchedFrom("https://elsewhere.example/", part{csafPrefix + "1.json", sequoia}), "neither Apple's releases page nor NVD"},
	} {
		if err := (MacOS{}).Keep(tt.fetched, macAt("15.8.3"), io.Discard); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: gave %v, want a refusal saying %q", name, err, tt.says)
		}
	}
	if err := (MacOS{}).Keep(advisories(t), &osfingerprint.OSInfo{OS: osfingerprint.OSLinux}, io.Discard); err == nil {
		t.Error("data was kept for a Linux host")
	}
}

// A page is read by the one heading that names its release, whatever its
// title: Apple serves pages whose title is empty, and whose title runs the
// release's words together.
func TestAPageIsReadByItsReleaseHeading(t *testing.T) {
	page := pageOf("macOS Sonoma 14.7.8", "August 20, 2025", "", "CVE-2026-0001")
	const title = titlePrefix + "macOS Sonoma 14.7.8</h1>"
	for name, served := range map[string]string{
		"as titled":                page,
		"an empty title":           strings.Replace(page, title, "</h1>", 1),
		"a title run together":     strings.Replace(page, title, titlePrefix+"macOSSonoma14.7.8</h1>", 1),
		"a title of another":       strings.Replace(page, title, titlePrefix+"macOS Sequoia 15.6.1</h1>", 1),
		"space around the heading": strings.Replace(page, ">macOS Sonoma 14.7.8</h2>", ">\n  macOS Sonoma 14.7.8 </h2>", 1),
	} {
		if !strings.Contains(served, "<h2") || (name != "as titled" && served == page) {
			t.Fatalf("%s: the page was not changed", name)
		}
		a, err := readPage([]byte(served))
		if err != nil || a.version != "14.7.8" || !slices.Equal(a.cves, []string{"CVE-2026-0001"}) {
			t.Errorf("%s: read %+v, %v", name, a, err)
		}
	}
}

// nvdAnswer is a page of NVD's answer stating total, holding cves.
func nvdAnswer(t *testing.T, total int, cves ...map[string]any) string {
	t.Helper()
	var entries []any
	for _, c := range cves {
		entries = append(entries, map[string]any{"cve": c})
	}
	b, err := json.Marshal(map[string]any{"totalResults": total, "vulnerabilities": entries})
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

// nvdCVE is a CVE as NVD gives it, whose source states products affected
// below each of their versions.
func nvdCVE(id string, products map[string][]string) map[string]any {
	var data []any
	for _, name := range slices.Sorted(maps.Keys(products)) {
		var versions []any
		for _, v := range products[name] {
			versions = append(versions, map[string]any{"version": "0", "lessThan": v, "status": "affected"})
		}
		data = append(data, map[string]any{"vendor": "Apple", "product": name, "versions": versions})
	}
	return map[string]any{"id": id, "published": "2026-11-09T19:15:46.153", "lastModified": "2026-11-12T02:00:01.5",
		"descriptions": []any{map[string]string{"lang": "es", "value": "Un fallo."}, map[string]string{"lang": "en", "value": "NVD's words\n of " + id}},
		"metrics": map[string]any{
			"cvssMetricV2":  []any{map[string]any{"cvssData": map[string]any{"vectorString": "AV:N/AC:L/Au:N/C:P/I:P/A:P"}}},
			"cvssMetricV31": []any{map[string]any{"cvssData": map[string]any{"vectorString": "CVSS:3.1/AV:N"}}},
			"cvssMetricV40": []any{map[string]any{"cvssData": map[string]any{"vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}}}},
		"affected": []any{map[string]any{"source": "product-security@apple.com", "affectedData": data}}}
}

// NVD's CVEs Apple assigned are kept as the advisories are: each whose
// record states macOS affected below versions of it, with those versions as
// its fixes and every vector NVD states, matched by the host's major; a CVE of other
// products alone is left out uncounted, and a version that is no version of
// macOS is left out and counted.
func TestKeepsNVDsCVEsOfMacOS(t *testing.T) {
	fetched := fetchedFrom(nvdPlace().URL, part{nvdPlace().URL, nvdAnswer(t, 3,
		nvdCVE("CVE-2026-0001", map[string][]string{"macOS": {"15.8.3", "26.7.3", "27.2.1"}, "iOS and iPadOS": {"26.7.3"}}),
		nvdCVE("CVE-2026-0002", map[string][]string{"macOS": {"26.3.1 (a)", "26.4"}}),
		nvdCVE("CVE-2026-0003", map[string][]string{"watchOS": {"26.6.1"}}))})
	kept := keep(t, fetched, macAt("15.8.1"))
	got, _, facts := matched(t, kept, macAt("15.8.1"))
	if want := map[string]found{"CVE-2026-0001": {vulnmatch.StatusFixAvailable, "15.8.3", ""}}; !maps.Equal(got, want) {
		t.Errorf("matched %+v, want %+v", got, want)
	}
	for _, says := range []string{"Apple's CVE records of macOS, as NVD gives them", "; 1 fixed only in a later major release", "; 1 fixed versions left out, not versions of macOS"} {
		if !strings.Contains(facts.Note, says) {
			t.Errorf("the note %q does not say %q", facts.Note, says)
		}
	}
	var scored bool
	if _, err := (MacOS{}).Records(bytes.NewReader(kept), macAt("15.8.1"), func(r vulnrecord.Record) error {
		scored = slices.Equal(r.Scores, []vulnrecord.Score{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N"},
			{Type: "CVSS_V4", Score: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}, {Type: "CVSS_V2", Score: "AV:N/AC:L/Au:N/C:P/I:P/A:P"}})
		return nil
	}); err != nil || !scored {
		t.Errorf("the record was not given its vectors, %v", err)
	}
	onlyOthers := fetchedFrom(nvdPlace().URL, part{nvdPlace().URL, nvdAnswer(t, 1, nvdCVE("CVE-2026-0003", map[string][]string{"watchOS": {"26.6.1"}}))})
	if err := (MacOS{}).Keep(onlyOthers, macAt("15.8.1"), io.Discard); err == nil || !strings.Contains(err.Error(), "NVD gave no CVE of macOS") {
		t.Errorf("NVD's CVEs of other products alone gave %v", err)
	}
}

// Check refuses what was kept unless it is whole and in the form Keep keeps:
// another form or place, no vulnerability, one that is no CVE or names no
// release of macOS, one whose vector is not of the type it is kept as, one
// named twice, and text after the records.
func TestCheckRefusesWhatWasNotKept(t *testing.T) {
	good := kept{ID: "CVE-2026-0001", Published: "2026-11-09T00:00:00Z", Modified: "2026-11-09T00:00:00Z", Fixes: []fix{{Version: "15.8.3", Advisory: "149720"}}}
	write := func(head header, records ...kept) []byte {
		var b bytes.Buffer
		if err := dataset.WriteKept(&b, head, records); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	head := header{Format: keptFormat, From: fromAdvisories, Advisories: 1, Records: 1}
	if _, err := (MacOS{}).Check(bytes.NewReader(write(head, good)), macAt("15.8.3")); err != nil {
		t.Fatalf("what was kept was refused: %v", err)
	}
	badVersion, noFix, notCVE, mistyped := good, good, good, good
	mistyped.Scores = []vulnrecord.Score{{Type: vulnrecord.ScoreCVSS3, Score: "AV:N/AC:L/Au:N/C:P/I:P/A:P"}}
	badVersion.Fixes = []fix{{Version: "15.8.3.1"}}
	noFix.Fixes = nil
	notCVE.ID = "GHSA-0000-0000-0000"
	twoHead := head
	twoHead.Records = 2
	for name, tt := range map[string]struct {
		data []byte
		says string
	}{
		"another form":      {write(header{Format: 2, From: fromAdvisories, Records: 1}, good), "kept in form 2, where this version of owatch reads 4"},
		"undescribed < 0":   {write(header{Format: keptFormat, From: fromAdvisories, Records: 1, Undescribed: -1}, good), "states a count that cannot be"},
		"another place":     {write(header{Format: keptFormat, From: "elsewhere", Records: 1}, good), "neither its advisories nor NVD"},
		"no record":         {write(header{Format: keptFormat, From: fromNVD}), "counts no vulnerability"},
		"a bad version":     {write(head, badVersion), "its fixed version"},
		"no fix":            {write(head, noFix), "names no release that fixes it"},
		"not a CVE":         {write(head, notCVE), "is not a CVE"},
		"a mistyped vector": {write(head, mistyped), "is not of the type CVSS_V3 it is kept as"},
		"named twice":       {write(twoHead, good, good), "is named twice"},
		"text after them":   {write(head, good, good), "text follows the vulnerabilities"},
		"not kept":          {[]byte("CVE-2026-0001"), "not Apple's data kept"},
	} {
		if _, err := (MacOS{}).Check(bytes.NewReader(tt.data), macAt("15.8.3")); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: gave %v, want a refusal saying %q", name, err, tt.says)
		}
	}
}

// describedFor is what the records of kept for host state of each
// vulnerability, by its CVE, with the advisory each names, and the data's
// note.
func describedFor(t *testing.T, kept []byte, host *osfingerprint.OSInfo) (map[string][]vulnrecord.Text, map[string]string, string) {
	t.Helper()
	described, advisory := map[string][]vulnrecord.Text{}, map[string]string{}
	facts, err := (MacOS{}).Records(bytes.NewReader(kept), host, func(r vulnrecord.Record) error {
		if r.Description != (vulnrecord.Text{}) || len(r.Described) > 1 {
			t.Errorf("%s is described as %+v and %+v", r.ID, r.Description, r.Described)
		}
		described[r.ID], advisory[r.ID] = r.Described[r.ID], r.Advisory
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return described, advisory, facts.Note
}

// A vulnerability is described by the impact the advisory of the release
// that fixes it for the host states, read as CSAF or as its page, so a host
// of another major release reads its own advisory's words. A page's impact
// is folded, with its entities read as characters, and one stated of a CVE
// twice is kept once.
func TestAVulnerabilityIsDescribedByItsAdvisorysImpact(t *testing.T) {
	kept := keep(t, advisories(t), macAt("15.0"))
	page := func(cve string) []vulnrecord.Text {
		return []vulnrecord.Text{{Text: "A process may be able to read " + cve + "\u2019s memory"}}
	}
	got, advisory, note := describedFor(t, kept, macAt("15.0"))
	want := map[string][]vulnrecord.Text{
		"CVE-2026-0001": page("CVE-2026-0001"),
		"CVE-2026-0002": {{Text: "Impact of CVE-2026-0002 in 15.8.3"}},
		"CVE-2026-0003": page("CVE-2026-0003"),
	}
	if !reflect.DeepEqual(got, want) || advisory["CVE-2026-0001"] != advisoryPrefix+"126349" || strings.Contains(note, "description") {
		t.Errorf("macOS 15 reads %+v at %q, noted %q; want %+v", got, advisory, note, want)
	}
	got, advisory, _ = describedFor(t, kept, macAt("26.0"))
	want = map[string][]vulnrecord.Text{"CVE-2026-0001": {{Text: "Impact of CVE-2026-0001 in 26.7.3"}}, "CVE-2026-0004": {{Text: "Impact of CVE-2026-0004 in 26.7.3"}}}
	if !reflect.DeepEqual(got, want) || advisory["CVE-2026-0001"] != advisoryPrefix+"149719" {
		t.Errorf("macOS 26 reads %+v at %q, want %+v", got, advisory, want)
	}
	var text strings.Builder
	judged, _ := MacOS{}.Systems(macAt("15.0"))
	m, err := vulnmatch.New(softwarelist.ManagerMacOS, MacOS{}.Combining(), nil, judged, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (MacOS{}).Records(bytes.NewReader(kept), macAt("15.0"), m.Add); err != nil {
		t.Fatal(err)
	}
	if err := vulnmatch.WriteText(&text, m.Result()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "\n      Impact of CVE-2026-0002 in 15.8.3\n") {
		t.Errorf("a match does not show the impact:\n%s", text.String())
	}
}

// Of one advisory: a CVE stated twice with two impacts has both, in the
// page's order; one whose fix states no impact has none and is not counted,
// whatever the fix before it stated; one whose impact holds a character a
// terminal would act on has none, and the note counts it once, however many
// advisories state it so; and a long impact is cut at a word.
func TestImpactsOfAPage(t *testing.T) {
	fix := func(impact, cve string) string {
		stated := `<p class="gb-paragraph">Impact: ` + impact + `</p>`
		if impact == "" {
			stated = ""
		}
		return `<h3 class="gb-header">Kernel</h3><p class="gb-paragraph">Available for: macOS Sequoia</p>` + stated +
			`<p class="gb-paragraph">Description: A test.</p><p class="gb-paragraph">` + cve + `: A Researcher</p>`
	}
	const word = "impact "
	body := fix("An app may be able to elevate privileges", "CVE-2026-0001") + fix("A user may be able to elevate privileges", "CVE-2026-0001") +
		fix("", "CVE-2026-0002") + fix("An app may\u009b2J", "CVE-2026-0003") + fix(strings.Repeat(word, dataset.MaxProse/len(word)+2), "CVE-2026-0004") +
		fix("An app may be able to elevate privileges", "CVE-2026-0005") + `<p class="gb-paragraph">CVE-2026-0006: Another Researcher</p>`
	served := func(version string) string {
		return strings.Replace(pageOf("macOS Sequoia "+version, "November 9, 2026", ""), "</body>", body+"</body>", 1)
	}
	kept := keep(t, fetchedFrom(releasesPage, part{advisoryPrefix + "1", served("15.8.3")}, part{advisoryPrefix + "2", served("15.8.4")}), macAt("15.0"))
	got, _, note := describedFor(t, kept, macAt("15.0"))
	app := vulnrecord.Text{Text: "An app may be able to elevate privileges"}
	want := map[string][]vulnrecord.Text{
		"CVE-2026-0001": {app, {Text: "A user may be able to elevate privileges"}},
		"CVE-2026-0002": nil,
		"CVE-2026-0003": nil,
		"CVE-2026-0004": {{Text: strings.TrimSuffix(strings.Repeat(word, (dataset.MaxProse+1)/len(word)), " "), Cut: true}},
		"CVE-2026-0005": {app},
		"CVE-2026-0006": {app},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the impacts are %+v, want %+v", got, want)
	}
	if !strings.HasSuffix(note, "; "+dataset.Undescribed(1).Note()) {
		t.Errorf("the note is %q", note)
	}
}

// From NVD, a vulnerability is described by NVD's description in English,
// folded, read at the CVE's page at NVD, whichever release fixes it for the
// host; one whose description cannot be kept is kept without it and counted,
// and a CVE that is not kept is not counted.
func TestNVDsCVEsAreDescribedByNVD(t *testing.T) {
	acts := nvdCVE("CVE-2026-0002", map[string][]string{"macOS": {"15.8.3"}})
	acts["descriptions"] = []any{map[string]string{"lang": "en", "value": "A flaw\u009b2J"}}
	other := nvdCVE("CVE-2026-0003", map[string][]string{"iOS and iPadOS": {"26.7.3"}})
	other["descriptions"] = acts["descriptions"]
	kept := keep(t, fetchedFrom(nvdPlace().URL, part{nvdPlace().URL, nvdAnswer(t, 3,
		nvdCVE("CVE-2026-0001", map[string][]string{"macOS": {"15.8.3", "26.7.3"}}), acts, other)}), macAt("15.0"))
	for _, version := range []string{"15.0", "26.0"} {
		got, _, note := describedFor(t, kept, macAt(version))
		if want := []vulnrecord.Text{{Text: "NVD's words\n of CVE-2026-0001", Address: "https://nvd.nist.gov/vuln/detail/CVE-2026-0001"}}; !reflect.DeepEqual(got["CVE-2026-0001"], want) {
			t.Errorf("macOS %s reads %+v, want %+v", version, got["CVE-2026-0001"], want)
		}
		if got["CVE-2026-0002"] != nil || !strings.HasSuffix(note, "; "+dataset.Undescribed(1).Note()) {
			t.Errorf("macOS %s reads %+v of the CVE whose description acts, noted %q", version, got["CVE-2026-0002"], note)
		}
	}
	if o := (MacOS{}).Origin(macAt("15.0")); o.License != "No license stated for the data; owatch keeps facts of each vulnerability and the impact its advisory states" ||
		o.Elsewhere[0].License != "Not subject to copyright in the United States, as NIST states of its data; owatch keeps facts of each vulnerability and its description" {
		t.Errorf("the licenses are %q and %q", o.License, o.Elsewhere[0].License)
	}
}

// What a fix states of its vulnerability is refused on reading back unless
// it is text as Keep keeps it: read at the fix's own advisory when kept from
// the advisories, and at the CVE's page at NVD when kept from NVD.
func TestCheckRefusesDescriptionsNotKept(t *testing.T) {
	const page = "https://nvd.nist.gov/vuln/detail/CVE-2026-0001"
	check := func(from string, d vulnrecord.Text) error {
		k := kept{ID: "CVE-2026-0001", Published: "2026-11-09T00:00:00Z", Modified: "2026-11-09T00:00:00Z",
			Fixes: []fix{{Version: "15.8.3", Described: []vulnrecord.Text{d}}}}
		var b bytes.Buffer
		if err := dataset.WriteKept(&b, header{Format: keptFormat, From: from, Records: 1}, []kept{k}); err != nil {
			t.Fatal(err)
		}
		_, err := (MacOS{}).Check(bytes.NewReader(b.Bytes()), macAt("15.8.3"))
		return err
	}
	if err := check(fromAdvisories, vulnrecord.Text{Text: "An impact", Cut: true}); err != nil {
		t.Errorf("an impact as kept is refused: %v", err)
	}
	if err := check(fromNVD, vulnrecord.Text{Text: "A description", Address: page}); err != nil {
		t.Errorf("NVD's description as kept is refused: %v", err)
	}
	for name, tt := range map[string]struct {
		from string
		d    vulnrecord.Text
		says string
	}{
		"an impact read at NVD":          {fromAdvisories, vulnrecord.Text{Text: "An impact", Address: page}, "is said to be read somewhere but its record's page"},
		"an impact that acts":            {fromAdvisories, vulnrecord.Text{Text: "An\x1b[2J impact"}, "its description holds a control character"},
		"an impact of no text":           {fromAdvisories, vulnrecord.Text{}, "its description holds no text"},
		"an impact too long":             {fromAdvisories, vulnrecord.Text{Text: strings.Repeat("a", dataset.MaxProse+1)}, "its description is longer than"},
		"NVD's read nowhere":             {fromNVD, vulnrecord.Text{Text: "A description"}, "which is not its page"},
		"NVD's read at another's page":   {fromNVD, vulnrecord.Text{Text: "A description", Address: "https://nvd.nist.gov/vuln/detail/CVE-2026-0002"}, "which is not its page"},
		"NVD's of no text":               {fromNVD, vulnrecord.Text{Address: page}, "its description holds no text"},
		"NVD's that acts":                {fromNVD, vulnrecord.Text{Text: "A\x1b[2J description", Address: page}, "its description holds a control character"},
		"NVD's said cut to nothing kept": {fromNVD, vulnrecord.Text{Cut: true, Address: page}, "its description holds no text"},
	} {
		if err := check(tt.from, tt.d); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: gave %v, want a refusal saying %q", name, err, tt.says)
		}
	}
}
