// internal/dataset/msrc/wslnvd_test.go

package msrc

import (
	"bytes"
	"encoding/json"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/dataset/nvd"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// The answers below are written for the tests in the form NVD's CVE API
// answers a query; none is a copy of NVD's data.

const (
	wslProduct = "Windows Subsystem for Linux (WSL2)"
	guidePage  = "https://msrc.microsoft.com/update-guide/vulnerability/"
)

// nvdOf is a CVE as NVD gives it, whose source states products, whose first
// reference is no address and whose second is the guide's page of it.
func nvdOf(id string, products ...nvd.Product) nvd.Entry {
	var e nvd.Entry
	text := `{"cve":{"id":"` + id + `","published":"2026-10-13T19:21:15.073","lastModified":"2026-10-29T15:03:57.737",
		"descriptions":[{"lang":"es","value":"Una vulnerabilidad"},{"lang":"en","value":"A flaw of ` + id + `\n in  WSL."},{"lang":"en","value":"A second"}],
		"metrics":{"cvssMetricV2":[{"cvssData":{"vectorString":"` + vector2 + `"}}],"cvssMetricV31":[{"cvssData":{"vectorString":"` + vector + `"}}],
		"cvssMetricV40":[{"cvssData":{"vectorString":"` + vector4 + `"}}],"ssvcV203":[{"source":"x"}]},
		"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:microsoft:windows_subsystem_for_linux:*:*:*:*:*:*:*:*","versionEndExcluding":"9.9.9"}]}]}],
		"references":[{"url":"http://msrc.microsoft.com/old"},{"url":"` + guidePage + id + `"}]}}`
	if err := json.Unmarshal([]byte(text), &e); err != nil {
		panic(err)
	}
	if len(products) > 0 {
		e.CVE.Affected = []nvd.Stated{{Data: products}}
	}
	return e
}

// below is a product named name whose source states it affected below
// each of versions, from the product's base.
func below(name string, versions ...string) nvd.Product {
	p := nvd.Product{Product: name}
	for _, v := range versions {
		p.Versions = append(p.Versions, nvd.Version{Status: "affected", Before: v})
	}
	return p
}

// nvdEntries are CVEs of every shape NVD gives: WSL affected below a
// version, beside another product; WSL's GUI; a version the source states
// unaffected and one with no end; a source that states no product at all;
// an end of four numbers beside one of three, stated twice; another product
// NVD names by WSL's own, as the Visual Studio Code WSL extension; and an
// identifier that is no CVE.
func nvdEntries() []nvd.Entry {
	unaffected := nvd.Product{Product: wslProduct, Versions: []nvd.Version{{Status: "unaffected", Before: "9.9.9"}, {Status: "affected"}}}
	twice := nvdOf("CVE-2026-0005", below(wslProduct, "5.15.62.1", "3.0.1"))
	twice.CVE.Affected = append(twice.CVE.Affected, twice.CVE.Affected[0])
	return []nvd.Entry{
		nvdOf("CVE-2026-0001", below("Azure EFLOW", "1.4.2"), below(wslProduct, "2.5.10")),
		nvdOf("CVE-2026-0002", below("Windows Subsystem for Linux GUI", "2.7.10")),
		nvdOf("CVE-2026-0003", unaffected),
		nvdOf("CVE-2026-0004"),
		twice,
		nvdOf("CVE-2026-0006", below("Visual Studio Code WSL Extension", "0.63.11")),
		nvdOf("GHSA-0000-0000-0000", below(wslProduct, "2.5.10")),
	}
}

// nvdAnswers is the pages as a fetch writes them, one answer after another,
// each stating total.
func nvdAnswers(t *testing.T, total int, pages ...[]nvd.Entry) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, p := range pages {
		if err := json.NewEncoder(&b).Encode(map[string]any{"totalResults": total, "resultsPerPage": len(p), "vulnerabilities": p}); err != nil {
			t.Fatal(err)
		}
	}
	return b.Bytes()
}

// keepFromNVD is what Keep keeps of fetched, as fetched from NVD.
func keepFromNVD(fetched []byte) ([]byte, error) {
	host := wslHostAt("3.0.5.0", "")
	var kept bytes.Buffer
	err := WSL{}.Keep(datasettest.Fetched(fetched, WSL{}.Origin(host).Places()[1]), host, &kept)
	return kept.Bytes(), err
}

// NVD is the rows' second place, asked for the CVEs of the product that are
// not rejected, with a standing that says the data is NVD's and what it
// lacks, the notice NVD's terms ask for as its attribution, no license
// stated, as for the guide's, of the facts and the description it keeps where
// the guide's keeps a title, and pages its count names from its own listing,
// which name no further pages.
func TestNVDIsTheSecondPlace(t *testing.T) {
	origin := WSL{}.Origin(wslHostAt("3.0.5.0", ""))
	places := origin.Places()
	if len(places) != 2 {
		t.Fatalf("the places are %+v", places)
	}
	second := places[1]
	at, err := url.Parse(second.URL)
	if err != nil || at.Host != "services.nvd.nist.gov" || at.Path != "/rest/json/cves/2.0" || !at.Query().Has("noRejected") ||
		at.Query().Get("virtualMatchString") != "cpe:2.3:a:microsoft:windows_subsystem_for_linux" || at.Query().Get("resultsPerPage") != "1" {
		t.Fatalf("NVD's place is %q, %v", second.URL, err)
	}
	license, attribution := origin.TermsAt(second)
	if !strings.Contains(second.Standing, "fetched from the National Vulnerability Database, as the Security Update Guide's address answers that it is gone") ||
		!strings.Contains(second.Standing, "a fix of Microsoft's WSL 2 kernel is not told from the package's there, and is left out") ||
		attribution != "This product uses the NVD API but is not endorsed or certified by the NVD." ||
		license != "Not subject to copyright in the United States, as NIST states of its data; owatch keeps facts of each vulnerability and its description" ||
		origin.License != "No license stated for the data; owatch keeps facts of each vulnerability, its title, and what Microsoft states of it in a sentence, a mitigation, or a workaround" || second.MaxBytes <= 0 || second.MaxBytes > (WSL{}).FetchMaxBytes() {
		t.Errorf("NVD's place states %q, %q, %q, %d", second.Standing, license, attribution, second.MaxBytes)
	}
	pages := origin.PagesAt(second)
	if pages == origin.Pages || pages.List == nil || pages.Then != nil {
		t.Fatalf("NVD's pages are the guide's: %+v", pages)
	}
	listed, err := pages.List(strings.NewReader(`{"totalResults":2001,"vulnerabilities":[]}`), at)
	if err != nil || len(listed) != 2 {
		t.Fatalf("pages %q, %v", listed, err)
	}
	for i, p := range listed {
		u, err := url.Parse(p)
		if err != nil || u.Host != at.Host || u.Path != at.Path {
			t.Fatalf("page %q, %v", p, err)
		}
		if q := u.Query(); q.Get("virtualMatchString") != at.Query().Get("virtualMatchString") || !q.Has("noRejected") ||
			q.Get("resultsPerPage") != "2000" || q.Get("startIndex") != []string{"0", "2000"}[i] {
			t.Errorf("page %d is %s", i, p)
		}
	}
	if _, err := pages.List(strings.NewReader(`{"totalResults":4001,"vulnerabilities":[]}`), at); err == nil {
		t.Error("more CVEs than two pages hold were listed")
	}
	if _, err := pages.List(strings.NewReader(`{"totalResults":0,"vulnerabilities":[]}`), at); err == nil || !strings.Contains(err.Error(), "NVD counts no CVE of the Windows Subsystem for Linux") {
		t.Errorf("no CVE gave %v", err)
	}
}

// What is kept of NVD's CVEs is read as what is kept of the guide's rows: a
// fix of the package for each version of three numbers a product of WSL is
// stated affected below, by the CVE's own source and not by NVD's ranges,
// each once, with the first reference that is an address, the times in UTC,
// every vector NVD states, and NVD's first description in English, folded, read at the
// CVE's page at NVD. One whose description holds a character a terminal
// would act on is kept without it and counted. A CVE whose source states no such version, or no product,
// is kept with no fix and counted; an end of four numbers and an identifier
// that is no CVE are left out and counted; a CVE whose source names only
// another product is left out and not counted; and nothing names the kernel.
func TestKeepsNVDsCVEs(t *testing.T) {
	entries := nvdEntries()
	entries[1].CVE.Descriptions[1].Value = "A flaw\u009b2J"
	kept, err := keepFromNVD(nvdAnswers(t, len(entries), entries[:2], entries[2:]))
	if err != nil {
		t.Fatal(err)
	}
	host := wslHostAt("2.0.0", "5.15.57.1")
	var records []vulnrecord.Record
	facts, err := WSL{}.Records(asRead(kept), host, func(r vulnrecord.Record) error {
		records = append(records, r)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	type given struct{ id, unit, advisory, published, modified, fixed, described, at string }
	var got []given
	for _, r := range records {
		a := r.Affected[0]
		if !reflect.DeepEqual(r.Scores, []vulnrecord.Score{{Type: "CVSS_V3", Score: vector}, {Type: "CVSS_V4", Score: vector4}, {Type: "CVSS_V2", Score: vector2}}) || r.Rating != "" || r.Claim != vulnrecord.Affects ||
			len(a.Ranges) != 1 || a.Ranges[0][0] != (vulnrecord.Bound{Kind: vulnrecord.From, Version: vulnrecord.First}) || a.Ranges[0][1].Kind != vulnrecord.Before {
			t.Errorf("the record is %+v", r)
		}
		got = append(got, given{r.ID, a.Package, r.Advisory, r.Published, r.Modified, a.Ranges[0][1].Version, r.Description.Text, r.Description.Address})
	}
	const pkg, published, modified = "Windows Subsystem for Linux", "2026-10-13T19:21:15Z", "2026-10-29T15:03:57Z"
	want := []given{
		{"CVE-2026-0001", pkg, guidePage + "CVE-2026-0001", published, modified, "2.5.10", "A flaw of CVE-2026-0001\n in WSL.", "https://nvd.nist.gov/vuln/detail/CVE-2026-0001"},
		{"CVE-2026-0002", pkg, guidePage + "CVE-2026-0002", published, modified, "2.7.10", "", ""},
		{"CVE-2026-0005", pkg, guidePage + "CVE-2026-0005", published, modified, "3.0.1", "A flaw of CVE-2026-0005\n in WSL.", "https://nvd.nist.gov/vuln/detail/CVE-2026-0005"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("the records are %+v, want %+v", got, want)
	}
	for _, part := range []string{"; 1 left out, their identifiers neither a CVE nor an advisory", "; 1 fixed versions left out, naming neither the package nor the kernel",
		"; 2 not matched, no fixed version kept for them", "; " + dataset.Undescribed(1).Note()} {
		if !strings.Contains(facts.Note, part) {
			t.Errorf("the note %q does not say %q", facts.Note, part)
		}
	}
	if facts.Version != "Windows Subsystem for Linux" || facts.Date.Format("2006-01-02T15:04:05Z07:00") != modified {
		t.Errorf("the facts are %+v", facts)
	}
	matched, units := wslMatchedAt(t, kept, host)
	wantMatched := map[string]found{
		pkg + " 2.0.0 CVE-2026-0001": {vulnmatch.StatusFixAvailable, "2.5.10", "CVE-2026-0001"},
		pkg + " 2.0.0 CVE-2026-0002": {vulnmatch.StatusFixAvailable, "2.7.10", "CVE-2026-0002"},
		pkg + " 2.0.0 CVE-2026-0005": {vulnmatch.StatusFixAvailable, "3.0.1", "CVE-2026-0005"},
	}
	if !reflect.DeepEqual(matched, wantMatched) {
		t.Errorf("matched %+v, want %+v", matched, wantMatched)
	}
	if at := slices.IndexFunc(units, func(s vulnmatch.System) bool { return s.Name == "WSL 2 kernel" }); at < 0 || units[at].NotJudged != "no record names it" {
		t.Errorf("the kernel's unit is %+v", units)
	}
}

// Keep refuses NVD's pages when they changed while they were fetched, leave
// no vulnerability, or give a CVE a time that is none or text a terminal
// would act on, and refuses them as the guide's.
func TestKeepRefusesNVDsPages(t *testing.T) {
	entries := nvdEntries()
	undated := nvdOf("CVE-2026-0009", below(wslProduct, "2.5.10"))
	undated.CVE.Published = "2026-10-13T19:21:15Z"
	unmodified := nvdOf("CVE-2026-0009", below(wslProduct, "2.5.10"))
	unmodified.CVE.Modified = "yesterday"
	control := nvdOf("CVE-2026-0009", below(wslProduct, "2.5.10"))
	control.CVE.Metrics.V31[0].Data.Vector = "CVSS:3.1/\x1b[2J"
	for name, tt := range map[string]struct {
		fetched []byte
		says    string
	}{
		"a CVE short of the count": {nvdAnswers(t, len(entries)+1, entries), "the pages hold 7 CVEs of the 8 NVD counts"},
		"a CVE on two pages":       {nvdAnswers(t, len(entries)+1, entries, entries[:1]), "CVE CVE-2026-0001 is on two pages"},
		"two counts":               {append(nvdAnswers(t, 2, entries[:1]), nvdAnswers(t, 3, entries[1:2])...), "do not state one count of CVEs"},
		"no count":                 {[]byte(`{"vulnerabilities":[]}`), "do not state one count of CVEs"},
		"no CVE of WSL":            {nvdAnswers(t, 2, entries[5:]), "NVD gave no vulnerability named by a CVE"},
		"a zoned publish time":     {nvdAnswers(t, 1, []nvd.Entry{undated}), "CVE-2026-0009: its published time"},
		"a modified time of none":  {nvdAnswers(t, 1, []nvd.Entry{unmodified}), "CVE-2026-0009: its modified time"},
		"a control character":      {nvdAnswers(t, 1, []nvd.Entry{control}), "control character"},
		"not NVD's answer":         {[]byte("<html>"), "a page is not NVD's answer"},
		"the guide's pages":        {pagesOf(t, 1, wslRows()[:1]), "do not state one count of CVEs"},
	} {
		if _, err := keepFromNVD(tt.fetched); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: kept, %v; want a refusal saying %q", name, err, tt.says)
		}
	}
	if _, err := keepWSL(nvdAnswers(t, len(entries), entries), wslHostAt("3.0.5.0", "")); err == nil {
		t.Error("NVD's pages were kept as the guide's")
	}
}
