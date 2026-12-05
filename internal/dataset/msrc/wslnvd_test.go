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

	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// The answers below are written for the tests in the form NVD's CVE API
// answers a query; none is a copy of NVD's data.

const (
	wslCriteria = "cpe:2.3:a:microsoft:windows_subsystem_for_linux:*:*:*:*:*:*:*:*"
	guidePage   = "https://msrc.microsoft.com/update-guide/vulnerability/"
)

// nvdOf is a CVE as NVD gives it, of matches, whose first reference is no
// address and whose second is the guide's page of it.
func nvdOf(id string, matches ...nvdMatch) nvdEntry {
	var e nvdEntry
	text := `{"cve":{"id":"` + id + `","published":"2026-10-13T19:21:15.073","lastModified":"2026-10-29T15:03:57.737",
		"metrics":{"cvssMetricV31":[{"cvssData":{"vectorString":"` + vector + `"}}],"ssvcV203":[{"source":"x"}]},
		"references":[{"url":"http://msrc.microsoft.com/old"},{"url":"` + guidePage + id + `"}]}}`
	if err := json.Unmarshal([]byte(text), &e); err != nil {
		panic(err)
	}
	if len(matches) > 0 {
		e.CVE.Configurations = []struct {
			Nodes []struct {
				Matches []nvdMatch `json:"cpeMatch"`
			} `json:"nodes"`
		}{{Nodes: []struct {
			Matches []nvdMatch `json:"cpeMatch"`
		}{{Matches: matches}}}}
	}
	return e
}

// below is a range of the product that ends before version.
func below(version string) nvdMatch {
	return nvdMatch{Vulnerable: true, Criteria: wslCriteria, Before: version}
}

// nvdEntries are CVEs of every shape NVD gives: a range that ends before a
// version, one that states its first version too, a product with no version,
// another product's range beside it, a range that is not vulnerable, one
// that starts after a version, an end of four numbers, and an identifier
// that is no CVE.
func nvdEntries() []nvdEntry {
	from := below("2.7.10")
	from.From = "2.0.0"
	other := nvdMatch{Vulnerable: true, Criteria: "cpe:2.3:a:microsoft:azure_iot_edge_for_linux:*:*:*:*:*:*:*:*", Before: "1.4.2"}
	spared := below("9.9.9")
	spared.Vulnerable = false
	after := below("2.7.10")
	after.After = "2.0.0"
	return []nvdEntry{
		nvdOf("CVE-2026-0001", below("2.5.10")),
		nvdOf("CVE-2026-0002", from),
		nvdOf("CVE-2026-0003", nvdMatch{Vulnerable: true, Criteria: "cpe:2.3:a:microsoft:windows_subsystem_for_linux:-:*:*:*:*:*:*:*"}, other),
		nvdOf("CVE-2026-0004", spared, after),
		nvdOf("CVE-2026-0005", below("5.15.62.1"), below("3.0.1")),
		nvdOf("GHSA-0000-0000-0000", below("2.5.10")),
	}
}

// nvdAnswers is the pages as a fetch writes them, one answer after another,
// each stating total.
func nvdAnswers(t *testing.T, total int, pages ...[]nvdEntry) []byte {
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
	err := WSL{}.Keep(bytes.NewReader(fetched), int64(len(fetched)), host, WSL{}.Origin(host).Places()[1], &kept)
	return kept.Bytes(), err
}

// NVD is the rows' second place, with a standing that says the data is
// NVD's and what it lacks, the notice NVD's terms ask for as its
// attribution, no license stated as for the guide's, and pages its count
// names from its own listing.
func TestNVDIsTheSecondPlace(t *testing.T) {
	origin := WSL{}.Origin(wslHostAt("3.0.5.0", ""))
	places := origin.Places()
	if len(places) != 2 {
		t.Fatalf("the places are %+v", places)
	}
	nvd := places[1]
	at, err := url.Parse(nvd.URL)
	if err != nil || at.Host != "services.nvd.nist.gov" || at.Path != "/rest/json/cves/2.0" ||
		at.Query().Get("virtualMatchString") != "cpe:2.3:a:microsoft:windows_subsystem_for_linux" || at.Query().Get("resultsPerPage") != "1" {
		t.Fatalf("NVD's place is %q, %v", nvd.URL, err)
	}
	license, attribution := origin.TermsAt(nvd)
	if !strings.Contains(nvd.Standing, "fetched from the National Vulnerability Database, as the Security Update Guide's address answers that it is gone") ||
		!strings.Contains(nvd.Standing, "NVD names no fix of Microsoft's WSL 2 kernel") || attribution != "This product uses the NVD API but is not endorsed or certified by the NVD." ||
		license != "No license stated for the data; owatch keeps facts of each vulnerability alone" || nvd.MaxBytes <= 0 || nvd.MaxBytes > (WSL{}).FetchMaxBytes() {
		t.Errorf("NVD's place states %q, %q, %q, %d", nvd.Standing, license, attribution, nvd.MaxBytes)
	}
	pages := origin.PagesAt(nvd)
	if pages == origin.Pages || pages.List == nil {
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
		if q := u.Query(); q.Get("virtualMatchString") != at.Query().Get("virtualMatchString") || q.Get("resultsPerPage") != "2000" || q.Get("startIndex") != []string{"0", "2000"}[i] {
			t.Errorf("page %d is %s", i, p)
		}
	}
	for name, listing := range map[string]string{
		"no CVE":        `{"totalResults":0,"vulnerabilities":[]}`,
		"no count":      `{"vulnerabilities":[]}`,
		"too many CVEs": `{"totalResults":4001,"vulnerabilities":[]}`,
		"not JSON":      `<html>`,
	} {
		if _, err := pages.List(strings.NewReader(listing), at); err == nil {
			t.Errorf("%s was listed", name)
		}
	}
}

// What is kept of NVD's CVEs is read as what is kept of the guide's rows: a
// fix of the package for each range of the product that ends before a
// version of three numbers, from the first version the range states, with
// the first reference that is an address, the times in UTC, and the vector;
// a CVE whose ranges state no such end is kept with no fix and counted, an
// end of four numbers and an identifier that is no CVE are left out and
// counted, and nothing names the kernel.
func TestKeepsNVDsCVEs(t *testing.T) {
	entries := nvdEntries()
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
	type given struct {
		id, unit, advisory, published, modified string
		ranges                                  []vulnrecord.Bound
	}
	var got []given
	for _, r := range records {
		a := r.Affected[0]
		if !reflect.DeepEqual(r.Scores, []vulnrecord.Score{{Type: "CVSS_V3", Score: vector}}) || r.Rating != "" || r.Claim != vulnrecord.Affects || len(a.Ranges) != 1 {
			t.Errorf("the record is %+v", r)
		}
		got = append(got, given{r.ID, a.Package, r.Advisory, r.Published, r.Modified, a.Ranges[0]})
	}
	rng := func(from, before string) []vulnrecord.Bound {
		return []vulnrecord.Bound{{Kind: vulnrecord.From, Version: from}, {Kind: vulnrecord.Before, Version: before}}
	}
	const pkg, published, modified = "Windows Subsystem for Linux", "2026-10-13T19:21:15Z", "2026-10-29T15:03:57Z"
	want := []given{
		{"CVE-2026-0001", pkg, guidePage + "CVE-2026-0001", published, modified, rng("0", "2.5.10")},
		{"CVE-2026-0002", pkg, guidePage + "CVE-2026-0002", published, modified, rng("2.0.0", "2.7.10")},
		{"CVE-2026-0005", pkg, guidePage + "CVE-2026-0005", published, modified, rng("0", "3.0.1")},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the records are %+v, want %+v", got, want)
	}
	for _, part := range []string{"; 1 left out, their identifiers neither a CVE nor an advisory", "; 1 fixed versions left out, naming neither the package nor the kernel",
		"; 2 not matched, no fixed version kept for them"} {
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
		t.Errorf("at the first version affected: matched %+v, want %+v", matched, wantMatched)
	}
	if at := slices.IndexFunc(units, func(s vulnmatch.System) bool { return s.Name == "WSL 2 kernel" }); at < 0 || units[at].NotJudged != "no record names it" {
		t.Errorf("the kernel's unit is %+v", units)
	}
	before, _ := wslMatchedAt(t, kept, wslHostAt("1.9.9", ""))
	if _, has := before[pkg+" 1.9.9 CVE-2026-0002"]; has || len(before) != 2 {
		t.Errorf("below the first version affected: matched %+v", before)
	}
}

// Keep refuses NVD's pages when they changed while they were fetched, leave
// no vulnerability, or give a CVE a time that is none, a first version that
// is not below its fix, or text a terminal would act on.
func TestKeepRefusesNVDsPages(t *testing.T) {
	entries := nvdEntries()
	undated := nvdOf("CVE-2026-0009", below("2.5.10"))
	undated.CVE.Published = "2026-10-13T19:21:15Z"
	unmodified := nvdOf("CVE-2026-0009", below("2.5.10"))
	unmodified.CVE.Modified = "yesterday"
	inverted := below("2.5.10")
	inverted.From = "2.6.0"
	control := nvdOf("CVE-2026-0009", below("2.5.10"))
	control.CVE.Metrics.V31[0].Data.Vector = "CVSS:3.1/\x1b[2J"
	for name, tt := range map[string]struct {
		fetched []byte
		says    string
	}{
		"a CVE short of the count": {nvdAnswers(t, len(entries)+1, entries), "the pages hold 6 CVEs of the 7 NVD counts"},
		"a CVE on two pages":       {nvdAnswers(t, len(entries)+1, entries, entries[:1]), "CVE CVE-2026-0001 is on two pages"},
		"two counts":               {append(nvdAnswers(t, 2, entries[:1]), nvdAnswers(t, 3, entries[1:2])...), "do not state one count of CVEs"},
		"no count":                 {[]byte(`{"vulnerabilities":[]}`), "do not state one count of CVEs"},
		"no vulnerability":         {nvdAnswers(t, 1, entries[5:]), "NVD gave no vulnerability named by a CVE"},
		"a zoned publish time":     {nvdAnswers(t, 1, []nvdEntry{undated}), "CVE-2026-0009: its published time"},
		"a modified time of none":  {nvdAnswers(t, 1, []nvdEntry{unmodified}), "CVE-2026-0009: its modified time"},
		"a first version above":    {nvdAnswers(t, 1, []nvdEntry{nvdOf("CVE-2026-0009", inverted)}), "is not a version below its fix"},
		"a control character":      {nvdAnswers(t, 1, []nvdEntry{control}), "control character"},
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
	const head = `{"release":"Windows Subsystem for Linux","records":1,"left_ids":0,"left_fixes":0}`
	bad := `{"id":"CVE-2026-0001","published":"2026-10-13T07:00:00Z","modified":"2026-10-14T07:00:00Z","fixes":[{"unit":"package","from":"2.7.10","version":"2.7.10"}]}`
	if _, err := (WSL{}).Check(asRead(gzipped(t, head, bad)), &osfingerprint.OSInfo{OS: "linux", WSL: &osfingerprint.WSL{}}); err == nil || !strings.Contains(err.Error(), "is not a version below its fix") {
		t.Errorf("a first version at its fix was checked: %v", err)
	}
}
