// internal/dataset/nvd/nvd_test.go

package nvd

import (
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The answers below are written for the tests in the form NVD's CVE API
// answers a query; none is a copy of NVD's data.

// apple is the query of the CVEs Apple assigned, as a dataset asks NVD.
const apple = "sourceIdentifier=product-security@apple.com"

// A place is NVD's listing of the query's CVEs that are not rejected, one at
// a time, with the standing, limit, and attribution given, held to the 5
// requests in 30 seconds NVD takes without an API key; its listing names
// a page of PageSize for every PageSize the count holds, each the query from
// where the one before ended.
func TestPlace(t *testing.T) {
	p := Place(apple, "from NVD", 4, 64<<20, "that Apple assigned")
	if p.URL != "https://services.nvd.nist.gov/rest/json/cves/2.0?noRejected&resultsPerPage=1&"+apple ||
		p.Standing != "from NVD" || p.MaxBytes != 64<<20 || p.Attribution != Attribution || p.License != License || !strings.Contains(License, "Not subject to copyright in the United States") ||
		p.Pages == nil || p.Pages.MaxPages != 4 || p.Pages.MaxBytes != maxListing || p.Rate.Requests != 5 || p.Rate.Per != 30*time.Second {
		t.Fatalf("the place is %+v", p)
	}
	at, err := url.Parse(p.URL)
	if err != nil {
		t.Fatal(err)
	}
	pages, err := p.Pages.List(strings.NewReader(`{"totalResults":7745,"vulnerabilities":[]}`), at)
	if err != nil || len(pages) != 4 {
		t.Fatalf("listed %q, %v", pages, err)
	}
	for i, page := range pages {
		u, err := url.Parse(page)
		if err != nil || u.Host != at.Host || u.Path != at.Path {
			t.Fatalf("page %q, %v", page, err)
		}
		if q := u.Query(); q.Get("sourceIdentifier") != "product-security@apple.com" || !q.Has("noRejected") ||
			q.Get("resultsPerPage") != "2000" || q.Get("startIndex") != strconv.Itoa(i*PageSize) {
			t.Errorf("page %d is %s", i, page)
		}
	}
	for name, tt := range map[string]struct{ listing, says string }{
		"no CVE":        {`{"totalResults":0,"vulnerabilities":[]}`, "NVD counts no CVE that Apple assigned"},
		"no count":      {`{"vulnerabilities":[]}`, "states no count of CVEs"},
		"too many CVEs": {`{"totalResults":8001,"vulnerabilities":[]}`, "NVD counts 8001 CVEs, more than the 4 pages of 2000"},
		"not JSON":      {`<html>`, "not NVD's answer"},
	} {
		if _, err := p.Pages.List(strings.NewReader(tt.listing), at); err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: listed, %v; want a refusal saying %q", name, err, tt.says)
		}
	}
}

// Read gives each CVE of NVD's pages, with what its source states it
// affects, its times in UTC, its first CVSS version 3 vector, and its first
// description in English, read at its page at NVD; a time in another form is
// refused, naming which.
func TestRead(t *testing.T) {
	fetched := `{"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","published":"2026-11-09T19:15:46.153","lastModified":"2026-11-12T02:00:01.5",` +
		`"descriptions":[{"lang":"es","value":"Un fallo."},{"lang":"en","value":"A flaw."},{"lang":"en","value":"Another."}],` +
		`"metrics":{"cvssMetricV31":[{"cvssData":{"vectorString":"CVSS:3.1/AV:N"}}]},` +
		`"affected":[{"affectedData":[{"product":"macOS","versions":[{"status":"affected","lessThan":"15.8.3"},{"status":"affected","lessThan":"26.7.3"}]}]}]}}]}` + "\n" +
		`{"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2026-0002","published":"2026-11-09T19:15:46","lastModified":"2026-11-09T19:15:46",` +
		`"metrics":{"cvssMetricV30":[{"cvssData":{"vectorString":"CVSS:3.0/AV:L"}}]}}}]}`
	var got []CVE
	if err := Read(strings.NewReader(fetched), int64(len(fetched)), func(c CVE) error {
		got = append(got, c)
		return nil
	}); err != nil || len(got) != 2 {
		t.Fatalf("read %+v, %v", got, err)
	}
	first := got[0]
	if first.ID != "CVE-2026-0001" || first.Vector() != "CVSS:3.1/AV:N" || got[1].Vector() != "CVSS:3.0/AV:L" ||
		len(first.Affected) != 1 || !slices.Equal(first.Affected[0].Data[0].Versions, []Version{{Status: Affected, Before: "15.8.3"}, {Status: Affected, Before: "26.7.3"}}) {
		t.Errorf("the first CVE is %+v", first)
	}
	published, modified, err := first.Times()
	if err != nil || !published.Equal(time.Date(2026, 11, 9, 19, 15, 46, 153e6, time.UTC)) || !modified.Equal(time.Date(2026, 11, 12, 2, 0, 1, 5e8, time.UTC)) {
		t.Errorf("the times are %v and %v, %v", published, modified, err)
	}
	for name, c := range map[string]CVE{
		"its published time": {Published: "2026-11-09T19:15:46Z", Modified: "2026-11-09T19:15:46"},
		"its modified time":  {Published: "2026-11-09T19:15:46", Modified: "yesterday"},
	} {
		if _, _, err := c.Times(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: gave %v", name, err)
		}
	}
	if (CVE{}).Vector() != "" {
		t.Error("a CVE with no score gave a vector")
	}
	if first.Description() != "A flaw." || got[1].Description() != "" {
		t.Errorf("the descriptions are %q and %q", first.Description(), got[1].Description())
	}
	if Detail("CVE-2026-0001") != "https://nvd.nist.gov/vuln/detail/CVE-2026-0001" {
		t.Errorf("the page of a CVE is %q", Detail("CVE-2026-0001"))
	}
}
