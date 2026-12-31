// internal/dataset/nvd/nvd.go

// Package nvd reads the National Vulnerability Database. Its CVE API is a
// place of a dataset's data: the listing whose count names the pages a
// query's CVEs are in, the pages as a fetch writes them, and each CVE as NVD
// gives it, with what the CVE's own source states it affects. Its yearly
// feeds, which give every CVE in the API's form, are the dataset of the CVEs
// of applications. Every dataset that reads NVD reads it here, so each is
// held to one form and one set of refusals.
package nvd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	// api is the address of NVD's CVE API.
	api = "https://services.nvd.nist.gov/rest/json/cves/2.0"

	// detail is the address of a CVE's page at NVD, before its identifier.
	detail = "https://nvd.nist.gov/vuln/detail/"

	// english is the language of the description that is kept.
	english = "en"

	// Attribution is the notice NVD's terms of use ask a service that uses
	// its API to display, in their words.
	Attribution = "This product uses the NVD API but is not endorsed or certified by the NVD."

	// License is what data fetched from NVD says of its license, which
	// https://www.nist.gov/open/license states of NIST's data: a dataset
	// keeps NVD's description of each CVE.
	License = "Not subject to copyright in the United States, as NIST states of its data; owatch keeps facts of each vulnerability and its description"

	// PageSize is how many CVEs each page asks for, the most NVD gives in
	// one.
	PageSize = 2000

	// publicRequests in publicWindow is the most NVD takes from a client
	// with no API key: "The public rate limit (without an API key) is 5
	// requests in a rolling 30 second window", as
	// https://nvd.nist.gov/developers/start-here states.
	publicRequests = 5
	publicWindow   = 30 * time.Second

	// maxListing bounds the listing, an answer of one CVE: 24 KB for the
	// Windows Subsystem for Linux on 2026-12-05.
	maxListing = 256 << 10

	// Affected is the status of a version a CVE's source states is
	// affected.
	Affected = "affected"

	// rejected is the status of a CVE its source withdrew.
	rejected = "Rejected"

	// timeLayout is how NVD writes a time, with no zone: its documentation
	// states that every time is at zero offset from UTC.
	timeLayout = "2006-01-02T15:04:05.999999999"
)

type (
	// Page is NVD's answer: how many CVEs the query matches, and those of
	// them the page holds.
	Page struct {
		Total *int    `json:"totalResults"`
		Value []Entry `json:"vulnerabilities"`
	}

	// Entry is an entry of a page, which holds one CVE.
	Entry struct {
		CVE CVE `json:"cve"`
	}

	// CVE is a CVE as NVD gives it.
	CVE struct {
		ID        string `json:"id"`
		Published string `json:"published"`
		Modified  string `json:"lastModified"`
		Status    string `json:"vulnStatus"`
		Metrics   struct {
			V31 []Metric `json:"cvssMetricV31"`
			V30 []Metric `json:"cvssMetricV30"`
			V40 []Metric `json:"cvssMetricV40"`
			V2  []Metric `json:"cvssMetricV2"`
		} `json:"metrics"`
		Affected   []Stated `json:"affected"`
		References []struct {
			URL string `json:"url"`
		} `json:"references"`
		Descriptions []struct {
			Lang  string `json:"lang"`
			Value string `json:"value"`
		} `json:"descriptions"`
		Configurations []Configuration `json:"configurations"`
	}

	// Configuration is a set of products NVD's analysts state a CVE applies
	// to, as nodes of CPE matches, joined by its operator where it states
	// one. Negate says it is of what its nodes are not.
	Configuration struct {
		Operator string `json:"operator"`
		Negate   bool   `json:"negate"`
		Nodes    []Node `json:"nodes"`
	}

	// Node is CPE matches joined by an operator, one of which holds under
	// OR and each under AND. Negate says it is of what they are not.
	Node struct {
		Operator string  `json:"operator"`
		Negate   bool    `json:"negate"`
		Matches  []Match `json:"cpeMatch"`
	}

	// Match is a CPE name NVD states of a CVE, with the bounds of the
	// versions it covers where it states them, and whether what it names is
	// vulnerable or only what the vulnerable product runs on or with.
	Match struct {
		Vulnerable     bool   `json:"vulnerable"`
		Criteria       string `json:"criteria"`
		StartIncluding string `json:"versionStartIncluding"`
		StartExcluding string `json:"versionStartExcluding"`
		EndIncluding   string `json:"versionEndIncluding"`
		EndExcluding   string `json:"versionEndExcluding"`
	}

	// Metric is a CVSS score of a CVE.
	Metric struct {
		Data struct {
			Vector string `json:"vectorString"`
		} `json:"cvssData"`
	}

	// Stated is what one source of a CVE states it affects, as NVD carries
	// it from the CVE's record.
	Stated struct {
		Data []Product `json:"affectedData"`
	}

	// Product is a product a CVE's source states it affects, by the vendor
	// and name the source gives it, with the versions it states and the
	// status of every version it does not.
	Product struct {
		Vendor   string    `json:"vendor"`
		Product  string    `json:"product"`
		Default  string    `json:"defaultStatus"`
		Versions []Version `json:"versions"`
	}

	// Version is versions of a product a source states: the version, or the
	// one they begin at, their status, the version they end before or at,
	// where it states one, and how it says its versions are ordered.
	Version struct {
		Version string `json:"version"`
		Status  string `json:"status"`
		Before  string `json:"lessThan"`
		AtMost  string `json:"lessThanOrEqual"`
		Type    string `json:"versionType"`
	}
)

// Place is NVD as a place of a dataset's data: the CVEs that are not
// rejected and match query, a query string NVD's API reads as it is written,
// with standing, what holding them says of the data, held to maxBytes in no
// more than maxPages pages. The listing asks for one CVE, whose answer states
// how many there are; a count of none refuses the listing, saying none, what
// it was asked for. Its terms are License and Attribution. Every request is held to the rate NVD takes without an
// API key.
func Place(query, standing string, maxPages int, maxBytes int64, none string) dataset.Place {
	list := func(r io.Reader, at *url.URL) ([]string, error) { return listPages(r, at, maxPages, none) }
	return dataset.Place{URL: api + "?noRejected&resultsPerPage=1&" + query, Standing: standing, MaxBytes: maxBytes,
		Pages:   &dataset.Pages{MaxBytes: maxListing, MaxPages: maxPages, List: list},
		License: License, Attribution: Attribution, Rate: dataset.Rate{Requests: publicRequests, Per: publicWindow}}
}

// listPages reads NVD's count of the query's CVEs for the pages that hold
// them, each asking for PageSize from where the one before ended. A count of
// none, and one more than maxPages may hold, are refused.
func listPages(r io.Reader, at *url.URL, maxPages int, none string) ([]string, error) {
	var l Page
	if err := json.NewDecoder(r).Decode(&l); err != nil {
		return nil, fmt.Errorf("not NVD's answer: %w", err)
	}
	switch {
	case l.Total == nil:
		return nil, errors.New("NVD's answer states no count of CVEs")
	case *l.Total <= 0:
		return nil, errors.New("NVD counts no CVE " + none)
	case *l.Total > maxPages*PageSize:
		return nil, fmt.Errorf("NVD counts %d CVEs, more than the %d pages of %d it may take hold", *l.Total, maxPages, PageSize)
	}
	var pages []string
	for start := 0; start < *l.Total; start += PageSize {
		q := at.Query()
		q.Set("resultsPerPage", strconv.Itoa(PageSize))
		q.Set("startIndex", strconv.Itoa(start))
		u := *at
		u.RawQuery = q.Encode()
		pages = append(pages, u.String())
	}
	return pages, nil
}

// pages is NVD's pages of CVEs.
var pages = dataset.CountedPages[Page, Entry]{Source: "NVD", Whose: "NVD's", Entry: "CVE",
	Total: func(pg Page) *int { return pg.Total }, Entries: func(pg Page) []Entry { return pg.Value }, ID: func(e Entry) string { return e.CVE.ID }}

// Read reads NVD's pages as they were fetched and gives each CVE to add, as
// dataset.CountedPages reads them.
func Read(fetched io.ReaderAt, size int64, add func(CVE) error) error {
	return pages.Read(fetched, size, func(e Entry) error { return add(e.CVE) })
}

// Times are when the CVE was published and last modified, in UTC, as NVD
// writes them. A time in any other form refuses the CVE.
func (c CVE) Times() (published, modified time.Time, err error) {
	published, err = time.Parse(timeLayout, c.Published)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("its published time %q is not a time", dataset.Printable(c.Published))
	}
	modified, err = time.Parse(timeLayout, c.Modified)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("its modified time %q is not a time", dataset.Printable(c.Modified))
	}
	return published, modified, nil
}

// Description is the first description the CVE states in English, or none.
func (c CVE) Description() string {
	for _, d := range c.Descriptions {
		if d.Lang == english {
			return d.Value
		}
	}
	return ""
}

// Detail is the address of the page of the CVE named id at NVD, where its
// description is read.
func Detail(id string) string { return detail + id }

// Scores are the CVSS vectors the CVE states, each once, as scores of their
// types: those of v3.1, v3.0, and v4.0, each of the version it opens as, and
// then those of v2.0, which state no version and are told by where NVD
// gives them. A vector under a version it does not open as is not given.
func (c CVE) Scores() []vulnrecord.Score {
	var scores []vulnrecord.Score
	add := func(s vulnrecord.Score) {
		if !slices.Contains(scores, s) {
			scores = append(scores, s)
		}
	}
	for _, stated := range []struct {
		metrics []Metric
		as      string
	}{{c.Metrics.V31, vulnrecord.ScoreCVSS3}, {c.Metrics.V30, vulnrecord.ScoreCVSS3}, {c.Metrics.V40, vulnrecord.ScoreCVSS4}} {
		for _, m := range stated.metrics {
			if s, ok := vulnrecord.CVSS(m.Data.Vector); ok && s.Type == stated.as {
				add(s)
			}
		}
	}
	for _, m := range c.Metrics.V2 {
		if _, versioned := vulnrecord.CVSS(m.Data.Vector); !versioned && m.Data.Vector != "" {
			add(vulnrecord.Score{Type: vulnrecord.ScoreCVSS2, Score: m.Data.Vector})
		}
	}
	return scores
}
