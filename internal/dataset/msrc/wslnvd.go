// internal/dataset/msrc/wslnvd.go

package msrc

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
)

const (
	// nvdCPE is the product NVD names the Windows Subsystem for Linux by,
	// and nvdProduct what the criteria of a match of it begins with.
	nvdCPE     = "cpe:2.3:a:microsoft:windows_subsystem_for_linux"
	nvdProduct = nvdCPE + ":"

	// nvdListing is NVD's first CVE of the product, whose answer states how
	// many there are: nine on 2026-12-05, 24 KB in one page.
	nvdListing = "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1&virtualMatchString=" + nvdCPE

	// nvdStanding is what holding data fetched from NVD says of it.
	nvdStanding = "fetched from the National Vulnerability Database, as the Security Update Guide's address answers that it is gone; " +
		"NVD names no fix of Microsoft's WSL 2 kernel, and states no fixed version for some vulnerabilities the guide does"

	// nvdAttribution is the notice NVD's terms of use ask a service that
	// uses its API to display, in their words. The terms state no license of
	// the data, as the guide's state none, so the place states the origin's.
	nvdAttribution = "This product uses the NVD API but is not endorsed or certified by the NVD."

	// nvdPageSize is how many CVEs each page asks for, the most NVD gives in
	// one, and maxNVDPages, maxNVDListing, and maxNVDFetched bound the
	// pages, the listing, and what the pages hold.
	nvdPageSize   = 2000
	maxNVDPages   = 2
	maxNVDListing = 256 << 10
	maxNVDFetched = 8 << 20

	// nvdTime is how NVD writes a time, in UTC with no zone, as the time its
	// answer states of itself agrees with the Date its response is sent at.
	nvdTime = "2006-01-02T15:04:05.999999999"
)

type (
	// nvdPage is NVD's answer: how many CVEs the query matches, and those of
	// them the page holds.
	nvdPage struct {
		Total *int       `json:"totalResults"`
		Value []nvdEntry `json:"vulnerabilities"`
	}

	// nvdEntry is an entry of a page, which holds one CVE.
	nvdEntry struct {
		CVE nvdCVE `json:"cve"`
	}

	// nvdCVE is a CVE as NVD gives it.
	nvdCVE struct {
		ID        string `json:"id"`
		Published string `json:"published"`
		Modified  string `json:"lastModified"`
		Metrics   struct {
			V31 []nvdMetric `json:"cvssMetricV31"`
			V30 []nvdMetric `json:"cvssMetricV30"`
		} `json:"metrics"`
		Configurations []struct {
			Nodes []struct {
				Matches []nvdMatch `json:"cpeMatch"`
			} `json:"nodes"`
		} `json:"configurations"`
		References []struct {
			URL string `json:"url"`
		} `json:"references"`
	}

	// nvdMetric is a CVSS score of a CVE.
	nvdMetric struct {
		Data struct {
			Vector string `json:"vectorString"`
		} `json:"cvssData"`
	}

	// nvdMatch is the versions of a product a CVE affects.
	nvdMatch struct {
		Vulnerable bool   `json:"vulnerable"`
		Criteria   string `json:"criteria"`
		From       string `json:"versionStartIncluding"`
		After      string `json:"versionStartExcluding"`
		Before     string `json:"versionEndExcluding"`
	}
)

// nvdPlace is NVD as a second place of the rows.
func nvdPlace() dataset.Place {
	return dataset.Place{URL: nvdListing, Standing: nvdStanding, MaxBytes: maxNVDFetched,
		Pages:       &dataset.Pages{MaxBytes: maxNVDListing, MaxPages: maxNVDPages, List: listNVD},
		Attribution: nvdAttribution}
}

// listNVD reads NVD's count of the product's CVEs for the pages that hold
// them, each asking for nvdPageSize from where the one before ended. A count
// of none, and one more than the pages may hold, are refused.
func listNVD(r io.Reader, at *url.URL) ([]string, error) {
	var l nvdPage
	if err := json.NewDecoder(r).Decode(&l); err != nil {
		return nil, fmt.Errorf("not NVD's answer: %w", err)
	}
	switch {
	case l.Total == nil:
		return nil, errors.New("NVD's answer states no count of CVEs")
	case *l.Total <= 0:
		return nil, errors.New("NVD counts no CVE of the Windows Subsystem for Linux")
	case *l.Total > maxNVDPages*nvdPageSize:
		return nil, fmt.Errorf("NVD counts %d CVEs, more than the %d pages of %d it may take hold", *l.Total, maxNVDPages, nvdPageSize)
	}
	var pages []string
	for start := 0; start < *l.Total; start += nvdPageSize {
		q := at.Query()
		q.Set("resultsPerPage", strconv.Itoa(nvdPageSize))
		q.Set("startIndex", strconv.Itoa(start))
		u := *at
		u.RawQuery = q.Encode()
		pages = append(pages, u.String())
	}
	return pages, nil
}

// nvdPages is NVD's pages of CVEs.
var nvdPages = paged[nvdPage, nvdEntry]{source: "NVD", whose: "NVD's", entry: "CVE",
	total: func(pg nvdPage) *int { return pg.Total }, entries: func(pg nvdPage) []nvdEntry { return pg.Value }, id: func(e nvdEntry) string { return e.CVE.ID }}

// keepNVD reads NVD's pages of the product's CVEs and writes them as Keep
// keeps the guide's rows, so what is kept is read alike wherever it came
// from.
func keepNVD(fetched io.ReaderAt, size int64, w io.Writer) error {
	head := wslHeader{Release: wslRelease}
	var records []wslKept
	err := readCounted(fetched, size, nvdPages, func(e nvdEntry) error {
		c := e.CVE
		k, left, ok, err := c.wslKept()
		switch {
		case err != nil:
			return fmt.Errorf("%s: %w", dataset.Printable(c.ID), err)
		case !ok:
			head.LeftIDs++
			return nil
		}
		head.LeftFixes += left
		records = append(records, k)
		return nil
	})
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return errors.New("NVD gave no vulnerability named by a CVE")
	}
	head.Records = len(records)
	return writeKept(w, head, records)
}

// wslKept is the CVE as owatch keeps it, with how many of its fixed versions
// were left out, or not ok when its identifier is no CVE. Each range of the
// product that ends before a version is a fix of the package at that
// version, from the first version the range states where it states one. A
// range that states no such end, or that starts after a version, names no
// fix owatch can state, and a CVE with no other is kept with none. NVD writes its times in UTC with no zone, which are kept with it.
func (c nvdCVE) wslKept() (wslKept, int, bool, error) {
	if !dataset.ValidCVE(c.ID) {
		return wslKept{}, 0, false, nil
	}
	published, err := time.Parse(nvdTime, c.Published)
	if err != nil {
		return wslKept{}, 0, false, fmt.Errorf("its published time %q is not a time", dataset.Printable(c.Published))
	}
	modified, err := time.Parse(nvdTime, c.Modified)
	if err != nil {
		return wslKept{}, 0, false, fmt.Errorf("its modified time %q is not a time", dataset.Printable(c.Modified))
	}
	k := wslKept{ID: c.ID, Published: published.Format(time.RFC3339), Modified: modified.Format(time.RFC3339), Vector: c.vector()}
	var left int
	k.Fixes, left = c.fixes()
	_, _, err = k.valid()
	return k, left, true, err
}

// vector is the first CVSS version 3 vector the CVE states, or none.
func (c nvdCVE) vector() string {
	for _, m := range append(c.Metrics.V31, c.Metrics.V30...) {
		if strings.HasPrefix(m.Data.Vector, "CVSS:3") {
			return m.Data.Vector
		}
	}
	return ""
}

// fixes are the fixes of the package the CVE's ranges of the product state,
// each with the first reference that is an address, and how many ends were
// left out, not three numbers.
func (c nvdCVE) fixes() ([]wslFix, int) {
	advisory := ""
	for _, r := range c.References {
		if advisory = address(r.URL); advisory != "" {
			break
		}
	}
	var fixes []wslFix
	left := 0
	for _, conf := range c.Configurations {
		for _, node := range conf.Nodes {
			for _, m := range node.Matches {
				_, ok := unitOf(article{Build: m.Before})
				switch {
				case !m.Vulnerable || !strings.HasPrefix(m.Criteria, nvdProduct) || m.Before == "" || m.After != "":
				case !ok:
					left++
				default:
					fixes = append(fixes, wslFix{Unit: unitPackage, From: m.From, Version: m.Before, URL: advisory})
				}
			}
		}
	}
	return fixes, left
}
