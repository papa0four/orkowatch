// internal/dataset/msrc/wslnvd.go

package msrc

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
)

const (
	// nvdCPE is the product NVD names the Windows Subsystem for Linux by,
	// which it also names the Visual Studio Code WSL extension by, and
	// nvdProductName what the name of a product of WSL holds as the CVE's
	// own source states it, the words the guide's products are picked by.
	// nvdAffected is the status of a version a source states is affected.
	nvdCPE         = "cpe:2.3:a:microsoft:windows_subsystem_for_linux"
	nvdProductName = "Subsystem for Linux"
	nvdAffected    = "affected"

	// nvdListing is NVD's first CVE of the product that is not rejected,
	// whose answer states how many there are: nine on 2026-12-05, 24 KB in
	// one page.
	nvdListing = "https://services.nvd.nist.gov/rest/json/cves/2.0?noRejected&resultsPerPage=1&virtualMatchString=" + nvdCPE

	// nvdStanding is what holding data fetched from NVD says of it.
	nvdStanding = "fetched from the National Vulnerability Database, as the Security Update Guide's address answers that it is gone; " +
		"a fix of Microsoft's WSL 2 kernel is not told from the package's there, and is left out"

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

	// nvdTime is how NVD writes a time, with no zone: its documentation
	// states that every time is at zero offset from UTC.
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
		Affected []struct {
			Data []nvdProduct `json:"affectedData"`
		} `json:"affected"`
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

	// nvdProduct is a product a CVE's source states it affects, by the name
	// the source gives it, with the versions it states.
	nvdProduct struct {
		Product  string       `json:"product"`
		Versions []nvdVersion `json:"versions"`
	}

	// nvdVersion is versions of a product a source states: their status,
	// and the version they end before, where it states one.
	nvdVersion struct {
		Status string `json:"status"`
		Before string `json:"lessThan"`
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
			head.LeftIDs += invalidID(c.ID)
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
// were left out, or not ok when its identifier is no CVE or the products its
// source states name none of WSL, as NVD names the Visual Studio Code WSL
// extension by WSL's own product. A CVE whose source states no product at
// all is kept with no fix. NVD writes its times in UTC with no zone, which
// are kept with it.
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
	fixes, left, named := c.fixes()
	if !named && len(c.Affected) > 0 {
		return wslKept{}, 0, false, nil
	}
	k.Fixes = fixes
	_, _, err = k.valid()
	return k, left, true, err
}

// invalidID is 1 when id is no CVE, and 0 otherwise, so a CVE left out as
// another product's is not counted as an identifier left out.
func invalidID(id string) int {
	if dataset.ValidCVE(id) {
		return 0
	}
	return 1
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

// fixes are the fixes of the package that the CVE's own source states, in
// the affected object NVD carries from it, each once, and how many were
// left out, not three numbers; named is whether any product it states is one of WSL, as
// the guide names them. Each version of such a product the source marks
// affected below a version is a fix at that version, with the first
// reference that is an address. The version it states the range from is the
// product's base, as the guide's rows state one, and no first version
// affected, so it is not kept.
func (c nvdCVE) fixes() (fixes []wslFix, left int, named bool) {
	advisory := ""
	for _, r := range c.References {
		if advisory = address(r.URL); advisory != "" {
			break
		}
	}
	var out []string
	for _, stated := range c.Affected {
		for _, product := range stated.Data {
			if !strings.Contains(product.Product, nvdProductName) {
				continue
			}
			named = true
			for _, v := range product.Versions {
				fix := wslFix{Unit: unitPackage, Version: v.Before, URL: advisory}
				_, ok := unitOf(article{Build: v.Before})
				switch {
				case v.Status != nvdAffected || v.Before == "" || slices.Contains(fixes, fix) || slices.Contains(out, v.Before):
				case !ok:
					out = append(out, v.Before)
				default:
					fixes = append(fixes, fix)
				}
			}
		}
	}
	return fixes, len(out), named
}
