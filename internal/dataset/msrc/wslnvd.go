// internal/dataset/msrc/wslnvd.go

package msrc

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/nvd"
)

const (
	// nvdCPE is the product NVD names the Windows Subsystem for Linux by,
	// which it also names the Visual Studio Code WSL extension by, and
	// nvdProductName what the name of a product of WSL holds as the CVE's
	// own source states it, the words the guide's products are picked by.
	nvdCPE         = "cpe:2.3:a:microsoft:windows_subsystem_for_linux"
	nvdProductName = "Subsystem for Linux"

	// nvdStanding is what holding data fetched from NVD says of it.
	nvdStanding = "fetched from the National Vulnerability Database, as the Security Update Guide's address answers that it is gone; " +
		"a fix of Microsoft's WSL 2 kernel is not told from the package's there, and is left out"

	// nvdLicense is what data fetched from NVD says of its license, as it
	// keeps NVD's description where the guide's keeps a title.
	nvdLicense = "No license stated for the data; owatch keeps facts of each vulnerability and its description"

	// maxNVDPages and maxNVDFetched bound the pages of the product's CVEs,
	// nine in one page of 24 KB on 2026-12-05, and what they hold.
	maxNVDPages   = 2
	maxNVDFetched = 8 << 20
)

// nvdPlace is NVD as a second place of the rows: the CVEs of the product it
// names WSL by. Its terms are NVD's attribution and no license, since NVD's
// terms state none, as the guide's state none.
func nvdPlace() dataset.Place {
	place := nvd.Place("virtualMatchString="+nvdCPE, nvdStanding, maxNVDPages, maxNVDFetched, "of the Windows Subsystem for Linux")
	place.License = nvdLicense
	return place
}

// nvdListing is the address of NVD's listing of the product's CVEs, which
// what was fetched from there was fetched from.
var nvdListing = nvdPlace().URL

// keepNVD reads NVD's pages of the product's CVEs and writes them as Keep
// keeps the guide's rows, so what is kept is read alike wherever it came
// from.
func keepNVD(fetched io.ReaderAt, size int64, w io.Writer) error {
	head := wslHeader{Format: wslFormat, Release: wslRelease}
	var records []wslKept
	err := nvd.Read(fetched, size, func(c nvd.CVE) error {
		k, left, ok, err := wslKeptOf(c, &head.Undescribed)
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
	return dataset.WriteKept(w, head, records)
}

// wslKeptOf is c as owatch keeps it, with how many of its fixed versions
// were left out, or not ok when its identifier is no CVE or the products its
// source states name none of WSL, as NVD names the Visual Studio Code WSL
// extension by WSL's own product. A CVE whose source states no product at
// all is kept with no fix. NVD writes its times in UTC with no zone, which
// are kept with it. It is described by NVD's description in English, read at
// its page at NVD; one that cannot be kept is counted in undescribed.
func wslKeptOf(c nvd.CVE, undescribed *dataset.Undescribed) (wslKept, int, bool, error) {
	if !dataset.ValidCVE(c.ID) {
		return wslKept{}, 0, false, nil
	}
	published, modified, err := c.Times()
	if err != nil {
		return wslKept{}, 0, false, err
	}
	k := wslKept{ID: c.ID, Published: published.Format(time.RFC3339), Modified: modified.Format(time.RFC3339), Vector: c.Vector()}
	fixes, left, named := wslFixes(c)
	if !named && len(c.Affected) > 0 {
		return wslKept{}, 0, false, nil
	}
	k.Fixes = fixes
	k.Description = describedAt(c.Description(), nvd.Detail(c.ID), undescribed)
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

// wslFixes are the fixes of the package that c's own source states, in
// the affected object NVD carries from it, each once, and how many were
// left out, not three numbers; named is whether any product it states is one of WSL, as
// the guide names them. Each version of such a product the source marks
// affected below a version is a fix at that version, with the first
// reference that is an address. The version it states the range from is the
// product's base, as the guide's rows state one, and no first version
// affected, so it is not kept.
func wslFixes(c nvd.CVE) (fixes []wslFix, left int, named bool) {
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
				case v.Status != nvd.Affected || v.Before == "" || slices.Contains(fixes, fix) || slices.Contains(out, v.Before):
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
