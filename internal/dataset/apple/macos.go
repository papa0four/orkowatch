// internal/dataset/apple/macos.go

// Package apple is Apple's security releases of macOS as a dataset: the CVEs
// each release fixes, as Apple's advisory of it states them, read as CSAF
// where Apple publishes it and as the advisory's page where it does not, or
// as Apple's CVE records give them through the National Vulnerability
// Database when Apple's releases page answers that it is gone; kept in a form
// that names no source, and given to matching as records of the host's
// macOS.
package apple

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/nvd"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/pkgversion"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	id = "apple-macos"

	// releasesPage is Apple's list of its security releases, each a row
	// naming the release, what it is available for, and when it was
	// released, and linking its advisory: 345 rows on 2026-12-06, 84 of them
	// a release of macOS with an advisory, back to 2024-01-22.
	releasesPage = "https://support.apple.com/en-us/100100"

	// advisoryPrefix and csafPrefix are where Apple publishes an advisory,
	// by its number, as a page and as CSAF 2.1. Apple publishes no index of
	// its CSAF files, and none of an advisory before 2026-09-14.
	advisoryPrefix = "https://support.apple.com/en-us/"
	csafPrefix     = "https://support.apple.com/content/dam/edam/applecare/images/en_US/otherassets/security/"
	csafSuffix     = ".json"

	// sourceQuery is the query of NVD's CVE API for the CVEs Apple
	// assigned: 7,745 on 2026-12-06, 3,868 of them naming macOS.
	sourceQuery = "sourceIdentifier=product-security@apple.com"

	// maxListing bounds the releases page, 291 KB on 2026-12-06, and
	// maxAdvisories the advisories it may name, 84; maxFetched what they,
	// up to 471 KB each as CSAF, or NVD's pages, 38 MB in four, may hold;
	// maxNVDPages the pages of NVD's; and maxKept and maxExpanded what is
	// kept, compressed and expanded.
	maxListing    = 1 << 20
	maxAdvisories = 256
	maxFetched    = 128 << 20
	maxNVDPages   = 8
	maxKept       = 4 << 20
	maxExpanded   = 32 << 20

	// release is what the data is of, the name its records give the unit.
	release = "macOS"

	// keptFormat is the form Keep keeps the data in.
	keptFormat = 1

	// The places what is kept came from, as its header names them.
	fromAdvisories = "advisories"
	fromNVD        = "nvd"

	license     = "No license stated for the data; owatch keeps facts of each vulnerability alone"
	attribution = "Apple security releases, " + releasesPage

	// nvdStanding is what holding data fetched from NVD says of it.
	nvdStanding = "fetched from the National Vulnerability Database, as Apple's security releases page answers that it is gone; " +
		"the CVEs of open source Apple ships, which Apple did not assign, are not there"

	// hosts is the hosts the dataset is for, as a refusal names them.
	hosts = "apple-macos is for macOS hosts"

	// titlePrefix opens the title of every advisory of a release.
	titlePrefix = "About the security content of "

	// pageDate is how an advisory's page writes a date.
	pageDate = "January 2, 2006"
)

var (
	// releaseName is a release of macOS as Apple names one: macOS, the
	// name of its major release, and its version, as macOS Sequoia 15.8.3.
	releaseName = regexp.MustCompile(`^(macOS(?: [A-Z][A-Za-z]*)+) (\d+(?:\.\d+){0,2})$`)

	// advisoryNumber is the number an advisory's addresses end in.
	advisoryNumber = regexp.MustCompile(`^[0-9]{1,12}$`)

	// The parts of the releases page and an advisory's page that are read:
	// a row and its cells, a cell's link, a heading of an advisory, its date
	// of release and of last revision, and a paragraph that opens with a
	// CVE, as each fix's does.
	rowPattern      = regexp.MustCompile(`(?s)<tr>(.*?)</tr>`)
	cellPattern     = regexp.MustCompile(`(?s)<td[^>]*>(.*?)</td>`)
	linkPattern     = regexp.MustCompile(`<a href="([^"]+)"[^>]*>([^<]*)</a>`)
	headingPattern  = regexp.MustCompile(`(?s)<h2[^>]*>\s*([^<]+?)\s*</h2>`)
	releasedPattern = regexp.MustCompile(`Released ([A-Z][a-z]+ [0-9]{1,2}, [0-9]{4})`)
	revisedPattern  = regexp.MustCompile(`itemprop=['"]datePublished['"]>\s*([A-Z][a-z]+ [0-9]{1,2}, [0-9]{4})`)
	cvePattern      = regexp.MustCompile(`<p[^>]*>\s*(CVE-[0-9]{4}-[0-9]{4,19})\b`)
)

type (
	// MacOS is Apple's security releases of macOS as a dataset of a macOS
	// host.
	MacOS struct{}

	// header opens what is kept: its form, where it came from, how many
	// advisories were read and how many of them as their page, how many
	// vulnerabilities follow, and how many CVEs and fixed versions the
	// source gave that were left out.
	header struct {
		Format     int    `json:"format"`
		From       string `json:"from"`
		Advisories int    `json:"advisories,omitempty"`
		AsPage     int    `json:"as_page,omitempty"`
		Records    int    `json:"records"`
		LeftIDs    int    `json:"left_ids"`
		LeftFixes  int    `json:"left_fixes"`
	}

	// kept is a vulnerability as owatch keeps it: its CVE, when it was first
	// published and last changed, its CVSS version 3 vector where the source
	// states one, and the releases that fix it.
	kept struct {
		ID        string `json:"id"`
		Published string `json:"published"`
		Modified  string `json:"modified"`
		Vector    string `json:"vector,omitempty"`
		Fixes     []fix  `json:"fixes"`
	}

	// fix is a release of macOS that fixes a kept vulnerability: its
	// version, and the number of Apple's advisory of it, where the source
	// names one.
	fix struct {
		Version  string `json:"version"`
		Advisory string `json:"advisory,omitempty"`
	}

	// advisory is what Keep reads of one of Apple's advisories: its number,
	// the release it is of, when it was released and last revised, and the
	// CVEs it fixes, with how many of its entries were left out.
	advisory struct {
		number   string
		version  string
		released time.Time
		revised  time.Time
		cves     []string
		left     int
	}
)

// ID names the dataset.
func (MacOS) ID() string { return id }

// AppliesTo reports whether host is a macOS host.
func (MacOS) AppliesTo(host *osfingerprint.OSInfo) bool {
	return host != nil && host.OS == osfingerprint.OSDarwin
}

// Gives is what the dataset gives a run.
func (MacOS) Gives() string { return "matching of the macOS release" }

// MaxBytes is the most what is kept may hold, compressed.
func (MacOS) MaxBytes() int64 { return maxKept }

// FetchMaxBytes is the most the advisories, or NVD's pages, may hold.
func (MacOS) FetchMaxBytes() int64 { return maxFetched }

// Manager is the manager of the unit the records name, ordered as Apple
// numbers macOS.
func (MacOS) Manager() string { return softwarelist.ManagerMacOS }

// Combining is how records combine: a version that has reached a fix of a
// vulnerability has it.
func (MacOS) Combining() vulnrecord.Combining { return vulnrecord.FixClears }

// Release is the major release of macOS host runs, whose records a match
// of host reads.
func (d MacOS) Release(host *osfingerprint.OSInfo) (string, error) {
	if !d.AppliesTo(host) {
		return "", errors.New(hosts)
	}
	major, err := majorOf(host.PlatformVersion)
	if err != nil {
		return "", err
	}
	return release + " " + major, nil
}

// Systems is macOS at the version host's fingerprint states, or macOS as not
// judged where it states none, or one that is no version of macOS.
func (d MacOS) Systems(host *osfingerprint.OSInfo) ([]softwarelist.SoftwareEntry, []vulnmatch.System) {
	if !d.AppliesTo(host) {
		return nil, nil
	}
	switch _, err := majorOf(host.PlatformVersion); {
	case host.PlatformVersion == "":
		return nil, []vulnmatch.System{{Name: release, NotJudged: "its version is not stated"}}
	case err != nil:
		return nil, []vulnmatch.System{{Name: release, Installed: host.PlatformVersion, NotJudged: "its version is not one Apple numbers macOS by"}}
	}
	return []softwarelist.SoftwareEntry{{Name: release, Version: host.PlatformVersion, Manager: softwarelist.ManagerMacOS}}, nil
}

// majorOf is the major release version is of, or an error when version is
// no version of macOS.
func majorOf(version string) (string, error) {
	if _, err := pkgversion.MacOS(version, version); err != nil {
		return "", err
	}
	return majorPart(version), nil
}

// majorPart is the first number of version, a version of macOS read as one.
func majorPart(version string) string {
	major, _, _ := strings.Cut(version, ".")
	return major
}

// Origin is Apple's releases page, which names the advisories of macOS that
// are fetched as its pages: each as CSAF, and as its page where Apple answers
// that it publishes none. Then NVD's CVEs Apple assigned, tried when the
// releases page answers that it holds nothing there. It is the same for every
// host the dataset applies to.
func (MacOS) Origin(*osfingerprint.OSInfo) dataset.Origin {
	return dataset.Origin{
		URL:         releasesPage,
		MaxBytes:    maxFetched,
		Pages:       &dataset.Pages{MaxBytes: maxListing, MaxPages: maxAdvisories, List: listAdvisories, Otherwise: asPage},
		Elsewhere:   []dataset.Place{nvdPlace()},
		License:     license,
		Attribution: attribution,
	}
}

// nvdPlace is NVD as the second place of the data: the CVEs Apple assigned.
func nvdPlace() dataset.Place {
	return nvd.Place(sourceQuery, nvdStanding, maxNVDPages, maxFetched, "that Apple assigned")
}

// listAdvisories reads Apple's releases page for the advisories of macOS:
// each row whose name is a release of macOS, linked to its advisory, read as
// CSAF. What a row is available for is not read: a major release's first
// row names the Macs it runs on, where a later one names the release. A row
// of a release with no advisory names none, and is passed over. A page that
// names no advisory of macOS, or one twice, is refused.
func listAdvisories(r io.Reader, _ *url.URL) ([]string, error) {
	page, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var pages []string
	seen := map[string]bool{}
	for _, row := range rowPattern.FindAllStringSubmatch(string(page), -1) {
		number, ok := rowAdvisory(row[1])
		switch {
		case !ok:
			continue
		case seen[number]:
			return nil, fmt.Errorf("the releases page names advisory %s twice", number)
		}
		seen[number] = true
		pages = append(pages, csafPrefix+number+csafSuffix)
	}
	if len(pages) == 0 {
		return nil, errors.New("the releases page names no advisory of macOS")
	}
	return pages, nil
}

// rowAdvisory is the number of the advisory row links, where its first cell
// names a release of macOS.
func rowAdvisory(row string) (string, bool) {
	cell := cellPattern.FindStringSubmatch(row)
	if cell == nil {
		return "", false
	}
	link := linkPattern.FindStringSubmatch(cell[1])
	if link == nil || !releaseName.MatchString(strings.TrimSpace(link[2])) {
		return "", false
	}
	number, isAdvisory := strings.CutPrefix(link[1], advisoryPrefix)
	return number, isAdvisory && advisoryNumber.MatchString(number)
}

// asPage is the address of the page of the advisory whose CSAF is at page,
// asked for where Apple answers that it publishes no CSAF of it.
func asPage(page string) string {
	number, ok := csafNumber(page)
	if !ok {
		return ""
	}
	return advisoryPrefix + number
}

// csafNumber is the number of the advisory whose CSAF is at address.
func csafNumber(address string) (string, bool) {
	rest, ok := strings.CutPrefix(address, csafPrefix)
	number, json := strings.CutSuffix(rest, csafSuffix)
	return number, ok && json && advisoryNumber.MatchString(number)
}

// Keep reads what was fetched in the form of the place it came from, Apple's
// advisories or NVD's pages of the CVEs Apple assigned, and writes their
// vulnerabilities as owatch keeps them, compressed with gzip, in the one form
// either is kept in. A download from anywhere else is refused.
func (d MacOS) Keep(fetched dataset.Fetched, host *osfingerprint.OSInfo, kept io.Writer) error {
	if !d.AppliesTo(host) {
		return errors.New(hosts)
	}
	switch fetched.From.URL {
	case releasesPage:
		return keepAdvisories(fetched, kept)
	case nvdPlace().URL:
		return keepNVD(fetched, kept)
	}
	return fmt.Errorf("the data came from %s, which is neither Apple's releases page nor NVD", dataset.Printable(fetched.From.URL))
}

// keepAdvisories reads each part fetched, an advisory as CSAF or as its
// page by the address it came from, and keeps each CVE an advisory names
// with the release of each that fixes it. An advisory read twice, one that
// names no CVE, and a part that is neither are refused, as are advisories
// that leave no vulnerability.
func keepAdvisories(fetched dataset.Fetched, w io.Writer) error {
	head := header{Format: keptFormat, From: fromAdvisories}
	held := map[string]*kept{}
	read := map[string]bool{}
	for _, part := range fetched.Parts {
		a, err := readPart(fetched, part)
		if err != nil {
			return err
		}
		if read[a.number] {
			return fmt.Errorf("advisory %s was read twice", a.number)
		}
		read[a.number] = true
		head.Advisories++
		if strings.HasPrefix(part.URL, advisoryPrefix) {
			head.AsPage++
		}
		head.LeftIDs += a.left
		for _, cve := range a.cves {
			held[cve] = a.keep(held[cve], cve)
		}
	}
	if len(held) == 0 {
		return errors.New("the advisories name no vulnerability")
	}
	records := make([]*kept, 0, len(held))
	for _, cve := range slices.Sorted(maps.Keys(held)) {
		k := held[cve]
		slices.SortFunc(k.Fixes, func(a, b fix) int {
			switch {
			case older(a.Version, b.Version):
				return -1
			case older(b.Version, a.Version):
				return 1
			}
			return 0
		})
		records = append(records, k)
	}
	head.Records = len(records)
	return dataset.WriteKept(w, head, records)
}

// readPart is the advisory part holds, read as CSAF or as its page by the
// address it came from, which names its number.
func readPart(fetched dataset.Fetched, part dataset.Part) (advisory, error) {
	data, err := io.ReadAll(io.NewSectionReader(fetched.Data, part.Offset, part.Size))
	if err != nil {
		return advisory{}, err
	}
	if number, ok := csafNumber(part.URL); ok {
		a, err := readCSAF(data)
		a.number = number
		return a, wrap(number, err)
	}
	if number, ok := strings.CutPrefix(part.URL, advisoryPrefix); ok && advisoryNumber.MatchString(number) {
		a, err := readPage(data)
		a.number = number
		return a, wrap(number, err)
	}
	return advisory{}, fmt.Errorf("a part came from %s, which is neither an advisory nor its CSAF", dataset.Printable(part.URL))
}

// wrap names advisory number in err, when there is one.
func wrap(number string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("advisory %s: %w", number, err)
}

// keep is k, the vulnerability cve as kept so far or none, with a's release
// as a fix of it, first published when the earliest advisory naming it was
// released and last changed when the latest was revised.
func (a advisory) keep(k *kept, cve string) *kept {
	released, revised := a.released.UTC().Format(time.RFC3339), a.revised.UTC().Format(time.RFC3339)
	if k == nil {
		return &kept{ID: cve, Published: released, Modified: revised, Fixes: []fix{{Version: a.version, Advisory: a.number}}}
	}
	k.Published, k.Modified = min(k.Published, released), max(k.Modified, revised)
	if !slices.Contains(k.Fixes, fix{Version: a.version, Advisory: a.number}) {
		k.Fixes = append(k.Fixes, fix{Version: a.version, Advisory: a.number})
	}
	return k
}

// csafDocument is what is read of an advisory as CSAF: its title and dates,
// its products, and its vulnerabilities, each with the products it is fixed
// in.
type csafDocument struct {
	Document struct {
		Title    string `json:"title"`
		Tracking struct {
			Initial time.Time `json:"initial_release_date"`
			Current time.Time `json:"current_release_date"`
		} `json:"tracking"`
	} `json:"document"`
	ProductTree csafBranch `json:"product_tree"`
	Vulns       []struct {
		CVE    string `json:"cve"`
		Status struct {
			Fixed []string `json:"fixed"`
		} `json:"product_status"`
	} `json:"vulnerabilities"`
}

// csafBranch is a branch of a CSAF product tree: its kind and name, the
// product it names where it is a version, and the branches below it.
type csafBranch struct {
	Category string `json:"category"`
	Name     string `json:"name"`
	Product  struct {
		ID string `json:"product_id"`
	} `json:"product"`
	Branches []csafBranch `json:"branches"`
}

// versions are the product versions the branch and those below it name.
func (b csafBranch) versions() []csafBranch {
	var out []csafBranch
	if b.Category == "product_version" {
		out = append(out, b)
	}
	for _, c := range b.Branches {
		out = append(out, c.versions()...)
	}
	return out
}

// readCSAF reads an advisory as CSAF: one release of macOS, whose title and
// one product version name the same version, and each CVE fixed in it. A
// vulnerability that is no CVE, or that is not fixed in the release, is
// left out and counted. An advisory of anything else is refused.
func readCSAF(data []byte) (advisory, error) {
	var doc csafDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return advisory{}, fmt.Errorf("not an advisory as CSAF: %w", err)
	}
	versions := doc.ProductTree.versions()
	if len(versions) != 1 {
		return advisory{}, fmt.Errorf("it names %d product versions, where an advisory of macOS names one", len(versions))
	}
	version, err := titleVersion(doc.Document.Title)
	switch {
	case err != nil:
		return advisory{}, err
	case versions[0].Name != version:
		return advisory{}, fmt.Errorf("its title names %s and its product version %s", version, dataset.Printable(versions[0].Name))
	case doc.Document.Tracking.Initial.IsZero() || doc.Document.Tracking.Current.Before(doc.Document.Tracking.Initial):
		return advisory{}, errors.New("its dates of release and revision are not stated in order")
	}
	a := advisory{version: version, released: doc.Document.Tracking.Initial, revised: doc.Document.Tracking.Current}
	for _, v := range doc.Vulns {
		if !dataset.ValidCVE(v.CVE) || !slices.Contains(v.Status.Fixed, versions[0].Product.ID) {
			a.left++
			continue
		}
		a.cves = appendNew(a.cves, v.CVE)
	}
	if len(a.cves) == 0 {
		return advisory{}, errors.New("it names no CVE fixed in its release")
	}
	return a, nil
}

// readPage reads an advisory as its page: the release named by the one
// second-level heading that names one, the date it was released and the date
// it was last revised, the date of release where it states none, and each
// CVE a paragraph opens with, as each fix's does. The page's title is not
// read: of the 73 pages read on 2026-12-09, four gave it empty or with its
// words run together, where each had one such heading. A page with no such
// heading or more than one, no date, or no CVE is refused.
func readPage(data []byte) (advisory, error) {
	page := string(data)
	var named []string
	for _, heading := range headingPattern.FindAllStringSubmatch(page, -1) {
		if releaseName.MatchString(heading[1]) {
			named = append(named, heading[1])
		}
	}
	switch len(named) {
	case 0:
		return advisory{}, errors.New("its page has no heading naming a release of macOS")
	case 1:
	default:
		return advisory{}, fmt.Errorf("its page has %d headings naming a release of macOS, where an advisory's has one", len(named))
	}
	version, err := titleVersion(titlePrefix + named[0])
	if err != nil {
		return advisory{}, err
	}
	date := releasedPattern.FindStringSubmatch(page)
	if date == nil {
		return advisory{}, errors.New("its page states no date of release")
	}
	released, err := time.Parse(pageDate, date[1])
	if err != nil {
		return advisory{}, fmt.Errorf("its date of release %q is not a date", dataset.Printable(date[1]))
	}
	revised := released
	if date := revisedPattern.FindStringSubmatch(page); date != nil {
		if revised, err = time.Parse(pageDate, date[1]); err != nil || revised.Before(released) {
			return advisory{}, fmt.Errorf("its date of revision %q is not a date after its release", dataset.Printable(date[1]))
		}
	}
	a := advisory{version: version, released: released, revised: revised}
	for _, m := range cvePattern.FindAllStringSubmatch(page, -1) {
		a.cves = appendNew(a.cves, m[1])
	}
	if len(a.cves) == 0 {
		return advisory{}, errors.New("its page names no CVE")
	}
	return a, nil
}

// titleVersion is the version of macOS an advisory's title names, or an
// error when it names no release of macOS.
func titleVersion(title string) (string, error) {
	name, ok := strings.CutPrefix(title, titlePrefix)
	m := releaseName.FindStringSubmatch(name)
	if !ok || m == nil {
		return "", fmt.Errorf("its title %q names no release of macOS", dataset.Printable(title))
	}
	if _, err := pkgversion.MacOS(m[2], m[2]); err != nil {
		return "", err
	}
	return m[2], nil
}

// appendNew appends s to list when list does not hold it.
func appendNew(list []string, s string) []string {
	if slices.Contains(list, s) {
		return list
	}
	return append(list, s)
}

// keepNVD reads NVD's pages of the CVEs Apple assigned and keeps each whose
// record states macOS affected below a version, with each such version as a
// fix. A CVE whose record names no macOS is another product's and is left
// out uncounted; one that is no CVE, and a version that is no version of
// macOS, as a Background Security Improvement's, are left out and counted.
func keepNVD(fetched dataset.Fetched, w io.Writer) error {
	head := header{Format: keptFormat, From: fromNVD}
	var records []kept
	err := nvd.Read(fetched.Data, fetched.Size, func(c nvd.CVE) error {
		if !dataset.ValidCVE(c.ID) {
			head.LeftIDs++
			return nil
		}
		fixes, left := macOSFixes(c)
		head.LeftFixes += left
		if len(fixes) == 0 {
			return nil
		}
		published, modified, err := c.Times()
		if err != nil {
			return fmt.Errorf("%s: %w", dataset.Printable(c.ID), err)
		}
		records = append(records, kept{ID: c.ID, Published: published.Format(time.RFC3339), Modified: modified.Format(time.RFC3339), Vector: c.Vector(), Fixes: fixes})
		return nil
	})
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return errors.New("NVD gave no CVE of macOS")
	}
	head.Records = len(records)
	return dataset.WriteKept(w, head, records)
}

// macOSFixes are the versions c's own source states macOS affected below,
// each once, and how many it states that are no version of macOS.
func macOSFixes(c nvd.CVE) (fixes []fix, left int) {
	for _, stated := range c.Affected {
		for _, product := range stated.Data {
			if product.Product != release {
				continue
			}
			for _, v := range product.Versions {
				switch _, err := pkgversion.MacOS(v.Before, v.Before); {
				case v.Status != nvd.Affected || v.Before == "" || slices.Contains(fixes, fix{Version: v.Before}):
				case err != nil:
					left++
				default:
					fixes = append(fixes, fix{Version: v.Before})
				}
			}
		}
	}
	return fixes, left
}
