// internal/dataset/msrc/wsl.go

package msrc

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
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
	wslID = "msrc-wsl"

	// wslProducts picks the guide's rows of the products Microsoft names
	// the Windows Subsystem for Linux by: on 2026-12-05, Windows Subsystem
	// for Linux (WSL2) and Windows Subsystem for Linux GUI, nine rows in one
	// answer of 13 KB.
	wslProducts = "contains(product,'Subsystem for Linux')"

	// wslRelease is the one release of the data, every version of WSL,
	// whatever the host's distribution.
	wslRelease = "Windows Subsystem for Linux"

	// wslHosts is the hosts the dataset is for, as a refusal names them.
	wslHosts = "msrc-wsl is for Linux hosts under WSL"

	// maxWSLPages and maxWSLFetched bound the pages of the products' rows
	// and what they hold, and maxWSLKept and maxWSLExpanded what is kept of
	// them, compressed and expanded.
	maxWSLPages    = 4
	maxWSLFetched  = 8 << 20
	maxWSLKept     = 1 << 20
	maxWSLExpanded = 8 << 20

	// wslFormat is the form of what is kept, written in its header. Data
	// kept in another is refused until it is refreshed.
	wslFormat = 2

	// wslNote is what the data's note says of how its fixes are read.
	wslNote = "Microsoft's own CVEs of the Windows Subsystem for Linux, each fixed in a version of the WSL package or a release of " +
		"Microsoft's WSL 2 kernel, which wsl --update installs; one fixed version is stated for each, so a pre-release of a " +
		"later series published before the fix may read as fixed and not hold it"
)

// The units of a host's system the guide's rows name, as a kept fix names
// its own and as a report names each: the WSL package the host runs under,
// and Microsoft's WSL 2 kernel.
const (
	unitPackage = "package"
	unitKernel  = "kernel"

	wslPackageUnit = "Windows Subsystem for Linux"
	wslKernelUnit  = "WSL 2 kernel"
)

// The numbers a fixed version of each unit is written with: the package's
// releases are three, as 2.7.10, and a release of Microsoft's kernel four,
// as 5.15.62.1.
const (
	packageNumbers = 3
	kernelNumbers  = 4
)

// kernelAddresses are what an address of Microsoft's kernel holds: its
// release notes, and its source.
var kernelAddresses = []string{"kernel-release-notes", "WSL2-Linux-Kernel"}

// unitNames name each unit a kept fix states as a report names it.
var unitNames = map[string]string{unitPackage: wslPackageUnit, unitKernel: wslKernelUnit}

type (
	// WSL is the Security Update Guide's rows of the Windows Subsystem for
	// Linux as a dataset of a Linux host under it.
	WSL struct{}

	// wslHeader opens what is kept: its form, the release it was kept for,
	// how many vulnerabilities follow, how many rows and fixed versions the
	// guide gave that were left out, and how many vulnerabilities are kept
	// without their descriptions.
	wslHeader struct {
		Format      int                 `json:"format"`
		Release     string              `json:"release"`
		Records     int                 `json:"records"`
		LeftIDs     int                 `json:"left_ids"`
		LeftFixes   int                 `json:"left_fixes"`
		Undescribed dataset.Undescribed `json:"undescribed,omitempty"`
	}

	// wslKept is a vulnerability as owatch keeps it, described by the
	// guide's title of it or by NVD's description, with the address of the
	// page it is read at.
	wslKept struct {
		ID          string             `json:"id"`
		Published   string             `json:"published"`
		Modified    string             `json:"modified"`
		Severity    string             `json:"severity,omitempty"`
		Impact      string             `json:"impact,omitempty"`
		Scores      []vulnrecord.Score `json:"scores,omitempty"`
		Description vulnrecord.Text    `json:"description,omitzero"`
		Fixes       []wslFix           `json:"fixes,omitempty"`
	}

	// wslFix is a version that fixes a kept vulnerability: the unit it is a
	// version of, the version, its article, where the source gives one at
	// an address,
	// and its own severity when a row of another product rates the
	// vulnerability differently.
	wslFix struct {
		Unit     string `json:"unit"`
		Version  string `json:"version"`
		URL      string `json:"url,omitempty"`
		Severity string `json:"severity,omitempty"`
	}
)

// ID names the dataset.
func (WSL) ID() string { return wslID }

// AppliesTo reports whether host is a Linux host under WSL, whatever its
// distribution and whichever kernel it runs there.
func (WSL) AppliesTo(host *osfingerprint.OSInfo) bool {
	return host != nil && host.OS == osfingerprint.OSLinux && host.WSL != nil
}

// Gives is what the rows give a run.
func (WSL) Gives() string { return "matching of the WSL package and Microsoft's WSL 2 kernel" }

// MaxBytes is the most what is kept may hold, compressed.
func (WSL) MaxBytes() int64 { return maxWSLKept }

// FetchMaxBytes is the most the pages may hold.
func (WSL) FetchMaxBytes() int64 { return maxWSLFetched }

// Manager is the manager of the units the rows name, ordered as Microsoft
// numbers its releases of WSL.
func (WSL) Manager() string { return softwarelist.ManagerWSL }

// Combining is how records combine: a version that has reached a fix of a
// vulnerability has it.
func (WSL) Combining() vulnrecord.Combining { return vulnrecord.FixClears }

// Release is the one release of the data, for every host it applies to.
func (d WSL) Release(host *osfingerprint.OSInfo) (string, error) {
	if !d.AppliesTo(host) {
		return "", errors.New(wslHosts)
	}
	return wslRelease, nil
}

// Systems is the WSL package host runs under at the version its fingerprint
// states, or that unit as not judged where it states none, with why, and
// Microsoft's WSL 2 kernel at Microsoft's release of it, where host runs
// one. A custom kernel and WSL 1 are no unit of the rows.
func (d WSL) Systems(host *osfingerprint.OSInfo) ([]softwarelist.SoftwareEntry, []vulnmatch.System) {
	if !d.AppliesTo(host) {
		return nil, nil
	}
	var units []softwarelist.SoftwareEntry
	var unjudged []vulnmatch.System
	switch w := host.WSL; {
	case w.Package != "":
		units = append(units, softwarelist.SoftwareEntry{Name: wslPackageUnit, Version: w.Package, Manager: softwarelist.ManagerWSL})
	case w.PackageNotRead != "":
		unjudged = append(unjudged, vulnmatch.System{Name: wslPackageUnit, NotJudged: "its version was not read: " + w.PackageNotRead})
	default:
		unjudged = append(unjudged, vulnmatch.System{Name: wslPackageUnit, NotJudged: "its version is not stated"})
	}
	if host.WSL.Kernel == osfingerprint.WSLKernelMicrosoft && host.WSL.Release != "" {
		units = append(units, softwarelist.SoftwareEntry{Name: wslKernelUnit, Version: host.WSL.Release, Manager: softwarelist.ManagerWSL, Kernel: host.KernelVersion})
	}
	return units, unjudged
}

// Origin is the guide's first row of the products, which leads to the count
// of their rows, which names the pages they are fetched in, whose rows name
// the pages of their vulnerabilities' titles, and then NVD's CVEs of the
// product it names WSL by, tried when the guide answers that it holds
// nothing there. It is the same for every host the dataset applies to.
func (WSL) Origin(*osfingerprint.OSInfo) dataset.Origin {
	query := url.Values{"$filter": {wslProducts}, "$top": {"1"}, "$count": {"true"}}
	return dataset.Origin{
		URL:         guide + "?" + query.Encode(),
		MaxBytes:    maxWSLFetched,
		Pages:       &dataset.Pages{MaxBytes: maxListing, MaxPages: maxWSLPages, List: listWSL, Then: &dataset.Then{PerPage: titlePages, List: listTitles}},
		Elsewhere:   []dataset.Place{nvdPlace()},
		License:     license,
		Attribution: attribution,
	}
}

// listWSL is listPages for the rows of the Windows Subsystem for Linux.
func listWSL(r io.Reader, at *url.URL) ([]string, error) {
	return listPages(r, at, maxWSLPages, "the guide counts no rows of the Windows Subsystem for Linux")
}

// Keep reads what was fetched in the form of the place it came from, the
// guide's pages of the products' rows or NVD's of the product's CVEs, and
// writes their vulnerabilities as owatch keeps them, compressed with gzip,
// in the one form either is kept in. Of the guide's rows: A row whose
// identifier is neither a CVE nor an advisory, and a fixed version that
// names neither unit, are left out and counted. A vulnerability named by
// more than one row is kept once, with the fixes of each, and described by
// the title the guide gives it. Pages that leave no vulnerability, and a
// download from anywhere else, are refused.
func (d WSL) Keep(fetched dataset.Fetched, host *osfingerprint.OSInfo, w io.Writer) error {
	if !d.AppliesTo(host) {
		return errors.New(wslHosts)
	}
	switch fetched.From.URL {
	case d.Origin(host).URL:
	case nvdListing:
		return keepNVD(fetched.Data, fetched.Size, w)
	default:
		return fmt.Errorf("the data came from %s, which is neither the guide nor NVD", dataset.Printable(fetched.From.URL))
	}
	head := wslHeader{Format: wslFormat, Release: wslRelease}
	held := map[string]*wslKept{}
	titles, err := readGuide(fetched, func(r row) error {
		k, left, ok, err := r.wslKept()
		switch {
		case err != nil:
			return fmt.Errorf("%s: %w", dataset.Printable(r.CVE), err)
		case !ok:
			head.LeftIDs++
			return nil
		}
		head.LeftFixes += left
		if before, again := held[k.ID]; again {
			return before.merge(k)
		}
		held[k.ID] = &k
		return nil
	})
	if err != nil {
		return err
	}
	if len(held) == 0 {
		return errors.New("the guide gave no vulnerability named by a CVE or an advisory")
	}
	head.Records = len(held)
	records := make([]*wslKept, 0, len(held))
	for _, id := range slices.Sorted(maps.Keys(held)) {
		held[id].Description = describedAt(titles[id], pageOf(id), &head.Undescribed)
		records = append(records, held[id])
	}
	return dataset.WriteKept(w, head, records)
}

// wslKept is the row as owatch keeps it, with how many of its fixed
// versions were left out, or not ok when its identifier is neither a CVE
// nor an advisory.
func (r row) wslKept() (wslKept, int, bool, error) {
	if !identified(r.CVE) {
		return wslKept{}, 0, false, nil
	}
	k := wslKept{ID: r.CVE, Published: r.Initial, Modified: r.Released, Severity: r.Severity, Impact: r.Impact}
	if s, ok := vulnrecord.CVSS(r.Vector); ok {
		k.Scores = []vulnrecord.Score{s}
	}
	left := 0
	for _, a := range r.Articles {
		unit, ok := unitOf(a)
		if !ok {
			left++
			continue
		}
		k.Fixes = append(k.Fixes, wslFix{Unit: unit, Version: a.Build, URL: address(a.URL)})
	}
	_, _, err := k.valid()
	return k, left, true, err
}

// unitOf is the unit a's fixed version is a version of: the package for
// three numbers, as every release of the package is written, and
// Microsoft's kernel for four where an address of a names the kernel. Any
// other is of neither, since taking it for either would state a
// vulnerability the host does not have or clear one it has.
func unitOf(a article) (string, bool) {
	if _, err := pkgversion.WSL(a.Build, a.Build); err != nil {
		return "", false
	}
	namesKernel := slices.ContainsFunc(kernelAddresses, func(part string) bool {
		return strings.Contains(a.URL, part) || strings.Contains(a.DownloadURL, part)
	})
	switch numbers := strings.Count(a.Build, ".") + 1; {
	case numbers == packageNumbers:
		return unitPackage, true
	case numbers == kernelNumbers && namesKernel:
		return unitKernel, true
	}
	return "", false
}

// address is raw where it is an address a report can link: an HTTPS URL
// with a host and nothing a terminal would act on. The guide gives some
// that are not, which are left out with their row kept.
func address(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || dataset.CheckText("its article", raw) != nil {
		return ""
	}
	return raw
}

// merge keeps in k another row of its vulnerability, other: each fix k does
// not hold, stating other's severity where it is not k's, and the later
// time either was modified. Two rows that give the vulnerability two
// publish times, impacts, or vectors are refused, since one is kept and
// nothing says which.
func (k *wslKept) merge(other wslKept) error {
	for _, field := range []struct{ name, held, other string }{
		{"publish time", k.Published, other.Published},
		{"impact", k.Impact, other.Impact},
	} {
		if field.held != field.other {
			return fmt.Errorf("%s is named twice with two of its %s, %s and %s", k.ID, field.name, dataset.Printable(field.held), dataset.Printable(field.other))
		}
	}
	if !slices.Equal(k.Scores, other.Scores) {
		return fmt.Errorf("%s is named twice with differing vectors", k.ID)
	}
	_, mine, err := k.valid()
	if err != nil {
		return err
	}
	_, theirs, err := other.valid()
	if err != nil {
		return err
	}
	if theirs.After(mine) {
		k.Modified = other.Modified
	}
	for _, f := range other.Fixes {
		if other.Severity != k.Severity {
			f.Severity = other.Severity
		}
		if !slices.Contains(k.Fixes, f) {
			k.Fixes = append(k.Fixes, f)
		}
	}
	return nil
}

// valid refuses a kept vulnerability whose identifier, dates, or text are
// not as Keep keeps them, whose description is read anywhere but its page in
// the guide or at NVD, or a fix of it that names no unit, states no version
// of WSL, or gives an article that is no address, and gives when it was
// published and last modified.
func (k wslKept) valid() (published, modified time.Time, err error) {
	stated := kept{ID: k.ID, Published: k.Published, Modified: k.Modified, Severity: k.Severity, Impact: k.Impact}
	if published, modified, err = stated.valid(); err != nil {
		return time.Time{}, time.Time{}, err
	}
	if err := dataset.CheckScores(k.Scores); err != nil {
		return time.Time{}, time.Time{}, err
	}
	if err := dataset.CheckReadAt("its description", k.Description, pageOf(k.ID), nvd.Detail(k.ID)); err != nil {
		return time.Time{}, time.Time{}, err
	}
	for _, f := range k.Fixes {
		if _, ok := unitNames[f.Unit]; !ok {
			return time.Time{}, time.Time{}, fmt.Errorf("its fix names the unit %q, which is neither the package nor the kernel", dataset.Printable(f.Unit))
		}
		if _, err := pkgversion.WSL(f.Version, f.Version); err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("its fixed version: %w", err)
		}
		if f.URL != "" && address(f.URL) == "" {
			return time.Time{}, time.Time{}, fmt.Errorf("its article %q is no address", dataset.Printable(f.URL))
		}
		if f.Severity != "" {
			if err := dataset.CheckText("its severity", f.Severity); err != nil {
				return time.Time{}, time.Time{}, err
			}
		}
	}
	return published, modified, nil
}

// Check reads what was kept whole and refuses it unless it is the rows of
// the Windows Subsystem for Linux as Keep keeps them.
func (d WSL) Check(data io.Reader, host *osfingerprint.OSInfo) (dataset.Facts, error) {
	return d.Records(data, host, nil)
}

// Records is Check that gives each kept vulnerability to each as records of
// the unit each of its fixes names, one for each fix: a version below the
// fix has the vulnerability, and the fix is one wsl --update installs. A
// vulnerability with no fix kept is checked, counted in the note, and not
// given, since no version has or lacks it. The data's date is the newest
// change, its newest publication the latest time a vulnerability was first
// released, and its version the release.
func (d WSL) Records(data io.Reader, host *osfingerprint.OSInfo, each func(vulnrecord.Record) error) (dataset.Facts, error) {
	if !d.AppliesTo(host) {
		return dataset.Facts{}, errors.New(wslHosts)
	}
	stored, err := dataset.OpenGzipped(data, maxWSLExpanded, "the kept guide data")
	if err != nil {
		return dataset.Facts{}, fmt.Errorf("not the guide's data kept: %w", err)
	}
	dec := json.NewDecoder(stored)
	dec.DisallowUnknownFields()
	var head wslHeader
	if err := dec.Decode(&head); err != nil {
		return dataset.Facts{}, stored.Err(fmt.Errorf("not the guide's data kept: %w", err))
	}
	if err := head.check(); err != nil {
		return dataset.Facts{}, err
	}
	var newest, newestPublished time.Time
	named, unnamed := map[string]bool{}, 0
	for i := range head.Records {
		var k wslKept
		if err := dec.Decode(&k); err != nil {
			return dataset.Facts{}, stored.Err(fmt.Errorf("vulnerability %d of %d cannot be read: %w", i+1, head.Records, err))
		}
		published, modified, err := k.valid()
		switch {
		case err != nil:
			return dataset.Facts{}, fmt.Errorf("%s: %w", dataset.Printable(k.ID), err)
		case named[k.ID]:
			return dataset.Facts{}, fmt.Errorf("%s is named twice", k.ID)
		}
		named[k.ID] = true
		newest, newestPublished = dataset.Later(newest, modified), dataset.Later(newestPublished, published)
		if len(k.Fixes) == 0 {
			unnamed++
		}
		if err := give(each, k.records()); err != nil {
			return dataset.Facts{}, err
		}
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return dataset.Facts{}, stored.Err(errors.New("text follows the vulnerabilities the header counts"))
	}
	if err := stored.End(); err != nil {
		return dataset.Facts{}, err
	}
	return dataset.Facts{Date: newest, NewestPublished: newestPublished, Version: wslRelease, Note: head.note(unnamed)}, nil
}

// records are the kept vulnerability as records of the units its fixes
// name, one for each fix, named by the vulnerability and described as it is.
func (k wslKept) records() []vulnrecord.Record {
	records := make([]vulnrecord.Record, 0, len(k.Fixes))
	for _, f := range k.Fixes {
		records = append(records, vulnrecord.Record{ID: k.ID, Vulnerabilities: []string{k.ID}, Published: k.Published, Modified: k.Modified,
			Advisory: f.URL, Description: k.Description, Rating: cmp.Or(f.Severity, k.Severity), Scores: k.Scores,
			Affected: []vulnrecord.Affected{{Package: unitNames[f.Unit], Ecosystem: wslRelease,
				Ranges: [][]vulnrecord.Bound{{{Kind: vulnrecord.From, Version: vulnrecord.First}, {Kind: vulnrecord.Before, Version: f.Version}}}}}})
	}
	return records
}

// check refuses a header of another form, not kept for the one release, or
// counting no vulnerability.
func (h wslHeader) check() error {
	switch {
	case h.Format != wslFormat:
		return fmt.Errorf("kept guide data of format %d, where this version of owatch reads %d", h.Format, wslFormat)
	case h.Release != wslRelease:
		return fmt.Errorf("the guide's data was kept for %s, not %s", dataset.Printable(h.Release), wslRelease)
	case h.Records <= 0 || h.LeftIDs < 0 || h.LeftFixes < 0 || h.Undescribed < 0:
		return errors.New("the guide's data kept counts no vulnerability")
	}
	return nil
}

// note is how the data's fixes are read, what of the guide's rows was left
// out, how many of its vulnerabilities, unnamed, have no fix kept, and how
// many are kept without their descriptions.
func (h wslHeader) note(unnamed int) string {
	note := wslNote
	if h.LeftIDs > 0 {
		note += fmt.Sprintf("; %d left out, their identifiers neither a CVE nor an advisory", h.LeftIDs)
	}
	if h.LeftFixes > 0 {
		note += fmt.Sprintf("; %d fixed versions left out, naming neither the package nor the kernel", h.LeftFixes)
	}
	if unnamed > 0 {
		note += fmt.Sprintf("; %d not matched, no fixed version kept for them", unnamed)
	}
	if left := h.Undescribed.Note(); left != "" {
		note += "; " + left
	}
	return note
}
