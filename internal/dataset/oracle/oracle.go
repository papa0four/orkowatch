// internal/dataset/oracle/oracle.go

// Package oracle reads Oracle's security advisories of an Oracle Linux
// release from the OVAL definitions Oracle publishes of it, as the dataset
// an Oracle Linux host's packages are matched against. A release's file
// holds every advisory of the release for every architecture, each with its
// changelog, and names the conditions of its criteria in sections apart from
// them, so owatch keeps what the advisories state for the host's release and
// architecture alone, one advisory a line: the fixed version of each
// package, and what the advisory states of the installed package beside it.
package oracle

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	id = "oracle-oval"

	// keptFormat is the form the advisories are kept in.
	keptFormat = 2

	// epochStart follows an epoch to name the lowest version in it, since
	// a tilde sorts before every version.
	epochStart = ":~"

	// feed is where Oracle publishes the definitions of a major release,
	// and errata where it publishes each advisory, by its identifier.
	feed   = "https://linux.oracle.com/security/oval/com.oracle.elsa-ol%d.xml.bz2"
	errata = "https://linux.oracle.com/errata/%s.html"

	// product is the system the advisories are of, and platform what a
	// host's fingerprint names it.
	product  = "Oracle Linux"
	platform = "oracle"

	// maxFetched bounds the file fetched, and maxExpanded what it may
	// expand to. On 2026-12-17 the largest, Oracle Linux 8's, held 6.3 MB
	// and expanded to 116.3 MB.
	maxFetched  = 32 << 20
	maxExpanded = 512 << 20

	// maxKept bounds what is kept, compressed, and maxKeptExpanded what it
	// may expand to. On 2026-12-17 the most kept, of Oracle Linux 8 for
	// x86_64, held 0.5 MB and expanded to 6.5 MB.
	maxKept         = 8 << 20
	maxKeptExpanded = 64 << 20

	license     = "No license stated by Oracle with its OVAL definitions"
	attribution = "Oracle Linux security advisories, https://linux.oracle.com/security/, copyright Oracle"

	// untracked is what the data's note says of what the advisories do not
	// hold.
	untracked = "advisories alone: Oracle publishes an advisory of each update it ships, https://linux.oracle.com/security/, " +
		"each with its fix, so a vulnerability no update fixed is not listed"

	// issuedLayout is how an advisory writes the day it was issued, and
	// generatedLayout how a file writes when it was generated, in UTC.
	issuedLayout    = "2006-01-02"
	generatedLayout = "2006-01-02T15:04:05"

	// maxMajor bounds a major release.
	maxMajor = 9999
)

var (
	// architectures are the architectures Oracle publishes advisories of
	// its current releases for, by the name a host's fingerprint gives each.
	architectures = map[string]string{"amd64": "x86_64", "arm64": "aarch64"}

	// ratings are the severities Oracle states, as the ratings of an
	// advisory are worded where a match places them.
	ratings = map[string]string{"CRITICAL": "Critical", "IMPORTANT": "Important", "MODERATE": "Moderate", "LOW": "Low"}

	// idPattern is an advisory's identifier: a security advisory's opens
	// ELSA, a bug fix advisory's that fixes a vulnerability ELBA, and one of
	// another kind is told by the letter in that place.
	idPattern = regexp.MustCompile(`^EL[A-Z]A-[0-9]{4}-[0-9]{1,9}(-[0-9]{1,3})?$`)

	// evrPattern is a fixed version as the inventory writes an installed
	// package's: the epoch and a colon ahead of the version when the epoch
	// is not 0, and the release after a hyphen.
	evrPattern = regexp.MustCompile(`^([1-9][0-9]{0,9}:)?[^-:\s]+-[^-:\s]+$`)

	// fromPattern is the version an advisory's range begins at, where it
	// states one; epochPattern the epoch a fix's line begins at; modulePattern
	// a module and its stream; and holdsPattern text a release holds.
	fromPattern   = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)
	epochPattern  = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)
	modulePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]*:[A-Za-z0-9][A-Za-z0-9+._-]*$`)
	holdsPattern  = regexp.MustCompile(`^[a-z0-9]+$`)
)

type (
	// OVAL is Oracle's OVAL definitions of an Oracle Linux host's release
	// as a dataset.
	OVAL struct{}

	// target is whose advisories a host reads: its major release, and its
	// architecture as Oracle names it.
	target struct {
		major int
		arch  string
	}

	// header opens what is kept: its form, the release and architecture it
	// is kept for, and when Oracle generated the file it was kept from.
	header struct {
		Format    int    `json:"format"`
		Release   int    `json:"release"`
		Arch      string `json:"arch"`
		Generated string `json:"generated"`
	}

	// scored is a CVE an advisory names, with the vectors Oracle scores it
	// by.
	scored struct {
		ID     string             `json:"id"`
		Scores []vulnrecord.Score `json:"scores,omitempty"`
	}

	// fix is a package an advisory fixes: the version that fixes it, and
	// what the advisory states of the installed package beside it, each
	// empty where it states none: the version its range begins at, as an
	// advisory of one kernel series says nothing of another, the epoch it
	// begins at where its repository's line of the package has epochs of
	// its own, as Oracle's KVM utilities have beside the release's own
	// builds, the module stream it is built for, and text its release holds.
	fix struct {
		Package      string `json:"package"`
		Fixed        string `json:"fixed"`
		From         string `json:"from,omitempty"`
		FromEpoch    string `json:"from_epoch,omitempty"`
		Module       string `json:"module,omitempty"`
		ReleaseHolds string `json:"release_holds,omitempty"`
	}

	// advisory is an advisory as owatch keeps it: its identifier, the day
	// it was issued, its severity as Oracle words it, the CVEs it names, and
	// its fixes for the release and architecture kept. repositories are
	// the repositories Oracle publishes it in, which Keep reads to tell the
	// lines of a package apart and does not keep.
	advisory struct {
		ID       string   `json:"id"`
		Issued   string   `json:"issued"`
		Severity string   `json:"severity,omitempty"`
		CVEs     []scored `json:"cves,omitempty"`
		Fixes    []fix    `json:"fixes"`

		repositories []string
	}

	// counts closes what is kept: how many advisories are kept, which is
	// the count of the lines before it, and how many scores of the file
	// were left out as no vector of CVSS.
	counts struct {
		Records    int `json:"records"`
		LeftScores int `json:"left_scores"`
	}

	// closing is the last line of what is kept.
	closing struct {
		End counts `json:"end"`
	}

	// line is a line of what is kept after its header: an advisory, or the
	// counts that close it.
	line struct {
		advisory
		End *counts `json:"end"`
	}
)

// ID names the dataset.
func (OVAL) ID() string { return id }

// AppliesTo reports whether host runs a release of Oracle Linux on an
// architecture Oracle publishes its advisories for.
func (OVAL) AppliesTo(host *osfingerprint.OSInfo) bool {
	_, err := targetOf(host)
	return err == nil
}

// Gives is what the advisories give a run: the installed packages matched
// against them.
func (OVAL) Gives() string { return "matching of the installed packages" }

// MaxBytes is the most what is kept may hold, compressed.
func (OVAL) MaxBytes() int64 { return maxKept }

// FetchMaxBytes is the most the file Oracle serves may hold.
func (OVAL) FetchMaxBytes() int64 { return maxFetched }

// Origin is the definitions of host's major release, which Oracle publishes
// in one file for every architecture. It is no origin at all for a host the
// dataset does not apply to, which a fetch refuses.
func (OVAL) Origin(host *osfingerprint.OSInfo) dataset.Origin {
	of, err := targetOf(host)
	if err != nil {
		return dataset.Origin{License: license, Attribution: attribution}
	}
	return dataset.Origin{URL: fmt.Sprintf(feed, of.major), License: license, Attribution: attribution}
}

// Manager is the package manager whose packages the advisories name, and so
// whose version order their fixes are in.
func (OVAL) Manager() string { return softwarelist.ManagerRPM }

// Combining is how the advisories of one vulnerability combine: a version
// any advisory's fix is above is affected, since an advisory of a later
// minor release names a CVE an earlier one named and ships a later build.
func (OVAL) Combining() vulnrecord.Combining { return vulnrecord.AnyRange }

// Systems is none of the advisories' own: the running kernel, the unit of
// the system the advisories name, is an installed package the match takes
// from the inventory, as for every distribution.
func (OVAL) Systems(*osfingerprint.OSInfo) ([]softwarelist.SoftwareEntry, []vulnmatch.System) {
	return nil, nil
}

// Release is the release and architecture a match of host reads, the
// Version that match carries.
func (OVAL) Release(host *osfingerprint.OSInfo) (string, error) {
	of, err := targetOf(host)
	if err != nil {
		return "", err
	}
	return of.String(), nil
}

// targetOf is whose advisories host reads, refusing a host the dataset does
// not apply to.
func targetOf(host *osfingerprint.OSInfo) (target, error) {
	if host == nil || host.OS != osfingerprint.OSLinux || host.Platform != platform {
		return target{}, errors.New(id + " is for " + product + " hosts")
	}
	major, err := dataset.MajorOf(product, host.PlatformVersion)
	switch {
	case err != nil:
		return target{}, err
	case major < 1:
		return target{}, dataset.NotRelease(product, host.PlatformVersion)
	}
	arch, ok := architectures[host.Architecture]
	if !ok {
		return target{}, fmt.Errorf("%s holds no advisory for the architecture %q", id, dataset.Printable(host.Architecture))
	}
	return target{major: major, arch: arch}, nil
}

// String is the release and architecture as a match names them.
func (t target) String() string { return fmt.Sprintf("%s %d %s", product, t.major, t.arch) }

// Check reads what was kept whole and refuses it unless it is the
// advisories of host's release and architecture, as Keep writes them. It
// gives when Oracle generated the file as the data's date, and the release
// and architecture as its version.
func (o OVAL) Check(data io.Reader, host *osfingerprint.OSInfo) (dataset.Facts, error) {
	return o.Records(data, host, nil)
}

// Records is Check that gives each kept advisory to each, in the form
// matching reads, as it is read: once for each CVE it names, since Oracle
// scores each CVE apart, and once by its own identifier where it names
// none. The advisories are sound only when Records returns no error: one
// that fails after some were given means none of them may be used. An error
// each returns ends the read.
func (OVAL) Records(data io.Reader, host *osfingerprint.OSInfo, each func(vulnrecord.Record) error) (dataset.Facts, error) {
	of, err := targetOf(host)
	if err != nil {
		return dataset.Facts{}, err
	}
	return scan(data, of, func(a advisory, issued time.Time) error {
		if each == nil {
			return nil
		}
		for _, r := range a.records(of.String(), issued) {
			if err := each(r); err != nil {
				return err
			}
		}
		return nil
	})
}

// records is the advisory, issued that day, as matching reads it, its
// packages named as of ecosystem: a record for each CVE it names, with that
// CVE's scores, or one by its own identifier where it names none. Each
// package is affected from the version the advisory's range begins at, the
// first where it states none, to before its fix.
func (a advisory) records(ecosystem string, issued time.Time) []vulnrecord.Record {
	r := vulnrecord.Record{
		ID:        a.ID,
		Published: issued.Format(time.RFC3339),
		Modified:  issued.Format(time.RFC3339),
		Advisory:  fmt.Sprintf(errata, a.ID),
		Rating:    ratingOf(a.Severity),
	}
	for _, f := range a.Fixes {
		from := vulnrecord.First
		switch {
		case f.From != "":
			from = f.epoch() + f.From
		case f.FromEpoch != "":
			from = f.FromEpoch + epochStart
		}
		r.Affected = append(r.Affected, vulnrecord.Affected{
			Package:      f.Package,
			Ecosystem:    ecosystem,
			Ranges:       [][]vulnrecord.Bound{{{Kind: vulnrecord.From, Version: from}, {Kind: vulnrecord.Before, Version: f.Fixed}}},
			Module:       f.Module,
			ReleaseHolds: f.ReleaseHolds,
		})
	}
	if len(a.CVEs) == 0 {
		return []vulnrecord.Record{r}
	}
	out := make([]vulnrecord.Record, 0, len(a.CVEs))
	for _, c := range a.CVEs {
		of := r
		of.Vulnerabilities, of.Scores = []string{c.ID}, c.Scores
		out = append(out, of)
	}
	return out
}

// ratingOf is severity, as Oracle words it, as the rating of an advisory
// is worded where a match places it, or as Oracle words it where a match
// places no such word.
func ratingOf(severity string) string {
	if rating, ok := ratings[severity]; ok {
		return rating
	}
	return severity
}

// epoch is the epoch the fix's version opens with, and its colon, or
// nothing where it is 0.
func (f fix) epoch() string {
	return f.Fixed[:strings.IndexByte(f.Fixed, ':')+1]
}

// epochNumber is the epoch the fix's version opens with, 0 where it
// states none.
func (f fix) epochNumber() uint64 {
	return epochOf(strings.TrimSuffix(f.epoch(), ":"))
}

// epochOf is the epoch written as its digits, 0 where it is none.
func epochOf(written string) uint64 {
	n, err := strconv.ParseUint(written, 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// version is the fix's version without its epoch and its release.
func (f fix) version() string {
	return f.Fixed[len(f.epoch()):strings.LastIndexByte(f.Fixed, '-')]
}

// valid refuses a header that is not as Keep writes one for of, and gives
// when its file was generated.
func (h header) valid(of target) (time.Time, error) {
	generated, err := time.Parse(generatedLayout, h.Generated)
	switch {
	case h.Format != keptFormat:
		return time.Time{}, fmt.Errorf("what is kept of Oracle's advisories is in form %d, where this version of owatch reads %d", h.Format, keptFormat)
	case h.Release < 1 || h.Release > maxMajor || !slices.Contains(archNames(), h.Arch):
		return time.Time{}, fmt.Errorf("the advisories are kept for release %d and the architecture %q, which name no host", h.Release, dataset.Printable(h.Arch))
	case h.Release != of.major || h.Arch != of.arch:
		return time.Time{}, fmt.Errorf("the advisories are kept for %s, not %s", target{h.Release, h.Arch}, of)
	case err != nil:
		return time.Time{}, fmt.Errorf("%q is not when a file was generated", dataset.Printable(h.Generated))
	}
	return generated, nil
}

// archNames are the architectures as Oracle names them, in order.
func archNames() []string {
	names := make([]string, 0, len(architectures))
	for _, name := range architectures {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// valid refuses an advisory that is not as Keep writes one, and gives the
// day it was issued.
func (a advisory) valid() (time.Time, error) {
	issued, err := time.Parse(issuedLayout, a.Issued)
	switch {
	case !idPattern.MatchString(a.ID):
		return time.Time{}, errors.New("its identifier is not an advisory's")
	case err != nil:
		return time.Time{}, fmt.Errorf("%q is not a day it was issued", dataset.Printable(a.Issued))
	case len(a.Fixes) == 0:
		return time.Time{}, errors.New("it fixes no package")
	}
	if a.Severity != "" {
		if err := dataset.CheckText("its severity", a.Severity); err != nil {
			return time.Time{}, err
		}
	}
	for i, c := range a.CVEs {
		switch {
		case !dataset.ValidCVE(c.ID):
			return time.Time{}, fmt.Errorf("%q is not a CVE identifier", dataset.Printable(c.ID))
		case slices.ContainsFunc(a.CVEs[:i], func(other scored) bool { return other.ID == c.ID }):
			return time.Time{}, fmt.Errorf("it names %s twice", c.ID)
		}
		if err := dataset.CheckScores(c.Scores); err != nil {
			return time.Time{}, fmt.Errorf("%s: %w", c.ID, err)
		}
	}
	for i, f := range a.Fixes {
		if err := f.valid(); err != nil {
			return time.Time{}, err
		}
		if slices.Contains(a.Fixes[:i], f) {
			return time.Time{}, fmt.Errorf("its fix of %s at %s is kept twice", f.Package, f.Fixed)
		}
	}
	return issued, nil
}

// valid refuses a fix that is not as Keep writes one: a package and the
// version that fixes it as the inventory writes one, a range that begins at
// a version the fix's own opens with, since an advisory states one only to
// name the series its fix is of, a module with its stream, and text a
// release may hold.
func (f fix) valid() error {
	if err := dataset.CheckText("a package's name", f.Package); err != nil {
		return err
	}
	if err := dataset.CheckText("a fixed version", f.Fixed); err != nil {
		return err
	}
	switch {
	case strings.ContainsFunc(f.Package, func(r rune) bool { return r == ' ' }):
		return fmt.Errorf("%q is not a package's name", f.Package)
	case !evrPattern.MatchString(f.Fixed):
		return fmt.Errorf("%s is fixed at %q, which is not a version with its release", f.Package, f.Fixed)
	case f.From != "" && (!fromPattern.MatchString(f.From) || !strings.HasPrefix(f.version(), f.From)):
		return fmt.Errorf("%s is affected from %q, which its fix at %s does not open with", f.Package, dataset.Printable(f.From), f.Fixed)
	case f.FromEpoch != "" && (!epochPattern.MatchString(f.FromEpoch) || epochOf(f.FromEpoch) > f.epochNumber()):
		return fmt.Errorf("%s is affected from the epoch %q, which is not one at or below its fix at %s", f.Package, dataset.Printable(f.FromEpoch), f.Fixed)
	case f.Module != "" && (!modulePattern.MatchString(f.Module) || dataset.CheckText("a module", f.Module) != nil):
		return fmt.Errorf("%s is fixed for %q, which is not a module and its stream", f.Package, dataset.Printable(f.Module))
	case f.ReleaseHolds != "" && (!holdsPattern.MatchString(f.ReleaseHolds) || dataset.CheckText("text of a release", f.ReleaseHolds) != nil):
		return fmt.Errorf("%s is fixed for a release that holds %q, which is not text a release holds", f.Package, dataset.Printable(f.ReleaseHolds))
	}
	return nil
}

// valid refuses counts that are not those of records, the lines before
// them, that count no advisory, or that count fewer than no score.
func (n counts) valid(records int) error {
	switch {
	case n.Records != records:
		return fmt.Errorf("the counts of Oracle's advisories kept are of %d advisories, where their lines are %d", n.Records, records)
	case n.Records <= 0:
		return errors.New("the counts of Oracle's advisories kept are of no advisory")
	case n.LeftScores < 0:
		return fmt.Errorf("the counts of Oracle's advisories kept are of %d scores left out", n.LeftScores)
	}
	return nil
}

// note is what the data's facts say of what is kept.
func (n counts) note() string {
	switch n.LeftScores {
	case 0:
		return untracked
	case 1:
		return untracked + "; 1 score is left out, which is no vector of CVSS as Oracle writes one"
	}
	return fmt.Sprintf("%s; %d scores are left out, each no vector of CVSS as Oracle writes one", untracked, n.LeftScores)
}

// readOf is a line of what is kept as a worker read it: the line, or why
// it cannot be read, and for an advisory the day it was issued or why it is
// not as Keep writes one.
type readOf struct {
	line
	issued          time.Time
	unread, invalid error
}

// readLine reads and checks one line after the header.
func readLine(raw []byte) (readOf, error) {
	var l readOf
	l.unread = dataset.DecodeLine(raw, &l.line)
	switch {
	case l.unread != nil:
	case l.End != nil && (l.ID != "" || l.Fixes != nil):
		l.unread = errors.New("it is more than one kind of line")
	case l.End == nil:
		l.issued, l.invalid = l.valid()
	}
	return l, nil
}

// scan reads what was kept and refuses it as Check does, giving each
// advisory to each, with the day it was issued, in the order it is kept.
func scan(data io.Reader, of target, each func(advisory, time.Time) error) (dataset.Facts, error) {
	stored, err := dataset.OpenGzipped(data, maxKeptExpanded, "Oracle's advisories kept")
	if err != nil {
		return dataset.Facts{}, fmt.Errorf("not Oracle's advisories kept: %w", err)
	}
	in := bufio.NewReader(stored)
	var head header
	if err := dataset.FirstLine(in, &head); err != nil {
		return dataset.Facts{}, stored.Err(fmt.Errorf("not Oracle's advisories kept: %w", err))
	}
	generated, err := head.valid(of)
	if err != nil {
		return dataset.Facts{}, fmt.Errorf("not Oracle's advisories kept: %w", err)
	}
	var end *counts
	var newest time.Time
	lines := 0
	named := map[string]bool{}
	err = dataset.Lines(in, readLine, func(l readOf) error {
		lines++
		switch {
		case end != nil:
			return errors.New("text follows the counts that close Oracle's advisories")
		case l.unread != nil:
			return fmt.Errorf("line %d after the header cannot be read: %w", lines, l.unread)
		case l.End != nil:
			end = l.End
			return end.valid(len(named))
		case l.invalid != nil:
			return fmt.Errorf("advisory %s: %w", dataset.Printable(l.ID), l.invalid)
		case named[l.ID]:
			return fmt.Errorf("advisory %s is kept twice", l.ID)
		}
		named[l.ID] = true
		newest = dataset.Later(newest, l.issued)
		return each(l.advisory, l.issued)
	})
	switch {
	case err != nil:
		return dataset.Facts{}, stored.Err(err)
	case end == nil:
		return dataset.Facts{}, stored.Err(errors.New("what is kept of Oracle's advisories ends without the counts that close it"))
	}
	if err := stored.End(); err != nil {
		return dataset.Facts{}, err
	}
	return dataset.Facts{Date: generated, NewestPublished: newest, Version: of.String(), Note: end.note()}, nil
}
