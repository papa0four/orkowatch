// internal/dataset/elts/elts.go

// Package elts keeps Freexian's Extended LTS security tracker as a dataset:
// the issues of a Debian release past Debian's LTS that the tracker records,
// each fix told apart by whether Debian's own archive of the release carries
// it or only Freexian's archive gives it.
package elts

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/pkgversion"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	trackerID = "freexian-elts"

	// tracker is the tracker's data, in the form of Debian's security
	// tracker's, and issuePage where the tracker shows an issue by its name.
	tracker   = "https://deb.freexian.com/extended-lts/tracker/data/json"
	issuePage = "https://deb.freexian.com/extended-lts/tracker/"

	// archive is Freexian's archive as a host's package repositories name
	// it, and product the service a fix only that archive gives needs, as
	// Freexian's own pages head it.
	archive = "deb.freexian.com/extended-lts"
	product = "Debian Extended LTS by Freexian"

	// archivedArchive and archivedSecurity are where Debian's archive of
	// releases past their support keeps a release's last source indexes and
	// its security suite's, with the packages they name: bullseye-security's
	// packages were there alone on 2026-12-04, and the indexes there the same
	// as those Debian's other hosts still served.
	archivedArchive  = "https://archive.debian.org/debian/dists/"
	archivedSecurity = "https://archive.debian.org/debian-security/dists/"

	license     = "No license stated by Freexian with its tracker data"
	attribution = "Freexian's ELTS security tracker, https://deb.freexian.com/extended-lts/tracker/"

	// maxFetched bounds the tracker and Debian's indexes together: 147 MB
	// and 12 MB on 2026-12-04. maxIndexes bounds what the indexes expand
	// to: bullseye's main to 44.7 MB, its security suite's to 3.4 MB.
	// maxKept bounds a release's kept issues, compressed, and
	// maxKeptExpanded what they may expand to: with each issue's
	// description, about 10.6 MiB and 41.6 MiB for stretch, the largest of
	// the three releases, in the tracker of 2026-12-04.
	maxFetched      = 512 << 20
	maxIndexes      = 256 << 20
	maxKept         = 32 << 20
	maxKeptExpanded = 128 << 20

	// keptFormat is the form of what is kept, written in its header. Issues
	// kept in another are refused until they are refreshed.
	keptFormat = 3

	// The statuses the tracker gives a release's issue.
	resolved     = "resolved"
	open         = "open"
	undetermined = "undetermined"

	// notAffected is the fixed version the tracker gives an issue that
	// never affected the release.
	notAffected = "0"

	// The fields of a source index's stanza owatch reads.
	packageField = "Package: "
	versionField = "Version: "
)

// components are the parts of Debian's archive a release's source indexes
// are fetched for.
var components = []string{"main", "contrib", "non-free"}

// tempIssue is the name the tracker gives an issue that has no CVE.
var tempIssue = regexp.MustCompile(`^TEMP-[0-9]{7}-[0-9A-F]{6}$`)

// marking is the tracker's words on a package that are kept: the urgencies
// Debian's tracker, on which Freexian's is based, writes for a package it
// does not support and for a problem that does not affect it, and the status
// of an issue it has not decided, none of which Freexian states a meaning
// for.
var marking = &dataset.Marking{By: "Freexian's ELTS security tracker", Page: issuePage,
	Meanings: map[string]string{"end-of-life": "", "unimportant": "", undetermined: ""}}

// release is a Debian release the tracker covers after Debian's LTS: its
// version as a host reports it, its codename as the tracker and a host's
// repositories name it, and where Debian keeps its last source indexes and
// those of its security suite.
type release struct{ version, codename, archive, security string }

// releases are the releases Freexian's Extended LTS covers after Debian's
// LTS, as Freexian's pages state on 2026-12-04.
var releases = []release{
	{"9", "stretch", archivedArchive + "stretch/", archivedSecurity + "stretch/updates/"},
	{"10", "buster", archivedArchive + "buster/", archivedSecurity + "buster/updates/"},
	{"11", "bullseye", archivedArchive + "bullseye/", archivedSecurity + "bullseye-security/"},
}

// name is the release as what is kept and every report names it.
func (r release) name() string { return "Debian " + r.version + " (" + r.codename + ")" }

// indexes are the addresses of the release's source indexes and its
// security suite's, a component at a time, compressed with gzip.
func (r release) indexes() []string {
	var out []string
	for _, base := range []string{r.archive, r.security} {
		for _, c := range components {
			out = append(out, base+c+"/source/Sources.gz")
		}
	}
	return out
}

type (
	// Tracker is Freexian's Extended LTS security tracker as a dataset: the
	// issues it records of a Debian release Debian's LTS no longer covers,
	// read beside Debian's own advisories of the release.
	Tracker struct{}

	// trackedRelease is what the tracker states of an issue in one release.
	trackedRelease struct {
		Status  string `json:"status"`
		Fixed   string `json:"fixed_version"`
		Urgency string `json:"urgency"`
	}

	// header opens what is kept: its form, the release, how many issues
	// follow, and how many of them are kept without a description.
	header struct {
		Format      int                 `json:"format"`
		Release     string              `json:"release"`
		Issues      int                 `json:"issues"`
		Undescribed dataset.Undescribed `json:"undescribed,omitempty"`
	}

	// entry is an issue of a package as owatch keeps it: the package, the
	// issue by the tracker's name for it, the version that fixes it, where
	// one does, whether only Freexian's archive gives that version, the
	// tracker's word on it, where it is one kept, and what the tracker
	// states of the issue, where it states anything.
	entry struct {
		Package     string          `json:"package"`
		Issue       string          `json:"issue"`
		Fixed       string          `json:"fixed,omitempty"`
		Freexian    bool            `json:"freexian,omitempty"`
		Marked      string          `json:"marked,omitempty"`
		Description vulnrecord.Text `json:"description,omitzero"`
	}
)

// ID names the dataset.
func (Tracker) ID() string { return trackerID }

// AppliesTo reports whether host runs a Debian release the tracker covers
// after Debian's LTS.
func (Tracker) AppliesTo(host *osfingerprint.OSInfo) bool {
	_, err := releaseFor(host)
	return err == nil
}

// Gives is what the tracker gives a run.
func (Tracker) Gives() string {
	return "the vulnerabilities Freexian's Extended LTS tracker records of the installed packages"
}

// MaxBytes is the most a release's kept issues may hold, compressed.
func (Tracker) MaxBytes() int64 { return maxKept }

// FetchMaxBytes is the most the tracker and Debian's indexes may hold
// together.
func (Tracker) FetchMaxBytes() int64 { return maxFetched }

// Manager is the package manager whose packages the tracker names.
func (Tracker) Manager() string { return softwarelist.ManagerDpkg }

// Combining is how the tracker's issues combine with Debian's own records,
// which they are matched beside: a record whose fix is installed settles a
// vulnerability, as for Debian's.
func (Tracker) Combining() vulnrecord.Combining { return vulnrecord.FixClears }

// Systems is none of the tracker's own: the running kernel is an installed
// package the match takes from the inventory, as for Debian's records.
func (Tracker) Systems(*osfingerprint.OSInfo) ([]softwarelist.SoftwareEntry, []vulnmatch.System) {
	return nil, nil
}

// Release is the release a match of host reads.
func (Tracker) Release(host *osfingerprint.OSInfo) (string, error) {
	rel, err := releaseFor(host)
	if err != nil {
		return "", err
	}
	return rel.name(), nil
}

// Origin is the tracker's data, then Debian's last source indexes of host's
// release and of its security suite, which tell a fix Debian's archive
// carries from one only Freexian's gives. It is no origin at all for a host
// the dataset does not apply to, which a fetch refuses.
func (Tracker) Origin(host *osfingerprint.OSInfo) dataset.Origin {
	rel, err := releaseFor(host)
	if err != nil {
		return dataset.Origin{License: license, Attribution: attribution}
	}
	return dataset.Origin{URL: tracker, Files: rel.indexes(), License: license, Attribution: attribution}
}

// releaseFor is the release host runs, refusing a host the tracker does not
// cover after Debian's LTS.
func releaseFor(host *osfingerprint.OSInfo) (release, error) {
	if host == nil || host.OS != osfingerprint.OSLinux || host.Platform != "debian" {
		return release{}, fmt.Errorf("%s is for Debian hosts", trackerID)
	}
	major, _, _ := strings.Cut(host.PlatformVersion, ".")
	at := slices.IndexFunc(releases, func(r release) bool { return r.version == major })
	if at < 0 {
		return release{}, fmt.Errorf("%s covers Debian %s alone, not Debian %s", trackerID, versions(), dataset.Printable(host.PlatformVersion))
	}
	return releases[at], nil
}

// versions is the versions of the releases covered, as a refusal names them.
func versions() string {
	names := make([]string, len(releases))
	for i, r := range releases {
		names[i] = r.version
	}
	return strings.Join(names, ", ")
}

// Keep reads the fetched tracker, then Debian's indexes after it, and keeps
// the issues of host's release: each package's issue as the tracker names
// it, the version that fixes it, marked as Freexian's alone where it is above
// every version Debian's archive and security suite hold of the package, the
// tracker's word on it, and what the tracker states of it. An issue that
// never affected the release is left out, and one whose description cannot
// be kept is kept without it and counted in the header. The tracker is read
// a package at a time, so its whole is never held.
// A tracker or an index in any other form refuses what was fetched, so
// nothing is kept from it.
func (Tracker) Keep(fetched dataset.Fetched, host *osfingerprint.OSInfo, kept io.Writer) error {
	rel, err := releaseFor(host)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(io.NewSectionReader(fetched.Data, 0, fetched.Size))
	head := header{Format: keptFormat, Release: rel.name()}
	entries, err := readTracker(dec, rel.codename, &head.Undescribed)
	if err != nil {
		return fmt.Errorf("not the tracker's data: %w", err)
	}
	if len(entries) == 0 {
		return fmt.Errorf("the tracker holds no issue of %s", rel.name())
	}
	after := dec.InputOffset()
	newest, err := readIndexes(io.NewSectionReader(fetched.Data, after, fetched.Size-after))
	if err != nil {
		return fmt.Errorf("the indexes of Debian's archive of %s: %w", rel.name(), err)
	}
	for i := range entries {
		if err := entries[i].judge(newest); err != nil {
			return err
		}
	}
	head.Issues = len(entries)
	return dataset.WriteKept(kept, head, entries)
}

// readTracker reads the tracker's data from dec, a package at a time, and
// gives each issue of codename as it is kept, in order of package and issue,
// counting in left each kept without its description.
func readTracker(dec *json.Decoder, codename string, left *dataset.Undescribed) ([]entry, error) {
	if err := delim(dec, '{'); err != nil {
		return nil, err
	}
	var entries []entry
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		pkg, ok := tok.(string)
		if !ok {
			return nil, errors.New("a package is not named")
		}
		var issues map[string]struct {
			Description string                    `json:"description"`
			Releases    map[string]trackedRelease `json:"releases"`
		}
		if err := dec.Decode(&issues); err != nil {
			return nil, fmt.Errorf("%s: %w", dataset.Printable(pkg), err)
		}
		for _, issue := range slices.Sorted(maps.Keys(issues)) {
			it := issues[issue]
			r, ok := it.Releases[codename]
			if !ok {
				continue
			}
			e, keep, err := r.entry(pkg, issue)
			if err != nil {
				return nil, fmt.Errorf("%s of %s: %w", dataset.Printable(issue), dataset.Printable(pkg), err)
			}
			if keep {
				e.Description.Text, e.Description.Cut = left.Keep(it.Description)
				entries = append(entries, e)
			}
		}
	}
	if err := delim(dec, '}'); err != nil {
		return nil, err
	}
	slices.SortFunc(entries, func(a, b entry) int { return strings.Compare(a.place(), b.place()) })
	return entries, nil
}

// place orders the issues kept: by package, then by issue.
func (e entry) place() string { return e.Package + "\x00" + e.Issue }

// delim reads the next token of dec, refusing any other than want.
func delim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if got, ok := tok.(json.Delim); !ok || got != want {
		return fmt.Errorf("%v where %v opens or closes the packages", tok, want)
	}
	return nil
}

// entry is r, what the tracker states of issue of pkg in a release, as owatch
// keeps it, and whether it is kept: one that never affected the release is
// not. An issue the tracker has not decided is kept as unfixed, marked so.
// A status of any other word is refused.
func (r trackedRelease) entry(pkg, issue string) (entry, bool, error) {
	e := entry{Package: pkg, Issue: issue}
	switch r.Status {
	case resolved:
		if r.Fixed == notAffected {
			return entry{}, false, nil
		}
		if r.Fixed == "" {
			return entry{}, false, errors.New("it is resolved with no fixed version")
		}
		e.Fixed = r.Fixed
	case undetermined:
		e.Marked = undetermined
	case open:
	default:
		return entry{}, false, fmt.Errorf("its status %q is not one the tracker gives", dataset.Printable(r.Status))
	}
	if e.Marked == "" && r.Urgency != undetermined && marking.Kept(r.Urgency) {
		e.Marked = r.Urgency
	}
	return e, true, e.valid()
}

// readIndexes reads Debian's source indexes, compressed with gzip one after
// another after the tracker's data, for the newest version of each source
// package they hold. Indexes that hold no package refuse what was fetched.
func readIndexes(r io.Reader) (map[string]string, error) {
	return readIndexesWithin(r, maxIndexes)
}

// readIndexesWithin is readIndexes of indexes that may expand to limit
// bytes.
func readIndexesWithin(r io.Reader, limit int64) (map[string]string, error) {
	br := bufio.NewReader(r)
	for {
		b, err := br.ReadByte()
		switch {
		case errors.Is(err, io.EOF):
			return nil, errors.New("none follows the tracker's data")
		case err != nil:
			return nil, err
		}
		if !strings.ContainsRune(" \t\r\n", rune(b)) {
			if err := br.UnreadByte(); err != nil {
				return nil, err
			}
			break
		}
	}
	gz, err := gzip.NewReader(br)
	if err != nil {
		return nil, err
	}
	expanded := dataset.Limited(gz, limit)
	lines := bufio.NewReader(expanded)
	newest := map[string]string{}
	pkg := ""
	for {
		line, err := lines.ReadString('\n')
		if expanded.Past() {
			return nil, fmt.Errorf("they expand past %d bytes", limit)
		}
		if err := take(newest, &pkg, strings.TrimRight(line, "\r\n")); err != nil {
			return nil, err
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	if len(newest) == 0 {
		return nil, errors.New("they hold no source package")
	}
	return newest, nil
}

// take reads one line of a source index into newest: a stanza's package,
// which the line naming its version follows, and that version where it is
// newer than any other of the package. A stanza ends at its blank line, so
// one that names no package gives its version to none.
func take(newest map[string]string, pkg *string, line string) error {
	switch {
	case line == "":
		*pkg = ""
	case strings.HasPrefix(line, packageField):
		*pkg = strings.TrimPrefix(line, packageField)
	case strings.HasPrefix(line, versionField) && *pkg != "":
		version := strings.TrimPrefix(line, versionField)
		held, ok := newest[*pkg]
		if !ok {
			newest[*pkg] = version
			return nil
		}
		order, err := pkgversion.Dpkg(version, held)
		if err != nil {
			return fmt.Errorf("%s: %w", dataset.Printable(*pkg), err)
		}
		if order > 0 {
			newest[*pkg] = version
		}
	}
	return nil
}

// judge marks e's fix as Freexian's alone where it is above every version of
// its package Debian's indexes hold, or the package is in none of them.
func (e *entry) judge(newest map[string]string) error {
	if e.Fixed == "" {
		return nil
	}
	debian, ok := newest[e.Package]
	if !ok {
		e.Freexian = true
		return nil
	}
	order, err := pkgversion.Dpkg(e.Fixed, debian)
	if err != nil {
		return fmt.Errorf("%s of %s: %w", dataset.Printable(e.Issue), dataset.Printable(e.Package), err)
	}
	e.Freexian = order > 0
	return nil
}

// Check reads what was kept whole and refuses it unless it is the issues
// kept for host's release, each once and in the order Keep writes them.
func (t Tracker) Check(data io.Reader, host *osfingerprint.OSInfo) (dataset.Facts, error) {
	return t.Records(data, host, nil)
}

// Records is Check that gives each kept issue to each as a record of its
// package: the issue by the tracker's name, its CVE where the name is one, and
// the tracker's page of it. A fix Debian's archive carries is the release's
// own; one only Freexian's archive gives is published for Debian Extended LTS
// by Freexian, and needs a subscription to it unless host's package
// repositories name that archive for the release. The issues are sound only
// when Records returns no error. The tracker's data states no date, so the
// data's date is when it was fetched.
func (Tracker) Records(data io.Reader, host *osfingerprint.OSInfo, each func(vulnrecord.Record) error) (dataset.Facts, error) {
	rel, err := releaseFor(host)
	if err != nil {
		return dataset.Facts{}, err
	}
	stored, err := dataset.OpenGzipped(data, maxKeptExpanded, "the kept tracker issues")
	if err != nil {
		return dataset.Facts{}, fmt.Errorf("not the tracker issues kept: %w", err)
	}
	dec := json.NewDecoder(stored)
	dec.DisallowUnknownFields()
	var head header
	if err := dec.Decode(&head); err != nil {
		return dataset.Facts{}, stored.Err(fmt.Errorf("not the tracker issues kept: %w", err))
	}
	if err := head.check(rel); err != nil {
		return dataset.Facts{}, err
	}
	carried := carries(host, rel)
	words, kernel, before := map[string]bool{}, false, ""
	for i := range head.Issues {
		var e entry
		if err := dec.Decode(&e); err != nil {
			return dataset.Facts{}, stored.Err(fmt.Errorf("issue %d of %d cannot be read: %w", i+1, head.Issues, err))
		}
		if err := e.validAfter(before); err != nil {
			return dataset.Facts{}, fmt.Errorf("%s of %s: %w", dataset.Printable(e.Issue), dataset.Printable(e.Package), err)
		}
		before = e.place()
		if e.Marked != "" {
			words[e.Marked] = true
		}
		kernel = kernel || e.Package == kernelPackage
		if each != nil {
			if err := each(e.record(rel, carried)); err != nil {
				return dataset.Facts{}, err
			}
		}
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return dataset.Facts{}, stored.Err(errors.New("text follows the tracker issues the header counts"))
	}
	if err := stored.End(); err != nil {
		return dataset.Facts{}, err
	}
	return dataset.Facts{Version: rel.name(), Note: note(carried, kernel, words, head.Undescribed)}, nil
}

// validAfter refuses an issue that is not valid, or whose place is not after
// before, the place of the issue kept ahead of it, which is empty for the
// first.
func (e entry) validAfter(before string) error {
	if err := e.valid(); err != nil {
		return err
	}
	if e.place() <= before {
		return errors.New("it does not follow the issue before it, where each is kept once, in order of package and issue")
	}
	return nil
}

// check refuses a header not of the form Keep keeps, of another release than
// rel, counting no issue, or stating a count that cannot be.
func (h header) check(rel release) error {
	switch {
	case h.Format != keptFormat:
		return fmt.Errorf("kept tracker issues of format %d, where this version of owatch reads %d", h.Format, keptFormat)
	case h.Release != rel.name():
		return fmt.Errorf("the tracker issues were kept for %s, not %s", dataset.Printable(h.Release), rel.name())
	case h.Issues <= 0:
		return errors.New("the tracker issues kept count none")
	case h.Undescribed < 0 || int(h.Undescribed) > h.Issues:
		return errors.New("the tracker issues kept state a count that cannot be")
	}
	return nil
}

// valid refuses an issue not in the form Keep keeps: a package's name and a
// version as text, the tracker's name of an issue, Freexian's alone only with
// a fix, a word the tracker's issues are kept with, and a description read
// on the issue's own page.
func (e entry) valid() error {
	if err := dataset.CheckText("a package's name", e.Package); err != nil {
		return err
	}
	if !dataset.ValidCVE(e.Issue) && !tempIssue.MatchString(e.Issue) {
		return fmt.Errorf("%q is not the tracker's name of an issue", dataset.Printable(e.Issue))
	}
	if e.Fixed != "" {
		if err := dataset.CheckText("its fixed version", e.Fixed); err != nil {
			return err
		}
	} else if e.Freexian {
		return errors.New("it is Freexian's alone with no fix")
	}
	if e.Marked != "" && !marking.Kept(e.Marked) {
		return fmt.Errorf("it is marked %q, which is not a word the tracker's issues are kept with", dataset.Printable(e.Marked))
	}
	return dataset.CheckOwnPage("its description", e.Description)
}

// record is e as matching reads it, of rel, carried where host's repositories
// name Freexian's archive.
func (e entry) record(rel release, carried bool) vulnrecord.Record {
	a := vulnrecord.Affected{Package: e.Package, Ecosystem: rel.name(),
		Ranges: [][]vulnrecord.Bound{{{Kind: vulnrecord.From, Version: vulnrecord.First}}}}
	if e.Fixed != "" {
		a.Ranges[0] = append(a.Ranges[0], vulnrecord.Bound{Kind: vulnrecord.Before, Version: e.Fixed})
	}
	if e.Freexian {
		a.Ecosystem, a.ByProduct = product, true
		if !carried {
			a.Terms = vulnrecord.Subscription
		}
	}
	if e.Marked != "" {
		a.Marked, a.MarkedBy = e.Marked, marking.By
	}
	r := vulnrecord.Record{ID: e.Issue, Advisory: issuePage + e.Issue, Description: e.Description, Affected: []vulnrecord.Affected{a}}
	if dataset.ValidCVE(e.Issue) {
		r.Vulnerabilities = []string{e.Issue}
	}
	return r
}

// carries reports whether host's package repositories name Freexian's
// archive for rel, so the fixes only that archive gives are ones the host's
// repositories carry.
func carries(host *osfingerprint.OSInfo, rel release) bool {
	if host.Repositories == nil {
		return false
	}
	return slices.ContainsFunc(host.Repositories.Listed, func(r softwarelist.Repository) bool {
		return strings.Contains(r.URI, archive) && r.Suite == rel.codename
	})
}

// kernelPackage is the source package of the kernel a Debian release ships.
const kernelPackage = "linux"

// note is what the data's note says: whose data it is and what it covers, in
// Freexian's words, how a fix only Freexian's archive gives is told and what
// it needs, or that host's repositories carry it, Freexian's words on the
// kernel a release ships where its issues are kept, what the tracker
// marked, and how many issues left are kept without a description.
func note(carried, kernel bool, words map[string]bool, left dataset.Undescribed) string {
	parts := []string{`Freexian's Extended LTS security tracker, of "the subset of packages used by the customers of this service", in Freexian's words`}
	if carried {
		parts = append(parts, "a fix above Debian's own last version of its package is one only Freexian's archive gives, which the host's package repositories name, so they carry it")
	} else {
		parts = append(parts, "a fix above Debian's own last version of its package is one only Freexian's archive gives, which needs a subscription to "+product)
	}
	if kernel {
		parts = append(parts, `the kernel versions originally shipped with each Debian release "are no longer maintained during the Extended LTS phase", in Freexian's words`)
	}
	present := make([]string, 0, len(words))
	for w := range words {
		present = append(present, w)
	}
	if marked := marking.Note(present); marked != "" {
		parts = append(parts, marked)
	}
	if undescribed := left.Note(); undescribed != "" {
		parts = append(parts, undescribed)
	}
	return strings.Join(parts, "; ")
}
