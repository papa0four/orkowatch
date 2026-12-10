// internal/dataset/apple/records.go

package apple

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/nvd"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/pkgversion"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// The notes of the data: what it is of from each place, and what of it a
// run does not judge.
const (
	advisoriesNote   = "Apple's security releases of macOS since 2024-01-22, as its advisories state them"
	nvdNote          = "Apple's CVE records of macOS, as NVD gives them"
	improvementsNote = "a Background Security Improvement installed on the host is not read, " +
		"so a fix Apple delivers as one is not judged"
)

// read is what Records learns of the kept vulnerabilities for a host of one
// major release: the oldest and newest release of it any names, and how many
// are fixed only in a later major release.
type read struct {
	major         string
	oldest        string
	onlyLater     int
	newestRelease string
}

// Check reads what was kept whole and refuses it unless it is Apple's
// releases of macOS as Keep keeps them.
func (d MacOS) Check(data io.Reader, host *osfingerprint.OSInfo) (dataset.Facts, error) {
	return d.Records(data, host, nil)
}

// Records is Check that gives each kept vulnerability fixed in host's major
// release to each, as a record of macOS affected below the first release of
// that major that fixes it, described as that release's advisory, or NVD,
// describes it. A vulnerability fixed only in other major
// releases is given to none: Apple does not state whether a release it did
// not fix it in is affected, and how many are fixed only in a later one is
// stated in the note. A host whose version is no version of macOS is given
// none, and its macOS is stated as not judged by Systems. The data's date is
// the newest change, its newest publication the latest time a vulnerability
// was first published, and its version the newest release it names.
func (d MacOS) Records(data io.Reader, host *osfingerprint.OSInfo, each func(vulnrecord.Record) error) (dataset.Facts, error) {
	if !d.AppliesTo(host) {
		return dataset.Facts{}, errors.New(hosts)
	}
	stored, err := dataset.OpenGzipped(data, maxExpanded, "the kept macOS data")
	if err != nil {
		return dataset.Facts{}, fmt.Errorf("not Apple's data kept: %w", err)
	}
	dec := json.NewDecoder(stored)
	dec.DisallowUnknownFields()
	var head header
	if err := dec.Decode(&head); err != nil {
		return dataset.Facts{}, stored.Err(fmt.Errorf("not Apple's data kept: %w", err))
	}
	if err := head.check(); err != nil {
		return dataset.Facts{}, err
	}
	r := read{}
	if major, err := majorOf(host.PlatformVersion); err == nil {
		r.major = major
	}
	var newest, newestPublished time.Time
	named := map[string]bool{}
	for i := range head.Records {
		var k kept
		if err := dec.Decode(&k); err != nil {
			return dataset.Facts{}, stored.Err(fmt.Errorf("vulnerability %d of %d cannot be read: %w", i+1, head.Records, err))
		}
		published, modified, err := k.valid(head.From)
		switch {
		case err != nil:
			return dataset.Facts{}, fmt.Errorf("%s: %w", dataset.Printable(k.ID), err)
		case named[k.ID]:
			return dataset.Facts{}, fmt.Errorf("%s is named twice", k.ID)
		}
		named[k.ID] = true
		newest, newestPublished = dataset.Later(newest, modified), dataset.Later(newestPublished, published)
		record, ok := r.take(k)
		if ok && each != nil {
			if err := each(record); err != nil {
				return dataset.Facts{}, err
			}
		}
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return dataset.Facts{}, stored.Err(errors.New("text follows the vulnerabilities the header counts"))
	}
	if err := stored.End(); err != nil {
		return dataset.Facts{}, err
	}
	return dataset.Facts{Date: newest, NewestPublished: newestPublished, Version: release + " " + r.newestRelease, Note: r.note(head, host.PlatformVersion)}, nil
}

// take notes k, and gives the record of it for the host's major release,
// with what the first release of that major to fix it states of it, or not
// ok when no release of that major fixes it.
func (r *read) take(k kept) (vulnrecord.Record, bool) {
	var first fix
	later := false
	for _, f := range k.Fixes {
		r.newestRelease = newer(r.newestRelease, f.Version)
		major := majorPart(f.Version)
		switch {
		case r.major == "":
		case major == r.major:
			if first.Version == "" || older(f.Version, first.Version) {
				first = f
			}
			if r.oldest == "" || older(f.Version, r.oldest) {
				r.oldest = f.Version
			}
		case newerMajor(major, r.major):
			later = true
		}
	}
	if first.Version == "" {
		if later {
			r.onlyLater++
		}
		return vulnrecord.Record{}, false
	}
	var scores []vulnrecord.Score
	if strings.HasPrefix(k.Vector, "CVSS:3") {
		scores = []vulnrecord.Score{{Type: "CVSS_V3", Score: k.Vector}}
	}
	advisory := ""
	if first.Advisory != "" {
		advisory = advisoryPrefix + first.Advisory
	}
	record := vulnrecord.Record{ID: k.ID, Vulnerabilities: []string{k.ID}, Published: k.Published, Modified: k.Modified, Advisory: advisory, Scores: scores,
		Affected: []vulnrecord.Affected{{Package: release, Ecosystem: release,
			Ranges: [][]vulnrecord.Bound{{{Kind: vulnrecord.From, Version: vulnrecord.First}, {Kind: vulnrecord.Before, Version: first.Version}}}}}}
	if len(first.Described) > 0 {
		record.Described = map[string][]vulnrecord.Text{k.ID: first.Described}
	}
	return record, true
}

// older reports whether version a of macOS is older than b; newer is the
// newer of a and b, b where a is none; and newerMajor whether major release
// a is later than b.
func older(a, b string) bool {
	order, err := pkgversion.MacOS(a, b)
	return err == nil && order < 0
}

func newer(a, b string) string {
	if a == "" || older(a, b) {
		return b
	}
	return a
}

func newerMajor(a, b string) bool { return older(b, a) }

// note is what the data is of, where it came from, what of it the host's
// major release does not judge, as a host below the oldest release of its
// major the data names or of a major it names none of, how many
// vulnerabilities are fixed only in a later major, what was left out, and
// how many are kept without a description.
func (r read) note(head header, version string) string {
	note := advisoriesNote
	if head.From == fromNVD {
		note = nvdNote
	}
	if head.AsPage > 0 {
		note += fmt.Sprintf("; %d of its %d advisories read as their page, of which Apple publishes no CSAF", head.AsPage, head.Advisories)
	}
	note += "; " + improvementsNote
	switch {
	case r.major == "":
	case r.oldest == "":
		note += fmt.Sprintf("; the data names no release of macOS %s, so none of its fixes is judged", r.major)
	case older(version, r.oldest):
		note += fmt.Sprintf("; its fixes of macOS %s begin at %s, the oldest release of it the data names, so a fix in a release before it is not judged", r.major, r.oldest)
	}
	if r.onlyLater > 0 {
		note += fmt.Sprintf("; %d fixed only in a later major release, which Apple does not say whether macOS %s is affected by", r.onlyLater, r.major)
	}
	if head.LeftIDs > 0 {
		note += fmt.Sprintf("; %d left out, not CVEs or not fixed in the release their advisory is of", head.LeftIDs)
	}
	if head.LeftFixes > 0 {
		note += fmt.Sprintf("; %d fixed versions left out, not versions of macOS", head.LeftFixes)
	}
	if left := head.Undescribed.Note(); left != "" {
		note += "; " + left
	}
	return note
}

// check refuses a header not of the form Keep keeps, from neither place, or
// counting no vulnerability.
func (h header) check() error {
	switch {
	case h.Format != keptFormat:
		return fmt.Errorf("the macOS data was kept in form %d, where this version of owatch reads %d", h.Format, keptFormat)
	case h.From != fromAdvisories && h.From != fromNVD:
		return fmt.Errorf("the macOS data was kept from %q, which is neither its advisories nor NVD", dataset.Printable(h.From))
	case h.Records <= 0 || h.LeftIDs < 0 || h.LeftFixes < 0 || h.AsPage < 0 || h.AsPage > h.Advisories || h.Undescribed < 0:
		return errors.New("the macOS data kept counts no vulnerability")
	}
	return nil
}

// valid refuses a kept vulnerability whose identifier, dates, vector, or
// fixes are not as Keep keeps them from from, and gives when it was
// published and last modified. What a fix states of it is text read at the
// fix's own advisory, when kept from the advisories, and at the CVE's page
// at NVD, when kept from NVD.
func (k kept) valid(from string) (published, modified time.Time, err error) {
	if !dataset.ValidCVE(k.ID) {
		return time.Time{}, time.Time{}, fmt.Errorf("%s is not a CVE", dataset.Printable(k.ID))
	}
	if published, err = time.Parse(time.RFC3339, k.Published); err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("its published time %q is not a time", dataset.Printable(k.Published))
	}
	if modified, err = time.Parse(time.RFC3339, k.Modified); err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("its modified time %q is not a time", dataset.Printable(k.Modified))
	}
	if k.Vector != "" {
		if err := dataset.CheckText("its vector", k.Vector); err != nil {
			return time.Time{}, time.Time{}, err
		}
	}
	if len(k.Fixes) == 0 {
		return time.Time{}, time.Time{}, errors.New("it names no release that fixes it")
	}
	for _, f := range k.Fixes {
		if _, err := pkgversion.MacOS(f.Version, f.Version); err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("its fixed version: %w", err)
		}
		if f.Advisory != "" && !advisoryNumber.MatchString(f.Advisory) {
			return time.Time{}, time.Time{}, fmt.Errorf("its advisory %q is no number", dataset.Printable(f.Advisory))
		}
		for _, d := range f.Described {
			if err := described(d, from, k.ID); err != nil {
				return time.Time{}, time.Time{}, err
			}
		}
	}
	return published, modified, nil
}

// described refuses d, what a fix of the CVE named id states of it, unless it
// is text as Keep keeps it from from.
func described(d vulnrecord.Text, from, id string) error {
	switch {
	case d.Text == "":
		return errors.New("its description holds no text")
	case from == fromNVD:
		return dataset.CheckReadAt("its description", d, nvd.Detail(id))
	}
	return dataset.CheckOwnPage("its description", d)
}
