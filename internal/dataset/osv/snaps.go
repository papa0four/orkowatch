// internal/dataset/osv/snaps.go

package osv

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	// snapsID names the dataset.
	snapsID = "osv-ubuntu-snaps"

	// snapsFormat is the version of the member that opens the kept data,
	// which lists the releases kept after it; each release's member is in
	// the form Ubuntu's own records are kept in.
	snapsFormat = 1

	// snapsBound is how many releases' records the kept data may hold at
	// the most each may: the six releases snaps are built on, 16.04 to
	// 26.04, held 86 MB together on 2026-12-15.
	snapsBound = 8

	// snapsLeadLimit bounds the member that lists the releases, a line.
	snapsLeadLimit = 1 << 20

	// snapsLeadWhat names that member in a refusal, and snapsHosts the
	// hosts the dataset is for.
	snapsLeadWhat = "the list of the releases kept"
	snapsHosts    = "Linux hosts whose snaps list packages of an Ubuntu release that is not the host's own"
)

// Snaps is Ubuntu's OSV data kept for the packages inside a host's snaps:
// the records of each Ubuntu release the snaps list packages of, read by a
// package's binary name, since a snap states no source. The release an
// Ubuntu host runs is not kept here: its own dataset holds it.
type Snaps struct{}

// snapsLead opens the kept data: the releases whose records follow, each a
// gzip member in that order, and those asked for that Ubuntu's dump holds
// no record of, both as Ubuntu numbers them, 22.04.
type snapsLead struct {
	Format   int      `json:"format"`
	Releases []string `json:"releases"`
	Without  []string `json:"without,omitempty"`
}

// ID names the dataset.
func (Snaps) ID() string { return snapsID }

// AppliesTo reports whether host's snaps list packages of an Ubuntu release
// whose records host's own dataset does not hold.
func (Snaps) AppliesTo(host *osfingerprint.OSInfo) bool { return len(snapVersions(host)) > 0 }

// Gives is what the records give a run.
func (Snaps) Gives() string { return "matching of the packages inside snaps" }

// MaxBytes is the most the kept records of every release may hold together.
func (Snaps) MaxBytes() int64 { return snapsBound * ubuntuKeptRelease }

// FetchMaxBytes is the most Ubuntu's dump may hold.
func (Snaps) FetchMaxBytes() int64 { return ubuntuDump }

// Origin is Ubuntu's dump, the file an Ubuntu host's own records are kept
// from, so a refresh of both fetches it once.
func (Snaps) Origin(host *osfingerprint.OSInfo) dataset.Origin { return Ubuntu().Origin(host) }

// snapVersions are the Ubuntu releases host's snaps list packages of, as
// Ubuntu numbers them, once each and in order, without the release an
// Ubuntu host runs. A release of another distribution, and one not named as
// Ubuntu numbers its releases, is none of them.
func snapVersions(host *osfingerprint.OSInfo) []string {
	if host == nil || host.OS != osfingerprint.OSLinux || host.Snaps == nil {
		return nil
	}
	var versions []string
	for _, r := range host.Snaps.Listed {
		if (Snaps{}).Carries(host, r) {
			versions = append(versions, r.Release)
		}
	}
	slices.Sort(versions)
	return slices.Compact(versions)
}

// Carries reports whether the records judge the packages inside a snap of
// host that are of the release of: an Ubuntu release, numbered as Ubuntu
// numbers them, that is not the one an Ubuntu host runs, whose own dataset
// holds it.
func (Snaps) Carries(host *osfingerprint.OSInfo, of softwarelist.Release) bool {
	own := Ubuntu().platform
	return host != nil && host.OS == osfingerprint.OSLinux && of.Distribution == own && ubuntuVersion.MatchString(of.Release) &&
		(host.Platform != own || of.Release != host.PlatformVersion)
}

// Manager is dpkg, whose packages Ubuntu's records name.
func (Snaps) Manager() string { return Ubuntu().Manager() }

// Combining is how Ubuntu's records of one vulnerability combine.
func (Snaps) Combining() vulnrecord.Combining { return Ubuntu().Combining() }

// Keep reads Ubuntu's dump once and writes the records of each release
// host's snaps list packages of, each as Ubuntu's own are kept and held to
// the same form, after a member that lists them. What each record gives
// each release is read on the goroutines that decode the dump's entries,
// and held in the dump's order. A release the dump holds
// no record of is listed as without any, and does not cost the others
// theirs; a dump with no record of any is refused.
func (Snaps) Keep(fetched dataset.Fetched, host *osfingerprint.OSInfo, kept io.Writer) error {
	versions := snapVersions(host)
	if len(versions) == 0 {
		return fmt.Errorf("%s is for %s", snapsID, snapsHosts)
	}
	d := Ubuntu()
	keepings := make(snapKeepings, len(versions))
	for i, version := range versions {
		rel, err := d.releaseNamed(version)
		if err != nil {
			return err
		}
		keepings[i] = d.keep(rel, nil)
	}
	if err := zipWorked(fetched.Data, fetched.Size, maxExpanded, keepings.of, keepings.hold); err != nil {
		return err
	}

	lead := snapsLead{Format: snapsFormat}
	var held snapKeepings
	for i, k := range keepings {
		if k.tally.Records == 0 {
			lead.Without = append(lead.Without, versions[i])
			continue
		}
		lead.Releases, held = append(lead.Releases, versions[i]), append(held, k)
	}
	if len(held) == 0 {
		return fmt.Errorf("the dump holds no record of Ubuntu %s; it holds %s", strings.Join(versions, ", "), named(keepings[0].seen))
	}
	out, err := dataset.BeginKept(kept, lead)
	if err != nil {
		return err
	}
	if err := out.End(); err != nil {
		return err
	}
	for _, k := range held {
		if err := k.write(kept); err != nil {
			return err
		}
	}
	return nil
}

// snapKeepings are the keepings of the releases one reading of the dump
// keeps, in the releases' order.
type snapKeepings []*keeping

// of is what rec gives each keeping, read on any goroutine.
func (ks snapKeepings) of(rec record) ([]taken, error) {
	of := make([]taken, len(ks))
	for i, k := range ks {
		var err error
		if of[i], err = rec.keptFor(k.rel); err != nil {
			return nil, err
		}
	}
	return of, nil
}

// hold holds in each keeping what a record gave it, each record's in the
// dump's order.
func (ks snapKeepings) hold(of []taken) error {
	for i, k := range ks {
		if err := k.hold(of[i]); err != nil {
			return err
		}
	}
	return nil
}

// Check reads the kept records whole and refuses them unless a member lists
// the releases and each release's member follows it in that order, held to
// what Ubuntu's own kept records are, with nothing after the last. Records
// kept for other snaps than host's are not refused for it: the note says
// which release host's snaps name that the data does not hold, and a
// refresh keeps it. The data's date is the newest of its releases', and its
// version the releases it holds.
func (s Snaps) Check(data io.Reader, host *osfingerprint.OSInfo) (dataset.Facts, error) {
	facts, _, err := s.walk(data, host, func(string) func(keptLine, release) error {
		return func(keptLine, release) error { return nil }
	})
	return facts, err
}

// CarriedRecords is Check that gives each, with the release it is of, each
// record of the binary packages wanted names of that release, as
// Dump.BinaryRecords gives a release's, and returns the releases the data
// holds, so one wanted that it does not hold is told from one it holds no
// record for. The records are sound only when it returns no error.
func (s Snaps) CarriedRecords(data io.Reader, host *osfingerprint.OSInfo, wanted map[softwarelist.Release][]string, each func(softwarelist.Release, vulnrecord.Record) error) (dataset.Facts, []softwarelist.Release, error) {
	own := Ubuntu().platform
	facts, versions, err := s.walk(data, host, func(version string) func(keptLine, release) error {
		of := softwarelist.Release{Distribution: own, Release: version}
		return byBinaries(wanted[of], func(r vulnrecord.Record) error { return each(of, r) })
	})
	if err != nil {
		return dataset.Facts{}, nil, err
	}
	held := make([]softwarelist.Release, 0, len(versions))
	for _, version := range versions {
		held = append(held, softwarelist.Release{Distribution: own, Release: version})
	}
	return facts, held, nil
}

// walk is the reading of the kept records Check states: of each release in
// turn, named as Ubuntu numbers it, it asks visit what to give that
// release's lines to, each given once judged, a source's binaries or a
// record, and it returns the releases the data holds.
func (Snaps) walk(data io.Reader, host *osfingerprint.OSInfo, visit func(version string) func(line keptLine, rel release) error) (dataset.Facts, []string, error) {
	wanted := snapVersions(host)
	if len(wanted) == 0 {
		return dataset.Facts{}, nil, fmt.Errorf("%s is for %s", snapsID, snapsHosts)
	}
	stored, err := dataset.OpenGzipped(data, snapsLeadLimit, snapsLeadWhat)
	if err != nil {
		return dataset.Facts{}, nil, fmt.Errorf("not kept OSV records: %w", err)
	}
	lead, err := readLead(stored)
	if err != nil {
		return dataset.Facts{}, nil, stored.Err(fmt.Errorf("not kept OSV records: %w", err))
	}

	d := Ubuntu()
	var facts dataset.Facts
	var names, notes []string
	for _, version := range wanted {
		if !slices.Contains(lead.Releases, version) && !slices.Contains(lead.Without, version) {
			notes = append(notes, fmt.Sprintf("the records of Ubuntu %s, which a snap of this host lists packages of, are not held; fetch them with owatch data refresh", version))
		}
	}
	for _, version := range lead.Without {
		notes = append(notes, fmt.Sprintf("Ubuntu's records hold none of Ubuntu %s", version))
	}
	for _, version := range lead.Releases {
		rel, err := d.releaseNamed(version)
		if err != nil {
			return dataset.Facts{}, nil, err
		}
		if stored, err = stored.Next(maxKeptExpanded, keptWhat); err != nil {
			return dataset.Facts{}, nil, err
		}
		if stored == nil {
			return dataset.Facts{}, nil, fmt.Errorf("the records of %s, which the data lists, do not follow", rel.name)
		}
		of, err := d.readMember(stored, rel, host, visit(version))
		var other otherRelease
		switch {
		case errors.As(err, &other):
			return dataset.Facts{}, nil, fmt.Errorf("the records of %s follow where the data lists those of %s", other.held, other.read)
		case err != nil:
			return dataset.Facts{}, nil, fmt.Errorf("%s: %w", rel.name, err)
		}
		facts.Date, facts.NewestPublished = dataset.Later(facts.Date, of.Date), dataset.Later(facts.NewestPublished, of.NewestPublished)
		names = append(names, rel.name)
		if of.Note != "" {
			notes = append(notes, rel.name+": "+of.Note)
		}
	}
	if err := stored.End(); err != nil {
		return dataset.Facts{}, nil, err
	}
	facts.Version, facts.Note = strings.Join(names, ", "), strings.Join(notes, "; ")
	return facts, lead.Releases, nil
}

// readLead reads the member that opens the kept data, one line and no
// more, and refuses one Keep does not write: of another form, with no
// release, or with a release that is not one of Ubuntu's, is named twice or
// out of order, or is said both to follow and to have no record.
func readLead(stored io.Reader) (snapsLead, error) {
	in := bufio.NewReader(stored)
	var lead snapsLead
	if err := dataset.FirstLine(in, &lead); err != nil {
		return snapsLead{}, err
	}
	var rest onlySpace
	if _, err := io.Copy(&rest, in); err != nil {
		return snapsLead{}, err
	}
	switch {
	case rest.other:
		return snapsLead{}, errors.New("text follows the list of the releases kept")
	case lead.Format != snapsFormat:
		return snapsLead{}, fmt.Errorf("the releases kept are listed in form %d, where this version of owatch reads %d", lead.Format, snapsFormat)
	case len(lead.Releases) == 0:
		return snapsLead{}, errors.New("no release is listed as kept")
	case !inOrder(lead.Releases) || !inOrder(lead.Without):
		return snapsLead{}, errors.New("the releases are not listed once each, in order")
	}
	for _, version := range slices.Concat(lead.Releases, lead.Without) {
		if !ubuntuVersion.MatchString(version) {
			return snapsLead{}, fmt.Errorf("%s is listed, which is no release of Ubuntu's", dataset.Printable(version))
		}
	}
	for _, version := range lead.Without {
		if slices.Contains(lead.Releases, version) {
			return snapsLead{}, fmt.Errorf("the release %s is listed both as kept and as without a record", version)
		}
	}
	return lead, nil
}
