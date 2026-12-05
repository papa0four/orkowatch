// internal/dataset/lifecycle/vendor.go

package lifecycle

import (
	"cmp"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

const (
	// vendorID names the dataset in the store.
	vendorID = "lifecycle-vendor"

	// noRelease is the version of a record that names no release of the
	// host, which a check still passes, as a development release's host is
	// told and refused nothing.
	noRelease = "no release of this host"

	// fedoraPrefix is the prefix of the identifiers of Fedora's own
	// releases in Bodhi, which tells one from a release of EPEL.
	fedoraPrefix = "FEDORA"

	// redHatProduct is the product Red Hat's answer is asked for.
	redHatProduct = "Red Hat Enterprise Linux"

	// dateFormat is what Red Hat's answer says of a phase's start or end
	// that is a date, and not a word such as Ongoing.
	dateFormat = "date"

	// The columns every list of distro-info-data opens with, by their
	// place in a row.
	columnVersion  = 0
	columnCodename = 1
	columnCreated  = 3
)

// Vendor is a distribution's own record of its releases as a dataset, for
// the distributions that publish one.
type Vendor struct{}

// vendor is one distribution's record: the distribution's name, what a
// report calls the record as the source of a date, and the vendor as what
// gives it, whether what it says of
// a release is the release's state there, the address of the record, which ends in the host's release where each release has its own,
// the terms it comes under, and how its releases are read from it, with the
// date the record gives itself where it gives one.
type vendor struct {
	name        string
	source      string
	by          string
	states      bool
	url         string
	byRelease   bool
	license     string
	attribution string
	read        func(data io.Reader) ([]stated, time.Time, error)
}

// stated is a release as a vendor's record states it: the name a host's
// version names it by, the record's own writing of that name, what the
// record says of the release beside its dates, the date each phase of its
// support ends, empty where the record gives none, and the phases it dates
// that endoflife.date's record has no place for.
type stated struct {
	name, as, note string
	ends           [phases]string
	further        []further
}

// further is a phase a vendor's record dates beyond those endoflife.date's
// record names, under the record's own name for it.
type further struct {
	name, ends string
}

// distroInfo is the attribution of distro-info-data, as its copyright file
// states it.
const distroInfo = "distro-info-data, https://salsa.debian.org/debian/distro-info-data. " +
	"Copyright 2009-2024 Benjamin Drung, 2009-2021 Stefano Rivera."

// vendors is the record of each distribution that publishes one, by the
// platform its fingerprint states. A release is named in it by the numbers
// of the host's version that name it in endoflife.date's record.
var vendors = map[string]vendor{
	"alpine": {name: "Alpine", source: "Alpine's list of releases", by: "Alpine", url: "https://alpinelinux.org/releases.json",
		license:     "No license stated by Alpine Linux with its list of releases",
		attribution: "Alpine Linux's list of releases, https://alpinelinux.org/releases/",
		read:        alpineBranches},
	"debian": {name: "Debian", source: "Debian's distro-info-data", by: "Debian", url: "https://salsa.debian.org/debian/distro-info-data/-/raw/main/debian.csv",
		license: "ISC", attribution: distroInfo,
		read: columns("version,codename,series,created,release,eol,eol-lts,eol-elts",
			map[string]int{"eol": active, "eol-lts": security, "eol-elts": extended})},
	"fedora": {name: "Fedora", source: "Fedora's Bodhi", by: "Fedora", states: true, url: "https://bodhi.fedoraproject.org/releases/F", byRelease: true,
		license:     "No license stated by Fedora with Bodhi's record of a release",
		attribution: "Fedora's Bodhi, https://bodhi.fedoraproject.org",
		read:        bodhiRelease},
	"redhat": {name: redHatProduct, source: "Red Hat's product life cycle data", by: "Red Hat", url: "https://access.redhat.com/product-life-cycles/api/v1/products?name=Red%20Hat%20Enterprise%20Linux",
		license:     "No license stated by Red Hat with its product life cycle data",
		attribution: "Red Hat's product life cycles, https://access.redhat.com/product-life-cycles",
		read:        redHatVersions},
	"ubuntu": {name: "Ubuntu", source: "Ubuntu's distro-info-data", by: "Ubuntu", url: "https://salsa.debian.org/debian/distro-info-data/-/raw/main/ubuntu.csv",
		license: "ISC", attribution: distroInfo,
		read: columns("version,codename,series,created,release,eol,eol-server,eol-esm,eol-legacy",
			map[string]int{"eol": security, "eol-esm": extended, "eol-legacy": beyond})},
}

// ID names the dataset.
func (Vendor) ID() string { return vendorID }

// AppliesTo reports whether host's distribution publishes a record owatch
// reads, at an address host's version names where each release has its own.
func (Vendor) AppliesTo(host *osfingerprint.OSInfo) bool {
	_, _, ok := vendorOf(host)
	return ok
}

// Gives is what the record gives a run.
func (Vendor) Gives() string { return "the vendor's own support dates of the host's release" }

// MaxBytes is the most a vendor's record may hold. The largest, Alpine's,
// held 41 KiB on 2026-12-02.
func (Vendor) MaxBytes() int64 { return maxBytes }

// Origin is the record of host's distribution, and its terms. It is no
// origin at all for a host no record is read for, which a fetch refuses.
func (Vendor) Origin(host *osfingerprint.OSInfo) dataset.Origin {
	v, release, ok := vendorOf(host)
	if !ok {
		return dataset.Origin{}
	}
	origin := dataset.Origin{URL: v.url, License: v.license, Attribution: v.attribution}
	if v.byRelease {
		origin.URL += release
	}
	return origin
}

// Check refuses data that is not the record of host's distribution, or is
// the record of another release where each release has its own. It gives as
// the data's version host's release as the record names it, as its note
// what the record says of the release, and as its date the one the record
// gives itself, where it gives one. A record that names no release of host
// passes, and says so.
func (Vendor) Check(data io.Reader, host *osfingerprint.OSInfo) (dataset.Facts, error) {
	_, _, _, facts, err := vendorChecked(data, host)
	return facts, err
}

// vendorChecked is host's release in the record data holds, as Check judges
// it, and whether the record names it, with the record's vendor and the
// facts Check gives.
func vendorChecked(data io.Reader, host *osfingerprint.OSInfo) (vendor, stated, bool, dataset.Facts, error) {
	v, release, ok := vendorOf(host)
	if !ok {
		return v, stated{}, false, dataset.Facts{}, errors.New("no vendor's record is read for this host")
	}
	releases, date, err := v.read(data)
	if err != nil {
		return v, stated{}, false, dataset.Facts{}, err
	}
	if at := slices.IndexFunc(releases, func(s stated) bool { return s.name == release }); at >= 0 {
		s := releases[at]
		return v, s, true, dataset.Facts{Date: date, Version: dataset.Printable(v.name + " " + s.as), Note: dataset.Printable(s.note)}, nil
	}
	switch {
	case v.byRelease:
		return v, stated{}, false, dataset.Facts{}, fmt.Errorf("it is the record of %s %s, and this host's release is %s", v.name, dataset.Printable(releases[0].as), release)
	case release == "":
		return v, stated{}, false, dataset.Facts{Date: date, Version: noRelease, Note: unnamed + fmt.Sprintf("its version %q does not name one", dataset.Printable(host.PlatformVersion))}, nil
	}
	return v, stated{}, false, dataset.Facts{Date: date, Version: noRelease, Note: unnamed + "the data holds no release " + release}, nil
}

// vendorOf is the record of host's distribution and the name of host's
// release in it, empty when host's version names none, and false for a host
// no record is read for: one whose distribution publishes none, or whose
// version names no release where the record's address needs one.
func vendorOf(host *osfingerprint.OSInfo) (vendor, string, bool) {
	if host == nil || host.OS != osfingerprint.OSLinux {
		return vendor{}, "", false
	}
	v, ok := vendors[host.Platform]
	if !ok {
		return vendor{}, "", false
	}
	release, named := leading(host.PlatformVersion, linux[host.Platform].numbers)
	return v, release, named || !v.byRelease
}

// columns reads a list of distro-info-data that opens with the columns of
// head: a release a row, named by its version up to any word after it, as
// Ubuntu writes 22.04 LTS, with its codename as what is said of it. A row
// with no version, as Debian's of sid, is no release a host's version names.
// ends names the phase the date of each column ends, or beyond for one
// endoflife.date's record has no place for, stated under the column's own
// name.
func columns(head string, ends map[string]int) func(io.Reader) ([]stated, time.Time, error) {
	want := strings.Split(head, ",")
	return func(data io.Reader) ([]stated, time.Time, error) {
		list := csv.NewReader(data)
		list.FieldsPerRecord = -1
		rows, err := list.ReadAll()
		if err != nil || len(rows) == 0 {
			return nil, time.Time{}, fmt.Errorf("not a list of releases: %w", cmp.Or(err, io.ErrUnexpectedEOF))
		}
		if got := rows[0]; len(got) < len(want) || !slices.Equal(got[:len(want)], want) {
			return nil, time.Time{}, fmt.Errorf("its columns are %q, and this host's list opens with %q", dataset.Printable(strings.Join(got, ",")), head)
		}
		var releases []stated
		for n, row := range rows[1:] {
			if len(row) <= columnCreated || row[columnCodename] == "" {
				return nil, time.Time{}, fmt.Errorf("row %d names no release", n+1)
			}
			if err := rowDated(row); err != nil {
				return nil, time.Time{}, err
			}
			if name, _, _ := strings.Cut(row[columnVersion], " "); name != "" {
				s := stated{name: name, as: row[columnVersion], note: row[columnCodename]}
				s.end(want, row, ends)
				releases = append(releases, s)
			}
		}
		if len(releases) == 0 {
			return nil, time.Time{}, errors.New("it holds no releases")
		}
		return releases, time.Time{}, nil
	}
}

// end takes from row, a row of a list of the columns head, the date each
// phase ends, as ends names the phase of each column.
func (s *stated) end(head, row []string, ends map[string]int) {
	for at, date := range row[:min(len(row), len(head))] {
		switch phase, dates := ends[head[at]]; {
		case !dates || date == "":
		case phase == beyond:
			s.further = append(s.further, further{name: head[at], ends: date})
		default:
			s.ends[phase] = date
		}
	}
}

// rowDated refuses a row of a list whose date, in any column from the one
// the release was created in, is not written as a date is. A column left
// empty is a date the list does not give.
func rowDated(row []string) error {
	for _, date := range row[columnCreated:] {
		if date == "" {
			continue
		}
		if err := dated(row[columnCodename], &date); err != nil {
			return err
		}
	}
	return nil
}

// alpineBranches reads Alpine's list of releases: a release each branch
// named by a version, as v3.20, which edge is not.
func alpineBranches(data io.Reader) ([]stated, time.Time, error) {
	var list struct {
		Branches []struct {
			Name    string  `json:"rel_branch"`
			Started *string `json:"branch_date"`
			Ends    *string `json:"eol_date"`
		} `json:"release_branches"`
	}
	if err := whole(data, &list); err != nil {
		return nil, time.Time{}, fmt.Errorf("not Alpine's list of releases: %w", err)
	}
	var releases []stated
	for i, b := range list.Branches {
		if b.Name == "" {
			return nil, time.Time{}, fmt.Errorf("branch %d has no name", i+1)
		}
		if err := dated(b.Name, b.Started, b.Ends); err != nil {
			return nil, time.Time{}, err
		}
		if name, versioned := strings.CutPrefix(b.Name, "v"); versioned {
			s := stated{name: name, as: b.Name}
			if b.Ends != nil {
				s.ends[security] = *b.Ends
			}
			releases = append(releases, s)
		}
	}
	if len(releases) == 0 {
		return nil, time.Time{}, errors.New("it holds no releases")
	}
	return releases, time.Time{}, nil
}

// bodhiRelease reads Bodhi's record of one release of Fedora, with its
// state, current or archived, as what is said of it.
func bodhiRelease(data io.Reader) ([]stated, time.Time, error) {
	var r struct {
		Version  string  `json:"version"`
		Prefix   string  `json:"id_prefix"`
		State    string  `json:"state"`
		Released *string `json:"released_on"`
		Ends     *string `json:"eol"`
	}
	if err := whole(data, &r); err != nil {
		return nil, time.Time{}, fmt.Errorf("not Bodhi's record of a release: %w", err)
	}
	if r.Version == "" || r.State == "" || r.Prefix != fedoraPrefix {
		return nil, time.Time{}, errors.New("not Bodhi's record of a release of Fedora")
	}
	if err := dated(r.Version, r.Released, r.Ends); err != nil {
		return nil, time.Time{}, err
	}
	s := stated{name: r.Version, as: r.Version, note: r.State}
	if r.Ends != nil {
		s.ends[security] = *r.Ends
	}
	return []stated{s}, time.Time{}, nil
}

// redHatPhase is a phase of a version in Red Hat's answer: its start and
// its end, and of each whether it is a date or a word.
type redHatPhase struct {
	Name        string `json:"name"`
	Start       string `json:"start_date"`
	StartFormat string `json:"start_date_format"`
	End         string `json:"end_date"`
	EndFormat   string `json:"end_date_format"`
}

// redHatPhases is the phase of a release's support each phase of Red Hat's
// answer is, by its name there.
var redHatPhases = map[string]int{
	"Full support":                             active,
	"Maintenance support":                      security,
	"Extended life cycle support (ELS) add-on": extended,
}

// dated refuses a phase of the release named name whose start or end is
// said to be a date and is not written as one.
func (p redHatPhase) dated(name string) error {
	for _, d := range [][2]string{{p.Start, p.StartFormat}, {p.End, p.EndFormat}} {
		if d[1] != dateFormat {
			continue
		}
		if _, err := time.Parse(time.RFC3339, d[0]); err != nil {
			return fmt.Errorf("release %s gives %q as a date", dataset.Printable(name), dataset.Printable(d[0]))
		}
	}
	return nil
}

// redHatVersions reads Red Hat's answer of its product's life cycle: a
// release each version, with the phase it is in as what is said of it, and
// the time the answer says it was made.
func redHatVersions(data io.Reader) ([]stated, time.Time, error) {
	var answer struct {
		Data []struct {
			Name     string `json:"name"`
			Versions []struct {
				Name   string        `json:"name"`
				Type   string        `json:"type"`
				Phases []redHatPhase `json:"phases"`
			} `json:"versions"`
		} `json:"data"`
		Metadata struct {
			Timestamp int64 `json:"timestamp"`
		} `json:"metadata"`
	}
	if err := whole(data, &answer); err != nil {
		return nil, time.Time{}, fmt.Errorf("not Red Hat's answer of a product's life cycle: %w", err)
	}
	if len(answer.Data) != 1 || answer.Data[0].Name != redHatProduct {
		return nil, time.Time{}, errors.New("not Red Hat's answer of the life cycle of " + redHatProduct)
	}
	var releases []stated
	for i, v := range answer.Data[0].Versions {
		if v.Name == "" {
			return nil, time.Time{}, fmt.Errorf("version %d has no name", i+1)
		}
		s := stated{name: v.Name, as: v.Name, note: v.Type}
		for _, p := range v.Phases {
			if err := p.dated(v.Name); err != nil {
				return nil, time.Time{}, err
			}
			if phase, named := redHatPhases[p.Name]; named && p.EndFormat == dateFormat {
				s.ends[phase] = p.End[:len(day)]
			}
		}
		releases = append(releases, s)
	}
	if len(releases) == 0 {
		return nil, time.Time{}, errors.New("it holds no releases")
	}
	var made time.Time
	if answer.Metadata.Timestamp > 0 {
		made = time.UnixMilli(answer.Metadata.Timestamp)
	}
	return releases, made, nil
}
