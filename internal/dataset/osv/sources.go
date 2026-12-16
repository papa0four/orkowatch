// internal/dataset/osv/sources.go

package osv

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// Ubuntu's records name a source package and list, in each entry, the binary
// packages built from it, each at its own version at the entry's fix, which
// is the source's for most and not for some: fonts-opensymbol is at
// 2:102.12+LibO7.2.1 where libreoffice is at 1:7.2.1. What is kept of such a
// release names each source's binaries once, ahead of its records, and holds
// on an entry only the binaries whose version is not its fix, so a package
// named by its binary name alone can be judged by its source's records.

// listing is one binary package an entry of such a record lists, with its
// version.
type listing struct {
	Name    string `json:"binary_name"`
	Version string `json:"binary_version"`
}

// listingsOf is the binary packages an entry's ecosystem-specific part
// lists, none for an entry with no such part.
func listingsOf(specific json.RawMessage) ([]listing, error) {
	if len(specific) == 0 {
		return nil, nil
	}
	var part struct {
		Binaries []listing `json:"binaries"`
	}
	if err := json.Unmarshal(specific, &part); err != nil {
		return nil, fmt.Errorf("its binary packages are not listed by name and version: %w", err)
	}
	return part.Binaries, nil
}

// fixOf is the version that fixes ranges, none where they state none, and
// whether they are one range from its introduction, to that fix where it has
// one: the two forms every entry of Ubuntu's five supported releases had on
// 2026-12-15, and the only ones in which a binary's own version can stand
// for the fix.
func fixOf(ranges [][]Event) (fixed string, plain bool) {
	if len(ranges) != 1 || len(ranges[0]) == 0 || len(ranges[0]) > 2 || len(ranges[0][0]) != 1 || ranges[0][0][eventIntroduced] == "" {
		return "", false
	}
	if len(ranges[0]) == 1 {
		return "", true
	}
	if fixed = ranges[0][1][eventFixed]; len(ranges[0][1]) != 1 || fixed == "" {
		return "", false
	}
	return fixed, true
}

// ownVersions are the binaries of listings, those of an entry kept as ka,
// whose version is not ka's fix, each with that version, none where ka has
// no fix: a binary's version is then of no use. Listings beside ranges that
// are not as fixOf reads them, a version kept that is not text, and a binary
// listed at two versions of which one is kept, refuse the record.
func ownVersions(listings []listing, ka Affected) (map[string]string, error) {
	if len(listings) == 0 {
		return nil, nil
	}
	fixed, plain := fixOf(ka.Ranges)
	switch {
	case !plain:
		return nil, errors.New("its binary packages are listed with ranges that are not one from its introduction, to its fix where it has one")
	case fixed == "":
		return nil, nil
	}
	var own map[string]string
	for _, l := range listings {
		if l.Version == fixed {
			continue
		}
		if err := dataset.CheckText("a binary package's version", l.Version); err != nil {
			return nil, err
		}
		if own == nil {
			own = map[string]string{}
		}
		own[l.Name] = l.Version
	}
	if len(own) == 0 {
		return nil, nil
	}
	for _, l := range listings {
		if v, kept := own[l.Name]; kept && v != l.Version {
			return nil, fmt.Errorf("%s is listed at two versions", dataset.Printable(l.Name))
		}
	}
	return own, nil
}

// withListed is ka, what is kept of a, with the versions of their own a's
// binaries have, and notes in lists what a lists, where it lists any.
func withListed(a affected, ka Affected, lists *[]listed) (Affected, error) {
	binaries, err := listingsOf(a.Specific)
	if err == nil {
		ka.Binaries, err = ownVersions(binaries, ka)
	}
	if err != nil {
		return Affected{}, fmt.Errorf("%s: %w", dataset.Printable(a.Package.Name), err)
	}
	if len(binaries) > 0 {
		*lists = append(*lists, listed{source: ka.Package, binaries: binaries, own: ka.Binaries})
	}
	return ka, nil
}

// listed is the binaries one entry of a record lists as built from its
// source, and those of them kept with a version of their own.
type listed struct {
	source   string
	binaries []listing
	own      map[string]string
}

// sourceList is a line of kept records that names a source package's
// binaries: every binary package the release's records list as built from
// it, in order, and those among them some record gives a version of its own.
type sourceList struct {
	Source    string   `json:"source,omitempty"`
	Binaries  []string `json:"binaries,omitempty"`
	Versioned []string `json:"versioned,omitempty"`
}

// check refuses a list Keep does not write for rel: of a release whose
// records are not kept with them, of a source not after last, the one before
// it, with no binary, or with binaries or marks not named once each, in
// order, the marks among the binaries.
func (l sourceList) check(rel release, last string) error {
	if !rel.builds {
		return fmt.Errorf("the binaries of %s are listed, which the records of %s are not kept with", dataset.Printable(l.Source), rel.name)
	}
	if err := dataset.CheckText("a source package's name", l.Source); err != nil {
		return err
	}
	switch {
	case l.Source <= last:
		return fmt.Errorf("the binaries of %s are not listed once, in the order of the sources", dataset.Printable(l.Source))
	case len(l.Binaries) == 0:
		return fmt.Errorf("%s is listed with no binary", dataset.Printable(l.Source))
	case !inOrder(l.Binaries) || !inOrder(l.Versioned):
		return fmt.Errorf("the binaries of %s are not named once each, in order", dataset.Printable(l.Source))
	}
	for _, name := range l.Binaries {
		if err := dataset.CheckText("a binary package's name", name); err != nil {
			return err
		}
	}
	for _, name := range l.Versioned {
		if _, held := slices.BinarySearch(l.Binaries, name); !held {
			return fmt.Errorf("%s is marked as having versions of its own and is not among the binaries of %s", dataset.Printable(name), dataset.Printable(l.Source))
		}
	}
	return nil
}

// inOrder reports whether names holds each once, in order.
func inOrder(names []string) bool {
	return slices.IsSorted(names) && len(slices.Compact(slices.Clone(names))) == len(names)
}

// sources is, by source package, what a release's records say of its
// binaries.
type sources map[string]*built

// built is the binary packages records list as built from one source, and
// those among them a record gives a version of its own.
type built struct{ binaries, versioned map[string]bool }

// of is what s holds of source, made when it is new.
func (s sources) of(source string) *built {
	if s[source] == nil {
		s[source] = &built{binaries: map[string]bool{}, versioned: map[string]bool{}}
	}
	return s[source]
}

// note adds to s what l lists. A binary new to its source whose name is not
// text refuses the record.
func (s sources) note(l listed) error {
	b := s.of(l.source)
	for _, binary := range l.binaries {
		if b.binaries[binary.Name] {
			continue
		}
		if err := dataset.CheckText("a binary package's name", binary.Name); err != nil {
			return err
		}
		b.binaries[binary.Name] = true
	}
	for name := range l.own {
		b.versioned[name] = true
	}
	return nil
}

// lists is s as kept: a list a source, in order.
func (s sources) lists() []sourceList {
	lists := make([]sourceList, 0, len(s))
	for _, source := range slices.Sorted(maps.Keys(s)) {
		lists = append(lists, sourceList{Source: source, Binaries: slices.Sorted(maps.Keys(s[source].binaries)),
			Versioned: slices.Sorted(maps.Keys(s[source].versioned))})
	}
	return lists
}

// marks are, by source package, the binaries marked as having versions of
// their own: as the lists of kept records mark them, or as its records give
// them.
type marks map[string]map[string]bool

// note marks names of source.
func (m marks) note(source string, names ...string) {
	if len(names) == 0 {
		return
	}
	if m[source] == nil {
		m[source] = map[string]bool{}
	}
	for _, name := range names {
		m[source][name] = true
	}
}

// given refuses kept records whose lists do not mark exactly the binaries
// their records give versions of, seen: a version of a binary its source's
// list does not mark could not be found by that binary's name, and a mark no
// record bears out says a record leaves the binary out where none does.
func (m marks) given(seen marks) error {
	for _, source := range slices.Sorted(maps.Keys(seen)) {
		for _, name := range slices.Sorted(maps.Keys(seen[source])) {
			if !m[source][name] {
				return fmt.Errorf("a record gives %s, of %s, a version of its own, which the source's list does not mark", dataset.Printable(name), dataset.Printable(source))
			}
		}
	}
	for _, source := range slices.Sorted(maps.Keys(m)) {
		if len(m[source]) != len(seen[source]) {
			return fmt.Errorf("the list of %s marks binaries as having versions of their own that no record gives one", dataset.Printable(source))
		}
	}
	return nil
}

// heldLines are the lines of a release's records, held compressed until what
// is written ahead of them is known, which is only once the dump is read
// whole, and within limit bytes.
type heldLines struct {
	held  bytes.Buffer
	gz    *gzip.Writer
	enc   *json.Encoder
	limit int64
}

// holdLines holds lines within limit bytes, compressed.
func holdLines(limit int64) *heldLines {
	h := &heldLines{limit: limit}
	h.gz = gzip.NewWriter(&h.held)
	h.enc = json.NewEncoder(h.gz)
	return h
}

// add holds line.
func (h *heldLines) add(line any) error {
	if err := h.enc.Encode(line); err != nil {
		return err
	}
	return h.within()
}

// within refuses lines held past the limit.
func (h *heldLines) within() error {
	if int64(h.held.Len()) > h.limit {
		return fmt.Errorf("the records to keep hold more than the %d bytes they may", h.limit)
	}
	return nil
}

// writeTo gives each line held to add, in the order they were held.
func (h *heldLines) writeTo(add func(line any) error) error {
	if err := h.gz.Close(); err != nil {
		return err
	}
	if err := h.within(); err != nil {
		return err
	}
	gz, err := gzip.NewReader(&h.held)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(gz)
	for {
		var line json.RawMessage
		switch err := dec.Decode(&line); {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return err
		}
		if err := add(line); err != nil {
			return err
		}
	}
}

// BinaryRecords is Records for packages named by their binary names alone,
// names, as a snap's lists name the packages it was built from, which the
// reading of those packages will give: each record of a source that builds
// one of names is given with that binary as its package, so a match of
// entries that state no source is judged by it. A binary is of every source
// whose list holds it, and is given each record of each. Where a record's
// entry holds the binary's own version at its fix, the binary is fixed at
// that version, and otherwise as its source is; a binary its source's list
// marks as having versions of its own, in an entry with a fix that holds
// none for it, is given in a second record of the same identifier that
// states no version of it, since the source's fix is not in the binary's
// versions. A record of no source that builds one of names is not given,
// and a name no list holds is in no record. Only records kept with their
// sources' binaries can be read so.
func (d Dump) BinaryRecords(data io.Reader, host *osfingerprint.OSInfo, names []string, each func(vulnrecord.Record) error) (dataset.Facts, error) {
	if !d.builds {
		return dataset.Facts{}, fmt.Errorf("%s's records are not kept with the binaries of each source package", d.id)
	}
	return d.read(data, host, byBinaries(names, each))
}

// Carries reports whether d's records judge the packages inside a snap of
// host that are of the release of: those of the release host itself runs,
// where its records are kept with the binaries of each source.
func (d Dump) Carries(host *osfingerprint.OSInfo, of softwarelist.Release) bool {
	return d.builds && d.AppliesTo(host) && of.Distribution == d.platform && of.Release == host.PlatformVersion
}

// CarriedRecords is BinaryRecords of the release host runs, in the form the
// records of the packages inside snaps are read in whichever dataset holds
// their release: wanted names the binary packages of each release, of which
// d holds host's own alone, and each record is given with that release.
func (d Dump) CarriedRecords(data io.Reader, host *osfingerprint.OSInfo, wanted map[softwarelist.Release][]string, each func(softwarelist.Release, vulnrecord.Record) error) (dataset.Facts, []softwarelist.Release, error) {
	own := softwarelist.Release{Distribution: d.platform, Release: host.PlatformVersion}
	facts, err := d.BinaryRecords(data, host, wanted[own], func(r vulnrecord.Record) error { return each(own, r) })
	return facts, []softwarelist.Release{own}, err
}

// byBinaries is the reading of one release's kept lines that BinaryRecords
// states, for names: each source's list is noted for those of names it
// builds, and each record after is given as its binaries'.
func byBinaries(names []string, each func(vulnrecord.Record) error) func(line keptLine, rel release) error {
	names = slices.Compact(slices.Sorted(slices.Values(names)))
	wanted := map[string][]wantedBinary{}
	return func(line keptLine, rel release) error {
		if line.Source != "" {
			if of := line.wanted(names); len(of) > 0 {
				wanted[line.Source] = of
			}
			return nil
		}
		for _, r := range line.byBinary(rel, wanted) {
			if err := each(r); err != nil {
				return err
			}
		}
		return nil
	}
}

// wantedBinary is a binary package a reading by binary names, of one source
// that builds it, and whether that source's list marks it as having versions
// of its own.
type wantedBinary struct {
	name      string
	versioned bool
}

// wanted are those of names l lists.
func (l sourceList) wanted(names []string) []wantedBinary {
	var of []wantedBinary
	for _, name := range names {
		if _, built := slices.BinarySearch(l.Binaries, name); built {
			_, versioned := slices.BinarySearch(l.Versioned, name)
			of = append(of, wantedBinary{name: name, versioned: versioned})
		}
	}
	return of
}

// byBinary is r, a record of rel, as BinaryRecords gives it for wanted, the
// binaries wanted of each source: a record of the binaries it gives ranges
// of, where it gives any, and one that states no version of the others,
// where there are any.
func (r Record) byBinary(rel release, wanted map[string][]wantedBinary) []vulnrecord.Record {
	ranged, unversioned := r.bare(), r.bare()
	unversioned.Claim = vulnrecord.NoVersion
	for _, a := range r.Affected {
		fixed, _ := fixOf(a.Ranges)
		for _, b := range wanted[a.Package] {
			as := a
			as.Package, as.Binaries = b.name, nil
			own, held := a.Binaries[b.name]
			switch {
			case held:
				as.Ranges = [][]Event{{a.Ranges[0][0], {eventFixed: own}}}
			case fixed != "" && b.versioned:
				as.Ranges = [][]Event{{a.Ranges[0][0]}}
				unversioned.Affected = append(unversioned.Affected, as.matching(rel))
				continue
			}
			ranged.Affected = append(ranged.Affected, as.matching(rel))
		}
	}
	var given []vulnrecord.Record
	for _, m := range []vulnrecord.Record{ranged, unversioned} {
		if len(m.Affected) > 0 {
			given = append(given, m)
		}
	}
	return given
}
