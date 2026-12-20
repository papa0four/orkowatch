// internal/dataset/osv/snaps.go

package osv

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	// snapsID names the dataset.
	snapsID = "osv-ubuntu-snaps"

	// snapsFormat is the version of what Keep writes.
	snapsFormat = 3

	// snapsBound is how many releases' records the kept data may hold at
	// the most each may: the six releases snaps are built on, 16.04 to
	// 26.04, held 93 MB together on 2026-12-17.
	snapsBound = 8

	// A block is closed once its lines expand to snapsBlockText bytes, and
	// is refused by Keep where one line takes them past snapsBlockLines, so
	// none expands past snapsBlockExpanded: what a block is about names no
	// source its lines do not, and so is shorter than they are. The longest
	// line kept of six releases on 2026-12-17 was a source's binaries, of
	// 848,469 bytes, and the longest record 87,025.
	snapsBlockText           = 64 << 10
	snapsBlockLines    int64 = 8 << 20
	snapsBlockExpanded       = 2*snapsBlockLines + 1<<10

	// snapsWritePass is how many of a release's records Keep expands at
	// once as it writes them in the order of their sources. The largest of
	// six releases held 57,133 on 2026-12-17, written in four passes.
	snapsWritePass = 16 << 10

	// snapsHosts is the hosts the dataset is for, as a refusal names them.
	snapsHosts = "Linux hosts whose snaps list packages of an Ubuntu release"
)

// Snaps is Ubuntu's OSV data kept for the packages inside a host's snaps:
// the records of each Ubuntu release the snaps list packages of, the host's
// own among them, read by a package's binary name, since a snap states no
// source. They are kept in blocks, a release's records by the source
// packages they name, so a run expands the blocks that name a source of a
// package it asks for and no other.
type Snaps struct{}

type (
	// snapsLead opens the kept data.
	snapsLead struct {
		Format int `json:"format"`
	}

	// snapsAbout is what a block is about: the release its lines are of, as
	// Ubuntu numbers it, and either that they are the binaries of sources
	// or the source packages its records name, each once and in order.
	snapsAbout struct {
		Release string   `json:"release"`
		Lists   bool     `json:"lists,omitempty"`
		Sources []string `json:"sources,omitempty"`
	}

	// snapsCount is what is stated of one release's records: the release,
	// what a trailer counts of a release kept alone, the newest time one
	// was first published, and whether any is of a stream kept beside the
	// release's own, which a read of some of them cannot tell.
	snapsCount struct {
		Release string `json:"release"`
		trailer
		Published string `json:"published,omitempty"`
		Streamed  bool   `json:"streamed,omitempty"`
	}

	// snapsHead is what is stated of the whole: each release kept, in
	// order, and those asked for that Ubuntu's dump holds no record of.
	snapsHead struct {
		Releases []snapsCount `json:"releases"`
		Without  []string     `json:"without,omitempty"`
	}

	// snapsBlock is a block as it was read: what it is about, the release
	// its lines are of, and the lines, each judged alone.
	snapsBlock struct {
		about snapsAbout
		rel   release
		lines []keptLine
	}
)

// ID names the dataset.
func (Snaps) ID() string { return snapsID }

// AppliesTo reports whether host's snaps list packages of an Ubuntu release.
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

// ubuntuBuilt is Ubuntu's dump as the snaps' records are kept from it: by
// source, with the binaries each source builds, since a snap names a
// package by its binary alone.
func ubuntuBuilt() Dump {
	d := Ubuntu()
	d.builds = true
	return d
}

// snapVersions are the Ubuntu releases host's snaps list packages of, as
// Ubuntu numbers them, once each and in order. A release of another
// distribution, and one not named as Ubuntu numbers its releases, is none
// of them.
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
// numbers them, on a Linux host of any distribution.
func (Snaps) Carries(host *osfingerprint.OSInfo, of softwarelist.Release) bool {
	return host != nil && host.OS == osfingerprint.OSLinux && of.Distribution == Ubuntu().platform && ubuntuVersion.MatchString(of.Release)
}

// Manager is dpkg, whose packages Ubuntu's records name.
func (Snaps) Manager() string { return Ubuntu().Manager() }

// Combining is how Ubuntu's records of one vulnerability combine.
func (Snaps) Combining() vulnrecord.Combining { return Ubuntu().Combining() }

// Keep reads Ubuntu's dump once and writes the records of each release
// host's snaps list packages of, each record held to the form one of an
// Ubuntu host's own release is: a release's sources with their binaries,
// then its records, those that name one source first beside one another. What each record gives each release
// is read on the goroutines that decode the dump's entries. A release the
// dump holds no record of is stated as without any, and does not cost the
// others theirs; a dump with no record of any is refused.
func (Snaps) Keep(fetched dataset.Fetched, host *osfingerprint.OSInfo, kept io.Writer) error {
	return keepForSnaps(fetched, host, kept, snapsWritePass)
}

// keepForSnaps is Keep that expands pass of a release's records at once as
// it writes them.
func keepForSnaps(fetched dataset.Fetched, host *osfingerprint.OSInfo, kept io.Writer, pass int) error {
	versions := snapVersions(host)
	if len(versions) == 0 {
		return fmt.Errorf("%s is for %s", snapsID, snapsHosts)
	}
	d := ubuntuBuilt()
	keepings := make(snapKeepings, len(versions))
	for i, version := range versions {
		rel, err := d.releaseNamed(version)
		if err != nil {
			return err
		}
		keepings[i] = &snapKeeping{keeping: d.keep(rel, nil), version: version, tracked: d.tracked, read: reading{marked: map[string]bool{}}, place: map[string]int32{}}
	}
	if err := zipWorked(fetched.Data, fetched.Size, maxExpanded, keepings.of, keepings.hold); err != nil {
		return err
	}

	var head snapsHead
	var held snapKeepings
	for _, k := range keepings {
		if k.tally.Records == 0 {
			head.Without = append(head.Without, k.version)
			continue
		}
		held = append(held, k)
	}
	if len(held) == 0 {
		return fmt.Errorf("the dump holds no record of Ubuntu %s; it holds %s", strings.Join(versions, ", "), named(keepings[0].seen))
	}
	out, err := dataset.BeginBlocks(kept, snapsLead{Format: snapsFormat})
	if err != nil {
		return err
	}
	for _, k := range held {
		count, err := k.write(out, pass)
		if err != nil {
			return fmt.Errorf("%s: %w", k.rel.name, err)
		}
		head.Releases = append(head.Releases, count)
	}
	return out.End(head)
}

// snapKeeping is the keeping of one release's records for snaps: the
// release as Ubuntu numbers it, what a reading of the records notes of
// them, and the source packages each record held names, in the order the
// records are held. A release's records name a few thousand sources
// hundreds of thousands of times, so each name is held once, in names, and
// a record's are their places there: those of record i are named from
// ends[i-1], or the start, to ends[i].
type snapKeeping struct {
	*keeping
	version string
	tracked string
	read    reading
	names   []string
	place   map[string]int32
	named   []int32
	ends    []int
}

// snapKeepings are the keepings of the releases one reading of the dump
// keeps, in the releases' order.
type snapKeepings []*snapKeeping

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
// dump's order, and notes of each record held what a reading notes and the
// sources it names.
func (ks snapKeepings) hold(of []taken) error {
	for i, k := range ks {
		if err := k.hold(of[i]); err != nil {
			return err
		}
		kept := of[i].kept
		if kept == nil {
			continue
		}
		if err := k.read.take(*kept, k.tracked, k.rel); err != nil {
			return fmt.Errorf("record %s: %w", dataset.Printable(kept.ID), err)
		}
		k.note(kept.sources())
	}
	return nil
}

// note notes sources as those the record held last names.
func (k *snapKeeping) note(sources []string) {
	for _, source := range sources {
		at, held := k.place[source]
		if !held {
			at = int32(len(k.names)) // #nosec G115 -- a release's sources are far fewer than an int32 counts
			k.names, k.place[source] = append(k.names, source), at
		}
		k.named = append(k.named, at)
	}
	k.ends = append(k.ends, len(k.named))
}

// sourcesOf are the sources record i held names, in order.
func (k *snapKeeping) sourcesOf(i int) []string {
	from := 0
	if i > 0 {
		from = k.ends[i-1]
	}
	sources := make([]string, k.ends[i]-from)
	for j, at := range k.named[from:k.ends[i]] {
		sources[j] = k.names[at]
	}
	return sources
}

// first is the first source record i held names.
func (k *snapKeeping) first(i int) string {
	if i == 0 {
		return k.names[k.named[0]]
	}
	return k.names[k.named[k.ends[i-1]]]
}

// sources are the source packages k names, each once and in order.
func (k Record) sources() []string {
	names := make([]string, len(k.Affected))
	for i, a := range k.Affected {
		names[i] = a.Package
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// write writes what was held as blocks of out, the binaries of each source
// and then the records, in the order of the first source each names and,
// among those of one, the dump's, and gives what is stated of them. The
// records are held in the dump's order, so they are read once for each pass
// of them written, and no more than that many are expanded at once.
func (k *snapKeeping) write(out *dataset.BlockWriter, pass int) (snapsCount, error) {
	into := snapsFilling{out: out, about: snapsAbout{Release: k.version, Lists: true}}
	for _, list := range k.built.lists() {
		if err := into.add(list, nil); err != nil {
			return snapsCount{}, err
		}
		k.tally.Sources++
	}
	if err := into.close(); err != nil {
		return snapsCount{}, err
	}

	order := make([]int, len(k.ends))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return strings.Compare(k.first(a), k.first(b)) })
	written := make([]int, len(order))
	for at, i := range order {
		written[i] = at
	}
	into.about.Lists = false
	for from := 0; from < len(order); from += pass {
		lines := make([]json.RawMessage, min(pass, len(order)-from))
		i := 0
		err := k.records.writeTo(func(line json.RawMessage) error {
			if at := written[i] - from; at >= 0 && at < len(lines) {
				lines[at] = line
			}
			i++
			return nil
		})
		if err != nil {
			return snapsCount{}, err
		}
		for at, line := range lines {
			if err := into.add(line, k.sourcesOf(order[from+at])); err != nil {
				return snapsCount{}, err
			}
		}
	}
	count := snapsCount{Release: k.version, trailer: k.tally, Streamed: k.read.streamed}
	if !k.read.published.IsZero() {
		count.Published = k.read.published.Format(time.RFC3339Nano)
	}
	return count, into.close()
}

// snapsFilling is the block of a release being written: what it is about
// so far, and how many lines it holds.
type snapsFilling struct {
	out   *dataset.BlockWriter
	about snapsAbout
	lines int
}

// add writes line, which names sources, to the block, and closes the block
// once it is full. A line that takes the block past what its lines may hold
// is refused, so no block is written that a read would refuse.
func (f *snapsFilling) add(line any, sources []string) error {
	if err := f.out.Add(line); err != nil {
		return err
	}
	if f.out.Expanded() > snapsBlockLines {
		return fmt.Errorf("a line to keep takes a block past the %d bytes its lines may hold", snapsBlockLines)
	}
	f.lines++
	for _, source := range sources {
		if at, held := slices.BinarySearch(f.about.Sources, source); !held {
			f.about.Sources = slices.Insert(f.about.Sources, at, source)
		}
	}
	if f.out.Expanded() < snapsBlockText {
		return nil
	}
	return f.close()
}

// close ends the block, where it holds a line.
func (f *snapsFilling) close() error {
	if f.lines == 0 {
		return nil
	}
	err := f.out.Close(f.about)
	f.lines, f.about.Sources = 0, nil
	return err
}

// Check reads the kept records whole and refuses them unless they are in
// the form Keep writes: every record judged as one of an Ubuntu host's own
// release is, each block's lines those it is said to hold, each release's
// sources listed ahead of its records, and what is stated of each release
// what its records give, the releases each once and in their order.
// Records kept for other snaps than host's are not refused for it: the note
// says which release host's snaps name that the data does not hold, and a
// refresh keeps it. The data's date is the newest of its releases', and its
// version the releases it holds.
func (Snaps) Check(data io.Reader, host *osfingerprint.OSInfo) (dataset.Facts, error) {
	wanted := snapVersions(host)
	if len(wanted) == 0 {
		return dataset.Facts{}, fmt.Errorf("%s is for %s", snapsID, snapsHosts)
	}
	d := ubuntuBuilt()
	var walked []*snapsWalked
	whole, err := dataset.WalkBlocks(data, snapsBlockExpanded, func(raw []byte) error {
		return checkSnapsLead(func(v any) error { return dataset.DecodeLine(raw, v) })
	}, d.readSnapsBlock, func(b snapsBlock) error {
		if last := len(walked) - 1; last < 0 || walked[last].version != b.about.Release {
			walked = append(walked, &snapsWalked{version: b.about.Release, rel: b.rel, read: reading{marked: map[string]bool{}, listed: marks{}, given: marks{}}})
		}
		return walked[len(walked)-1].take(b, d.tracked)
	})
	if err != nil {
		return dataset.Facts{}, err
	}
	head, err := snapsHeadOf(func(v any) error { return dataset.DecodeLine(whole, v) })
	if err != nil {
		return dataset.Facts{}, err
	}
	if len(head.Releases) != len(walked) {
		return dataset.Facts{}, fmt.Errorf("the records of %d releases are kept, where those of %d are counted", len(walked), len(head.Releases))
	}
	for i, c := range head.Releases {
		if err := walked[i].counted(d, c); err != nil {
			return dataset.Facts{}, err
		}
	}
	return head.facts(d, wanted)
}

// snapsWalked is a release's records as Check walked them: the release as
// Ubuntu numbers it, and what was counted and noted of its lines.
type snapsWalked struct {
	version string
	rel     release
	got     trailer
	read    reading
}

// take judges the lines of b in their order, as the lines of a release kept
// alone are judged.
func (w *snapsWalked) take(b snapsBlock, tracked string) error {
	for _, line := range b.lines {
		if err := w.read.line(&w.got, line, tracked, w.rel); err != nil {
			return fmt.Errorf("%s: %w", w.rel.name, err)
		}
	}
	return nil
}

// counted refuses the release unless c is what is stated of it and states
// what its records give.
func (w *snapsWalked) counted(d Dump, c snapsCount) error {
	if c.Release != w.version {
		return fmt.Errorf("the records of Ubuntu %s are kept where those of Ubuntu %s are counted", w.version, c.Release)
	}
	stated, err := c.reading()
	if err != nil {
		return err
	}
	if _, err := d.finish(w.got, c.trailer, w.rel, nil, w.read); err != nil {
		return fmt.Errorf("%s: %w", w.rel.name, err)
	}
	if w.read.streamed != stated.streamed || !w.read.published.Equal(stated.published) {
		return fmt.Errorf("%s: what is stated of the records' streams and of the newest published is not what they give", w.rel.name)
	}
	return nil
}

// CarriedRecords gives each, with the release it is of, each record of the
// binary packages wanted names of that release: each record of a source
// that builds one of them, given with that binary as its package, so a
// match of entries that state no source is judged by it. A binary is of
// every source whose list holds it, and is given each record of each. Where
// a record's entry holds the binary's own version at its fix, the binary is
// fixed at that version, and otherwise as its source is; a binary its
// source's list marks as having versions of its own, in an entry with a fix
// that holds none for it, is given in a second record of the same
// identifier that states no version of it, since the source's fix is not in
// the binary's versions. A release's records are given in the order of
// their identifiers. It returns the releases the data holds, so one wanted
// that it does not hold is told from one it holds no record for.
//
// The data is that from which a store read index, the bytes from at to its
// end, and held whole to its checksum: of it CarriedRecords expands the
// lists of each release asked of and the blocks whose records name a source
// that builds a binary wanted, each held to the index and its every line
// judged as Check judges it, and no other. The records are sound only when
// it returns no error.
func (Snaps) CarriedRecords(data io.ReaderAt, at int64, index []byte, host *osfingerprint.OSInfo, wanted map[softwarelist.Release][]string, each func(softwarelist.Release, vulnrecord.Record) error) (dataset.Facts, []softwarelist.Release, error) {
	versions := snapVersions(host)
	if len(versions) == 0 {
		return dataset.Facts{}, nil, fmt.Errorf("%s is for %s", snapsID, snapsHosts)
	}
	blocks, err := dataset.OpenBlocks[snapsAbout](data, at, index, snapsBlockExpanded)
	if err != nil {
		return dataset.Facts{}, nil, fmt.Errorf("not kept OSV records: %w", err)
	}
	if err := checkSnapsLead(blocks.Lead); err != nil {
		return dataset.Facts{}, nil, err
	}
	head, err := snapsHeadOf(blocks.Head)
	if err != nil {
		return dataset.Facts{}, nil, err
	}
	d := ubuntuBuilt()
	facts, err := head.facts(d, versions)
	if err != nil {
		return dataset.Facts{}, nil, err
	}

	held, asked := head.asked(d, wanted)
	if err := dataset.ReadBlocks(blocks, asked.lists, d.readSnapsBlock, asked.list); err != nil {
		return dataset.Facts{}, nil, err
	}
	if err := asked.listed(); err != nil {
		return dataset.Facts{}, nil, err
	}
	if err := dataset.ReadBlocks(blocks, asked.builds, d.readSnapsBlock, asked.records); err != nil {
		return dataset.Facts{}, nil, err
	}
	return facts, held, asked.give(each)
}

// snapsAsked is what is asked of one release's records: the release, the
// binary packages wanted of it, each once and in order, what is stated of
// it, what was counted and noted of its lists as they were read, the
// binaries wanted that each source builds, and the records found for them.
type snapsAsked struct {
	of      softwarelist.Release
	names   []string
	count   snapsCount
	tracked string
	got     trailer
	read    reading
	built   map[string][]wantedBinary
	found   []vulnrecord.Record
}

// snapsAsking is what is asked of the records, by release as Ubuntu numbers
// it, of each release held that a package is wanted of, and those releases
// in order.
type snapsAsking struct {
	of    map[string]*snapsAsked
	order []string
}

// asked is the releases h counts, as held, and wanted as it is asked of
// them.
func (h snapsHead) asked(d Dump, wanted map[softwarelist.Release][]string) ([]softwarelist.Release, snapsAsking) {
	held := make([]softwarelist.Release, len(h.Releases))
	asking := snapsAsking{of: map[string]*snapsAsked{}}
	for i, c := range h.Releases {
		held[i] = softwarelist.Release{Distribution: d.platform, Release: c.Release}
		names := slices.Compact(slices.Sorted(slices.Values(wanted[held[i]])))
		if len(names) == 0 {
			continue
		}
		asking.of[c.Release] = &snapsAsked{of: held[i], names: names, count: c, tracked: d.tracked,
			read: reading{marked: map[string]bool{}, listed: marks{}, given: marks{}}, built: map[string][]wantedBinary{}}
		asking.order = append(asking.order, c.Release)
	}
	return held, asking
}

// lists reports whether the block about about lists sources of a release
// asked of.
func (a snapsAsking) lists(about snapsAbout) bool { return about.Lists && a.of[about.Release] != nil }

// list judges the lists of b in their order, as Check judges them, and
// notes the binaries wanted that each source builds.
func (a snapsAsking) list(b snapsBlock) error {
	of := a.of[b.about.Release]
	for _, line := range b.lines {
		if err := of.read.line(&of.got, line, of.tracked, b.rel); err != nil {
			return fmt.Errorf("%s: %w", b.rel.name, err)
		}
		if built := line.wanted(of.names); len(built) > 0 {
			of.built[line.Source] = built
		}
	}
	return nil
}

// listed refuses the lists read unless those of each release asked of are
// as many as are stated of it, so none was left out of what was read.
func (a snapsAsking) listed() error {
	for _, version := range a.order {
		if of := a.of[version]; of.got.Sources != of.count.Sources {
			return fmt.Errorf("Ubuntu %s: the binaries of %d sources are counted where those of %d are kept", version, of.count.Sources, of.got.Sources)
		}
	}
	return nil
}

// builds reports whether the block about about holds a record of a source
// that builds a binary wanted.
func (a snapsAsking) builds(about snapsAbout) bool {
	of := a.of[about.Release]
	return !about.Lists && of != nil && slices.ContainsFunc(about.Sources, func(source string) bool { return len(of.built[source]) > 0 })
}

// records notes each record of b as it is given for the binaries wanted.
func (a snapsAsking) records(b snapsBlock) error {
	of := a.of[b.about.Release]
	for _, line := range b.lines {
		of.found = append(of.found, line.byBinary(b.rel, of.built)...)
	}
	return nil
}

// give gives each the records found, release by release, each release's in
// the order of their identifiers, a record given twice keeping its order.
func (a snapsAsking) give(each func(softwarelist.Release, vulnrecord.Record) error) error {
	for _, version := range a.order {
		of := a.of[version]
		slices.SortStableFunc(of.found, func(x, y vulnrecord.Record) int { return strings.Compare(x.ID, y.ID) })
		for _, r := range of.found {
			if err := each(of.of, r); err != nil {
				return err
			}
		}
	}
	return nil
}

// readSnapsBlock reads the lines of a block about about and refuses it
// unless each is a line Keep writes in such a block, judged alone: the
// binaries of a source in a block that lists them, and otherwise a record of
// the release, held to the form d's kept records are, the records naming
// the sources the block is said to hold and no other.
func (d Dump) readSnapsBlock(about snapsAbout, raw [][]byte) (snapsBlock, error) {
	if !ubuntuVersion.MatchString(about.Release) {
		return snapsBlock{}, fmt.Errorf("a block is of %s, which is no release of Ubuntu's", dataset.Printable(about.Release))
	}
	rel, err := d.releaseNamed(about.Release)
	if err != nil {
		return snapsBlock{}, err
	}
	b := snapsBlock{about: about, rel: rel, lines: make([]keptLine, len(raw))}
	var sources []string
	for i, r := range raw {
		l, err := rel.readLine(r)
		switch {
		case err != nil:
			return snapsBlock{}, err
		case l.unread != nil:
			return snapsBlock{}, fmt.Errorf("%s: a line cannot be read: %w", rel.name, l.unread)
		case l.line.Records != nil || l.line.Sources != 0 || l.line.Misnamed != 0 || l.line.Undescribed != 0:
			return snapsBlock{}, fmt.Errorf("%s: a block holds a count, which is stated of the whole", rel.name)
		case about.Lists && (l.line.Source == "" || l.line.ID != ""):
			return snapsBlock{}, fmt.Errorf("%s: a block said to list the binaries of sources holds a line that lists none", rel.name)
		case !about.Lists && l.line.Source != "":
			return snapsBlock{}, fmt.Errorf("%s: the binaries of %s are listed among the records, not ahead of them", rel.name, dataset.Printable(l.line.Source))
		case l.invalid != nil:
			return snapsBlock{}, fmt.Errorf("%s: record %s: %w", rel.name, dataset.Printable(l.line.ID), l.invalid)
		}
		if b.lines[i] = l.line; !about.Lists {
			sources = append(sources, l.line.sources()...)
		}
	}
	slices.Sort(sources)
	if !slices.Equal(slices.Compact(sources), about.Sources) {
		return snapsBlock{}, fmt.Errorf("%s: the records of a block do not name the sources it is said to hold", rel.name)
	}
	return b, nil
}

// checkSnapsLead refuses what read gives of the lead unless the records are
// in the form this version of owatch reads.
func checkSnapsLead(read func(v any) error) error {
	var lead snapsLead
	switch err := read(&lead); {
	case err != nil:
		return fmt.Errorf("not kept OSV records: %w", err)
	case lead.Format != snapsFormat:
		return fmt.Errorf("the records of the releases are kept in form %d, where this version of owatch reads %d", lead.Format, snapsFormat)
	}
	return nil
}

// snapsHeadOf is what read gives as stated of the whole, refused unless it
// is what Keep states: a release at least, each one of Ubuntu's, once and in
// order, counted as one kept is, and none said both to be kept and to have
// no record.
func snapsHeadOf(read func(v any) error) (snapsHead, error) {
	var head snapsHead
	if err := read(&head); err != nil {
		return snapsHead{}, fmt.Errorf("what is stated of the releases kept cannot be read: %w", err)
	}
	versions := make([]string, len(head.Releases))
	for i, c := range head.Releases {
		versions[i] = c.Release
	}
	switch {
	case len(versions) == 0:
		return snapsHead{}, errors.New("no release is stated as kept")
	case !inOrder(versions) || !inOrder(head.Without):
		return snapsHead{}, errors.New("the releases are not stated once each, in order")
	}
	for _, version := range slices.Concat(versions, head.Without) {
		if !ubuntuVersion.MatchString(version) {
			return snapsHead{}, fmt.Errorf("%s is stated, which is no release of Ubuntu's", dataset.Printable(version))
		}
	}
	for _, version := range head.Without {
		if slices.Contains(versions, version) {
			return snapsHead{}, fmt.Errorf("the release %s is stated both as kept and as without a record", version)
		}
	}
	for _, c := range head.Releases {
		if _, err := c.reading(); err != nil {
			return snapsHead{}, err
		}
		if c.Records <= 0 || c.Sources < 0 || c.Misnamed < 0 || c.Undescribed < 0 || !validTime(c.Modified) {
			return snapsHead{}, fmt.Errorf("Ubuntu %s: its records are not counted as records kept are", c.Release)
		}
	}
	return head, nil
}

// reading is what c states that a reading of the release's records notes
// of them.
func (c snapsCount) reading() (reading, error) {
	read := reading{streamed: c.Streamed}
	if c.Published == "" {
		return read, nil
	}
	published, err := time.Parse(time.RFC3339Nano, c.Published)
	if err != nil {
		return reading{}, fmt.Errorf("Ubuntu %s: the newest time a record was published, %q, is not an RFC 3339 time", c.Release, dataset.Printable(c.Published))
	}
	read.published = published
	return read, nil
}

// facts are what the records h states say of themselves to a host whose
// snaps name wanted: dated by the newest of the releases, versioned as the
// releases held, with each release's note under its name, the releases
// Ubuntu's dump held no record of, and those wanted that were never asked of
// it.
func (h snapsHead) facts(d Dump, wanted []string) (dataset.Facts, error) {
	var facts dataset.Facts
	var names, notes []string
	for _, version := range wanted {
		if !slices.ContainsFunc(h.Releases, func(c snapsCount) bool { return c.Release == version }) && !slices.Contains(h.Without, version) {
			notes = append(notes, fmt.Sprintf("the records of Ubuntu %s, which a snap of this host lists packages of, are not held; fetch them with owatch data refresh", version))
		}
	}
	for _, version := range h.Without {
		notes = append(notes, fmt.Sprintf("Ubuntu's records hold none of Ubuntu %s", version))
	}
	for _, c := range h.Releases {
		rel, err := d.releaseNamed(c.Release)
		if err != nil {
			return dataset.Facts{}, err
		}
		read, err := c.reading()
		if err != nil {
			return dataset.Facts{}, err
		}
		of, err := d.facts(c.trailer, rel, nil, read)
		if err != nil {
			return dataset.Facts{}, err
		}
		facts.Date, facts.NewestPublished = dataset.Later(facts.Date, of.Date), dataset.Later(facts.NewestPublished, of.NewestPublished)
		names = append(names, rel.name)
		if of.Note != "" {
			notes = append(notes, rel.name+": "+of.Note)
		}
	}
	facts.Version, facts.Note = strings.Join(names, ", "), strings.Join(notes, "; ")
	return facts, nil
}
