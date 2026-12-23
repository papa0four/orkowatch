// internal/dataset/contents/contents.go

// Package contents reads the file lists of Ubuntu's archive: which packages
// of a release install each file, as the release's Contents index states. A
// snap holds no package manager's record of its files, so these lists are
// what names the package inside a snap that installs one.
package contents

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
)

const (
	// id names the dataset.
	id = "ubuntu-contents"

	// keptFormat is the version of what Keep writes.
	keptFormat = 2

	// distribution is Ubuntu as a snap's records and os-release name it.
	distribution = "ubuntu"

	// fetchedIndex bounds one index as the archive serves it, and
	// indexExpanded what it may expand to: the largest on 2026-12-16,
	// 26.04's for arm64, was 57 MB, and 22.04's for amd64 expands to 751
	// MB.
	fetchedIndex        = 96 << 20
	indexExpanded int64 = 2 << 30

	// keptRelease bounds what is kept of one release: 22.04's for amd64
	// kept 1.5 million files on 2026-12-16.
	keptRelease = 24 << 20

	// blockFiles is the files of a block, which is closed sooner once its
	// lines expand to blockText bytes, so that none expands past
	// blockExpanded: the line that passes blockText is one more, a path
	// within dataset.MaxText and the packages a line of an index names,
	// each kept in its own length and three bytes. Of the 8,710 blocks
	// kept for amd64 on 2026-12-17 none closed sooner: the largest
	// expanded to 202,519 bytes and the longest line kept was 693.
	blockFiles          = 1 << 10
	blockText           = 1 << 20
	blockExpanded int64 = 4 << 20

	// maxLine bounds a line of an index, and maxPreamble the lines of text
	// an index may open with.
	maxLine     = 1 << 20
	maxPreamble = 64

	hosts = "Linux hosts whose snaps list packages of an Ubuntu release"

	// Ubuntu states no terms with its archive's indexes. Its intellectual
	// property policy, read on 2026-12-16, speaks of Ubuntu as a work of
	// many works, each under its own license, and names no index.
	license     = "No license stated by Ubuntu with its archive's indexes"
	attribution = "Ubuntu's archive, https://archive.ubuntu.com/ubuntu/, the Contents index of each release"

	// The archive of the architectures Ubuntu's main mirrors carry, and of
	// those its ports carry.
	primary = "https://archive.ubuntu.com/ubuntu"
	ports   = "https://ports.ubuntu.com/ubuntu-ports"
)

// suite is a release of Ubuntu as its hosts number it and as its archive
// names its directory.
type suite struct{ version, name string }

// suites are the releases snaps are built on, in order. Each name is the
// one the Release file of its directory states for that version, read on
// 2026-12-16.
var suites = []suite{
	{"16.04", "xenial"}, {"18.04", "bionic"}, {"20.04", "focal"},
	{"22.04", "jammy"}, {"24.04", "noble"}, {"26.04", "resolute"},
}

// architecture is one the archive publishes an index for: its name there
// and the archive that carries it.
type architecture struct{ name, archive string }

// architectures are those a host is named by, in Go's names, each of which
// every suite had an index for on 2026-12-16.
var architectures = map[string]architecture{
	"amd64": {"amd64", primary},
	"386":   {"i386", primary},
	"arm64": {"arm64", ports},
	"arm":   {"armhf", ports},
}

// left are the directories whose files are not kept: data that is the same
// on every architecture, headers, and sources, three quarters of an index,
// where no package installs a program.
var left = []string{"usr/include/", "usr/share/", "usr/src/"}

// leftNote is what every note says of them.
const leftNote = "kept without the files under usr/include, usr/share, and usr/src"

// merged are the directories of the root that a merged /usr holds as links
// to those of their name under usr, so a file of one is stated at either.
var merged = []string{"bin", "sbin", "lib", "lib32", "lib64", "libx32"}

// isPackageName reports whether name is a package's name as Debian's policy
// writes one: two or more of a lower case letter, a digit, a plus, a full
// stop, and a hyphen, the first a letter or a digit. Every package of every
// file kept is asked, so it is told without a regular expression.
func isPackageName(name string) bool {
	if len(name) < 2 {
		return false
	}
	for i := range len(name) {
		switch c := name[i]; {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case i > 0 && (c == '+' || c == '.' || c == '-'):
		default:
			return false
		}
	}
	return true
}

// Ubuntu is the Contents index of each Ubuntu release a host's snaps list
// packages of, for the host's architecture: every file a package of the
// release installs, with the packages that install it.
type Ubuntu struct{}

type (
	// lead opens what is kept.
	lead struct {
		Format       int    `json:"format"`
		Architecture string `json:"architecture"`
	}

	// line is a file with the packages that install it.
	line struct {
		Path     string   `json:"path"`
		Packages []string `json:"packages"`
	}

	// span is what a block is about: the release its files are of, and the
	// first and the last of their paths as bytes order them, so a read
	// expands only the blocks a path asked for can lie in.
	span struct {
		Release string `json:"release"`
		First   string `json:"first"`
		Last    string `json:"last"`
	}

	// tally is the files kept of a release, and those of its index left
	// out for a path that cannot be kept.
	tally struct {
		Release string `json:"release"`
		Files   int    `json:"files"`
		Left    int    `json:"left,omitempty"`
	}

	// counts is what is stated of the whole: each release kept, in order.
	counts struct {
		Releases []tally `json:"releases"`
	}

	// block is a block as it was read: its release and its files.
	block struct {
		release string
		files   []line
	}
)

// ID names the dataset.
func (Ubuntu) ID() string { return id }

// AppliesTo reports whether host's snaps list packages of an Ubuntu release
// whose index the archive publishes for host's architecture.
func (Ubuntu) AppliesTo(host *osfingerprint.OSInfo) bool {
	of, _ := indexesFor(host)
	return len(of) > 0
}

// Lists reports whether the lists name the files of the release of for
// host: an Ubuntu release snaps are built on, for an architecture the
// archive publishes an index for.
func (Ubuntu) Lists(host *osfingerprint.OSInfo, of softwarelist.Release) bool {
	if host == nil || host.OS != osfingerprint.OSLinux || of.Distribution != distribution {
		return false
	}
	_, published := architectures[host.Architecture]
	return published && slices.ContainsFunc(suites, func(s suite) bool { return s.version == of.Release })
}

// NotKept is why the lists hold no file at path, written beneath the root,
// or nothing for a path whose file they would hold.
func (Ubuntu) NotKept(path string) string {
	if isLeft([]byte(path)) {
		return "the file lists are " + leftNote
	}
	return ""
}

// Gives is what the file lists give a run.
func (Ubuntu) Gives() string {
	return "the package inside a snap that installs a file an audit condition rests on"
}

// MaxBytes is the most the kept lists of every release may hold together.
func (Ubuntu) MaxBytes() int64 { return int64(len(suites)) * keptRelease }

// FetchMaxBytes is the most the indexes of every release may hold together.
func (Ubuntu) FetchMaxBytes() int64 { return int64(len(suites)) * fetchedIndex }

// Origin is the index of each release host's snaps list packages of, in
// the releases' order, at the archive that carries host's architecture. It
// is no origin at all for a host the dataset does not apply to, which a
// fetch refuses.
func (Ubuntu) Origin(host *osfingerprint.OSInfo) dataset.Origin {
	of, arch := indexesFor(host)
	origin := dataset.Origin{License: license, Attribution: attribution}
	for i, s := range of {
		address := fmt.Sprintf("%s/dists/%s/Contents-%s.gz", arch.archive, s.name, arch.name)
		if i == 0 {
			origin.URL = address
			continue
		}
		origin.Files = append(origin.Files, address)
	}
	return origin
}

// indexesFor is the releases whose indexes host reads, once each and in
// order, with host's architecture as the archive names it: none for a host
// that is not Linux, whose snaps were not read, or whose architecture the
// archive publishes no index for. A release of another distribution, and
// one no snap is built on, is none of them.
func indexesFor(host *osfingerprint.OSInfo) ([]suite, architecture) {
	if host == nil || host.OS != osfingerprint.OSLinux || host.Snaps == nil {
		return nil, architecture{}
	}
	arch, ok := architectures[host.Architecture]
	if !ok {
		return nil, architecture{}
	}
	var of []suite
	for _, s := range suites {
		if slices.Contains(host.Snaps.Listed, softwarelist.Release{Distribution: distribution, Release: s.version}) {
			of = append(of, s)
		}
	}
	return of, arch
}

// Keep reads the fetched indexes, one a release in the order Origin names
// them, and writes of each the files outside the directories left, each
// with the packages that install it named without their sections, in blocks
// a read expands some of. A file whose path cannot be kept is left out and
// counted. An index in any other form, or one that gives no file, refuses
// what was fetched.
func (Ubuntu) Keep(fetched dataset.Fetched, host *osfingerprint.OSInfo, kept io.Writer) error {
	of, arch := indexesFor(host)
	if len(of) == 0 {
		return fmt.Errorf("%s is for %s", id, hosts)
	}
	if len(fetched.Parts) != len(of) {
		return fmt.Errorf("%d files were fetched, where the indexes of %d releases are read", len(fetched.Parts), len(of))
	}
	out, err := dataset.BeginBlocks(kept, lead{Format: keptFormat, Architecture: arch.name})
	if err != nil {
		return err
	}
	var all counts
	for i, s := range of {
		part := fetched.Parts[i]
		count, err := keepIndex(io.NewSectionReader(fetched.Data, part.Offset, part.Size), s, out)
		if err != nil {
			return fmt.Errorf("the index of Ubuntu %s: %w", s.version, err)
		}
		all.Releases = append(all.Releases, count)
	}
	return out.End(all)
}

// keepIndex writes to out what Keep keeps of the index of s, and counts it.
// An index is read as every gzip member it holds: each owatch read on
// 2026-12-20 ended with a second member that expands to nothing.
func keepIndex(index io.Reader, s suite, out *dataset.BlockWriter) (tally, error) {
	gz, err := gzip.NewReader(index)
	if err != nil {
		return tally{}, err
	}
	expanded := dataset.Limited(gz, indexExpanded)
	// The scanner holds a line with the line feed that ends it.
	lines := bufio.NewScanner(expanded)
	lines.Buffer(make([]byte, 0, bufio.MaxScanTokenSize), maxLine+len("\n"))

	// A line that is not one of an index is the last an index cut short
	// gives, which is refused as cut short and not for its line.
	refuse := func(format string, args ...any) error {
		switch err := lines.Err(); {
		case expanded.Past():
			return fmt.Errorf("it expands past %d bytes", indexExpanded)
		case err != nil:
			return fmt.Errorf("it is damaged or cut short: %w", err)
		}
		return fmt.Errorf(format, args...)
	}
	count, into := tally{Release: s.version}, filling{out: out, about: span{Release: s.version}}
	for n := 1; lines.Scan(); n++ {
		file, unkept, why := fileOf(lines.Bytes())
		switch {
		case n == 1 && why != "":
			if n = pastPreamble(lines); n == 0 {
				return tally{}, refuse("it opens with neither a file nor the text that ends at the line FILE LOCATION")
			}
		case why != "":
			return tally{}, refuse("line %d %s", n, why)
		case unkept:
			count.Left++
		case file.Path != "":
			if err := into.add(file); err != nil {
				return tally{}, err
			}
			count.Files++
		}
	}
	switch err := lines.Err(); {
	case expanded.Past():
		return tally{}, fmt.Errorf("it expands past %d bytes", indexExpanded)
	case err != nil:
		return tally{}, fmt.Errorf("it is damaged or cut short: %w", err)
	case count.Files == 0:
		return tally{}, errors.New("it gives no file that is kept")
	}
	return count, into.close()
}

// filling is the block of a release being written: what it is about so
// far, and the files in it.
type filling struct {
	out   *dataset.BlockWriter
	about span
	files int
}

// add writes file to the block, and closes the block once it is full.
func (f *filling) add(file line) error {
	if err := f.out.Add(file); err != nil {
		return err
	}
	if f.files == 0 || file.Path < f.about.First {
		f.about.First = file.Path
	}
	if f.files == 0 || file.Path > f.about.Last {
		f.about.Last = file.Path
	}
	if f.files++; f.files < blockFiles && f.out.Expanded() < blockText {
		return nil
	}
	return f.close()
}

// close ends the block, where it holds a file.
func (f *filling) close() error {
	if f.files == 0 {
		return nil
	}
	f.files = 0
	return f.out.Close(f.about)
}

// Why a line is none of an index.
const (
	notColumns = "is not a file and the packages that install it"
	notPackage = "names something that is no package"
)

// fileOf reads a line of an index: the file it states, as it is kept, none
// for a file of a directory left, and none with unkept set for one whose
// path cannot be kept; or why the line is none of an index. A file of a
// directory left is not judged past its path.
func fileOf(raw []byte) (file line, unkept bool, why string) {
	path, location, ok := fields(raw)
	switch {
	case !ok:
		return line{}, false, notColumns
	case isLeft(path):
		return line{}, false, ""
	}
	packages := packagesOf(location)
	switch {
	case packages == nil:
		return line{}, false, notPackage
	case checkPath(string(path)) != nil:
		return line{}, true, ""
	}
	return line{Path: string(path), Packages: packages}, false, ""
}

// pastPreamble reads the text an older index opens with, from its first
// line, which lines is at, to the line that heads its two columns, and gives
// the number of that line, or 0 where no such line ends it.
func pastPreamble(lines *bufio.Scanner) int {
	for n := 1; n <= maxPreamble; n++ {
		if slices.Equal(strings.Fields(lines.Text()), []string{"FILE", "LOCATION"}) {
			return n
		}
		if !lines.Scan() {
			break
		}
	}
	return 0
}

// fields is a line of an index as its two columns: the path, which may
// hold spaces, and after the white space that ends it, the packages.
func fields(raw []byte) (path, location []byte, ok bool) {
	at := bytes.LastIndexAny(raw, " \t")
	if at < 0 {
		return nil, nil, false
	}
	path, location = bytes.TrimRight(raw[:at], " \t"), raw[at+1:]
	return path, location, len(path) > 0 && len(location) > 0
}

// packagesOf is the packages a line's second column names, each once and
// without the section it is filed under, or none when any is no package's
// name.
func packagesOf(location []byte) []string {
	var packages []string
	for _, named := range strings.Split(string(location), ",") {
		name := named[strings.LastIndexByte(named, '/')+1:]
		if !isPackageName(name) {
			return nil
		}
		if !slices.Contains(packages, name) {
			packages = append(packages, name)
		}
	}
	return packages
}

// isLeft reports whether path lies in a directory whose files are not kept.
func isLeft(path []byte) bool {
	for _, dir := range left {
		if bytes.HasPrefix(path, []byte(dir)) {
			return true
		}
	}
	return false
}

// checkPath refuses a path that cannot be kept as text, or is not one
// beneath the root as the index writes them.
func checkPath(path string) error {
	switch {
	case !utf8.ValidString(path):
		return errors.New("a path is not text")
	case strings.HasPrefix(path, "/"):
		return errors.New("a path begins at the root")
	}
	return dataset.CheckText("a path", path)
}

// Check reads the kept lists whole and refuses them unless they are in the
// form Keep writes, for host's architecture: every file judged, each
// block's files those it is said to hold, and the files of each release
// those counted, where the releases counted are each once and in their
// order. Lists
// kept for other snaps than host's are not refused for it: the note says
// which release host's snaps name that the data does not hold, and a
// refresh keeps it. The data's version is the releases it holds and the
// architecture.
func (Ubuntu) Check(data io.Reader, host *osfingerprint.OSInfo) (dataset.Facts, error) {
	wanted, arch := indexesFor(host)
	if len(wanted) == 0 {
		return dataset.Facts{}, fmt.Errorf("%s is for %s", id, hosts)
	}
	var read []tally
	whole, err := dataset.WalkBlocks(data, blockExpanded, func(raw []byte) error {
		return checkLead(func(v any) error { return dataset.DecodeLine(raw, v) }, arch)
	}, readBlock, func(b block) error {
		if last := len(read) - 1; last >= 0 && read[last].Release == b.release {
			read[last].Files += len(b.files)
			return nil
		}
		read = append(read, tally{Release: b.release, Files: len(b.files)})
		return nil
	})
	if err != nil {
		return dataset.Facts{}, err
	}
	counted, err := countsOf(func(v any) error { return dataset.DecodeLine(whole, v) })
	if err != nil {
		return dataset.Facts{}, err
	}
	if len(counted) != len(read) {
		return dataset.Facts{}, fmt.Errorf("the files of %d releases are kept, where %d are counted", len(read), len(counted))
	}
	for i, c := range counted {
		if c.Release != read[i].Release || c.Files != read[i].Files {
			return dataset.Facts{}, fmt.Errorf("%d files of Ubuntu %s are kept, where the count is of %d of Ubuntu %s", read[i].Files, dataset.Printable(read[i].Release), c.Files, c.Release)
		}
	}
	return factsOf(arch, counted, wanted), nil
}

// Files gives, for each release the data holds, the packages that install
// each of the paths wanted of it, a path written beneath the root as the
// index writes it, usr/bin/sudo. A file a release with a merged /usr states
// at the other of its two places is found there. A path no package installs
// has no entry. It returns the releases the data holds, so a release that
// is not held is told from one that lists no such file. The data is that
// from which a store read index, the bytes from at to its end, and held
// whole to its checksum: of it Files expands the blocks a path wanted can
// lie in, each held to the index and its every file judged as Check judges
// it, and no other. What it gives is sound only when it returns no error.
func (Ubuntu) Files(data io.ReaderAt, at int64, index []byte, host *osfingerprint.OSInfo, wanted map[softwarelist.Release][]string) (dataset.Facts, map[softwarelist.Release]map[string][]string, []softwarelist.Release, error) {
	snaps, arch := indexesFor(host)
	if len(snaps) == 0 {
		return dataset.Facts{}, nil, nil, fmt.Errorf("%s is for %s", id, hosts)
	}
	blocks, err := dataset.OpenBlocks[span](data, at, index, blockExpanded)
	if err != nil {
		return dataset.Facts{}, nil, nil, fmt.Errorf("not a file list kept: %w", err)
	}
	if err := checkLead(blocks.Lead, arch); err != nil {
		return dataset.Facts{}, nil, nil, err
	}
	counted, err := countsOf(blocks.Head)
	if err != nil {
		return dataset.Facts{}, nil, nil, err
	}

	held, of := asked(counted, wanted)
	if err := dataset.ReadBlocks(blocks, of.needs, readBlock, of.give); err != nil {
		return dataset.Facts{}, nil, nil, err
	}
	return factsOf(arch, counted, snaps), of.found, held, nil
}

// asking is what is asked of the lists: for each release held that a path
// is wanted of, the paths wanted at each place an index may state one, and
// the packages found to install each.
type asking struct {
	at    map[string]map[string][]string
	found map[softwarelist.Release]map[string][]string
}

// asked is the releases counted, as held, and wanted as it is asked of
// them.
func asked(counted []tally, wanted map[softwarelist.Release][]string) ([]softwarelist.Release, asking) {
	held := make([]softwarelist.Release, len(counted))
	of := asking{at: map[string]map[string][]string{}, found: map[softwarelist.Release]map[string][]string{}}
	for i, c := range counted {
		held[i] = softwarelist.Release{Distribution: distribution, Release: c.Release}
		if len(wanted[held[i]]) == 0 {
			continue
		}
		at := map[string][]string{}
		for _, path := range wanted[held[i]] {
			for _, place := range places(path) {
				at[place] = append(at[place], path)
			}
		}
		of.at[c.Release], of.found[held[i]] = at, map[string][]string{}
	}
	return held, of
}

// needs reports whether a path asked can lie in the block about about.
func (a asking) needs(about span) bool {
	for place := range a.at[about.Release] {
		if about.First <= place && place <= about.Last {
			return true
		}
	}
	return false
}

// give adds, for each file of b that a path asked is stated at, the
// packages that install it, each once.
func (a asking) give(b block) error {
	found := a.found[softwarelist.Release{Distribution: distribution, Release: b.release}]
	for _, file := range b.files {
		for _, path := range a.at[b.release][file.Path] {
			for _, pkg := range file.Packages {
				if !slices.Contains(found[path], pkg) {
					found[path] = append(found[path], pkg)
				}
			}
		}
	}
	return nil
}

// places is the paths an index may state path's file at: path, and where a
// merged /usr makes its first directory one of two names for the other,
// the path under that.
func places(path string) []string {
	first, rest, _ := strings.Cut(path, "/")
	if slices.Contains(merged, first) {
		return []string{path, "usr/" + path}
	}
	if under, _, _ := strings.Cut(rest, "/"); first == "usr" && slices.Contains(merged, under) {
		return []string{path, rest}
	}
	return []string{path}
}

// checkLead refuses what read gives of the lead unless the lists are in
// the form this version of owatch reads and were kept for arch.
func checkLead(read func(v any) error, arch architecture) error {
	var l lead
	switch err := read(&l); {
	case err != nil:
		return fmt.Errorf("not a file list kept: %w", err)
	case l.Format != keptFormat:
		return fmt.Errorf("a file list kept in form %d, where this version of owatch reads %d", l.Format, keptFormat)
	case l.Architecture != arch.name:
		return fmt.Errorf("the file lists were kept for %s, not this host's architecture, %s", dataset.Printable(l.Architecture), arch.name)
	}
	return nil
}

// countsOf is the releases read gives as those the lists hold, refused
// unless each is one snaps are built on, follows the one before in the
// releases' order, and is counted as Keep counts one.
func countsOf(read func(v any) error) ([]tally, error) {
	var all counts
	if err := read(&all); err != nil {
		return nil, fmt.Errorf("the count of the files cannot be read: %w", err)
	}
	if len(all.Releases) == 0 {
		return nil, errors.New("the file list of no release is kept")
	}
	for i, c := range all.Releases {
		switch {
		case !slices.ContainsFunc(suites, func(s suite) bool { return s.version == c.Release }):
			return nil, fmt.Errorf("a file list of %s is kept, which is no release of Ubuntu's that snaps are built on", dataset.Printable(c.Release))
		case i > 0 && all.Releases[i-1].Release >= c.Release:
			return nil, fmt.Errorf("the file list of Ubuntu %s follows that of Ubuntu %s, where each release is kept once and in order", c.Release, all.Releases[i-1].Release)
		case c.Files <= 0 || c.Left < 0:
			return nil, fmt.Errorf("Ubuntu %s: %d files are counted, with %d left out", c.Release, c.Files, c.Left)
		}
	}
	return all.Releases, nil
}

// factsOf is what lists kept for arch that hold counted say of themselves
// to a host whose snaps name wanted.
func factsOf(arch architecture, counted []tally, wanted []suite) dataset.Facts {
	held, notes := make([]string, len(counted)), []string{leftNote}
	for i, c := range counted {
		if held[i] = c.Release; c.Left > 0 {
			notes = append(notes, fmt.Sprintf("Ubuntu %s: %d files left out, each for a path that cannot be kept", c.Release, c.Left))
		}
	}
	for _, s := range wanted {
		if !slices.Contains(held, s.version) {
			notes = append(notes, fmt.Sprintf("the file list of Ubuntu %s, which a snap of this host lists packages of, is not held; fetch it with owatch data refresh", s.version))
		}
	}
	return dataset.Facts{Version: fmt.Sprintf("Ubuntu %s, %s", strings.Join(held, ", "), arch.name), Note: strings.Join(notes, "; ")}
}

// readBlock reads the lines of a block about about and refuses it unless
// each is a file as Keep writes one and the first and last of their paths
// are those the block is said to hold.
func readBlock(about span, raw [][]byte) (block, error) {
	files := make([]line, len(raw))
	first, last := "", ""
	for i, r := range raw {
		file, err := readLine(r)
		if err != nil {
			return block{}, fmt.Errorf("Ubuntu %s: %w", dataset.Printable(about.Release), err)
		}
		if files[i] = file; i == 0 || file.Path < first {
			first = file.Path
		}
		if i == 0 || file.Path > last {
			last = file.Path
		}
	}
	if first != about.First || last != about.Last {
		return block{}, fmt.Errorf("Ubuntu %s: the files of a block are not within the paths it is said to hold", dataset.Printable(about.Release))
	}
	return block{release: about.Release, files: files}, nil
}

// readLine reads one line of a block and refuses one Keep does not write: a
// file with a path it would not keep or with no package of a package's
// name.
func readLine(raw []byte) (line, error) {
	var l line
	if err := dataset.DecodeLine(raw, &l); err != nil {
		return line{}, fmt.Errorf("a line cannot be read: %w", err)
	}
	if err := checkPath(l.Path); err != nil {
		return line{}, err
	}
	if isLeft([]byte(l.Path)) {
		return line{}, fmt.Errorf("%s is kept, which lies in a directory that is not", l.Path)
	}
	if len(l.Packages) == 0 {
		return line{}, fmt.Errorf("%s is kept with no package that installs it", l.Path)
	}
	for i, name := range l.Packages {
		if !isPackageName(name) || slices.Contains(l.Packages[:i], name) {
			return line{}, fmt.Errorf("%s is kept with %s, which is no package named once", l.Path, dataset.Printable(name))
		}
	}
	return l, nil
}
