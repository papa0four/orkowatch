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
	keptFormat = 1

	// distribution is Ubuntu as a snap's records and os-release name it.
	distribution = "ubuntu"

	// fetchedIndex bounds one index as the archive serves it, and
	// indexExpanded what it may expand to: the largest on 2026-12-16,
	// 26.04's for arm64, was 57 MB, and 22.04's for amd64 expands to 751
	// MB.
	fetchedIndex        = 96 << 20
	indexExpanded int64 = 2 << 30

	// keptRelease bounds what is kept of one release, and keptExpanded
	// what that may expand to: 22.04's for amd64 kept 1.5 million files on
	// 2026-12-16.
	keptRelease        = 24 << 20
	keptExpanded int64 = 512 << 20

	// maxLine bounds a line of an index, and maxPreamble the lines of text
	// an index may open with.
	maxLine     = 1 << 20
	maxPreamble = 64

	keptWhat = "the file list kept"
	hosts    = "Linux hosts whose snaps list packages of an Ubuntu release"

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
	// header opens what is kept of one release.
	header struct {
		Format       int    `json:"format"`
		Architecture string `json:"architecture"`
		Release      string `json:"release"`
	}

	// line is a line after the header: a file with the packages that
	// install it, or, last, the count of the files before it and of those
	// of the index left out for a path that cannot be kept.
	line struct {
		Path     string   `json:"path,omitempty"`
		Packages []string `json:"packages,omitempty"`
		End      *tally   `json:"end,omitempty"`
	}

	tally struct {
		Files int `json:"files"`
		Left  int `json:"left,omitempty"`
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
// with the packages that install it named without their sections. A file
// whose path cannot be kept is left out and counted. An index in any other
// form, or one that gives no file, refuses what was fetched.
func (Ubuntu) Keep(fetched dataset.Fetched, host *osfingerprint.OSInfo, kept io.Writer) error {
	of, arch := indexesFor(host)
	if len(of) == 0 {
		return fmt.Errorf("%s is for %s", id, hosts)
	}
	if len(fetched.Parts) != len(of) {
		return fmt.Errorf("%d files were fetched, where the indexes of %d releases are read", len(fetched.Parts), len(of))
	}
	for i, s := range of {
		part := fetched.Parts[i]
		if err := keepIndex(io.NewSectionReader(fetched.Data, part.Offset, part.Size), s, arch, kept); err != nil {
			return fmt.Errorf("the index of Ubuntu %s: %w", s.version, err)
		}
	}
	return nil
}

// keepIndex writes what Keep keeps of the index of s for arch.
func keepIndex(index io.Reader, s suite, arch architecture, kept io.Writer) error {
	gz, err := gzip.NewReader(index)
	if err != nil {
		return err
	}
	expanded := dataset.Limited(gz, indexExpanded)
	lines := bufio.NewScanner(expanded)
	lines.Buffer(make([]byte, 0, bufio.MaxScanTokenSize), maxLine)

	out, err := dataset.BeginKept(kept, header{Format: keptFormat, Architecture: arch.name, Release: s.version})
	if err != nil {
		return err
	}
	// A line that is not one of an index is the last an index cut short
	// gives, which is refused as cut short and not for its line.
	refuse := func(format string, args ...any) error {
		if err := lines.Err(); err != nil {
			return fmt.Errorf("it is damaged or cut short: %w", err)
		}
		return fmt.Errorf(format, args...)
	}
	var count tally
	for n := 1; lines.Scan(); n++ {
		file, unkept, why := fileOf(lines.Bytes())
		switch {
		case n == 1 && why != "":
			if n = pastPreamble(lines); n == 0 {
				return refuse("it opens with neither a file nor the text that ends at the line FILE LOCATION")
			}
		case why != "":
			return refuse("line %d %s", n, why)
		case unkept:
			count.Left++
		case file.Path != "":
			if err := out.Add(file); err != nil {
				return err
			}
			count.Files++
		}
	}
	switch err := lines.Err(); {
	case expanded.Past():
		return fmt.Errorf("it expands past %d bytes", indexExpanded)
	case err != nil:
		return fmt.Errorf("it is damaged or cut short: %w", err)
	case count.Files == 0:
		return errors.New("it gives no file that is kept")
	}
	if err := out.Add(line{End: &count}); err != nil {
		return err
	}
	return out.End()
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

// pastPreamble reads the text an older index opens with, to the line that
// heads its two columns, and gives the number of that line, or 0 where no
// such line ends it.
func pastPreamble(lines *bufio.Scanner) int {
	for n := 2; n <= maxPreamble && lines.Scan(); n++ {
		if slices.Equal(strings.Fields(lines.Text()), []string{"FILE", "LOCATION"}) {
			return n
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

// Check reads the kept lists whole and refuses them unless each release's
// follows the one before in the releases' order, in the form Keep writes,
// for host's architecture, with nothing after the last. Lists kept for
// other snaps than host's are not refused for it: the note says which
// release host's snaps name that the data does not hold, and a refresh
// keeps it. The data's version is the releases it holds and the
// architecture.
func (u Ubuntu) Check(data io.Reader, host *osfingerprint.OSInfo) (dataset.Facts, error) {
	facts, _, err := u.walk(data, host, func(string) func(line) { return nil })
	return facts, err
}

// Files is Check that gives, for each release the data holds, the packages
// that install each of the paths wanted of it, a path written beneath the
// root as the index writes it, usr/bin/sudo. A file a release with a merged
// /usr states at the other of its two places is found there. A path no
// package installs has no entry. It returns the releases the data holds,
// so a release that is not held is told from one that lists no such file.
// What it gives is sound only when it returns no error.
func (u Ubuntu) Files(data io.Reader, host *osfingerprint.OSInfo, wanted map[softwarelist.Release][]string) (dataset.Facts, map[softwarelist.Release]map[string][]string, []softwarelist.Release, error) {
	found := map[softwarelist.Release]map[string][]string{}
	facts, versions, err := u.walk(data, host, func(version string) func(line) {
		of := softwarelist.Release{Distribution: distribution, Release: version}
		if len(wanted[of]) == 0 {
			return nil
		}
		found[of] = map[string][]string{}
		return giving(wanted[of], found[of])
	})
	if err != nil {
		return dataset.Facts{}, nil, nil, err
	}
	held := make([]softwarelist.Release, 0, len(versions))
	for _, version := range versions {
		held = append(held, softwarelist.Release{Distribution: distribution, Release: version})
	}
	return facts, found, held, nil
}

// giving gives what adds to found, for each file it is given that one of
// the paths wanted is stated at, the packages that install it, each once.
func giving(wanted []string, found map[string][]string) func(line) {
	asked := map[string][]string{}
	for _, path := range wanted {
		for _, at := range places(path) {
			asked[at] = append(asked[at], path)
		}
	}
	return func(l line) {
		for _, path := range asked[l.Path] {
			for _, pkg := range l.Packages {
				if !slices.Contains(found[path], pkg) {
					found[path] = append(found[path], pkg)
				}
			}
		}
	}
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

// walk is the reading of the kept lists Check states: of each release in
// turn, as Ubuntu numbers it, it asks visit what to give that release's
// files to, each given once judged, and it returns the releases the data
// holds. A release visit gives nothing for is read and judged all the
// same.
func (Ubuntu) walk(data io.Reader, host *osfingerprint.OSInfo, visit func(version string) func(line)) (dataset.Facts, []string, error) {
	wanted, arch := indexesFor(host)
	if len(wanted) == 0 {
		return dataset.Facts{}, nil, fmt.Errorf("%s is for %s", id, hosts)
	}
	stored, err := dataset.OpenGzipped(data, keptExpanded, keptWhat)
	if err != nil {
		return dataset.Facts{}, nil, fmt.Errorf("not a file list kept: %w", err)
	}
	var held, notes []string
	for stored != nil {
		version, count, err := readRelease(stored, arch, held, visit)
		if err != nil {
			return dataset.Facts{}, nil, stored.Err(err)
		}
		held = append(held, version)
		if count.Left > 0 {
			notes = append(notes, fmt.Sprintf("Ubuntu %s: %d files left out, each for a path that cannot be kept", version, count.Left))
		}
		if stored, err = stored.Next(keptExpanded, keptWhat); err != nil {
			return dataset.Facts{}, nil, err
		}
	}
	for _, s := range wanted {
		if !slices.Contains(held, s.version) {
			notes = append(notes, fmt.Sprintf("the file list of Ubuntu %s, which a snap of this host lists packages of, is not held; fetch it with owatch data refresh", s.version))
		}
	}
	return dataset.Facts{
		Version: fmt.Sprintf("Ubuntu %s, %s", strings.Join(held, ", "), arch.name),
		Note:    strings.Join(append([]string{leftNote}, notes...), "; "),
	}, held, nil
}

// readRelease reads what is kept of one release from stored, which follows
// those of held, and gives each file to what visit names for the release.
// It refuses a list of another form or architecture than arch, of a release
// that is not the next in order, and one whose files are not those its last
// line counts.
func readRelease(stored io.Reader, arch architecture, held []string, visit func(version string) func(line)) (string, tally, error) {
	in := bufio.NewReader(stored)
	var head header
	if err := dataset.FirstLine(in, &head); err != nil {
		return "", tally{}, fmt.Errorf("not a file list kept: %w", err)
	}
	at := slices.IndexFunc(suites, func(s suite) bool { return s.version == head.Release })
	switch {
	case head.Format != keptFormat:
		return "", tally{}, fmt.Errorf("a file list kept in form %d, where this version of owatch reads %d", head.Format, keptFormat)
	case head.Architecture != arch.name:
		return "", tally{}, fmt.Errorf("the file lists were kept for %s, not this host's architecture, %s", dataset.Printable(head.Architecture), arch.name)
	case at < 0:
		return "", tally{}, fmt.Errorf("a file list of %s is kept, which is no release of Ubuntu's that snaps are built on", dataset.Printable(head.Release))
	case len(held) > 0 && held[len(held)-1] >= head.Release:
		return "", tally{}, fmt.Errorf("the file list of Ubuntu %s follows that of Ubuntu %s, where each release is kept once and in order", head.Release, held[len(held)-1])
	}

	give := visit(head.Release)
	var files int
	var end *tally
	err := dataset.Lines(in, readLine, func(l line) error {
		switch {
		case end != nil:
			return errors.New("a line follows the count of the files")
		case l.End != nil:
			end = l.End
			return nil
		}
		files++
		if give != nil {
			give(l)
		}
		return nil
	})
	switch {
	case err != nil:
		return "", tally{}, fmt.Errorf("Ubuntu %s: %w", head.Release, err)
	case end == nil:
		return "", tally{}, fmt.Errorf("Ubuntu %s: the files are not followed by their count", head.Release)
	case end.Files != files || files == 0 || end.Left < 0:
		return "", tally{}, fmt.Errorf("Ubuntu %s: %d files are kept, where their count says %d, with %d left out", head.Release, files, end.Files, end.Left)
	}
	return head.Release, *end, nil
}

// readLine reads one line after the header and refuses one Keep does not
// write: a file with a path it would not keep or with no package of a
// package's name, the count with a file beside it, or neither.
func readLine(raw []byte) (line, error) {
	var l line
	if err := dataset.DecodeLine(raw, &l); err != nil {
		return line{}, fmt.Errorf("a line cannot be read: %w", err)
	}
	if l.End != nil {
		if l.Path != "" || len(l.Packages) > 0 {
			return line{}, errors.New("the count of the files names a file")
		}
		return l, nil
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
