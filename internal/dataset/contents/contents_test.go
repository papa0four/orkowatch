// internal/dataset/contents/contents_test.go

package contents

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
)

// snapHost is a Linux host of arch whose snaps list packages of releases,
// each named as a report names one, ubuntu 22.04.
func snapHost(arch string, releases ...string) *osfingerprint.OSInfo {
	host := &osfingerprint.OSInfo{OS: osfingerprint.OSLinux, Platform: "fedora", PlatformVersion: "44", Architecture: arch, Snaps: &osfingerprint.SnapReleases{}}
	for _, r := range releases {
		d, release, _ := strings.Cut(r, " ")
		host.Snaps.Listed = append(host.Snaps.Listed, softwarelist.Release{Distribution: d, Release: release})
	}
	return host
}

// gzipped is text as the archive serves an index.
func gzipped(t *testing.T, text string) []byte {
	t.Helper()
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	if _, err := gz.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// fetched is indexes as a refresh hands them to Keep, each a part.
func fetched(indexes ...[]byte) dataset.Fetched {
	var all []byte
	var parts []dataset.Part
	for _, index := range indexes {
		parts = append(parts, dataset.Part{Offset: int64(len(all)), Size: int64(len(index))})
		all = append(all, index...)
	}
	return dataset.Fetched{Data: bytes.NewReader(all), Size: int64(len(all)), Parts: parts}
}

// keep keeps the indexes, each of text, for host.
func keep(t *testing.T, host *osfingerprint.OSInfo, texts ...string) ([]byte, error) {
	t.Helper()
	indexes := make([][]byte, len(texts))
	for i, text := range texts {
		indexes[i] = gzipped(t, text)
	}
	var out bytes.Buffer
	err := Ubuntu{}.Keep(fetched(indexes...), host, &out)
	return out.Bytes(), err
}

// keptBlock is a block as a test writes one: what it is said to be about,
// and its lines.
type keptBlock struct {
	about span
	lines []any
}

// blockOf is a block of release that holds files and says so.
func blockOf(release string, files ...line) keptBlock {
	b := keptBlock{about: span{Release: release, First: files[0].Path, Last: files[0].Path}}
	for _, f := range files {
		b.about.First, b.about.Last = min(b.about.First, f.Path), max(b.about.Last, f.Path)
		b.lines = append(b.lines, f)
	}
	return b
}

// kept is lists that open with l, hold blocks, and count all, written as
// given.
func kept(t *testing.T, l lead, all []tally, blocks ...keptBlock) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := dataset.BeginBlocks(&out, l)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range blocks {
		for _, l := range b.lines {
			if err := w.Add(l); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(b.about); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.End(counts{Releases: all}); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// lists is blocks kept for amd64 and counted as they are.
func lists(t *testing.T, blocks ...keptBlock) []byte {
	t.Helper()
	var all []tally
	for _, b := range blocks {
		if len(all) == 0 || all[len(all)-1].Release != b.about.Release {
			all = append(all, tally{Release: b.about.Release})
		}
		all[len(all)-1].Files += len(b.lines)
	}
	return kept(t, lead{Format: keptFormat, Architecture: "amd64"}, all, blocks...)
}

// reads is data that notes where it is read from, by any goroutine.
type reads struct {
	data  []byte
	noted sync.Mutex
	at    []int64
}

func (r *reads) ReadAt(p []byte, off int64) (int, error) {
	r.noted.Lock()
	r.at = append(r.at, off)
	r.noted.Unlock()
	return bytes.NewReader(r.data).ReadAt(p, off)
}

// files asks the lists in data, read as a store gives them, for wanted.
func files(t *testing.T, data io.ReaderAt, size int64, host *osfingerprint.OSInfo, wanted map[softwarelist.Release][]string) (dataset.Facts, map[softwarelist.Release]map[string][]string, []softwarelist.Release, error) {
	t.Helper()
	at, err := dataset.BlocksIndexAt(data, size)
	if err != nil {
		t.Fatal(err)
	}
	index := make([]byte, size-at)
	if _, err := data.ReadAt(index, at); err != nil {
		t.Fatal(err)
	}
	return Ubuntu{}.Files(data, at, index, host, wanted)
}

func ubuntu(version string) softwarelist.Release {
	return softwarelist.Release{Distribution: "ubuntu", Release: version}
}

const (
	focal = "bin/mount\t\t\t\t    admin/mount\n" +
		"usr/bin/sudo\t\t\t    admin/sudo,universe/admin/sudo-ldap\n" +
		"usr/share/doc/sudo/copyright\t    admin/sudo\n" +
		"usr/include/zlib.h\t\t    libdevel/zlib1g-dev\n" +
		"usr/src/linux/Makefile\t\t    devel/linux-source\n" +
		"usr/lib/my program\t\t    universe/misc/spaced\n" +
		"bin/both\t\t\t\t    admin/both\n" +
		"usr/bin/both\t\t\t    admin/both,admin/both-too\n" +
		"usr/bin/twice\t\t\t    admin/twice,universe/admin/twice\n"
	jammy = "usr/bin/passwd\t\t    admin/passwd\n" +
		"usr/lib/openssh/ssh-keysign\t    net/openssh-client\n"
	xenial = "This file maps each file available in the Ubuntu\n" +
		"system to the package from which it originates.\n\n" +
		"FILE                                                    LOCATION\n" +
		"bin/su\t\t\t\t\t    admin/login\n"
)

// The file lists are for a Linux host of an architecture the archive
// publishes, whose snaps list packages of an Ubuntu release snaps are built
// on, the host's own among them.
func TestAppliesTo(t *testing.T) {
	unread := snapHost("amd64")
	unread.Snaps = nil
	windows := snapHost("amd64", "ubuntu 22.04")
	windows.OS = osfingerprint.OSWindows
	own := snapHost("amd64", "ubuntu 22.04")
	own.Platform, own.PlatformVersion = "ubuntu", "22.04"
	for name, tt := range map[string]struct {
		host *osfingerprint.OSInfo
		want bool
	}{
		"an Ubuntu release":             {snapHost("amd64", "ubuntu 22.04"), true},
		"the host's own release":        {own, true},
		"32-bit ARM":                    {snapHost("arm", "ubuntu 24.04"), true},
		"a release no snap is built on": {snapHost("amd64", "ubuntu 23.10"), false},
		"another distribution's":        {snapHost("amd64", "debian 22.04"), false},
		"an architecture not published": {snapHost("riscv64", "ubuntu 22.04"), false},
		"no architecture":               {snapHost("", "ubuntu 22.04"), false},
		"snaps not read":                {unread, false},
		"not Linux":                     {windows, false},
		"no host":                       {nil, false},
	} {
		if got := (Ubuntu{}).AppliesTo(tt.host); got != tt.want {
			t.Errorf("%s: applies = %v, want %v", name, got, tt.want)
		}
	}
}

// The origin is the index of each release in the releases' order, at the
// archive that carries the host's architecture under the name it gives it,
// and every address is one a fetch may reach.
func TestOrigin(t *testing.T) {
	for arch, want := range map[string][]string{
		"amd64": {"https://archive.ubuntu.com/ubuntu/dists/focal/Contents-amd64.gz", "https://archive.ubuntu.com/ubuntu/dists/noble/Contents-amd64.gz"},
		"386":   {"https://archive.ubuntu.com/ubuntu/dists/focal/Contents-i386.gz", "https://archive.ubuntu.com/ubuntu/dists/noble/Contents-i386.gz"},
		"arm64": {"https://ports.ubuntu.com/ubuntu-ports/dists/focal/Contents-arm64.gz", "https://ports.ubuntu.com/ubuntu-ports/dists/noble/Contents-arm64.gz"},
		"arm":   {"https://ports.ubuntu.com/ubuntu-ports/dists/focal/Contents-armhf.gz", "https://ports.ubuntu.com/ubuntu-ports/dists/noble/Contents-armhf.gz"},
	} {
		origin := Ubuntu{}.Origin(snapHost(arch, "ubuntu 24.04", "ubuntu 20.04", "ubuntu 24.04"))
		if got := append([]string{origin.URL}, origin.Files...); !slices.Equal(got, want) {
			t.Errorf("%s: addresses = %q, want %q", arch, got, want)
		}
		if hosts, err := origin.Hosts(); err != nil || len(hosts) != 1 {
			t.Errorf("%s: hosts a fetch may reach = %q, %v", arch, hosts, err)
		}
		if origin.License == "" || origin.Attribution == "" {
			t.Errorf("%s: terms = %q, %q", arch, origin.License, origin.Attribution)
		}
	}
	if origin := (Ubuntu{}).Origin(snapHost("amd64")); origin.URL != "" || origin.Files != nil {
		t.Errorf("a host with no such snap has the origin %q, %q", origin.URL, origin.Files)
	}
}

// What is kept of each index is read back by path: a file with every
// package that installs it, named without sections, found at either place
// a merged /usr states it, and nothing of the directories left. A release
// asked nothing of, and a path no package installs, give no entry.
func TestKeepAndFiles(t *testing.T) {
	host := snapHost("amd64", "ubuntu 22.04", "ubuntu 20.04", "ubuntu 16.04")
	data, err := keep(t, host, xenial, focal, jammy)
	if err != nil {
		t.Fatal(err)
	}
	one := snapHost("amd64", "ubuntu 22.04")
	if _, err := keep(t, one, "FILE  LOCATION\n"+jammy); err != nil {
		t.Errorf("an index whose first line heads its columns: %v", err)
	}
	var out bytes.Buffer
	if err := (Ubuntu{}).Keep(fetched(append(gzipped(t, jammy), gzipped(t, "")...)), one, &out); err != nil {
		t.Errorf("an index that ends with a member that expands to nothing, as Ubuntu's do: %v", err)
	}
	facts, found, held, err := files(t, bytes.NewReader(data), int64(len(data)), host, map[softwarelist.Release][]string{
		ubuntu("16.04"): {"usr/bin/su"},
		ubuntu("20.04"): {"usr/bin/mount", "bin/sudo", "usr/bin/sudo", "usr/lib/my program", "usr/share/doc/sudo/copyright", "usr/include/zlib.h", "usr/src/linux/Makefile", "usr/bin/absent", "usr/bin/both", "usr/bin/twice"},
		ubuntu("24.04"): {"usr/bin/passwd"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[softwarelist.Release]map[string][]string{
		ubuntu("16.04"): {"usr/bin/su": {"login"}},
		ubuntu("20.04"): {"usr/bin/mount": {"mount"}, "bin/sudo": {"sudo", "sudo-ldap"}, "usr/bin/sudo": {"sudo", "sudo-ldap"}, "usr/lib/my program": {"spaced"},
			"usr/bin/both": {"both", "both-too"}, "usr/bin/twice": {"twice"}},
	}
	if len(found) != len(want) || !maps.EqualFunc(found, want, func(a, b map[string][]string) bool { return maps.EqualFunc(a, b, slices.Equal[[]string]) }) {
		t.Errorf("files = %v, want %v", found, want)
	}
	if !slices.Equal(held, []softwarelist.Release{ubuntu("16.04"), ubuntu("20.04"), ubuntu("22.04")}) {
		t.Errorf("held = %v", held)
	}
	if facts.Version != "Ubuntu 16.04, 20.04, 22.04, amd64" || facts.Note != leftNote {
		t.Errorf("facts = %q, %q", facts.Version, facts.Note)
	}
}

// A path that cannot be kept as text is left out and counted, and does not
// cost the index its other files.
func TestKeepLeavesOutAPathItCannotKeep(t *testing.T) {
	host := snapHost("amd64", "ubuntu 22.04")
	data, err := keep(t, host, jammy+"usr/bin/\xff\xfe\t    misc/odd\nusr/bin/a\x07b\t    misc/bell\n")
	if err != nil {
		t.Fatal(err)
	}
	facts, err := Ubuntu{}.Check(bytes.NewReader(data), host)
	if want := leftNote + "; Ubuntu 22.04: 2 files left out, each for a path that cannot be kept"; err != nil || facts.Note != want {
		t.Errorf("note = %q, %v, want %q", facts.Note, err, want)
	}
}

// Keep refuses what is not the indexes the origin names.
func TestKeepRefuses(t *testing.T) {
	one, two := snapHost("amd64", "ubuntu 22.04"), snapHost("amd64", "ubuntu 22.04", "ubuntu 20.04")
	for name, tt := range map[string]struct {
		host  *osfingerprint.OSInfo
		texts []string
		want  string
	}{
		"a host it is not for":      {snapHost("amd64"), []string{jammy}, "ubuntu-contents is for Linux hosts"},
		"an index too few":          {two, []string{jammy}, "1 files were fetched, where the indexes of 2 releases are read"},
		"only files left":           {one, []string{"usr/share/doc/a\t    misc/aa\n"}, "the index of Ubuntu 22.04: it gives no file that is kept"},
		"no package's name":         {one, []string{jammy + "usr/bin/x\t    misc/Not_A_Package\n"}, "the index of Ubuntu 22.04: line 3 names something that is no package"},
		"a line of one column":      {one, []string{jammy + "usr/bin/x\n"}, "the index of Ubuntu 22.04: line 3 is not a file and the packages that install it"},
		"text with no columns head": {one, []string{"This is No Index\nat all\n"}, "it opens with neither a file nor the text that ends at the line FILE LOCATION"},
		"a second index in error":   {two, []string{focal, "usr/bin/x\n"}, "the index of Ubuntu 22.04: it opens with neither"},
	} {
		if _, err := keep(t, tt.host, tt.texts...); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tt.want)
		}
	}
	var out bytes.Buffer
	if err := (Ubuntu{}).Keep(fetched([]byte("not gzip")), one, &out); err == nil {
		t.Error("an index that is not gzip was kept")
	}
	if err := (Ubuntu{}).Keep(fetched(append(gzipped(t, jammy), "more"...)), one, &out); err == nil || !strings.Contains(err.Error(), "damaged or cut short") {
		t.Errorf("an index with data after it that is not gzip: err = %v", err)
	}
	cut := gzipped(t, strings.Repeat(jammy, 400))
	if err := (Ubuntu{}).Keep(fetched(cut[:len(cut)/2]), one, &out); err == nil || !strings.Contains(err.Error(), "damaged or cut short") {
		t.Errorf("an index cut short: err = %v", err)
	}
}

// Check refuses kept data Keep does not write, and data kept for another
// architecture; lists that lack a release the host's snaps name are held,
// with a note of what is missing.
func TestCheck(t *testing.T) {
	host := snapHost("amd64", "ubuntu 20.04", "ubuntu 22.04")
	amd64 := lead{Format: keptFormat, Architecture: "amd64"}
	file := line{Path: "usr/bin/sudo", Packages: []string{"sudo"}}
	good, next := blockOf("20.04", file), blockOf("22.04", file)
	one := func(release string) []tally { return []tally{{Release: release, Files: 1}} }
	said := func(first, last string, files ...line) keptBlock {
		b := blockOf("20.04", files...)
		b.about.First, b.about.Last = first, last
		return b
	}
	with := func(l any) []byte {
		return lists(t, keptBlock{about: span{Release: "20.04", First: "usr/bin/x", Last: "usr/bin/x"}, lines: []any{l}})
	}

	for name, tt := range map[string]struct {
		data []byte
		want string
	}{
		"another form":            {kept(t, lead{Format: 1, Architecture: "amd64"}, one("20.04"), good), "kept in form 1, where this version of owatch reads 2"},
		"another architecture":    {kept(t, lead{Format: keptFormat, Architecture: "arm64"}, one("20.04"), good), "kept for arm64, not this host's architecture, amd64"},
		"a lead the form lacks":   {kept(t, lead{}, one("20.04"), good), "kept in form 0"},
		"no release of Ubuntu's":  {lists(t, blockOf("23.10", file)), "a file list of 23.10 is kept"},
		"releases out of order":   {lists(t, next, good), "the file list of Ubuntu 20.04 follows that of Ubuntu 22.04"},
		"a release counted twice": {kept(t, amd64, []tally{{Release: "20.04", Files: 1}, {Release: "20.04", Files: 1}}, good, good), "the file list of Ubuntu 20.04 follows that of Ubuntu 20.04"},
		"a wrong count":           {kept(t, amd64, []tally{{Release: "20.04", Files: 2}}, good), "1 files of Ubuntu 20.04 are kept, where the count is of 2 of Ubuntu 20.04"},
		"the count of another":    {kept(t, amd64, one("22.04"), good), "1 files of Ubuntu 20.04 are kept, where the count is of 1 of Ubuntu 22.04"},
		"a release in two runs":   {kept(t, amd64, []tally{{Release: "20.04", Files: 1}, {Release: "22.04", Files: 1}}, good, next, good), "the files of 3 releases are kept, where 2 are counted"},
		"a release not kept":      {kept(t, amd64, append(one("20.04"), one("22.04")...), good), "the files of 1 releases are kept, where 2 are counted"},
		"a release not counted":   {kept(t, amd64, one("20.04"), good, next), "the files of 2 releases are kept, where 1 are counted"},
		"no release":              {kept(t, amd64, nil), "the file list of no release is kept"},
		"no file counted":         {kept(t, amd64, []tally{{Release: "20.04"}}, good), "Ubuntu 20.04: 0 files are counted"},
		"fewer than none left":    {kept(t, amd64, []tally{{Release: "20.04", Files: 1, Left: -1}}, good), "Ubuntu 20.04: 1 files are counted, with -1 left out"},
		"a file before the first": {lists(t, said("usr/bin/b", "usr/bin/c", line{Path: "usr/bin/a", Packages: []string{"aa"}}, line{Path: "usr/bin/c", Packages: []string{"cc"}})), "Ubuntu 20.04: the files of a block are not within the paths it is said to hold"},
		"a file after the last":   {lists(t, said("usr/bin/a", "usr/bin/b", line{Path: "usr/bin/a", Packages: []string{"aa"}}, line{Path: "usr/bin/c", Packages: []string{"cc"}})), "not within the paths it is said to hold"},
		"a first that no file is": {lists(t, said("usr/bin/a", "usr/bin/c", line{Path: "usr/bin/b", Packages: []string{"bb"}}, line{Path: "usr/bin/c", Packages: []string{"cc"}})), "not within the paths it is said to hold"},
		"a last that no file is":  {lists(t, said("usr/bin/a", "usr/bin/c", line{Path: "usr/bin/a", Packages: []string{"aa"}}, line{Path: "usr/bin/b", Packages: []string{"bb"}})), "not within the paths it is said to hold"},
		"a file of a left directory": {lists(t, blockOf("20.04", line{Path: "usr/share/doc/x", Packages: []string{"x"}})),
			"usr/share/doc/x is kept, which lies in a directory that is not"},
		"a path from the root":     {lists(t, blockOf("20.04", line{Path: "/usr/bin/x", Packages: []string{"x"}})), "a path begins at the root"},
		"no path":                  {lists(t, blockOf("20.04", line{Packages: []string{"x"}})), "a path is empty"},
		"no package":               {lists(t, blockOf("20.04", line{Path: "usr/bin/x"})), "usr/bin/x is kept with no package that installs it"},
		"a package twice":          {lists(t, blockOf("20.04", line{Path: "usr/bin/x", Packages: []string{"xx", "xx"}})), "usr/bin/x is kept with xx, which is no package named once"},
		"no package's name":        {lists(t, blockOf("20.04", line{Path: "usr/bin/x", Packages: []string{"admin/x"}})), "which is no package named once"},
		"a member the form lacks":  {with(map[string]any{"path": "usr/bin/x", "packages": []string{"x"}, "mode": "4755"}), "Ubuntu 20.04: a line cannot be read"},
		"a count among the files":  {with(map[string]any{"end": map[string]int{"files": 1}}), "a line cannot be read"},
		"data after the lists":     {append(lists(t, good), "more"...), "data follows the blocks"},
		"lists of the form before": {gzipped(t, `{"format":1,"architecture":"amd64","release":"20.04"}`+"\n"), "does not open as data kept in blocks"},
	} {
		if _, err := (Ubuntu{}).Check(bytes.NewReader(tt.data), host); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tt.want)
		}
	}

	if _, err := (Ubuntu{}).Check(bytes.NewReader(lists(t, good)), snapHost("amd64")); err == nil || !strings.Contains(err.Error(), "ubuntu-contents is for Linux hosts") {
		t.Errorf("a host it is not for: err = %v", err)
	}
	facts, err := Ubuntu{}.Check(bytes.NewReader(lists(t, good)), host)
	want := leftNote + "; the file list of Ubuntu 22.04, which a snap of this host lists packages of, is not held; fetch it with owatch data refresh"
	if err != nil || facts.Version != "Ubuntu 20.04, amd64" || facts.Note != want {
		t.Errorf("facts = %q, %q, %v, want the note %q", facts.Version, facts.Note, err, want)
	}
	if _, err := (Ubuntu{}).Check(bytes.NewReader(lists(t, good, next)), snapHost("amd64", "ubuntu 22.04")); err != nil {
		t.Errorf("lists kept for more snaps than the host's are refused: %v", err)
	}
}

// manyFiles is an index of n files, usr/bin/f0000 on, each installed by the
// package of its number.
func manyFiles(n int) string {
	var index strings.Builder
	for i := range n {
		fmt.Fprintf(&index, "usr/bin/f%04d\t    misc/pkg%04d\n", i, i)
	}
	return index.String()
}

// Keep closes a block at its fill of files, and Files expands the blocks a
// path wanted can lie in and no other: it says what Check says of the
// whole, gives what those blocks hold, and reads none of the rest, so a
// block it does not need that was changed is refused by Check alone, and
// one it needs is refused by both.
func TestFilesReadsTheBlocksAPathCanLieIn(t *testing.T) {
	host := snapHost("amd64", "ubuntu 20.04", "ubuntu 22.04")
	data, err := keep(t, host, manyFiles(3*blockFiles+1), jammy)
	if err != nil {
		t.Fatal(err)
	}
	checked, err := Ubuntu{}.Check(bytes.NewReader(data), host)
	if err != nil {
		t.Fatal(err)
	}
	wanted := map[softwarelist.Release][]string{ubuntu("20.04"): {fmt.Sprintf("bin/f%04d", blockFiles+5), "usr/bin/absent"}, ubuntu("22.04"): {"usr/bin/passwd"}}
	want := map[softwarelist.Release]map[string][]string{
		ubuntu("20.04"): {fmt.Sprintf("bin/f%04d", blockFiles+5): {fmt.Sprintf("pkg%04d", blockFiles+5)}},
		ubuntu("22.04"): {"usr/bin/passwd": {"passwd"}},
	}
	from := &reads{data: data}
	facts, found, held, err := files(t, from, int64(len(data)), host, wanted)
	if err != nil || facts != checked || !slices.Equal(held, []softwarelist.Release{ubuntu("20.04"), ubuntu("22.04")}) {
		t.Fatalf("facts = %+v, held = %v, %v, want what Check says, %+v", facts, held, err, checked)
	}
	if len(found) != len(want) || !maps.EqualFunc(found, want, func(a, b map[string][]string) bool { return maps.EqualFunc(a, b, slices.Equal[[]string]) }) {
		t.Errorf("files = %v, want %v", found, want)
	}
	// How the data opens, the place of the index, the index, the lead, and
	// the second block of 20.04 and the one of 22.04: five blocks are kept.
	if len(from.at) != 6 {
		t.Fatalf("the data was read at %v, want six reads", from.at)
	}
	lead, needed := from.at[3], min(from.at[4], from.at[5])

	for name, tt := range map[string]struct {
		at    int64
		files bool
	}{
		"a block no path can lie in": {at: lead + (needed-lead)/2},
		"a block a path can lie in":  {at: needed + 20, files: true},
	} {
		changed := slices.Clone(data)
		changed[tt.at] ^= 0xff
		if _, err := (Ubuntu{}).Check(bytes.NewReader(changed), host); err == nil {
			t.Errorf("%s, changed: Check passed", name)
		}
		_, _, _, err := files(t, bytes.NewReader(changed), int64(len(changed)), host, wanted)
		if refused := err != nil; refused != tt.files {
			t.Errorf("%s, changed: Files gave %v", name, err)
		}
	}
}

// A line of an index may hold maxLine bytes, and one of a byte more is
// refused as too long.
func TestALineIsHeldToItsBound(t *testing.T) {
	host := snapHost("amd64", "ubuntu 22.04")
	const opening = "usr/bin/g\t    misc/"
	for _, tt := range []struct {
		size    int
		tooLong bool
	}{{maxLine - 1, false}, {maxLine, false}, {maxLine + 1, true}} {
		_, err := keep(t, host, "usr/bin/f\t    misc/aa\n"+opening+strings.Repeat("a", tt.size-len(opening))+"\n")
		if got := err != nil && strings.Contains(err.Error(), bufio.ErrTooLong.Error()); got != tt.tooLong {
			t.Errorf("a line of %d bytes gave %v, refused as too long: %v, want %v", tt.size, err, got, tt.tooLong)
		}
	}
}

// Keep closes a block sooner than at its fill of files once its lines
// expand to what a block may hold of them, so no block it writes expands
// past what Check reads of one. No index read on 2026-12-17 holds such
// lines; these are made to: lines near the longest an index may hold, and
// paths of a character kept as six bytes.
func TestKeepClosesABlockOfLongLines(t *testing.T) {
	host := snapHost("amd64", "ubuntu 22.04")
	var long, escaped strings.Builder
	for i := range 8 {
		fmt.Fprintf(&long, "usr/bin/f%d\t    misc/%s,misc/%s\n", i, strings.Repeat("a", maxLine/3), strings.Repeat("b", maxLine/3))
	}
	for i := range blockFiles {
		fmt.Fprintf(&escaped, "usr/bin/%04d%s\t    misc/escaped\n", i, strings.Repeat("&", dataset.MaxText-len("usr/bin/0000")))
	}
	for name, index := range map[string]string{"lines near the longest": long.String(), "paths kept as six times their bytes": escaped.String()} {
		data, err := keep(t, host, index)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := (Ubuntu{}).Check(bytes.NewReader(data), host); err != nil {
			t.Errorf("%s: what Keep wrote is refused: %v", name, err)
		}
	}
}

// A path's file is looked for where it is stated and at the other name a
// A package's name is two or more of a lower case letter, a digit, a plus, a
// full stop, and a hyphen, and begins with a letter or a digit.
func TestIsPackageName(t *testing.T) {
	for name, want := range map[string]bool{
		"libc6": true, "g++": true, "0ad": true, "libstdc++6": true, "python3.12-minimal": true, "xx": true,
		"": false, "x": false, "+x": false, ".xx": false, "-xx": false, "Libc6": false, "libC6": false,
		"admin/x": false, "lib c6": false, "libc6\n": false, "libc6:amd64": false, "lib_c6": false, "libé": false,
	} {
		if got := isPackageName(name); got != want {
			t.Errorf("%q a package's name: %t, want %t", name, got, want)
		}
	}
}

// merged /usr gives its first directory, and nowhere else.
func TestPlaces(t *testing.T) {
	for path, want := range map[string][]string{
		"usr/bin/mount":   {"usr/bin/mount", "bin/mount"},
		"sbin/unix_chkpw": {"sbin/unix_chkpw", "usr/sbin/unix_chkpw"},
		"usr/lib64/ld.so": {"usr/lib64/ld.so", "lib64/ld.so"},
		"usr/libexec/x":   {"usr/libexec/x"},
		"etc/passwd":      {"etc/passwd"},
		"usr/local/bin/x": {"usr/local/bin/x"},
		"bin":             {"bin", "usr/bin"},
	} {
		if got := places(path); !slices.Equal(got, want) {
			t.Errorf("places(%q) = %q, want %q", path, got, want)
		}
	}
}

// The lists name the files of an Ubuntu release snaps are built on, for a
// Linux host of an architecture the archive publishes an index for, whether
// or not the host's snaps list packages of it, and of no other release,
// distribution, or host. They say why they hold no file under a directory
// that is not kept, and nothing of a path they would hold.
func TestListsAndNotKept(t *testing.T) {
	amd64 := snapHost("amd64")
	for name, c := range map[string]struct {
		host *osfingerprint.OSInfo
		of   softwarelist.Release
		want bool
	}{
		"a release snaps are built on": {amd64, ubuntu("22.04"), true},
		"the oldest":                   {snapHost("arm"), ubuntu("16.04"), true},
		"a release between":            {amd64, ubuntu("23.10"), false},
		"another distribution":         {amd64, softwarelist.Release{Distribution: "debian", Release: "22.04"}, false},
		"an architecture not served":   {snapHost("riscv64"), ubuntu("22.04"), false},
		"a host of another system":     {&osfingerprint.OSInfo{OS: "freebsd", Architecture: "amd64"}, ubuntu("22.04"), false},
		"no host":                      {nil, ubuntu("22.04"), false},
	} {
		if got := (Ubuntu{}).Lists(c.host, c.of); got != c.want {
			t.Errorf("%s: lists %t, want %t", name, got, c.want)
		}
	}
	for path, want := range map[string]string{
		"usr/bin/sudo":                 "",
		"usr/shared/tool":              "",
		"usr/share/doc/sudo/copyright": "the file lists are kept without the files under usr/include, usr/share, and usr/src",
		"usr/include/zlib.h":           "the file lists are kept without the files under usr/include, usr/share, and usr/src",
		"usr/src/linux/Makefile":       "the file lists are kept without the files under usr/include, usr/share, and usr/src",
	} {
		if got := (Ubuntu{}).NotKept(path); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}
