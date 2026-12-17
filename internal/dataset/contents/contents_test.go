// internal/dataset/contents/contents_test.go

package contents

import (
	"bytes"
	"compress/gzip"
	"maps"
	"slices"
	"strings"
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

// kept is what Keep writes of members, each a header and the lines after
// it, written as given.
func kept(t *testing.T, members ...[]any) []byte {
	t.Helper()
	var out bytes.Buffer
	for _, m := range members {
		if err := dataset.WriteKept(&out, m[0], m[1:]); err != nil {
			t.Fatal(err)
		}
	}
	return out.Bytes()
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
	facts, found, held, err := Ubuntu{}.Files(bytes.NewReader(data), host, map[softwarelist.Release][]string{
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
	head := func(release string) header {
		return header{Format: keptFormat, Architecture: "amd64", Release: release}
	}
	file := line{Path: "usr/bin/sudo", Packages: []string{"sudo"}}
	end := func(files int) line { return line{End: &tally{Files: files}} }
	good := []any{head("20.04"), file, end(1)}
	next := []any{head("22.04"), file, end(1)}

	for name, tt := range map[string]struct {
		data []byte
		want string
	}{
		"another form":           {kept(t, []any{header{Format: 2, Architecture: "amd64", Release: "20.04"}, file, end(1)}), "kept in form 2, where this version of owatch reads 1"},
		"another architecture":   {kept(t, []any{header{Format: keptFormat, Architecture: "arm64", Release: "20.04"}, file, end(1)}), "kept for arm64, not this host's architecture, amd64"},
		"no release of Ubuntu's": {kept(t, []any{head("23.10"), file, end(1)}), "a file list of 23.10 is kept"},
		"releases out of order":  {kept(t, next, good), "the file list of Ubuntu 20.04 follows that of Ubuntu 22.04"},
		"a release twice":        {kept(t, good, good), "the file list of Ubuntu 20.04 follows that of Ubuntu 20.04"},
		"no count":               {kept(t, []any{head("20.04"), file}), "the files are not followed by their count"},
		"a wrong count":          {kept(t, []any{head("20.04"), file, end(2)}), "1 files are kept, where their count says 2"},
		"no file":                {kept(t, []any{head("20.04"), end(0)}), "0 files are kept"},
		"a line after the count": {kept(t, []any{head("20.04"), file, end(1), file}), "a line follows the count of the files"},
		"a count with a file":    {kept(t, []any{head("20.04"), file, line{Path: "usr/bin/x", End: &tally{Files: 1}}}), "the count of the files names a file"},
		"a file of a left directory": {kept(t, []any{head("20.04"), line{Path: "usr/share/doc/x", Packages: []string{"x"}}, end(1)}),
			"usr/share/doc/x is kept, which lies in a directory that is not"},
		"a path from the root":    {kept(t, []any{head("20.04"), line{Path: "/usr/bin/x", Packages: []string{"x"}}, end(1)}), "a path begins at the root"},
		"no path":                 {kept(t, []any{head("20.04"), line{Packages: []string{"x"}}, end(1)}), "a path is empty"},
		"no package":              {kept(t, []any{head("20.04"), line{Path: "usr/bin/x"}, end(1)}), "usr/bin/x is kept with no package that installs it"},
		"a package twice":         {kept(t, []any{head("20.04"), line{Path: "usr/bin/x", Packages: []string{"xx", "xx"}}, end(1)}), "usr/bin/x is kept with xx, which is no package named once"},
		"no package's name":       {kept(t, []any{head("20.04"), line{Path: "usr/bin/x", Packages: []string{"admin/x"}}, end(1)}), "which is no package named once"},
		"a member the form lacks": {kept(t, []any{head("20.04"), map[string]any{"path": "usr/bin/x", "packages": []string{"x"}, "mode": "4755"}, end(1)}), "a line cannot be read"},
		"data after the lists":    {append(kept(t, good), "more"...), "what follows the file list kept is not the file list kept"},
		"not gzip":                {[]byte("text"), "not a file list kept"},
	} {
		if _, err := (Ubuntu{}).Check(bytes.NewReader(tt.data), host); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tt.want)
		}
	}

	if _, err := (Ubuntu{}).Check(bytes.NewReader(kept(t, good)), snapHost("amd64")); err == nil || !strings.Contains(err.Error(), "ubuntu-contents is for Linux hosts") {
		t.Errorf("a host it is not for: err = %v", err)
	}
	facts, err := Ubuntu{}.Check(bytes.NewReader(kept(t, good)), host)
	want := leftNote + "; the file list of Ubuntu 22.04, which a snap of this host lists packages of, is not held; fetch it with owatch data refresh"
	if err != nil || facts.Version != "Ubuntu 20.04, amd64" || facts.Note != want {
		t.Errorf("facts = %q, %q, %v, want the note %q", facts.Version, facts.Note, err, want)
	}
	if _, err := (Ubuntu{}).Check(bytes.NewReader(kept(t, good, next)), snapHost("amd64", "ubuntu 22.04")); err != nil {
		t.Errorf("lists kept for more snaps than the host's are refused: %v", err)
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
