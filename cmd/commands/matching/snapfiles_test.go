// cmd/commands/matching/snapfiles_test.go

package matching

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/cmd/commands/matching/matchingtest"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
)

// The indexes of two releases, as the archive writes them.
const (
	focalIndex = "bin/mount\t\t\t    admin/mount\n" +
		"usr/bin/sudo\t\t\t    admin/sudo,universe/admin/sudo-ldap\n" +
		"usr/bin/both\t\t\t    admin/both,admin/both-too\n" +
		"usr/bin/twice\t\t\t    admin/twice\n" +
		"usr/share/doc/sudo/copyright\t    admin/sudo\n"
	jammyIndex = "usr/bin/passwd\t\t    admin/passwd\n"
)

// filesHost is a Linux host of arch whose snaps list packages of the Ubuntu
// releases given.
func filesHost(arch string, releases ...string) *osfingerprint.OSInfo {
	host := snapsHost("fedora", "44", releases...)
	host.Architecture = arch
	return host
}

// mounted is e, a revision of a snap, mounted where snapd mounts one.
func mounted(e softwarelist.SoftwareEntry) softwarelist.SoftwareEntry {
	e.Path = "/snap/" + e.Name + "/" + e.Revision
	return e
}

// filesHeld is matching that names files from Ubuntu's file lists, over a
// store that holds the lists of 20.04 and 22.04 for amd64.
func filesHeld(t *testing.T) (Matching, *held.Run, store.Store) {
	t.Helper()
	s := store.At(filepath.Join(t.TempDir(), "store"))
	matchingtest.PutFileLists(t, s.Root(), filesHost("amd64", "20.04", "22.04"), focalIndex, jammyIndex)
	return Matching{Files: held.SnapFileSource()}, matchingtest.HeldIn(s, held.Known()...), s
}

// filesInventory is the snaps of a host: one whose mount is not stated,
// three that list packages of a release, one of them of a release whose
// list is not held, and snaps that list no package, were not read, name no
// release, and are of another distribution, then a package of dpkg that
// states a path.
func filesInventory() []softwarelist.SoftwareEntry {
	debian := snap("oddity", "4", "12", "bash 5.2-1")
	debian.Carries.Distribution = "debian"
	inventory := []softwarelist.SoftwareEntry{
		{Name: "bare", Version: "1.0", Manager: softwarelist.ManagerSnap, Revision: "5"},
		snap("core20", "2599", "20.04", "mount 2.34-0.1", "sudo 1.8.31-1", "both 1", "both-too 2"),
		snap("core22", "3177", "22.04", "passwd 1:4.8.1-2"),
		snap("core24", "1100", "24.04", "passwd 1:4.13-3"),
		{Name: "firefox", Version: "140", Manager: softwarelist.ManagerSnap, Revision: "5187", Carries: &softwarelist.Carried{NotListed: "its manifest lists no package"}},
		snap("nameless", "2", "", "bash 5.0-6"),
		debian,
	}
	for i := range inventory {
		inventory[i] = mounted(inventory[i])
	}
	return append([]softwarelist.SoftwareEntry{snap("unmounted", "1", "22.04", "passwd 1:4.8.1-2")},
		append(inventory, softwarelist.SoftwareEntry{Name: "passwd", Version: "1:4.8.1-2", Manager: softwarelist.ManagerDpkg, Path: "/snap/hostpkg/1"})...)
}

// named is what v states of each file, one a line.
func named(v vulnmatch.View) []string {
	var lines []string
	for _, f := range v.SnapFiles {
		in := f.Inside
		lines = append(lines, strings.TrimSpace(fmt.Sprintf("%s: %s %s %s %s", f.File, in.Package, in.Version, in.Release, in.NotKnown)))
	}
	return lines
}

// A file inside a snap is installed by the package of the snap's release
// that the file lists say installs a file at its path and that the snap
// lists: found at either place a merged /usr states the file, and the one
// the snap lists where the lists name two. Where it is not known, the file
// says why: the lists name no package or none the snap lists, the snap
// lists two of them, the lists keep no file there or hold no list of the
// release, the snap lists no package, was not read, names no release, or is
// of a release no dataset lists the files of, or no snap of the inventory
// is mounted above the file. The lists are read once, and stated, and a file
// whose package is known names the revision that holds it.
func TestSnapFilesNameThePackageInside(t *testing.T) {
	m, data, _ := filesHeld(t)
	host := filesHost("amd64", "20.04", "22.04", "24.04")
	files := []string{
		"/snap/core22/3177/usr/bin/passwd",
		"/snap/core20/2599/usr/bin/sudo",
		"/snap/core20/2599/bin/mount",
		"/snap/core20/2599/usr/bin/mount",
		"/snap/core20/2599/usr/bin/both",
		"/snap/core20/2599/usr/bin/twice",
		"/snap/core20/2599/usr/bin/nothing",
		"/snap/core20/2599/usr/share/doc/sudo/copyright",
		"/snap/core24/1100/usr/bin/passwd",
		"/snap/firefox/5187/usr/lib/firefox/helper",
		"/snap/bare/5/bin/tool",
		"/snap/nameless/2/bin/bash",
		"/snap/oddity/4/bin/bash",
		"/snap/core22/31771/usr/bin/passwd",
		"/snap/hostpkg/1/usr/bin/passwd",
	}
	var v vulnmatch.View
	m.SnapFiles(context.Background(), data, host, Judged{Packages: filesInventory(), Inventoried: true}, files, &v)

	want := []string{
		"/snap/core22/3177/usr/bin/passwd: passwd 1:4.8.1-2 ubuntu 22.04",
		"/snap/core20/2599/usr/bin/sudo: sudo 1.8.31-1 ubuntu 20.04",
		"/snap/core20/2599/bin/mount: mount 2.34-0.1 ubuntu 20.04",
		"/snap/core20/2599/usr/bin/mount: mount 2.34-0.1 ubuntu 20.04",
		"/snap/core20/2599/usr/bin/both:    the snap lists more than one package that installs a file at that path: both 1 and both-too 2",
		"/snap/core20/2599/usr/bin/twice:    the snap lists none of the packages of ubuntu 20.04 that install a file at that path: twice",
		"/snap/core20/2599/usr/bin/nothing:    no package of ubuntu 20.04 installs a file at that path",
		"/snap/core20/2599/usr/share/doc/sudo/copyright:    the file lists are kept without the files under usr/include, usr/share, and usr/src",
		"/snap/core24/1100/usr/bin/passwd:    the file list of ubuntu 24.04 is not held; fetch it with owatch data refresh",
		"/snap/firefox/5187/usr/lib/firefox/helper:    its manifest lists no package",
		"/snap/bare/5/bin/tool:    what it records of the packages inside it was not read",
		"/snap/nameless/2/bin/bash:    it does not name the release its packages are of",
		"/snap/oddity/4/bin/bash:    no dataset owatch knows lists the files of debian 12 for this host",
		"/snap/core22/31771/usr/bin/passwd:    the inventory lists no snap mounted where the file lies",
		"/snap/hostpkg/1/usr/bin/passwd:    the inventory lists no snap mounted where the file lies",
	}
	if got := named(v); !slices.Equal(got, want) {
		t.Errorf("the files are named\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if use := v.SnapFileData; use == nil || use.NotDone != "" || use.ID != "ubuntu-contents" || use.Version != "Ubuntu 20.04, 22.04, amd64" {
		t.Errorf("the lists read are stated as %+v", use)
	}
	for i, f := range v.SnapFiles {
		snap, revision := "", ""
		if f.Inside.Package != "" {
			rest := strings.Split(f.File, "/")
			snap, revision = rest[2], rest[3]
		}
		if f.Snap != snap || f.Revision != revision {
			t.Errorf("%s is held by the revision %q %q, want %q %q", files[i], f.Snap, f.Revision, snap, revision)
		}
	}
}

// Nothing is read where no file is one the lists could name: with no files
// the view is left as it is, and with an inventory that was not read, or
// on a host of an architecture the archive publishes no index for, each
// file says why and no reading is stated. Lists that are not held leave
// each file they were asked of saying so, with what to run, and the reading
// stated as not made.
func TestSnapFilesNotRead(t *testing.T) {
	m, data, _ := filesHeld(t)
	host := filesHost("amd64", "20.04", "22.04")
	files := []string{"/snap/core22/3177/usr/bin/passwd", "/snap/firefox/5187/usr/lib/firefox/helper"}
	what := Judged{Packages: filesInventory(), Inventoried: true}

	untouched := vulnmatch.View{SnapFiles: []vulnmatch.SnapFile{{File: "kept"}}}
	m.SnapFiles(context.Background(), data, host, what, nil, &untouched)
	if len(untouched.SnapFiles) != 1 || untouched.SnapFileData != nil {
		t.Errorf("with no files the view states %+v, %+v", untouched.SnapFiles, untouched.SnapFileData)
	}

	for name, c := range map[string]struct {
		host *osfingerprint.OSInfo
		what Judged
		m    Matching
		want string
	}{
		"the inventory not read":   {host, Judged{Packages: filesInventory()}, m, "the installed software was not read"},
		"no index for the host":    {filesHost("riscv64", "22.04"), what, m, "no dataset owatch knows lists the files of ubuntu 22.04 for this host"},
		"no dataset names files":   {host, what, Matching{}, "no dataset owatch knows lists the files of ubuntu 22.04 for this host"},
		"a host of another system": {&osfingerprint.OSInfo{OS: "freebsd", Architecture: "amd64"}, what, m, "no dataset owatch knows lists the files of ubuntu 22.04 for this host"},
	} {
		var v vulnmatch.View
		c.m.SnapFiles(context.Background(), data, c.host, c.what, files[:1], &v)
		if len(v.SnapFiles) != 1 || v.SnapFiles[0].Inside.NotKnown != c.want || v.SnapFileData != nil {
			t.Errorf("%s: %+v, read %+v", name, v.SnapFiles, v.SnapFileData)
		}
	}

	empty := matchingtest.HeldIn(store.At(filepath.Join(t.TempDir(), "empty")), held.Known()...)
	var v vulnmatch.View
	m.SnapFiles(context.Background(), empty, host, what, files, &v)
	notHeld := "ubuntu-contents is not held; fetch it with owatch data refresh, or install it with owatch data import"
	if got := named(v); !slices.Equal(got, []string{files[0] + ":    " + notHeld, files[1] + ":    its manifest lists no package"}) {
		t.Errorf("with the lists not held the files are named %q", got)
	}
	if v.SnapFileData == nil || v.SnapFileData.NotDone != notHeld {
		t.Errorf("the reading is stated as %+v", v.SnapFileData)
	}
}

// A run reads the file lists on a host whose snaps list packages of a
// release they name, and none elsewhere or where matching names files from
// no dataset.
func TestFileReads(t *testing.T) {
	m := Matching{Files: held.SnapFileSource()}
	ids := func(m Matching, host *osfingerprint.OSInfo) []string {
		var ids []string
		for _, d := range m.FileReads(host) {
			ids = append(ids, d.ID())
		}
		return ids
	}
	if got := ids(m, filesHost("amd64", "22.04")); !slices.Equal(got, []string{"ubuntu-contents"}) {
		t.Errorf("a host with snaps of 22.04 reads %q", got)
	}
	for name, got := range map[string][]string{
		"a host with no snaps":        ids(m, matchingtest.Debian),
		"a host not identified":       ids(m, nil),
		"matching that names no file": ids(Matching{}, filesHost("amd64", "22.04")),
	} {
		if got != nil {
			t.Errorf("%s reads %q", name, got)
		}
	}
}
