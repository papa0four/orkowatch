//go:build linux

// internal/softwarelist/carried_linux_test.go

package softwarelist

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// The records below are in the form of those the snaps core22, firefox, and
// firmware-updater hold.
const (
	baseList = `package-repositories:
- type: apt
  ppa: ucdev/ubuntu/base-ppa
packages:
- adduser=3.118ubuntu5
- bash-completion=1:2.11-5ubuntu1
`
	baseManifest = `snapcraft-version: 9.2.1
snapcraft-os-release-id: ubuntu
snapcraft-os-release-version-id: '22.04'
name: core22
parts:
  bootstrap:
    stage-packages:
    - not-in-the-snap=1.0
primed-stage-packages: []
`
	stagedManifest = `snapcraft-os-release-id: ubuntu
snapcraft-os-release-version-id: '26.04'
primed-stage-packages:
- libaom3:amd64=3.13.1-2ubuntu0.1
- libaom3:i386=3.13.1-2ubuntu0.1
- libavcodec62:amd64=7:8.0.1-3ubuntu2+esm5
`
)

// mounted is a directory holding files, each at its path under it, as a
// snap's mount holds its records.
func mounted(t *testing.T, files map[string]string) string {
	t.Helper()
	mount := t.TempDir()
	for name, content := range files {
		path := filepath.Join(mount, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return mount
}

// A base's packages are those of its list, as of the release its manifest
// names; a snap with no such list has the packages its manifest says are in
// it, each architecture of one kept as stated, and not those a part only
// staged; a list no manifest stands beside names no release; and a snap whose
// manifest lists none, or that holds neither record, says which.
func TestCarried(t *testing.T) {
	dpkg := func(name, arch, version string) SoftwareEntry {
		return SoftwareEntry{Name: name, Version: version, Manager: ManagerDpkg, Architecture: arch}
	}
	base := []SoftwareEntry{dpkg("adduser", "", "3.118ubuntu5"), dpkg("bash-completion", "", "1:2.11-5ubuntu1")}
	for name, c := range map[string]struct {
		files map[string]string
		want  Carried
	}{
		"a base": {map[string]string{snapDpkgList: baseList, snapManifest: baseManifest},
			Carried{Distribution: "ubuntu", Release: "22.04", Packages: base}},
		"staged packages": {map[string]string{snapManifest: stagedManifest},
			Carried{Distribution: "ubuntu", Release: "26.04", Packages: []SoftwareEntry{
				dpkg("libaom3", "amd64", "3.13.1-2ubuntu0.1"), dpkg("libaom3", "i386", "3.13.1-2ubuntu0.1"), dpkg("libavcodec62", "amd64", "7:8.0.1-3ubuntu2+esm5"),
			}}},
		"a list and no manifest": {map[string]string{snapDpkgList: baseList}, Carried{Packages: base}},
		"a list of none beside a manifest of some": {map[string]string{snapDpkgList: "packages: []\n", snapManifest: stagedManifest},
			Carried{Distribution: "ubuntu", Release: "26.04", Packages: []SoftwareEntry{
				dpkg("libaom3", "amd64", "3.13.1-2ubuntu0.1"), dpkg("libaom3", "i386", "3.13.1-2ubuntu0.1"), dpkg("libavcodec62", "amd64", "7:8.0.1-3ubuntu2+esm5"),
			}}},
		"a manifest of none": {map[string]string{snapManifest: baseManifest}, Carried{NotListed: "its manifest lists no package"}},
		"an empty manifest":  {map[string]string{snapManifest: ""}, Carried{NotListed: "its manifest lists no package"}},
		"no record":          {map[string]string{"meta/snap.yaml": "name: bare\n"}, Carried{NotListed: "it records no packages"}},
	} {
		got, err := carried(mounted(t, c.files))
		if err != nil || !SoftwareEntry.Equal(SoftwareEntry{Carries: &got}, SoftwareEntry{Carries: &c.want}) {
			t.Errorf("%s: gave %+v, %v; want %+v", name, got, err, c.want)
		}
	}
}

// A record that is not what a snap's is gives no package and says what it
// is, in words that hold nothing of the record's own.
func TestCarriedRefuses(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside.yaml")
	if err := os.WriteFile(outside, []byte(baseList), 0o600); err != nil {
		t.Fatal(err)
	}
	link := func(to string) func(string) error {
		return func(path string) error { return os.Symlink(to, path) }
	}
	for name, c := range map[string]struct {
		files map[string]string
		at    string
		make  func(path string) error
		want  string
	}{
		"a link out of the mount":   {nil, snapDpkgList, link(outside), "path escapes from parent"},
		"a link up out of it":       {nil, snapManifest, link("../../" + filepath.Base(filepath.Dir(outside)) + "/outside.yaml"), "path escapes from parent"},
		"a directory":               {nil, snapDpkgList, func(path string) error { return os.Mkdir(path, 0o700) }, snapDpkgList + " is not a regular file"},
		"a pipe":                    {nil, snapManifest, func(path string) error { return syscall.Mkfifo(path, 0o600) }, snapManifest + " is not a regular file"},
		"a list too large":          {map[string]string{snapDpkgList: "packages:\n" + strings.Repeat("- adduser=3.118ubuntu5\n", snapRecordLimit/len("- adduser=3.118ubuntu5\n")+1)}, "", nil, snapDpkgList + " is larger than the 4194304 bytes read of one"},
		"a list that is no YAML":    {map[string]string{snapDpkgList: "packages: [\n"}, "", nil, snapDpkgList + " is not YAML of the form read"},
		"packages that are no list": {map[string]string{snapManifest: "primed-stage-packages:\n  leaked: 1\n"}, "", nil, snapManifest + " is not YAML of the form read"},
		"packages that are a word":  {map[string]string{snapDpkgList: "packages: leaked\n"}, "", nil, snapDpkgList + " is not YAML of the form read"},
		"a line with no version":    {map[string]string{snapDpkgList: "packages:\n- adduser=3.118ubuntu5\n- leaked\n"}, "", nil, snapDpkgList + ": package 2 of its list is not a name and a version"},
		"a line of two":             {map[string]string{snapManifest: "primed-stage-packages:\n- \"a1=1\\nleaked=2\"\n"}, "", nil, snapManifest + ": package 1 of its list is not a name and a version"},
		"a name of other letters":   {map[string]string{snapDpkgList: "packages:\n- Leaked=1\n"}, "", nil, "package 1 of its list is not a name and a version"},
		"a version with a space":    {map[string]string{snapDpkgList: "packages:\n- adduser=1 leaked\n"}, "", nil, "package 1 of its list is not a name and a version"},
		"a release of other letters": {map[string]string{snapDpkgList: baseList, snapManifest: "snapcraft-os-release-version-id: \"22.04\\nleaked\"\n"}, "", nil,
			snapManifest + " names a release that is not in the characters of one"},
	} {
		mount := mounted(t, c.files)
		if c.make != nil {
			path := filepath.Join(mount, c.at)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := c.make(path); err != nil {
				t.Fatal(err)
			}
		}
		got, err := carried(mount)
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "leaked") || len(got.Packages) != 0 {
			t.Errorf("%s: gave %+v, %v; want no package and an error holding %q", name, got, err, c.want)
		}
	}
}

// A link that stays within the mount is followed, as a snap may lay its
// files out.
func TestCarriedFollowsALinkWithinTheMount(t *testing.T) {
	mount := mounted(t, map[string]string{"records/list.yaml": baseList})
	if err := os.MkdirAll(filepath.Join(mount, filepath.Dir(snapDpkgList)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../records/list.yaml", filepath.Join(mount, snapDpkgList)); err != nil {
		t.Fatal(err)
	}
	if got, err := carried(mount); err != nil || len(got.Packages) != 2 {
		t.Errorf("gave %+v, %v; want the list's two packages", got, err)
	}
}

// On a host with snaps, the inventory states of every revision what it
// records, a revision that lists packages names each by a name and a
// version, and a base built on an Ubuntu release, as core22 is on 22.04,
// lists that release's.
func TestCarriedOfThisHost(t *testing.T) {
	snapsHere(t)
	inventory, err := GetInstalledSoftwareList(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	releases := map[string]string{"core18": "18.04", "core20": "20.04", "core22": "22.04", "core24": "24.04", "core26": "26.04"}
	for _, e := range inventory {
		switch c := e.Carries; {
		case e.Manager != ManagerSnap && c != nil:
			t.Errorf("%s, which is no snap, carries %+v", e.Name, c)
		case e.Manager != ManagerSnap:
		case c == nil || (c.NotListed == "") == (len(c.Packages) == 0):
			t.Errorf("%s revision %s carries %+v, want packages or why none", e.Name, e.Revision, c)
		case slices.ContainsFunc(c.Packages, func(p SoftwareEntry) bool { return p.Name == "" || p.Version == "" || p.Manager != ManagerDpkg }):
			t.Errorf("%s revision %s lists a package with no name, version, or manager", e.Name, e.Revision)
		case releases[e.Name] != "" && (c.Distribution != "ubuntu" || c.Release != releases[e.Name] || len(c.Packages) == 0):
			t.Errorf("%s revision %s carries %d packages of %q %q, want some of ubuntu %s: %s", e.Name, e.Revision, len(c.Packages), c.Distribution, c.Release, releases[e.Name], c.NotListed)
		}
	}
}

// On a host with snaps, the releases its snaps list packages of are those
// the inventory's snaps name.
func TestCarriedReleasesOfThisHost(t *testing.T) {
	snapsHere(t)
	inventory, err := GetInstalledSoftwareList(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got, present, err := CarriedReleases(context.Background())
	if want := releasesOf(inventory); err != nil || !present || len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("gave %+v, %t, %v; want %+v", got, present, err, want)
	}
}
