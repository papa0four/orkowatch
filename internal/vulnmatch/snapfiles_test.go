// internal/vulnmatch/snapfiles_test.go

package vulnmatch

import (
	"slices"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/security/finding"
)

// A match states the package inside a snap of a rest that is a file inside
// a snap it named, with the revision that holds it, and nothing of a file
// it did not name, of a package of another manager, though it installs a
// file of that path, or of a program or a component.
func TestSnapFileOf(t *testing.T) {
	const file = "/snap/core22/3177/usr/bin/sudo"
	sudo := SnapFile{File: file, Inside: finding.Inside{Package: "sudo", Version: "1.9.9-1ubuntu2.5", Release: "ubuntu 22.04"}, Snap: "core22", Revision: "3177"}
	v := View{SnapFiles: []SnapFile{{File: "/snap/core22/3177/usr/bin/passwd", Inside: finding.Inside{NotKnown: "not held"}}, sudo}}

	if got, ok := v.SnapFileOf(finding.RestsOn{Kind: finding.RestPackage, Name: "core22", Manager: "snap", File: file}); !ok || got != sudo {
		t.Errorf("the file inside the snap is stated as %+v, %t", got, ok)
	}
	for name, on := range map[string]finding.RestsOn{
		"a file not named":           {Kind: finding.RestPackage, Name: "core22", Manager: "snap", File: "/snap/core22/3177/usr/bin/su"},
		"a package of dpkg":          {Kind: finding.RestPackage, Name: "sudo", Manager: "dpkg", File: file},
		"a program":                  {Kind: finding.RestProgram, Name: file, Manager: "snap", File: file},
		"a component of that manner": {Kind: finding.RestComponent, Name: "netfilter", Manager: "snap", File: file},
	} {
		if got, ok := v.SnapFileOf(on); ok {
			t.Errorf("%s is stated as %+v", name, got)
		}
	}
}

// What a match was made against states the file lists the packages inside
// snaps were named from, after the packages it did not judge, with their
// attribution, or why they were not read, and nothing where none was asked
// for.
func TestAgainstStatesTheFileLists(t *testing.T) {
	v := View{NotJudged: []Unjudged{{Order: "rpm", Count: 2, Reason: "no dataset"}}}
	v.ID, v.Version, v.DataDate, v.State = "records", "1", "2026-11-20", dataset.StateCurrent
	if lines := v.Against().Lines(); len(lines) != 2 {
		t.Fatalf("with no file asked for, the lines are %q", lines)
	}

	read := dataset.Use{Provenance: dataset.Provenance{ID: "ubuntu-contents", Version: "Ubuntu 22.04, amd64", DataDate: "2026-12-16", State: dataset.StateCurrent, Attribution: "Ubuntu's archive"}}
	v.SnapFileData = &read
	against := v.Against()
	against.PackagesNotRead = "no package manager"
	want := []string{
		v.About(),
		"The 2 packages installed were not judged: no dataset",
		"Packages inside snaps named from " + read.About(),
		"  Ubuntu's archive",
		"The installed software was not judged: its inventory was not read: no package manager",
	}
	if got := against.Lines(); !slices.Equal(got, want) {
		t.Errorf("the lines are\n%q\nwant\n%q", got, want)
	}

	v.SnapFileData = &dataset.Use{NotDone: "ubuntu-contents is not held"}
	if got := v.Against().Lines(); !slices.Equal(got[2:], []string{"The packages inside snaps were not named: ubuntu-contents is not held"}) {
		t.Errorf("with the lists not read, the lines end %q", got[2:])
	}
}

// A file inside a snap is installed by the affected package of the match of
// its release that is built into the package it names and carried by the
// revision that holds it, and by none of another name, another release, or
// another revision or snap, nor by any where its package is not known.
func TestInstalledBy(t *testing.T) {
	jammy := CarriedMatch{Release: "ubuntu 22.04"}
	core := Carrier{Snap: "core22", Revision: "3177"}
	sudo := PackageMatches{Package: "sudo", Installed: "1.9.9-1ubuntu2.5", Binaries: []string{"sudo"}, CarriedBy: []Carrier{{Snap: "core22", Revision: "3129", Disabled: true}, core}}
	f := SnapFile{File: "/snap/core22/3177/usr/bin/sudo", Inside: finding.Inside{Package: "sudo", Version: "1.9.9-1ubuntu2.5", Release: "ubuntu 22.04"}, Snap: "core22", Revision: "3177"}
	if !f.InstalledBy(jammy, sudo) {
		t.Error("the package of the file's release, name, and revision does not install it")
	}
	in := func(change func(*SnapFile)) SnapFile {
		other := f
		change(&other)
		return other
	}
	for name, c := range map[string]struct {
		f   SnapFile
		of  CarriedMatch
		pkg PackageMatches
	}{
		"a package of another name":       {f, jammy, PackageMatches{Package: "sudo-ldap", Binaries: []string{"sudo-ldap"}, CarriedBy: []Carrier{core}}},
		"the match of another release":    {f, CarriedMatch{Release: "ubuntu 20.04"}, sudo},
		"the host's own match":            {f, CarriedMatch{}, sudo},
		"a file of another revision":      {in(func(o *SnapFile) { o.Revision = "3200" }), jammy, sudo},
		"a file of another snap":          {in(func(o *SnapFile) { o.Snap = "gnome" }), jammy, sudo},
		"a package no revision carries":   {f, jammy, PackageMatches{Package: "sudo", Binaries: []string{"sudo"}}},
		"a file whose package is unknown": {in(func(o *SnapFile) { o.Inside = finding.Inside{NotKnown: "not held"} }), CarriedMatch{}, PackageMatches{Binaries: []string{""}, CarriedBy: []Carrier{core}}},
	} {
		if c.f.InstalledBy(c.of, c.pkg) {
			t.Errorf("%s installs the file", name)
		}
	}
}

// A match is made where the host's own was, or where that of the packages
// inside its snaps of some release was, and not where neither was.
func TestMade(t *testing.T) {
	notDone := dataset.Use{NotDone: "no dataset owatch knows covers this host"}
	for name, c := range map[string]struct {
		v    View
		want bool
	}{
		"the host's own":           {View{}, true},
		"the snaps' packages only": {View{Use: notDone, Carried: []CarriedMatch{{Release: "ubuntu 22.04"}}}, true},
		"neither":                  {View{Use: notDone}, false},
	} {
		if got := c.v.Made(); got != c.want {
			t.Errorf("%s: made %t, want %t", name, got, c.want)
		}
	}
}
