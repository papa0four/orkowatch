// internal/vulnmatch/snapfiles_test.go

package vulnmatch

import (
	"slices"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/security/finding"
)

// A match states the package inside a snap of a rest that is a file inside
// a snap it named, and nothing of a file it did not name, of a package of
// another manager, though it installs a file of that path, or of a program
// or a component.
func TestPackageInside(t *testing.T) {
	const file = "/snap/core22/3177/usr/bin/sudo"
	sudo := finding.Inside{Package: "sudo", Version: "1.9.9-1ubuntu2.5", Release: "ubuntu 22.04"}
	v := View{SnapFiles: []SnapFile{{File: "/snap/core22/3177/usr/bin/passwd", Inside: finding.Inside{NotKnown: "not held"}}, {File: file, Inside: sudo}}}

	if got, ok := v.PackageInside(finding.RestsOn{Kind: finding.RestPackage, Name: "core22", Manager: "snap", File: file}); !ok || got != sudo {
		t.Errorf("the file inside the snap is stated as %+v, %t", got, ok)
	}
	for name, on := range map[string]finding.RestsOn{
		"a file not named":           {Kind: finding.RestPackage, Name: "core22", Manager: "snap", File: "/snap/core22/3177/usr/bin/su"},
		"a package of dpkg":          {Kind: finding.RestPackage, Name: "sudo", Manager: "dpkg", File: file},
		"a program":                  {Kind: finding.RestProgram, Name: file, Manager: "snap", File: file},
		"a component of that manner": {Kind: finding.RestComponent, Name: "netfilter", Manager: "snap", File: file},
	} {
		if got, ok := v.PackageInside(on); ok {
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
