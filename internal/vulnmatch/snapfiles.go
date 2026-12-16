// internal/vulnmatch/snapfiles.go

package vulnmatch

import (
	"slices"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/softwarelist"
)

// SnapFile is a file inside a snap that an audit condition rests on, as its
// path on the host, with the package inside the snap that installs it or why
// that is not known.
type SnapFile struct {
	File   string
	Inside finding.Inside
}

// RestsInSnap reports whether on is a file inside a snap: a package of the
// snap manager, which names the revision that holds the file and not the
// distribution package that installs it.
func RestsInSnap(on finding.RestsOn) bool {
	return on.Kind == finding.RestPackage && on.Manager == softwarelist.ManagerSnap
}

// PackageInside is what v states of the package inside a snap that installs
// the file on names, and false where v states nothing of it.
func (v View) PackageInside(on finding.RestsOn) (finding.Inside, bool) {
	at := slices.IndexFunc(v.SnapFiles, func(f SnapFile) bool { return f.File == on.File })
	if !RestsInSnap(on) || at < 0 {
		return finding.Inside{}, false
	}
	return v.SnapFiles[at].Inside, true
}

// snapFileLines are what a text says of use, the file lists the packages
// inside snaps were named from: nothing where none was asked for.
func snapFileLines(use *dataset.Use) []string {
	switch {
	case use == nil:
		return nil
	case use.NotDone != "":
		return []string{"The packages inside snaps were not named: " + use.NotDone}
	}
	lines := []string{"Packages inside snaps named from " + use.About()}
	if use.Attribution != "" {
		lines = append(lines, "  "+use.Attribution)
	}
	return lines
}
