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
// that is not known, and the revision of the snap that holds the file where
// the package is known.
type SnapFile struct {
	File     string
	Inside   finding.Inside
	Snap     string
	Revision string
}

// RestsInSnap reports whether on is a file inside a snap: a package of the
// snap manager, which names the revision that holds the file and not the
// distribution package that installs it.
func RestsInSnap(on finding.RestsOn) bool {
	return on.Kind == finding.RestPackage && on.Manager == softwarelist.ManagerSnap
}

// SnapFileOf is what v states of the file inside a snap on names, and false
// where v states nothing of it.
func (v View) SnapFileOf(on finding.RestsOn) (SnapFile, bool) {
	at := slices.IndexFunc(v.SnapFiles, func(f SnapFile) bool { return f.File == on.File })
	if !RestsInSnap(on) || at < 0 {
		return SnapFile{}, false
	}
	return v.SnapFiles[at], true
}

// heldBy reports whether s is the revision that holds f, a file whose
// package is known.
func (f SnapFile) heldBy(s SnapJudged) bool {
	return f.Inside.Package != "" && f.Snap == s.Name && f.Revision == s.Revision
}

// InstalledBy reports whether pkg, an affected package of c, is the package
// that installs f: of f's release, built into the package f names, and
// carried by the revision that holds f. A package of that name in another
// revision, in another release, or on the host itself is another copy.
func (f SnapFile) InstalledBy(c CarriedMatch, pkg PackageMatches) bool {
	return f.Inside.Package != "" && c.Release == f.Inside.Release && slices.Contains(pkg.Binaries, f.Inside.Package) &&
		slices.ContainsFunc(pkg.CarriedBy, func(by Carrier) bool { return by.Snap == f.Snap && by.Revision == f.Revision })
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
