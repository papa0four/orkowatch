// internal/vulnmatch/carried.go

package vulnmatch

import (
	"fmt"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/softwarelist"
)

// SnapJudged is one installed revision of a snap and what a match judged of
// the distribution packages it records inside it: the release they are of
// and how many were matched, or why none was. A snap is judged through those
// packages, since no source of records names a snap.
type SnapJudged struct {
	Name      string `json:"name" yaml:"name"`
	Revision  string `json:"revision,omitempty" yaml:"revision,omitempty"`
	Disabled  bool   `json:"disabled,omitempty" yaml:"disabled,omitempty"`
	Release   string `json:"packages_of,omitempty" yaml:"packages_of,omitempty"`
	Packages  int    `json:"packages,omitempty" yaml:"packages,omitempty"`
	NotJudged string `json:"not_judged,omitempty" yaml:"not_judged,omitempty"`
}

// CarriedMatch is the match of the packages inside a host's snaps that are
// of one release, against that release's records, held apart from the
// host's own match: a package inside a snap is fixed by the snap's
// publisher, not by the host's updates, and one of the host's own name and
// version is another copy.
type CarriedMatch struct {
	Release string `json:"release" yaml:"release"`
	View    `yaml:",inline"`
}

// CarriedUse is the dataset the packages inside snaps of one release were
// matched against.
type CarriedUse struct {
	Release     string `json:"release" yaml:"release"`
	dataset.Use `yaml:",inline"`
}

// carriedLines are what a text says of each of carried, with its attribution
// under it.
func carriedLines(carried []CarriedUse) []string {
	var lines []string
	for _, c := range carried {
		lines = append(lines, "Packages inside snaps, of "+c.Release+", matched against "+c.About())
		if c.Attribution != "" {
			lines = append(lines, "  "+c.Attribution)
		}
	}
	return lines
}

// Associated is found, a vulnerability of pkg, a package inside snaps, as a
// condition it bears on by ties lists it: as one of the host's own is
// listed, with the release pkg is of.
func (c CarriedMatch) Associated(pkg PackageMatches, found Vulnerability, ties []ConditionTie) Associated {
	a := c.View.Associated(pkg, found, ties)
	a.Release = c.Release
	return a
}

// Carrier is a revision of a snap that carries a package.
type Carrier struct {
	Snap     string `json:"snap" yaml:"snap"`
	Revision string `json:"revision,omitempty" yaml:"revision,omitempty"`
	Disabled bool   `json:"disabled,omitempty" yaml:"disabled,omitempty"`
}

// String names the revision as every view does.
func (c Carrier) String() string { return revisionNamed(c.Snap, c.Revision, c.Disabled) }

// revisionNamed names a revision of a snap, and says when it is disabled.
func revisionNamed(snap, revision string, disabled bool) string {
	named := snap
	if revision != "" {
		named += " " + revision
	}
	if disabled {
		named += " (disabled)"
	}
	return named
}

// said is the line a text gives s.
func (s SnapJudged) said() string {
	named := revisionNamed(s.Name, s.Revision, s.Disabled)
	if s.NotJudged != "" {
		return named + ": not judged: " + s.NotJudged
	}
	return fmt.Sprintf("%s: %s of %s judged", named, render.Count(s.Packages, "package", "packages"), s.Release)
}

// SnapOf is what v judged of e, a snap of the inventory, and false when v
// states nothing of it.
func (v View) SnapOf(e softwarelist.SoftwareEntry) (SnapJudged, bool) {
	for _, s := range v.Snaps {
		if e.Manager == softwarelist.ManagerSnap && s.Name == e.Name && s.Revision == e.Revision {
			return s, true
		}
	}
	return SnapJudged{}, false
}

// Made reports whether any match of v was made, the host's own or that of
// the packages inside its snaps of some release. What renders a match asks
// this, so a rule that leads to the vulnerabilities of a match leads only to
// one the report shows.
func (v View) Made() bool {
	return v.NotDone == "" || len(v.Carried) > 0
}

// Everywhere is every vulnerability v holds, of the host's own match and of
// the packages inside its snaps, each of the latter with its release, in the
// order InOrder gives those of one match.
func (v View) Everywhere() []Listed {
	all := v.listed("")
	for _, c := range v.Carried {
		all = append(all, c.listed(c.Release)...)
	}
	return inOrder(all)
}

// Inside is what v found in the packages s carries: the match of the release
// they are of, and each affected package of it that s carries. It is false
// for a snap that was not judged, which is of no release a match is of.
func (v View) Inside(s SnapJudged) (CarriedMatch, []PackageMatches, bool) {
	at := slices.IndexFunc(v.Carried, func(c CarriedMatch) bool { return c.Release == s.Release })
	if at < 0 {
		return CarriedMatch{}, nil, false
	}
	var affected []PackageMatches
	for _, pkg := range v.Carried[at].Packages {
		carries := slices.ContainsFunc(pkg.CarriedBy, func(c Carrier) bool { return c.Snap == s.Name && c.Revision == s.Revision })
		if carries && len(pkg.Vulnerabilities) > 0 {
			affected = append(affected, pkg)
		}
	}
	return v.Carried[at], affected, true
}

// inSnaps is what a line of the text of a package ends with where snaps
// carry the package: each revision that does, by.
func inSnaps(by []Carrier) string {
	if len(by) == 0 {
		return ""
	}
	named := make([]string, 0, len(by))
	for _, c := range by {
		named = append(named, c.String())
	}
	return "; in " + strings.Join(named, ", ")
}

// writeCarried writes what v judged of the host's snaps: each revision on a
// line, with what was judged of it or why nothing was, then the match of the
// packages inside them of each release, as a match of the host's own is
// written. The scores and the detail are stated once, by the host's match
// where one was made and by the first release's otherwise.
func writeCarried(ew *render.ErrWriter, v View) {
	if len(v.Snaps) == 0 {
		return
	}
	ew.Printf("\nSnaps, judged by the distribution packages each records inside it:\n")
	for _, s := range v.Snaps {
		ew.Printf("  %s\n", render.HostText(s.said()))
	}
	for at, c := range v.Carried {
		ew.Printf("\n%s\n", render.HostText("Packages inside snaps, of "+c.Release+":"))
		writeMatch(ew, c.View, v.NotDone != "" && at == 0)
	}
}
