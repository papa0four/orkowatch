// internal/dataset/nvd/systems.go

package nvd

import (
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/pkgversion"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	// joinedByAnd is the operator of a configuration, or of a node, whose
	// parts must all hold. NVD states no other of a configuration.
	joinedByAnd = "AND"

	// cpeSystem is the part of a CPE name of an operating system.
	cpeSystem = "o"

	// The vendors of the systems of the hosts the dataset is for, what
	// opens the name of each of Microsoft's, and its name of every server.
	vendorMicrosoft = "microsoft"
	vendorApple     = "apple"
	windowsNames    = "windows"
	windowsServer   = "windows_server"

	// statedByNVD is who states the releases a record names.
	statedByNVD = "NVD"
)

// The names of Windows, and of macOS, that name no release of it.
var (
	windowsFamily = []string{"windows", "windows_nt", "windows-nt", "all_windows"}
	macOSFamily   = []string{"macos", "mac_os", "mac_os_x", "mac_os_x_server"}
)

type (
	// namedSystem is a system NVD states a vulnerable application runs on, by the
	// vendor and product of its CPE name, and its version, empty where the
	// name states none or the match states a range of them.
	namedSystem struct {
		Vendor  string `json:"vendor"`
		Product string `json:"product"`
		Version string `json:"version,omitempty"`
	}

	// alternatives are matches of which one must hold, and the systems they
	// name, none where any of them is of software or hardware, or where what
	// they are is stated by what they are not.
	alternatives struct {
		matches []Match
		systems []namedSystem
	}

	// standing is how a host's system stands to those a record names. The
	// later is the nearer.
	standing int

	// hostSystem is a host's system as NVD names one: the operating system,
	// a Windows host's product, as windows_11, and the version of either.
	// What the host does not state is empty.
	hostSystem struct {
		os, product, version string
	}
)

const (
	otherSystem standing = iota
	otherRelease
	sameSystem
)

// joined are c's matches as sets of alternatives that must hold together: one
// set of every node where the configuration joins them, and otherwise one for
// each node. A node that joins its own matches is an alternative of each.
func (c Configuration) joined() [][]alternatives {
	var sets [][]alternatives
	for _, node := range c.Nodes {
		of := []alternatives{{matches: node.Matches}}
		if node.Operator == joinedByAnd {
			of = nil
			for _, m := range node.Matches {
				of = append(of, alternatives{matches: []Match{m}})
			}
		}
		if !c.Negate && !node.Negate {
			for i := range of {
				of[i].systems = systemsOf(of[i].matches)
			}
		}
		if c.Operator == joinedByAnd && len(sets) > 0 {
			sets[0] = append(sets[0], of...)
		} else {
			sets = append(sets, of)
		}
	}
	return sets
}

// systemsOf are the systems matches name, each once, or none where any of
// them is of no system. A match that states a range of versions is kept as
// its system at none, so a host of that system is not told from the range.
func systemsOf(matches []Match) []namedSystem {
	var systems []namedSystem
	for _, m := range matches {
		f := cpeFields(m.Criteria)
		if len(f) != cpeFieldCount || f[cpePart] != cpeSystem {
			return nil
		}
		s := namedSystem{Vendor: f[cpeVendor], Product: f[cpeProduct], Version: specific(f[cpeVersion])}
		if s.Version == cpeNone {
			s.Version = ""
		}
		if !slices.Contains(systems, s) {
			systems = append(systems, s)
		}
	}
	return systems
}

// runsOn are the systems each application of set runs on: those of each of
// its alternatives that names systems alone, one of each of which the host
// must be. The alternatives an application is among name it, so they are none
// of these.
func runsOn(set []alternatives) [][]namedSystem {
	var on [][]namedSystem
	for _, of := range set {
		if len(of.systems) > 0 {
			on = append(on, of.systems)
		}
	}
	return on
}

// systemOf is host's system as NVD names it.
func systemOf(host *osfingerprint.OSInfo) hostSystem {
	if host.OS != osfingerprint.OSWindows {
		return hostSystem{os: host.OS, version: host.PlatformVersion}
	}
	product, version := host.WindowsRelease()
	return hostSystem{os: host.OS, product: strings.ReplaceAll(strings.ToLower(product), " ", "_"), version: strings.ToLower(version)}
}

// to is how h stands to s. A release h does not state, and one of s that
// cannot be ordered, is not told from the other's, and is taken as the same.
func (h hostSystem) to(s namedSystem) standing {
	switch h.os {
	case osfingerprint.OSWindows:
		return h.toWindows(s)
	case osfingerprint.OSDarwin:
		if s.Vendor != vendorApple || !slices.Contains(macOSFamily, s.Product) {
			return otherSystem
		}
		if order, err := pkgversion.MacOS(h.version, s.Version); s.Version != "" && err == nil && order != 0 {
			return otherRelease
		}
		return sameSystem
	}
	return otherSystem
}

// toWindows is how h, a Windows host, stands to s. NVD names a release by the
// version of its product, as windows_10 at 1607, and in the product's own
// name, as windows_10_1607.
func (h hostSystem) toWindows(s namedSystem) standing {
	family := slices.Contains(windowsFamily, s.Product)
	switch {
	case s.Vendor != vendorMicrosoft || !family && !strings.HasPrefix(s.Product, windowsNames):
		return otherSystem
	case h.product == "":
		return sameSystem
	case family || s.Product == windowsServer && strings.HasPrefix(h.product, windowsServer):
		if s.Version == "" {
			return sameSystem
		}
		return otherRelease
	}
	named, ofProduct := strings.CutPrefix(s.Product, h.product)
	release := s.Version
	if named != "" {
		release, ofProduct = strings.CutPrefix(named, "_")
	}
	if !ofProduct || release != "" && h.version != "" && !strings.EqualFold(release, h.version) {
		return otherRelease
	}
	return sameSystem
}

// toAll is how h stands to on, the systems an application runs on, one of
// each of which the host must be: the nearest of each, and the farthest of
// those. Where that is another release, named are the releases of h's system
// that are named in its place.
func (h hostSystem) toAll(on [][]namedSystem) (farthest standing, named []namedSystem) {
	farthest = sameSystem
	for _, systems := range on {
		nearest := otherSystem
		var releases []namedSystem
		for _, s := range systems {
			at := h.to(s)
			nearest = max(nearest, at)
			if at == otherRelease {
				releases = append(releases, s)
			}
		}
		farthest = min(farthest, nearest)
		if nearest == otherRelease {
			named = append(named, releases...)
		}
	}
	return farthest, named
}

// ofReleases is the text that says a record names an application on systems,
// releases of the host's system the host is not, read at the page of the CVE
// id.
func ofReleases(id string, systems []namedSystem) vulnrecord.Text {
	var names []string
	for _, s := range systems {
		name := strings.TrimSpace(strings.ReplaceAll(s.Product, "_", " ") + " " + s.Version)
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return vulnrecord.Text{By: statedByNVD, Address: Detail(id),
		Text: "affected on " + strings.Join(names, ", ") + "; the release this host runs is not named"}
}
