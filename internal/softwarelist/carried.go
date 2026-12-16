// internal/softwarelist/carried.go

package softwarelist

import (
	"cmp"
	"context"
	"slices"
	"strings"
)

// Release is a release of a distribution, both as os-release names them.
type Release struct {
	Distribution string `json:"distribution" yaml:"distribution"`
	Release      string `json:"release" yaml:"release"`
}

// String is r as a report states it, the distribution and then the release.
func (r Release) String() string {
	return strings.TrimSpace(r.Distribution + " " + r.Release)
}

// CarriedReleases is each release the host's snaps list packages of, once
// and in order, whether or not a revision is the one in use. A snap that
// names no distribution or no release names none here. It reports snapd
// absent on a host that has none.
func CarriedReleases(ctx context.Context) ([]Release, bool, error) {
	snaps, present, err := carryingSnaps(ctx)
	if err != nil || !present {
		return nil, present, err
	}
	return releasesOf(snaps), true, nil
}

// releasesOf is the releases entries' snaps list packages of.
func releasesOf(entries []SoftwareEntry) []Release {
	var releases []Release
	for _, e := range entries {
		if c := e.Carries; c != nil && len(c.Packages) > 0 && c.Distribution != "" && c.Release != "" {
			releases = append(releases, Release{Distribution: c.Distribution, Release: c.Release})
		}
	}
	slices.SortFunc(releases, func(a, b Release) int {
		return cmp.Or(strings.Compare(a.Distribution, b.Distribution), strings.Compare(a.Release, b.Release))
	})
	return slices.Compact(releases)
}
