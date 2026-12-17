// cmd/commands/matching/snaps.go

package matching

import (
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// Why a snap's packages are not judged, where the snap itself does not say.
const (
	snapNotRead   = "what it records of the packages inside it was not read"
	snapNoRelease = "it does not name the release its packages are of"
)

// carrying is the packages inside snaps that are of one release: each
// revision that lists any, with the packages it lists and where a view
// states it among the host's snaps, and the dataset that judges them.
type carrying struct {
	release softwarelist.Release
	source  held.SnapSource
	snaps   []softwarelist.SoftwareEntry
	stated  []int
}

// packages is every package the snaps list, each name at each version once,
// as a match takes them.
func (c carrying) packages() []softwarelist.SoftwareEntry {
	var all []softwarelist.SoftwareEntry
	seen := map[[2]string]bool{}
	for _, snap := range c.snaps {
		for _, pkg := range snap.Carries.Packages {
			if key := [2]string{pkg.Name, pkg.Version}; !seen[key] {
				seen[key] = true
				all = append(all, pkg)
			}
		}
	}
	return all
}

// names is the name of each package the snaps list.
func (c carrying) names() []string {
	var names []string
	for _, pkg := range c.packages() {
		names = append(names, pkg.Name)
	}
	return names
}

// carriers is each revision that carries the package name at version.
func (c carrying) carriers(name, version string) []vulnmatch.Carrier {
	var by []vulnmatch.Carrier
	for _, snap := range c.snaps {
		if slices.ContainsFunc(snap.Carries.Packages, func(pkg softwarelist.SoftwareEntry) bool { return pkg.Name == name && pkg.Version == version }) {
			by = append(by, vulnmatch.Carrier{Snap: snap.Name, Revision: snap.Revision, Disabled: snap.Disabled})
		}
	}
	return by
}

// carried judges the packages inside the snaps among packages, the
// inventory of host: those of each release against the records of the
// dataset that judges that release for host, as a match of their own, since
// a package inside a snap is another copy than the host's of that name, and
// is fixed by the snap's publisher. It gives every snap with what was
// judged of it or why nothing was, in the inventory's order, and the match
// of each release, in the releases' order. A dataset that is not read, and
// a release its data does not hold, leave their snaps not judged and the
// others judged.
func (m Matching) carried(ctx context.Context, data *held.Run, host *osfingerprint.OSInfo, packages []softwarelist.SoftwareEntry) ([]vulnmatch.SnapJudged, []vulnmatch.CarriedMatch) {
	snaps, of := m.carryings(host, packages)
	views, why := map[softwarelist.Release]vulnmatch.View{}, map[softwarelist.Release]string{}
	for _, source := range m.Snaps {
		read := slices.DeleteFunc(slices.Clone(of), func(c *carrying) bool { return c.source.ID() != source.ID() })
		if len(read) > 0 {
			readCarried(ctx, data, host, source, read, views, why)
		}
	}
	var matches []vulnmatch.CarriedMatch
	for _, c := range of {
		v, judged := views[c.release]
		if judged {
			matches = append(matches, vulnmatch.CarriedMatch{Release: c.release.String(), View: v})
		}
		for i, snap := range c.snaps {
			stated := &snaps[c.stated[i]]
			if !judged {
				stated.NotJudged = why[c.release]
				continue
			}
			stated.Release, stated.Packages = c.release.String(), len(carrying{snaps: []softwarelist.SoftwareEntry{snap}}.packages())
		}
	}
	return snaps, matches
}

// carryings is every snap among packages as a view states it before its
// packages are matched, with why they are not judged where that is so
// whatever is read, and the packages of the others by the release they are
// of, in the releases' order.
func (m Matching) carryings(host *osfingerprint.OSInfo, packages []softwarelist.SoftwareEntry) ([]vulnmatch.SnapJudged, []*carrying) {
	var snaps []vulnmatch.SnapJudged
	of := map[softwarelist.Release]*carrying{}
	for _, e := range packages {
		if e.Manager != softwarelist.ManagerSnap {
			continue
		}
		release, why := m.carriedRelease(host, e)
		snaps = append(snaps, vulnmatch.SnapJudged{Name: e.Name, Revision: e.Revision, Disabled: e.Disabled, NotJudged: why})
		if why != "" {
			continue
		}
		if of[release] == nil {
			of[release] = &carrying{release: release, source: m.snapSource(host, release)}
		}
		of[release].snaps, of[release].stated = append(of[release].snaps, e), append(of[release].stated, len(snaps)-1)
	}
	return snaps, slices.SortedFunc(maps.Values(of), func(a, b *carrying) int { return strings.Compare(a.release.String(), b.release.String()) })
}

// carriedRelease is the release the packages inside snap are of, where a
// dataset of host judges it, or why they are not judged: the snap's own
// reason where it lists none, that it names no release, or that no dataset
// judges the release it names.
func (m Matching) carriedRelease(host *osfingerprint.OSInfo, snap softwarelist.SoftwareEntry) (softwarelist.Release, string) {
	release, why := listedRelease(snap)
	if why == "" && m.snapSource(host, release) == nil {
		return softwarelist.Release{}, fmt.Sprintf("no dataset owatch knows judges the packages of %s", release)
	}
	return release, why
}

// listedRelease is the release the packages snap lists are of, or why none
// is known: the snap's own reason where it lists no package, or that it
// names no release.
func listedRelease(snap softwarelist.SoftwareEntry) (softwarelist.Release, string) {
	c := snap.Carries
	switch {
	case c == nil:
		return softwarelist.Release{}, snapNotRead
	case c.NotListed != "":
		return softwarelist.Release{}, c.NotListed
	case c.Distribution == "" || c.Release == "":
		return softwarelist.Release{}, snapNoRelease
	}
	return softwarelist.Release{Distribution: c.Distribution, Release: c.Release}, ""
}

// snapSource is the dataset that judges the packages of release inside a
// snap of host, nil when none does.
func (m Matching) snapSource(host *osfingerprint.OSInfo, release softwarelist.Release) held.SnapSource {
	for _, s := range m.Snaps {
		if s.Carries(host, release) {
			return s
		}
	}
	return nil
}

// readCarried reads source once for the releases of read, in part, and
// matches each release's packages against its records, given only once the
// read ended with no error: it notes in views the view of each release
// matched, and in why, for each that was not, that the dataset was not read
// or that its data does not hold the release.
func readCarried(ctx context.Context, data *held.Run, host *osfingerprint.OSInfo, source held.SnapSource, read []*carrying, views map[softwarelist.Release]vulnmatch.View, why map[softwarelist.Release]string) {
	wanted := map[softwarelist.Release][]string{}
	for _, c := range read {
		wanted[c.release] = c.names()
	}
	var records map[softwarelist.Release][]vulnrecord.Record
	var holds []softwarelist.Release
	use := data.ReadPart(ctx, source, host, func(r io.ReaderAt, at int64, index []byte) (facts dataset.Facts, err error) {
		records = map[softwarelist.Release][]vulnrecord.Record{}
		facts, holds, err = source.CarriedRecords(r, at, index, host, wanted, func(of softwarelist.Release, rec vulnrecord.Record) error {
			records[of] = append(records[of], rec)
			return nil
		})
		return facts, err
	})

	for _, c := range read {
		switch {
		case use.NotDone != "":
			why[c.release] = use.NotDone
			continue
		case !slices.Contains(holds, c.release):
			why[c.release] = fmt.Sprintf("the records of %s are not held; fetch them with owatch data refresh", c.release)
			continue
		}
		v, err := c.match(source, records[c.release])
		if err != nil {
			why[c.release] = err.Error()
			continue
		}
		v.ReadFrom(use, nil)
		views[c.release] = v
	}
}

// match is the match of c's packages against records, source's of their
// release, each package found affected, and each that could not be judged,
// naming the revisions that carry it.
func (c carrying) match(source held.SnapSource, records []vulnrecord.Record) (vulnmatch.View, error) {
	matcher, err := vulnmatch.New(source.Manager(), source.Combining(), c.packages(), nil, "")
	if err != nil {
		return vulnmatch.View{}, err
	}
	for _, rec := range records {
		if err := matcher.Add(bySnapPublisher(rec)); err != nil {
			return vulnmatch.View{}, err
		}
	}
	v := matcher.Result()
	for i := range v.Packages {
		v.Packages[i].CarriedBy = c.carriers(v.Packages[i].Package, v.Packages[i].Installed)
	}
	for i := range v.NotMatched {
		v.NotMatched[i].CarriedBy = c.carriers(v.NotMatched[i].Package, v.NotMatched[i].Installed)
	}
	return v, nil
}

// bySnapPublisher is rec as it judges a package inside a snap: every fix
// its release or a product of it publishes is one published upstream of the
// snap, which reaches the host once the snap's publisher ships a revision
// built on it, and is named with where it is published, so none reads as a
// fix the host's own updates install.
func bySnapPublisher(rec vulnrecord.Record) vulnrecord.Record {
	rec.Affected = slices.Clone(rec.Affected)
	for i := range rec.Affected {
		rec.Affected[i].Terms, rec.Affected[i].ByProduct, rec.Affected[i].Needs = vulnrecord.Upstream, true, ""
	}
	return rec
}

// snapReads are the datasets among m's that judge the packages inside
// host's snaps beside those reads holds, in the order owatch lists them.
func (m Matching) snapReads(host *osfingerprint.OSInfo, reads []dataset.Dataset) []dataset.Dataset {
	var more []dataset.Dataset
	for _, s := range m.Snaps {
		if s.AppliesTo(host) && !slices.ContainsFunc(reads, func(d dataset.Dataset) bool { return d.ID() == s.ID() }) {
			more = append(more, s)
		}
	}
	return more
}

// marked are the matches of v that were made, which are marked, scored, and
// detailed: the host's own and that of each release of the packages inside
// its snaps.
func marked(v *vulnmatch.View) []*vulnmatch.View {
	var views []*vulnmatch.View
	if v.NotDone == "" {
		views = append(views, v)
	}
	for i := range v.Carried {
		views = append(views, &v.Carried[i].View)
	}
	return views
}

// matchedIn reports, of an identifier, whether any of views matched a
// vulnerability it names, so a dataset read for what was matched keeps that
// and no more.
func matchedIn(views []*vulnmatch.View) func(id string) bool {
	matched := map[string]bool{}
	for _, v := range views {
		for _, pkg := range v.Packages {
			for _, found := range pkg.Vulnerabilities {
				matched[found.ID] = true
			}
		}
	}
	return func(id string) bool { return matched[id] }
}
