// cmd/commands/vulnerabilities.go

package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/epss"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// inventoryMatching is what matching the software inventory reads from the
// host, held apart so a test can give each its own: the host's identity when
// the run did not read it, and the datasets the inventory is matched against,
// with the distributions they cover.
type inventoryMatching struct {
	host     func() (*osfingerprint.OSInfo, error)
	matched  []held.Source
	coverage string
}

// coverage names the systems matching covers, as a match not made and the
// help of owatch software name them: OSV's distributions, Fedora, whose
// updates repository covers its packages, FreeBSD, whose packages VuXML
// covers, and Windows, whose build Microsoft's Security Update Guide and its
// monthly CVRF documents cover.
const coverage = "AlmaLinux, Alpine, Debian, Fedora, FreeBSD, openSUSE Leap, openSUSE Tumbleweed, Red Hat Enterprise Linux, Rocky Linux, SUSE Linux Enterprise Server, Ubuntu, and Windows"

// hostMatching is inventoryMatching that reads this host.
func hostMatching() inventoryMatching {
	return inventoryMatching{
		host:     osfingerprint.GetOSFingerprint,
		matched:  held.Matched(),
		coverage: coverage,
	}
}

// run matches entries, the inventory of host, against the datasets of host's
// system as data reads them, marks the vulnerabilities known to be
// exploited, scores them from EPSS, and says what it found. host is read when
// the run did not read it. A match that cannot be made says why and what to
// do, and is never an error of the inventory: the packages are still listed.
// The first dataset is the one the match is of, and with it not read no
// match is made; another, such as a release's tracking bugs beside its
// updates, adds its records when it is read, and the view says what it read
// or why it read nothing. The units of host's own system are judged.
func (m inventoryMatching) run(ctx context.Context, data *held.Run, host *osfingerprint.OSInfo, entries []softwarelist.SoftwareEntry) *vulnmatch.View {
	if host == nil {
		var err error
		if host, err = m.host(); err != nil {
			return notDone("", "the host could not be identified: "+err.Error())
		}
	}
	return m.match(ctx, data, host, host, entries)
}

// match is run of a host it has, judging the units of system: host's own on
// a live run, the system a saved report names when it is matched again here,
// on a host of its release, or none known when system is nil.
func (m inventoryMatching) match(ctx context.Context, data *held.Run, host, system *osfingerprint.OSInfo, entries []softwarelist.SoftwareEntry) *vulnmatch.View {
	sources, failed := m.recordSources(host)
	if failed != nil {
		return failed
	}
	first := sources[0]
	systems, unjudged := systemsOf(sources, host, system, entries)
	matcher, err := vulnmatch.New(first.Manager(), first.Combining(), entries, systems)
	if err != nil {
		return notDone(first.ID(), err.Error())
	}
	use := data.Read(ctx, first, host, func(r io.Reader) (dataset.Facts, error) {
		return first.Records(r, host, matcher.Add)
	})
	if use.NotDone != "" {
		return notDone(first.ID(), use.NotDone)
	}
	var also []dataset.Use
	for _, source := range sources[1:] {
		also = append(also, readAlso(ctx, data, source, host, matcher))
	}
	v := matcher.Result()
	v.Systems = append(v.Systems, unjudged...)
	v.Use, v.Also = use, also
	v.MarkExploited(data.Exploited(ctx, host))
	v.MarkPredicted(predicted(ctx, data, host, v))
	return &v
}

// recordSources are the datasets host's inventory is matched against, or the
// view of a match that cannot be made and why: none applies to host, or they
// name packages of different managers or combine their records differently,
// which one matcher cannot judge together.
func (m inventoryMatching) recordSources(host *osfingerprint.OSInfo) ([]held.Source, *vulnmatch.View) {
	sources := m.sources(host)
	if len(sources) == 0 {
		return nil, notDone("", m.uncovered())
	}
	for _, source := range sources[1:] {
		if source.Manager() != sources[0].Manager() || source.Combining() != sources[0].Combining() {
			return nil, notDone(sources[0].ID(), fmt.Sprintf("%s and %s cannot be matched together: they name packages of different managers or combine their records differently", sources[0].ID(), source.ID()))
		}
	}
	return sources, nil
}

// uncovered is why no match is made of a host no dataset covers, which names
// the systems matching covers.
func (m inventoryMatching) uncovered() string {
	return "no dataset owatch knows covers this host; matching covers " + m.coverage
}

// systemsOf is the units of system, which a match of host's release judges:
// those the sources name, and the entries of entries, its inventory, that
// install the kernel it runs, which each distribution's records name as they
// name its packages. A unit two sources name is one unit of the match, which
// holds each unit once. On a Linux system, a running kernel no entry of the
// sources' manager installs is a unit not judged, with why: no listed package
// installs it, as in a container or WSL, or one of another manager does,
// whose versions cannot be ordered with the sources' records. A system not
// known, nil, is a unit not judged when host's own system would have any
// unit, so a saved report that names no system says its system was not
// judged, and one of a host whose system has none says nothing.
func systemsOf(sources []held.Source, host, system *osfingerprint.OSInfo, entries []softwarelist.SoftwareEntry) ([]softwarelist.SoftwareEntry, []vulnmatch.System) {
	if system == nil {
		if systems, unjudged := systemsOf(sources, host, host, entries); len(systems)+len(unjudged) == 0 {
			return nil, nil
		}
		return nil, []vulnmatch.System{{Name: unknownSystem, NotJudged: noSystemSection}}
	}
	var systems []softwarelist.SoftwareEntry
	for _, s := range sources {
		systems = append(systems, s.Systems(system)...)
	}
	if system.OS != osfingerprint.OSLinux || system.KernelVersion == "" {
		return systems, nil
	}
	manager := sources[0].Manager()
	running := softwarelist.Running(entries, system.KernelVersion)
	for _, e := range running {
		if e.Manager == manager {
			systems = append(systems, e)
		}
	}
	if slices.ContainsFunc(running, func(e softwarelist.SoftwareEntry) bool { return e.Manager == manager }) {
		return systems, nil
	}
	reason := "no installed package the inventory lists installs it"
	if len(running) > 0 {
		reason = "it is installed by a package of " + running[0].Manager + ", whose versions this match does not order"
	}
	return systems, []vulnmatch.System{{Name: kernelUnit, Installed: system.KernelVersion, NotJudged: reason}}
}

// kernelUnit names a Linux host's running kernel that is no unit the
// records name, and unknownSystem a system a saved report does not name,
// each of which a match states as not judged.
const (
	kernelUnit      = "Linux kernel"
	unknownSystem   = "unknown"
	noSystemSection = "the report holds no system section, which names the kernel and build it was taken on"
)

// readAlso reads source, a dataset matched against beside the first, and
// gives its records to matcher only once it was read whole, so a dataset
// that fails partway adds nothing; it returns what was read or why nothing
// was.
func readAlso(ctx context.Context, data *held.Run, source held.Source, host *osfingerprint.OSInfo, matcher *vulnmatch.Matcher) dataset.Use {
	var records []vulnrecord.Record
	use := data.Read(ctx, source, host, func(r io.Reader) (dataset.Facts, error) {
		records = records[:0]
		return source.Records(r, host, func(rec vulnrecord.Record) error {
			records = append(records, rec)
			return nil
		})
	})
	if use.NotDone != "" {
		return use
	}
	for _, rec := range records {
		if err := matcher.Add(rec); err != nil {
			return dataset.Use{Provenance: dataset.Provenance{ID: source.ID()}, NotDone: err.Error()}
		}
	}
	return use
}

// sources are the datasets owatch knows that host's inventory is matched
// against, in the order owatch lists them; the first is the one a match is
// of.
func (m inventoryMatching) sources(host *osfingerprint.OSInfo) []held.Source {
	var out []held.Source
	for _, s := range m.matched {
		if s.AppliesTo(host) {
			out = append(out, s)
		}
	}
	return out
}

// source is the dataset a match of host's inventory is of, or nil when none
// owatch knows applies to host.
func (m inventoryMatching) source(host *osfingerprint.OSInfo) held.Source {
	if s := m.sources(host); len(s) > 0 {
		return s[0]
	}
	return nil
}

// release is the dataset and the release a match of host reads, the ID and
// Version that match carries, or why no match of host is made.
func (m inventoryMatching) release(host *osfingerprint.OSInfo) (id, release string, err error) {
	source := m.source(host)
	if source == nil {
		return "", "", errors.New(m.uncovered())
	}
	release, err = source.Release(host)
	return source.ID(), release, err
}

// reads is what matching reads for host: the datasets of its system, and
// then the catalog and the scores, which mark and score what was matched. It
// reads none of them for a host no dataset covers, since no match is made.
func (m inventoryMatching) reads(host *osfingerprint.OSInfo) []dataset.Dataset {
	sources := m.sources(host)
	if len(sources) == 0 {
		return nil
	}
	return append(held.Datasets(sources), held.Catalog(), epss.Scores{})
}

// predicted reads the EPSS scores file through data, keeping the predictions
// of the vulnerabilities v matched and no others: its index, empty when it was
// not read, and what was read or why nothing was.
func predicted(ctx context.Context, data *held.Run, host *osfingerprint.OSInfo, v vulnmatch.View) (epss.Index, dataset.Use) {
	matched := make(map[string]bool)
	for _, pkg := range v.Packages {
		for _, found := range pkg.Vulnerabilities {
			matched[found.ID] = true
		}
	}
	scores := epss.Scores{}
	var x epss.Index
	use := data.Read(ctx, scores, host, func(r io.Reader) (facts dataset.Facts, err error) {
		x, facts, err = scores.Read(r, func(cve string) bool { return matched[cve] })
		return facts, err
	})
	if use.NotDone != "" {
		x = epss.Index{}
	}
	return x, use
}

// notDone is the view of a match that was not made, for the dataset named id
// when one was chosen.
func notDone(id, reason string) *vulnmatch.View {
	v := vulnmatch.View{Use: dataset.Use{Provenance: dataset.Provenance{ID: id}, NotDone: reason}, Packages: []vulnmatch.PackageMatches{}}
	return &v
}
