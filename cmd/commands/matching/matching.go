// cmd/commands/matching/matching.go

// Package matching matches what a run collected of a host, its system and
// its inventory, against the datasets held for it. Every command that
// matches does it here, so a host is judged one way whichever command asks.
package matching

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/cvelist"
	"github.com/papa0four/orkowatch/internal/dataset/epss"
	"github.com/papa0four/orkowatch/internal/dataset/redhat"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// Matching is what matching reads from the host, held apart so a
// test can give each its own: the host's identity when the run did not read
// it, the datasets its system and inventory are matched against, with what
// they cover, those the packages inside its snaps are, and the one the files
// inside its snaps are named from, nil for none.
type Matching struct {
	Host     func(context.Context) (*osfingerprint.OSInfo, error)
	Matched  []held.Source
	Snaps    []held.SnapSource
	Files    held.SnapFiles
	Coverage string
}

// CoveredSoftware, CoveredKernels, CoveredBases, CoveredBuilds, and
// CoveredReleases name what matching covers: the systems whose installed
// software a dataset covers, OSV's distributions, CentOS Stream, whose
// packages Red Hat's records in OSV cover, Fedora, whose updates repository covers its packages,
// Oracle Linux, whose packages Oracle's advisories cover,
// and FreeBSD, whose packages VuXML covers; those whose kernels one covers, as
// their packages; those whose base system and kernel one covers by release
// and patch level, FreeBSD, by VuXML; and those whose build one does,
// Windows, by Microsoft's Security Update Guide and its monthly CVRF
// documents; those whose release one does, macOS, by Apple's security
// releases; those whose kernel one covers by the upstream version it is
// built on, WSL 2 with Microsoft's kernel, by the Linux kernel's own records;
// those whose own package one covers by its version, the Windows
// Subsystem for Linux, by the guide's rows of it; and those whose installed
// applications one covers, by the National Vulnerability Database's CVEs of
// them.
// A system is added to
// the list of what a dataset newly covers of it, and every text that states
// what is covered reads the lists, so none is reworded.
var (
	CoveredSoftware = []string{"AlmaLinux", "Alpine", "CentOS Stream", "Debian", "Fedora", "FreeBSD", "openSUSE Leap", "openSUSE Tumbleweed", "Oracle Linux", "Red Hat Enterprise Linux", "Rocky Linux", "SUSE Linux Enterprise Server", "Ubuntu"}
	CoveredKernels  = []string{"AlmaLinux", "Alpine", "CentOS Stream", "Debian", "Fedora", "openSUSE Leap", "openSUSE Tumbleweed", "Oracle Linux", "Red Hat Enterprise Linux", "Rocky Linux", "SUSE Linux Enterprise Server", "Ubuntu"}
	CoveredBases    = []string{"FreeBSD"}
	CoveredBuilds   = []string{"Windows"}
	CoveredReleases = []string{"macOS"}
	coveredUpstream = []string{"WSL 2 with Microsoft's kernel"}
	coveredOwn      = []string{"Windows Subsystem for Linux"}

	coveredApplications = []string{"macOS", "Windows"}

	// coveredSnaps is what matching covers of a snap, on a host of any
	// distribution.
	coveredSnaps = "the packages of an Ubuntu release inside a snap on any Linux host"
)

// coverage is what matching covers, as a match not made of a host no dataset
// covers states it: the systems whose installed software is matched, those
// whose installed applications are, what is matched of a snap, and those
// whose kernel, build, or release is, in the order of their names.
func coverage() string {
	systems := slices.Concat(CoveredKernels, CoveredBases, CoveredBuilds, CoveredReleases, coveredUpstream, coveredOwn)
	slices.SortFunc(systems, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return "the installed software of " + render.List(CoveredSoftware) + ", the installed applications of " + render.List(coveredApplications) + ", " + coveredSnaps + ", and the kernel, build, or release of " + render.List(systems)
}

// Name and Label name the match's row, in a report's modules and in the
// progress of a run. The match is no module: nothing skips it by name.
const (
	Name  = "vulnerabilities"
	Label = "vulnerability match"
)

// Judged is what a match judges: the system a run fingerprinted, nil when it
// collected none, and the packages it inventoried, with whether it did. A
// match judges the system only where the run collected it, and the packages
// only where the run inventoried them.
type Judged struct {
	System      *osfingerprint.OSInfo
	Packages    []softwarelist.SoftwareEntry
	Inventoried bool
}

// Collects is what of a host a run collects for a match to judge: its system,
// its inventory, or both.
type Collects struct {
	System, Packages bool
}

// collects is what the run that collected j did.
func (j Judged) collects() Collects {
	return Collects{System: j.System != nil, Packages: j.Inventoried}
}

// noSystemData is why no match is made of a system alone that no dataset
// names a unit of.
const noSystemData = "no dataset owatch knows covers this system's kernel, build, or release"

// ForHost is Matching that reads this host.
func ForHost() Matching {
	return Matching{
		Host:     osfingerprint.GetOSFingerprint,
		Matched:  held.Matched(),
		Snaps:    held.SnapSources(),
		Files:    held.SnapFileSource(),
		Coverage: coverage(),
	}
}

// Run matches what, the system and the packages a run collected, against the
// datasets of the host's system as data reads them, marks the vulnerabilities
// known to be exploited, scores them from EPSS, and says what it found. The
// host is the system what holds, and is read when the run collected none. A
// match that cannot be made says why and what to do, and is never an error of
// what was collected, which is still listed. The first dataset is the one the
// match is of; another, such as a release's tracking bugs beside its updates,
// adds its records when it is read, and the view says what it read or why it
// read nothing.
func (m Matching) Run(ctx context.Context, data *held.Run, what Judged) *vulnmatch.View {
	host := what.System
	if host == nil {
		var err error
		if host, err = m.Host(ctx); err != nil {
			return NotDone("", "the host could not be identified: "+err.Error())
		}
	}
	return m.Match(ctx, data, host, what)
}

// Match is Run of a host it has, whose datasets what is matched against:
// what's own system on a live run, and this host when a saved report is
// matched again here, on a host of its release, judging the system the
// report names. The match is of the first dataset that is read: where the
// first is not, the match is of the next of another manager, which judges
// what is its own, and the view says the first was not read and that the
// packages of its manager were not judged. Datasets of one manager are read
// together or not at all, since a tracker read beside a distribution's
// records says nothing alone. With none read, or nothing left for the others
// to judge, no match is made, for the reason the first was not read. The
// packages of a manager none of the host's datasets names are said not to be
// judged whatever is read. A snap is judged through the packages inside it,
// each release's as a match of its own that the view carries beside the
// host's, whether or not the host's own match is made; every match made is
// then marked from the catalog, scored, and detailed, from one reading of
// each.
func (m Matching) Match(ctx context.Context, data *held.Run, host *osfingerprint.OSInfo, what Judged) *vulnmatch.View {
	v := m.own(ctx, data, host, what)
	v.Snaps, v.Carried = m.carried(ctx, data, host, what.Packages)
	m.mark(ctx, data, host, cmp.Or(what.System, host), marked(v))
	return v
}

// own is the match of what against host's own datasets, as Match states,
// before it is marked.
func (m Matching) own(ctx context.Context, data *held.Run, host *osfingerprint.OSInfo, what Judged) *vulnmatch.View {
	if !what.Inventoried && !m.judgesSystem(what.System) {
		return NotDone("", noSystemData)
	}
	sources, failed := m.recordSources(host, what.collects())
	if failed != nil {
		return failed
	}
	var unread []dataset.Use
	unjudged := unnamed(what.Packages, sources)
	for {
		v, use := m.judge(ctx, data, host, what, sources, unread)
		if use.NotDone == "" {
			if v.NotDone == "" {
				v.NotJudged = unjudged
			}
			return v
		}
		unread = append(unread, use)
		manager := sources[0].Manager()
		sources = slices.DeleteFunc(slices.Clone(sources), func(s held.Source) bool { return s.Manager() == manager })
		of := func(e softwarelist.SoftwareEntry) bool { return e.Manager == manager }
		if n := len(what.Packages) - len(slices.DeleteFunc(slices.Clone(what.Packages), of)); n > 0 {
			unjudged = append(unjudged, vulnmatch.Unjudged{Order: manager, Count: n, Reason: use.NotDone})
		}
		what.Packages = slices.DeleteFunc(slices.Clone(what.Packages), of)
		if !judges(sources, what) {
			return NotDone(unread[0].ID, unread[0].NotDone)
		}
	}
}

// unnamed is the packages of each manager that none of sources names
// packages of, by manager: no record could say anything of them, which a
// view that left them out would not say. A snap is none of them: a view
// states each with what was judged of the packages inside it.
func unnamed(packages []softwarelist.SoftwareEntry, sources []held.Source) []vulnmatch.Unjudged {
	counts := map[string]int{}
	for _, e := range packages {
		if e.Manager != softwarelist.ManagerSnap && !slices.ContainsFunc(sources, func(s held.Source) bool { return s.Manager() == e.Manager }) {
			counts[e.Manager]++
		}
	}
	var unjudged []vulnmatch.Unjudged
	for _, manager := range slices.Sorted(maps.Keys(counts)) {
		unjudged = append(unjudged, vulnmatch.Unjudged{Order: manager, Count: counts[manager],
			Reason: fmt.Sprintf("none of this host's datasets names what %s installs", manager)})
	}
	return unjudged
}

// judges reports whether sources name anything of what: a unit of its
// system, or a package of a manager of theirs.
func judges(sources []held.Source, what Judged) bool {
	if len(sources) == 0 {
		return false
	}
	systems, unjudged := systemsOf(sources, what.System)
	return len(systems)+len(unjudged) > 0 || slices.ContainsFunc(what.Packages, func(e softwarelist.SoftwareEntry) bool {
		return slices.ContainsFunc(sources, func(s held.Source) bool { return s.Manager() == e.Manager })
	})
}

// judge is the match of what against sources, host's datasets, the first the
// one the match is of, with what was read of it; a first dataset not read
// gives no view. unread are the datasets tried before these and not read,
// which the view names. The records are of the system what names where it
// names one, as a saved report names the system it was taken of, and of host
// otherwise: what a dataset reads of the system, as its license or its
// repositories, is the judged system's, while host picks the datasets, which
// are of its release.
func (m Matching) judge(ctx context.Context, data *held.Run, host *osfingerprint.OSInfo, what Judged, sources []held.Source, unread []dataset.Use) (*vulnmatch.View, dataset.Use) {
	first := sources[0]
	systems, unjudged := systemsOf(sources, what.System)
	running := ""
	if what.System != nil {
		running = what.System.RunningKernel()
	}
	matcher, err := vulnmatch.New(first.Manager(), first.Combining(), what.Packages, systems, running)
	if err != nil {
		return NotDone(first.ID(), err.Error()), dataset.Use{}
	}
	system := cmp.Or(what.System, host)
	use := data.Read(ctx, first, host, func(r io.Reader) (dataset.Facts, error) {
		return first.Records(r, system, matcher.Add)
	})
	if use.NotDone != "" {
		return nil, use
	}
	var also []dataset.Use
	for _, source := range sources[1:] {
		also = append(also, readAlso(ctx, data, source, host, system, matcher))
	}
	v := matcher.Result()
	for at, read := range also {
		named, _ := sources[at+1].Systems(what.System)
		notRead(v.Systems, named, first.Manager(), read)
	}
	v.Systems = append(v.Systems, unjudged...)
	v.ReadFrom(use, slices.Concat(unread, also))
	return &v, use
}

// mark marks views, the matches made of one host, from the catalog of
// known-exploited vulnerabilities, scores them from EPSS, and details them
// from Red Hat's statements, on a host they are shown on, and the CVE list,
// each read once for what all of them matched. host picks the datasets, and
// what one reads of the system is system's. With no match made nothing is
// read.
func (m Matching) mark(ctx context.Context, data *held.Run, host, system *osfingerprint.OSInfo, views []*vulnmatch.View) {
	if len(views) == 0 {
		return
	}
	wanted := matchedIn(views)
	catalog, exploited := data.Exploited(ctx, host)
	scores, scored := readMatched(ctx, data, host, epss.Scores{}, epss.Scores{}.Read, wanted)
	for _, v := range views {
		v.MarkExploited(catalog, exploited)
		v.MarkPredicted(scores, scored)
	}
	if stated := (redhat.Statements{}); stated.AppliesTo(host) {
		statements, read := readMatched(ctx, data, host, stated, func(r io.Reader, wanted func(string) bool) (redhat.Index, dataset.Facts, error) {
			return stated.Read(r, system, wanted)
		}, wanted)
		for _, v := range views {
			v.MarkDetailed(statements, read)
		}
	}
	details, read := readMatched(ctx, data, host, cvelist.List{}, cvelist.List{}.Read, wanted)
	for _, v := range views {
		v.MarkDetailed(details, read)
	}
}

// notRead states, of each of systems a dataset that was not read names as a
// unit of its own, one of named at its version and in its manager's order,
// that it was not judged because that dataset was not read, with what read
// says of why, in place of that no record names it: none was read to name
// it. first is the manager the packages are ordered by, which a unit of that
// manager does not state as its order.
func notRead(systems []vulnmatch.System, named []softwarelist.SoftwareEntry, first string, read dataset.Use) {
	if read.NotDone == "" {
		return
	}
	for i := range systems {
		s := systems[i]
		if s.NotJudged != "" && slices.ContainsFunc(named, func(e softwarelist.SoftwareEntry) bool {
			return e.Name == s.Name && e.Version == s.Installed && e.Manager == cmp.Or(s.Order, first)
		}) {
			systems[i].NotJudged = read.NotDone
		}
	}
}

// judgesSystem reports whether a match states a unit of system: a Linux
// system a dataset applies to, whose kernel is one, and a system a dataset
// that applies to it names a unit of, judged, as Windows at its build or
// macOS at its release, or not, as a FreeBSD base system whose versions were
// not read.
func (m Matching) judgesSystem(system *osfingerprint.OSInfo) bool {
	if system == nil {
		return false
	}
	sources := m.sources(system, Collects{System: true})
	return len(sources) > 0 && (system.OS == osfingerprint.OSLinux ||
		slices.ContainsFunc(sources, func(s held.Source) bool {
			units, unjudged := s.Systems(system)
			return len(units)+len(unjudged) > 0
		}))
}

// recordSources are the datasets what a run collects of host, of, is matched
// against, or the
// view of a match that cannot be made and why: none applies to host, or two
// of one manager combine their records differently, which one unit cannot be
// judged by both ways. A dataset of another manager than the first judges the
// units of its own manager alone, as a kernel no package installs.
func (m Matching) recordSources(host *osfingerprint.OSInfo, of Collects) ([]held.Source, *vulnmatch.View) {
	sources := m.sources(host, of)
	if len(sources) == 0 {
		return nil, NotDone("", m.uncovered())
	}
	for at, source := range sources {
		for _, other := range sources[:at] {
			if source.Manager() == other.Manager() && source.Combining() != other.Combining() {
				return nil, NotDone(sources[0].ID(), fmt.Sprintf("%s and %s cannot be matched together: they name packages of one manager and combine their records differently", other.ID(), source.ID()))
			}
		}
	}
	return sources, nil
}

// uncovered is why no match is made of a host no dataset covers, which names
// the systems matching covers.
func (m Matching) uncovered() string {
	return "no dataset owatch knows covers this host; matching covers " + m.Coverage
}

// systemsOf is the units of system a match judges, none when system is nil,
// a system the run did not collect: those the sources name, with those each
// source cannot judge, as VuXML cannot a FreeBSD jail's kernel, and on Linux
// every kernel package system holds of the sources' manager, the running one
// and those installed beside it, which each distribution's records name as
// they name its packages. A unit two sources name is one unit of the match,
// which holds each unit once. A running kernel no package of the sources'
// manager installs is a unit not judged, with why: system's packages were not
// read, no listed package installs it, as in a container, or one of
// another manager does, whose versions cannot be ordered with the sources'
// records; under WSL, that its kernel is a custom one or that WSL 1 runs
// none. A running kernel a source names, as the kernel's own records name
// Microsoft's WSL 2 kernel, is that source's unit and is judged.
func systemsOf(sources []held.Source, system *osfingerprint.OSInfo) ([]softwarelist.SoftwareEntry, []vulnmatch.System) {
	if system == nil {
		return nil, nil
	}
	var systems []softwarelist.SoftwareEntry
	var unjudged []vulnmatch.System
	for _, s := range sources {
		units, not := s.Systems(system)
		systems, unjudged = append(systems, units...), append(unjudged, not...)
	}
	if system.OS != osfingerprint.OSLinux || system.KernelVersion == "" {
		return systems, unjudged
	}
	systems, kernel := linuxKernels(sources[0].Manager(), system, systems)
	return systems, append(unjudged, kernel...)
}

// linuxKernels is systemsOf for the kernels of system, a Linux system whose
// running kernel is known: systems, the units the sources name, with every
// kernel package system holds of manager, and the running kernel as a unit
// not judged where neither a source names it nor a package of manager
// installs it.
func linuxKernels(manager string, system *osfingerprint.OSInfo, systems []softwarelist.SoftwareEntry) ([]softwarelist.SoftwareEntry, []vulnmatch.System) {
	named := slices.ContainsFunc(systems, func(e softwarelist.SoftwareEntry) bool { return e.Kernel == system.KernelVersion })
	notJudged := func(reason string) []vulnmatch.System {
		switch {
		case named:
			return nil
		case system.WSL != nil:
			reason = wslNotJudged[system.WSL.Kernel]
		}
		return []vulnmatch.System{{Name: kernelUnit, Installed: system.KernelVersion, NotJudged: reason}}
	}
	switch {
	case system.Kernels == nil:
		return systems, notJudged("its kernel packages were not collected")
	case system.Kernels.NotRead != "":
		return systems, notJudged("the installed packages were not read: " + system.Kernels.NotRead)
	}
	for _, e := range system.Kernels.Installed {
		if e.Manager == manager {
			systems = append(systems, e)
		}
	}
	running := softwarelist.Running(system.Kernels.Installed, system.KernelVersion)
	switch {
	case slices.ContainsFunc(running, func(e softwarelist.SoftwareEntry) bool { return e.Manager == manager }):
		return systems, nil
	case len(running) > 0:
		return systems, notJudged("it is installed by a package of " + running[0].Manager + ", whose versions this match does not order")
	}
	if system.Container != nil {
		return systems, notJudged("it is the kernel of the container's host, which no package of the container installs")
	}
	return systems, notJudged("no installed package the inventory lists installs it")
}

// kernelUnit names a Linux host's running kernel that is no unit the records
// name, which a match states as not judged.
const kernelUnit = "Linux kernel"

// wslNotJudged is why the kernel of a host under WSL is not judged, by the
// kernel its fingerprint states: a custom kernel's release does not say what
// it was built from, WSL 1 runs none, and Microsoft's own is judged by the
// kernel's own records, where a match reads them.
var wslNotJudged = map[string]string{
	osfingerprint.WSLKernelCustom:    "it is a custom kernel, whose release does not state the kernel source it was built from",
	osfingerprint.WSLKernelNone:      "WSL 1 runs no Linux kernel",
	osfingerprint.WSLKernelMicrosoft: "no dataset of this match names Microsoft's WSL 2 kernel",
}

// readAlso reads source, a dataset matched against beside the first, and
// gives its records to matcher only once it was read whole, so a dataset
// that fails partway adds nothing; it returns what was read or why nothing
// was. host picks the dataset, and its records are of system, judged against
// the units of source's manager and combined as source states.
func readAlso(ctx context.Context, data *held.Run, source held.Source, host, system *osfingerprint.OSInfo, matcher *vulnmatch.Matcher) dataset.Use {
	var records []vulnrecord.Record
	use := data.Read(ctx, source, host, func(r io.Reader) (dataset.Facts, error) {
		records = records[:0]
		return source.Records(r, system, func(rec vulnrecord.Record) error {
			records = append(records, rec)
			return nil
		})
	})
	if use.NotDone != "" {
		return use
	}
	add := matcher.From(source.ID(), source.Manager(), source.Combining())
	for _, rec := range records {
		if err := add(rec); err != nil {
			return dataset.Use{Provenance: dataset.Provenance{ID: source.ID()}, NotDone: err.Error()}
		}
	}
	return use
}

// sources are the datasets owatch knows that what a run collects of host, of,
// is matched against, in the order owatch lists them; the first is the one a
// match is of. On a host whose inventory is applications, the datasets of
// applications judge the inventory alone and the others the system alone, so
// each is read only where the run collects what it judges; elsewhere a host's
// datasets judge both, and all are read.
func (m Matching) sources(host *osfingerprint.OSInfo, of Collects) []held.Source {
	var out []held.Source
	applications := false
	for _, s := range m.Matched {
		if s.AppliesTo(host) {
			out = append(out, s)
			applications = applications || s.Manager() == softwarelist.ManagerApplication
		}
	}
	if !applications {
		return out
	}
	return slices.DeleteFunc(out, func(s held.Source) bool {
		if s.Manager() == softwarelist.ManagerApplication {
			return !of.Packages
		}
		return !of.System
	})
}

// Release is the dataset and the release a match of what a run collected of
// host, of, reads, the ID and Version that match carries, or why no match of
// host is made: those of the dataset named id where the match reads it, as a
// saved report names the one its match was of, and of the first otherwise.
func (m Matching) Release(host *osfingerprint.OSInfo, of Collects, id string) (string, string, error) {
	sources := m.sources(host, of)
	if len(sources) == 0 {
		return "", "", errors.New(m.uncovered())
	}
	source := sources[max(0, slices.IndexFunc(sources, func(s held.Source) bool { return s.ID() == id }))]
	release, err := source.Release(host)
	return source.ID(), release, err
}

// SystemReads is what a run that fingerprints host reads to judge its system:
// nothing for a system no dataset names a unit of, since no match of it is
// made.
func (m Matching) SystemReads(host *osfingerprint.OSInfo) []dataset.Dataset {
	if !m.judgesSystem(host) {
		return nil
	}
	return m.reads(host, Collects{System: true})
}

// PackageReads is what a run that inventories host reads to judge its
// packages.
func (m Matching) PackageReads(host *osfingerprint.OSInfo) []dataset.Dataset {
	return m.reads(host, Collects{Packages: true})
}

// Refreshed reports whether a refresh fetches a dataset v was matched
// against: the host's own, which v names whether or not it was read, or,
// where v names none and carries snaps, one that judges the packages inside
// them on the host host identifies, which is identified only then. Every
// command that offers a refresh asks this, so none offers one another would
// not.
func (m Matching) Refreshed(v *vulnmatch.View, host func() (*osfingerprint.OSInfo, error)) bool {
	switch {
	case v == nil:
		return false
	case v.ID != "":
		return true
	case len(v.Snaps) == 0:
		return false
	}
	of, err := host()
	return err == nil && len(m.PackageReads(of)) > 0
}

// reads is what matching reads for what a run collects of host, of: the
// datasets that judge it, and then the catalog, the scores, Red Hat's
// statements of mitigations on a host they are shown on, and the CVE list,
// which mark, score, and detail what was matched. A run that inventories
// host also reads the datasets that judge the packages inside its snaps. It
// reads none of them for a host none of those covers, since no match is
// made.
func (m Matching) reads(host *osfingerprint.OSInfo, of Collects) []dataset.Dataset {
	reads := held.Datasets(m.sources(host, of))
	if of.Packages {
		reads = append(reads, m.snapReads(host, reads)...)
	}
	if len(reads) == 0 {
		return nil
	}
	reads = append(reads, held.Catalog(), epss.Scores{})
	if stated := (redhat.Statements{}); stated.AppliesTo(host) {
		reads = append(reads, stated)
	}
	return append(reads, cvelist.List{})
}

// readMatched reads d through data with read, which keeps what d gives of
// the vulnerabilities wanted and no others: what it kept, nothing when d was
// not read, and what was read or why nothing was.
func readMatched[X any](ctx context.Context, data *held.Run, host *osfingerprint.OSInfo, d dataset.Dataset,
	read func(io.Reader, func(id string) bool) (X, dataset.Facts, error), wanted func(id string) bool) (X, dataset.Use) {
	var kept X
	use := data.Read(ctx, d, host, func(r io.Reader) (facts dataset.Facts, err error) {
		kept, facts, err = read(r, wanted)
		return facts, err
	})
	if use.NotDone != "" {
		var none X
		return none, use
	}
	return kept, use
}

// NotDone is the view of a match that was not made, for the dataset named id
// when one was chosen.
func NotDone(id, reason string) *vulnmatch.View {
	v := vulnmatch.View{Use: dataset.Use{Provenance: dataset.Provenance{ID: id}, NotDone: reason}, Packages: []vulnmatch.PackageMatches{}}
	return &v
}
