// cmd/commands/vulnerabilities.go

package cmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/epss"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// inventoryMatching is what matching reads from the host, held apart so a
// test can give each its own: the host's identity when the run did not read
// it, and the datasets its system and inventory are matched against, with
// what they cover.
type inventoryMatching struct {
	host     func() (*osfingerprint.OSInfo, error)
	matched  []held.Source
	coverage string
}

// coveredSoftware, coveredKernels, coveredBases, coveredBuilds, and
// coveredReleases name what matching covers: the systems whose installed
// software a dataset covers, OSV's distributions, Fedora, whose updates repository covers its packages,
// and FreeBSD, whose packages VuXML covers; those whose kernels one covers, as
// their packages; those whose base system and kernel one covers by release
// and patch level, FreeBSD, by VuXML; and those whose build one does,
// Windows, by Microsoft's Security Update Guide and its monthly CVRF
// documents; those whose release one does, macOS, by Apple's security
// releases; those whose kernel one covers by the upstream version it is
// built on, WSL 2 with Microsoft's kernel, by the Linux kernel's own records;
// and those whose own package one covers by its version, the Windows
// Subsystem for Linux, by the guide's rows of it.
// A system is added to
// the list of what a dataset newly covers of it, and every text that states
// what is covered reads the lists, so none is reworded.
var (
	coveredSoftware = []string{"AlmaLinux", "Alpine", "Debian", "Fedora", "FreeBSD", "openSUSE Leap", "openSUSE Tumbleweed", "Red Hat Enterprise Linux", "Rocky Linux", "SUSE Linux Enterprise Server", "Ubuntu"}
	coveredKernels  = []string{"AlmaLinux", "Alpine", "Debian", "Fedora", "openSUSE Leap", "openSUSE Tumbleweed", "Red Hat Enterprise Linux", "Rocky Linux", "SUSE Linux Enterprise Server", "Ubuntu"}
	coveredBases    = []string{"FreeBSD"}
	coveredBuilds   = []string{"Windows"}
	coveredReleases = []string{"macOS"}
	coveredUpstream = []string{"WSL 2 with Microsoft's kernel"}
	coveredOwn      = []string{"Windows Subsystem for Linux"}
)

// coverage is what matching covers, as a match not made of a host no dataset
// covers states it: the systems whose installed software is matched, and
// those whose kernel, build, or release is, in the order of their names.
func coverage() string {
	systems := slices.Concat(coveredKernels, coveredBases, coveredBuilds, coveredReleases, coveredUpstream, coveredOwn)
	slices.SortFunc(systems, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return "the installed software of " + render.List(coveredSoftware) + ", and the kernel, build, or release of " + render.List(systems)
}

// judged is what a match judges: the system a run fingerprinted, nil when it
// collected none, and the packages it inventoried, with whether it did. A
// match judges the system only where the run collected it, and the packages
// only where the run inventoried them.
type judged struct {
	system      *osfingerprint.OSInfo
	packages    []softwarelist.SoftwareEntry
	inventoried bool
}

// applications names the systems whose inventory is applications no dataset
// owatch knows covers, as a match not made of them names each. Matching
// applications against the National Vulnerability Database takes a system out
// of here.
var applications = map[string]string{osfingerprint.OSWindows: "Windows", osfingerprint.OSDarwin: "macOS"}

// noSystemData is why no match is made of a system alone that no dataset
// names a unit of.
const noSystemData = "no dataset owatch knows covers this system's kernel, build, or release"

// hostMatching is inventoryMatching that reads this host.
func hostMatching() inventoryMatching {
	return inventoryMatching{
		host:     osfingerprint.GetOSFingerprint,
		matched:  held.Matched(),
		coverage: coverage(),
	}
}

// run matches what, the system and the packages a run collected, against the
// datasets of the host's system as data reads them, marks the vulnerabilities
// known to be exploited, scores them from EPSS, and says what it found. The
// host is the system what holds, and is read when the run collected none. A
// match that cannot be made says why and what to do, and is never an error of
// what was collected, which is still listed. The first dataset is the one the
// match is of, and with it not read no match is made; another, such as a
// release's tracking bugs beside its updates, adds its records when it is
// read, and the view says what it read or why it read nothing.
func (m inventoryMatching) run(ctx context.Context, data *held.Run, what judged) *vulnmatch.View {
	host := what.system
	if host == nil {
		var err error
		if host, err = m.host(); err != nil {
			return notDone("", "the host could not be identified: "+err.Error())
		}
	}
	return m.match(ctx, data, host, what)
}

// match is run of a host it has, whose datasets what is matched against:
// what's own system on a live run, and this host when a saved report is
// matched again here, on a host of its release, judging the system the
// report names. A match of an inventory of applications no dataset covers
// names the system they are of, whether or not it was made.
func (m inventoryMatching) match(ctx context.Context, data *held.Run, host *osfingerprint.OSInfo, what judged) *vulnmatch.View {
	v := m.judge(ctx, data, host, what)
	if what.inventoried {
		v.Applications = applications[host.OS]
	}
	return v
}

// judge is the match of what against host's datasets, or why none is made.
// The records are of the system what names where it names one, as a saved
// report names the system it was taken of, and of host otherwise: what a
// dataset reads of the system, as its license or its repositories, is the
// judged system's, while host picks the datasets, which are of its release.
func (m inventoryMatching) judge(ctx context.Context, data *held.Run, host *osfingerprint.OSInfo, what judged) *vulnmatch.View {
	if why := m.nothingToJudge(host, what); why != "" {
		return notDone("", why)
	}
	sources, failed := m.recordSources(host)
	if failed != nil {
		return failed
	}
	first := sources[0]
	systems, unjudged := systemsOf(sources, what.system)
	running := ""
	if what.system != nil {
		running = what.system.RunningKernel()
	}
	matcher, err := vulnmatch.New(first.Manager(), first.Combining(), what.packages, systems, running)
	if err != nil {
		return notDone(first.ID(), err.Error())
	}
	system := cmp.Or(what.system, host)
	use := data.Read(ctx, first, host, func(r io.Reader) (dataset.Facts, error) {
		return first.Records(r, system, matcher.Add)
	})
	if use.NotDone != "" {
		return notDone(first.ID(), use.NotDone)
	}
	var also []dataset.Use
	for _, source := range sources[1:] {
		also = append(also, readAlso(ctx, data, source, host, system, matcher))
	}
	v := matcher.Result()
	for at, read := range also {
		named, _ := sources[at+1].Systems(what.system)
		notRead(v.Systems, named, first.Manager(), read)
	}
	v.Systems = append(v.Systems, unjudged...)
	v.ReadFrom(use, also)
	v.MarkExploited(data.Exploited(ctx, host))
	v.MarkPredicted(predicted(ctx, data, host, v))
	return &v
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

// nothingToJudge is why no match of what is made on host though a dataset may
// apply to it, or empty when one is made: a system alone that no dataset
// names a unit of, and packages alone that are applications no dataset
// covers, which says where the system is judged when it is.
func (m inventoryMatching) nothingToJudge(host *osfingerprint.OSInfo, what judged) string {
	switch name := applications[host.OS]; {
	case !what.inventoried && !m.judgesSystem(what.system):
		return noSystemData
	case what.system == nil && name != "" && m.judgesSystem(host):
		return "no dataset owatch knows covers the applications installed on " + name + ". The system itself is judged by owatch osinfo and owatch all."
	case what.system == nil && name != "":
		return "no dataset owatch knows covers the applications installed on " + name + "."
	}
	return ""
}

// judgesSystem reports whether a match states a unit of system: a Linux
// system a dataset applies to, whose kernel is one, and a system a dataset
// that applies to it names a unit of, judged, as Windows at its build or
// macOS at its release, or not, as a FreeBSD base system whose versions were
// not read.
func (m inventoryMatching) judgesSystem(system *osfingerprint.OSInfo) bool {
	if system == nil {
		return false
	}
	sources := m.sources(system)
	return len(sources) > 0 && (system.OS == osfingerprint.OSLinux ||
		slices.ContainsFunc(sources, func(s held.Source) bool {
			units, unjudged := s.Systems(system)
			return len(units)+len(unjudged) > 0
		}))
}

// recordSources are the datasets host's inventory is matched against, or the
// view of a match that cannot be made and why: none applies to host, or two
// of one manager combine their records differently, which one unit cannot be
// judged by both ways. A dataset of another manager than the first judges the
// units of its own manager alone, as a kernel no package installs.
func (m inventoryMatching) recordSources(host *osfingerprint.OSInfo) ([]held.Source, *vulnmatch.View) {
	sources := m.sources(host)
	if len(sources) == 0 {
		return nil, notDone("", m.uncovered())
	}
	for at, source := range sources {
		for _, other := range sources[:at] {
			if source.Manager() == other.Manager() && source.Combining() != other.Combining() {
				return nil, notDone(sources[0].ID(), fmt.Sprintf("%s and %s cannot be matched together: they name packages of one manager and combine their records differently", other.ID(), source.ID()))
			}
		}
	}
	return sources, nil
}

// uncovered is why no match is made of a host no dataset covers, which names
// the systems matching covers.
func (m inventoryMatching) uncovered() string {
	return "no dataset owatch knows covers this host; matching covers " + m.coverage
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

// systemReads is what a run that fingerprints host reads to judge its system:
// nothing for a system no dataset names a unit of, since no match of it is
// made.
func (m inventoryMatching) systemReads(host *osfingerprint.OSInfo) []dataset.Dataset {
	if !m.judgesSystem(host) {
		return nil
	}
	return m.reads(host)
}

// packageReads is what a run that inventories host reads to judge its
// packages: nothing where they are applications no dataset covers.
func (m inventoryMatching) packageReads(host *osfingerprint.OSInfo) []dataset.Dataset {
	if host != nil && applications[host.OS] != "" {
		return nil
	}
	return m.reads(host)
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
