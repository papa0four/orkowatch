// internal/dataset/osv/osv.go

// Package osv states a Linux distribution's security data in the OSV schema
// as a dataset: where each distribution's dump is published, the terms it
// comes under, which of its releases a host is, and how a dump is read and
// what of it is kept.
//
// OSV publishes one dump per distribution, a zip of JSON records holding
// every release, and SUSE publishes its own, a bzip2 tar of them, which
// holds every advisory where OSV's dumps of SUSE's lack some. A host needs
// its own release's records, so a refresh reads
// the whole dump once, holds every record of the release to the OSV schema's
// form, and keeps those records alone, in owatch's own form: gzip of JSON
// lines, a header naming the release, one line per record, and a trailer
// with the count. The kept data is what the store holds and what every read
// checks.
package osv

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"compress/bzip2"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	// bucket is where OSV publishes its dumps, one per ecosystem directory.
	bucket = "https://storage.googleapis.com/osv-vulnerabilities/"

	// dumpName is the file in an ecosystem's directory that holds all its
	// records.
	dumpName = "all.zip"

	// attribution is what every dataset of OSV's data states with it.
	attribution = "Vulnerability data from OSV, https://osv.dev, as converted from the distribution's own security data"

	// maxEntries bounds the records one dump may hold, maxRecord the size
	// of one record, and maxExpanded what one dump may expand to. Ubuntu's
	// dump of 2026-11-24 held 75,722 records, expanding to 8.86 GB, the most
	// of any, and SUSE's own archive of 2026-12-01 the largest record,
	// 19.7 MB, among 50,138.
	maxEntries        = 1_000_000
	maxRecord         = 64 << 20
	maxExpanded int64 = 64 << 30

	// maxKeptExpanded bounds what kept data may expand to. Ubuntu 22.04's
	// records expanded to 105.1 MiB on 2026-11-30.
	maxKeptExpanded int64 = 2 << 30

	// The most each distribution's dump may hold. On 2026-11-30 AlmaLinux's
	// was 7.2 MiB, Alpine's 9.0 MiB, Debian's 83.4 MiB, Red Hat's 28.8 MiB,
	// Rocky Linux's 6.0 MiB, and Ubuntu's 807.7 MiB; on 2026-12-01 SUSE's
	// own archive, which holds SUSE Linux Enterprise's, Leap's, and
	// Tumbleweed's, was 27.7 MiB, expanding to 359 MiB; on 2026-12-05 the
	// Linux kernel's was 60.6 MiB.
	almaLinuxDump = 256 << 20
	alpineDump    = 256 << 20
	debianDump    = 512 << 20
	linuxDump     = 256 << 20
	redHatDump    = 512 << 20
	rockyDump     = 256 << 20
	suseArchive   = 256 << 20
	ubuntuDump    = 4 << 30

	// suseExpanded bounds what SUSE's own archive may expand to, each time
	// it is read: it is unpacked as one stream, skipped entries with it, so
	// its bound is its own and not that of the largest dump.
	suseExpanded int64 = 4 << 30

	// The most one release's kept records may hold, compressed. Of every
	// release kept on 2026-11-30 the largest were AlmaLinux 8's 0.44 MiB,
	// Alpine 3.24's 0.30 MiB, Debian 13's 1.90 MiB, Red Hat Enterprise
	// Linux 8's 0.64 MiB, Rocky Linux 8's 0.23 MiB, openSUSE Tumbleweed's
	// 0.62 MiB and SUSE Linux Enterprise 15 SP6's 0.50 MiB on 2026-12-01, and
	// Ubuntu 22.04's 2.46 MiB. Kept with each record's description, Debian
	// 13's were 10.80 MiB and Ubuntu 22.04's 12.23 MiB on 2026-12-09. Kept
	// with what their details state, the Linux kernel's were 9.37 MiB and
	// openSUSE Leap 15.6's 1.53 MiB on 2026-12-14.
	keptRelease       = 32 << 20
	ubuntuKeptRelease = 64 << 20

	// maxEcosystemsNamed bounds how many releases a refusal names.
	maxEcosystemsNamed = 10

	// keptFormat is the version of the kept data this owatch writes and
	// reads.
	keptFormat = 7
)

// The events a range may hold, as the OSV schema names them.
const (
	eventIntroduced   = "introduced"
	eventFixed        = "fixed"
	eventLastAffected = "last_affected"
	eventLimit        = "limit"
)

// The records of openSUSE and SUSE Linux Enterprise alike are SUSE's update
// advisories, read from SUSE's own archive of them as OSV records, suseFeed,
// since OSV's dumps of them lacked 13,647 of its 50,138 on 2026-12-01.
// suseIndex is the file of the archive that lists its records and is not
// one. suseLicense is the license OSV's list of its data sources states of
// them, the archive, its records, and the directory that serves it stating
// none, and suseUntracked is the
// note of every release, since every one of the archive's ranges read on
// 2026-12-01 fixed its vulnerability and no record stated a severity.
// suseProducts is the rest of SUSE Linux Enterprise's note, whose records
// are those of every product a host may have.
const (
	suseFeed        = "https://ftp.suse.com/pub/projects/security/osv.tar.bz2"
	suseIndex       = "all.json"
	suseAttribution = "Vulnerability data from SUSE, https://ftp.suse.com/pub/projects/security/osv/, its update advisories as OSV records"
	suseLicense     = "CC-BY 4.0, as OSV's list of its data sources states; SUSE's archive states none"
	suseUntracked   = "advisories alone: SUSE publishes its update advisories as OSV records, " +
		"https://ftp.suse.com/pub/projects/security/osv/, each with its fix, so a vulnerability no update " +
		"fixed is not listed, and none states a severity"
	suseProducts = "the records are those of every product of the service pack, its modules, extensions, and support " +
		"streams such as LTSS, and of every product named for its major release alone, such as SUSE Manager Client Tools, " +
		"since a host's version does not show which it has: each fix is shown with the products it is published for, " +
		"which a host may not have, and a package built for more than one product is cleared by the lowest fix any of them gives; " +
		"a fix published only for a support stream, an extension, or another product is counted as one that needs a subscription, " +
		"and one published only for a product whose terms SUSE does not state, as Live Patching, apart from both"
)

// rangeEcosystem is the one range type kept: versions in the distribution's
// own order.
const rangeEcosystem = "ECOSYSTEM"

// identifier is what a record's identifier may be written with: OSV writes
// one as a prefix and a number, as ALSA-2024:1234 or UBUNTU-CVE-2024-1234.
var identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// Dump is one distribution's OSV data as a dataset.
type Dump struct {
	id        string
	directory string

	// from is where the dump is published and credit what is stated with
	// it, when it is not OSV's own in the directory of its bucket, and
	// archive how it is packed, when it is not OSV's zip.
	from    string
	credit  string
	archive func(fetched io.ReaderAt, size int64, each func(record) error) error

	platform string

	// kernel says the dump is the Linux kernel's own, whose records name the
	// kernel by the version kernel.org releases it as. It applies, whatever
	// the distribution, to a host whose fingerprint states the upstream
	// version its kernel is built on, as Microsoft's WSL 2 kernel's does,
	// and that kernel is the unit of the system it judges.
	kernel bool

	// built says the dump is read for the kernel a container's host runs,
	// which the distribution it names built: the kernel states the version
	// of its package and its flavour, and the dump's own records tell which
	// release and source package those are of. It applies to a container of
	// any distribution whose kernel states that it is the distribution's.
	built string

	manager  string
	license  string
	fetchMax int64
	keptMax  int64
	release  func(version string) (release, error)

	// tracked begins the identifier of a record the distribution's tracker
	// gives each vulnerability, and untracked is the note of a release whose
	// kept records hold none of them, or of every release of a distribution
	// that names no tracker: its data is the advisories alone.
	tracked   string
	untracked string

	// binaries says the distribution's records name a source package and list
	// the binary packages built from it, each at the version its fix reaches,
	// as SUSE's do, so the binaries are kept in its place, as rpm names the
	// installed packages.
	binaries bool

	// builds says the records, which name a source package and list the
	// binary packages built from it by name, each at its own version, as
	// Ubuntu's do, are kept with each source's binaries listed once ahead
	// of them: a package named by its binary name alone, as a snap's lists
	// name the packages it was built from, is found there. The snaps'
	// records are kept so, and no distribution's own are, since dpkg states
	// the source of an installed package.
	builds bool

	// marking is the words the distribution marks a package of a release
	// with, as its records' urgency states them, that are kept, each with
	// what it means as the distribution documents it; every other word is
	// not kept. A distribution that marks nothing has none.
	marking *dataset.Marking

	// details is what a record's details state of each CVE it names, for a
	// distribution whose details are kept beside its records' titles: the
	// Linux kernel's, each of one vulnerability, from after the opening that
	// repeats title, and those of an advisory that fixes several by the
	// items that name each. A
	// distribution that sets none has no details kept beside a title, as
	// openSUSE Tumbleweed, none of whose 7,790 kept records of 2026-12-14
	// named a CVE in an item.
	details func(title, details string, cves []string) map[string]string
}

// Datasets returns the distributions whose OSV data owatch keeps, the Linux
// kernel's, and Ubuntu's as read for the kernel of a container's host, in
// name order.
func Datasets() []Dump {
	return []Dump{
		{id: "osv-almalinux", directory: "AlmaLinux", platform: "almalinux", manager: softwarelist.ManagerRPM, license: "MIT",
			fetchMax: almaLinuxDump, keptMax: keptRelease, release: major("AlmaLinux"), details: itemsNaming},
		{id: "osv-alpine", directory: "Alpine", platform: "alpine", manager: softwarelist.ManagerAPK, license: "CC-BY-SA 4.0",
			fetchMax: alpineDump, keptMax: keptRelease, release: alpine},
		redHatRecords("osv-centos-stream", "centos-stream", centOSStream),
		{id: "osv-debian", directory: "Debian", platform: "debian", manager: softwarelist.ManagerDpkg,
			license: "CC-BY 4.0 for Debian's advisories, as OSV's list of its data sources states; " +
				"none stated for the records converted from Debian's security tracker",
			fetchMax: debianDump, keptMax: keptRelease, release: major("Debian"),
			tracked: "DEBIAN-CVE-",
			untracked: "advisories alone: Debian's security tracker, https://security-tracker.debian.org/tracker/data/json, " +
				"from which OSV converts a record of each vulnerability, no longer covers this release, so only the " +
				"vulnerabilities a Debian advisory (DSA, DLA, or DTSA) fixed are listed, and none that is unfixed",
			marking: &dataset.Marking{By: "Debian's security tracker", Page: "https://security-team.debian.org/security_tracker.html",
				Meanings: map[string]string{
					"unimportant": `"the problem does not affect the Debian binary package(s)", or it is in ` +
						`"packages which are not covered by security support"`,
					"end-of-life": `the package is "not anymore supported by the security team"`,
				}}},
		{id: "osv-linux", directory: "Linux", kernel: true, manager: softwarelist.ManagerLinuxKernel, license: "CC-BY 4.0",
			credit:   "Vulnerability data from OSV, https://osv.dev, as converted from the Linux kernel's own records in the CVE List",
			fetchMax: linuxDump, keptMax: keptRelease, release: linuxKernel, details: afterTitle},
		{id: "osv-opensuse-leap", from: suseFeed, credit: suseAttribution, archive: fromTar, platform: "opensuse-leap", manager: softwarelist.ManagerRPM,
			license: suseLicense, fetchMax: suseArchive, keptMax: keptRelease, release: leap, binaries: true, untracked: suseUntracked, details: itemsNaming},
		{id: "osv-opensuse-tumbleweed", from: suseFeed, credit: suseAttribution, archive: fromTar, platform: "opensuse-tumbleweed", manager: softwarelist.ManagerRPM,
			license: suseLicense, fetchMax: suseArchive, keptMax: keptRelease, release: tumbleweed, binaries: true, untracked: suseUntracked},
		redHatRecords("osv-redhat", "redhat", redHat),
		{id: "osv-rocky", directory: "Rocky Linux", platform: "rocky", manager: softwarelist.ManagerRPM, license: "BSD",
			fetchMax: rockyDump, keptMax: keptRelease, release: major("Rocky Linux"), details: itemsNaming},
		{id: "osv-suse", from: suseFeed, credit: suseAttribution, archive: fromTar, platform: "sles", manager: softwarelist.ManagerRPM,
			license: suseLicense, fetchMax: suseArchive, keptMax: keptRelease, release: suseEnterprise, binaries: true,
			untracked: suseUntracked + "; " + suseProducts, details: itemsNaming},
		Ubuntu(),
		{id: "osv-ubuntu-kernel", directory: "Ubuntu", built: osfingerprint.KernelUbuntu, manager: softwarelist.ManagerDpkg, license: "CC-BY-SA 4.0",
			fetchMax: ubuntuDump, keptMax: ubuntuKeptRelease, release: ubuntu},
	}
}

// Ubuntu is Ubuntu's dump as the dataset of an Ubuntu host's own release,
// whose records are kept by source alone, as dpkg states the source of an
// installed package. The records of the releases a host's snaps list
// packages of are kept from it too, as Snaps keeps them.
func Ubuntu() Dump {
	return Dump{id: "osv-ubuntu", directory: "Ubuntu", platform: "ubuntu", manager: softwarelist.ManagerDpkg, license: "CC-BY-SA 4.0",
		fetchMax: ubuntuDump, keptMax: ubuntuKeptRelease, release: ubuntu}
}

// redHatRecords is Red Hat's dump as the dataset id of the hosts of platform,
// whose releases rel names: Red Hat Enterprise Linux's own, and CentOS
// Stream's, which has no data of its own and is built ahead of it.
func redHatRecords(id, platform string, rel func(string) (release, error)) Dump {
	return Dump{id: id, directory: "Red Hat", platform: platform, manager: softwarelist.ManagerRPM, license: "CC-BY 4.0",
		fetchMax: redHatDump, keptMax: keptRelease, release: rel}
}

// KernelAlone reports whether the dataset judges a kernel and none of a
// host's packages: the kernel's own dump, and a distribution's dump read for
// the kernel a container's host runs. A match reads such a dataset after
// those of the host's packages, which are what the match is of.
func (d Dump) KernelAlone() bool { return d.kernel || d.built != "" }

// ID names the dataset.
func (d Dump) ID() string { return d.id }

// Manager is the package manager whose packages the distribution's records
// name, as the software inventory names it, and so whose version order the
// records' ranges are in.
func (d Dump) Manager() string { return d.manager }

// Combining is how a distribution's records of one vulnerability combine: a
// record whose fix is installed settles it, since the data OSV converts can
// hold a stale record stating no fix beside the one that states it.
func (Dump) Combining() vulnrecord.Combining { return vulnrecord.FixClears }

// AppliesTo reports whether host runs the distribution, as its fingerprint
// names it, or, for the kernel's own dump, a kernel whose upstream version
// its fingerprint states, or, for a dump read for a container's host's
// kernel, a kernel that states the distribution built it.
func (d Dump) AppliesTo(host *osfingerprint.OSInfo) bool {
	if host == nil || host.OS != osfingerprint.OSLinux {
		return false
	}
	switch {
	case d.kernel:
		return host.WSL != nil && host.WSL.Kernel == osfingerprint.WSLKernelMicrosoft
	case d.built != "":
		return host.KernelBuild != nil && host.KernelBuild.Distribution == d.built
	}
	return host.Platform == d.platform
}

// Gives is what the records give a run: the installed packages matched
// against the distribution's vulnerabilities, or the running kernel against
// the kernel's own or its builder's.
func (d Dump) Gives() string {
	if d.KernelAlone() {
		return "matching of the running kernel"
	}
	return "matching of the installed packages"
}

// MaxBytes is the most the kept records may hold, compressed.
func (d Dump) MaxBytes() int64 { return d.keptMax }

// FetchMaxBytes is the most the distribution's dump may hold.
func (d Dump) FetchMaxBytes() int64 { return d.fetchMax }

// Origin is the distribution's dump, in OSV's bucket or where the
// distribution publishes its own, with the license stated for that
// distribution's data. One dump holds every release of the distribution, so
// it is the same for every host it applies to.
func (d Dump) Origin(*osfingerprint.OSInfo) dataset.Origin {
	return dataset.Origin{
		URL:         cmp.Or(d.from, bucket+url.PathEscape(d.directory)+"/"+dumpName),
		License:     d.license,
		Attribution: cmp.Or(d.credit, attribution),
	}
}

// Systems is none of a distribution's dump's own: the running kernel, the
// unit of the system the distribution's records name, is an installed
// package the match takes from the inventory, as for every distribution. The
// kernel's own dump names the kernel host runs, at the upstream version its
// fingerprint states, which no package installs, and a dump read for a
// container's host's kernel names that kernel, at the version of its package
// the kernel states. None has a unit it cannot judge.
func (d Dump) Systems(host *osfingerprint.OSInfo) ([]softwarelist.SoftwareEntry, []vulnmatch.System) {
	switch {
	case !d.AppliesTo(host):
	case d.kernel:
		return []softwarelist.SoftwareEntry{{Name: kernelPackage, Version: host.WSL.Upstream, Manager: d.manager, Kernel: host.KernelVersion}}, nil
	case d.built != "":
		return []softwarelist.SoftwareEntry{{Name: builtUnit(d.built), Version: host.KernelBuild.Version, Manager: d.manager, Kernel: host.KernelVersion}}, nil
	}
	return nil, nil
}

// Release is the name of the release whose records a match of host reads,
// the Version that match carries, so a saved match can be judged against the
// host it is opened on before anything is read.
func (d Dump) Release(host *osfingerprint.OSInfo) (string, error) {
	rel, err := d.releaseOf(host)
	return rel.name, err
}

// releaseOf is the release host runs. For a dump read for a container's
// host's kernel it is that release's name alone, which the host states: the
// release and source package its records are of are told by the dump, as
// builtRelease reads it, and by what was kept, as builtOf reads it.
func (d Dump) releaseOf(host *osfingerprint.OSInfo) (release, error) {
	switch {
	case !d.AppliesTo(host) && d.built != "":
		return release{}, fmt.Errorf("%s is for containers whose host's kernel %s built", d.id, d.built)
	case !d.AppliesTo(host):
		return release{}, fmt.Errorf("%s is for %s hosts", d.id, cmp.Or(d.platform, kernelHosts))
	case d.built != "":
		return release{name: builtName(host.KernelBuild)}, nil
	}
	return d.releaseNamed(host.PlatformVersion)
}

// releaseNamed is the release of the distribution a host reports as
// version, read as d's records are kept.
func (d Dump) releaseNamed(version string) (release, error) {
	rel, err := d.release(version)
	rel.marking, rel.binaries, rel.builds, rel.details = d.marking, d.binaries, d.builds, d.details
	return rel, err
}

// Keep reads the dump and writes the records of host's release, each held to
// the OSV schema's form. A withdrawn record is left out, and a record of the
// release whose identifier is not one is left out and counted, as a
// description that cannot be kept is, so one record its publisher misnamed
// does not cost a release every other. A record of the release that is
// otherwise not in that form refuses the dump, naming it, so nothing is
// kept from a dump that would not pass whole. A dump with no record of the
// release is refused, naming the releases it holds. A dump read for a
// container's host's kernel is read once before, for the release and source
// package the kernel is of, whose records alone are then kept. The records
// are held, compressed and within what may be kept, until the dump is read
// whole, by what also keeps the records of snaps, where the binaries of each
// source are written ahead of the records and known only then. A Dump
// writes no such list.
func (d Dump) Keep(fetched dataset.Fetched, host *osfingerprint.OSInfo, kept io.Writer) error {
	rel, err := d.releaseOf(host)
	if err != nil {
		return err
	}
	read := fromZip
	if d.archive != nil {
		read = d.archive
	}
	var of *keptOf
	if d.built != "" {
		if rel, of, err = d.builtRelease(read, fetched.Data, fetched.Size, host.KernelBuild); err != nil {
			return err
		}
	}

	keeping := d.keep(rel, of)
	if err := read(fetched.Data, fetched.Size, keeping.take); err != nil {
		return err
	}
	if keeping.tally.Records == 0 {
		return fmt.Errorf("the dump holds no record of %s; it holds %s", rel.name, named(keeping.seen))
	}
	return keeping.write(kept)
}

// keeping is the records of one release as they are kept from a dump: the
// release, what they are of where they are of one source package, what the
// trailer will count, the releases the dump was seen to hold, the binaries
// of each source, and the records, held until the dump is read whole.
type keeping struct {
	rel     release
	of      *keptOf
	tally   trailer
	seen    map[string]bool
	built   sources
	records *heldLines
}

// keep begins the keeping of rel's records, of of where they are of one
// source package, within what d may keep of a release.
func (d Dump) keep(rel release, of *keptOf) *keeping {
	return &keeping{rel: rel, of: of, seen: map[string]bool{}, built: sources{}, records: holdLines(d.keptMax)}
}

// take holds rec where it is a record of the release, as Keep states.
func (k *keeping) take(rec record) error {
	t, err := rec.keptFor(k.rel)
	if err != nil {
		return err
	}
	return k.hold(t)
}

// hold holds what a record gave, each record's in the dump's order: its
// ecosystems are noted as seen, up to a bound, and it is counted, its
// binaries noted with their sources, and what is kept of it held.
func (k *keeping) hold(t taken) error {
	for _, eco := range t.ecosystems {
		if len(k.seen) < maxEcosystemsSeen {
			k.seen[eco] = true
		}
	}
	switch {
	case t.misnamed:
		k.tally.Misnamed++
		return nil
	case t.kept == nil:
		return nil
	}
	if t.undescribed {
		k.tally.Undescribed++
	}
	for _, l := range t.lists {
		if err := k.built.note(l); err != nil {
			return fmt.Errorf("record %s: %s: %w", dataset.Printable(t.kept.ID), dataset.Printable(l.source), err)
		}
	}
	if err := k.records.add(t.kept); err != nil {
		return err
	}
	k.tally.add(*t.kept)
	return nil
}

// write writes what was held to kept, as one gzip member: the header, the
// records, and the trailer that counts them.
func (k *keeping) write(kept io.Writer) error {
	out, err := dataset.BeginKept(kept, header{Format: keptFormat, Release: k.rel.name, Of: k.of})
	if err != nil {
		return err
	}
	if err := k.records.writeTo(func(line json.RawMessage) error { return out.Add(line) }); err != nil {
		return err
	}
	if err := out.Add(k.tally); err != nil {
		return err
	}
	return out.End()
}

// fromZip gives each the records of a zip of them, one an entry, as OSV
// publishes a distribution's dump.
func fromZip(fetched io.ReaderAt, size int64, each func(record) error) error {
	return zipRecords(fetched, size, maxExpanded, each)
}

// zipRecords is fromZip of a dump that may expand to limit bytes.
func zipRecords(fetched io.ReaderAt, size, limit int64, each func(record) error) error {
	return zipWorked(fetched, size, limit, func(rec record) (record, error) { return rec, nil }, each)
}

// entryWorked is what work made of the record an entry of a zip gave, and
// the bytes the entry expanded to.
type entryWorked[T any] struct {
	made     T
	expanded int64
}

// zipWorked gives each what work makes of each record of a zip of them
// that may expand to limit bytes. The entries are expanded, decoded, and
// worked on several goroutines and given in the zip's order, so what is kept
// of a dump is the same on every run, and an entry that fails refuses the
// dump as the first that does in that order. What the entries expand to is
// counted as each is given, so entries past the limit are read, no more
// than are worked at once, before the dump is refused.
func zipWorked[T any](fetched io.ReaderAt, size, limit int64, work func(record) (T, error), each func(T) error) error {
	archive, err := zip.NewReader(fetched, size)
	if err != nil {
		return fmt.Errorf("not a zip of OSV records: %w", err)
	}
	if len(archive.File) > maxEntries {
		return fmt.Errorf("the dump holds %d entries, more than the %d it may", len(archive.File), maxEntries)
	}
	entries := func(yield func(*zip.File, error) bool) {
		for _, f := range archive.File {
			if !yield(f, nil) {
				return
			}
		}
	}
	var expanded int64
	return dataset.InOrder(entries,
		func(f *zip.File) (entryWorked[T], error) {
			rec, n, err := readEntry(f, min(limit, maxRecord))
			if err != nil {
				return entryWorked[T]{}, err
			}
			made, err := work(rec)
			return entryWorked[T]{made, n}, err
		},
		func(e entryWorked[T]) error {
			if expanded += e.expanded; expanded > limit {
				return fmt.Errorf("the dump expands past the %d bytes it may", limit)
			}
			return each(e.made)
		})
}

// fromTar gives each the records of a bzip2 tar of them, one a file, that the
// tar's own index lists, as SUSE publishes its own: the archive holds files
// its index no longer lists, which are not its records. The index is read
// first, wherever it lies, and the records after it, so the archive is read
// twice. A directory is passed over, and an entry that is neither a file nor
// a directory refuses the dump, as an archive with no index does, and one
// that expands past suseExpanded.
func fromTar(fetched io.ReaderAt, size int64, each func(record) error) error {
	return tarRecords(fetched, size, suseExpanded, each)
}

// tarRecords is fromTar of an archive that may expand to limit bytes each
// time it is read.
func tarRecords(fetched io.ReaderAt, size, limit int64, each func(record) error) error {
	listed, err := tarIndex(fetched, size, limit)
	if err != nil {
		return err
	}
	return eachTarFile(fetched, size, limit, func(name string, body io.Reader) error {
		if name == suseIndex {
			return nil
		}
		rec, _, err := readRecord(body, maxRecord)
		if err != nil || !listed[rec.ID] {
			return err
		}
		return each(rec)
	})
}

// tarIndex is the identifiers the index of a bzip2 tar of records lists, the
// tar expanding to at most limit bytes.
func tarIndex(fetched io.ReaderAt, size, limit int64) (map[string]bool, error) {
	var listed map[string]bool
	err := eachTarFile(fetched, size, limit, func(name string, body io.Reader) error {
		if name != suseIndex || listed != nil {
			return nil
		}
		counted := dataset.Limited(body, maxRecord)
		var entries []struct {
			ID string `json:"id"`
		}
		err := json.NewDecoder(counted).Decode(&entries)
		switch {
		case counted.Past():
			return fmt.Errorf("the dump's index, %s, holds more than the %d bytes it may", suseIndex, maxRecord)
		case err != nil:
			return fmt.Errorf("the dump's index, %s, is not a list of its records: %w", suseIndex, err)
		}
		listed = make(map[string]bool, len(entries))
		for _, e := range entries {
			listed[e.ID] = true
		}
		return nil
	})
	switch {
	case err != nil:
		return nil, err
	case listed == nil:
		return nil, fmt.Errorf("the dump holds no index of its records, %s", suseIndex)
	}
	return listed, nil
}

// eachTarFile gives each the base name and content of every file of a bzip2
// tar, at most maxEntries of them. The tar is unpacked within limit bytes,
// the entries each passes over with those it reads, and one that expands
// past it is refused whatever else reading it gave, since a stream cut at
// its limit reads as a damaged or a shorter tar.
func eachTarFile(fetched io.ReaderAt, size, limit int64, each func(name string, body io.Reader) error) error {
	unpacked := dataset.Limited(bzip2.NewReader(io.NewSectionReader(fetched, 0, size)), limit)
	err := eachTarEntry(tar.NewReader(unpacked), each)
	if unpacked.Past() {
		return fmt.Errorf("the dump expands past the %d bytes it may", limit)
	}
	return err
}

// eachTarEntry gives each the base name and content of every file of
// archive, at most maxEntries of them.
func eachTarEntry(archive *tar.Reader, each func(name string, body io.Reader) error) error {
	for entries := 0; ; {
		entry, err := archive.Next()
		switch {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return fmt.Errorf("not a bzip2 tar of OSV records: %w", err)
		case entry.Typeflag == tar.TypeDir:
			continue
		case entry.Typeflag != tar.TypeReg:
			return errors.New("the dump holds an entry that is not a file")
		}
		if entries++; entries > maxEntries {
			return fmt.Errorf("the dump holds more than the %d entries it may", maxEntries)
		}
		if err := each(path.Base(entry.Name), archive); err != nil {
			return err
		}
	}
}

// readEntry reads one entry of a zip as a record of at most room bytes. Its
// name is never used. It returns what it read.
func readEntry(f *zip.File, room int64) (record, int64, error) {
	if !f.Mode().IsRegular() {
		return record{}, 0, errors.New("the dump holds an entry that is not a file")
	}
	r, err := f.Open()
	if err != nil {
		return record{}, 0, fmt.Errorf("the dump is damaged: %w", err)
	}
	defer r.Close() //nolint:errcheck // read in full or refused; what Close adds is nothing
	return readRecord(r, room)
}

// readRecord reads r, one entry of a dump, as a record of at most room
// bytes, and of no more than a record may hold. It returns what it read.
func readRecord(r io.Reader, room int64) (record, int64, error) {
	limit := min(room, maxRecord)
	counted := dataset.Limited(r, limit)
	var rec record
	dec := json.NewDecoder(counted)
	if err := dec.Decode(&rec); err != nil {
		if counted.Past() {
			return record{}, counted.N(), fmt.Errorf("an entry of the dump expands past the %d bytes a record, or the dump, may", limit)
		}
		return record{}, counted.N(), fmt.Errorf("the dump holds an entry that is not an OSV record: %w", err)
	}
	// What follows the record is read to its end, so the archive's own
	// length and checksum judge the entry, and must be nothing but white
	// space.
	var rest onlySpace
	_, err := io.Copy(&rest, io.MultiReader(dec.Buffered(), counted))
	switch {
	case counted.Past():
		return record{}, counted.N(), fmt.Errorf("an entry of the dump expands past the %d bytes a record, or the dump, may", limit)
	case err != nil:
		return record{}, counted.N(), fmt.Errorf("the dump is damaged: %w", err)
	case rest.other:
		return record{}, counted.N(), errors.New("the dump holds an entry with text after its record")
	}
	return rec, counted.N(), nil
}

// Check reads kept records whole and refuses them unless every line is in
// the form Keep writes, the header names host's release, no source's
// binaries are listed, which only the records of snaps are kept with, and
// the trailer counts what came before it. It gives the newest time a record
// was modified as the data's date, the newest time one was first published
// as when its newest record was, and the release as its version.
func (d Dump) Check(data io.Reader, host *osfingerprint.OSInfo) (dataset.Facts, error) {
	return d.Records(data, host, nil)
}

// Records is Check that gives each record to each as it is judged, in the
// form matching reads, so the records are read once and never held together. The records are sound only
// when Records returns no error: one that fails after some were given, as a
// trailer that does not count them, means none of them may be used. An error
// each returns ends the read. Records of a release that hold none of the
// distribution's tracker records, where it names them, are noted as its
// advisories alone, judged from what was kept, so a release the tracker
// stops covering is noted with no change here. The lines are decoded and
// each record checked on several goroutines, and counted, told from one
// another, and closed in their order, so what is refused, and at which
// line, is the same on every run.
func (d Dump) Records(data io.Reader, host *osfingerprint.OSInfo, each func(vulnrecord.Record) error) (dataset.Facts, error) {
	rel, err := d.releaseOf(host)
	if err != nil {
		return dataset.Facts{}, err
	}
	stored, err := dataset.OpenGzipped(data, maxKeptExpanded, "the kept OSV data")
	if err != nil {
		return dataset.Facts{}, fmt.Errorf("not kept OSV records: %w", err)
	}
	in := bufio.NewReader(stored)
	var head header
	if err := dataset.FirstLine(in, &head); err != nil {
		return dataset.Facts{}, stored.Err(fmt.Errorf("not kept OSV records: %w", err))
	}
	if head.Format != keptFormat {
		return dataset.Facts{}, fmt.Errorf("kept OSV records of format %d, where this version of owatch reads %d", head.Format, keptFormat)
	}
	if head.Release != rel.name {
		return dataset.Facts{}, fmt.Errorf("the records are for %s, not this host's release, %s", dataset.Printable(head.Release), rel.name)
	}
	if rel, err = d.keptRelease(head, rel, host); err != nil {
		return dataset.Facts{}, err
	}

	got, read := trailer{}, reading{marked: map[string]bool{}, listed: marks{}, given: marks{}}
	var end *keptLine
	lines := 0
	err = dataset.Lines(in, rel.readLine, func(l lineRead) error {
		lines++
		switch {
		case end != nil && l.blank:
			return nil
		case end != nil:
			return errors.New("text follows the records' trailer")
		case l.unread != nil:
			return fmt.Errorf("line %d after the header cannot be read: %w", lines, l.unread)
		case l.line.Records != nil:
			end = &l.line
			return nil
		case l.invalid != nil:
			return fmt.Errorf("record %s: %w", dataset.Printable(l.line.ID), l.invalid)
		}
		if err := read.line(&got, l.line, d.tracked, rel); err != nil || each == nil {
			return err
		}
		return each(l.line.matching(rel))
	})
	switch {
	case err != nil:
		return dataset.Facts{}, stored.Err(err)
	case end == nil:
		return dataset.Facts{}, stored.Err(errors.New("the records end before their trailer"))
	}
	counted := trailer{Records: *end.Records, Sources: end.Sources, Modified: end.Modified, Misnamed: end.Misnamed, Undescribed: end.Undescribed}
	facts, err := d.finish(got, counted, rel, head.Of, read)
	if err != nil {
		return dataset.Facts{}, err
	}
	return facts, stored.End()
}

// lineRead is a line after the header as a worker read it: the line, or why
// it could not be read, whether it holds nothing but white space, and, for
// a record, why it is not one Keep writes.
type lineRead struct {
	line            keptLine
	blank           bool
	unread, invalid error
}

// readLine reads one line after the header of rel's records, and checks it
// where it is a record. A source's binaries are judged in their order,
// which a line alone does not show.
func (rel release) readLine(raw []byte) (lineRead, error) {
	var l lineRead
	if l.blank = len(bytes.TrimSpace(raw)) == 0; l.blank {
		l.unread = errors.New("it is empty")
		return l, nil
	}
	if l.unread = dataset.DecodeLine(raw, &l.line); l.unread == nil && l.line.Source == "" && l.line.Records == nil {
		l.invalid = l.line.valid(rel)
	}
	return l, nil
}

// keptRelease is the release kept records opened by head are read as, for
// host: rel, the release host runs, or, for the records of a kernel a
// container's host built, the release and source package head says they are
// of. Records of any other dataset that say they are of one source package
// are refused.
func (d Dump) keptRelease(head header, rel release, host *osfingerprint.OSInfo) (release, error) {
	switch {
	case d.built != "":
		return d.builtOf(head.Of, host.KernelBuild)
	case head.Of != nil:
		return release{}, fmt.Errorf("the records say they are of one source package, which %s's are not", d.id)
	}
	return rel, nil
}

// reading is what Records notes of a release's kept records as it reads
// them: how many are the distribution's tracker's, the words their packages
// are marked with, how many name a source package where they list no
// binary, whether any is of an ecosystem whose fixes the release's
// repositories do not carry, how many were left out for their identifier and
// how many kept without their description, the latest time one was
// first published, the binaries each source's list marks as having versions
// of their own, with the last source listed, and those the records give one.
type reading struct {
	tracked     int
	marked      map[string]bool
	bySource    int
	misnamed    int
	undescribed dataset.Undescribed
	streamed    bool
	published   time.Time
	listed      marks
	given       marks
	last        string
}

// line notes line, a source's binaries, which alone names a source, or a
// record of rel already held to the form Keep writes, counting it in got. A
// list among the records, or one that is a record too, is refused, as is a
// list not in the form Keep writes.
func (r *reading) line(got *trailer, line keptLine, tracked string, rel release) error {
	if line.Source != "" {
		if got.Records > 0 || line.ID != "" {
			return fmt.Errorf("the binaries of %s are listed among the records, not ahead of them", dataset.Printable(line.Source))
		}
		if err := line.check(rel, r.last); err != nil {
			return err
		}
		r.listed.note(line.Source, line.Versioned...)
		got.Sources, r.last = got.Sources+1, line.Source
		return nil
	}
	for _, a := range line.Affected {
		r.given.note(a.Package, slices.Collect(maps.Keys(a.Binaries))...)
	}
	got.add(line.Record)
	if err := r.take(line.Record, tracked, rel); err != nil {
		return fmt.Errorf("record %s: %w", dataset.Printable(line.ID), err)
	}
	return nil
}

// take notes k, of rel, the tracker's when its identifier begins with
// tracked. A record that states no time it was published is passed over in
// dating the newest.
func (r *reading) take(k Record, tracked string, rel release) error {
	if k.Published != "" {
		published, err := time.Parse(time.RFC3339Nano, k.Published)
		if err != nil {
			return fmt.Errorf("the time it was published, %q, is not an RFC 3339 time", dataset.Printable(k.Published))
		}
		r.published = dataset.Later(r.published, published)
	}
	if strings.HasPrefix(k.ID, tracked) {
		r.tracked++
	}
	bySource := false
	for _, a := range k.Affected {
		if a.Marked != "" {
			r.marked[a.Marked] = true
		}
		bySource = bySource || a.Source
		if _, terms := rel.productOf(a.Ecosystem); terms != vulnrecord.Carried {
			r.streamed = true
		}
	}
	if bySource {
		r.bySource++
	}
	return nil
}

// noteOf is the note of a release's kept records, as read: that they are
// the advisories alone, when none is the tracker's or the distribution names
// no tracker, rel's own note, how many list no binary and are matched by their source
// package, what each word a package is marked with means, where any is, and
// that a stream is kept beside rel's own, where one is, after the release and
// source package the records are of, where they are those of a kernel a
// container's host built.
func (d Dump) noteOf(read reading, rel release, of *keptOf) string {
	var parts []string
	if of != nil {
		parts = append(parts, of.named(d.built))
	}
	if d.untracked != "" && (d.tracked == "" || read.tracked == 0) {
		parts = append(parts, d.untracked)
	}
	if rel.note != "" {
		parts = append(parts, rel.note)
	}
	if rel.streamed != "" && read.streamed {
		parts = append(parts, rel.streamed)
	}
	if marked := d.marking.Note(slices.Collect(maps.Keys(read.marked))); marked != "" {
		parts = append(parts, marked)
	}
	if read.bySource > 0 {
		parts = append(parts, fmt.Sprintf("%d of the records list no binary package and are matched by the source package they name, "+
			"each installed package built from it at its fix", read.bySource))
	}
	switch {
	case read.misnamed == 1:
		parts = append(parts, "1 record of the release is left out, its identifier not being a record's")
	case read.misnamed > 1:
		parts = append(parts, fmt.Sprintf("%d records of the release are left out, their identifiers not being a record's", read.misnamed))
	}
	if left := read.undescribed.Note(); left != "" {
		parts = append(parts, left)
	}
	return strings.Join(parts, "; ")
}

// finish judges counted, what is stated of rel's records, against got, what
// was read of them, and read, what was noted of it, and gives their facts.
func (d Dump) finish(got, counted trailer, rel release, of *keptOf, read reading) (dataset.Facts, error) {
	if err := read.listed.given(read.given); err != nil {
		return dataset.Facts{}, err
	}
	switch {
	case counted.Records != got.Records:
		return dataset.Facts{}, fmt.Errorf("%d records are counted where %d are kept", counted.Records, got.Records)
	case counted.Sources != got.Sources:
		return dataset.Facts{}, fmt.Errorf("the binaries of %d sources are counted where those of %d are kept", counted.Sources, got.Sources)
	case counted.Modified != got.Modified:
		return dataset.Facts{}, fmt.Errorf("the newest change is given as %s where the records give %s", dataset.Printable(counted.Modified), got.Modified)
	case got.Records == 0:
		return dataset.Facts{}, fmt.Errorf("no record of %s is kept", rel.name)
	case counted.Misnamed < 0 || counted.Undescribed < 0 || int(counted.Undescribed) > counted.Records:
		return dataset.Facts{}, errors.New("the kept OSV records state a count that cannot be")
	}
	return d.facts(counted, rel, of, read)
}

// facts are the facts of rel's records as counted states them and read
// noted them: the newest time one was modified as their date, the newest
// time one was first published, the release as their version, and their
// note, with what they are of where they are of one source package.
func (d Dump) facts(counted trailer, rel release, of *keptOf, read reading) (dataset.Facts, error) {
	date, err := time.Parse(time.RFC3339Nano, counted.Modified)
	if err != nil {
		return dataset.Facts{}, err
	}
	read.misnamed, read.undescribed = counted.Misnamed, counted.Undescribed
	return dataset.Facts{Date: date, NewestPublished: read.published, Version: rel.name, Note: d.noteOf(read, rel, of)}, nil
}

// header opens kept records: the format and the release they are for, and,
// for the records of a kernel a container's host built, what they are of.
type header struct {
	Format  int     `json:"format"`
	Release string  `json:"release"`
	Of      *keptOf `json:"of,omitempty"`
}

// trailer ends kept records: how many there are, the newest time one was
// modified, which no record after it can change, how many sources' binaries
// are listed ahead of them, how many of the release's records were left out
// for an identifier that is not one, and how many are kept without their
// description.
type trailer struct {
	Records     int                 `json:"records"`
	Sources     int                 `json:"sources,omitempty"`
	Modified    string              `json:"modified"`
	Misnamed    int                 `json:"misnamed,omitempty"`
	Undescribed dataset.Undescribed `json:"undescribed,omitempty"`
}

// add counts r, and takes its time for the newest where it is the later.
// The times are compared as times: records write theirs with and without a
// fraction of a second, and as text one with none follows one with any.
func (t *trailer) add(r Record) {
	t.Records++
	if laterThan(r.Modified, t.Modified) {
		t.Modified = r.Modified
	}
}

// laterThan reports whether the time a record states is after newest, the
// latest so far, or is the first there is.
func laterThan(stated, newest string) bool {
	at, err := time.Parse(time.RFC3339Nano, stated)
	if err != nil {
		return false
	}
	latest, err := time.Parse(time.RFC3339Nano, newest)
	return err != nil || at.After(latest)
}

// keptLine is any line after the header: a source's binaries, which alone
// names a source, a record, or the trailer, which alone has a count.
type keptLine struct {
	Record
	sourceList
	Records     *int                `json:"records,omitempty"`
	Sources     int                 `json:"sources,omitempty"`
	Misnamed    int                 `json:"misnamed,omitempty"`
	Undescribed dataset.Undescribed `json:"undescribed,omitempty"`
}

// named lists up to maxEcosystemsNamed of the releases seen, in order, and
// how many more there were.
func named(seen map[string]bool) string {
	if len(seen) == 0 {
		return "none"
	}
	all := make([]string, 0, len(seen))
	for eco := range seen {
		all = append(all, dataset.Printable(eco))
	}
	slices.Sort(all)
	if len(all) <= maxEcosystemsNamed {
		return strings.Join(all, ", ")
	}
	return fmt.Sprintf("%s, and %d more", strings.Join(all[:maxEcosystemsNamed], ", "), len(all)-maxEcosystemsNamed)
}

// onlySpace takes what is written to it and notes anything but JSON's white
// space.
type onlySpace struct{ other bool }

func (o *onlySpace) Write(p []byte) (int, error) {
	for _, c := range p {
		if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			o.other = true
		}
	}
	return len(p), nil
}
