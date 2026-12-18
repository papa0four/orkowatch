// internal/dataset/osv/release.go

package osv

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// release is a release of a distribution as OSV's records name it: the name
// kept data is labeled with, which of a record's ecosystems are this
// release's, the words its distribution marks a package with that are kept,
// whether its records list the binary packages they affect, or are kept by
// source with the binaries each source builds, where any of its
// ecosystems are products a host may not have, each fix published for its
// own, what each is, the identifiers that begin the records of its data that
// are not kept, where the pages of its records of one CVE are, the note of
// its kept records when they hold any of a stream kept beside its own, whose
// fixes its repositories do not carry, and the note of them however they are
// read.
// Each distribution's release is named from the platform version its hosts
// report, as read on a host of each on 2026-11-24.
type release struct {
	name     string
	accepts  func(ecosystem string) bool
	marking  *dataset.Marking
	binaries bool
	builds   bool
	products func(ecosystem string) (bool, vulnrecord.Terms)
	leaves   string
	pages    string
	streamed string
	note     string

	// build, when set, is the version of the release's own build of a
	// version its records state, for a release whose records are another
	// distribution's, whose builds of one source can name it apart.
	build func(version string) string

	// details, when set, is what a record's details state of each of the
	// CVEs it names, for a distribution whose details are kept beside its
	// records' titles: every CVE they state something of, with that text.
	details func(title, details string, cves []string) map[string]string

	// only, when set, is the one package of the release's records that is
	// kept, and unit the unit of a host's system its records are given to
	// matching as, as the records of a kernel a container's host built
	// are those of its one source package, judged as the kernel's unit.
	only string
	unit string
}

// page reports whether address is the page of the record id, a record of
// one CVE, where r's distribution states that CVE: under where r's pages
// are, and named by the CVE id ends with. A release that names no pages has
// none, its records' advisories being where what they state is read.
func (r release) page(id, address string) bool {
	cve, under := strings.CutPrefix(address, r.pages)
	return r.pages != "" && under && dataset.ValidCVE(cve) && strings.HasSuffix(id, cve)
}

// built is events with each version as r's own build names it, where r's
// records are another distribution's.
func (r release) built(events []Event) []Event {
	if r.build == nil {
		return events
	}
	own := make([]Event, len(events))
	for i, e := range events {
		own[i] = make(Event, len(e))
		for k, v := range e {
			own[i][k] = r.build(v)
		}
	}
	return own
}

// productOf is what ecosystem is of r: whether it is a product a host may
// not have, whose fixes are shown with it, and the terms its fixes are
// published under. A release whose ecosystems are not products carries
// every fix of them.
func (r release) productOf(ecosystem string) (bool, vulnrecord.Terms) {
	if r.products == nil {
		return false, vulnrecord.Carried
	}
	return r.products(ecosystem)
}

var (
	// ubuntuVersion is an Ubuntu release as its hosts report it, 22.04.
	ubuntuVersion = regexp.MustCompile(`^[0-9]{2}\.[0-9]{2}$`)

	// tumbleweedSnapshot is an openSUSE Tumbleweed snapshot as its hosts
	// report it, the date it was built, 20261128.
	tumbleweedSnapshot = regexp.MustCompile(`^[0-9]{8}$`)
)

// firstOwnReleaseNamed is the first major release of Red Hat Enterprise Linux
// whose records are named by minor release, enterprise_linux:10.3, where
// those before it are named by major release and repository,
// enterprise_linux:9::appstream.
const firstOwnReleaseNamed = 10

// firstSUSEMinorNamed is the first major release of SUSE Linux Enterprise
// whose products are named by major and minor release, 16.0, where those
// before it are named by service pack, 15 SP6.
const firstSUSEMinorNamed = 16

// suseStream is what a SUSE product's name may end with after its release:
// the support streams it was read with on 2026-12-01, -LTSS, -ESPOS, -BCL,
// -TERADATA, -CLIENT-TOOLS, and LTSS EXTREME CORE.
const suseStream = `([- ][A-Z]+)*`

var (
	// suseSubscribed is a SUSE product a SUSE Linux Enterprise Server host
	// has only by a subscription of its own: a support stream, LTSS, ESPOS,
	// BCL, TERADATA, or LTSS EXTREME CORE, whatever product it extends, as
	// read on 2026-12-03; an extension, which SUSE states requires "a
	// registration key that is liable for costs"; or another product, whose
	// modules come with it alone.
	suseSubscribed = regexp.MustCompile(`(-(LTSS|ESPOS|BCL|TERADATA)| LTSS EXTREME CORE)$|^SUSE:(` +
		`Linux Enterprise High Availability Extension|Linux Enterprise Workstation Extension|` +
		`Linux Enterprise Server for (SAP [Aa]pplications|NVIDIA)|Linux Enterprise Module for SAP Applications|` +
		`Linux Enterprise High Performance Computing|Linux Enterprise Real Time|Real Time Module) `)

	// suseCarried is a SUSE product a SUSE Linux Enterprise Server
	// subscription carries: the server itself and its modules, which SUSE
	// states "are part of your SUSE Linux Enterprise Server subscription and
	// therefore free of charge", Package Hub among them.
	suseCarried = regexp.MustCompile(`^SUSE:(Linux Enterprise Server [0-9]|Linux Enterprise Module for |Package Hub )`)
)

// suseTerms is what a fix published for product, one of SUSE Linux
// Enterprise's, takes on a SUSE Linux Enterprise Server host, every one of
// them a product a host may not have. A product SUSE states neither of, as
// Live Patching, whose pages conflict, and Manager Client Tools, of which
// they state nothing, is Unstated, as is any product named in neither list,
// so none is called carried or paid unread.
func suseTerms(product string) (bool, vulnrecord.Terms) {
	switch {
	case suseSubscribed.MatchString(product):
		return true, vulnrecord.Subscription
	case suseCarried.MatchString(product):
		return true, vulnrecord.Carried
	}
	return true, vulnrecord.Unstated
}

// The ecosystems of an Ubuntu release's Ubuntu Pro stream begin ubuntuPro,
// as Ubuntu:Pro:22.04:LTS, and the records of its Livepatch notices begin
// livepatchNotice, as LSN-0086-1. A notice states the kernel a live patch
// applies to, not a version a package's update reaches, so it is not kept.
const (
	ubuntuPro       = "Ubuntu:Pro:"
	livepatchNotice = "LSN-"
)

// ubuntuPages is where Ubuntu states each CVE, the page a record of one CVE
// lists as a report beside the notice that fixes it, its advisory, where it
// has one: each of 1,500 such records read on 2026-12-09 listed it.
const ubuntuPages = "https://ubuntu.com/security/"

// ubuntuStreamed is the note of an Ubuntu release whose Ubuntu Pro records
// are kept.
const ubuntuStreamed = "the release's Ubuntu Pro records are kept beside its own: a fix only Ubuntu Pro gives is counted as one " +
	"that needs a subscription, with Canonical's statement of what it needs; its Livepatch notices are left out, since they " +
	"fix a running kernel and not a package's version"

// ubuntuTerms is what an ecosystem of an Ubuntu release is: its own, whose
// fixes its repositories carry, or its Ubuntu Pro stream's, a product whose
// fixes only a subscription gives, as each fixed record states.
func ubuntuTerms(ecosystem string) (bool, vulnrecord.Terms) {
	if strings.HasPrefix(ecosystem, ubuntuPro) {
		return true, vulnrecord.Subscription
	}
	return false, vulnrecord.Carried
}

// ubuntu is the release of an Ubuntu version, which OSV names
// Ubuntu:22.04:LTS for a long-term release and Ubuntu:25.10 for another, with
// its Ubuntu Pro stream, Ubuntu:Pro:22.04:LTS, whose fixes only a
// subscription gives, and none of its Livepatch notices. The FIPS, Realtime,
// and BlueField streams are other products, whose packages a host has by
// name, and are not this release.
func ubuntu(version string) (release, error) {
	if !ubuntuVersion.MatchString(version) {
		return release{}, dataset.NotRelease("Ubuntu", version)
	}
	name, pro := "Ubuntu:"+version, ubuntuPro+version
	return release{name: name, products: ubuntuTerms, leaves: livepatchNotice, pages: ubuntuPages, streamed: ubuntuStreamed, accepts: func(eco string) bool {
		return eco == name || eco == name+":LTS" || eco == pro || eco == pro+":LTS"
	}}, nil
}

// alpine is the Alpine release of a version, its major and minor numbers:
// 3.20.10 is Alpine:v3.20.
func alpine(version string) (release, error) {
	major, minor, err := dataset.MajorMinorOf("Alpine", version)
	if err != nil {
		return release{}, err
	}
	return exact(fmt.Sprintf("Alpine:v%d.%d", major, minor)), nil
}

// leapFromSLE is the major release of openSUSE Leap whose releases are built
// from the SUSE Linux Enterprise service pack their version names: Leap
// 15.6's product file draws updates from SUSE:SLE-15-SP6:Update, where Leap
// 16.0's names no SUSE Linux Enterprise project.
const leapFromSLE = 15

// leapStreamed is the note of a Leap release whose SUSE Linux Enterprise
// service pack's records are kept, with the service pack's name.
const leapStreamed = "the records of SUSE Linux Enterprise %s, the service pack the release's version names and from whose update " +
	"repository its product file draws, are kept beside its own: a fix published only for one of its products needs a SUSE Linux " +
	"Enterprise subscription and is counted as one that needs a subscription, or apart where SUSE does not state the product's terms"

// leap is the openSUSE Leap release of a version, its major and minor
// numbers: 15.6 is openSUSE:Leap 15.6. It takes the records of the release's
// NonFree repository as its own, since a host's version does not show whether
// that repository is enabled, and a package not installed matches nothing.
// A Leap 15 release takes beside them the products of the SUSE Linux
// Enterprise service pack it is built from, 15 SP6 for 15.6, as
// suseEnterprise names them, each a product whose fixes a Leap host has only
// by a SUSE Linux Enterprise subscription; a fix Leap's repositories carry
// is published for Leap as well, and so is its own.
func leap(version string) (release, error) {
	major, minor, err := dataset.MajorMinorOf("openSUSE Leap", version)
	if err != nil {
		return release{}, err
	}
	name := fmt.Sprintf("openSUSE:Leap %d.%d", major, minor)
	own := func(eco string) bool { return eco == name || eco == name+" NonFree" }
	if major != leapFromSLE {
		return release{name: name, accepts: own}, nil
	}
	sle, err := suseEnterprise(version)
	if err != nil {
		return release{}, err
	}
	return release{name: name, products: leapTerms,
		streamed: fmt.Sprintf(leapStreamed, strings.TrimPrefix(sle.name, "SUSE:Linux Enterprise ")),
		accepts:  func(eco string) bool { return own(eco) || sle.accepts(eco) }}, nil
}

// leapPrefix begins every ecosystem of openSUSE Leap's own.
const leapPrefix = "openSUSE:Leap "

// leapTerms is what an ecosystem of a Leap 15 release is: its own, whose
// fixes its repositories carry, or a product of its SUSE Linux Enterprise
// service pack, whose fixes need a SUSE Linux Enterprise subscription, the
// server's and its modules' alike, unless SUSE does not state the
// product's terms.
func leapTerms(ecosystem string) (bool, vulnrecord.Terms) {
	if strings.HasPrefix(ecosystem, leapPrefix) {
		return false, vulnrecord.Carried
	}
	if _, terms := suseTerms(ecosystem); terms == vulnrecord.Unstated {
		return true, vulnrecord.Unstated
	}
	return true, vulnrecord.Subscription
}

// tumbleweed is the release of every openSUSE Tumbleweed snapshot, which OSV
// names openSUSE:Tumbleweed: a rolling release has one stream of updates, so
// the snapshot a host reports names no release of its own.
func tumbleweed(version string) (release, error) {
	if !tumbleweedSnapshot.MatchString(version) {
		return release{}, dataset.NotRelease("openSUSE Tumbleweed", version)
	}
	return exact("openSUSE:Tumbleweed"), nil
}

// suseEnterprise is the release of a SUSE Linux Enterprise version: every
// product named for its service pack, 15.6 being 15 SP6, or from release 16
// on for its minor release, 16.0, and every product named for its major
// release alone, as SUSE:Manager Client Tools 15 and SUSE:Multi Linux Manager
// Tools SLE-15, whose packages a host of any service pack installs. A
// version with no service pack, 15 or 15.0, is the major release's products
// alone. A host's version does not show which products it has, and a package
// not installed matches nothing, so each fix is shown with the products it is
// published for.
func suseEnterprise(version string) (release, error) {
	parts, err := dataset.ReleaseNumbers("SUSE Linux Enterprise", version)
	if err != nil {
		return release{}, err
	}
	major, minor := parts[0], 0
	if len(parts) > 1 {
		minor = parts[1]
	}
	name := fmt.Sprintf("SUSE:Linux Enterprise %d", major)
	products := []string{fmt.Sprintf(" %d%s", major, suseStream), fmt.Sprintf(" SLE-%d", major)}
	own := ""
	switch {
	case major >= firstSUSEMinorNamed:
		own = fmt.Sprintf("%d.%d", major, minor)
	case minor > 0:
		own = fmt.Sprintf("%d SP%d", major, minor)
	}
	if own != "" {
		name = "SUSE:Linux Enterprise " + own
		products = append(products, " "+regexp.QuoteMeta(own)+suseStream)
	}
	named := regexp.MustCompile(`^SUSE:.+(` + strings.Join(products, "|") + `)$`)
	return release{name: name, accepts: named.MatchString, products: suseTerms}, nil
}

// major returns the release of a version of the distribution OSV names
// distribution, its major number: 9.9 is AlmaLinux:9.
func major(distribution string) func(string) (release, error) {
	return func(version string) (release, error) {
		n, err := dataset.MajorOf(distribution, version)
		if err != nil {
			return release{}, err
		}
		return exact(fmt.Sprintf("%s:%d", distribution, n)), nil
	}
}

// redHatOwn begins every ecosystem of Red Hat Enterprise Linux's own
// streams, enterprise_linux:9::appstream and enterprise_linux:10.3 alike.
const redHatOwn = "Red Hat:enterprise_linux:"

// redHat is the release of a version of Red Hat Enterprise Linux: every
// repository's stream of its major release, enterprise_linux:9::appstream and
// the others, and from release 10 on, the streams of its minor release and
// each before it, enterprise_linux:10.0 to enterprise_linux:10.3, since a
// package no later minor release rebuilt keeps an earlier one's fix, with any
// repository stream of its major release; and beside them the extended
// support streams of the release, products whose fixes only a subscription
// gives: ELS of its major release, rhel_els:7, and EUS, EUS Long Life, AUS,
// E4S, TUS, and Mission Critical of its minor release, rhel_eus:9.4::baseos,
// as Red Hat's data named them on 2026-12-03, and from release 10 on EUS
// named enterprise_linux_eus:10.2, as it named it on 2026-12-17. The ELS
// streams of the extras repositories are not the release's, nor is RHEL for
// NVIDIA, enterprise_linux_nvidia:10::el10, another product whose builds of
// the same packages are its own, 10.el10nv.
func redHat(version string) (release, error) {
	major, minor, err := dataset.MajorMinorOf("Red Hat Enterprise Linux", version)
	if err != nil {
		return release{}, err
	}
	streams := fmt.Sprintf("%s%d::", redHatOwn, major)
	extended := regexp.MustCompile(fmt.Sprintf(
		`^Red Hat:(rhel_els:%d|rhel_(eus|eus_long_life|aus|e4s|tus|mission_critical):%d\.%d|enterprise_linux_eus:%d\.%d)(::[a-z0-9_]+)?$`,
		major, major, minor, major, minor))
	minors := fmt.Sprintf("%s%d.", redHatOwn, major)
	name, through := strings.TrimSuffix(streams, "::"), -1
	if major >= firstOwnReleaseNamed {
		name, through = fmt.Sprintf("%s%d.0-%d.%d", redHatOwn, major, major, minor), minor
	}
	return release{name: name, products: redHatTerms, streamed: redHatStreamed, accepts: func(eco string) bool {
		n, own := redHatMinor(eco, minors)
		return (own && n <= through) || strings.HasPrefix(eco, streams) || extended.MatchString(eco)
	}}, nil
}

// redHatMinor is the minor release whose stream ecosystem is, of the major
// release whose minor releases' streams begin minors, enterprise_linux:10.3
// being 3 where minors is enterprise_linux:10., and whether it is one.
func redHatMinor(ecosystem, minors string) (int, bool) {
	rest, ok := strings.CutPrefix(ecosystem, minors)
	n, err := strconv.Atoi(rest)
	return n, ok && err == nil && n >= 0 && strconv.Itoa(n) == rest
}

// centOSStream is the release of a version of CentOS Stream, its major
// number, read from Red Hat's records of the Red Hat Enterprise Linux major
// release the stream is built ahead of: every repository's stream of it, and
// every minor release's, since the stream carries the updates of each; no
// extended support stream, whose fixes the stream's repositories do not
// carry. Red Hat builds a minor release's fix of a source as 570.el9_6 where
// the stream builds it as 570.el9, so the fix is kept as the stream's build;
// a later rebuild for the minor release alone, 570.el9_6.1, is kept as Red
// Hat states it.
func centOSStream(version string) (release, error) {
	major, err := dataset.MajorOf("CentOS Stream", version)
	if err != nil {
		return release{}, err
	}
	streams := fmt.Sprintf("%s%d::", redHatOwn, major)
	minors := fmt.Sprintf("%s%d.", redHatOwn, major)
	minorBuild, own := regexp.MustCompile(fmt.Sprintf(`\.el%d_[0-9]+$`, major)), fmt.Sprintf(".el%d", major)
	return release{name: fmt.Sprintf("%s%d for CentOS Stream", redHatOwn, major), note: fmt.Sprintf(centOSStreamNote, major, major),
		build: func(v string) string { return minorBuild.ReplaceAllLiteralString(v, own) },
		accepts: func(eco string) bool {
			_, minor := redHatMinor(eco, minors)
			return minor || strings.HasPrefix(eco, streams)
		}}, nil
}

// centOSStreamNote is the note of a CentOS Stream release's records, with
// the major release they are of.
const centOSStreamNote = "the records are Red Hat's of Red Hat Enterprise Linux %d, which CentOS Stream %d is built ahead of: " +
	"a stream package can hold a fix before or after Red Hat's release does, so one built past Red Hat's fix is judged to hold it, " +
	"which it may not where the stream took the fix later, and one built before it is listed, which it may already hold; " +
	"a fixed version named is Red Hat's build, or the stream's own where the two differ only by the minor release Red Hat built it for"

// redHatStreamed is the note of a Red Hat Enterprise Linux release whose
// extended support streams' records are kept.
const redHatStreamed = "the release's extended support streams are kept beside its own: ELS by major release, and EUS, EUS Long Life, " +
	"AUS, E4S, TUS, and Mission Critical by minor release; a fix only one of them gives is counted as one that needs a subscription"

// redHatTerms is what an ecosystem of a Red Hat Enterprise Linux release is:
// one of its own streams, whose fixes its repositories carry, or an extended
// support stream, a product whose fixes only a subscription gives, which
// Red Hat's records do not state the terms of.
func redHatTerms(ecosystem string) (bool, vulnrecord.Terms) {
	if strings.HasPrefix(ecosystem, redHatOwn) {
		return false, vulnrecord.Carried
	}
	return true, vulnrecord.Subscription
}

// The Linux kernel's own records, as OSV converts them from the CVE List:
// linuxEcosystem is their ecosystem and kernelPackage the one package they
// name. unversioned begins the records of the dump that state git commits
// and no version, the Global Security Database's of 2021 to 2023, which no
// version is matched against, so they are not kept. kernelHosts is the hosts
// the dump is for, as a refusal names them.
const (
	linuxEcosystem = "Linux"
	kernelPackage  = "Kernel"
	unversioned    = "GSD-"
	kernelHosts    = "Microsoft's WSL 2 kernel's"
)

// linuxNote is the note of the kernel's kept records.
const linuxNote = "the Linux kernel's own CVE records, matched by the upstream version the kernel is built on: " +
	"they state versions and not build options, so a CVE in a driver this kernel does not build is listed with the rest; " +
	"a fix is the kernel version that holds it, which wsl --update installs once Microsoft ships a WSL kernel built on that version or later"

// linuxKernel is the one release of the kernel's dump, every version of the
// kernel, whatever the host's distribution: its fixes are kernel.org's, which
// a host has once the builder of its kernel ships one built on them.
func linuxKernel(string) (release, error) {
	return release{name: linuxEcosystem, leaves: unversioned, note: linuxNote,
		accepts:  func(eco string) bool { return eco == linuxEcosystem },
		products: func(string) (bool, vulnrecord.Terms) { return false, vulnrecord.Upstream }}, nil
}

// exact is the release named name and no other.
func exact(name string) release {
	return release{name: name, accepts: func(eco string) bool { return eco == name }}
}
