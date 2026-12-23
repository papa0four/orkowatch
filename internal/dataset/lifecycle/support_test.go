// internal/dataset/lifecycle/support_test.go

package lifecycle

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

// stating is what the two records as published state of host's release on
// the day at, as a report's lines; vendorFile is empty for a host whose
// vendor's record is not read.
func stating(t *testing.T, host *osfingerprint.OSInfo, product, vendorFile, at string) []string {
	t.Helper()
	rel, _, err := Releases{}.Read(strings.NewReader(published(t, product)), host)
	if err != nil {
		t.Fatal(err)
	}
	var own VendorRelease
	if vendorFile != "" {
		if own, _, err = (Vendor{}).Read(strings.NewReader(vendorPublished(t, vendorFile)), host); err != nil {
			t.Fatal(err)
		}
	}
	now, err := time.Parse(day, at)
	if err != nil {
		t.Fatal(err)
	}
	support := Statement(rel, own, now.Add(13*time.Hour))
	var lines []string
	for _, l := range support.Lines("Release", "Release support", "Vendor's lifecycle page") {
		lines = append(lines, l.Label+": "+l.Value)
	}
	return lines
}

// Each phase endoflife.date's record dates is stated under the product's own
// name for it, with the vendor's own date and record as its source where the
// vendor's record gives one, endoflife.date's beside it where the two differ,
// and endoflife.date's as an estimate naming the vendor's page where no
// vendor's record gives one; a phase the vendor alone dates follows under the
// vendor's name for it, and Bodhi's state of a Fedora release is said with
// the release.
func TestTheSupportOfAReleaseIsStatedFromBothRecords(t *testing.T) {
	const today = "2026-12-02"
	for name, c := range map[string]struct {
		host                *osfingerprint.OSInfo
		product, vendorFile string
		want                []string
	}{
		"Debian, every date its vendor's": {linuxHost("debian", "12.15"), "debian", "debian.csv", []string{
			"Release: Debian 12 (Bookworm)",
			"Debian Security Support: ended 2026-07-11 (from Debian)",
			"Debian LTS: ends 2028-06-30 (from Debian)",
			"ELTS: ends 2033-06-30 (from Debian)",
		}},
		"Debian, its vendor's record not read": {linuxHost("debian", "12.15"), "debian", "", []string{
			"Release: Debian 12 (Bookworm)",
			"Debian Security Support: ended 2026-07-11 (estimate)",
			"Debian LTS: ends 2028-06-30 (estimate)",
			"ELTS: ends 2033-06-30 (estimate)",
			"Vendor's lifecycle page: https://wiki.debian.org/DebianReleases",
		}},
		"Ubuntu, a date that differs, one its vendor does not give, and one more": {linuxHost("ubuntu", "20.04"), "ubuntu", "ubuntu.csv", []string{
			"Release: Ubuntu 20.04 'Focal Fossa' (LTS)",
			"Hardware & Maintenance: ended 2022-10-01 (estimate)",
			"Maintenance & Security Support: ended 2025-05-29 (from Ubuntu; estimate was 2025-05-31)",
			"Expanded Security Maintenance: ends 2030-04-23 (from Ubuntu)",
			"eol-legacy: ends 2035-04-26 (from Ubuntu)",
			"Vendor's lifecycle page: https://ubuntu.com/project/docs/release-team/list-of-releases/",
		}},
		"Ubuntu, a release with no later phases": {linuxHost("ubuntu", "25.10"), "ubuntu", "ubuntu.csv", []string{
			"Release: Ubuntu 25.10 'Questing Quokka'",
			"Hardware & Maintenance: ended 2026-07-01 (estimate)",
			"Maintenance & Security Support: ended 2026-07-09 (from Ubuntu; estimate was 2026-07-01)",
			"Vendor's lifecycle page: https://ubuntu.com/project/docs/release-team/list-of-releases/",
		}},
		"AlmaLinux, whose vendor publishes no record": {linuxHost("almalinux", "9.9"), "almalinux", "", []string{
			"Release: AlmaLinux OS 9",
			"Active Support: ends 2027-05-31 (estimate)",
			"Security Support: ends 2032-05-31 (estimate)",
			"Vendor's lifecycle page: https://wiki.almalinux.org/release-notes/",
		}},
		"Oracle Linux, whose vendor publishes no record": {linuxHost("oracle", "9.7"), "oracle-linux", "", []string{
			"Release: Oracle Linux 9",
			"Basic/Premier Support: ends 2032-06-30 (estimate)",
			"Extended Support: ends 2035-06-30 (estimate)",
			"Vendor's lifecycle page: https://www.oracle.com/a/ocom/docs/elsp-lifetime-069338.pdf",
		}},
		"CentOS Stream, whose vendor publishes no record": {linuxHost("centos-stream", "9"), "centos-stream", "", []string{
			"Release: CentOS Stream 9",
			"Active Support: ends 2027-05-31 (estimate)",
			"Security Support: ends 2027-05-31 (estimate)",
			"Vendor's lifecycle page: https://centos.org/stream9/",
		}},
		"CentOS Linux, past its support": {linuxHost("centos", "7.9.2009"), "centos", "", []string{
			"Release: CentOS 7",
			"Active Support: ended 2020-08-06 (estimate)",
			"Security Support: ended 2024-06-30 (estimate)",
			"Vendor's lifecycle page: https://wiki.centos.org/About(2f)Product.html",
		}},
		"Alpine": {linuxHost("alpine", "3.20.10"), "alpine-linux", "alpine.json", []string{
			"Release: Alpine Linux 3.20",
			"Security Support: ended 2026-04-01 (from Alpine)",
		}},
		"Fedora, archived": {linuxHost("fedora", "42"), "fedora", "fedora-42.json", []string{
			"Release: Fedora Linux 42 (Adams), archived in Fedora's Bodhi",
			"Security Support: ended 2026-05-27 (from Fedora)",
		}},
		"Fedora, current": {linuxHost("fedora", "44"), "fedora", "fedora-44.json", []string{
			"Release: Fedora Linux 44, current in Fedora's Bodhi",
			"Security Support: ends 2027-06-02 (from Fedora)",
		}},
		"Red Hat Enterprise Linux": {linuxHost("redhat", "9.7"), "rhel", "redhat.json", []string{
			"Release: Red Hat Enterprise Linux 9 (Upcoming ELS)",
			"Full Support: ends 2027-05-31 (from Red Hat)",
			"Maintenance Support: ends 2032-05-31 (from Red Hat)",
			"Extended Life Cycle Support: ends 2036-05-31 (from Red Hat)",
		}},
		"Red Hat Enterprise Linux its vendor's record does not name": {linuxHost("redhat", "7.9"), "rhel", "redhat.json", []string{
			"Release: Red Hat Enterprise Linux 7 (ELS)",
			"Full Support: ended 2019-08-06 (estimate)",
			"Maintenance Support: ended 2024-06-30 (estimate)",
			"Extended Life Cycle Support: ends 2029-05-31 (estimate)",
			"Vendor's lifecycle page: https://access.redhat.com/support/policy/updates/errata",
		}},
		"Windows Server, whose release names its product": {windowsHost("Microsoft Windows Server 2025 Datacenter", "10.0.26100.9974", "Server", "ServerDatacenter"), "windows-server", "", []string{
			"Release: Windows Server 2025 (LTSC)",
			"Active Support: ends 2029-11-13 (estimate)",
			"Security Support: ends 2034-11-14 (estimate)",
			"Vendor's lifecycle page: https://learn.microsoft.com/lifecycle/products/?terms=Windows%20Server",
		}},
		"a release the record does not name": {linuxHost("debian", "99"), "debian", "debian.csv", []string{
			"Release support: not stated: endoflife.date's record names no release of this host: the data holds no release 99",
		}},
	} {
		if got := stating(t, c.host, c.product, c.vendorFile, today); !slices.Equal(got, c.want) {
			t.Errorf("%s:\n got %s\nwant %s", name, strings.Join(got, "\n     "), strings.Join(c.want, "\n     "))
		}
	}
}

// A phase has ended from the day it ends, whatever the hour, and not the
// day before.
func TestAPhaseEndsOnItsDay(t *testing.T) {
	debian := linuxHost("debian", "12.15")
	for at, want := range map[string]string{
		"2026-07-10": "Debian Security Support: ends 2026-07-11 (from Debian)",
		"2026-07-11": "Debian Security Support: ended 2026-07-11 (from Debian)",
	} {
		if got := stating(t, debian, "debian", "debian.csv", at)[1]; got != want {
			t.Errorf("on %s: %s, want %s", at, got, want)
		}
	}
}

// The statement carries each phase apart for a report that is read by a
// program: its date, whether it has ended, the record it is from, whether it
// is an estimate, the vendor that gives it where it is not, and
// endoflife.date's date only where the vendor's differs; with the vendor's
// page.
func TestTheStatementCarriesEachPhaseApart(t *testing.T) {
	host := linuxHost("ubuntu", "20.04")
	rel, _, err := Releases{}.Read(strings.NewReader(published(t, "ubuntu")), host)
	if err != nil {
		t.Fatal(err)
	}
	own, _, err := Vendor{}.Read(strings.NewReader(vendorPublished(t, "ubuntu.csv")), host)
	if err != nil {
		t.Fatal(err)
	}
	got := Statement(rel, own, time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
	want := []osfingerprint.Phase{
		{Name: "Hardware & Maintenance", Of: osfingerprint.PhaseActive, Ends: "2022-10-01", Ended: true, Source: "endoflife.date", Estimate: true},
		{Name: "Maintenance & Security Support", Of: osfingerprint.PhaseSecurity, Ends: "2025-05-29", Ended: true, Source: "Ubuntu's distro-info-data", By: "Ubuntu", EndOfLifeDate: "2025-05-31"},
		{Name: "Expanded Security Maintenance", Of: osfingerprint.PhaseExtended, Ends: "2030-04-23", Source: "Ubuntu's distro-info-data", By: "Ubuntu"},
		{Name: "eol-legacy", Ends: "2035-04-26", Source: "Ubuntu's distro-info-data", By: "Ubuntu"},
	}
	if !slices.Equal(got.Phases, want) || got.VendorPage != "https://ubuntu.com/project/docs/release-team/list-of-releases/" || got.State != "" || got.NotStated != "" {
		t.Errorf("the statement is %+v", got)
	}
}

// A record whose product gives a phase no name still states the phase's
// date, under the record's own name for the date.
func TestAPhaseWithNoLabelIsNamedByItsField(t *testing.T) {
	record := strings.Replace(published(t, "debian"), `"eol":"Debian LTS"`, `"eol":null`, 1)
	rel, _, err := Releases{}.Read(strings.NewReader(record), linuxHost("debian", "12.15"))
	if err != nil {
		t.Fatal(err)
	}
	if got := Statement(rel, VendorRelease{}, time.Now()).Phases[1].Name; got != "eolFrom" {
		t.Errorf("the phase is named %q", got)
	}
}

// A phase whose end Red Hat's answer gives as a word, not a date, gives no
// date of the vendor's, and endoflife.date's is stated as an estimate.
func TestAPhaseRedHatDoesNotDateIsAnEstimate(t *testing.T) {
	host := linuxHost("redhat", "10.1")
	const dated = `"start_date":"2035-06-01T00:00:00.000Z","end_date":"2039-05-31T00:00:00.000Z","start_date_format":"date","end_date_format":"date"`
	answer := vendorPublished(t, "redhat.json")
	if !strings.Contains(answer, dated) {
		t.Fatal("the answer does not hold the phase")
	}
	answer = strings.Replace(answer, dated, `"start_date":"2035-06-01T00:00:00.000Z","end_date":"To be announced","start_date_format":"date","end_date_format":"string"`, 1)
	rel, _, err := Releases{}.Read(strings.NewReader(published(t, "rhel")), host)
	if err != nil {
		t.Fatal(err)
	}
	own, _, err := Vendor{}.Read(strings.NewReader(answer), host)
	if err != nil {
		t.Fatal(err)
	}
	phases := Statement(rel, own, time.Now()).Phases
	if len(phases) != 3 || phases[1].Source != "Red Hat's product life cycle data" || phases[2].Ends != "2039-05-31" || !strings.HasPrefix(phases[2].Source, estimate) {
		t.Errorf("the phases are %+v", phases)
	}
}

// A host whose own product states the end of its life has that date stated
// for the phase that ends its updates for all, from the host's product file,
// with endoflife.date's beside it where they differ; a host that states
// none, or what is no date, has endoflife.date's as an estimate.
func TestAHostsOwnProductDatesItsRelease(t *testing.T) {
	stated := func(product, platform, version, end string) []string {
		host := linuxHost(platform, version)
		if end != "" {
			host.AdditionalInfo = map[string]string{osfingerprint.ProductEndOfLife: end}
		}
		rel, _, err := Releases{}.Read(strings.NewReader(published(t, product)), host)
		if err != nil {
			t.Fatal(err)
		}
		own, _ := HostStates(host)
		support := Statement(rel, own, time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
		var lines []string
		for _, l := range support.Lines("Release", "Release support", "Vendor's lifecycle page") {
			lines = append(lines, l.Label+": "+l.Value)
		}
		return lines
	}
	for name, c := range map[string]struct{ got, want []string }{
		"SUSE Linux Enterprise Server, the dates alike": {stated("sles", "sles", "15.6", "2025-12-31"), []string{
			"Release: SUSE Linux Enterprise Server 15.6",
			"General Support: ended 2025-12-31 (from this host's product file)",
			"Long Term Service Pack Support: ends 2028-12-31 (estimate)",
			"Vendor's lifecycle page: https://www.suse.com/lifecycle",
		}},
		"openSUSE Leap, the dates apart": {stated("opensuse", "opensuse-leap", "16.0", "2027-11-30"), []string{
			"Release: openSUSE Leap 16.0",
			"End of Life: ends 2027-11-30 (from this host's product file; estimate was 2027-10-31)",
		}},
		"a host that states none": {stated("opensuse", "opensuse-leap", "16.0", ""), []string{
			"Release: openSUSE Leap 16.0",
			"End of Life: ends 2027-10-31 (estimate)",
			"Vendor's lifecycle page: https://en.opensuse.org/Lifetime",
		}},
		"a host that states what is no date": {stated("opensuse", "opensuse-leap", "16.0", "soon"), []string{
			"Release: openSUSE Leap 16.0",
			"End of Life: ends 2027-10-31 (estimate)",
			"Vendor's lifecycle page: https://en.opensuse.org/Lifetime",
		}},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s:\n got %s\nwant %s", name, strings.Join(c.got, "\n     "), strings.Join(c.want, "\n     "))
		}
	}
	if _, ok := HostStates(nil); ok {
		t.Error("a host not identified states a date")
	}
}
