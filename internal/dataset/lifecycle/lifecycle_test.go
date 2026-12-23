// internal/dataset/lifecycle/lifecycle_test.go

package lifecycle

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

// published is the record of the product named name as endoflife.date
// published it, kept whole in testdata: Oracle Linux's, CentOS's, and CentOS
// Stream's on 2026-12-17, each other on 2026-12-02.
func published(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func linuxHost(platform, version string) *osfingerprint.OSInfo {
	return &osfingerprint.OSInfo{OS: osfingerprint.OSLinux, Platform: platform, PlatformVersion: version}
}

func windowsHost(platform, build, installation, edition string) *osfingerprint.OSInfo {
	return &osfingerprint.OSInfo{OS: osfingerprint.OSWindows, Platform: platform, PlatformVersion: build,
		AdditionalInfo: map[string]string{osfingerprint.InstallationType: installation, editionID: edition}}
}

// Each system owatch reads the releases of is fetched from its own product's
// address, and the published record of that product passes the check with
// the host's release named as the data labels it; a host whose release, or
// whose edition, the data does not name says so and is refused nothing.
func TestAHostsReleaseIsNamedAsTheDataNamesIt(t *testing.T) {
	for _, c := range []struct {
		host          *osfingerprint.OSInfo
		product, note string
	}{
		{linuxHost("almalinux", "9.9"), "almalinux", "AlmaLinux OS: 9"},
		{linuxHost("alpine", "3.20.10"), "alpine-linux", "Alpine Linux: 3.20"},
		{linuxHost("centos", "7.9.2009"), "centos", "CentOS: 7"},
		{linuxHost("centos-stream", "9"), "centos-stream", "CentOS Stream: 9"},
		{linuxHost("centos-stream", "10"), "centos-stream", "CentOS Stream: 10"},
		{linuxHost("debian", "12.15"), "debian", "Debian: 12 (Bookworm)"},
		{linuxHost("fedora", "44"), "fedora", "Fedora Linux: 44"},
		{linuxHost("opensuse-leap", "15.6"), "opensuse", "openSUSE: Leap 15.6"},
		{linuxHost("oracle", "9.7"), "oracle-linux", "Oracle Linux: 9"},
		{linuxHost("redhat", "9.7"), "rhel", "Red Hat Enterprise Linux: 9 (Upcoming ELS)"},
		{linuxHost("rocky", "8.10"), "rocky-linux", "Rocky Linux: 8"},
		{linuxHost("sles", "15.6"), "sles", "SUSE Linux Enterprise Server: 15.6"},
		{linuxHost("ubuntu", "22.04"), "ubuntu", "Ubuntu: 22.04 'Jammy Jellyfish' (LTS)"},
		{&osfingerprint.OSInfo{OS: osfingerprint.OSFreeBSD, Platform: "freebsd", PlatformVersion: "15.1-RELEASE"}, "freebsd", "FreeBSD: releng/15.1"},
		{windowsHost("Microsoft Windows 11 Home", "10.0.26300.10075", "Client", "Core"), "windows", "Microsoft Windows: 11 26H2 (W)"},
		{windowsHost("Microsoft Windows 11 Enterprise", "10.0.26300.10075", "Client", "Enterprise"), "windows", "Microsoft Windows: 11 26H2 (E)"},
		{windowsHost("Microsoft Windows 11 Enterprise LTSC", "10.0.26100.9974", "Client", "EnterpriseS"), "windows", "Microsoft Windows: 11 24H2 (E) (LTS)"},
		{windowsHost("Microsoft Windows 10 Pro", "10.0.19045.6456", "Client", "Professional"), "windows", "Microsoft Windows: 10 22H2"},
		{windowsHost("Microsoft Windows 10 Enterprise LTSC", "10.0.19045.6456", "Client", "EnterpriseS"), "windows",
			"names no release of this host: the data holds no release of build 10.0.19045 for the edition EnterpriseS"},
		{windowsHost("Microsoft Windows 11 SE", "10.0.26300.10075", "Client", "CloudEdition"), "windows",
			`names no release of this host: its classes of editions do not name the edition "CloudEdition"`},
		{windowsHost("Microsoft Windows 11 Home", "10.0.99999.1", "Client", "Core"), "windows",
			"names no release of this host: the data holds no release that carries build 10.0.99999"},
		{windowsHost("Microsoft Windows Server 2025 Datacenter", "10.0.26100.9974", "Server", "ServerDatacenter"), "windows-server", "Microsoft Windows Server: Windows Server 2025 (LTSC)"},
		{windowsHost("Microsoft Windows Server 2019 Standard", "10.0.17763.8000", "Server Core", "ServerStandard"), "windows-server",
			"Microsoft Windows Server: Windows Server 2019 (LTSC), taken for its build, which Windows Server 1809 SAC also carries"},
		{linuxHost("debian", "99"), "debian", "names no release of this host: the data holds no release 99"},
		{linuxHost("ubuntu", "rolling"), "ubuntu", `names no release of this host: its version "rolling" does not name one`},
	} {
		d := Releases{}
		if !d.AppliesTo(c.host) {
			t.Errorf("%s %s: the dataset does not apply", c.host.Platform, c.host.PlatformVersion)
			continue
		}
		if got, want := d.Origin(c.host).URL, "https://endoflife.date/api/v1/products/"+c.product+"/"; got != want {
			t.Errorf("%s: fetched from %q, want %q", c.host.Platform, got, want)
		}
		facts, err := d.Check(strings.NewReader(published(t, c.product)), c.host)
		if err != nil {
			t.Errorf("%s %s: %v", c.host.Platform, c.host.PlatformVersion, err)
			continue
		}
		if facts.Note != c.note || facts.Version != "1.2.1" || facts.Date.IsZero() {
			t.Errorf("%s %s: note %q, version %q, date %v; want note %q", c.host.Platform, c.host.PlatformVersion, facts.Note, facts.Version, facts.Date, c.note)
		}
	}
}

// The dataset states its terms for every host, and has no address and does
// not apply where the data holds no product: openSUSE Tumbleweed, a Linux
// it does not read, macOS, and a host not identified.
func TestWhereTheDatasetDoesNotApply(t *testing.T) {
	for name, host := range map[string]*osfingerprint.OSInfo{
		"Tumbleweed":            linuxHost("opensuse-tumbleweed", "20261128"),
		"Arch":                  linuxHost("arch", ""),
		"macOS":                 {OS: osfingerprint.OSDarwin, Platform: "darwin", PlatformVersion: "26.1"},
		"a host not identified": nil,
	} {
		d := Releases{}
		origin := d.Origin(host)
		if d.AppliesTo(host) || origin.URL != "" || origin.License != "MIT" || origin.Attribution != "endoflife.date, https://endoflife.date. Copyright 2020 endoflife.date contributors." {
			t.Errorf("%s: applies %v, origin %+v", name, d.AppliesTo(host), origin)
		}
		if _, err := d.Check(strings.NewReader(published(t, "debian")), host); err == nil {
			t.Errorf("%s: a record passes the check", name)
		}
	}
}

// Data that is not the record of the host's product is refused, with why.
func TestCheckRefusesWhatIsNotTheProduct(t *testing.T) {
	debian := linuxHost("debian", "12.15")
	whole := published(t, "debian")
	for name, c := range map[string]struct{ data, why string }{
		"another product":        {published(t, "ubuntu"), `it is the product "ubuntu", and this host's is "debian"`},
		"not JSON":               {"<html>not found</html>", "not a product's JSON"},
		"text after it":          {whole + "{}", "text follows it"},
		"another schema":         {strings.Replace(whole, `"schema_version":"1.2.1"`, `"schema_version":"2.0.0"`, 1), `its schema is "2.0.0"`},
		"no time of change":      {strings.Replace(whole, `"last_modified":"2026-11-24T07:52:05+00:00"`, `"last_modified":"yesterday"`, 1), `"yesterday", is not a date and time`},
		"a date that is no date": {strings.Replace(whole, `"eolFrom":"2030-06-30"`, `"eolFrom":"soon"`, 1), `release 13 gives "soon" as a date`},
		"a release with no name": {strings.Replace(whole, `"name":"13","codename"`, `"name":"","codename"`, 1), "release 1 has no name"},
		"no releases":            {`{"schema_version":"1.2.1","last_modified":"2026-11-24T07:52:05+00:00","result":{"name":"debian","releases":[]}}`, "it holds no releases"},
		"cut short":              {whole[:len(whole)/2], "not a product's JSON"},
	} {
		if c.data == whole {
			t.Fatalf("%s: the test's change did not change the record", name)
		}
		if _, err := (Releases{}).Check(strings.NewReader(c.data), debian); err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v, want an error naming %q", name, err, c.why)
		}
	}
}

// A release is named by the leading numbers of a version as it writes them.
func TestLeading(t *testing.T) {
	for _, c := range []struct {
		version string
		n       int
		want    string
		ok      bool
	}{
		{"12.15", 1, "12", true}, {"22.04", 2, "22.04", true}, {"3.20.10", 2, "3.20", true}, {"15.1-RELEASE", 2, "15.1", true},
		{"44", 1, "44", true}, {"15", 2, "", false}, {"", 1, "", false}, {"rolling", 1, "", false}, {"15.x", 2, "", false}, {"15-1", 2, "", false},
	} {
		if got, ok := leading(c.version, c.n); got != c.want || ok != c.ok {
			t.Errorf("leading(%q, %d) = %q, %v; want %q, %v", c.version, c.n, got, ok, c.want, c.ok)
		}
	}
}

// A Windows host's product is told by its installation: one that states a
// client's is Windows though its platform's name holds the word, and one
// that states none is told by that name.
func TestWindowsProductIsToldByTheInstallation(t *testing.T) {
	const named = "Microsoft Windows Server 2025 Datacenter"
	for name, c := range map[string]struct{ installation, product string }{
		"a client's stated": {"Client", "windows"},
		"Server Core":       {"Server Core", "windows-server"},
		"none stated":       {"", "windows-server"},
	} {
		host := windowsHost(named, "10.0.26100.9974", c.installation, "ServerDatacenter")
		if got, want := (Releases{}).Origin(host).URL, "https://endoflife.date/api/v1/products/"+c.product+"/"; got != want {
			t.Errorf("%s: fetched from %q, want %q", name, got, want)
		}
	}
}
