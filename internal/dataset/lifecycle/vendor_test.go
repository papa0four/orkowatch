// internal/dataset/lifecycle/vendor_test.go

package lifecycle

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

// vendorPublished is the vendor's record in the file named name as it was
// published on 2026-12-02, kept whole in testdata.
func vendorPublished(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "vendor", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Each distribution that publishes its own record is fetched from that
// record's address, the host's release in it where each release has its
// own, under the record's own terms, and the published record passes the
// check with the host's release as the vendor names it and what the vendor
// says of it; a host whose release the record does not name says so and is
// refused nothing.
func TestAHostsReleaseIsNamedAsItsVendorNamesIt(t *testing.T) {
	const isc = "ISC"
	for _, c := range []struct {
		host                             *osfingerprint.OSInfo
		file, url, license, version, why string
	}{
		{linuxHost("debian", "12.15"), "debian.csv", "https://salsa.debian.org/debian/distro-info-data/-/raw/main/debian.csv", isc, "Debian 12", "Bookworm"},
		{linuxHost("ubuntu", "22.04"), "ubuntu.csv", "https://salsa.debian.org/debian/distro-info-data/-/raw/main/ubuntu.csv", isc, "Ubuntu 22.04 LTS", "Jammy Jellyfish"},
		{linuxHost("ubuntu", "25.10"), "ubuntu.csv", "https://salsa.debian.org/debian/distro-info-data/-/raw/main/ubuntu.csv", isc, "Ubuntu 25.10", "Questing Quokka"},
		{linuxHost("alpine", "3.20.10"), "alpine.json", "https://alpinelinux.org/releases.json",
			"No license stated by Alpine Linux with its list of releases", "Alpine v3.20", ""},
		{linuxHost("fedora", "44"), "fedora-44.json", "https://bodhi.fedoraproject.org/releases/F44",
			"No license stated by Fedora with Bodhi's record of a release", "Fedora 44", "current"},
		{linuxHost("fedora", "42"), "fedora-42.json", "https://bodhi.fedoraproject.org/releases/F42",
			"No license stated by Fedora with Bodhi's record of a release", "Fedora 42", "archived"},
		{linuxHost("redhat", "9.7"), "redhat.json", "https://access.redhat.com/product-life-cycles/api/v1/products?name=Red%20Hat%20Enterprise%20Linux",
			"No license stated by Red Hat with its product life cycle data", "Red Hat Enterprise Linux 9", "Full Support"},
		{linuxHost("debian", "99"), "debian.csv", "https://salsa.debian.org/debian/distro-info-data/-/raw/main/debian.csv", isc,
			"no release of this host", "names no release of this host: the data holds no release 99"},
		{linuxHost("debian", "forky/sid"), "debian.csv", "https://salsa.debian.org/debian/distro-info-data/-/raw/main/debian.csv", isc,
			"no release of this host", `names no release of this host: its version "forky/sid" does not name one`},
		{linuxHost("alpine", "3.99.0"), "alpine.json", "https://alpinelinux.org/releases.json",
			"No license stated by Alpine Linux with its list of releases", "no release of this host", "names no release of this host: the data holds no release 3.99"},
		{linuxHost("redhat", "7.9"), "redhat.json", "https://access.redhat.com/product-life-cycles/api/v1/products?name=Red%20Hat%20Enterprise%20Linux",
			"No license stated by Red Hat with its product life cycle data", "no release of this host", "names no release of this host: the data holds no release 7"},
	} {
		d := Vendor{}
		origin := d.Origin(c.host)
		if !d.AppliesTo(c.host) || origin.URL != c.url || origin.License != c.license || origin.Attribution == "" {
			t.Errorf("%s %s: applies %v, origin %+v", c.host.Platform, c.host.PlatformVersion, d.AppliesTo(c.host), origin)
		}
		if _, err := origin.Hosts(); err != nil {
			t.Errorf("%s: %v", c.host.Platform, err)
		}
		facts, err := d.Check(strings.NewReader(vendorPublished(t, c.file)), c.host)
		if err != nil {
			t.Errorf("%s %s: %v", c.host.Platform, c.host.PlatformVersion, err)
			continue
		}
		if facts.Version != c.version || facts.Note != c.why {
			t.Errorf("%s %s: version %q, note %q; want %q, %q", c.host.Platform, c.host.PlatformVersion, facts.Version, facts.Note, c.version, c.why)
		}
		made := time.UnixMilli(1796262309714)
		if redHat := c.host.Platform == "redhat"; redHat != facts.Date.Equal(made) || !redHat && !facts.Date.IsZero() {
			t.Errorf("%s: the data's date is %v", c.host.Platform, facts.Date)
		}
	}
}

// The dataset has no origin and does not apply where no vendor's record is
// read: a distribution that publishes none, a system that is no Linux, a
// Fedora whose version names no release to ask Bodhi for, and a host not
// identified.
func TestWhereNoVendorsRecordIsRead(t *testing.T) {
	for name, host := range map[string]*osfingerprint.OSInfo{
		"AlmaLinux":             linuxHost("almalinux", "9.9"),
		"openSUSE Leap":         linuxHost("opensuse-leap", "15.6"),
		"Oracle Linux":          linuxHost("oracle", "9.7"),
		"CentOS Stream":         linuxHost("centos-stream", "9"),
		"CentOS Linux":          linuxHost("centos", "7.9.2009"),
		"FreeBSD":               {OS: osfingerprint.OSFreeBSD, Platform: "freebsd", PlatformVersion: "15.1-RELEASE"},
		"Windows named debian":  {OS: osfingerprint.OSWindows, Platform: "debian", PlatformVersion: "12"},
		"Fedora of no number":   linuxHost("fedora", "rawhide"),
		"a host not identified": nil,
	} {
		d := Vendor{}
		if origin := d.Origin(host); d.AppliesTo(host) || origin.URL != "" || origin.License != "" || origin.Attribution != "" {
			t.Errorf("%s: applies %v, origin %+v", name, d.AppliesTo(host), origin)
		}
		if _, err := d.Check(strings.NewReader(vendorPublished(t, "debian.csv")), host); err == nil {
			t.Errorf("%s: a record passes the check", name)
		}
	}
}

// Data that is not the record of the host's distribution, or is the record
// of another release where each release has its own, is refused, with why.
func TestCheckRefusesWhatIsNotTheVendorsRecord(t *testing.T) {
	var (
		debian = linuxHost("debian", "12.15")
		ubuntu = linuxHost("ubuntu", "22.04")
		alpine = linuxHost("alpine", "3.20.10")
		fedora = linuxHost("fedora", "44")
		redHat = linuxHost("redhat", "9.7")

		debianList = vendorPublished(t, "debian.csv")
		ubuntuList = vendorPublished(t, "ubuntu.csv")
		alpineList = vendorPublished(t, "alpine.json")
		fedora44   = vendorPublished(t, "fedora-44.json")
		redHatList = vendorPublished(t, "redhat.json")
	)
	change := func(whole, old, new string) string {
		t.Helper()
		if !strings.Contains(whole, old) {
			t.Fatalf("the record does not hold %q", old)
		}
		return strings.Replace(whole, old, new, 1)
	}
	for name, c := range map[string]struct {
		host      *osfingerprint.OSInfo
		data, why string
	}{
		"Ubuntu's list on Debian":     {debian, ubuntuList, `its columns are "version,codename,series,created,release,eol,eol-server,eol-esm,eol-legacy"`},
		"Debian's list on Ubuntu":     {ubuntu, debianList, `and this host's list opens with "version,codename,series,created,release,eol,eol-server,eol-esm,eol-legacy"`},
		"a list of fewer columns":     {debian, change(debianList, ",eol-lts,eol-elts", ""), `its columns are "version,codename,series,created,release,eol"`},
		"an empty list":               {debian, "", "not a list of releases"},
		"a list of no releases":       {debian, "version,codename,series,created,release,eol,eol-lts,eol-elts\n", "it holds no releases"},
		"a list of sid alone":         {debian, "version,codename,series,created,release,eol,eol-lts,eol-elts\n,Sid,sid,1993-08-16\n", "it holds no releases"},
		"a row cut short":             {debian, change(debianList, "12,Bookworm,bookworm,2021-08-14,", "12,Bookworm\n"), "row 17 names no release"},
		"a row of no codename":        {debian, change(debianList, "12,Bookworm,", "12,,"), "row 17 names no release"},
		"a list's date no date":       {debian, change(debianList, "2026-07-11", "soon"), `release Bookworm gives "soon" as a date`},
		"a quote left open":           {debian, change(debianList, "12,Bookworm", `12,"Bookworm`), "not a list of releases"},
		"a page that is no list":      {debian, "<html>not found</html>", `its columns are "<html>not found</html>"`},
		"a list on Alpine":            {alpine, debianList, "not Alpine's list of releases"},
		"Alpine with text after":      {alpine, alpineList + "{}", "not Alpine's list of releases: text follows it"},
		"Alpine of edge alone":        {alpine, `{"release_branches":[{"rel_branch":"edge"}]}`, "it holds no releases"},
		"another JSON on Alpine":      {alpine, fedora44, "it holds no releases"},
		"an Alpine branch unnamed":    {alpine, change(alpineList, `"rel_branch":"v3.20"`, `"rel_branch":""`), "branch 6 has no name"},
		"an Alpine date no date":      {alpine, change(alpineList, `"eol_date":"2026-04-01"`, `"eol_date":"spring"`), `release v3.20 gives "spring" as a date`},
		"another release of Fedora":   {fedora, vendorPublished(t, "fedora-42.json"), "it is the record of Fedora 42, and this host's release is 44"},
		"a release of EPEL":           {fedora, change(fedora44, `"id_prefix": "FEDORA"`, `"id_prefix": "FEDORA-EPEL"`), "not Bodhi's record of a release of Fedora"},
		"Bodhi's answer of no such":   {fedora, `{"status": "error", "errors": [{"location": "body", "name": "name", "description": "No such release"}]}`, "not Bodhi's record of a release of Fedora"},
		"a Fedora of no state":        {fedora, change(fedora44, `"state": "current"`, `"state": ""`), "not Bodhi's record of a release of Fedora"},
		"a Fedora date no date":       {fedora, change(fedora44, `"eol": "2027-06-02"`, `"eol": "next June"`), `release 44 gives "next June" as a date`},
		"Fedora cut short":            {fedora, fedora44[:len(fedora44)/2], "not Bodhi's record of a release"},
		"another Red Hat product":     {redHat, change(redHatList, `"name":"Red Hat Enterprise Linux"`, `"name":"Red Hat Satellite"`), "not Red Hat's answer of the life cycle of Red Hat Enterprise Linux"},
		"Red Hat of no product":       {redHat, `{"data":[]}`, "not Red Hat's answer of the life cycle of Red Hat Enterprise Linux"},
		"Red Hat of no versions":      {redHat, `{"data":[{"name":"Red Hat Enterprise Linux","versions":[]}]}`, "it holds no releases"},
		"a Red Hat version unnamed":   {redHat, change(redHatList, `"versions":[{"name":"10"`, `"versions":[{"name":""`), "version 1 has no name"},
		"a Red Hat end no date":       {redHat, change(redHatList, `"end_date":"2030-05-31T00:00:00.000Z"`, `"end_date":"2030"`), `release 10 gives "2030" as a date`},
		"a Red Hat start no date":     {redHat, change(redHatList, `"start_date":"2030-06-01T00:00:00.000Z"`, `"start_date":"June"`), `release 10 gives "June" as a date`},
		"not JSON on Red Hat":         {redHat, "<html>not found</html>", "not Red Hat's answer of a product's life cycle"},
		"a list on Fedora":            {fedora, debianList, "not Bodhi's record of a release"},
		"Alpine's list on Red Hat":    {redHat, alpineList, "not Red Hat's answer of the life cycle of Red Hat Enterprise Linux"},
		"Red Hat's answer on Alpine":  {alpine, redHatList, "it holds no releases"},
		"Red Hat's answer on Fedora":  {fedora, redHatList, "not Bodhi's record of a release of Fedora"},
		"Red Hat's answer on Debian":  {debian, redHatList, "not a list of releases"},
		"Alpine's list on Ubuntu":     {ubuntu, alpineList, "not a list of releases"},
		"Fedora's record on Ubuntu":   {ubuntu, fedora44, "not a list of releases"},
		"Debian's list on Red Hat":    {redHat, debianList, "not Red Hat's answer of a product's life cycle"},
		"Ubuntu's list, a later date": {ubuntu, change(ubuntuList, "2037-04-30", "2037-04-31"), `release Jammy Jellyfish gives "2037-04-31" as a date`},
	} {
		if _, err := (Vendor{}).Check(strings.NewReader(c.data), c.host); err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v, want an error naming %q", name, err, c.why)
		}
	}
}

// A word Red Hat's answer gives where a phase has no date, as Ongoing, is
// no date and is not read as one, and a list that gains a column after
// those owatch knows is still that list.
func TestWhatARecordMayHoldBesideItsDates(t *testing.T) {
	redHatList := vendorPublished(t, "redhat.json")
	if !strings.Contains(redHatList, `"end_date":"Ongoing","start_date_format":"date","end_date_format":"string"`) {
		t.Fatal("the answer holds no phase that is ongoing")
	}
	if _, err := (Vendor{}).Check(strings.NewReader(redHatList), linuxHost("redhat", "9.7")); err != nil {
		t.Error(err)
	}
	wider := strings.Replace(vendorPublished(t, "debian.csv"), "eol-elts\n", "eol-elts,eol-later\n", 1)
	wider = strings.Replace(wider, "2033-06-30\n", "2033-06-30,2038-06-30\n", 1)
	facts, err := (Vendor{}).Check(strings.NewReader(wider), linuxHost("debian", "12.15"))
	if err != nil || facts.Version != "Debian 12" {
		t.Errorf("a list with a column more: version %q, %v", facts.Version, err)
	}
	if _, err := (Vendor{}).Check(strings.NewReader(strings.Replace(wider, "2038-06-30", "later", 1)), linuxHost("debian", "12.15")); err == nil {
		t.Error("a date in a column owatch does not know is not checked")
	}
}
