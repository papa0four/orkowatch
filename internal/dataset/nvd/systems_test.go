// internal/dataset/nvd/systems_test.go

package nvd

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// windowsHost is a Windows host of version, which states release where it is
// not empty, on platform.
func windowsHost(platform, version, release string) *osfingerprint.OSInfo {
	host := &osfingerprint.OSInfo{OS: osfingerprint.OSWindows, Platform: platform, PlatformVersion: version, AdditionalInfo: map[string]string{}}
	if release != "" {
		host.AdditionalInfo["DisplayVersion"] = release
	}
	return host
}

var (
	windows11  = windowsHost("Microsoft Windows 11 Home", "10.0.26300.1", "26H2")
	windows10  = windowsHost("Microsoft Windows 10 Pro", "10.0.19045.1", "22H2")
	unstated10 = windowsHost("Microsoft Windows 10 Pro", "10.0.17763.1", "")
	server2022 = windowsHost("Microsoft Windows Server 2022 Standard", "10.0.20348.1", "21H2")
	server     = windowsHost("Microsoft Hyper-V Server", "10.0.17763.1", "")
	macOS15    = &osfingerprint.OSInfo{OS: osfingerprint.OSDarwin, PlatformVersion: "15.3.1"}
)

// A host stands to a system by what NVD names it: the family for every
// release, a product with its release beside it or in its name, and another
// vendor's or another kind of system for none. A release the host does not
// state is taken as the one named.
func TestHostStandsToASystem(t *testing.T) {
	ms := func(product, version string) namedSystem {
		return namedSystem{Vendor: "microsoft", Product: product, Version: version}
	}
	apple := func(product, version string) namedSystem {
		return namedSystem{Vendor: "apple", Product: product, Version: version}
	}
	for _, tt := range []struct {
		host *osfingerprint.OSInfo
		s    namedSystem
		want standing
	}{
		{windows11, ms("windows", ""), sameSystem},
		{windows11, ms("windows_nt", ""), sameSystem},
		{windows11, ms("windows", "xp"), otherRelease},
		{windows11, ms("windows_11", ""), sameSystem},
		{windows11, ms("windows_11_26h2", ""), sameSystem},
		{windows11, ms("windows_11", "26H2"), sameSystem},
		{windows11, ms("windows_11_24h2", ""), otherRelease},
		{windows11, ms("windows_10", ""), otherRelease},
		{windows11, ms("windows_10_22h2", ""), otherRelease},
		{windows11, ms("windows_server_2022", ""), otherRelease},
		{windows11, ms("windows_server", ""), otherRelease},
		{windows11, ms("windows_7", ""), otherRelease},
		{windows11, ms("azure_linux", ""), otherSystem},
		{windows11, namedSystem{Vendor: "linux", Product: "linux_kernel"}, otherSystem},
		{windows11, namedSystem{Vendor: "acme", Product: "windows"}, otherSystem},
		{windows11, apple("macos", ""), otherSystem},
		{windows10, ms("windows_10", ""), sameSystem},
		{windows10, ms("windows_10", "1607"), otherRelease},
		{windows10, ms("windows_10_22h2", ""), sameSystem},
		{windows10, ms("windows_11", ""), otherRelease},
		{unstated10, ms("windows_10", "1607"), sameSystem},
		{unstated10, ms("windows_10_1507", ""), sameSystem},
		{unstated10, ms("windows_11", ""), otherRelease},
		{unstated10, ms("windows_10x", ""), otherRelease},
		{server2022, ms("windows_server_2022", ""), sameSystem},
		{server2022, ms("windows_server_2022_23h2", ""), otherRelease},
		{server2022, ms("windows_server_2019", ""), otherRelease},
		{server2022, ms("windows_server", ""), sameSystem},
		{server2022, ms("windows_server", "1909"), otherRelease},
		{server2022, ms("windows_10", ""), otherRelease},
		{server, ms("windows_server_2012", "r2"), sameSystem},
		{server, namedSystem{Vendor: "linux", Product: "linux_kernel"}, otherSystem},
		{macOS15, apple("macos", ""), sameSystem},
		{macOS15, apple("mac_os_x", ""), sameSystem},
		{macOS15, apple("macos", "15.3.1"), sameSystem},
		{macOS15, apple("mac_os_x", "10.5.8"), otherRelease},
		{macOS15, apple("macos", "beta"), sameSystem},
		{macOS15, apple("iphone_os", ""), otherSystem},
		{macOS15, ms("windows", ""), otherSystem},
	} {
		if got := systemOf(tt.host).to(tt.s); got != tt.want {
			t.Errorf("%s %s to %+v: %d, want %d", tt.host.Platform, tt.host.PlatformVersion, tt.s, got, tt.want)
		}
	}
}

// cpe is a match of the CPE name of part, vendor, product, and version, with
// more members after it.
func cpe(vulnerable bool, name, more string) string {
	v := "false"
	if vulnerable {
		v = "true"
	}
	return `{"vulnerable":` + v + `,"criteria":"cpe:2.3:` + name + `:*:*:*:*:*:*:*"` + more + `}`
}

// node is a node of matches under operator.
func node(operator string, matches ...string) string {
	return `{"operator":"` + operator + `","negate":false,"cpeMatch":[` + strings.Join(matches, ",") + `]}`
}

// A configuration joins an application to the systems of its other nodes,
// each once, and to those a node of its own joins it to. One whose nodes are
// not joined, that joins it to software or hardware, or that is stated by
// what it is not joins it to none, and matches are kept as they are.
func TestApplicationsRunOn(t *testing.T) {
	app := node("OR", cpe(true, "a:acme:kite:*", `,"versionEndExcluding":"2.0"`))
	win := func(version string) string { return cpe(false, "o:microsoft:windows_10:"+version, "") }
	ten := func(version string) namedSystem {
		return namedSystem{Vendor: "microsoft", Product: "windows_10", Version: version}
	}
	for name, tt := range map[string]struct {
		configuration string
		want          [][]namedSystem
	}{
		"joined":                {`{"operator":"AND","nodes":[` + app + `,` + node("OR", win("1607"), win("1607"), win("-")) + `]}`, [][]namedSystem{{ten("1607"), ten("")}}},
		"systems first":         {`{"operator":"AND","nodes":[` + node("OR", win("1607")) + `,` + app + `]}`, [][]namedSystem{{ten("1607")}}},
		"a vulnerable system":   {`{"operator":"AND","nodes":[` + app + `,` + node("OR", cpe(true, "o:microsoft:windows_10:1607", "")) + `]}`, [][]namedSystem{{ten("1607")}}},
		"a range of a system":   {`{"operator":"AND","nodes":[` + app + `,` + node("OR", cpe(false, "o:apple:macos:*", `,"versionEndExcluding":"12.0"`)) + `]}`, [][]namedSystem{{{Vendor: "apple", Product: "macos"}}}},
		"two joined":            {`{"operator":"AND","nodes":[` + app + `,` + node("OR", win("1607")) + `,` + node("OR", win("1703")) + `]}`, [][]namedSystem{{ten("1607")}, {ten("1703")}}},
		"joined in one node":    {`{"nodes":[` + node("AND", cpe(true, "a:acme:kite:*", `,"versionEndExcluding":"2.0"`), win("1607")) + `]}`, [][]namedSystem{{ten("1607")}}},
		"alone":                 {`{"nodes":[` + app + `]}`, nil},
		"not joined":            {`{"nodes":[` + app + `,` + node("OR", win("1607")) + `]}`, nil},
		"beside a system":       {`{"nodes":[` + node("OR", cpe(true, "a:acme:kite:*", `,"versionEndExcluding":"2.0"`), win("1607")) + `]}`, nil},
		"with software":         {`{"operator":"AND","nodes":[` + app + `,` + node("OR", cpe(false, "a:acme:sled:1", "")) + `]}`, nil},
		"a system or hardware":  {`{"operator":"AND","nodes":[` + app + `,` + node("OR", win("1607"), cpe(false, "h:acme:box:1", "")) + `]}`, nil},
		"a system it is not on": {`{"operator":"AND","nodes":[` + app + `,` + strings.Replace(node("OR", win("1607")), `"negate":false`, `"negate":true`, 1) + `]}`, nil},
		"none of it":            {`{"operator":"AND","negate":true,"nodes":[` + app + `,` + node("OR", win("1607")) + `]}`, nil},
	} {
		var c Configuration
		if err := json.Unmarshal([]byte(tt.configuration), &c); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		apps, err := applicationsOf(CVE{Configurations: []Configuration{c}})
		want := []application{{Vendor: "acme", Product: "kite", RunsOn: tt.want, Versions: []span{{Before: "2.0"}}}}
		if err != nil || !reflect.DeepEqual(apps, want) {
			t.Errorf("%s: %+v, %v; want %+v", name, apps, err, want)
		}
	}
}

// An application two configurations join to different systems is kept once for
// each, and once where they join it to the same.
func TestApplicationsApartBySystem(t *testing.T) {
	configuration := func(below, system string) Configuration {
		var c Configuration
		text := `{"operator":"AND","nodes":[` + node("OR", cpe(true, "a:acme:kite:*", `,"versionEndExcluding":"`+below+`"`)) + `,` + node("OR", cpe(false, "o:microsoft:"+system+":-", "")) + `]}`
		if err := json.Unmarshal([]byte(text), &c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	apps, err := applicationsOf(CVE{Configurations: []Configuration{
		configuration("2.1", "windows_11_22h2"), configuration("2.0", "windows_11_21h2"), configuration("1.0", "windows_11_22h2")}})
	on := func(product string) [][]namedSystem {
		return [][]namedSystem{{{Vendor: "microsoft", Product: product}}}
	}
	want := []application{
		{Vendor: "acme", Product: "kite", RunsOn: on("windows_11_22h2"), Versions: []span{{Before: "2.1"}, {Before: "1.0"}}},
		{Vendor: "acme", Product: "kite", RunsOn: on("windows_11_21h2"), Versions: []span{{Before: "2.0"}}},
	}
	if err != nil || !reflect.DeepEqual(apps, want) {
		t.Errorf("%+v, %v; want %+v", apps, err, want)
	}
}

// An application named with other systems alone is in no record. One named
// with other releases of the host's system alone is in a record of its own,
// after those of the host's, which states those releases, where it is named
// with versions, and in none where it is not.
func TestRecordsByTheSystemsNamed(t *testing.T) {
	on := func(products ...string) [][]namedSystem {
		var systems []namedSystem
		for _, p := range products {
			vendor, product, _ := strings.Cut(p, ":")
			systems = append(systems, namedSystem{Vendor: vendor, Product: product})
		}
		return [][]namedSystem{systems}
	}
	below := func(version string) []span { return []span{{Before: version}} }
	k := kept{ID: "CVE-2020-0001", Applications: []application{
		{Vendor: "acme", Product: "kite", RunsOn: on("linux:linux_kernel", "microsoft:windows_10_22h2", "microsoft:windows_11_22h2"), Versions: below("2.1")},
		{Vendor: "acme", Product: "kite", RunsOn: on("microsoft:windows_11_21h2"), Versions: below("2.0")},
		{Vendor: "acme", Product: "kite", RunsOn: on("microsoft:windows_11_26h2"), Versions: below("1.0")},
		{Vendor: "acme", Product: "edge", RunsOn: on("microsoft:windows_10_1607"), Versions: []span{{Version: "-"}, {}}},
		{Vendor: "acme", Product: "toolkit", RunsOn: on("linux:linux_kernel"), Versions: append(below("3.0"), span{})},
		{Vendor: "acme", Product: "sled", RunsOn: append(on("microsoft:windows"), on("linux:linux_kernel")...), Versions: below("4.0")},
		{Vendor: "acme", Product: "glider", RunsOn: on("microsoft:windows"), Versions: []span{{}}},
	}}
	type given struct {
		product string
		claim   vulnrecord.Claim
		ranges  []string
		states  []vulnrecord.Text
	}
	all := func(host *osfingerprint.OSInfo) (out []given) {
		for _, r := range k.records(systemOf(host)) {
			for _, a := range r.Affected {
				out = append(out, given{a.Package, r.Claim, written(a.Ranges), r.Detail.Configurations})
			}
		}
		return out
	}
	states := func(releases string) []vulnrecord.Text {
		return []vulnrecord.Text{{By: "NVD", Address: Detail(k.ID), Text: "affected on " + releases + "; the release this host runs is not named"}}
	}
	for _, tt := range []struct {
		host *osfingerprint.OSInfo
		want []given
	}{
		{windows11, []given{
			{"kite", vulnrecord.Affects, []string{"from 0, before 1.0"}, nil},
			{"kite", vulnrecord.Affects, []string{"from 0, before 2.1", "from 0, before 2.0"}, states("windows 10 22h2, windows 11 22h2, windows 11 21h2")},
			{"glider", vulnrecord.NoVersion, []string{"from 0"}, nil},
		}},
		{windows10, []given{
			{"kite", vulnrecord.Affects, []string{"from 0, before 2.1"}, nil},
			{"kite", vulnrecord.Affects, []string{"from 0, before 2.0", "from 0, before 1.0"}, states("windows 11 21h2, windows 11 26h2")},
			{"glider", vulnrecord.NoVersion, []string{"from 0"}, nil},
		}},
		{macOS15, nil},
	} {
		if got := all(tt.host); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: records\n%+v\nwant\n%+v", tt.host.Platform, got, tt.want)
		}
	}
}
