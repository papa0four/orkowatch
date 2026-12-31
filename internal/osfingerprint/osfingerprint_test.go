// internal/osfingerprint/osfingerprint_test.go

package osfingerprint

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/softwarelist"
)

// A host's target names it so that ParseTarget on another host reads back the
// operating system, platform, version, architecture, on Windows the
// installation type, and on Linux under WSL the kernel and the WSL it tells,
// exactly as the host reports them, in the shapes each system reports them
// in. A Linux host that is not under WSL names no kernel.
func TestTargetReadsBack(t *testing.T) {
	for want, host := range map[string]OSInfo{
		"linux/ubuntu/22.04":       {OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04"},
		"linux/ubuntu/22.04/arm64": {OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04", Architecture: "arm64"},
		"windows/Microsoft Windows 11 Home/10.0.26300.10075/amd64": {OS: "windows", Platform: "Microsoft Windows 11 Home", PlatformVersion: "10.0.26300.10075", Architecture: "amd64"},
		"windows/Microsoft Windows 11 Home/10.0.26300 Build 26300": {OS: "windows", Platform: "Microsoft Windows 11 Home", PlatformVersion: "10.0.26300 Build 26300"},
		"windows/Microsoft Windows Server 2025 Datacenter/10.0.26100.7462/amd64/Server Core": {OS: "windows", Platform: "Microsoft Windows Server 2025 Datacenter", PlatformVersion: "10.0.26100.7462", Architecture: "amd64",
			AdditionalInfo: map[string]string{InstallationType: "Server Core", "EditionID": "ServerDatacenter"}},
		"windows/Microsoft Windows 11 Home/10.0.26300.10075//Client": {OS: "windows", Platform: "Microsoft Windows 11 Home", PlatformVersion: "10.0.26300.10075",
			AdditionalInfo: map[string]string{InstallationType: "Client"}},
		"freebsd/freebsd/14.1-release/386": {OS: "freebsd", Platform: "freebsd", PlatformVersion: "14.1-release", Architecture: "386"},
		"darwin/darwin/14.5":               {OS: "darwin", Platform: "darwin", PlatformVersion: "14.5"},
		"linux/alpine":                     {OS: "linux", Platform: "alpine"},
		"linux":                            {OS: "linux"},
		"linux//6.1":                       {OS: "linux", PlatformVersion: "6.1"},
		"linux/ubuntu//amd64":              {OS: "linux", Platform: "ubuntu", Architecture: "amd64"},
		"linux/debian/12.15/amd64":         {OS: "linux", Platform: "debian", PlatformVersion: "12.15", Architecture: "amd64", KernelVersion: "6.1.0-57-amd64"},
		"linux/ubuntu/22.04/amd64/6.18.58.1-microsoft-standard-WSL2": {OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04", Architecture: "amd64",
			KernelVersion: "6.18.58.1-microsoft-standard-WSL2", WSL: &WSL{Kernel: WSLKernelMicrosoft, Upstream: "6.18.58", Release: "6.18.58.1"}},
		"linux/alpine/3.25.0//4.4.0-19041-Microsoft": {OS: "linux", Platform: "alpine", PlatformVersion: "3.25.0",
			KernelVersion: "4.4.0-19041-Microsoft", WSL: &WSL{Kernel: WSLKernelNone}},
		"linux/ubuntu/22.04/amd64/6.12.9-mykernel": {OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04", Architecture: "amd64",
			KernelVersion: "6.12.9-mykernel", WSL: &WSL{Kernel: WSLKernelCustom}},
		"linux/ubuntu/24.04/amd64//ubuntu:20.04,ubuntu:22.04": {OS: "linux", Platform: "ubuntu", PlatformVersion: "24.04", Architecture: "amd64",
			Snaps: &SnapReleases{Listed: []softwarelist.Release{{Distribution: "ubuntu", Release: "20.04"}, {Distribution: "ubuntu", Release: "22.04"}}}},
		"linux/fedora/44///ubuntu:22.04": {OS: "linux", Platform: "fedora", PlatformVersion: "44",
			Snaps: &SnapReleases{Listed: []softwarelist.Release{{Distribution: "ubuntu", Release: "22.04"}}}},
		"linux/ubuntu/22.04/amd64/6.18.58.1-microsoft-standard-WSL2/ubuntu:22.04": {OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04", Architecture: "amd64",
			KernelVersion: "6.18.58.1-microsoft-standard-WSL2", WSL: &WSL{Kernel: WSLKernelMicrosoft, Upstream: "6.18.58", Release: "6.18.58.1"},
			Snaps: &SnapReleases{Listed: []softwarelist.Release{{Distribution: "ubuntu", Release: "22.04"}}}},
	} {
		got := host.Target()
		if got != want {
			t.Errorf("Target of %+v = %q, want %q", host, got, want)
			continue
		}
		back, err := ParseTarget(got)
		if err != nil || back.OS != host.OS || back.Platform != host.Platform || back.PlatformVersion != host.PlatformVersion ||
			back.Architecture != host.Architecture || back.AdditionalInfo[InstallationType] != host.AdditionalInfo[InstallationType] ||
			len(back.AdditionalInfo) > 1 {
			t.Errorf("ParseTarget(%q) = %+v, %v, want %+v", got, back, err, host)
			continue
		}
		kernel := ""
		if host.WSL != nil {
			kernel = host.KernelVersion
		}
		if back.KernelVersion != kernel || !reflect.DeepEqual(back.WSL, host.WSL) {
			t.Errorf("ParseTarget(%q) reads the kernel %q under the WSL %+v, want %q under %+v", got, back.KernelVersion, back.WSL, kernel, host.WSL)
		}
		if !reflect.DeepEqual(back.Snaps, host.Snaps) {
			t.Errorf("ParseTarget(%q) reads the snaps' releases %+v, want %+v", got, back.Snaps, host.Snaps)
		}
	}
}

// A host whose snaps could not be read, and one that is not Linux, names no
// release of them in its target.
func TestTargetNamesNoReleaseNotRead(t *testing.T) {
	listed := []softwarelist.Release{{Distribution: "ubuntu", Release: "22.04"}}
	for want, host := range map[string]OSInfo{
		"linux/ubuntu/24.04/amd64":     {OS: "linux", Platform: "ubuntu", PlatformVersion: "24.04", Architecture: "amd64", Snaps: &SnapReleases{NotRead: "snap: exit status 1"}},
		"freebsd/freebsd/15.1-release": {OS: "freebsd", Platform: "freebsd", PlatformVersion: "15.1-release", Snaps: &SnapReleases{Listed: listed}},
	} {
		if got := host.Target(); got != want {
			t.Errorf("Target of %+v = %q, want %q", host, got, want)
		}
	}
}

// A host that cannot be named as a target has none, rather than one that
// reads back as another host.
func TestTargetRefusesWhatCannotReadBack(t *testing.T) {
	for _, host := range []OSInfo{
		{OS: "plan9", Platform: "plan9", PlatformVersion: "4"},
		{OS: "", Platform: "ubuntu"},
		{OS: "linux", Platform: "a/b", PlatformVersion: "1"},
		{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04/1"},
		{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04", Architecture: "sparc64"},
		{OS: "windows", Platform: "Microsoft Windows 11 Home", PlatformVersion: "10.0.26300.10075", Architecture: "amd64", AdditionalInfo: map[string]string{InstallationType: "Client/Server"}},
		{OS: "linux", Platform: "ubuntu", PlatformVersion: "24.04", Snaps: &SnapReleases{Listed: []softwarelist.Release{{Distribution: "ubuntu", Release: "22.04,1"}}}},
		{OS: "linux", Platform: "ubuntu", PlatformVersion: "24.04", Snaps: &SnapReleases{Listed: []softwarelist.Release{{Distribution: "ubuntu:pro", Release: "22.04"}}}},
		{OS: "linux", Platform: "ubuntu", PlatformVersion: "24.04", Snaps: &SnapReleases{Listed: []softwarelist.Release{{Distribution: "Ubuntu", Release: "22.04"}}}},
		{OS: "linux", Platform: "ubuntu", PlatformVersion: "24.04", Snaps: &SnapReleases{Listed: []softwarelist.Release{{Release: "22.04"}}}},
	} {
		if got := host.Target(); got != "" {
			t.Errorf("Target of %+v = %q, want none", host, got)
		}
	}
}

// The operating system and architecture are read in any case; the platform
// and version are kept as given; what names no host is refused, as a fifth
// part is on a system whose hosts state none.
func TestParseTarget(t *testing.T) {
	got, err := ParseTarget("Windows/Microsoft Windows 11 Home")
	if err != nil || got.OS != "windows" || got.Platform != "Microsoft Windows 11 Home" || got.PlatformVersion != "" || got.Architecture != "" {
		t.Errorf("ParseTarget gave %+v, %v", got, err)
	}
	got, err = ParseTarget("windows/Microsoft Windows 11 Home/10.0.26300.10075/AMD64")
	if err != nil || got.PlatformVersion != "10.0.26300.10075" || got.Architecture != "amd64" {
		t.Errorf("ParseTarget gave %+v, %v", got, err)
	}
	for _, value := range []string{"", "plan9", "/ubuntu", "linux/ubuntu/22.04/1", "linux/ubuntu/22.04/sparc", "linux/ubuntu/22.04/amd64/1/2", "freebsd/freebsd/14.1-release/amd64/Client", "darwin/darwin/14.5/arm64/24.1.0", "windows/Microsoft Windows 11 Home/10.0.26300.10075/amd64/Client/1",
		"freebsd/freebsd/15.1/amd64//ubuntu:22.04", "windows/Microsoft Windows 11 Home/10.0.26300.10075/amd64/Client/ubuntu:22.04", "linux/ubuntu/24.04/amd64//ubuntu",
		"linux/ubuntu/24.04/amd64//Ubuntu:22.04", "linux/ubuntu/24.04/amd64//ubuntu:22.04,", "linux/ubuntu/24.04/amd64//ubuntu:22.04:1", "linux/ubuntu/24.04/amd64//ubuntu:22.04/ubuntu:20.04"} {
		if got, err := ParseTarget(value); err == nil {
			t.Errorf("ParseTarget(%q) = %+v, want a refusal", value, got)
		}
	}
}

// The text and the projection carry the target, and leave it out when the
// host has none.
func TestTargetIsRendered(t *testing.T) {
	var b strings.Builder
	host := &OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04"}
	if err := WriteViewText(&b, host.View()); err != nil || !strings.Contains(b.String(), "\nTarget: linux/ubuntu/22.04\n") {
		t.Errorf("WriteText wrote %q, %v", b.String(), err)
	}
	b.Reset()
	if err := WriteViewText(&b, (&OSInfo{OS: "plan9"}).View()); err != nil || strings.Contains(b.String(), "Target") {
		t.Errorf("WriteText of a host with no target wrote %q, %v", b.String(), err)
	}
}

// A system view reads back as the identity it projects: a Linux host's kernel
// and platform, which differ from its operating system and version; a Windows
// host's build, which is its kernel too, and its installation type; and a
// macOS host's platform, which is its operating system.
func TestSystemViewReadsBack(t *testing.T) {
	for _, host := range []OSInfo{
		{OS: "linux", Platform: "debian", PlatformVersion: "12.15", KernelVersion: "6.1.0-57-amd64", Hostname: "h", Architecture: "amd64", AdditionalInfo: map[string]string{"DistroFamily": "debian"}},
		{OS: "windows", Platform: "Microsoft Windows 11 Home", PlatformVersion: "10.0.26300.10075", KernelVersion: "10.0.26300.10075", Architecture: "amd64", AdditionalInfo: map[string]string{InstallationType: "Client"}},
		{OS: "darwin", Platform: "darwin", PlatformVersion: "15.1", KernelVersion: "24.1.0", Architecture: "arm64", AdditionalInfo: map[string]string{}},
	} {
		got := host.View()
		back := got.Host()
		if back.OS != host.OS || back.Platform != host.Platform || back.PlatformVersion != host.PlatformVersion || back.KernelVersion != host.KernelVersion ||
			back.Hostname != host.Hostname || back.Architecture != host.Architecture || len(back.AdditionalInfo) != len(host.AdditionalInfo) {
			t.Errorf("%+v read back as %+v", host, *back)
		}
		for k, v := range host.AdditionalInfo {
			if back.AdditionalInfo[k] != v {
				t.Errorf("%s: %q read back as %q", k, v, back.AdditionalInfo[k])
			}
		}
	}
}

// kernelsHeld is a Debian host's kernel packages: the one that installs the
// kernel it runs, and one installed below it and one above.
func kernelsHeld() *Kernels {
	return &Kernels{Installed: []softwarelist.SoftwareEntry{
		{Name: "linux-image-6.1.0-56-amd64", Version: "6.1.190-1", Manager: "dpkg", Source: "linux", SourceVersion: "6.1.190-1", Kernel: "6.1.0-56-amd64"},
		{Name: "linux-image-6.1.0-57-amd64", Version: "6.1.192-3", Manager: "dpkg", Source: "linux", SourceVersion: "6.1.192-3", Kernel: "6.1.0-57-amd64"},
		{Name: "linux-image-6.1.0-58-amd64", Version: "6.1.193-1", Manager: "dpkg", Source: "linux", SourceVersion: "6.1.193-1", Kernel: "6.1.0-58-amd64"},
	}}
}

// A system's view counts the packages that install a kernel it does not run,
// and the structured reports carry the count where there is one.
func TestSystemCountsItsKernelsNotRunning(t *testing.T) {
	for name, c := range map[string]struct {
		kernels *Kernels
		want    int
	}{
		"not collected":                     {nil, 0},
		"not read":                          {&Kernels{NotRead: "dpkg-query: not found"}, 0},
		"none installs the running kernel":  {&Kernels{}, 0},
		"the running kernel and two others": {kernelsHeld(), 2},
	} {
		host := &OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12.15", KernelVersion: "6.1.0-57-amd64", Kernels: c.kernels}
		v := host.View()
		encoded, err := json.Marshal(v)
		stated := bytes.Contains(encoded, []byte(`"kernels_not_running":`+strconv.Itoa(c.want)))
		if err != nil || v.NotRunning != c.want || stated != (c.want > 0) {
			t.Errorf("%s: the view counts %d, want %d, and its JSON is %s, %v", name, v.NotRunning, c.want, encoded, err)
		}
	}
}

// A system states the package that installs the kernel it runs, how many
// install another, and each of those, or why it names none: the packages
// were not read, or none installs the running kernel, as in a container. One
// whose kernel packages were not collected states nothing of them. The count
// is stated as none where the packages were read and none installs another.
func TestSystemStatesItsKernelPackages(t *testing.T) {
	for name, c := range map[string]struct {
		kernels    *Kernels
		pkg        string
		notRunning []string
	}{
		"not collected":                    {nil, "", nil},
		"not read":                         {&Kernels{NotRead: "software enumeration failed: dpkg-query: not found"}, "not read: software enumeration failed: dpkg-query: not found", nil},
		"none installs the running kernel": {&Kernels{}, "none: no installed package installs the running kernel", nil},
		"the running kernel and two others": {kernelsHeld(), "linux-image-6.1.0-57-amd64 6.1.192-3",
			[]string{"linux-image-6.1.0-56-amd64 6.1.190-1 (6.1.0-56-amd64)", "linux-image-6.1.0-58-amd64 6.1.193-1 (6.1.0-58-amd64)"}},
	} {
		host := &OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12.15", KernelVersion: "6.1.0-57-amd64", Kernels: c.kernels}
		v := host.View()
		if got := v.KernelPackage(); got != c.pkg {
			t.Errorf("%s: the kernel package is %q, want %q", name, got, c.pkg)
		}
		if got := v.KernelsNotRunning(); !slices.Equal(got, c.notRunning) {
			t.Errorf("%s: the kernels not running are %q, want %q", name, got, c.notRunning)
		}

		want := "\nKernel: 6.1.0-57-amd64\n"
		if c.pkg != "" {
			want += "Kernel package: " + c.pkg + "\n"
		}
		if c.kernels != nil && c.kernels.NotRead == "" {
			want += "Kernels installed, not running: " + strconv.Itoa(len(c.notRunning)) + "\n"
		}
		var b strings.Builder
		if err := WriteViewText(&b, host.View()); err != nil || !strings.Contains(b.String(), want) {
			t.Errorf("%s: WriteText wrote %q, %v, want it to hold %q", name, b.String(), err, want)
		}
		if back := v.Host(); back.Kernels != c.kernels {
			t.Errorf("%s: the kernels read back as %+v", name, back.Kernels)
		}
	}
}

// The projection carries each kernel package whole, as the inventory states
// it, so a saved report holds what a match of its system reads, and carries
// nothing of them when they were not collected.
func TestSystemViewCarriesItsKernelPackages(t *testing.T) {
	host := &OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12.15", KernelVersion: "6.1.0-57-amd64", Kernels: kernelsHeld()}
	data, err := json.Marshal(host.View())
	if err != nil || !strings.Contains(string(data), `"kernels":{"installed":[{"name":"linux-image-6.1.0-56-amd64","version":"6.1.190-1","manager":"dpkg","source":"linux","source_version":"6.1.190-1","kernel":"6.1.0-56-amd64"},`) {
		t.Errorf("JSON %s, %v", data, err)
	}
	host.Kernels = nil
	if data, err := json.Marshal(host.View()); err != nil || strings.Contains(string(data), "kernels") {
		t.Errorf("JSON of a system whose kernel packages were not collected %s, %v", data, err)
	}
}

// A system states the package of the newest kernel installed above the one it
// runs, among those the records name as the running kernel's package is
// named, and nothing when none is above it, when the running kernel's package
// is not known, when its manager's versions have no known order, or when the
// kernel packages were not collected.
func TestSystemStatesTheKernelAwaitingARestart(t *testing.T) {
	image := func(manager, release, version, source string) softwarelist.SoftwareEntry {
		return softwarelist.SoftwareEntry{Name: "linux-image-" + release, Version: version, Manager: manager, Source: source, SourceVersion: version, Kernel: release}
	}
	running := image("dpkg", "6.1.0-57-amd64", "6.1.192-3", "linux")
	older := image("dpkg", "6.1.0-56-amd64", "6.1.190-1", "linux")
	newer := image("dpkg", "6.1.0-58-amd64", "6.1.193-1", "linux")
	newest := image("dpkg", "6.1.0-59-amd64", "6.1.195-1", "linux")
	backport := image("dpkg", "6.12.0-1-amd64", "6.12.5-1", "linux-6.12")
	for name, c := range map[string]struct {
		kernels *Kernels
		want    string
	}{
		"not collected":                 {nil, ""},
		"not read":                      {&Kernels{NotRead: "no package manager"}, ""},
		"the running kernel alone":      {&Kernels{Installed: []softwarelist.SoftwareEntry{running}}, ""},
		"only an older one":             {&Kernels{Installed: []softwarelist.SoftwareEntry{older, running}}, ""},
		"one above":                     {&Kernels{Installed: []softwarelist.SoftwareEntry{older, running, newer}}, "linux-image-6.1.0-58-amd64 6.1.193-1 (6.1.0-58-amd64)"},
		"the newest of two above":       {&Kernels{Installed: []softwarelist.SoftwareEntry{newest, running, newer}}, "linux-image-6.1.0-59-amd64 6.1.195-1 (6.1.0-59-amd64)"},
		"one of another source":         {&Kernels{Installed: []softwarelist.SoftwareEntry{running, backport}}, ""},
		"the running package not known": {&Kernels{Installed: []softwarelist.SoftwareEntry{older, newer}}, ""},
		"a manager with no known order": {&Kernels{Installed: []softwarelist.SoftwareEntry{image("pacman", "6.1.0-57-amd64", "6.1.192-3", "linux"), image("pacman", "6.1.0-58-amd64", "6.1.193-1", "linux")}}, ""},
		"one of another manager":        {&Kernels{Installed: []softwarelist.SoftwareEntry{running, {Name: "linux", Version: "6.1.193-1", Manager: "rpm", Kernel: "6.1.0-58-amd64"}}}, ""},
	} {
		host := &OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12.15", KernelVersion: "6.1.0-57-amd64", Kernels: c.kernels}
		if got := host.View().KernelAwaitingRestart(); got != c.want {
			t.Errorf("%s: the kernel awaiting a restart is %q, want %q", name, got, c.want)
		}
		var b strings.Builder
		line := "\nKernel awaiting a restart: " + c.want + "\nArchitecture: "
		if err := WriteViewText(&b, host.View()); err != nil || strings.Contains(b.String(), line) != (c.want != "") || strings.Contains(b.String(), "awaiting") != (c.want != "") {
			t.Errorf("%s: WriteText wrote %q, %v", name, b.String(), err)
		}
	}
}

// What is stated of the support of a release closes the system's text, a
// line the release and a line each phase, and a report read by a program
// carries it under support; why nothing is stated is one line; and a system
// whose support was not asked says nothing of it.
func TestSystemStatesTheSupportOfItsRelease(t *testing.T) {
	host := &OSInfo{OS: OSLinux, Platform: "ubuntu", PlatformVersion: "20.04", Hostname: "h", Architecture: "amd64",
		AdditionalInfo: map[string]string{"DistroFamily": "debian"}}
	text := func() string {
		var b strings.Builder
		if err := WriteViewText(&b, host.View()); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	if got := text(); strings.Contains(got, "Release") || !strings.HasSuffix(got, "DistroFamily: debian\n") {
		t.Errorf("with its support not asked the system reads:\n%s", got)
	}

	host.Support = &Support{Release: "Fedora Linux 42 (Adams)", State: "archived in Fedora's Bodhi", VendorPage: "https://vendor.example", Datasets: []string{"lifecycle, 1.2.1"},
		Phases: []Phase{
			{Name: "Security Support", Of: PhaseSecurity, Ends: "2026-05-27", Ended: true, Source: "Fedora's Bodhi", By: "Fedora", EndOfLifeDate: "2026-05-28"},
			{Name: "Later", Ends: "2030-01-01", Source: "endoflife.date", Estimate: true},
		}}
	want := "DistroFamily: debian\n" +
		"Release: Fedora Linux 42 (Adams), archived in Fedora's Bodhi\n" +
		"Security Support: ended 2026-05-27 (from Fedora; estimate was 2026-05-28)\n" +
		"Later: ends 2030-01-01 (estimate)\n" +
		"Vendor's lifecycle page: https://vendor.example\n"
	if got := text(); !strings.HasSuffix(got, want) {
		t.Errorf("the system reads:\n%s\nand should close with:\n%s", got, want)
	}
	encoded, err := json.Marshal(host.View())
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{
		`"support":{"release":"Fedora Linux 42 (Adams)","state":"archived in Fedora's Bodhi","vendor_page":"https://vendor.example","phases":[`,
		`{"name":"Security Support","of":"security","ends":"2026-05-27","ended":true,"source":"Fedora's Bodhi","estimate":false,"by":"Fedora","endoflife_date":"2026-05-28"}`,
		`{"name":"Later","ends":"2030-01-01","ended":false,"source":"endoflife.date","estimate":true}`,
		`"datasets":["lifecycle, 1.2.1"]`,
	} {
		if !strings.Contains(string(encoded), part) {
			t.Errorf("the system as JSON lacks %s:\n%s", part, encoded)
		}
	}

	host.Support.Phases[1].Estimate, host.Support.Phases[1].By = false, "Fedora"
	if got := text(); strings.Contains(got, "Vendor's lifecycle page") {
		t.Errorf("with no date an estimate the vendor's page is still stated:\n%s", got)
	}

	host.Support = &Support{NotStated: "lifecycle is not held"}
	if got := text(); !strings.HasSuffix(got, "DistroFamily: debian\nRelease support: not stated: lifecycle is not held\n") {
		t.Errorf("with nothing stated the system reads:\n%s", got)
	}
	if encoded, err := json.Marshal(host.View()); err != nil || !strings.Contains(string(encoded), `"support":{"not_stated":"lifecycle is not held"}`) {
		t.Errorf("with nothing stated the system as JSON is %s, %v", encoded, err)
	}
}

// The end of a product's life is the date its file states for the product
// itself, as a SUSE host's does, and not the one its codestream states; a
// file that states none, as openSUSE Tumbleweed's, one whose date is no
// date, and one that is no product's file give nothing.
func TestProductEnd(t *testing.T) {
	const leap = `<?xml version="1.0" encoding="UTF-8"?>
<product schemeversion="0">
  <vendor>openSUSE</vendor>
  <name>Leap</name>
  <version>16.0</version>
  <endoflife>2027-11-30</endoflife>
  <codestream>
    <name>Leap 16</name>
    <endoflife>2031-11-30</endoflife>
  </codestream>
  <runtimeconfig/>
</product>
`
	for name, c := range map[string]struct{ file, want string }{
		"a product that states its end": {leap, "2027-11-30"},
		"its codestream's alone":        {strings.Replace(leap, "  <endoflife>2027-11-30</endoflife>\n", "", 1), ""},
		"an end left empty":             {strings.Replace(leap, "2027-11-30", "", 1), ""},
		"an end that is no date":        {strings.Replace(leap, "2027-11-30", "2027-13-45", 1), ""},
		"an end with space about it":    {strings.Replace(leap, "2027-11-30", " 2027-11-30\n  ", 1), "2027-11-30"},
		"a file cut short":              {leap[:len(leap)/2], ""},
		"no product's file":             {"NAME=\"openSUSE Leap\"\n", ""},
	} {
		if c.file == leap && name != "a product that states its end" {
			t.Fatalf("%s: the test's change did not change the file", name)
		}
		if got := productEnd(strings.NewReader(c.file)); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// The repositories APT installs from close the system's own lines before its
// release, one a line, and are carried as package_repositories and read back
// from a saved report; a host whose APT could not be asked says why, one
// with none says so, and a host APT does not manage states nothing.
func TestSystemStatesItsPackageRepositories(t *testing.T) {
	listed := []softwarelist.Repository{
		{URI: "http://deb.debian.org/debian", Suite: "bullseye", Components: []string{"main"}},
		{URI: "https://deb.freexian.com/extended-lts", Suite: "bullseye", Components: []string{"contrib", "main", "non-free"}},
	}
	host := &OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "11.11", KernelVersion: "5.10.0-35-amd64", Hostname: "host", Architecture: "amd64",
		Repositories: &Repositories{Listed: listed}}
	var b strings.Builder
	if err := WriteViewText(&b, host.View()); err != nil {
		t.Fatal(err)
	}
	want := "Package repository: http://deb.debian.org/debian bullseye main\n" +
		"Package repository: https://deb.freexian.com/extended-lts bullseye contrib main non-free\n"
	if !strings.Contains(b.String(), want) {
		t.Errorf("the text holds no\n%s\nin\n%s", want, b.String())
	}
	encoded, err := json.Marshal(host.View())
	if err != nil || !strings.Contains(string(encoded), `"package_repositories":{"listed":[{"uri":"http://deb.debian.org/debian","suite":"bullseye","components":["main"]}`) {
		t.Errorf("JSON %s, %v", encoded, err)
	}
	var saved SystemView
	if err := json.Unmarshal(encoded, &saved); err != nil || !reflect.DeepEqual(saved.Host().Repositories, host.Repositories) {
		t.Errorf("read back %+v, %v", saved.Host().Repositories, err)
	}

	for name, tt := range map[string]struct {
		repos *Repositories
		want  []Line
	}{
		"not read": {&Repositories{NotRead: "apt-get: exit status 100"}, []Line{{"Package repositories", "not read: apt-get: exit status 100"}}},
		"none":     {&Repositories{}, []Line{{"Package repositories", "none whose data APT holds; apt-get update fetches it"}}},
		"no APT":   {nil, nil},
	} {
		if got := tt.repos.Lines("Package repository", "Package repositories"); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: lines %+v, want %+v", name, got, tt.want)
		}
	}
}

// The releases a host's snaps list packages of follow its repositories, one
// a line, and are carried as snap_package_releases and read back from a
// saved report; a host whose snaps could not be read says why, and one whose
// snaps name no release states nothing.
func TestSystemStatesItsSnapReleases(t *testing.T) {
	listed := []softwarelist.Release{{Distribution: "ubuntu", Release: "20.04"}, {Distribution: "ubuntu", Release: "22.04"}}
	host := &OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "24.04", KernelVersion: "6.8.0-90-generic", Hostname: "host", Architecture: "amd64",
		Repositories: &Repositories{}, Snaps: &SnapReleases{Listed: listed}}
	var b strings.Builder
	if err := WriteViewText(&b, host.View()); err != nil {
		t.Fatal(err)
	}
	want := "Package repositories: none whose data APT holds; apt-get update fetches it\nSnap packages of: ubuntu 20.04\nSnap packages of: ubuntu 22.04\n"
	if !strings.Contains(b.String(), want) {
		t.Errorf("the text holds no\n%s\nin\n%s", want, b.String())
	}
	encoded, err := json.Marshal(host.View())
	if err != nil || !strings.Contains(string(encoded), `"snap_package_releases":{"listed":[{"distribution":"ubuntu","release":"20.04"},{"distribution":"ubuntu","release":"22.04"}]}`) {
		t.Errorf("JSON %s, %v", encoded, err)
	}
	var saved SystemView
	if err := json.Unmarshal(encoded, &saved); err != nil || !reflect.DeepEqual(saved.Host().Snaps, host.Snaps) {
		t.Errorf("read back %+v, %v", saved.Host().Snaps, err)
	}
	if got, want := (&SnapReleases{NotRead: "snap: exit status 1"}).Lines("Snap packages of"), []Line{{"Snap packages of", "not read: snap: exit status 1"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("not read: lines %+v, want %+v", got, want)
	}
	if got := (*SnapReleases)(nil).Lines("Snap packages of"); got != nil {
		t.Errorf("no release: lines %+v", got)
	}
}

// What the snaps' answer gives is held as the releases they list packages
// of: why where they could not be read, without failing, and none where
// snapd is absent or no snap names a release.
func TestSnapReleasesOf(t *testing.T) {
	listed := []softwarelist.Release{{Distribution: "ubuntu", Release: "22.04"}}
	answer := func(releases []softwarelist.Release, present bool, err error) func(context.Context) ([]softwarelist.Release, bool, error) {
		return func(context.Context) ([]softwarelist.Release, bool, error) { return releases, present, err }
	}
	if got := SnapReleasesOf(context.Background(), answer(listed, true, nil)); got == nil || !reflect.DeepEqual(got.Listed, listed) || got.NotRead != "" {
		t.Errorf("listed gave %+v", got)
	}
	if got := SnapReleasesOf(context.Background(), answer(nil, true, errors.New("snap: exit status 1"))); got == nil || got.NotRead != "snap: exit status 1" || got.Listed != nil {
		t.Errorf("a failed answer gave %+v", got)
	}
	for name, ask := range map[string]func(context.Context) ([]softwarelist.Release, bool, error){"no snapd": answer(nil, false, nil), "no release": answer(nil, true, nil)} {
		if got := SnapReleasesOf(context.Background(), ask); got != nil {
			t.Errorf("%s gave %+v", name, got)
		}
	}
}

// What APT's answer gives is held as the host's repositories: why where it
// could not be asked, without failing, and none where APT is absent.
func TestRepositoriesOf(t *testing.T) {
	listed := []softwarelist.Repository{{URI: "http://deb.debian.org/debian", Suite: "bullseye", Components: []string{"main"}}}
	answer := func(repos []softwarelist.Repository, present bool, err error) func(context.Context) ([]softwarelist.Repository, bool, error) {
		return func(context.Context) ([]softwarelist.Repository, bool, error) { return repos, present, err }
	}
	if got := RepositoriesOf(context.Background(), answer(listed, true, nil)); got == nil || !reflect.DeepEqual(got.Listed, listed) || got.NotRead != "" {
		t.Errorf("listed gave %+v", got)
	}
	if got := RepositoriesOf(context.Background(), answer(nil, true, errors.New("apt-get: exit status 100"))); got == nil || got.NotRead != "apt-get: exit status 100" {
		t.Errorf("a failed answer gave %+v", got)
	}
	if got := RepositoriesOf(context.Background(), answer(nil, false, nil)); got != nil {
		t.Errorf("no APT gave %+v", got)
	}
}

// The years of the Windows 10 ESU program are those Microsoft states: each
// year's activation ID, as its page on enabling ESU gives them, and the day
// each ends, as its lifecycle FAQ's table does.
func TestESUYearsAreMicrosofts(t *testing.T) {
	want := []ESUYear{
		{Year: 1, ActivationID: "f520e45e-7413-4a34-a497-d2765967d094", Ends: "2026-10-13"},
		{Year: 2, ActivationID: "1043add5-23b1-4afb-9a0f-64343c8f3f8d", Ends: "2027-10-12"},
		{Year: 3, ActivationID: "83d49986-add3-41d7-ba33-87c7bfb5c0fb", Ends: "2028-10-10"},
	}
	if !slices.Equal(ESUYears, want) {
		t.Errorf("the program's years are %+v", ESUYears)
	}
}

// A year is licensed where the host holds its license's product and Windows
// states it licensed, and not where it holds none or another status; a
// failed read is held as why, without failing the fingerprint.
func TestESULicenseOf(t *testing.T) {
	status := map[string]struct {
		status uint32
		held   bool
	}{
		ESUYears[0].ActivationID: {licensedStatus, true},
		ESUYears[1].ActivationID: {0, true},
	}
	got := ESULicenseOf(func(id string) (uint32, bool, error) {
		s := status[id]
		return s.status, s.held, nil
	})
	if got == nil || !slices.Equal(got.Licensed, []int{1}) || got.NotRead != "" {
		t.Errorf("one year licensed, one held unlicensed, one absent gave %+v", got)
	}
	failed := ESULicenseOf(func(string) (uint32, bool, error) { return 0, false, errors.New("WMI refused") })
	if failed == nil || failed.NotRead != "WMI refused" || failed.Licensed != nil {
		t.Errorf("a failed read gave %+v", failed)
	}
}

// The ESU license is stated on one line before the release, as the years
// licensed, that none is, or why it could not be read, carried as
// esu_license and read back from a saved report; a host the program does
// not cover states nothing.
func TestSystemStatesItsESULicense(t *testing.T) {
	for _, tt := range []struct {
		license *ESULicense
		want    string
	}{
		{&ESULicense{Licensed: []int{2}}, "Extended Security Updates: licensed for year 2\n"},
		{&ESULicense{Licensed: []int{1, 2}}, "Extended Security Updates: licensed for years 1 and 2\n"},
		{&ESULicense{Licensed: []int{1, 2, 3}}, "Extended Security Updates: licensed for years 1, 2, and 3\n"},
		{&ESULicense{}, "Extended Security Updates: none licensed\n"},
		{&ESULicense{NotRead: "WMI refused"}, "Extended Security Updates: not read: WMI refused\n"},
		{nil, ""},
	} {
		host := &OSInfo{OS: "windows", Platform: "Microsoft Windows 10 Pro", PlatformVersion: "10.0.19045.6456", Hostname: "h", Architecture: "amd64",
			AdditionalInfo: map[string]string{"DisplayVersion": "22H2"}, ESU: tt.license,
			Support: &Support{Release: "Windows 10 22H2"}}
		var b strings.Builder
		if err := WriteViewText(&b, host.View()); err != nil {
			t.Fatal(err)
		}
		got := b.String()
		if tt.want == "" && strings.Contains(got, "Extended Security Updates") || tt.want != "" && !strings.Contains(got, tt.want+"Release: ") {
			t.Errorf("%+v: the system reads\n%s", tt.license, got)
		}
	}
	host := &OSInfo{OS: "windows", PlatformVersion: "10.0.19045.6456", ESU: &ESULicense{Licensed: []int{2}}}
	encoded, err := json.Marshal(host.View())
	if err != nil || !strings.Contains(string(encoded), `"esu_license":{"licensed":[2]}`) {
		t.Errorf("JSON %s, %v", encoded, err)
	}
	var saved SystemView
	if err := json.Unmarshal(encoded, &saved); err != nil || !reflect.DeepEqual(saved.Host().ESU, host.ESU) {
		t.Errorf("read back %+v, %v", saved.Host().ESU, err)
	}
}

// fixedRun is a run of FreeBSDBaseOf's commands that prints, for each command
// line, what printed holds, and fails one that failed names; it notes each
// command line it was asked to run.
func fixedRun(printed map[string]string, failed string, asked *[]string) func(context.Context, string, ...string) (string, error) {
	return func(_ context.Context, name string, args ...string) (string, error) {
		line := strings.Join(append([]string{name}, args...), " ")
		*asked = append(*asked, line)
		if line == failed {
			return "", errors.New("exit status 1")
		}
		return printed[line], nil
	}
}

// The base system is read as freebsd-version states it, as the host gave it
// on FreeBSD 15.1 unpatched and patched before a reboot; a jail's installed
// kernel is not asked, since a jail sees none; and a command that fails, a
// jail state that is neither 0 nor 1, and a version printed as nothing are
// each why nothing was read.
func TestFreeBSDBaseOf(t *testing.T) {
	const (
		jailed    = "/sbin/sysctl -n security.jail.jailed"
		userland  = "/bin/freebsd-version -u"
		running   = "/bin/freebsd-version -r"
		installed = "/bin/freebsd-version -k"
	)
	versions := func(jail, u, r, k string) map[string]string {
		return map[string]string{jailed: jail + "\n", userland: u + "\n", running: r + "\n", installed: k + "\n"}
	}
	for name, tt := range map[string]struct {
		printed map[string]string
		failed  string
		want    FreeBSDBase
		asked   int
	}{
		"unpatched": {versions("0", "15.1-RELEASE", "15.1-RELEASE", "15.1-RELEASE"), "",
			FreeBSDBase{Userland: "15.1-RELEASE", KernelRunning: "15.1-RELEASE", KernelInstalled: "15.1-RELEASE"}, 4},
		"patched, not rebooted": {versions("0", "15.1-RELEASE-p8", "15.1-RELEASE", "15.1-RELEASE-p8"), "",
			FreeBSDBase{Userland: "15.1-RELEASE-p8", KernelRunning: "15.1-RELEASE", KernelInstalled: "15.1-RELEASE-p8"}, 4},
		"a jail": {versions("1", "14.5-RELEASE-p5", "15.1-RELEASE-p8", ""), "",
			FreeBSDBase{Userland: "14.5-RELEASE-p5", KernelRunning: "15.1-RELEASE-p8", Jailed: true}, 3},
		"sysctl failing": {versions("0", "15.1-RELEASE", "15.1-RELEASE", "15.1-RELEASE"), jailed,
			FreeBSDBase{NotRead: "sysctl security.jail.jailed: exit status 1"}, 1},
		"the installed kernel failing": {versions("0", "15.1-RELEASE", "15.1-RELEASE", "15.1-RELEASE"), installed,
			FreeBSDBase{NotRead: "freebsd-version -k: exit status 1"}, 4},
		"sysctl printing nothing": {versions("", "15.1-RELEASE", "15.1-RELEASE", "15.1-RELEASE"), "",
			FreeBSDBase{NotRead: `sysctl security.jail.jailed printed "", which is neither 0 nor 1`}, 1},
		"sysctl printing another state": {versions("2", "15.1-RELEASE", "15.1-RELEASE", "15.1-RELEASE"), "",
			FreeBSDBase{NotRead: `sysctl security.jail.jailed printed "2", which is neither 0 nor 1`}, 1},
		"the installed kernel printing nothing": {versions("0", "15.1-RELEASE", "15.1-RELEASE", ""), "",
			FreeBSDBase{NotRead: "freebsd-version -k printed nothing"}, 4},
		"the userland printing nothing": {versions("0", " ", "15.1-RELEASE", "15.1-RELEASE"), "",
			FreeBSDBase{NotRead: "freebsd-version -u printed nothing"}, 2},
	} {
		var asked []string
		got := FreeBSDBaseOf(context.Background(), fixedRun(tt.printed, tt.failed, &asked))
		if got == nil || !reflect.DeepEqual(*got, tt.want) || len(asked) != tt.asked {
			t.Errorf("%s: read %+v asking %q, want %+v", name, got, asked, tt.want)
		}
	}
}

// The release and build of macOS are read as sw_vers states each, by its
// fixed path and flag, each one value on a line; a run that
// fails, and one that prints nothing or more than one value, is an error
// naming the command and why, and asks nothing after it.
func TestMacOSRelease(t *testing.T) {
	const (
		release = "/usr/bin/sw_vers -productVersion"
		build   = "/usr/bin/sw_vers -buildVersion"
	)
	for name, tt := range map[string]struct {
		printed map[string]string
		failed  string
		want    string
		asked   []string
	}{
		"a release":            {map[string]string{release: "26.1\n", build: "25B78\n"}, "", "", []string{release, build}},
		"the release failing":  {map[string]string{build: "25B78\n"}, release, "osfingerprint: /usr/bin/sw_vers -productVersion: exit status 1", []string{release}},
		"the build failing":    {map[string]string{release: "26.1\n"}, build, "osfingerprint: /usr/bin/sw_vers -buildVersion: exit status 1", []string{release, build}},
		"no release":           {map[string]string{release: "\n", build: "25B78\n"}, "", "osfingerprint: /usr/bin/sw_vers -productVersion printed nothing", []string{release}},
		"no build":             {map[string]string{release: "26.1\n"}, "", "osfingerprint: /usr/bin/sw_vers -buildVersion printed nothing", []string{release, build}},
		"more than a release":  {map[string]string{release: "26.1\n26.2\n", build: "25B78\n"}, "", `osfingerprint: /usr/bin/sw_vers -productVersion printed "26.1\n26.2", which is not one value`, []string{release}},
		"a build and a remark": {map[string]string{release: "26.1\n", build: "25B78 beta\n"}, "", `osfingerprint: /usr/bin/sw_vers -buildVersion printed "25B78 beta", which is not one value`, []string{release, build}},
	} {
		var asked []string
		gotRelease, gotBuild, err := macOSRelease(context.Background(), fixedRun(tt.printed, tt.failed, &asked))
		switch {
		case tt.want == "" && (err != nil || gotRelease != "26.1" || gotBuild != "25B78"):
			t.Errorf("%s: read %q and %q, %v", name, gotRelease, gotBuild, err)
		case tt.want != "" && (err == nil || err.Error() != tt.want || gotRelease != "" || gotBuild != ""):
			t.Errorf("%s: read %q and %q, %v, want %q", name, gotRelease, gotBuild, err, tt.want)
		}
		if !slices.Equal(asked, tt.asked) {
			t.Errorf("%s: asked %q, want %q", name, asked, tt.asked)
		}
	}
}

// A line is written so it cannot act on the terminal: a reason a command
// gave holding an escape is written quoted, as is a label holding one, which
// a saved report's additional facts and a dataset's support phases name, and
// a plain label and value as they are.
func TestTextLinesCannotActOnTheTerminal(t *testing.T) {
	for _, tt := range []struct{ label, value, want string }{
		{"Userland", "15.1-RELEASE", "Userland: 15.1-RELEASE\n"},
		{"Userland", "exit status 1: \x1b[2Jcleared", "Userland: \"exit status 1: \\x1b[2Jcleared\"\n"},
		{"Phase\x1b[2J", "ends 2030", "\"Phase\\x1b[2J\": ends 2030\n"},
	} {
		var got strings.Builder
		err := WriteViewText(&got, SystemView{OS: "linux", AdditionalInfo: map[string]string{tt.label: tt.value}})
		if err != nil || !strings.Contains(got.String(), "\n"+tt.want) {
			t.Errorf("wrote %q, %v, want a line %q", got.String(), err, tt.want)
		}
	}
	saved := SystemView{OS: "linux", AdditionalInfo: map[string]string{"build\x1b[2J": "1"},
		Support: &Support{Release: "9", Phases: []Phase{{Name: "security\nforged: line", By: "the vendor", EndOfLifeDate: "2030-01-01"}}}}
	var text strings.Builder
	if err := WriteViewText(&text, saved); err != nil || strings.Contains(text.String(), "\x1b") || strings.Contains(text.String(), "\nforged: line") {
		t.Errorf("a saved report's labels reached the text: %q, %v", text.String(), err)
	}
}

// The base system is stated on three lines after the host's other facts, the
// installed kernel as not seen in a jail, or one line saying why it was not
// read, carried as freebsd_base and read back from a saved report; a host
// with none states, encodes, and reads back what it did before.
func TestSystemStatesItsFreeBSDBase(t *testing.T) {
	patched := &FreeBSDBase{Userland: "15.1-RELEASE-p8", KernelRunning: "15.1-RELEASE", KernelInstalled: "15.1-RELEASE-p8"}
	for _, tt := range []struct {
		base *FreeBSDBase
		want string
	}{
		{patched, "Userland: 15.1-RELEASE-p8\nKernel running: 15.1-RELEASE\nKernel installed: 15.1-RELEASE-p8\nRelease: "},
		{&FreeBSDBase{Userland: "14.5-RELEASE-p5", KernelRunning: "15.1-RELEASE-p8", Jailed: true},
			"Userland: 14.5-RELEASE-p5\nKernel running: 15.1-RELEASE-p8\nKernel installed: not seen in a jail\nRelease: "},
		{&FreeBSDBase{NotRead: "freebsd-version -k: exit status 1"}, "FreeBSD base system: not read: freebsd-version -k: exit status 1\nRelease: "},
	} {
		host := &OSInfo{OS: "freebsd", Platform: "freebsd", PlatformVersion: "15.1-release", Hostname: "h", Architecture: "amd64",
			FreeBSD: tt.base, Support: &Support{Release: "FreeBSD 15.1"}}
		var b strings.Builder
		if err := WriteViewText(&b, host.View()); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), tt.want) {
			t.Errorf("%+v: the system reads\n%s", tt.base, b.String())
		}
	}
	host := &OSInfo{OS: "freebsd", Platform: "freebsd", PlatformVersion: "15.1-release", FreeBSD: patched}
	encoded, err := json.Marshal(host.View())
	if err != nil || !strings.Contains(string(encoded), `"freebsd_base":{"userland":"15.1-RELEASE-p8","kernel_running":"15.1-RELEASE","kernel_installed":"15.1-RELEASE-p8"}`) {
		t.Errorf("JSON %s, %v", encoded, err)
	}
	var saved SystemView
	if err := json.Unmarshal(encoded, &saved); err != nil || !reflect.DeepEqual(saved.Host().FreeBSD, host.FreeBSD) {
		t.Errorf("read back %+v, %v", saved.Host().FreeBSD, err)
	}

	without := &OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12", KernelVersion: "6.1.0-57-amd64", Hostname: "h", Architecture: "amd64",
		Support: &Support{Release: "Debian 12 (Bookworm)"}}
	var text strings.Builder
	if err := WriteViewText(&text, without.View()); err != nil {
		t.Fatal(err)
	}
	encoded, err = json.Marshal(without.View())
	if err != nil {
		t.Fatal(err)
	}
	const before = "OS: linux\nHostname: h\nPlatform: debian\nVersion: 12\nKernel: 6.1.0-57-amd64\nArchitecture: amd64\nTarget: linux/debian/12/amd64\nRelease: Debian 12 (Bookworm)\n"
	if text.String() != before || strings.Contains(string(encoded), "freebsd") {
		t.Errorf("a host with no base system reads\n%s\nand encodes %s", text.String(), encoded)
	}
	var savedWithout SystemView
	if err := json.Unmarshal(encoded, &savedWithout); err != nil || savedWithout.Host().FreeBSD != nil {
		t.Errorf("a host with no base system reads back %+v, %v", savedWithout.Host().FreeBSD, err)
	}
}

// The packages a base system is installed as are counted on a line after its
// versions, or said not read, also where the versions were not read, carried
// as freebsd_base's packages and read back; a base system installed as none,
// as from distribution sets, states no such line.
func TestSystemStatesItsBasePackages(t *testing.T) {
	kernel := softwarelist.SoftwareEntry{Name: "FreeBSD-kernel-generic", Version: "15.1p8", Manager: softwarelist.ManagerPkg, Source: "base/FreeBSD-kernel-generic"}
	runtimePkg := softwarelist.SoftwareEntry{Name: "FreeBSD-runtime", Version: "15.1p8", Manager: softwarelist.ManagerPkg, Source: "base/FreeBSD-runtime"}
	versions := FreeBSDBase{Userland: "15.1-RELEASE-p8", KernelRunning: "15.1-RELEASE", KernelInstalled: "15.1-RELEASE-p8"}
	withPackages := versions
	withPackages.Packages = []softwarelist.SoftwareEntry{kernel, runtimePkg}
	unread := versions
	unread.PackagesNotRead = "pkg query: exit status 1"
	neither := FreeBSDBase{NotRead: "freebsd-version -k: exit status 1", Packages: []softwarelist.SoftwareEntry{kernel}}
	for _, tt := range []struct {
		base     FreeBSDBase
		want     string
		withLine bool
	}{
		{withPackages, "Kernel installed: 15.1-RELEASE-p8\nBase system packages: 2\nRelease: ", true},
		{unread, "Kernel installed: 15.1-RELEASE-p8\nBase system packages: not read: pkg query: exit status 1\nRelease: ", true},
		{neither, "FreeBSD base system: not read: freebsd-version -k: exit status 1\nBase system packages: 1\nRelease: ", true},
		{versions, "Kernel installed: 15.1-RELEASE-p8\nRelease: ", false},
	} {
		host := &OSInfo{OS: "freebsd", Platform: "freebsd", PlatformVersion: "15.1-release", Hostname: "h", Architecture: "amd64",
			FreeBSD: &tt.base, Support: &Support{Release: "FreeBSD 15.1"}}
		var b strings.Builder
		if err := WriteViewText(&b, host.View()); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), tt.want) || strings.Contains(b.String(), "Base system packages") != tt.withLine {
			t.Errorf("%+v: the system reads\n%s", tt.base, b.String())
		}
	}
	host := &OSInfo{OS: "freebsd", Platform: "freebsd", PlatformVersion: "15.1-release", FreeBSD: &withPackages}
	encoded, err := json.Marshal(host.View())
	if err != nil || !strings.Contains(string(encoded), `"packages":[{"name":"FreeBSD-kernel-generic","version":"15.1p8","manager":"pkg","source":"base/FreeBSD-kernel-generic"}`) {
		t.Errorf("JSON %s, %v", encoded, err)
	}
	var saved SystemView
	if err := json.Unmarshal(encoded, &saved); err != nil || !reflect.DeepEqual(saved.Host().FreeBSD, host.FreeBSD) {
		t.Errorf("read back %+v, %v", saved.Host().FreeBSD, err)
	}
	if got := withPackages.PackageLines(); !slices.Equal(got, []string{"FreeBSD-kernel-generic 15.1p8", "FreeBSD-runtime 15.1p8"}) {
		t.Errorf("the packages are listed as %q", got)
	}
}

// The running kernel is the base system's on FreeBSD, where it was read, and
// the kernel version the fingerprint holds otherwise.
func TestRunningKernel(t *testing.T) {
	for _, tt := range []struct {
		host *OSInfo
		want string
	}{
		{&OSInfo{OS: "freebsd", KernelVersion: "15.1-release", FreeBSD: &FreeBSDBase{KernelRunning: "15.1-RELEASE"}}, "15.1-RELEASE"},
		{&OSInfo{OS: "freebsd", KernelVersion: "15.1-release", FreeBSD: &FreeBSDBase{NotRead: "sysctl: exit status 1"}}, "15.1-release"},
		{&OSInfo{OS: "linux", KernelVersion: "6.1.0-57-amd64"}, "6.1.0-57-amd64"},
	} {
		if got := tt.host.RunningKernel(); got != tt.want {
			t.Errorf("%+v runs %q, want %q", tt.host, got, tt.want)
		}
	}
}

// A repository whose address held a login is stated without it, with that it
// held one and where it is configured, in the text and as login and
// configured_at in a saved report, which reads it back.
func TestSystemStatesARepositorysLoginWithoutShowingIt(t *testing.T) {
	host := &OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "11.11", KernelVersion: "5.10.0-35-amd64", Hostname: "host", Architecture: "amd64",
		Repositories: &Repositories{Listed: []softwarelist.Repository{{URI: "https://repo.example/debian/", Suite: "stable", Components: []string{"main"},
			Login: softwarelist.LoginPassword, ConfiguredAt: []string{"/etc/apt/sources.list.d/private.list:1"}}}}}
	var b strings.Builder
	if err := WriteViewText(&b, host.View()); err != nil {
		t.Fatal(err)
	}
	want := "Package repository: https://repo.example/debian/ stable main; its address holds a password, not shown, configured at /etc/apt/sources.list.d/private.list:1\n"
	if !strings.Contains(b.String(), want) {
		t.Errorf("the text holds no\n%s\nin\n%s", want, b.String())
	}
	encoded, err := json.Marshal(host.View())
	if err != nil || !strings.Contains(string(encoded), `{"uri":"https://repo.example/debian/","suite":"stable","components":["main"],"login":"a password","configured_at":["/etc/apt/sources.list.d/private.list:1"]}`) {
		t.Errorf("JSON %s, %v", encoded, err)
	}
	var saved SystemView
	if err := json.Unmarshal(encoded, &saved); err != nil || !reflect.DeepEqual(saved.Host().Repositories, host.Repositories) {
		t.Errorf("read back %+v, %v", saved.Host().Repositories, err)
	}
}

// A Linux host is told as under WSL by its kernel's release or by the signs
// WSL shows: Microsoft's own WSL 2 kernel with the upstream version its
// release names and the release Microsoft numbers it by, WSL 1 by the
// release it states, which is no kernel's, and
// any other kernel on a host that shows a sign as a custom one, a build of
// Microsoft's source that marks its tree changed among them; a host that
// shows none is not under WSL.
func TestWSLOf(t *testing.T) {
	signs := func(paths ...string) func(string) bool {
		return func(path string) bool { return slices.Contains(paths, path) }
	}
	for name, tt := range map[string]struct {
		release string
		exists  func(string) bool
		want    *WSL
	}{
		"Microsoft's kernel":                {"6.18.58.1-microsoft-standard-WSL2", signs(wslInterop, wslRun), &WSL{Kernel: WSLKernelMicrosoft, Upstream: "6.18.58", Release: "6.18.58.1"}},
		"Microsoft's kernel, no sign":       {"5.15.57.1-microsoft-standard-WSL2", signs(), &WSL{Kernel: WSLKernelMicrosoft, Upstream: "5.15.57", Release: "5.15.57.1"}},
		"WSL 1":                             {"4.4.0-19041-Microsoft", signs(wslInterop), &WSL{Kernel: WSLKernelNone}},
		"WSL 1, no sign":                    {"4.4.0-19045-Microsoft", signs(), &WSL{Kernel: WSLKernelNone}},
		"a custom kernel, the handler":      {"6.12.9-mykernel", signs(wslInterop), &WSL{Kernel: WSLKernelCustom}},
		"a custom kernel, the directory":    {"6.12.9-mykernel", signs(wslRun), &WSL{Kernel: WSLKernelCustom}},
		"Microsoft's source, tree changed":  {"6.18.58.1-microsoft-standard-WSL2+", signs(wslInterop, wslRun), &WSL{Kernel: WSLKernelCustom}},
		"three numbers under its name":      {"6.18.58-microsoft-standard-WSL2", signs(wslRun), &WSL{Kernel: WSLKernelCustom}},
		"a distribution's kernel":           {"6.8.0-45-generic", signs(), nil},
		"a kernel that only names the word": {"6.8.0-microsoft", signs(), nil},
		"another sign's path":               {"6.8.0-45-generic", signs("/run"), nil},
	} {
		if got := WSLOf(tt.release, tt.exists); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: %q gave %+v, want %+v", name, tt.release, got, tt.want)
		}
	}
}

// The WSL package's version is read as wslinfo states it, by its fixed path
// and flag, in three numbers or four; a WSL with no wslinfo, one whose
// wslinfo fails, and one that prints no version each say why it was not
// read; and a host that is not under WSL is asked nothing.
func TestWSLReadPackage(t *testing.T) {
	const line = "/usr/bin/wslinfo --wsl-version"
	absent := func(context.Context, string, ...string) (string, error) {
		return "", &fs.PathError{Op: "fork/exec", Path: wslinfoPath, Err: fs.ErrNotExist}
	}
	var asked []string
	prints := func(printed string) func(context.Context, string, ...string) (string, error) {
		return fixedRun(map[string]string{line: printed}, "", &asked)
	}
	const noFlag = "its wslinfo does not state the package's version, which WSL 2.2.3 added"
	for name, tt := range map[string]struct {
		run  func(context.Context, string, ...string) (string, error)
		want WSL
	}{
		"four numbers":      {prints("3.0.5.0\n"), WSL{Package: "3.0.5.0"}},
		"three numbers":     {prints("2.7.10"), WSL{Package: "2.7.10"}},
		"no wslinfo":        {absent, WSL{PackageNotRead: "this WSL has no wslinfo, which WSL 2.0.4 added"}},
		"wslinfo fails":     {fixedRun(nil, line, &asked), WSL{PackageNotRead: noFlag}},
		"its usage":         {prints("Usage: wslinfo --networking-mode\n"), WSL{PackageNotRead: noFlag}},
		"nothing":           {prints(""), WSL{PackageNotRead: noFlag}},
		"two numbers":       {prints("3.0\n"), WSL{PackageNotRead: noFlag}},
		"five numbers":      {prints("3.0.5.0.1\n"), WSL{PackageNotRead: noFlag}},
		"a version, a word": {prints("3.0.5.0 preview\n"), WSL{PackageNotRead: noFlag}},
	} {
		asked = nil
		got := WSL{}
		got.ReadPackage(context.Background(), tt.run, nil)
		if got != tt.want {
			t.Errorf("%s: read %+v, want %+v", name, got, tt.want)
		}
		if name != "no wslinfo" && !slices.Equal(asked, []string{line}) {
			t.Errorf("%s: ran %q, want %q alone", name, asked, line)
		}
	}
	asked = nil
	var none *WSL
	none.ReadPackage(context.Background(), prints("3.0.5.0\n"), nil)
	if len(asked) != 0 {
		t.Errorf("a host not under WSL ran %q", asked)
	}
}

// In a container, a wslinfo that is not there is the host's, which the
// container does not see, and not one the WSL lacks; one that is there is
// read, and one that states no version says so, as on any host.
func TestWSLReadPackageInAContainer(t *testing.T) {
	const line = "/usr/bin/wslinfo --wsl-version"
	absent := func(context.Context, string, ...string) (string, error) {
		return "", &fs.PathError{Op: "fork/exec", Path: wslinfoPath, Err: fs.ErrNotExist}
	}
	var asked []string
	docker := &Container{Runtime: ContainerDocker}
	for name, tt := range map[string]struct {
		run  func(context.Context, string, ...string) (string, error)
		want WSL
	}{
		"no wslinfo": {absent, WSL{PackageNotRead: "a container does not see its host's wslinfo"}},
		"a wslinfo":  {fixedRun(map[string]string{line: "3.0.5.0"}, "", &asked), WSL{Package: "3.0.5.0"}},
		"its usage":  {fixedRun(map[string]string{line: "Usage"}, "", &asked), WSL{PackageNotRead: "its wslinfo does not state the package's version, which WSL 2.2.3 added"}},
		"it fails":   {fixedRun(nil, line, &asked), WSL{PackageNotRead: "its wslinfo does not state the package's version, which WSL 2.2.3 added"}},
	} {
		got := WSL{}
		got.ReadPackage(context.Background(), tt.run, docker)
		if got != tt.want {
			t.Errorf("%s: read %+v, want %+v", name, got, tt.want)
		}
	}
}

// What an Ubuntu kernel states of itself is read as its package's version,
// its flavour, and the upstream version it is built on, whatever follows the
// version's upload number and however many words the flavour is, and is
// written back as the kernel states it; any other text states no build.
func TestKernelBuildOf(t *testing.T) {
	for signature, want := range map[string]KernelBuild{
		"Ubuntu 7.0.0-44.44-generic 7.0.14":            {Distribution: "Ubuntu", Version: "7.0.0-44.44", Flavour: "generic", Upstream: "7.0.14"},
		"Ubuntu 6.8.0-45.45~22.04.1-generic 6.8.12\n":  {Distribution: "Ubuntu", Version: "6.8.0-45.45~22.04.1", Flavour: "generic", Upstream: "6.8.12"},
		"Ubuntu 6.8.0-1016.17-azure-fde 6.8.12":        {Distribution: "Ubuntu", Version: "6.8.0-1016.17", Flavour: "azure-fde", Upstream: "6.8.12"},
		"Ubuntu 6.8.0-45.45.1-generic-64k 6.8.12":      {Distribution: "Ubuntu", Version: "6.8.0-45.45.1", Flavour: "generic-64k", Upstream: "6.8.12"},
		"Ubuntu 5.15.0-1040.45+fips1-aws-fips 5.15.99": {Distribution: "Ubuntu", Version: "5.15.0-1040.45+fips1", Flavour: "aws-fips", Upstream: "5.15.99"},
		"Ubuntu 7.0.0-1.1-generic 7.0":                 {Distribution: "Ubuntu", Version: "7.0.0-1.1", Flavour: "generic", Upstream: "7.0"},
	} {
		got := KernelBuildOf(signature)
		if got == nil || *got != want {
			t.Errorf("%q gave %+v, want %+v", signature, got, want)
			continue
		}
		if back := got.Signature(); back != strings.TrimSpace(signature) || *KernelBuildOf(back) != want {
			t.Errorf("%q is written back as %q", signature, back)
		}
	}
	for _, signature := range []string{"", "Ubuntu", "Debian 6.1.76-1-amd64 6.1.76", "ubuntu 7.0.0-44.44-generic 7.0.14", "Ubuntu 7.0.0-44-generic 7.0.14",
		"Ubuntu 7.0.0-44.44 7.0.14", "Ubuntu 7.0.0-44.44-generic", "Ubuntu 7.0.0-44.44-generic 7", "Ubuntu 7.0.0-44.44-Generic 7.0.14",
		"Ubuntu 7.0.0-44.44-generic 7.0.14 extra", "Ubuntu 7.0.0-44.44/x-generic 7.0.14", "6.18.58.1-microsoft-standard-WSL2", "7.0.0-44-generic"} {
		if got := KernelBuildOf(signature); got != nil {
			t.Errorf("%q gave the build %+v", signature, got)
		}
	}
}

// A host whose kernel states its build states it on one line after its
// container, carries it as kernel_build, reads it back from a saved report,
// and is named to another host by a target whose fifth part is what the
// kernel states, which ParseTarget reads back as that build and no WSL; a
// host whose kernel states none states and carries nothing of it.
func TestSystemStatesItsKernelsBuild(t *testing.T) {
	build := &KernelBuild{Distribution: KernelUbuntu, Version: "7.0.0-44.44", Flavour: "generic", Upstream: "7.0.14"}
	host := &OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12.15", KernelVersion: "7.0.0-44-generic", Hostname: "host", Architecture: "amd64",
		Container: &Container{Runtime: ContainerDocker}, KernelBuild: build}
	var b strings.Builder
	if err := WriteViewText(&b, host.View()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "Container: Docker, which runs its host's kernel\nKernel build: Ubuntu 7.0.0-44.44, flavour generic, built on Linux 7.0.14\n") {
		t.Errorf("the text states\n%s", b.String())
	}
	encoded, err := json.Marshal(host.View())
	if err != nil || !strings.Contains(string(encoded), `"kernel_build":{"distribution":"Ubuntu","version":"7.0.0-44.44","flavour":"generic","upstream":"7.0.14"}`) {
		t.Errorf("JSON %s, %v", encoded, err)
	}
	var saved SystemView
	if err := json.Unmarshal(encoded, &saved); err != nil || !reflect.DeepEqual(saved.Host().KernelBuild, build) {
		t.Errorf("read back %+v, %v", saved.Host().KernelBuild, err)
	}
	const target = "linux/debian/12.15/amd64/Ubuntu 7.0.0-44.44-generic 7.0.14"
	if got := host.Target(); got != target || saved.Target != target {
		t.Errorf("the target is %q, and %q in the view, want %q", got, saved.Target, target)
	}
	named, err := ParseTarget(target)
	if err != nil || !reflect.DeepEqual(named.KernelBuild, build) || named.WSL != nil || named.KernelVersion != "" || named.Platform != "debian" || named.Architecture != "amd64" {
		t.Errorf("ParseTarget(%q) = %+v, %v", target, named, err)
	}
	if named, err := ParseTarget("linux/debian/12.15//Ubuntu 7.0.0-44-generic 7.0.14"); err != nil || named.KernelBuild != nil || named.WSL == nil {
		t.Errorf("a fifth part that is no build reads as %+v, %v, want a kernel's release", named, err)
	}
	if _, err := ParseTarget("freebsd/freebsd/15.1/amd64/Ubuntu 7.0.0-44.44-generic 7.0.14"); err == nil || !strings.Contains(err.Error(), "or in a container the build its kernel states") {
		t.Errorf("a build on FreeBSD gave %v", err)
	}
	under := &OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12.15", KernelVersion: "6.18.58.1-microsoft-standard-WSL2",
		WSL: &WSL{Kernel: WSLKernelMicrosoft}, KernelBuild: build}
	if got := under.Target(); got != "linux/debian/12.15//6.18.58.1-microsoft-standard-WSL2" {
		t.Errorf("under WSL the target is %q", got)
	}
	host.KernelBuild = nil
	b.Reset()
	if err := WriteViewText(&b, host.View()); err != nil {
		t.Fatal(err)
	}
	encoded, err = json.Marshal(host.View())
	if err != nil || strings.Contains(b.String(), "Kernel build") || strings.Contains(string(encoded), "kernel_build") || host.Target() != "linux/debian/12.15/amd64" {
		t.Errorf("a host whose kernel states no build states %q, %s, %q, %v", b.String(), encoded, host.Target(), err)
	}
}

// A host is told as a container by Docker's file at its root, and by no
// other path. It states the container on one line before its WSL, carries
// it as container, and reads it back from a saved report; a host that is
// not told as one states and carries nothing of it, and a runtime this
// version does not name is stated as the report names it.
func TestSystemStatesItsContainer(t *testing.T) {
	signs := func(paths ...string) func(string) bool {
		return func(path string) bool { return slices.Contains(paths, path) }
	}
	if got := ContainerOf(signs("/.dockerenv")); got == nil || *got != (Container{Runtime: "docker"}) {
		t.Errorf("Docker's file gave %+v", got)
	}
	for _, paths := range [][]string{nil, {"/run/.containerenv"}, {"/.dockerinit", wslRun, wslInterop}} {
		if got := ContainerOf(signs(paths...)); got != nil {
			t.Errorf("%q gave the container %+v", paths, got)
		}
	}
	host := &OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12.15", KernelVersion: "6.18.58.1-microsoft-standard-WSL2", Hostname: "host", Architecture: "amd64",
		Container: &Container{Runtime: ContainerDocker}, WSL: &WSL{Kernel: WSLKernelMicrosoft, Upstream: "6.18.58", Release: "6.18.58.1"}}
	var b strings.Builder
	if err := WriteViewText(&b, host.View()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "Container: Docker, which runs its host's kernel\nWSL: version 2") {
		t.Errorf("the text states\n%s", b.String())
	}
	encoded, err := json.Marshal(host.View())
	if err != nil || !strings.Contains(string(encoded), `"container":{"runtime":"docker"}`) {
		t.Errorf("JSON %s, %v", encoded, err)
	}
	var saved SystemView
	if err := json.Unmarshal(encoded, &saved); err != nil || !reflect.DeepEqual(saved.Host().Container, host.Container) {
		t.Errorf("read back %+v, %v", saved.Host().Container, err)
	}
	if lines := (&Container{Runtime: "another"}).Lines("Container"); len(lines) != 1 || lines[0] != (Line{"Container", "another, which runs its host's kernel"}) {
		t.Errorf("a runtime not named is stated %+v", lines)
	}
	host.Container = nil
	b.Reset()
	if err := WriteViewText(&b, host.View()); err != nil {
		t.Fatal(err)
	}
	encoded, err = json.Marshal(host.View())
	if err != nil || strings.Contains(b.String(), "Container") || strings.Contains(string(encoded), "container") {
		t.Errorf("a host that is no container states %q, %s, %v", b.String(), encoded, err)
	}
}

// A host under WSL states it on one line before its repositories, and on the
// next its package's version or why it was not read, where it states either,
// carries them as wsl, and reads them back from a saved report; a host that
// is not under WSL states and carries nothing of it.
func TestSystemStatesItsWSL(t *testing.T) {
	for name, tt := range map[string]struct {
		wsl        *WSL
		line, json string
	}{
		"Microsoft's": {&WSL{Kernel: WSLKernelMicrosoft, Upstream: "6.18.58", Release: "6.18.58.1", Package: "3.0.5.0"},
			"WSL: version 2, Microsoft's kernel, built on Linux 6.18.58\nWSL package: 3.0.5.0\nPackage repositor",
			`"wsl":{"kernel":"microsoft","upstream":"6.18.58","release":"6.18.58.1","package":"3.0.5.0"}`},
		"custom": {&WSL{Kernel: WSLKernelCustom, PackageNotRead: "this WSL has no wslinfo, which WSL 2.0.4 added"},
			"WSL: version 2, a custom kernel\nWSL package: not read: this WSL has no wslinfo, which WSL 2.0.4 added\nPackage repositor",
			`"wsl":{"kernel":"custom","package_not_read":"this WSL has no wslinfo, which WSL 2.0.4 added"}`},
		"WSL 1, named by a target": {&WSL{Kernel: WSLKernelNone}, "WSL: version 1, which runs no Linux kernel\nPackage repositor", `"wsl":{"kernel":"none"}`},
	} {
		host := &OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04", KernelVersion: "6.18.58.1-microsoft-standard-WSL2", Hostname: "host", Architecture: "amd64", WSL: tt.wsl,
			Repositories: &Repositories{}}
		var b strings.Builder
		if err := WriteViewText(&b, host.View()); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), tt.line) {
			t.Errorf("%s: the text holds no %q in\n%s", name, tt.line, b.String())
		}
		encoded, err := json.Marshal(host.View())
		if err != nil || !strings.Contains(string(encoded), tt.json) {
			t.Errorf("%s: JSON %s, %v", name, encoded, err)
		}
		var saved SystemView
		if err := json.Unmarshal(encoded, &saved); err != nil || !reflect.DeepEqual(saved.Host().WSL, tt.wsl) {
			t.Errorf("%s: read back %+v, %v", name, saved.Host().WSL, err)
		}
	}
	host := &OSInfo{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04", KernelVersion: "6.8.0-45-generic", Hostname: "host", Architecture: "amd64"}
	var b strings.Builder
	if err := WriteViewText(&b, host.View()); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(host.View())
	if err != nil || strings.Contains(b.String(), "WSL") || strings.Contains(string(encoded), "wsl") {
		t.Errorf("a host not under WSL states %q, %s, %v", b.String(), encoded, err)
	}
}

// A Windows host's installation is the type it states, whatever its platform
// is named, and by that name only where it states none.
func TestInstallation(t *testing.T) {
	for name, c := range map[string]struct{ stated, platform, want string }{
		"stated a client":                    {"Client", "Microsoft Windows 11 Pro", "Client"},
		"stated a server":                    {"Server", "Microsoft Windows Server 2025 Datacenter", "Server"},
		"stated Server Core":                 {"Server Core", "Microsoft Windows Server 2019 Standard", "Server Core"},
		"stated a client, named a server":    {"Client", "Microsoft Windows Server 2025 Datacenter", "Client"},
		"none stated, named a server":        {"", "Microsoft Windows Server 2025 Datacenter", "Server"},
		"none stated, named no server":       {"", "Microsoft Windows 11 Pro", "Client"},
		"none stated and no platform either": {"", "", "Client"},
	} {
		host := &OSInfo{OS: OSWindows, Platform: c.platform}
		if c.stated != "" {
			host.AdditionalInfo = map[string]string{InstallationType: c.stated}
		}
		if got := host.Installation(); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// A Windows host's product is told by its build, and a server's by its
// platform's name, with the release it states; what it does not state is
// empty.
func TestWindowsRelease(t *testing.T) {
	for _, tt := range []struct {
		platform, version, release string
		product, stated            string
	}{
		{"Microsoft Windows 10 Pro", "10.0.19045.6456", "22H2", "Windows 10", "22H2"},
		{"Microsoft Windows 10 Pro", "10.0.17763.1", "", "Windows 10", ""},
		{"Microsoft Windows 10 Pro", "10.0.21999", "", "Windows 10", ""},
		{"Microsoft Windows 11 Home", "10.0.22000.1", "21H2", "Windows 11", "21H2"},
		{"Microsoft Windows Server 2022 Standard", "10.0.20348.1", "21H2", "Windows Server 2022", "21H2"},
		{"Microsoft Windows Server 2019", "10.0.17763.1", "", "Windows Server 2019", ""},
		{"Microsoft Hyper-V Server", "10.0.17763.1", "", "", ""},
		{"Microsoft Windows 8.1", "6.3.9600", "22H2", "", ""},
		{"Microsoft Windows 10 Pro", "10.0", "22H2", "", ""},
		{"Microsoft Windows 10 Pro", "10.0.build", "22H2", "", ""},
	} {
		o := &OSInfo{OS: OSWindows, Platform: tt.platform, PlatformVersion: tt.version, AdditionalInfo: map[string]string{}}
		if tt.release != "" {
			o.AdditionalInfo["DisplayVersion"] = tt.release
		}
		if product, stated := o.WindowsRelease(); product != tt.product || stated != tt.stated {
			t.Errorf("%s %s: %q %q, want %q %q", tt.platform, tt.version, product, stated, tt.product, tt.stated)
		}
	}
}
