// internal/vulnmatch/match_test.go

package vulnmatch

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/epss"
	"github.com/papa0four/orkowatch/internal/dataset/kev"
	"github.com/papa0four/orkowatch/internal/pkgversion"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// kinds are the bounds the tests name by the words of the OSV events they
// stand for, and by the words of the two bounds OSV has no event for.
var kinds = map[string]vulnrecord.Kind{
	"introduced": vulnrecord.From, "fixed": vulnrecord.Before, "last_affected": vulnrecord.UpTo, "limit": vulnrecord.Limit,
	"after": vulnrecord.After, "exactly": vulnrecord.Exactly,
}

// events is a range of the bounds given, kind and version in turn.
func events(pairs ...string) []vulnrecord.Bound {
	var out []vulnrecord.Bound
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, vulnrecord.Bound{Kind: kinds[pairs[i]], Version: pairs[i+1]})
	}
	return out
}

// A range is evaluated as the OSV schema's evaluation states: a version an
// introduced event reaches is in the range until a fixed event it reaches, or
// a last affected event it passes; a range applies below its limits; events
// are taken in version order whatever order they are given in. A version that
// entered and left a range has the fix installed; one that never entered it
// is outside the record. The bounds OSV has no event for are judged by the
// same walk: an after bound enters past its version, and an exact version is
// inside at that version alone and cleared past it.
func TestJudge(t *testing.T) {
	for _, tt := range []struct {
		name      string
		installed string
		ranges    [][]vulnrecord.Bound
		want      verdict
		above     []string
	}{
		{"below the fix", "1.0-1", [][]vulnrecord.Bound{events("introduced", "0", "fixed", "2.0-1")}, inside, []string{"2.0-1"}},
		{"at the fix", "2.0-1", [][]vulnrecord.Bound{events("introduced", "0", "fixed", "2.0-1")}, cleared, nil},
		{"above the fix", "3.0-1", [][]vulnrecord.Bound{events("introduced", "0", "fixed", "2.0-1")}, cleared, nil},
		{"no fix", "9.0-1", [][]vulnrecord.Bound{events("introduced", "0")}, inside, nil},
		{"several fixes, below all", "1.0-1", [][]vulnrecord.Bound{events("introduced", "0", "fixed", "2.0-1", "fixed", "3.0-1")}, inside, []string{"2.0-1", "3.0-1"}},
		{"several fixes, between", "2.5-1", [][]vulnrecord.Bound{events("introduced", "0", "fixed", "2.0-1", "fixed", "3.0-1")}, cleared, nil},
		{"between two ranges", "2.0-1", [][]vulnrecord.Bound{events("introduced", "1.0-1", "fixed", "1.2-1", "introduced", "3.0-1", "fixed", "3.5-1")}, cleared, nil},
		{"in the second range", "3.1-1", [][]vulnrecord.Bound{events("introduced", "1.0-1", "fixed", "1.2-1", "introduced", "3.0-1", "fixed", "3.5-1")}, inside, []string{"3.5-1"}},
		{"before any range", "0.5-1", [][]vulnrecord.Bound{events("introduced", "1.0-1", "fixed", "1.2-1")}, outside, nil},
		{"at the last affected", "2.0-1", [][]vulnrecord.Bound{events("introduced", "0", "last_affected", "2.0-1")}, inside, nil},
		{"past the last affected", "2.1-1", [][]vulnrecord.Bound{events("introduced", "0", "last_affected", "2.0-1")}, cleared, nil},
		{"past a limit", "3.0-1", [][]vulnrecord.Bound{events("introduced", "0", "limit", "2.0-1")}, outside, nil},
		{"below a limit", "1.0-1", [][]vulnrecord.Bound{events("introduced", "0", "limit", "2.0-1")}, inside, nil},
		{"an infinite limit", "9.0-1", [][]vulnrecord.Bound{events("introduced", "0", "limit", "*")}, inside, nil},
		{"events out of order", "1.0-1", [][]vulnrecord.Bound{events("fixed", "2.0-1", "introduced", "0")}, inside, []string{"2.0-1"}},
		{"events out of order, above the fix", "3.0-1", [][]vulnrecord.Bound{events("fixed", "2.0-1", "introduced", "0")}, cleared, nil},
		{"one range of two", "1.0-1", [][]vulnrecord.Bound{events("introduced", "5.0-1", "fixed", "6.0-1"), events("introduced", "0", "fixed", "2.0-1")}, inside, []string{"2.0-1"}},
		{"an epoch orders first", "1:1.0-1", [][]vulnrecord.Bound{events("introduced", "0", "fixed", "9.0-1")}, cleared, nil},

		// The bounds OSV has no event for, which VuXML states: strictly
		// after a version, and that version alone.
		{"at an after bound", "1.0-1", [][]vulnrecord.Bound{events("after", "1.0-1")}, outside, nil},
		{"below an after bound", "0.9-1", [][]vulnrecord.Bound{events("after", "1.0-1")}, outside, nil},
		{"past an after bound", "1.1-1", [][]vulnrecord.Bound{events("after", "1.0-1")}, inside, nil},
		{"below an exact version", "1.1-1", [][]vulnrecord.Bound{events("exactly", "1.2-1")}, outside, nil},
		{"at an exact version", "1.2-1", [][]vulnrecord.Bound{events("exactly", "1.2-1")}, inside, nil},
		{"past an exact version", "1.3-1", [][]vulnrecord.Bound{events("exactly", "1.2-1")}, cleared, nil},

		// Ranges as VuXML gives them: a lower and an upper bound, and an
		// upper bound alone, given from the first version.
		{"below a lower and an upper bound", "0.9-1", [][]vulnrecord.Bound{events("introduced", "1.0-1", "fixed", "1.5-1")}, outside, nil},
		{"between a lower and an upper bound", "1.2-1", [][]vulnrecord.Bound{events("introduced", "1.0-1", "fixed", "1.5-1")}, inside, []string{"1.5-1"}},
		{"at an upper bound", "1.5-1", [][]vulnrecord.Bound{events("introduced", "1.0-1", "fixed", "1.5-1")}, cleared, nil},
		{"after a version, up to another", "2.0-1", [][]vulnrecord.Bound{events("after", "1.0-1", "last_affected", "2.0-1")}, inside, nil},
		{"past after a version, up to another", "2.1-1", [][]vulnrecord.Bound{events("after", "1.0-1", "last_affected", "2.0-1")}, cleared, nil},
		{"an upper bound alone, from the first version", "0.1-1", [][]vulnrecord.Bound{events("introduced", "0", "fixed", "1.5-1")}, inside, []string{"1.5-1"}},
	} {
		got, err := judge(tt.installed, tt.ranges, pkgversion.Dpkg)
		if err != nil || got.verdict != tt.want || !slices.Equal(got.above, tt.above) {
			t.Errorf("%s: %+v, %v; want verdict %d above %q", tt.name, got, err, tt.want, tt.above)
		}
	}
	if _, err := judge("1:", [][]vulnrecord.Bound{events("introduced", "0", "fixed", "2.0-1")}, pkgversion.Dpkg); err == nil {
		t.Error("a version that cannot be ordered was judged")
	}
}

// record is a record naming cves, affecting package with ranges.
func record(id string, cves []string, pkg string, ranges ...[]vulnrecord.Bound) vulnrecord.Record {
	return vulnrecord.Record{ID: id, Vulnerabilities: cves, Modified: "2026-11-23T10:00:00Z",
		Scores:   []vulnrecord.Score{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
		Affected: []vulnrecord.Affected{{Package: pkg, Ecosystem: "Test:1", Ranges: ranges}}}
}

// match is one vulnerability with the package it is under, as the tests read
// a view.
type match struct {
	ID, Package, Installed, Status, Fixed string
	Binaries, Records                     []string
	Severity                              []vulnrecord.Score
}

// flatten lists the vulnerabilities of v, each with its package, in the order
// the view holds them.
func flatten(v View) []match {
	var out []match
	for _, pkg := range v.Packages {
		for _, found := range pkg.Vulnerabilities {
			out = append(out, match{ID: found.ID, Package: pkg.Package, Installed: pkg.Installed, Status: found.Status, Fixed: found.Fixed,
				Binaries: pkg.Binaries, Records: found.Records, Severity: found.Scores})
		}
	}
	return out
}

// matched runs a matcher of manager's entries over records.
func matched(t *testing.T, manager string, entries []softwarelist.SoftwareEntry, records ...vulnrecord.Record) View {
	t.Helper()
	return matchedWith(t, manager, entries, nil, records...)
}

// matchedWith runs a matcher of manager's entries and the host's system units
// in systems over records.
func matchedWith(t *testing.T, manager string, entries, systems []softwarelist.SoftwareEntry, records ...vulnrecord.Record) View {
	t.Helper()
	return matchedRunning(t, manager, entries, systems, "", records...)
}

// matchedRunning is matchedWith on a host that runs the kernel of release
// running.
func matchedRunning(t *testing.T, manager string, entries, systems []softwarelist.SoftwareEntry, running string, records ...vulnrecord.Record) View {
	t.Helper()
	m, err := New(manager, vulnrecord.FixClears, entries, systems, running)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range records {
		if err := m.Add(r); err != nil {
			t.Fatal(err)
		}
	}
	return m.Result()
}

// The host's system is judged in its own manager's order, as Windows orders
// its builds, ahead of the packages and apart from them: it is not counted as
// a package, a package named as a system unit at its version is part of it,
// one at another version stays a package, and a system unit of another
// manager is refused.
func TestMatchSystem(t *testing.T) {
	const windows = "Microsoft Windows 11 Home"
	system := []softwarelist.SoftwareEntry{{Name: windows, Version: "10.0.26300.9711", Manager: softwarelist.ManagerWindows}}
	apps := []softwarelist.SoftwareEntry{{Name: "An Application", Version: "1.0"}}
	v := matchedWith(t, softwarelist.ManagerWindows, apps, system,
		record("CVE-2026-1", []string{"CVE-2026-1"}, windows, events("introduced", vulnrecord.First, "fixed", "10.0.26300.9974")),
		record("CVE-2026-2", []string{"CVE-2026-2"}, windows, events("introduced", vulnrecord.First, "fixed", "10.0.26300.10075")),
		record("CVE-2026-3", []string{"CVE-2026-3"}, windows, events("introduced", vulnrecord.First, "fixed", "10.0.26300.9000")))
	if len(v.Packages) != 1 || !v.Packages[0].System || v.Counts.Packages != 0 || v.Counts.NotCovered != 0 || v.Counts.PackagesWithFix != 0 || v.Counts.FixAvailable != 2 {
		t.Fatalf("got %+v; want the system alone, with two fixes available and no package counted", v)
	}
	if !slices.Equal(v.Systems, []System{{Name: windows, Installed: "10.0.26300.9711"}}) || len(v.Packages[0].Binaries) != 0 {
		t.Errorf("systems %+v, binaries %v; want the Windows unit judged, built from nothing", v.Systems, v.Packages[0].Binaries)
	}
	if got := statuses(v); got[windows+" CVE-2026-1"] != "fix available 10.0.26300.9974 CVE-2026-1" || got[windows+" CVE-2026-2"] != "fix available 10.0.26300.10075 CVE-2026-2" || len(got) != 2 {
		t.Errorf("got %v; want the fixes at 9974 and 10075 above 9711, and 9000 cleared", got)
	}

	// Ubuntu's running kernel: its image, named as its source linux, is the
	// system; the modules of that kernel are part of it, and those of a
	// kernel installed beside it are a package.
	kernel := softwarelist.SoftwareEntry{Name: "linux-image-7.0.0-44-generic", Version: "7.0.0-44.44", Manager: softwarelist.ManagerDpkg, Source: "linux", SourceVersion: "7.0.0-44.44", Kernel: "7.0.0-44-generic"}
	modules := softwarelist.SoftwareEntry{Name: "linux-modules-7.0.0-44-generic", Version: "7.0.0-44.44", Manager: softwarelist.ManagerDpkg, Source: "linux", SourceVersion: "7.0.0-44.44"}
	older := softwarelist.SoftwareEntry{Name: "linux-modules-7.0.0-43-generic", Version: "7.0.0-43.43", Manager: softwarelist.ManagerDpkg, Source: "linux", SourceVersion: "7.0.0-43.43"}
	v = matchedWith(t, softwarelist.ManagerDpkg, []softwarelist.SoftwareEntry{kernel, modules, older}, []softwarelist.SoftwareEntry{kernel},
		record("CVE-2026-4", []string{"CVE-2026-4"}, "linux", events("introduced", vulnrecord.First, "fixed", "7.0.0-45.45")))
	if len(v.Packages) != 2 || !v.Packages[0].System || v.Packages[0].Installed != "7.0.0-44.44" || v.Packages[1].System || v.Packages[1].Installed != "7.0.0-43.43" ||
		v.Counts.Packages != 1 || v.Counts.PackagesWithFix != 1 || v.Counts.FixAvailable != 2 || !slices.Equal(v.Systems, []System{{Name: "linux", Installed: "7.0.0-44.44", Kernel: "7.0.0-44-generic"}}) {
		t.Fatalf("got %+v; want the running kernel the system and the older a package, the package alone counted", v)
	}
	if want := []string{"linux-image-7.0.0-44-generic", "linux-modules-7.0.0-44-generic"}; !slices.Equal(v.Packages[0].Binaries, want) {
		t.Errorf("the system is built into %v, want %v", v.Packages[0].Binaries, want)
	}
	for _, c := range []struct {
		e      softwarelist.SoftwareEntry
		system bool
	}{{kernel, true}, {modules, true}, {older, false}} {
		if name, version, system := v.UnitOf(c.e); name != "linux" || version != c.e.SourceVersion || (system != nil) != c.system {
			t.Errorf("UnitOf(%s) = %s %s %v, want the system %v", c.e.Name, name, version, system, c.system)
		}
	}

	// rpm's: the running kernel-core is the system, and not a package too.
	core := softwarelist.SoftwareEntry{Name: "kernel-core", Version: "5.14.0-741.27.1.el9_9", Manager: softwarelist.ManagerRPM, Architecture: "x86_64", Source: "kernel", Kernel: "5.14.0-741.27.1.el9_9.x86_64"}
	v = matchedWith(t, softwarelist.ManagerRPM, []softwarelist.SoftwareEntry{core}, []softwarelist.SoftwareEntry{core},
		record("CVE-2026-5", []string{"CVE-2026-5"}, "kernel-core", events("introduced", vulnrecord.First, "fixed", "5.14.0-742.1.1.el9_9")))
	if len(v.Packages) != 1 || !v.Packages[0].System || v.Counts.Packages != 0 || !slices.Equal(v.Packages[0].Binaries, []string{"kernel-core"}) {
		t.Errorf("got %+v; want kernel-core the system alone, no package counted", v)
	}

	unordered := []softwarelist.SoftwareEntry{{Name: "unit", Version: "1", Manager: "no manager"}}
	if _, err := New(softwarelist.ManagerDpkg, vulnrecord.FixClears, nil, unordered, ""); err == nil || !strings.Contains(err.Error(), "no version order is known for the system unit") {
		t.Errorf("a system unit of a manager with no version order gave %v, want it refused", err)
	}
}

// A unit of the host's system no record names is not judged, and says so in
// every view; one a record names that nothing was found in is judged, and
// says nothing was matched; a package part of a unit not judged is found in
// it, with why. The count of packages is written unless a unit of the system
// was judged and no package was matched, as for Windows' build alone, so a
// unit not judged never hides it.
func TestSystemNotJudged(t *testing.T) {
	kernel := softwarelist.SoftwareEntry{Name: "linux-virt", Version: "6.18.60-r0", Manager: softwarelist.ManagerAPK, Source: "linux-lts", Kernel: "6.18.60-0-virt"}
	other := softwarelist.SoftwareEntry{Name: "busybox", Version: "1.37.0-r30", Manager: softwarelist.ManagerAPK, Source: "busybox"}
	v := matchedWith(t, softwarelist.ManagerAPK, []softwarelist.SoftwareEntry{kernel, other}, []softwarelist.SoftwareEntry{kernel},
		record("CVE-2026-6", []string{"CVE-2026-6"}, "busybox", events("introduced", vulnrecord.First, "fixed", "1.37.0-r31")))
	want := System{Name: "linux-lts", Installed: "6.18.60-r0", NotJudged: "no record names it", Kernel: "6.18.60-0-virt"}
	if !slices.Equal(v.Systems, []System{want}) || v.Counts.Packages != 1 || v.Counts.NotCovered != 0 {
		t.Fatalf("got systems %+v, counts %+v; want linux-lts not judged and busybox the one package", v.Systems, v.Counts)
	}
	if got := v.SystemFound(v.Systems[0]); got != "not judged: no record names it" {
		t.Errorf("SystemFound() = %q", got)
	}
	if _, _, system := v.UnitOf(kernel); system == nil || *system != want {
		t.Errorf("UnitOf(linux-virt) = %+v, want %+v", system, want)
	}
	if _, _, system := v.UnitOf(other); system != nil {
		t.Errorf("UnitOf(busybox) = %+v, want none", system)
	}

	judged := matchedWith(t, softwarelist.ManagerAPK, []softwarelist.SoftwareEntry{kernel}, []softwarelist.SoftwareEntry{kernel},
		record("CVE-2026-7", []string{"CVE-2026-7"}, "linux-lts", events("introduced", vulnrecord.First, "fixed", "6.18.50-r0")))
	if s := judged.Systems; len(s) != 1 || s[0].NotJudged != "" || judged.SystemFound(s[0]) != "no vulnerability matched; this does not say it has none" {
		t.Errorf("a unit a record names and clears is %+v, %q", s, judged.SystemFound(s[0]))
	}

	var text strings.Builder
	alone := View{Order: softwarelist.ManagerDpkg, Packages: []PackageMatches{}, Systems: []System{{Name: "Linux kernel", Installed: "6.18.58.1-microsoft-standard-WSL2", NotJudged: "no installed package the inventory lists installs it"}}}
	if err := WriteText(&text, alone); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"The system, Linux kernel 6.18.58.1-microsoft-standard-WSL2: not judged: no installed package the inventory lists installs it", "0 packages matched"} {
		if !strings.Contains(text.String(), line) {
			t.Errorf("the text of a match of no package and a kernel not judged lacks %q:\n%s", line, text.String())
		}
	}
	text.Reset()
	build := View{Order: softwarelist.ManagerWindows, Packages: []PackageMatches{}, Systems: []System{{Name: "Microsoft Windows 11 Home", Installed: "10.0.26300.10075"}}}
	if err := WriteText(&text, build); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text.String(), "packages matched") {
		t.Errorf("the text of a match of a build judged alone counts packages:\n%s", text.String())
	}
}

// A dpkg package is matched by its source and the source's version, and the
// binaries built from it are named; a vulnerability below its fix is one with
// a fix available, one with no fix unfixed, and a record naming no CVE is
// matched by its own identifier.
func TestMatchDpkgBySource(t *testing.T) {
	entries := []softwarelist.SoftwareEntry{
		{Name: "libssl3", Version: "3.0.2-0ubuntu1.10", Manager: "dpkg", Source: "openssl", SourceVersion: "3.0.2-0ubuntu1.10"},
		{Name: "openssl", Version: "3.0.2-0ubuntu1.10", Manager: "dpkg", Source: "openssl", SourceVersion: "3.0.2-0ubuntu1.10"},
		{Name: "bash", Version: "5.1-6ubuntu1", Manager: "dpkg", Source: "bash", SourceVersion: "5.1-6ubuntu1"},
		{Name: "openssl", Version: "3.0.2-1", Manager: "rpm"},
	}
	v := matched(t, "dpkg", entries,
		record("UBUNTU-CVE-2026-1", []string{"CVE-2026-1"}, "openssl", events("introduced", "0", "fixed", "3.0.2-0ubuntu1.12")),
		record("UBUNTU-CVE-2026-2", []string{"CVE-2026-2"}, "openssl", events("introduced", "0")),
		record("USN-1-1", nil, "openssl", events("introduced", "0", "fixed", "3.0.2-0ubuntu1.11")),
		record("UBUNTU-CVE-2026-3", []string{"CVE-2026-3"}, "libssl3", events("introduced", "0")),
	)
	// The three are under one package, given once, those with a fix
	// available first.
	want := []match{
		{ID: "CVE-2026-1", Package: "openssl", Installed: "3.0.2-0ubuntu1.10", Status: StatusFixAvailable, Fixed: "3.0.2-0ubuntu1.12"},
		{ID: "USN-1-1", Package: "openssl", Installed: "3.0.2-0ubuntu1.10", Status: StatusFixAvailable, Fixed: "3.0.2-0ubuntu1.11"},
		{ID: "CVE-2026-2", Package: "openssl", Installed: "3.0.2-0ubuntu1.10", Status: StatusUnfixed},
	}
	if got := flatten(v); len(v.Packages) != 1 || len(got) != len(want) {
		t.Fatalf("packages %+v, want one holding %d", v.Packages, len(want))
	}
	for i, w := range want {
		got := flatten(v)[i]
		if got.ID != w.ID || got.Package != w.Package || got.Installed != w.Installed || got.Status != w.Status || got.Fixed != w.Fixed ||
			!slices.Equal(got.Binaries, []string{"libssl3", "openssl"}) || len(got.Severity) != 1 {
			t.Errorf("match %d: %+v, want %+v", i, got, w)
		}
	}
	c := v.Counts
	if c.Packages != 2 || c.NotCovered != 1 || c.FixAvailable != 2 || c.Unfixed != 1 || c.PackagesWithFix != 1 || c.PackagesWithUnfixed != 1 || v.Order != "dpkg" {
		t.Errorf("counts %+v, order %q", c, v.Order)
	}
}

// One vulnerability of one package in several advisories, as Red Hat's minor
// releases give it, is fixed at the lowest fixed version any of them gives: a
// package at the 9.3 update's fix is not affected though the 9.4 advisory's
// fix is higher, and one below both is affected with the lower fix. An
// advisory whose range the package never entered does not clear it.
func TestMatchAcrossAdvisories(t *testing.T) {
	advisories := []vulnrecord.Record{
		record("RHSA-2023:1", []string{"CVE-2023-45803"}, "fence-agents", events("introduced", "0", "fixed", "0:4.10.0-55.el9_3.3")),
		record("RHSA-2024:2", []string{"CVE-2023-45803"}, "fence-agents", events("introduced", "0", "fixed", "0:4.10.0-62.el9")),
	}
	for installed, fixed := range map[string]string{
		"4.10.0-55.el9_3.3": "",
		"4.10.0-60.el9":     "",
		"4.10.0-62.el9":     "",
		"4.10.0-50.el9":     "0:4.10.0-55.el9_3.3",
	} {
		v := matched(t, "rpm", []softwarelist.SoftwareEntry{{Name: "fence-agents", Version: installed, Manager: "rpm"}}, advisories...)
		switch {
		case fixed == "" && len(flatten(v)) != 0:
			t.Errorf("%s: %+v, want it not affected", installed, flatten(v))
		case fixed != "" && (len(flatten(v)) != 1 || flatten(v)[0].Fixed != fixed || !slices.Equal(flatten(v)[0].Records, []string{"RHSA-2023:1", "RHSA-2024:2"})):
			t.Errorf("%s: %+v, want it affected and fixed in %s", installed, flatten(v), fixed)
		}
	}

	other := record("RHSA-2024:3", []string{"CVE-2023-45803"}, "fence-agents", events("introduced", "5.0", "fixed", "5.1"))
	v := matched(t, "rpm", []softwarelist.SoftwareEntry{{Name: "fence-agents", Version: "4.10.0-50.el9", Manager: "rpm"}}, advisories[0], other)
	if len(flatten(v)) != 1 || flatten(v)[0].Fixed != "0:4.10.0-55.el9_3.3" {
		t.Errorf("an advisory the package never entered cleared it: %+v", flatten(v))
	}
}

// A module build whose records give more than one fixed version is not
// matched, with the reason, since the records do not say which stream each
// fix is for; with one fixed version it is judged as any package is.
func TestMatchModuleBuild(t *testing.T) {
	nodejs := softwarelist.SoftwareEntry{Name: "nodejs", Version: "1:20.20.2-1.module_el9.7.0+226+88d36870", Manager: "rpm"}
	streams := []vulnrecord.Record{
		record("ALSA-2025:1", []string{"CVE-2025-1"}, "nodejs", events("introduced", "0", "fixed", "1:18.20.9-1.module_el9.6.0+1+aaaa")),
		record("ALSA-2025:2", []string{"CVE-2025-1"}, "nodejs", events("introduced", "0", "fixed", "1:20.20.9-1.module_el9.6.0+1+aaaa")),
	}
	v := matched(t, "rpm", []softwarelist.SoftwareEntry{nodejs}, streams...)
	if len(flatten(v)) != 0 || len(v.NotMatched) != 1 || !strings.Contains(v.NotMatched[0].Reason, "module build") || v.Counts.NotMatched != 1 {
		t.Errorf("a module build with two streams' fixes: %+v, %+v", flatten(v), v.NotMatched)
	}
	v = matched(t, "rpm", []softwarelist.SoftwareEntry{nodejs}, streams[1])
	if len(flatten(v)) != 1 || flatten(v)[0].Status != StatusFixAvailable || len(v.NotMatched) != 0 {
		t.Errorf("a module build with one fix: %+v, %+v", flatten(v), v.NotMatched)
	}
}

// A record that states a module stream judges a package built for that
// stream and says nothing of one built for another or for none, which is
// then a package no record covers; two fixes whose records both state the
// build's stream are judged, where two that state none are not matched,
// unless a fix of terms that decide ahead of theirs states its stream.
func TestMatchModuleStream(t *testing.T) {
	built := func(module string) softwarelist.SoftwareEntry {
		return softwarelist.SoftwareEntry{Name: "nodejs", Version: "1:20.20.2-1.module+el8.10.0+90600+aaaa", Manager: "rpm", Module: module}
	}
	of := func(id, module, fixed string) vulnrecord.Record {
		r := record(id, []string{"CVE-2025-1"}, "nodejs", events("introduced", "0", "fixed", fixed))
		r.Affected[0].Module = module
		return r
	}
	twenty := of("ELSA-2025-1", "nodejs:20", "1:20.20.9-1.module+el8.10.0+90700+bbbb")
	later := of("ELSA-2025-2", "nodejs:20", "1:20.21.0-1.module+el8.10.0+90800+cccc")
	for _, tt := range []struct {
		name       string
		module     string
		records    []vulnrecord.Record
		fixed      string
		notCovered int
	}{
		{"its own stream", "nodejs:20", []vulnrecord.Record{twenty}, "1:20.20.9-1.module+el8.10.0+90700+bbbb", 0},
		{"another stream", "nodejs:18", []vulnrecord.Record{twenty}, "", 1},
		{"no module", "", []vulnrecord.Record{twenty}, "", 1},
		{"two fixes of its own stream", "nodejs:20", []vulnrecord.Record{twenty, later}, "1:20.20.9-1.module+el8.10.0+90700+bbbb", 0},
		{"its own stream beside another's", "nodejs:20", []vulnrecord.Record{twenty, of("ELSA-2025-3", "nodejs:18", "1:18.20.9-1.module+el8.10.0+90700+dddd")}, "1:20.20.9-1.module+el8.10.0+90700+bbbb", 0},
	} {
		v := matched(t, "rpm", []softwarelist.SoftwareEntry{built(tt.module)}, tt.records...)
		found := flatten(v)
		switch {
		case len(v.NotMatched) != 0 || v.Counts.NotCovered != tt.notCovered:
			t.Errorf("%s: not matched %+v, %d not covered, want none and %d", tt.name, v.NotMatched, v.Counts.NotCovered, tt.notCovered)
		case tt.fixed == "" && len(found) != 0:
			t.Errorf("%s: %+v, want nothing said of it", tt.name, found)
		case tt.fixed != "" && (len(found) != 1 || found[0].Status != StatusFixAvailable || found[0].Fixed != tt.fixed):
			t.Errorf("%s: %+v, want a fix at %s", tt.name, found, tt.fixed)
		}
	}
	unstated := []vulnrecord.Record{of("ALSA-2025:1", "", "1:20.20.8-1.module+el8.9.0+1+aaaa"), of("ALSA-2025:2", "", "1:20.20.9-1.module+el8.10.0+1+aaaa")}
	if v := matched(t, "rpm", []softwarelist.SoftwareEntry{built("nodejs:20")}, unstated...); len(flatten(v)) != 0 || len(v.NotMatched) != 1 {
		t.Errorf("two fixes that state no stream: %+v, %+v, want it not matched", flatten(v), v.NotMatched)
	}
	for i := range unstated {
		unstated[i].Affected[0].Terms, unstated[i].Affected[0].ByProduct = vulnrecord.Subscription, true
	}
	v := matched(t, "rpm", []softwarelist.SoftwareEntry{built("nodejs:20")}, append(unstated, twenty)...)
	if found := flatten(v); len(found) != 1 || found[0].Status != StatusFixAvailable || len(v.NotMatched) != 0 {
		t.Errorf("its own stream's fix beside two a subscription carries that state no stream: %+v, %+v, want it judged by its own", found, v.NotMatched)
	}
}

// Where any range holding a version affects it, fixes that state no stream
// and are no module build judge a module build by their ranges, as Oracle's
// criteria state them, where the lowest fix clearing a version still leaves
// such a build not matched; one module build that states no stream and whose
// range holds the build leaves it not matched where any range affects it,
// and two under both, and one whose range the build is past says nothing.
func TestMatchModuleBuildBesidePlainFixes(t *testing.T) {
	plain := []vulnrecord.Record{
		record("ELSA-2023-0321", []string{"CVE-2022-35256"}, "nodejs", events("introduced", "0", "fixed", "1:16.18.1-3.el9_1")),
		record("ELSA-2022-6963", []string{"CVE-2022-35256"}, "nodejs", events("introduced", "0", "fixed", "1:16.17.1-1.el9_0")),
	}
	modules := []vulnrecord.Record{
		record("ELSA-2023-0001", []string{"CVE-2022-35256"}, "nodejs", events("introduced", "0", "fixed", "1:16.18.1-3.module+el9.1.0+1+aaaa")),
		record("ELSA-2023-0002", []string{"CVE-2022-35256"}, "nodejs", events("introduced", "0", "fixed", "1:18.12.1-1.module+el9.1.0+1+bbbb")),
	}
	build := func(version string) []softwarelist.SoftwareEntry {
		return []softwarelist.SoftwareEntry{{Name: "nodejs", Version: version, Manager: "rpm", Module: "nodejs:" + version[2:4]}}
	}
	for _, tt := range []struct {
		name      string
		combining vulnrecord.Combining
		installed string
		records   []vulnrecord.Record
		fixed     string
		refused   bool
	}{
		{"a later stream's build, any range", vulnrecord.AnyRange, "1:22.23.2-2.0.1.module+el9.8.0+1+cccc", plain, "", false},
		{"an earlier stream's build, any range", vulnrecord.AnyRange, "1:14.21.3-1.module+el9.1.0+1+dddd", plain, "1:16.17.1-1.el9_0", false},
		{"a later stream's build, fix clears", vulnrecord.FixClears, "1:22.23.2-2.0.1.module+el9.8.0+1+cccc", plain, "", true},
		{"two module builds, any range", vulnrecord.AnyRange, "1:14.21.3-1.module+el9.1.0+1+dddd", modules, "", true},
		{"one module build, any range", vulnrecord.AnyRange, "1:14.21.3-1.module+el9.1.0+1+dddd", modules[:1], "", true},
		{"a build past module builds, any range", vulnrecord.AnyRange, "1:20.19.5-1.module+el9.6.0+1+eeee", modules, "", false},
		{"one module build, fix clears", vulnrecord.FixClears, "1:14.21.3-1.module+el9.1.0+1+dddd", modules[:1], "1:16.18.1-3.module+el9.1.0+1+aaaa", false},
	} {
		v := combined(t, tt.combining, build(tt.installed), tt.records...)
		found := flatten(v)
		switch {
		case tt.refused != (len(v.NotMatched) == 1):
			t.Errorf("%s: not matched %+v, want refused %v", tt.name, v.NotMatched, tt.refused)
		case tt.fixed == "" && len(found) != 0:
			t.Errorf("%s: %+v, want nothing said of it", tt.name, found)
		case tt.fixed != "" && (len(found) != 1 || found[0].Fixed != tt.fixed):
			t.Errorf("%s: %+v, want a fix at %s", tt.name, found, tt.fixed)
		}
	}
	for n, want := range map[int]string{
		1: "a module build, and a record gives a fixed version without saying which module stream it is for",
		2: "a module build, and the records give 2 fixed versions without saying which module stream each is for",
	} {
		v := combined(t, vulnrecord.AnyRange, build("1:14.21.3-1.module+el9.1.0+1+dddd"), modules[:n]...)
		if len(v.NotMatched) != 1 || v.NotMatched[0].Reason != want {
			t.Errorf("%d module builds that state no stream: %+v, want %q", n, v.NotMatched, want)
		}
	}
}

// A record that states text the release of the installed version holds
// judges a package whose release holds it and says nothing of one whose
// release does not, though its version does.
func TestMatchReleaseHolds(t *testing.T) {
	r := record("ELSA-2025-1", []string{"CVE-2025-1"}, "glibc", events("introduced", "0", "fixed", "2:2.34-200.0.1.ksplice1.el9"))
	r.Affected[0].ReleaseHolds = "ksplice"
	for _, tt := range []struct {
		name    string
		version string
		matches int
	}{
		{"a release that holds it", "2:2.34-100.0.1.ksplice1.el9", 1},
		{"a release that does not", "2:2.34-100.0.1.el9", 0},
		{"a version that holds it before its release", "2:2.34ksplice-100.0.1.el9", 0},
	} {
		v := matched(t, "rpm", []softwarelist.SoftwareEntry{{Name: "glibc", Version: tt.version, Manager: "rpm"}}, r)
		if len(flatten(v)) != tt.matches || v.Counts.NotCovered != 1-tt.matches {
			t.Errorf("%s: %+v, %d not covered, want %d matched", tt.name, flatten(v), v.Counts.NotCovered, tt.matches)
		}
	}
}

// A fix the release's own stream publishes is named with that stream only
// where a product of the release publishes the same version, beside the
// product, so a fix the release carries is never named with a subscription
// alone; a fix no product publishes names no stream, and a version only the
// release's stream publishes is not named for it. The JSON gives the stream
// as a product with no needs.
func TestFixNamedWithReleaseStream(t *testing.T) {
	affected := func(eco, fixed string, byProduct bool, terms vulnrecord.Terms) vulnrecord.Affected {
		return vulnrecord.Affected{Package: "kernel-default", Ecosystem: eco, ByProduct: byProduct, Terms: terms,
			Ranges: [][]vulnrecord.Bound{events("introduced", "0", "fixed", fixed)}}
	}
	both := record("SUSE-SU-1", []string{"CVE-2026-90"}, "kernel-default")
	both.Affected = []vulnrecord.Affected{affected("openSUSE:Leap 15.6", "6.4-103", false, vulnrecord.Carried),
		affected("SUSE:Server 15 SP6-LTSS", "6.4-103", true, vulnrecord.Subscription)}
	alone := record("SUSE-SU-2", []string{"CVE-2026-91"}, "kernel-default")
	alone.Affected = []vulnrecord.Affected{affected("openSUSE:Leap 15.6", "6.4-104", false, vulnrecord.Carried)}
	apart := record("SUSE-SU-3", []string{"CVE-2026-92"}, "kernel-default")
	apart.Affected = []vulnrecord.Affected{affected("openSUSE:Leap 15.6", "6.4-105", false, vulnrecord.Carried),
		affected("SUSE:Server 15 SP6-LTSS", "6.4-106", true, vulnrecord.Subscription)}
	product := record("SUSE-SU-4", []string{"CVE-2026-93"}, "kernel-default")
	product.Affected = []vulnrecord.Affected{affected("SUSE:Live Patching 15 SP6", "6.4-107", true, vulnrecord.Unstated),
		affected("SUSE:Server 15 SP6-LTSS", "6.4-107", true, vulnrecord.Subscription)}
	own := record("SUSE-SU-5", []string{"CVE-2026-93"}, "kernel-default")
	own.Affected = []vulnrecord.Affected{affected("openSUSE:Leap 15.6", "6.4-107", false, vulnrecord.Carried)}
	v := matched(t, "rpm", []softwarelist.SoftwareEntry{{Name: "kernel-default", Version: "6.4-90", Manager: "rpm"}}, both, alone, apart, product, own)
	if len(v.Packages) != 1 {
		t.Fatalf("matched %+v", v.Packages)
	}
	got := map[string]string{}
	for _, found := range v.Packages[0].Vulnerabilities {
		texts := []string{found.Status, found.FixText()}
		for _, a := range found.Advisories {
			texts = append(texts, a.FixedText())
		}
		got[found.ID] = strings.Join(texts, " | ")
	}
	want := map[string]string{
		"CVE-2026-90": "fix available | fixed in 6.4-103 for openSUSE:Leap 15.6, SUSE:Server 15 SP6-LTSS (a subscription) | fixed in 6.4-103 for openSUSE:Leap 15.6, SUSE:Server 15 SP6-LTSS (a subscription)",
		"CVE-2026-91": "fix available | fixed in 6.4-104 | fixed in 6.4-104",
		"CVE-2026-92": "fix available | fixed in 6.4-105 | fixed in 6.4-105; 6.4-106 for SUSE:Server 15 SP6-LTSS (a subscription)",
		"CVE-2026-93": "fix available | fixed in 6.4-107 for openSUSE:Leap 15.6, SUSE:Server 15 SP6-LTSS (a subscription), SUSE:Live Patching 15 SP6 (terms not stated by its vendor) | " +
			"fixed in 6.4-107 for SUSE:Server 15 SP6-LTSS (a subscription), SUSE:Live Patching 15 SP6 (terms not stated by its vendor) | fixed in 6.4-107 for openSUSE:Leap 15.6",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("named\n%v\nwant\n%v", got, want)
	}
	for _, found := range v.Packages[0].Vulnerabilities {
		if found.ID != "CVE-2026-90" {
			continue
		}
		data, err := json.Marshal(found.Advisories[0])
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), `"products":[{"product":"openSUSE:Leap 15.6","fixed":["6.4-103"]},{"product":"SUSE:Server 15 SP6-LTSS","fixed":["6.4-103"],"needs":"a subscription"}]`) {
			t.Errorf("the JSON is %s", data)
		}
	}
}

// A module build is judged by the fixes of the terms that fix it: one fix
// the release carries beside a support stream's is matched at the carried
// fix, one a stream alone fixes is matched as needing a subscription, and
// two fixes of the terms that fix it are not matched, as with the release's
// own.
func TestMatchModuleBuildByTerms(t *testing.T) {
	mariadb := softwarelist.SoftwareEntry{Name: "mariadb-common", Version: "3:10.11.10-1.module+el9.4.0+1+aaaa", Manager: "rpm"}
	at := func(id, eco, fixed string, terms vulnrecord.Terms) vulnrecord.Record {
		r := record(id, []string{"CVE-2025-30693"}, "mariadb-common")
		r.Affected = []vulnrecord.Affected{{Package: "mariadb-common", Ecosystem: eco, ByProduct: terms != vulnrecord.Carried, Terms: terms,
			Ranges: [][]vulnrecord.Bound{events("introduced", "0", "fixed", fixed)}}}
		return r
	}
	own := at("RHSA-1", "Red Hat:enterprise_linux:9::appstream", "3:10.11.15-1.module+el9.7.0+23768+0a6844e9", vulnrecord.Carried)
	eus := at("RHSA-2", "Red Hat:rhel_eus:9.4::appstream", "3:10.11.15-1.module+el9.4.0+23801+22792e5c", vulnrecord.Subscription)
	e4s := at("RHSA-3", "Red Hat:rhel_e4s:9.4::appstream", "3:10.11.16-1.module+el9.4.0+23900+11111111", vulnrecord.Subscription)
	for _, tt := range []struct {
		name    string
		records []vulnrecord.Record
		status  string
		fixed   string
	}{
		{"carried beside a stream's", []vulnrecord.Record{own, eus}, StatusFixAvailable, "3:10.11.15-1.module+el9.7.0+23768+0a6844e9"},
		{"a stream's alone", []vulnrecord.Record{eus}, StatusFixSubscription, "3:10.11.15-1.module+el9.4.0+23801+22792e5c"},
		{"two streams' alone", []vulnrecord.Record{eus, e4s}, "", ""},
	} {
		v := matched(t, "rpm", []softwarelist.SoftwareEntry{mariadb}, tt.records...)
		found := flatten(v)
		switch {
		case tt.status == "" && (len(found) != 0 || len(v.NotMatched) != 1 || !strings.Contains(v.NotMatched[0].Reason, "the records give 2 fixed versions")):
			t.Errorf("%s: %+v, %+v, want it not matched", tt.name, found, v.NotMatched)
		case tt.status != "" && (len(found) != 1 || found[0].Status != tt.status || found[0].Fixed != tt.fixed || len(v.NotMatched) != 0):
			t.Errorf("%s: %+v, %+v, want %s at %s", tt.name, found, v.NotMatched, tt.status, tt.fixed)
		}
	}
}

// A record whose source publishes each fix for a product of the release,
// which a host may not have, gives each product with its fixed versions, and
// the vulnerability's fix is shown with the products it is published for, in
// the text and the JSON; a record whose source names no product, at a
// version no product publishes, gives none.
func TestFixNamedByProduct(t *testing.T) {
	byProduct := func(eco, fixed string) vulnrecord.Affected {
		return vulnrecord.Affected{Package: "openssl", Ecosystem: eco, ByProduct: true, Ranges: [][]vulnrecord.Bound{events("introduced", "0", "fixed", fixed)}}
	}
	ltss := record("SUSE-SU-1", []string{"CVE-2026-60"}, "openssl")
	ltss.Affected = []vulnrecord.Affected{byProduct("SUSE:Server 15 SP6-LTSS", "1.2-1"), byProduct("SUSE:Server for SAP Applications 15 SP6", "1.2-1")}
	later := record("SUSE-SU-2", []string{"CVE-2026-60"}, "openssl")
	later.Affected = []vulnrecord.Affected{byProduct("SUSE:Module for Basesystem 15 SP6", "1.3-1")}
	plain := record("OTHER-1", []string{"CVE-2026-60"}, "openssl", events("introduced", "0", "fixed", "1.4-1"))
	v := matched(t, "rpm", []softwarelist.SoftwareEntry{{Name: "openssl", Version: "1.0-1", Manager: "rpm"}}, ltss, later, plain)
	if len(v.Packages) != 1 || len(v.Packages[0].Vulnerabilities) != 1 {
		t.Fatalf("matched %+v", v.Packages)
	}
	found := v.Packages[0].Vulnerabilities[0]
	if found.Fixed != "1.2-1" || !slices.Equal(found.FixedFor(), []string{"SUSE:Server 15 SP6-LTSS", "SUSE:Server for SAP Applications 15 SP6"}) {
		t.Errorf("fixed in %s for %q", found.Fixed, found.FixedFor())
	}
	wantProducts := [][]ProductFix{
		{{Product: "SUSE:Server 15 SP6-LTSS", Fixed: []string{"1.2-1"}}, {Product: "SUSE:Server for SAP Applications 15 SP6", Fixed: []string{"1.2-1"}}},
		{{Product: "SUSE:Module for Basesystem 15 SP6", Fixed: []string{"1.3-1"}}},
		nil,
	}
	for i, a := range found.Advisories {
		if !reflect.DeepEqual(a.Products, wantProducts[i]) {
			t.Errorf("%s gives products %+v, want %+v", a.ID, a.Products, wantProducts[i])
		}
	}
	for i, want := range []string{"fixed in 1.2-1 for SUSE:Server 15 SP6-LTSS, SUSE:Server for SAP Applications 15 SP6",
		"fixed in 1.3-1 for SUSE:Module for Basesystem 15 SP6", "fixed in 1.4-1"} {
		if got := found.Advisories[i].FixedText(); got != want {
			t.Errorf("%s: %q, want %q", found.Advisories[i].ID, got, want)
		}
	}
	data, err := json.Marshal(found.Advisories[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"products":[{"product":"SUSE:Server 15 SP6-LTSS","fixed":["1.2-1"]}`) {
		t.Errorf("the JSON is %s", data)
	}
	var text strings.Builder
	if err := WriteText(&text, v); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "fixed in 1.2-1 for SUSE:Server 15 SP6-LTSS, SUSE:Server for SAP Applications 15 SP6; named by") {
		t.Errorf("the text report is\n%s", text.String())
	}
}

// The text report counts the vulnerabilities whose fix needs a subscription,
// and those whose fix's terms are not stated, by package and by what the fix
// needs, in the source's own words where it gives them and otherwise as the
// products the fix is published for, a product whose terms are not stated
// beside a subscription's named apart from it, leaving out a kernel installed and not
// running as every list does; lists one known to be exploited with its fix
// and what that needs; and states both counts on the counts line, in the
// run's summary, and on the system's line.
func TestFixNotCarriedText(t *testing.T) {
	fix := func(id, status, fixed string, products ...ProductFix) Vulnerability {
		return Vulnerability{ID: id, Status: status, Fixed: fixed, Records: []string{"R-" + id},
			Advisories: []Advisory{{ID: "R-" + id, Fixed: []string{fixed}, Products: products}}}
	}
	pro := ProductFix{Product: "Ubuntu:Pro:22.04:LTS", Fixed: []string{"1.1+esm1"}, Needs: "Available with Ubuntu Pro: https://ubuntu.com/pro"}
	ltss := ProductFix{Product: "SUSE:Server 15 SP6-LTSS", Fixed: []string{"6.5"}, Needs: needsSubscription}
	sap := ProductFix{Product: "SUSE:Server for SAP Applications 15 SP6", Fixed: []string{"6.5"}, Needs: needsSubscription}
	live := ProductFix{Product: "SUSE:Live Patching 15 SP6", Fixed: []string{"6.6"}, Needs: needsUnstated}
	installer := ProductFix{Product: "SUSE:Installer Updates 15 SP6", Fixed: []string{"17.1"}, Needs: needsUnstated}
	ltssZypp := ProductFix{Product: "SUSE:Server 15 SP6-LTSS", Fixed: []string{"17.1"}, Needs: needsSubscription}
	exploited := fix("CVE-2026-81", StatusFixSubscription, "1.1+esm1", pro)
	exploited.KnownExploited = &kev.Entry{Added: "2026-01-02", Ransomware: "Unknown"}
	catalog := dataset.Use{Provenance: dataset.Provenance{ID: "kev"}}
	v := View{Use: dataset.Use{Provenance: dataset.Provenance{ID: "osv-test"}}, Installed: 1, KnownExploited: &catalog,
		Systems: []System{{Name: "kernel-default", Installed: "6.4", Kernel: "6.4-default", Running: true}, {Name: "kernel-default", Installed: "6.3", Kernel: "6.3-default"}},
		Packages: []PackageMatches{
			{Package: "kernel-default", Installed: "6.3", System: true, Vulnerabilities: []Vulnerability{fix("CVE-2026-85", StatusFixSubscription, "6.5", ltss)}},
			{Package: "kernel-default", Installed: "6.4", System: true, Vulnerabilities: []Vulnerability{
				fix("CVE-2026-83", StatusFixSubscription, "6.5", ltss, sap), fix("CVE-2026-84", StatusFixUnstated, "6.6", live)}},
			{Package: "libzypp", Installed: "17.0", Vulnerabilities: []Vulnerability{fix("CVE-2026-87", StatusFixSubscription, "17.1", installer, ltssZypp)}},
			{Package: "python3.8", Installed: "1.0", Vulnerabilities: []Vulnerability{exploited, fix("CVE-2026-82", StatusFixSubscription, "1.1+esm1", pro)}},
		}}
	v.count()
	var b strings.Builder
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	text := b.String()
	for _, want := range []string{
		"1 package matched: 0 vulnerabilities with a fix available in 0 packages, 5 with a fix that needs a subscription in 2 packages and the system, " +
			"1 with a fix whose terms are not stated in the system, 0 unfixed in 0 packages, 0 pairs not matched, 0 packages no record covers\n",
		"CVE-2026-81          python3.8 1.0, fixed in 1.1+esm1 for Ubuntu:Pro:22.04:LTS (Available with Ubuntu Pro: https://ubuntu.com/pro); named by R-CVE-2026-81; added 2026-01-02",
		"\nFix needs a subscription, by package:\n" +
			"  kernel-default 6.4: 1, a subscription to SUSE:Server 15 SP6-LTSS or SUSE:Server for SAP Applications 15 SP6\n" +
			"  libzypp 17.0: 1, a subscription to SUSE:Server 15 SP6-LTSS, or SUSE:Installer Updates 15 SP6, whose terms are not stated\n" +
			"  python3.8 1.0: 2, Available with Ubuntu Pro: https://ubuntu.com/pro\n",
		"\nFix whose terms are not stated, by package:\n  kernel-default 6.4: 1, SUSE:Live Patching 15 SP6\n",
		"The system, kernel-default 6.4, kernel running: 0 vulnerabilities with a fix available, 1 with a fix that needs a subscription, " +
			"1 with a fix whose terms are not stated, 0 unfixed\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "Fix available:") || strings.Contains(text, "kernel-default 6.3: 1") {
		t.Errorf("the text lists what it should not:\n%s", text)
	}
	if got, want := v.Summary(), "matched against osv-test: 0 vulnerabilities with a fix available, 5 with a fix that needs a subscription, "+
		"1 with a fix whose terms are not stated, 0 unfixed, 1 known exploited"; got != want {
		t.Errorf("Summary() = %q, want %q", got, want)
	}
	v.Packages = v.Packages[:1]
	v.Packages[0].Vulnerabilities = append(v.Packages[0].Vulnerabilities, fix("CVE-2026-86", StatusFixUnstated, "6.6", live),
		fix("CVE-2026-88", StatusFixNotReleased, "6.7", ProductFix{Product: "Another edition", Fixed: []string{"6.7"}, Needs: needsNotReleased}))
	v.count()
	b.Reset()
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "Fix needs a subscription") || strings.Contains(b.String(), "Fix whose terms") || strings.Contains(b.String(), "Fix not released") {
		t.Errorf("a kernel not running alone gives a heading:\n%s", b.String())
	}
}

// A vulnerability is fixed at the lowest fix the release's repositories
// carry above the installed version, whatever lower fix a subscription
// gives; with none carried, at the lowest a stated subscription gives, and
// with neither, at the lowest whose terms are not stated, each with a status
// of its own that the counts tell apart. Each product's fix states what it
// needs, in the source's own words where it gives them. A fix of any terms
// that is installed clears the vulnerability.
func TestFixByTerms(t *testing.T) {
	affected := func(eco, fixed string, terms vulnrecord.Terms, needs string) vulnrecord.Affected {
		return vulnrecord.Affected{Package: "openssl", Ecosystem: eco, ByProduct: terms != vulnrecord.Carried, Terms: terms, Needs: needs,
			Ranges: [][]vulnrecord.Bound{events("introduced", "0", "fixed", fixed)}}
	}
	carried := affected("Own", "1.5-1", vulnrecord.Carried, "")
	pro := affected("Pro", "1.2-1", vulnrecord.Subscription, "Available with Ubuntu Pro: https://ubuntu.com/pro")
	eus := affected("EUS", "1.1-1", vulnrecord.Subscription, "")
	live := affected("Live Patching", "1.0-5", vulnrecord.Unstated, "")
	edition := affected("Another edition", "1.3-1", vulnrecord.NotReleased, "")
	upstream := affected("Project", "1.4-1", vulnrecord.Upstream, "")
	rec := func(id string, a ...vulnrecord.Affected) vulnrecord.Record {
		r := record(id, []string{"CVE-2026-70"}, "openssl")
		r.Affected = a
		return r
	}
	installed := []softwarelist.SoftwareEntry{{Name: "openssl", Version: "1.0-1", Manager: "rpm"}}
	for _, tt := range []struct {
		name     string
		records  []vulnrecord.Record
		status   string
		fixed    string
		counts   Counts
		products []ProductFix
	}{
		{"carried beside lower subscription fixes", []vulnrecord.Record{rec("A", carried, pro, eus, live)}, StatusFixAvailable, "1.5-1",
			Counts{Packages: 1, FixAvailable: 1, PackagesWithFix: 1},
			[]ProductFix{
				{Product: "Pro", Fixed: []string{"1.2-1"}, Needs: "Available with Ubuntu Pro: https://ubuntu.com/pro"},
				{Product: "EUS", Fixed: []string{"1.1-1"}, Needs: "a subscription"},
				{Product: "Live Patching", Fixed: []string{"1.0-5"}, Needs: "terms not stated by its vendor"},
			}},
		{"subscription alone, beside unstated", []vulnrecord.Record{rec("B", pro, live)}, StatusFixSubscription, "1.2-1",
			Counts{Packages: 1, FixSubscription: 1, PackagesWithFixSubscription: 1}, nil},
		{"unstated alone", []vulnrecord.Record{rec("C", live)}, StatusFixUnstated, "1.0-5",
			Counts{Packages: 1, FixUnstated: 1, PackagesWithFixUnstated: 1}, nil},
		{"unstated beside not released", []vulnrecord.Record{rec("E", edition, live)}, StatusFixUnstated, "1.0-5",
			Counts{Packages: 1, FixUnstated: 1, PackagesWithFixUnstated: 1}, nil},
		{"unstated beside upstream", []vulnrecord.Record{rec("H", upstream, live)}, StatusFixUnstated, "1.0-5",
			Counts{Packages: 1, FixUnstated: 1, PackagesWithFixUnstated: 1}, nil},
		{"upstream beside a lower fix not released", []vulnrecord.Record{rec("I", edition, upstream)}, StatusFixUpstream, "1.4-1",
			Counts{Packages: 1, FixUpstream: 1, PackagesWithFixUpstream: 1}, nil},
		{"upstream alone", []vulnrecord.Record{rec("J", upstream)}, StatusFixUpstream, "1.4-1",
			Counts{Packages: 1, FixUpstream: 1, PackagesWithFixUpstream: 1},
			[]ProductFix{{Product: "Project", Fixed: []string{"1.4-1"}, Needs: "upstream"}}},
		{"not released alone", []vulnrecord.Record{rec("F", edition)}, StatusFixNotReleased, "1.3-1",
			Counts{Packages: 1, FixNotReleased: 1, PackagesWithFixNotReleased: 1},
			[]ProductFix{{Product: "Another edition", Fixed: []string{"1.3-1"}, Needs: "not released for this edition"}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := matched(t, "rpm", installed, tt.records...)
			if len(v.Packages) != 1 || len(v.Packages[0].Vulnerabilities) != 1 {
				t.Fatalf("matched %+v", v.Packages)
			}
			found := v.Packages[0].Vulnerabilities[0]
			if found.Status != tt.status || found.Fixed != tt.fixed {
				t.Errorf("%s fixed in %s, want %s fixed in %s", found.Status, found.Fixed, tt.status, tt.fixed)
			}
			if v.Counts != tt.counts {
				t.Errorf("counts %+v, want %+v", v.Counts, tt.counts)
			}
			if tt.products != nil && !reflect.DeepEqual(found.Advisories[0].Products, tt.products) {
				t.Errorf("products %+v, want %+v", found.Advisories[0].Products, tt.products)
			}
		})
	}
	cleared := matched(t, "rpm", []softwarelist.SoftwareEntry{{Name: "openssl", Version: "1.1-1", Manager: "rpm"}}, rec("D", carried, eus))
	if len(cleared.Packages) != 0 {
		t.Errorf("a subscription's fix installed: %+v", cleared.Packages)
	}
	if past := matched(t, "rpm", []softwarelist.SoftwareEntry{{Name: "openssl", Version: "1.3-1", Manager: "rpm"}}, rec("G", edition)); len(past.Packages) != 0 {
		t.Errorf("a fix not released for this edition, installed: %+v", past.Packages)
	}
}

// A product whose fix is not released for the host's edition is named after
// those whose fix the host can get, the release's own, then a subscription's,
// then one published upstream, whatever order the records give them in.
func TestNotReleasedNamedLast(t *testing.T) {
	found := Vulnerability{Status: StatusFixAvailable, Fixed: "1.3-1", Advisories: []Advisory{{ID: "R", Fixed: []string{"1.3-1"}, Products: []ProductFix{
		{Product: "Another edition", Fixed: []string{"1.3-1"}, Needs: needsNotReleased},
		{Product: "Project", Fixed: []string{"1.3-1"}, Needs: needsUpstream},
		{Product: "EUS", Fixed: []string{"1.3-1"}, Needs: needsSubscription},
		{Product: "Own", Fixed: []string{"1.3-1"}},
	}}}}
	want := []string{"Own", "EUS (a subscription)", "Project (upstream)", "Another edition (not released for this edition)"}
	if got := found.FixedFor(); !slices.Equal(got, want) {
		t.Errorf("the fix is published for %q, want %q", got, want)
	}
}

// A fix not released for the host's edition is counted by package under its
// own heading, with nothing after the count since nothing gives it to the
// host, and in the counts line, the summary, and the JSON.
func TestFixNotReleasedText(t *testing.T) {
	r := record("KB1", []string{"CVE-2026-71"}, "openssl")
	r.Affected = []vulnrecord.Affected{{Package: "openssl", Ecosystem: "Another edition", ByProduct: true, Terms: vulnrecord.NotReleased,
		Ranges: [][]vulnrecord.Bound{events("introduced", "0", "fixed", "1.3-1")}}}
	v := matched(t, "rpm", []softwarelist.SoftwareEntry{{Name: "openssl", Version: "1.0-1", Manager: "rpm"}}, r)
	var b strings.Builder
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"1 with a fix not released for this edition in 1 package",
		"\nFix not released for this edition, by package:\n  openssl 1.0-1: 1\n",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the text lacks %q:\n%s", want, b.String())
		}
	}
	if got := v.Summary(); !strings.Contains(got, "1 with a fix not released for this edition") {
		t.Errorf("the summary is %q", got)
	}
	if got := v.Packages[0].Vulnerabilities[0].FixText(); got != "fixed in 1.3-1 for Another edition (not released for this edition)" {
		t.Errorf("the fix reads %q", got)
	}
	if asJSON, err := json.Marshal(v); err != nil || !strings.Contains(string(asJSON), `"fix_not_released":1,"packages_with_fix_not_released":1`) {
		t.Errorf("JSON %s, %v", asJSON, err)
	}
}

// Each record that names a vulnerability is listed with what it states of
// it, its own address, rating, fixed versions, and scores, beside the
// vulnerability's most severe rating and lowest fix, in the JSON as well.
func TestEachRecordIsListedWithWhatItStates(t *testing.T) {
	one := record("ALSA-1", []string{"CVE-2026-50"}, "openssl", events("introduced", "0", "fixed", "1.2-1"))
	one.Advisory, one.Rating = "https://errata.example/ALSA-1", "Important"
	two := record("ALSA-2", []string{"CVE-2026-50"}, "openssl", events("introduced", "0", "fixed", "1.3-1"))
	two.Advisory, two.Rating, two.Scores = "https://errata.example/ALSA-2", "Moderate", nil
	v := matched(t, "dpkg", []softwarelist.SoftwareEntry{{Name: "openssl", Version: "1.0-1", Manager: "dpkg"}}, one, two)
	if len(v.Packages) != 1 || len(v.Packages[0].Vulnerabilities) != 1 {
		t.Fatalf("matched %+v", v.Packages)
	}
	found := v.Packages[0].Vulnerabilities[0]
	want := []Advisory{
		{ID: "ALSA-1", Address: "https://errata.example/ALSA-1", Severity: Severity{Label: "Important", Level: LevelHigh, Basis: basisRating}, Fixed: []string{"1.2-1"}, Scores: one.Scores},
		{ID: "ALSA-2", Address: "https://errata.example/ALSA-2", Severity: Severity{Label: "Moderate", Level: LevelMedium, Basis: basisRating}, Fixed: []string{"1.3-1"}},
	}
	if !reflect.DeepEqual(found.Advisories, want) {
		t.Errorf("advisories %+v, want %+v", found.Advisories, want)
	}
	if found.Severity.Label != "Important" || found.Fixed != "1.2-1" || !slices.Equal(found.Records, []string{"ALSA-1", "ALSA-2"}) {
		t.Errorf("the vulnerability is %+v", found)
	}
	data, err := json.Marshal(found)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"advisories":[{"id":"ALSA-1","address":"https://errata.example/ALSA-1","severity":{"label":"Important","level":"high","basis":"advisory rating"},"fixed":["1.2-1"]`) {
		t.Errorf("the JSON is %s", data)
	}
}

// Where the records of a vulnerability rate it differently, the text names
// each record with its rating, in the lines of fixes available and of fixes
// with no version stated alike; where they agree, it names them as before.
func TestRecordsThatDisagreeAreNamedWithTheirRatings(t *testing.T) {
	rated := func(id, cve, rating, fixed string) vulnrecord.Record {
		bounds := events("introduced", "0", "fixed", fixed)
		if fixed == "" {
			bounds = events("introduced", "0")
		}
		r := record(id, []string{cve}, "openssl", bounds)
		r.Rating = rating
		if fixed == "" {
			r.Claim = vulnrecord.FixUnversioned
		}
		return r
	}
	v := matched(t, "dpkg", []softwarelist.SoftwareEntry{{Name: "openssl", Version: "1.0-1", Manager: "dpkg"}},
		rated("ALSA-1", "CVE-2026-51", "Important", "1.2-1"), rated("ALSA-2", "CVE-2026-51", "Moderate", "1.3-1"),
		rated("ALSA-3", "CVE-2026-52", "Important", "1.2-1"), rated("ALSA-4", "CVE-2026-52", "Important", "1.3-1"),
		rated("KB1", "CVE-2026-53", "Important", ""), rated("KB2", "CVE-2026-53", "Low", ""))
	var b strings.Builder
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"CVE-2026-51          openssl 1.0-1, fixed in 1.2-1; named by ALSA-1 (Important), ALSA-2 (Moderate)\n",
		"CVE-2026-52          openssl 1.0-1, fixed in 1.2-1; named by ALSA-3, ALSA-4\n",
		"CVE-2026-53          openssl 1.0-1, KB1 (Important), KB2 (Low)\n",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the text lacks %q:\n%s", want, b.String())
		}
	}
}

// A record whose ranges the version is outside, as one of another series,
// neither names the vulnerability nor rates it, beside one that holds it.
func TestRecordOutsideTheVersionIsNotNoted(t *testing.T) {
	holds := record("ALSA-1", []string{"CVE-2026-54"}, "openssl", events("introduced", "0", "fixed", "1.2-1"))
	holds.Rating = "Moderate"
	other := record("ALSA-2", []string{"CVE-2026-54"}, "openssl", events("introduced", "2.0-1", "fixed", "2.1-1"))
	other.Rating, other.Description = "Critical", vulnrecord.Text{Text: "of the other series"}
	v := matched(t, "dpkg", []softwarelist.SoftwareEntry{{Name: "openssl", Version: "1.0-1", Manager: "dpkg"}}, holds, other)
	if len(v.Packages) != 1 || len(v.Packages[0].Vulnerabilities) != 1 {
		t.Fatalf("matched %+v", v.Packages)
	}
	found := v.Packages[0].Vulnerabilities[0]
	if !slices.Equal(found.Records, []string{"ALSA-1"}) || len(found.Advisories) != 1 || found.Severity.Label != "Moderate" || len(found.OtherSeverities) != 0 ||
		slices.ContainsFunc(found.Descriptions, func(d Description) bool { return d.Text == "of the other series" }) {
		t.Errorf("the vulnerability is %+v", found)
	}
}

// A version that cannot be ordered is not matched, with the reason, and is
// never called affected or clean; a manager with no known order is refused.
func TestMatchCannotCompare(t *testing.T) {
	v := matched(t, "apk", []softwarelist.SoftwareEntry{{Name: "busybox", Version: "", Manager: "apk", Source: "busybox"}},
		record("ALPINE-CVE-2026-1", []string{"CVE-2026-1"}, "busybox", events("introduced", "0", "fixed", "1.36.1-r20")))
	if len(flatten(v)) != 0 || len(v.NotMatched) != 1 || !strings.Contains(v.NotMatched[0].Reason, "cannot be compared") {
		t.Errorf("an empty version: %+v, %+v", flatten(v), v.NotMatched)
	}
	if _, err := New("pacman", vulnrecord.FixClears, nil, nil, ""); err == nil {
		t.Error("a manager with no known order was matched")
	}
}

// The text section gives the counts, each vulnerability with a fix available
// with the records that name it, the unfixed counted by package, and those
// not matched; with no match made, why.
func TestWriteText(t *testing.T) {
	v := View{Use: dataset.Use{Provenance: dataset.Provenance{ID: "osv-ubuntu", Version: "Ubuntu:22.04", DataDate: "2026-11-24", State: dataset.StateCurrent}}, Order: "dpkg",
		Packages: []PackageMatches{{Package: "openssl", Installed: "3.0.2-1", Vulnerabilities: []Vulnerability{
			{ID: "CVE-2026-1", Status: StatusFixAvailable, Fixed: "3.0.2-2", Severity: Severity{Label: "medium", Level: LevelMedium, Basis: "Ubuntu priority"},
				Records: []string{"UBUNTU-CVE-2026-1", "USN-1-1"}},
			{ID: "CVE-2026-2", Status: StatusUnfixed},
			{ID: "CVE-2026-3", Status: StatusUnfixed},
		}}},
		NotMatched: []NotMatched{{ID: "CVE-2026-4", Package: "nodejs", Installed: "x", Reason: "a module build"}},
		Installed:  3, NotCovered: 1}
	v.count()
	var b strings.Builder
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Matched against osv-ubuntu, Ubuntu:22.04, data of 2026-11-24, current",
		"3 packages matched: 1 vulnerability with a fix available in 1 package, 2 unfixed in 1 package, 1 pair not matched, 1 package no record covers",
		"medium          CVE-2026-1           openssl 3.0.2-1, fixed in 3.0.2-2; named by UBUNTU-CVE-2026-1, USN-1-1\n",
		"openssl 3.0.2-1: 2 unfixed",
		"CVE-2026-4           nodejs x: a module build",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the text lacks %q:\n%s", want, b.String())
		}
	}
	if strings.Contains(b.String(), "CVE-2026-2") {
		t.Errorf("an unfixed vulnerability was listed:\n%s", b.String())
	}

	b.Reset()
	if err := WriteText(&b, View{Use: dataset.Use{NotDone: "no OSV dataset is held for this host; run owatch data refresh"}}); err != nil || !strings.HasPrefix(b.String(), "Matching was not done: no OSV dataset") {
		t.Errorf("a match not made wrote %q, %v", b.String(), err)
	}
}

// The text report gives each unit of the host's system its own line, with
// what was found in it or that nothing was, and leaves out the packages' line
// when the match judged the system alone.
func TestWriteTextSystem(t *testing.T) {
	const windows = "Microsoft Windows 11 Home"
	use := dataset.Use{Provenance: dataset.Provenance{ID: "msrc", Version: "Windows 11 Version 26H2 for x64-based Systems", DataDate: "2026-11-10", State: dataset.StateCurrent}}
	affected := View{Use: use, Order: "windows", Systems: []System{{Name: windows, Installed: "10.0.26300.9711"}},
		Packages: []PackageMatches{{Package: windows, Installed: "10.0.26300.9711", System: true, Vulnerabilities: []Vulnerability{
			{ID: "CVE-2026-1", Status: StatusFixAvailable, Fixed: "10.0.26300.9974", Severity: Severity{Label: "Important", Level: LevelHigh, Basis: "Microsoft severity"}},
		}}}}
	affected.count()
	clean := View{Use: use, Order: "windows", Systems: []System{{Name: windows, Installed: "10.0.26300.10075"}}, Packages: []PackageMatches{}}
	clean.count()
	for _, tt := range []struct {
		name string
		v    View
		want string
	}{
		{"affected", affected, "The system, Microsoft Windows 11 Home 10.0.26300.9711: 1 vulnerability with a fix available, 0 unfixed"},
		{"clean", clean, "The system, Microsoft Windows 11 Home 10.0.26300.10075: no vulnerability matched; this does not say it has none"},
	} {
		var b strings.Builder
		if err := WriteText(&b, tt.v); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), tt.want) || strings.Contains(b.String(), "packages matched") {
			t.Errorf("%s: the text lacks %q or counts packages:\n%s", tt.name, tt.want, b.String())
		}
	}
}

// What the match found in a unit of the host's system is one sentence every
// view states, and a section that lists vulnerabilities of one status names
// the units they are in: the packages counted, the system, or both.
func TestListedUnits(t *testing.T) {
	const windows = "Microsoft Windows 11 Home"
	unversioned := func(id string) Vulnerability {
		return Vulnerability{ID: id, Status: StatusUnversioned, Records: []string{"KB5132043"}}
	}
	system := PackageMatches{Package: windows, Installed: "10.0.26300.10075", System: true, Vulnerabilities: []Vulnerability{unversioned("CVE-2026-1")}}
	pkg := func(name string) PackageMatches {
		return PackageMatches{Package: name, Installed: "1.0", Vulnerabilities: []Vulnerability{unversioned("CVE-2026-2")}}
	}
	use := dataset.Use{Provenance: dataset.Provenance{ID: "msrc-windows", Version: "10.0.26300 x64 client", DataDate: "2026-11-10", State: dataset.StateCurrent}}
	for name, tt := range map[string]struct {
		packages []PackageMatches
		want     string
	}{
		"the system":               {[]PackageMatches{system}, "No fixed version stated, 1 vulnerability in the system;"},
		"packages":                 {[]PackageMatches{pkg("a"), pkg("b")}, "No fixed version stated, 2 vulnerabilities in 2 packages;"},
		"a package and the system": {[]PackageMatches{system, pkg("a")}, "No fixed version stated, 2 vulnerabilities in 1 package and the system;"},
		"beside another status": {[]PackageMatches{pkg("a"), {Package: "b", Installed: "2.0", Vulnerabilities: []Vulnerability{{ID: "CVE-2026-3", Status: StatusFixAvailable, Fixed: "2.1"}}}},
			"No fixed version stated, 1 vulnerability in 1 package;"},
	} {
		v := View{Use: use, Order: "windows", Systems: []System{{Name: windows, Installed: "10.0.26300.10075"}}, Packages: tt.packages}
		v.count()
		var b strings.Builder
		if err := WriteText(&b, v); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), tt.want) {
			t.Errorf("%s: the text lacks %q:\n%s", name, tt.want, b.String())
		}
	}
	v := View{Use: use, Order: "windows", Systems: []System{{Name: windows, Installed: "10.0.26300.10075"}}, Packages: []PackageMatches{system}}
	v.count()
	if got := v.SystemFound(v.Systems[0]); got != "0 vulnerabilities with a fix available, 0 unfixed, 1 with no fixed version stated" {
		t.Errorf("found in the system: %q", got)
	}
	if got := v.SystemFound(System{Name: windows, Installed: "10.0.26300.9711"}); got != "no vulnerability matched; this does not say it has none" {
		t.Errorf("found in a unit not matched: %q", got)
	}
}

// catalog is a catalog of known-exploited vulnerabilities listing the
// identifiers it holds.
type catalog map[string]kev.Entry

func (c catalog) Entry(id string) (kev.Entry, bool) {
	e, ok := c[id]
	return e, ok
}

// kevData is the provenance of a catalog read at its date.
var kevData = dataset.Use{Provenance: dataset.Provenance{ID: "kev", Version: "2026.11.23", DataDate: "2026-11-23", State: dataset.StateCurrent, Attribution: "Attributed as the catalog asks."}}

// exploitedView is a match of two packages, openssl with a low fix, a high
// fix, and a critical unfixed, and bash with a medium fix, before any is
// marked.
func exploitedView() View {
	sev := func(level string) Severity { return Severity{Label: level, Level: level, Basis: "Ubuntu priority"} }
	v := View{Use: dataset.Use{Provenance: dataset.Provenance{ID: "osv-ubuntu", Version: "Ubuntu:22.04"}}, Packages: []PackageMatches{
		{Package: "bash", Installed: "5.1", Vulnerabilities: []Vulnerability{
			{ID: "CVE-2026-10", Status: StatusFixAvailable, Fixed: "5.2", Severity: sev(LevelMedium)},
		}},
		{Package: "openssl", Installed: "3.0.2-1", Vulnerabilities: []Vulnerability{
			{ID: "CVE-2026-1", Status: StatusFixAvailable, Fixed: "3.0.2-2", Severity: sev(LevelHigh)},
			{ID: "CVE-2026-2", Status: StatusFixAvailable, Fixed: "3.0.2-2", Severity: sev(LevelLow)},
			{ID: "CVE-2026-3", Status: StatusUnfixed, Severity: sev(LevelCritical)},
		}},
	}, Installed: 2}
	v.count()
	return v
}

// The catalog marks what it lists and nothing else, and a package's
// vulnerabilities known to be exploited come first, the most severe first,
// then the rest. The counts include those known exploited.
func TestMarkExploited(t *testing.T) {
	v := exploitedView()
	v.MarkExploited(catalog{
		"CVE-2026-2": {Added: "2026-11-20", Due: "2026-12-11", Ransomware: "Known"},
		"CVE-2026-3": {Added: "2026-11-21", Due: "2026-12-12", Ransomware: "Unknown"},
	}, kevData)

	var order []string
	for _, found := range v.Packages[1].Vulnerabilities {
		order = append(order, found.ID)
	}
	if got := strings.Join(order, ","); got != "CVE-2026-3,CVE-2026-2,CVE-2026-1" {
		t.Errorf("openssl's vulnerabilities are in the order %s, want the critical and the low known exploited, then the high", got)
	}
	if e := v.Packages[1].Vulnerabilities[1].KnownExploited; e == nil || e.Added != "2026-11-20" || e.Ransomware != "Known" {
		t.Errorf("CVE-2026-2 is marked %+v", e)
	}
	if v.Packages[1].Vulnerabilities[2].KnownExploited != nil || v.Packages[0].Vulnerabilities[0].KnownExploited != nil {
		t.Error("a vulnerability the catalog does not list was marked")
	}
	if v.Counts.KnownExploited != 2 || v.Counts.FixAvailable != 3 || v.Counts.Unfixed != 1 {
		t.Errorf("counts %+v", v.Counts)
	}
	if v.KnownExploited == nil || *v.KnownExploited != kevData {
		t.Errorf("the view names the catalog's data as %+v", v.KnownExploited)
	}
}

// predictions is a scores file holding the predictions it is given.
type predictions map[string]epss.Prediction

func (p predictions) Prediction(id string) (epss.Prediction, bool) {
	found, ok := p[id]
	return found, ok
}

// epssData is the provenance of a scores file read at its date.
var epssData = dataset.Use{Provenance: dataset.Provenance{ID: "epss", Version: "v2026.06.15", DataDate: "2026-11-23", State: dataset.StateCurrent, Attribution: "Attributed as FIRST asks."}}

// Scoring gives each scored vulnerability its prediction and no other, and
// the view names the file read, or why none was.
func TestMarkPredicted(t *testing.T) {
	v := exploitedView()
	v.MarkPredicted(predictions{"CVE-2026-1": {Score: 0.4, Percentile: 0.97}}, epssData)
	for _, pkg := range v.Packages {
		for _, found := range pkg.Vulnerabilities {
			switch p := found.ExploitPrediction; {
			case found.ID == "CVE-2026-1" && (p == nil || *p != epss.Prediction{Score: 0.4, Percentile: 0.97}):
				t.Errorf("CVE-2026-1 is scored %+v", p)
			case found.ID != "CVE-2026-1" && p != nil:
				t.Errorf("%s, which the file does not score, is scored %+v", found.ID, p)
			}
		}
	}
	if v.ExploitPrediction == nil || *v.ExploitPrediction != epssData {
		t.Errorf("the view names the file as %+v", v.ExploitPrediction)
	}
}

// details is a dataset stating the detail it is given.
type details map[string]vulnrecord.Detail

func (d details) Detail(id string) (vulnrecord.Detail, bool) {
	found, ok := d[id]
	return found, ok
}

// listData is the provenance of the CVE list read at its date.
var listData = dataset.Use{Provenance: dataset.Provenance{ID: "cve-list", Version: "cve_2026-11-21_0600Z", DataDate: "2026-11-21", State: dataset.StateCurrent, Attribution: "Attributed as the CVE Program asks."}}

// Detailing gives each vulnerability the dataset states something of its
// detail and no other, leaves the order and the counts as they were, and the
// view names each dataset read, or why one was not.
func TestMarkDetailed(t *testing.T) {
	v := exploitedView()
	counts := v.Counts
	want := vulnrecord.Detail{Files: []string{"ssl/t1_lib.c"}, CWE: []string{"CWE-125"},
		Workarounds: []vulnrecord.Text{{Text: "Disable the heartbeat.", Address: "https://records.example/CVE-2026-1"}}}
	v.MarkDetailed(details{"CVE-2026-1": want, "CVE-2026-2": {}}, listData)
	for _, pkg := range v.Packages {
		for _, found := range pkg.Vulnerabilities {
			switch d := found.Detail; {
			case found.ID == "CVE-2026-1" && (d == nil || !reflect.DeepEqual(*d, want)):
				t.Errorf("CVE-2026-1 is detailed %+v", d)
			case found.ID != "CVE-2026-1" && d != nil:
				t.Errorf("%s, which the dataset states nothing of, is detailed %+v", found.ID, d)
			}
		}
	}
	if len(v.Detail) != 1 || v.Detail[0] != listData {
		t.Errorf("the view names the dataset as %+v", v.Detail)
	}
	if v.Counts != counts {
		t.Errorf("detailing changed the counts to %+v", v.Counts)
	}
	var order []string
	for _, found := range v.Packages[1].Vulnerabilities {
		order = append(order, found.ID)
	}
	if got := strings.Join(order, ","); got != "CVE-2026-1,CVE-2026-2,CVE-2026-3" {
		t.Errorf("detailing put openssl's vulnerabilities in the order %s", got)
	}

	v.MarkDetailed(details{}, dataset.Use{Provenance: dataset.Provenance{ID: "another"}, NotDone: "another is not held"})
	if len(v.Detail) != 2 || v.Detail[1].NotDone != "another is not held" || v.Packages[1].Vulnerabilities[0].Detail == nil {
		t.Errorf("a second dataset, not read, left the view naming %+v", v.Detail)
	}
}

// A vulnerability carries what its records state of its detail, the records
// of one vulnerability together and each thing once, and none where they
// state none; a dataset read for detail adds to it what the records do not
// state, after it, and takes nothing from it; and a record's own detail is
// left as it gave it.
func TestRecordsDetail(t *testing.T) {
	entries := []softwarelist.SoftwareEntry{{Name: "curl", Version: "1.0-1", Manager: softwarelist.ManagerDpkg}}
	page := "https://pages.example/CVE-2026-1"
	first := said("KB1", "", "", false, "CVE-2026-1")
	first.Detail = vulnrecord.Detail{Components: []string{"Windows Kernel"}, CWE: []string{"CWE-416"},
		Mitigations: []vulnrecord.Text{{Text: "Off by default.", Address: page}}}
	second := said("KB2", "", "", false, "CVE-2026-1")
	second.Detail = vulnrecord.Detail{Components: []string{"Windows Kernel"}, CWE: []string{"CWE-416", "CWE-125"},
		Workarounds: []vulnrecord.Text{{Text: "Stop the service.", Address: page}}}
	twice := second
	twice.Affected = append(twice.Affected, twice.Affected[0])
	plain := said("A-1", "", "", false, "CVE-2026-2")
	v := matched(t, softwarelist.ManagerDpkg, entries, first, twice, plain)
	stated := map[string]*vulnrecord.Detail{}
	for _, m := range v.InOrder() {
		stated[m.Vulnerability.ID] = m.Vulnerability.Detail
	}
	own := vulnrecord.Detail{Components: []string{"Windows Kernel"}, CWE: []string{"CWE-416", "CWE-125"},
		Mitigations: []vulnrecord.Text{{Text: "Off by default.", Address: page}}, Workarounds: []vulnrecord.Text{{Text: "Stop the service.", Address: page}}}
	if d := stated["CVE-2026-1"]; d == nil || !reflect.DeepEqual(*d, own) {
		t.Errorf("CVE-2026-1 is detailed %+v, want %+v", d, own)
	}
	if d, ok := stated["CVE-2026-2"]; !ok || d != nil {
		t.Errorf("CVE-2026-2, whose record states no detail, is detailed %+v, matched %t", d, ok)
	}

	v.MarkDetailed(details{
		"CVE-2026-1": {Files: []string{"ntoskrnl.exe"}, CWE: []string{"CWE-125", "CWE-787"}, Workarounds: []vulnrecord.Text{{Text: "Stop the service.", Address: "https://records.example/1"}}},
		"CVE-2026-2": {CWE: []string{"CWE-79"}},
	}, listData)
	both := vulnrecord.Detail{Files: []string{"ntoskrnl.exe"}, Components: []string{"Windows Kernel"}, CWE: []string{"CWE-416", "CWE-125", "CWE-787"},
		Mitigations: []vulnrecord.Text{{Text: "Off by default.", Address: page}},
		Workarounds: []vulnrecord.Text{{Text: "Stop the service.", Address: page}}}
	for _, m := range v.InOrder() {
		switch d := m.Vulnerability.Detail; {
		case m.Vulnerability.ID == "CVE-2026-1" && (d == nil || !reflect.DeepEqual(*d, both)):
			t.Errorf("CVE-2026-1 is detailed %+v,\nwant %+v", d, both)
		case m.Vulnerability.ID == "CVE-2026-2" && (d == nil || !reflect.DeepEqual(*d, vulnrecord.Detail{CWE: []string{"CWE-79"}})):
			t.Errorf("CVE-2026-2 is detailed %+v", d)
		}
	}
	if !reflect.DeepEqual(first.Detail.CWE, []string{"CWE-416"}) || len(second.Detail.Workarounds) != 1 || len(second.Detail.CWE) != 2 {
		t.Errorf("the records' own detail was changed: %+v, %+v", first.Detail, second.Detail)
	}

	v.MarkDetailed(details{}, dataset.Use{Provenance: dataset.Provenance{ID: "another"}, NotDone: "another is not held"})
	for _, m := range v.InOrder() {
		if d := m.Vulnerability.Detail; m.Vulnerability.ID == "CVE-2026-1" && (d == nil || !reflect.DeepEqual(*d, both)) {
			t.Errorf("a dataset not read left CVE-2026-1 detailed %+v", d)
		}
	}
}

// A report writes a vulnerability's detail under detail with the keys the
// dataset keeps it by, each only where something is stated, nothing of a
// vulnerability with none, and the datasets read for it under detail_data.
func TestDetailIsWritten(t *testing.T) {
	v := exploitedView()
	v.MarkDetailed(details{"CVE-2026-1": {Files: []string{"ssl/t1_lib.c"}, CWE: []string{"CWE-125"},
		Workarounds: []vulnrecord.Text{{Text: "Disable the heartbeat:\n  heartbeat = off", By: "Red Hat", Address: "https://records.example/CVE-2026-1"}}}}, listData)
	const keys = `"detail":{"files":["ssl/t1_lib.c"],"cwe":["CWE-125"],"workarounds":[{"text":"Disable the heartbeat:\n  heartbeat = off","by":"Red Hat","address":"https://records.example/CVE-2026-1"}]}`
	const yamlKeys = "detail:\n    files:\n        - ssl/t1_lib.c\n    cwe:\n        - CWE-125\n    workarounds:\n        - text: |-\n            Disable the heartbeat:\n              heartbeat = off\n          by: Red Hat\n          address: https://records.example/CVE-2026-1\n"
	detailed, plain := v.Packages[1].Vulnerabilities[0], v.Packages[1].Vulnerabilities[1]
	if data, err := json.Marshal(detailed); err != nil || !strings.Contains(string(data), keys) {
		t.Errorf("JSON %s, %v, want %s", data, err, keys)
	}
	if data, err := yaml.Marshal(detailed); err != nil || !strings.Contains(string(data), yamlKeys) {
		t.Errorf("YAML %s, %v, want %s", data, err, yamlKeys)
	}
	for want, one := range map[string]vulnrecord.Detail{
		"files:\n    - a.c\n":                     {Files: []string{"a.c"}},
		"components:\n    - tls\n":                {Components: []string{"tls"}},
		"routines:\n    - read\n":                 {Routines: []string{"read"}},
		"cwe:\n    - CWE-125\n":                   {CWE: []string{"CWE-125"}},
		"capec:\n    - CAPEC-100\n":               {CAPEC: []string{"CAPEC-100"}},
		"mitigations:\n    - text: Off.\n":        {Mitigations: []vulnrecord.Text{{Text: "Off."}}},
		"workarounds:\n    - text: Disable it.\n": {Workarounds: []vulnrecord.Text{{Text: "Disable it."}}},
		"solutions:\n    - text: Update.\n":       {Solutions: []vulnrecord.Text{{Text: "Update."}}},
	} {
		if data, err := yaml.Marshal(one); err != nil || string(data) != want {
			t.Errorf("YAML writes %+v as %q, %v, want %q alone", one, data, err, want)
		}
	}
	for _, marshal := range []func(any) ([]byte, error){json.Marshal, yaml.Marshal} {
		if data, err := marshal(plain); err != nil || strings.Contains(string(data), "detail") {
			t.Errorf("a vulnerability with no detail is written %s, %v", data, err)
		}
		if data, err := marshal(v); err != nil || !strings.Contains(string(data), "detail_data") || !strings.Contains(string(data), "Attributed as the CVE Program asks.") {
			t.Errorf("the view does not name the dataset its detail is from: %s, %v", data, err)
		}
		if data, err := marshal(exploitedView()); err != nil || strings.Contains(string(data), "detail") {
			t.Errorf("a view not detailed is written %s, %v", data, err)
		}
	}
}

// Every view orders vulnerabilities by one rule, the known exploited first,
// then severity, then the EPSS score, the highest first and none last, then a
// fix available ahead of the unfixed, then the identifier: each package's own
// list, the list across packages, and the text report's blocks.
func TestOnePrecedence(t *testing.T) {
	sev := func(level string) Severity { return Severity{Label: level, Level: level, Basis: "Ubuntu priority"} }
	fix := func(id, level string) Vulnerability {
		return Vulnerability{ID: id, Status: StatusFixAvailable, Fixed: "2", Severity: sev(level)}
	}
	unfixed := func(id, level string) Vulnerability {
		return Vulnerability{ID: id, Status: StatusUnfixed, Severity: sev(level)}
	}
	v := View{Use: dataset.Use{Provenance: dataset.Provenance{ID: "osv-ubuntu"}}, Packages: []PackageMatches{
		{Package: "a", Installed: "1", Vulnerabilities: []Vulnerability{
			fix("CVE-2026-20", LevelHigh), fix("CVE-2026-21", LevelHigh), unfixed("CVE-2026-12", LevelCritical), fix("CVE-2026-13", LevelLow)}},
		{Package: "b", Installed: "1", Vulnerabilities: []Vulnerability{
			fix("CVE-2026-31", LevelCritical), unfixed("CVE-2026-32", LevelHigh), fix("CVE-2026-22", LevelHigh)}},
	}, Installed: 2}
	v.MarkExploited(catalog{"CVE-2026-13": {}, "CVE-2026-32": {}}, kevData)
	v.MarkPredicted(predictions{"CVE-2026-12": {Score: 0.9}, "CVE-2026-31": {Score: 0.2}, "CVE-2026-22": {Score: 0.5}, "CVE-2026-21": {Score: 0.1}}, epssData)

	ids := func(vulns []Vulnerability) string {
		var out []string
		for _, found := range vulns {
			out = append(out, found.ID)
		}
		return strings.Join(out, ",")
	}
	for i, want := range []string{"CVE-2026-13,CVE-2026-12,CVE-2026-21,CVE-2026-20", "CVE-2026-32,CVE-2026-31,CVE-2026-22"} {
		if got := ids(v.Packages[i].Vulnerabilities); got != want {
			t.Errorf("package %s lists %s, want %s", v.Packages[i].Package, got, want)
		}
	}
	var across []Vulnerability
	for _, l := range v.InOrder() {
		across = append(across, l.Vulnerability)
	}
	if got, want := ids(across), "CVE-2026-32,CVE-2026-13,CVE-2026-12,CVE-2026-31,CVE-2026-22,CVE-2026-21,CVE-2026-20"; got != want {
		t.Errorf("across packages %s, want %s", got, want)
	}

	var b strings.Builder
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	var listed []string
	for _, line := range strings.Split(b.String(), "\n") {
		if at := slices.IndexFunc(strings.Fields(line), func(f string) bool { return strings.HasPrefix(f, "CVE-") }); at >= 0 {
			listed = append(listed, strings.Fields(line)[at])
		}
	}
	if got, want := strings.Join(listed, ","), "CVE-2026-32,CVE-2026-13,CVE-2026-31,CVE-2026-22,CVE-2026-21,CVE-2026-20"; got != want {
		t.Errorf("the text lists %s, want %s:\n%s", got, want, b.String())
	}
}

// A vulnerability carries each publisher of its records that states it is
// exploited, once, and none where none does; such a statement is counted
// apart from the catalog's, and neither marks, counts, nor orders a
// vulnerability as the catalog does.
func TestStatedExploited(t *testing.T) {
	entries := []softwarelist.SoftwareEntry{{Name: "curl", Version: "1.0-1", Manager: softwarelist.ManagerDpkg}}
	stated := func(id, by string, cve string) vulnrecord.Record {
		r := said(id, "", "", false, cve)
		r.ExploitedPer = by
		return r
	}
	twice := stated("KB3", "Microsoft", "CVE-2026-1")
	twice.Affected = append(twice.Affected, twice.Affected[0])
	v := matched(t, softwarelist.ManagerDpkg, entries,
		stated("KB1", "Microsoft", "CVE-2026-1"), stated("KB2", "Another", "CVE-2026-1"), twice, stated("KB4", "", "CVE-2026-1"),
		stated("A-1", "", "CVE-2026-0"), stated("B-1", "", "CVE-2026-2"))
	var got []string
	for _, m := range v.InOrder() {
		got = append(got, m.Vulnerability.ID+" "+strings.Join(m.Vulnerability.StatedExploitedBy, ","))
		if m.Vulnerability.KnownExploited != nil {
			t.Errorf("%s is marked as the catalog lists one", m.Vulnerability.ID)
		}
		if m.Vulnerability.ID != "CVE-2026-1" && m.Vulnerability.StatedExploitedBy != nil {
			t.Errorf("%s, which no publisher states is exploited, holds %#v", m.Vulnerability.ID, m.Vulnerability.StatedExploitedBy)
		}
	}
	if want := []string{"CVE-2026-0 ", "CVE-2026-1 Microsoft,Another", "CVE-2026-2 "}; !slices.Equal(got, want) {
		t.Errorf("stated %q, want %q in the order of a match no publisher's statement changes", got, want)
	}
	if v.Counts.StatedExploited != 1 || v.Counts.KnownExploited != 0 || v.Packages[0].Tally().Stated != 1 || v.Packages[0].Tally().Known != 0 {
		t.Errorf("counts %+v, tally %+v; want 1 stated and none known", v.Counts, v.Packages[0].Tally())
	}
	v.MarkExploited(catalog{"CVE-2026-2": {Added: "2026-11-20"}}, kevData)
	if v.Counts.StatedExploited != 1 || v.Counts.KnownExploited != 1 || v.InOrder()[0].Vulnerability.ID != "CVE-2026-2" {
		t.Errorf("with the catalog read: counts %+v, first %s; want 1 stated, 1 known, and the catalog's first", v.Counts, v.InOrder()[0].Vulnerability.ID)
	}
}

// The text lists the vulnerabilities a publisher states are exploited under
// a heading of their own that says whose statement it is, after the
// catalog's list, each on a line that ends with who states it, fixed or not;
// one the catalog lists as well is in both lists; the catalog's list and
// count hold only what the catalog lists; and with none stated there is no
// such heading. A report writes who states it and the count under keys of
// their own, and neither where none is stated.
func TestWriteTextStatedExploited(t *testing.T) {
	v := exploitedView()
	openssl := v.Packages[1].Vulnerabilities
	openssl[1].StatedExploitedBy, openssl[2].StatedExploitedBy = []string{"Microsoft"}, []string{"Microsoft", "Another"}
	v.count()
	v.MarkExploited(catalog{"CVE-2026-3": {Added: "2026-11-21", Ransomware: "Unknown"}, "CVE-2026-10": {Added: "2026-11-19", Ransomware: "Unknown"}}, kevData)
	var b strings.Builder
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	want := "\n2 vulnerabilities known to be exploited, by kev, 2026.11.23, data of 2026-11-23, current:\n" +
		"  confirmed:\n" +
		"  critical        CVE-2026-3           openssl 3.0.2-1, unfixed; added 2026-11-21, ransomware use Unknown\n" +
		"  medium          CVE-2026-10          bash 5.1, fixed in 5.2; added 2026-11-19, ransomware use Unknown\n" +
		"  Attributed as the catalog asks.\n" +
		"\n2 vulnerabilities stated as exploited by their publishers, which is the publisher's own statement and not a catalog's:\n" +
		"  critical        CVE-2026-3           openssl 3.0.2-1, unfixed; stated by Microsoft, Another\n" +
		"  low             CVE-2026-2           openssl 3.0.2-1, fixed in 3.0.2-2; stated by Microsoft\n" +
		"\nFix available:\n"
	if !strings.Contains(b.String(), want) {
		t.Errorf("the text lacks\n%s\nin\n%s", want, b.String())
	}
	if got, want := v.Summary(), "matched against osv-ubuntu: 3 vulnerabilities with a fix available, 1 unfixed, 2 known exploited, 2 stated as exploited by their publishers"; got != want {
		t.Errorf("summary %q, want %q", got, want)
	}
	for name, marshal := range map[string]func(any) ([]byte, error){"JSON": json.Marshal, "YAML": yaml.Marshal} {
		data, err := marshal(v)
		text := strings.NewReplacer(`"`, "", " ", "", "\n", "").Replace(string(data))
		if err != nil || !strings.Contains(text, "stated_exploited_by:[Microsoft,Another]") && !strings.Contains(text, "stated_exploited_by:-Microsoft-Another") ||
			!strings.Contains(text, "known_exploited:2") || !strings.Contains(text, "stated_exploited:2") {
			t.Errorf("%s does not write who states it and the count apart from the catalog's: %s, %v", name, data, err)
		}
	}

	one := exploitedView()
	one.Packages[0].Vulnerabilities[0].StatedExploitedBy = []string{"Microsoft"}
	one.count()
	b.Reset()
	if err := WriteText(&b, one); err != nil || !strings.Contains(b.String(), "\n1 vulnerability stated as exploited by its publisher, which is the publisher's own statement and not a catalog's:\n"+
		"  medium          CVE-2026-10          bash 5.1, fixed in 5.2; stated by Microsoft\n") {
		t.Errorf("one stated, with no catalog read, wrote %q, %v", b.String(), err)
	}
	if got, want := one.Summary(), "matched against osv-ubuntu: 3 vulnerabilities with a fix available, 1 unfixed, 1 stated as exploited by its publisher"; got != want {
		t.Errorf("summary %q, want %q", got, want)
	}

	none := exploitedView()
	b.Reset()
	if err := WriteText(&b, none); err != nil || strings.Contains(b.String(), "stated") {
		t.Errorf("a match with none stated wrote %q, %v", b.String(), err)
	}
	for _, marshal := range []func(any) ([]byte, error){json.Marshal, yaml.Marshal} {
		if data, err := marshal(none); err != nil || strings.Contains(string(data), "stated_exploited") {
			t.Errorf("a match with none stated is written %s, %v", data, err)
		}
	}
}

// The text heads those known to be exploited by how sure it is that the
// version installed is affected, the surest first whatever the severity.
func TestWriteTextKnownExploitedByCertainty(t *testing.T) {
	critical := Severity{Label: "critical", Level: LevelCritical, Basis: "CVSS v3.1 base 9.8"}
	low := Severity{Label: "low", Level: LevelLow, Basis: "CVSS v3.1 base 3.1"}
	v := View{Packages: []PackageMatches{{Package: "bash", Installed: "5.1", Vulnerabilities: []Vulnerability{
		{ID: "CVE-2026-1", Status: StatusTracked, Severity: critical},
		{ID: "CVE-2026-2", Status: StatusUnconfirmed, Severity: critical},
		{ID: "CVE-2026-3", Status: StatusUnfixed, Severity: low},
	}}}}
	listed := kev.Entry{Added: "2026-11-20", Ransomware: "Known"}
	v.MarkExploited(catalog{"CVE-2026-1": listed, "CVE-2026-2": listed, "CVE-2026-3": listed}, kevData)
	var b strings.Builder
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	want := "  confirmed:\n" +
		"  low             CVE-2026-3           bash 5.1, unfixed; added 2026-11-20, ransomware use Known\n" +
		"  unconfirmed: product named, no version given:\n" +
		"  critical        CVE-2026-2           bash 5.1, unconfirmed; added 2026-11-20, ransomware use Known\n" +
		"  undetermined:\n" +
		"  critical        CVE-2026-1           bash 5.1, tracking bug open; added 2026-11-20, ransomware use Known\n"
	if !strings.Contains(b.String(), want) {
		t.Errorf("the text lacks\n%s\nin\n%s", want, b.String())
	}
}

// The text lists every vulnerability known to be exploited first and apart,
// fixed or not, the most severe first, with the records that name it where it
// has any, the catalog's data and attribution, and leaves them out of the list
// of the rest with a fix available. With none listed, or the catalog not read,
// it says so.
func TestWriteTextKnownExploited(t *testing.T) {
	v := exploitedView()
	openssl := v.Packages[1].Vulnerabilities
	openssl[1].Records, openssl[2].Records = []string{"USN-2-1"}, []string{"UBUNTU-CVE-2026-3"}
	v.MarkExploited(catalog{
		"CVE-2026-2":  {Added: "2026-11-20", Ransomware: "Known"},
		"CVE-2026-3":  {Added: "2026-11-21", Ransomware: "Unknown"},
		"CVE-2026-10": {Added: "2026-11-19", Ransomware: "Unknown"},
	}, kevData)
	var b strings.Builder
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	text := b.String()
	want := "\n3 vulnerabilities known to be exploited, by kev, 2026.11.23, data of 2026-11-23, current:\n" +
		"  confirmed:\n" +
		"  critical        CVE-2026-3           openssl 3.0.2-1, unfixed; named by UBUNTU-CVE-2026-3; added 2026-11-21, ransomware use Unknown\n" +
		"  medium          CVE-2026-10          bash 5.1, fixed in 5.2; added 2026-11-19, ransomware use Unknown\n" +
		"  low             CVE-2026-2           openssl 3.0.2-1, fixed in 3.0.2-2; named by USN-2-1; added 2026-11-20, ransomware use Known\n" +
		"  Attributed as the catalog asks.\n" +
		"\nFix available:\n" +
		"  high            CVE-2026-1           openssl 3.0.2-1, fixed in 3.0.2-2\n"
	if !strings.Contains(text, want) {
		t.Errorf("the text lacks\n%s\nin\n%s", want, text)
	}

	for name, c := range map[string]struct {
		catalog catalog
		use     dataset.Use
		want    string
	}{
		"none listed": {catalog{}, kevData, "\nNone is known to be exploited, by kev, 2026.11.23, data of 2026-11-23, current.\n"},
		"not read":    {catalog{}, dataset.Use{Provenance: dataset.Provenance{ID: "kev"}, NotDone: "kev is not held"}, "\nKnown exploitation was not read: kev is not held\n"},
	} {
		v := exploitedView()
		v.MarkExploited(c.catalog, c.use)
		b.Reset()
		if err := WriteText(&b, v); err != nil || !strings.Contains(b.String(), c.want) || !strings.Contains(b.String(), "high            CVE-2026-1") {
			t.Errorf("%s: wrote %q, %v, want %q", name, b.String(), err, c.want)
		}
	}
}

// With the scores read, the text names the file and its attribution, and each
// listed vulnerability carries its EPSS score after its severity, or a dash
// where the file gives none. With the scores not read, it says why, and no
// line carries the column, since a file not read scores nothing.
func TestWriteTextPredicted(t *testing.T) {
	v := exploitedView()
	v.MarkExploited(catalog{"CVE-2026-3": {Added: "2026-11-21", Ransomware: "Unknown"}}, kevData)
	v.MarkPredicted(predictions{"CVE-2026-3": {Score: 0.94321}, "CVE-2026-1": {Score: 0.00043}}, epssData)
	var b strings.Builder
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\nExploit prediction scored by epss, v2026.06.15, data of 2026-11-23, current.\n  Attributed as FIRST asks.\n",
		"  critical        EPSS 94.3%   CVE-2026-3           openssl 3.0.2-1, unfixed; added 2026-11-21, ransomware use Unknown\n",
		"  high            EPSS 0.043%  CVE-2026-1           openssl 3.0.2-1, fixed in 3.0.2-2\n",
		"  medium          EPSS -       CVE-2026-10          bash 5.1, fixed in 5.2\n",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the text lacks %q:\n%s", want, b.String())
		}
	}

	v = exploitedView()
	v.MarkPredicted(predictions{}, dataset.Use{Provenance: dataset.Provenance{ID: "epss"}, NotDone: "epss is not held"})
	b.Reset()
	if err := WriteText(&b, v); err != nil || !strings.Contains(b.String(), "\nExploit prediction was not read: epss is not held\n") ||
		strings.Contains(b.String(), "EPSS") || !strings.Contains(b.String(), "  high            CVE-2026-1") {
		t.Errorf("the scores not read wrote %q, %v", b.String(), err)
	}
}

// The text report names each dataset the detail is from with its
// attribution, or says why one was not read, and writes a vulnerability's
// detail under its line after what its records state of it: the names of a
// kind on one line, a weakness with the name the catalog gives it and one it
// does not hold by its identifier, each mitigation, workaround, and solution on a line of
// its own, a cut text saying so and where it is read whole, and a text that
// names who states it under a line that says who and where it is read. A
// vulnerability with no detail has no such line.
func TestWriteTextDetailed(t *testing.T) {
	v := exploitedView()
	v.Packages[1].Vulnerabilities[0].Descriptions = []Description{{Text: "a heap overflow\nin the heartbeat", Records: []string{"A-1"}}}
	v.MarkDetailed(details{
		"CVE-2026-1": {Files: []string{"ssl/t1_lib.c", "ssl/d1_both.c"}, Components: []string{"tls"}, Routines: []string{"tls1_process_heartbeat"},
			CWE: []string{"CWE-125", "CWE-264"}, CAPEC: []string{"CAPEC-540"},
			Configurations: []vulnrecord.Text{{Text: "Only with heartbeats on."}}, Exploits: []vulnrecord.Text{{Text: "Exploit code is public.", By: "Red Hat"}},
			Mitigations: []vulnrecord.Text{{Text: "Heartbeats are off by default."}, {Text: "TLS 1.3 is not affected."}},
			Workarounds: []vulnrecord.Text{{Text: "1. Disable the heartbeat:\n\n    heartbeat = off\n2. Restart.", Address: "https://records.example/1"},
				{Text: "Or filter it\nat the edge", Cut: true, By: "Red Hat, of Red Hat Enterprise Linux 9", Address: "https://records.example/1"}},
			Solutions: []vulnrecord.Text{{Text: "Update to 3.0.2-2."}}},
		"CVE-2026-10": {Solutions: []vulnrecord.Text{{Text: "Update bash", Cut: true}}},
	}, listData)
	v.MarkDetailed(details{}, dataset.Use{Provenance: dataset.Provenance{ID: "another"}, NotDone: "another is not held"})
	var b strings.Builder
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\nDetail from cve-list, cve_2026-11-21_0600Z, data of 2026-11-21, current.\n  Attributed as the CVE Program asks.\n\nDetail was not read: another is not held\n",
		"openssl 3.0.2-1, fixed in 3.0.2-2\n" +
			"      a heap overflow\n" +
			"        in the heartbeat\n" +
			"      files: ssl/t1_lib.c; ssl/d1_both.c\n" +
			"      components: tls\n" +
			"      routines: tls1_process_heartbeat\n" +
			"      weaknesses: CWE-125 Out-of-bounds Read; CWE-264\n" +
			"      attack patterns: CAPEC-540\n" +
			"      configuration: Only with heartbeats on.\n" +
			"      exploit: stated by Red Hat\n" +
			"        Exploit code is public.\n" +
			"      mitigation: Heartbeats are off by default.\n" +
			"      mitigation: TLS 1.3 is not affected.\n" +
			"      workaround: 1. Disable the heartbeat:\n" +
			"\n" +
			"            heartbeat = off\n" +
			"        2. Restart.\n" +
			"      workaround: stated by Red Hat, of Red Hat Enterprise Linux 9; read at https://records.example/1\n" +
			"        Or filter it\n" +
			"        at the edge ... (cut; full text at https://records.example/1)\n" +
			"      solution: Update to 3.0.2-2.\n",
		"bash 5.1, fixed in 5.2\n      solution: Update bash ... (cut)\n",
		"CVE-2026-2           openssl 3.0.2-1, fixed in 3.0.2-2\n\nUnfixed",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the text lacks %q:\n%s", want, b.String())
		}
	}

	b.Reset()
	if err := WriteText(&b, exploitedView()); err != nil || strings.Contains(b.String(), "Detail") {
		t.Errorf("a match not detailed wrote %q, %v", b.String(), err)
	}
}

// The match states itself on one line: the dataset and what was found, the
// known exploited counted only when the catalog was read, or why no match
// was made.
func TestSummary(t *testing.T) {
	v := exploitedView()
	if got, want := v.Summary(), "matched against osv-ubuntu: 3 vulnerabilities with a fix available, 1 unfixed"; got != want {
		t.Errorf("with no catalog read: %q, want %q", got, want)
	}
	v.MarkExploited(catalog{"CVE-2026-3": {}}, kevData)
	if got, want := v.Summary(), "matched against osv-ubuntu: 3 vulnerabilities with a fix available, 1 unfixed, 1 known exploited"; got != want {
		t.Errorf("with the catalog read: %q, want %q", got, want)
	}
	v.MarkExploited(catalog{}, dataset.Use{Provenance: dataset.Provenance{ID: "kev"}, NotDone: "kev is not held"})
	if got, want := v.Summary(), "matched against osv-ubuntu: 3 vulnerabilities with a fix available, 1 unfixed"; got != want {
		t.Errorf("with the catalog not read: %q, want %q", got, want)
	}
	if got, want := (View{Use: dataset.Use{NotDone: "osv-ubuntu is not held"}}).Summary(), "matching was not done: osv-ubuntu is not held"; got != want {
		t.Errorf("a match not made: %q, want %q", got, want)
	}
}

// A pkg package is matched by its package name, which VuXML names, and not
// by its origin, its versions ordered as pkg orders them: a revision after
// the port version and an epoch after a comma, and a version of the series a
// wildcard component names after the wildcard.
func TestMatchPkgByName(t *testing.T) {
	entries := []softwarelist.SoftwareEntry{
		{Name: "curl", Version: "8.9.1_1", Manager: "pkg", Source: "ftp/curl"},
		{Name: "firefox", Version: "3.5.8,1", Manager: "pkg", Source: "www/firefox"},
		{Name: "p5-CGI-PSGI", Version: "0.16", Manager: "pkg", Source: "www/p5-CGI-PSGI"},
	}
	v := matched(t, "pkg", entries,
		record("a1", []string{"CVE-2026-10"}, "curl", events("introduced", "0", "fixed", "8.9.1_2")),
		record("a2", []string{"CVE-2026-11"}, "ftp/curl", events("introduced", "0")),
		record("a3", []string{"CVE-2026-12"}, "firefox", events("after", "3.5.*,1", "fixed", "3.5.9,1")),
		record("a4", []string{"CVE-2026-13"}, "p5-CGI-PSGI", events("introduced", "0", "fixed", "0.16")),
	)
	want := []match{
		{ID: "CVE-2026-10", Package: "curl", Installed: "8.9.1_1", Status: StatusFixAvailable, Fixed: "8.9.1_2", Binaries: []string{"curl"}, Records: []string{"a1"}},
		{ID: "CVE-2026-12", Package: "firefox", Installed: "3.5.8,1", Status: StatusFixAvailable, Fixed: "3.5.9,1", Binaries: []string{"firefox"}, Records: []string{"a3"}},
	}
	got := flatten(v)
	for i := range got {
		got[i].Severity = nil
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("matched\n%+v\nwant\n%+v", got, want)
	}
	if name, version := entries[0].Named(); name != "curl" || version != "8.9.1_1" {
		t.Errorf("a pkg entry is named %q %q", name, version)
	}
}

// Two records naming one CVE, one up to 5.0.6_1 and a later one up to 5.0.8,
// as VuXML's entries for py39-configobj are: at 5.0.8, a source whose
// records combine as a fix clearing the CVE settles it not affected, and one
// whose records combine as any range holding the version, as pkg audit
// judges VuXML, settles it affected. Below both, both settle it affected;
// past both, neither does.
func TestCombining(t *testing.T) {
	records := []vulnrecord.Record{
		record("de970aef", []string{"CVE-2023-26112"}, "py39-configobj", events("introduced", "0", "last_affected", "5.0.6_1")),
		record("46419e8c", []string{"CVE-2023-26112"}, "py39-configobj", events("introduced", "0", "last_affected", "5.0.8")),
	}
	for _, c := range []struct {
		version   string
		combining vulnrecord.Combining
		affected  bool
	}{
		{"5.0.8", vulnrecord.FixClears, false},
		{"5.0.8", vulnrecord.AnyRange, true},
		{"5.0.6", vulnrecord.FixClears, true},
		{"5.0.6", vulnrecord.AnyRange, true},
		{"5.0.9", vulnrecord.FixClears, false},
		{"5.0.9", vulnrecord.AnyRange, false},
	} {
		m, err := New("pkg", c.combining, []softwarelist.SoftwareEntry{{Name: "py39-configobj", Version: c.version, Manager: "pkg"}}, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range records {
			if err := m.Add(r); err != nil {
				t.Fatal(err)
			}
		}
		if affected := len(m.Result().Packages) > 0; affected != c.affected {
			t.Errorf("%s under %d: affected %v, want %v", c.version, c.combining, affected, c.affected)
		}
	}
}

// trackingBug is an open record that tracks cve against the source package
// source at every version, as a tracking bug does.
func trackingBug(id, cve, source string) vulnrecord.Record {
	return vulnrecord.Record{ID: id, Vulnerabilities: []string{cve}, Claim: vulnrecord.Tracks, Affected: []vulnrecord.Affected{
		{Package: source, Source: true, Ranges: [][]vulnrecord.Bound{events("introduced", "0")}},
	}}
}

// combined runs a matcher of rpm's entries over records, combining them as
// combining states.
func combined(t *testing.T, combining vulnrecord.Combining, entries []softwarelist.SoftwareEntry, records ...vulnrecord.Record) View {
	t.Helper()
	m, err := New("rpm", combining, entries, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range records {
		if err := m.Add(r); err != nil {
			t.Fatal(err)
		}
	}
	return m.Result()
}

// statuses is each vulnerability of each package of v, with its status,
// its fix, and its records.
func statuses(v View) map[string]string {
	got := map[string]string{}
	for _, pkg := range v.Packages {
		for _, found := range pkg.Vulnerabilities {
			got[pkg.Package+" "+found.ID] = found.Status + " " + found.Fixed + " " + strings.Join(found.Records, ",")
		}
	}
	return got
}

// An open record of a source package is a tracking bug of each installed
// package built from it, and of no package that only shares its name; a
// record that is not open and is above the installed version gives its own
// status, and one the installed version has reached clears the pair,
// whatever tracking bug is open, under either way of combining.
func TestTrackingBugs(t *testing.T) {
	entries := []softwarelist.SoftwareEntry{
		{Name: "zstd", Version: "1.5.7-1.fc44", Manager: "rpm", Source: "zstd"},
		{Name: "libzstd", Version: "1.5.7-1.fc44", Manager: "rpm", Source: "zstd"},
		{Name: "openclaw", Version: "2.0-1.fc44", Manager: "rpm", Source: "openclaw-bundle"},
	}
	update := func(fixed string) vulnrecord.Record {
		return vulnrecord.Record{ID: "FEDORA-2026-0000000001", Vulnerabilities: []string{"CVE-2026-1"}, Affected: []vulnrecord.Affected{
			{Package: "libzstd", Ranges: [][]vulnrecord.Bound{events("introduced", "0", "fixed", fixed)}},
		}}
	}
	for _, combining := range []vulnrecord.Combining{vulnrecord.FixClears, vulnrecord.AnyRange} {
		run := func(records ...vulnrecord.Record) View { return combined(t, combining, entries, records...) }
		bug := trackingBug("rhbz#2582942", "CVE-2026-1", "zstd")
		for name, tt := range map[string]struct {
			records []vulnrecord.Record
			want    map[string]string
		}{
			"the bug alone": {[]vulnrecord.Record{bug, trackingBug("rhbz#1", "CVE-2026-2", "openclaw")}, map[string]string{
				"zstd CVE-2026-1":    "tracking bug open  rhbz#2582942",
				"libzstd CVE-2026-1": "tracking bug open  rhbz#2582942",
			}},
			"a fix above the installed build": {[]vulnrecord.Record{bug, update("1.6.0-1.fc44")}, map[string]string{
				"zstd CVE-2026-1":    "tracking bug open  rhbz#2582942",
				"libzstd CVE-2026-1": "fix available 1.6.0-1.fc44 rhbz#2582942,FEDORA-2026-0000000001",
			}},
			"a fix the installed build has reached": {[]vulnrecord.Record{update("1.5.7-1.fc44"), bug}, map[string]string{
				"zstd CVE-2026-1": "tracking bug open  rhbz#2582942",
			}},
		} {
			v := run(tt.records...)
			if got := statuses(v); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("%v, %s: %v, want %v", combining, name, got, tt.want)
			}
		}
		v := run(bug, update("1.6.0-1.fc44"))
		if c := v.Counts; c.Tracked != 1 || c.PackagesWithTracked != 1 || c.FixAvailable != 1 || c.Unfixed != 0 {
			t.Errorf("%v: counts %+v", combining, c)
		}
	}
}

// unversioned is a record that names a fix for cve on name and no version
// that carries it, as Microsoft names an update with no build.
func unversioned(id, cve, name string) vulnrecord.Record {
	return vulnrecord.Record{ID: id, Vulnerabilities: []string{cve}, Claim: vulnrecord.FixUnversioned, Affected: []vulnrecord.Affected{
		{Package: name, Ranges: [][]vulnrecord.Bound{events("introduced", "0")}},
	}}
}

// A record that names a fix and no version is shown as that, never as
// unfixed; a fix another record gives that the installed version has reached
// clears it; and beside a tracking bug it is what is shown, since it says a
// fix exists. The match counts it, says so in its summary, and lists it in a
// section of its own.
func TestFixUnversioned(t *testing.T) {
	entries := []softwarelist.SoftwareEntry{{Name: "zstd", Version: "1.5.7-1.fc44", Manager: "rpm", Source: "zstd"}}
	fixed := vulnrecord.Record{ID: "FEDORA-1", Vulnerabilities: []string{"CVE-2026-1"}, Affected: []vulnrecord.Affected{
		{Package: "zstd", Ranges: [][]vulnrecord.Bound{events("introduced", "0", "fixed", "1.5.0-1.fc44")}},
	}}
	fix := unversioned("CVE-2026-1", "CVE-2026-1", "zstd")
	for _, combining := range []vulnrecord.Combining{vulnrecord.FixClears, vulnrecord.AnyRange} {
		for name, tt := range map[string]struct {
			records []vulnrecord.Record
			want    map[string]string
		}{
			"alone":               {[]vulnrecord.Record{fix}, map[string]string{"zstd CVE-2026-1": "no fixed version stated  CVE-2026-1"}},
			"beside a fix":        {[]vulnrecord.Record{fix, fixed}, map[string]string{}},
			"beside a bug":        {[]vulnrecord.Record{trackingBug("rhbz#1", "CVE-2026-1", "zstd"), fix}, map[string]string{"zstd CVE-2026-1": "no fixed version stated  rhbz#1,CVE-2026-1"}},
			"a bug, then the fix": {[]vulnrecord.Record{fix, trackingBug("rhbz#1", "CVE-2026-1", "zstd")}, map[string]string{"zstd CVE-2026-1": "no fixed version stated  CVE-2026-1,rhbz#1"}},
		} {
			if got := statuses(combined(t, combining, entries, tt.records...)); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("%v, %s: %v, want %v", combining, name, got, tt.want)
			}
		}
	}

	v := matched(t, "rpm", entries, fix)
	v.Use = dataset.Use{Provenance: dataset.Provenance{ID: "msrc-windows", Version: "x", DataDate: "2026-11-10", State: dataset.StateCurrent}}
	if c := v.Counts; c.Unversioned != 1 || c.PackagesWithUnversioned != 1 || c.Unfixed != 0 {
		t.Errorf("counts %+v", c)
	}
	var b strings.Builder
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"No fixed version stated, 1 vulnerability in 1 package; the source names a fix and no version that carries it, which does not say whether it is installed:",
		"  CVE-2026-1           zstd 1.5.7-1.fc44, CVE-2026-1",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the text holds no %q:\n%s", want, b.String())
		}
	}
	if got := v.Summary(); got != "matched against msrc-windows: 0 vulnerabilities with a fix available, 0 unfixed, 1 with no fixed version stated" {
		t.Errorf("summary %q", got)
	}
}

// A match with a tracking bug open says so in its counts, its summary, and a
// section of its own that names each bug, and says what a tracking bug does
// not say; one with none says nothing of tracking bugs, in JSON as in text.
func TestWriteTextTracked(t *testing.T) {
	entries := []softwarelist.SoftwareEntry{{Name: "zstd", Version: "1.5.7-1.fc44", Manager: "rpm", Source: "zstd"}}
	v := matched(t, "rpm", entries, trackingBug("rhbz#2582942", "CVE-2026-1", "zstd"))
	v.Use = dataset.Use{Provenance: dataset.Provenance{ID: "fedora-updates", Version: "Fedora 44", DataDate: "2026-11-26", State: dataset.StateCurrent}}
	var b strings.Builder
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Tracking bugs open, 1 vulnerability in 1 package; a bug says a vulnerability is tracked against a package, not that the package is affected:",
		"  CVE-2026-1           zstd 1.5.7-1.fc44, rhbz#2582942",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the text holds no %q:\n%s", want, b.String())
		}
	}
	if strings.Contains(b.String(), "Unfixed, by package") || v.Counts.Unfixed != 0 {
		t.Errorf("a tracking bug was counted as unfixed:\n%s", b.String())
	}
	if got := v.Summary(); got != "matched against fedora-updates: 0 vulnerabilities with a fix available, 0 unfixed, 1 tracking bug open" {
		t.Errorf("summary %q", got)
	}
	none := exploitedView()
	b.Reset()
	if err := WriteText(&b, none); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "racking bug") || strings.Contains(none.Summary(), "tracking") {
		t.Errorf("a match with no tracking bug names them:\n%s", b.String())
	}
}

// A match that read a further dataset names it under the one the match is
// of, with its attribution, and one it could not read says why.
func TestWriteTextAlso(t *testing.T) {
	v := exploitedView()
	v.Also = []dataset.Use{
		{Provenance: dataset.Provenance{ID: "fedora-tracking-bugs", Version: "Fedora 44", DataDate: "2026-11-27", State: dataset.StateCurrent, Attribution: "Red Hat Bugzilla"}},
		{Provenance: dataset.Provenance{ID: "other"}, NotDone: "other is not held; fetch it with owatch data refresh"},
	}
	var b strings.Builder
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	want := "Also matched against fedora-tracking-bugs, Fedora 44, data of 2026-11-27, current\n  Red Hat Bugzilla\nAlso not read: other is not held; fetch it with owatch data refresh\n"
	if !strings.Contains(b.String(), want) {
		t.Errorf("the text holds no\n%s\nin\n%s", want, b.String())
	}
}

// marked is r with its package marked word by by.
func marked(r vulnrecord.Record, word, by string) vulnrecord.Record {
	r.Affected[0].Marked, r.Affected[0].MarkedBy = word, by
	return r
}

// debianTracker and otherTracker are two sources that mark packages with the
// same words.
const (
	debianTracker = "Debian's security tracker"
	otherTracker  = "another tracker"
)

// The word a record marks its package with reaches the match's advisory with
// who marked it, and the text report names both beside the record that marks
// it, counts each source's words over every match, source by source, and
// counts the unfixed each marks with a package's unfixed; the same word from
// two sources is counted for each; a match with nothing marked reads as
// before.
func TestMarkedWordsAreShown(t *testing.T) {
	entries := []softwarelist.SoftwareEntry{{Name: "bash", Version: "5.2-1", Manager: "dpkg", Source: "bash", SourceVersion: "5.2-1"}}
	v := matched(t, "dpkg", entries,
		marked(record("DEBIAN-CVE-2026-1", []string{"CVE-2026-1"}, "bash", events("introduced", "0")), "unimportant", debianTracker),
		marked(record("OTHER-CVE-2026-1", []string{"CVE-2026-1"}, "bash", events("introduced", "0")), "unimportant", otherTracker),
		marked(record("DEBIAN-CVE-2026-2", []string{"CVE-2026-2"}, "bash", events("introduced", "0", "fixed", "5.2-2")), "end-of-life", debianTracker),
		record("DSA-1-1", []string{"CVE-2026-2"}, "bash", events("introduced", "0", "fixed", "5.2-2")),
		record("DEBIAN-CVE-2026-3", []string{"CVE-2026-3"}, "bash", events("introduced", "0")),
	)
	marks := map[string][]Mark{}
	for _, found := range v.Packages[0].Vulnerabilities {
		marks[found.ID] = found.Marks()
	}
	if !slices.Equal(marks["CVE-2026-1"], []Mark{{"unimportant", debianTracker}, {"unimportant", otherTracker}}) ||
		!slices.Equal(marks["CVE-2026-2"], []Mark{{"end-of-life", debianTracker}}) || len(marks["CVE-2026-3"]) != 0 {
		t.Errorf("marked %v", marks)
	}
	if asJSON, err := json.Marshal(v); err != nil || !strings.Contains(string(asJSON), `"marked":"unimportant","marked_by":"another tracker"`) {
		t.Errorf("JSON %s, %v", asJSON, err)
	}
	var b strings.Builder
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Of these, Debian's security tracker marks 1 end-of-life, 1 unimportant; another tracker marks 1 unimportant\n",
		"fixed in 5.2-2; named by DEBIAN-CVE-2026-2 marked end-of-life by Debian's security tracker, DSA-1-1\n",
		"bash 5.2-1: 2 unfixed, of them 1 marked unimportant by Debian's security tracker, 1 marked unimportant by another tracker\n",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the text lacks %q:\n%s", want, b.String())
		}
	}

	plain := matched(t, "dpkg", entries, record("DEBIAN-CVE-2026-3", []string{"CVE-2026-3"}, "bash", events("introduced", "0")))
	b.Reset()
	if err := WriteText(&b, plain); err != nil || strings.Contains(b.String(), "marks") || !strings.Contains(b.String(), "bash 5.2-1: 1 unfixed\n") {
		t.Errorf("a match with nothing marked wrote %q, %v", b.String(), err)
	}
}

// A mark that names no source, as a report saved from other data may hold,
// is still counted when it sorts first, not lost or failed on.
func TestUnnamedMarkCounted(t *testing.T) {
	entries := []softwarelist.SoftwareEntry{{Name: "bash", Version: "5.2-1", Manager: "dpkg", Source: "bash", SourceVersion: "5.2-1"}}
	v := matched(t, "dpkg", entries, marked(record("DEBIAN-CVE-2026-1", []string{"CVE-2026-1"}, "bash", events("introduced", "0")), "unimportant", ""))
	var b strings.Builder
	if err := WriteText(&b, v); err != nil || !strings.Contains(b.String(), "marks 1 unimportant\n") {
		t.Errorf("an unnamed mark wrote %q, %v", b.String(), err)
	}
}

// The text states of each kernel that is a unit of the system whether it
// runs, and nothing of the kind of a unit that is no kernel.
func TestKernelStateText(t *testing.T) {
	v := View{Order: softwarelist.ManagerDpkg, Packages: []PackageMatches{}, Systems: []System{
		{Name: "linux", Installed: "7.0.0-43.43", Kernel: "7.0.0-43-generic"},
		{Name: "linux", Installed: "7.0.0-44.44", Kernel: "7.0.0-44-generic", Running: true},
		{Name: "Linux kernel", Installed: "6.6.87.2-microsoft-standard-WSL2", NotJudged: "no installed package the inventory lists installs it"},
	}}
	var text strings.Builder
	if err := WriteText(&text, v); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"The system, linux 7.0.0-43.43, kernel installed, not running: no vulnerability matched",
		"The system, linux 7.0.0-44.44, kernel running: no vulnerability matched",
		"The system, Linux kernel 6.6.87.2-microsoft-standard-WSL2: not judged: no installed package the inventory lists installs it",
	} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("the text lacks %q:\n%s", want, text.String())
		}
	}
}

// The text states a kernel installed and not running on one line, its
// vulnerabilities counted there, those known to be exploited and those a
// publisher states are among them, and listed nowhere beneath; the running kernel's and the packages' are listed,
// under headings that count what they list. Every other view holds them all.
func TestTextCountsAKernelNotRunning(t *testing.T) {
	exploited := &kev.Entry{Added: "2026-11-20", Ransomware: "Unknown"}
	fix := func(id string, known *kev.Entry) Vulnerability {
		return Vulnerability{ID: id, Status: StatusFixAvailable, Fixed: "9", Severity: Severity{Level: LevelNone}, Records: []string{"R-" + id}, KnownExploited: known}
	}
	v := View{Use: dataset.Use{Provenance: dataset.Provenance{ID: "osv-ubuntu"}}, Order: softwarelist.ManagerDpkg, Installed: 1,
		KnownExploited: &dataset.Use{Provenance: dataset.Provenance{ID: "kev"}},
		Systems: []System{
			{Name: "linux", Installed: "7.0.0-43.43", Kernel: "7.0.0-43-generic"},
			{Name: "linux", Installed: "7.0.0-44.44", Kernel: "7.0.0-44-generic", Running: true},
		},
		Packages: []PackageMatches{
			{Package: "linux", Installed: "7.0.0-43.43", System: true, Vulnerabilities: []Vulnerability{
				fix("CVE-2026-21", exploited), fix("CVE-2026-27", nil), {ID: "CVE-2026-22", Status: StatusUnfixed, Severity: Severity{Level: LevelNone}, StatedExploitedBy: []string{"Microsoft"}},
				{ID: "CVE-2026-23", Status: StatusTracked, Severity: Severity{Level: LevelNone}},
				{ID: "CVE-2026-26", Status: StatusUnversioned, Severity: Severity{Level: LevelNone}},
				{ID: "CVE-2026-28", Status: StatusUnconfirmed, Severity: Severity{Level: LevelNone}}}},
			{Package: "linux", Installed: "7.0.0-44.44", System: true, Vulnerabilities: []Vulnerability{fix("CVE-2026-24", exploited)}},
			{Package: "bash", Installed: "5.2-1", Vulnerabilities: []Vulnerability{fix("CVE-2026-25", nil)}},
		}}
	v.Packages[2].Vulnerabilities[0].StatedExploitedBy = []string{"Microsoft"}
	v.count()
	var b strings.Builder
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	text := b.String()
	for _, want := range []string{
		"The system, linux 7.0.0-43.43, kernel installed, not running: 2 vulnerabilities with a fix available, 1 unfixed, 1 tracking bug open, 1 with no fixed version stated, 1 unconfirmed, 1 known exploited, 1 stated as exploited by its publisher\n",
		"The system, linux 7.0.0-44.44, kernel running: 1 vulnerability with a fix available, 0 unfixed\n",
		"\n1 vulnerability known to be exploited, by kev",
		"\n1 vulnerability stated as exploited by its publisher,",
		"CVE-2026-25          bash 5.2-1, fixed in 9; named by R-CVE-2026-25\n",
		"CVE-2026-25          bash 5.2-1, fixed in 9; stated by Microsoft\n",
		"CVE-2026-24          linux 7.0.0-44.44, fixed in 9",
		"CVE-2026-25          bash 5.2-1, fixed in 9",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
	for _, not := range []string{"CVE-2026-21", "CVE-2026-22", "CVE-2026-23", "CVE-2026-26", "CVE-2026-27", "CVE-2026-28", "Unfixed, by package", "Tracking bugs open", "No fixed version stated", "Unconfirmed"} {
		if strings.Contains(text, not) {
			t.Errorf("the text lists %q of the kernel not running:\n%s", not, text)
		}
	}
	if got := len(v.InOrder()); got != 8 || v.Counts.KnownExploited != 2 || v.Counts.StatedExploited != 2 {
		t.Errorf("the view holds %d vulnerabilities and counts %d known exploited and %d stated, want all 8, 2, and 2", got, v.Counts.KnownExploited, v.Counts.StatedExploited)
	}
}

// Every kernel a package installs is a unit of the system, the running one
// marked as running and one installed beside it not, which names no newer
// kernel though one is above it, and neither is counted among the packages; the packages built from a kernel's source at its
// version are part of its unit. A match of no system holds such packages as
// a package of their own.
func TestEveryKernelIsASystemUnit(t *testing.T) {
	kernel := softwarelist.SoftwareEntry{Name: "linux-image-7.0.0-44-generic", Version: "7.0.0-44.44", Manager: softwarelist.ManagerDpkg, Source: "linux", SourceVersion: "7.0.0-44.44", Kernel: "7.0.0-44-generic"}
	olderImage := softwarelist.SoftwareEntry{Name: "linux-image-7.0.0-43-generic", Version: "7.0.0-43.43", Manager: softwarelist.ManagerDpkg, Source: "linux", SourceVersion: "7.0.0-43.43", Kernel: "7.0.0-43-generic"}
	modules := softwarelist.SoftwareEntry{Name: "linux-modules-7.0.0-44-generic", Version: "7.0.0-44.44", Manager: softwarelist.ManagerDpkg, Source: "linux", SourceVersion: "7.0.0-44.44"}
	older := softwarelist.SoftwareEntry{Name: "linux-modules-7.0.0-43-generic", Version: "7.0.0-43.43", Manager: softwarelist.ManagerDpkg, Source: "linux", SourceVersion: "7.0.0-43.43"}
	rec := record("CVE-2026-4", []string{"CVE-2026-4"}, "linux", events("introduced", vulnrecord.First, "fixed", "7.0.0-45.45"))

	v := matchedRunning(t, softwarelist.ManagerDpkg, []softwarelist.SoftwareEntry{modules, older}, []softwarelist.SoftwareEntry{kernel, olderImage}, kernel.Kernel, rec)
	want := []System{
		{Name: "linux", Installed: "7.0.0-43.43", Kernel: "7.0.0-43-generic"},
		{Name: "linux", Installed: "7.0.0-44.44", Kernel: "7.0.0-44-generic", Running: true},
	}
	if !slices.Equal(v.Systems, want) {
		t.Errorf("systems %+v, want %+v", v.Systems, want)
	}
	if len(v.Packages) != 2 || !v.Packages[0].System || !v.Packages[1].System || v.Counts.Packages != 0 {
		t.Errorf("got %+v, counts %+v; want both kernels units of the system and no package counted", v.Packages, v.Counts)
	}
	if got, want := v.Systems[0].KernelState(), "installed, not running"; got != want {
		t.Errorf("KernelState() of the kernel not running = %q, want %q", got, want)
	}
	if got, want := v.Systems[1].KernelState(), "running"; got != want {
		t.Errorf("KernelState() of the running kernel = %q, want %q", got, want)
	}
	if got := (System{Name: "Windows", Installed: "10.0.1"}).KernelState(); got != "" {
		t.Errorf("KernelState() of a unit that is no kernel = %q", got)
	}
	if s, ok := v.SystemOf(v.Packages[1]); !ok || s != want[1] {
		t.Errorf("SystemOf() = %+v, %v; want %+v", s, ok, want[1])
	}
	if _, ok := v.SystemOf(PackageMatches{Package: "linux", Installed: "7.0.0-44.44"}); ok {
		t.Error("SystemOf() names a unit of the system for an installed package")
	}

	// With no system judged, the packages built from the kernel's source are
	// packages of their own.
	v = matchedWith(t, softwarelist.ManagerDpkg, []softwarelist.SoftwareEntry{modules, older}, nil, rec)
	if len(v.Systems) != 0 || len(v.Packages) != 2 || v.Packages[0].System || v.Counts.Packages != 2 {
		t.Errorf("with no system judged, got systems %+v, packages %+v, counts %+v", v.Systems, v.Packages, v.Counts)
	}
}

// A view of the system is sent to the match's section only when the match
// found a vulnerability in a unit of the system.
func TestSystemPointer(t *testing.T) {
	found := []Vulnerability{{ID: "CVE-2026-4", Status: StatusUnfixed}}
	for name, c := range map[string]struct {
		v    View
		want string
	}{
		"a finding in the system":      {View{Packages: []PackageMatches{{Package: "linux", System: true, Vulnerabilities: found}}}, "found in this system; see the Vulnerabilities section"},
		"a finding in a package alone": {View{Packages: []PackageMatches{{Package: "bash", Vulnerabilities: found}}}, ""},
		"a system judged and clear":    {View{Systems: []System{{Name: "linux", Installed: "1"}}, Packages: []PackageMatches{}}, ""},
		"a system not judged":          {View{Systems: []System{{Name: "Linux kernel", NotJudged: "no record names it"}}}, ""},
		"a match not made":             {View{Use: dataset.Use{NotDone: "osv-ubuntu is not held"}}, ""},
	} {
		if got := c.v.SystemPointer(); got != c.want {
			t.Errorf("%s: SystemPointer() = %q, want %q", name, got, c.want)
		}
	}
}

// runningOf is the unit of v's system that is the running kernel.
func runningOf(t *testing.T, v View) System {
	t.Helper()
	at := slices.IndexFunc(v.Systems, func(s System) bool { return s.Running })
	if at < 0 {
		t.Fatalf("no unit of %+v is the running kernel", v.Systems)
	}
	return v.Systems[at]
}

// A running kernel older than one installed beside it names the newest above
// it under its name, with the running kernel's vulnerabilities that one does
// not have: a fix the newer kernel has reached, and not a vulnerability both
// are in, nor one whose pair with the newer was not matched. An older kernel
// installed is no newer one, a running kernel that is the newest has none,
// and one not judged says only that the newer is installed.
func TestNewerKernel(t *testing.T) {
	kernel := func(version string) softwarelist.SoftwareEntry {
		return softwarelist.SoftwareEntry{Name: "kernel-core", Version: version, Manager: softwarelist.ManagerRPM, Architecture: "x86_64", Source: "kernel", Kernel: version + ".x86_64"}
	}
	running, newer, older := kernel("6.19.10-300.fc44"), kernel("7.3.6-200.fc44"), kernel("6.18.5-200.fc44")
	kernels := []softwarelist.SoftwareEntry{running, newer, older}
	fixed := record("CVE-2026-10", []string{"CVE-2026-10"}, "kernel-core", events("introduced", vulnrecord.First, "fixed", "7.0.0-1.fc44"))
	both := record("CVE-2026-11", []string{"CVE-2026-11"}, "kernel-core", events("introduced", vulnrecord.First))
	runs := func(v View) System { return runningOf(t, v) }

	v := matchedRunning(t, softwarelist.ManagerRPM, nil, kernels, running.Kernel, fixed, both)
	want := &NewerKernel{Installed: "7.3.6-200.fc44", Fixed: []string{"CVE-2026-10"}}
	if got := runs(v).Newer; len(v.Systems) != 3 || got == nil || got.Installed != want.Installed || !slices.Equal(got.Fixed, want.Fixed) {
		t.Fatalf("systems %+v; want the newer %+v", v.Systems, want)
	}
	if got := NewerFound(runs(v)); got != "kernel-core 7.3.6-200.fc44 is installed and not running, and fixes 1 of the running kernel's vulnerabilities: CVE-2026-10" {
		t.Errorf("NewerFound() = %q", got)
	}
	system := v.Packages[slices.IndexFunc(v.Packages, func(p PackageMatches) bool { return p.System && p.Installed == running.Version })]
	if _, ok := v.FixedByNewer(system, "CVE-2026-10"); !ok {
		t.Error("the fix the newer kernel has reached is not fixed by it")
	}
	if _, ok := v.FixedByNewer(system, "CVE-2026-11"); ok {
		t.Error("a vulnerability both kernels are in is fixed by the newer")
	}
	var text strings.Builder
	if err := WriteText(&text, v); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "\n  kernel-core 7.3.6-200.fc44 is installed and not running, and fixes 1") {
		t.Errorf("the text does not state the newer kernel under the system:\n%s", text.String())
	}

	if v := matchedRunning(t, softwarelist.ManagerRPM, nil, kernels, running.Kernel, both); NewerFound(runs(v)) != "kernel-core 7.3.6-200.fc44 is installed and not running, and fixes none of the running kernel's vulnerabilities" {
		t.Errorf("a newer kernel that fixes nothing: %q", NewerFound(runs(v)))
	}
	if v := matchedRunning(t, softwarelist.ManagerRPM, nil, kernels, newer.Kernel, fixed, both); runs(v).Newer != nil || NewerFound(runs(v)) != "" {
		t.Errorf("the newest kernel running has a newer: %+v", runs(v).Newer)
	}
	if v := matchedRunning(t, softwarelist.ManagerRPM, nil, []softwarelist.SoftwareEntry{running, older}, running.Kernel, fixed); runs(v).Newer != nil {
		t.Errorf("an older kernel installed is a newer: %+v", runs(v).Newer)
	}
	if v := matchedRunning(t, softwarelist.ManagerRPM, nil, kernels, running.Kernel); NewerFound(runs(v)) != "kernel-core 7.3.6-200.fc44 is installed and not running" {
		t.Errorf("a running kernel not judged: %q", NewerFound(runs(v)))
	}

	// Debian's linux-libc-dev is built from the kernel's source and installs
	// no kernel, so at a higher version it is no newer kernel.
	image := softwarelist.SoftwareEntry{Name: "linux-image-6.1.0-57-amd64", Version: "6.1.192-3", Manager: softwarelist.ManagerDpkg, Source: "linux", SourceVersion: "6.1.192-3", Kernel: "6.1.0-57-amd64"}
	headers := softwarelist.SoftwareEntry{Name: "linux-libc-dev", Version: "6.1.200-1", Manager: softwarelist.ManagerDpkg, Source: "linux", SourceVersion: "6.1.200-1"}
	if v := matchedRunning(t, softwarelist.ManagerDpkg, []softwarelist.SoftwareEntry{headers}, []softwarelist.SoftwareEntry{image}, image.Kernel); runs(v).Newer != nil {
		t.Errorf("a package of the kernel's source that installs no kernel is a newer kernel: %+v", runs(v).Newer)
	}

	m, err := New(softwarelist.ManagerRPM, vulnrecord.FixClears, nil, kernels, running.Kernel)
	if err != nil {
		t.Fatal(err)
	}
	u := m.unit(pairKey{manager: softwarelist.ManagerRPM, name: "kernel-core", version: running.Version, system: true})
	affected := map[unitKey]*PackageMatches{{manager: softwarelist.ManagerRPM, name: "kernel-core", version: running.Version, system: true}: {Vulnerabilities: []Vulnerability{{ID: "CVE-2026-10"}}}}
	unknown := []NotMatched{{ID: "CVE-2026-10", Package: "kernel-core", Installed: newer.Version, System: true, Reason: "the versions cannot be compared"}}
	if got := m.newerKernel(u, affected, unknown); got == nil || len(got.Fixed) != 0 {
		t.Errorf("a vulnerability not matched in the newer kernel is fixed by it: %+v", got)
	}
}

// A record that refers to advisories beside its own is named in the text
// with them and carries them in JSON and YAML, an address only where it has
// one; a record that refers to none is named,
// and encoded, as before.
func TestRecordsNameTheAdvisoriesTheyReferTo(t *testing.T) {
	referring := record("a4e4a74c-0000-4000-8000-000000000001", []string{"CVE-2026-61"}, "openssl", events("introduced", "0", "fixed", "1.2-1"))
	referring.References = []vulnrecord.Reference{{ID: "SA-26:77.netlink", Address: "https://www.freebsd.org/security/advisories/FreeBSD-SA-26:77.netlink.asc"}, {ID: "SA-26:78.ktls"}}
	plain := record("ALSA-5", []string{"CVE-2026-62"}, "openssl", events("introduced", "0", "fixed", "1.2-1"))
	v := matched(t, "dpkg", []softwarelist.SoftwareEntry{{Name: "openssl", Version: "1.0-1", Manager: "dpkg"}}, referring, plain)
	var b strings.Builder
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"CVE-2026-61          openssl 1.0-1, fixed in 1.2-1; named by a4e4a74c-0000-4000-8000-000000000001 refers to SA-26:77.netlink, SA-26:78.ktls\n",
		"CVE-2026-62          openssl 1.0-1, fixed in 1.2-1; named by ALSA-5\n",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the text lacks %q:\n%s", want, b.String())
		}
	}
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"references":[{"id":"SA-26:77.netlink","address":"https://www.freebsd.org/security/advisories/FreeBSD-SA-26:77.netlink.asc"},{"id":"SA-26:78.ktls"}]`) ||
		strings.Count(string(data), `"references"`) != 1 {
		t.Errorf("the JSON is %s", data)
	}
	const yamlKeys = "references:\n                - id: SA-26:77.netlink\n                  address: https://www.freebsd.org/security/advisories/FreeBSD-SA-26:77.netlink.asc\n                - id: SA-26:78.ktls\n        - id:"
	if data, err := yaml.Marshal(v); err != nil || !strings.Contains(string(data), yamlKeys) || strings.Count(string(data), "references:") != 1 {
		t.Errorf("the YAML is %s, %v, want %q", data, err, yamlKeys)
	}
}

// A unit of the host's system of another manager than the packages is held
// in its own order and judged by its own manager's records alone, combined
// as their source states: on a dpkg host, a unit ordered as apk orders
// versions is in a range dpkg's order would put it past, a dpkg record
// naming it judges nothing, its own records do not judge a package of its
// name, and the view states the order it was compared in, where a unit of the
// packages' own order states none.
func TestMatchSystemOfAnotherOrder(t *testing.T) {
	pkg := softwarelist.SoftwareEntry{Name: "unit", Version: "1.2_rc1", Manager: softwarelist.ManagerDpkg}
	own := softwarelist.SoftwareEntry{Name: "linux", Version: "6.1.0-1", Manager: softwarelist.ManagerDpkg, Kernel: "6.1.0-1-amd64"}
	other := softwarelist.SoftwareEntry{Name: "unit", Version: "1.2_rc1", Manager: softwarelist.ManagerAPK}
	m, err := New(softwarelist.ManagerDpkg, vulnrecord.FixClears, []softwarelist.SoftwareEntry{pkg}, []softwarelist.SoftwareEntry{own, other}, "")
	if err != nil {
		t.Fatal(err)
	}
	// 1.2_rc1 is below 1.2 as apk orders versions, and above it as dpkg
	// does; a record whose fix it has passed clears it under FixClears, the
	// packages' way, and not under AnyRange, its own source's; and of two
	// fixes above it, 1.2_rc2 is the lower as apk orders them, and 1.2 as
	// dpkg does.
	held := record("CVE-2026-1", []string{"CVE-2026-1"}, "unit", events("introduced", vulnrecord.First, "fixed", "1.2"))
	passed := record("PASSED-1", []string{"CVE-2026-1"}, "unit", events("introduced", vulnrecord.First, "fixed", "1.2_alpha1"))
	sooner := record("SOONER-1", []string{"CVE-2026-1"}, "unit", events("introduced", vulnrecord.First, "fixed", "1.2_rc2"))
	from := m.From("other", softwarelist.ManagerAPK, vulnrecord.AnyRange)
	alone := record("CVE-2026-2", []string{"CVE-2026-2"}, "unit", events("introduced", vulnrecord.First, "fixed", "1.2"))
	for _, r := range []vulnrecord.Record{held, passed, sooner, alone} {
		if err := from(r); err != nil {
			t.Fatal(err)
		}
	}
	v := m.Result()
	if len(v.Packages) != 1 || !v.Packages[0].System || v.Counts.PackagesWithFix != 0 {
		t.Fatalf("got %+v, not matched %+v, counts %+v; want the system unit alone affected", v.Packages, v.NotMatched, v.Counts)
	}
	fixed := map[string]string{}
	for _, found := range v.Packages[0].Vulnerabilities {
		fixed[found.ID] = found.Fixed
	}
	if fixed["CVE-2026-1"] != "1.2_rc2" || fixed["CVE-2026-2"] != "1.2" || len(fixed) != 2 {
		t.Errorf("the unit's vulnerabilities are fixed at %v; want CVE-2026-1 at 1.2_rc2 and CVE-2026-2, which only apk's order holds it in, at 1.2", fixed)
	}
	if v.NotCovered != 1 {
		t.Errorf("the package of the unit's name is covered by another manager's records: %d not covered", v.NotCovered)
	}
	orders := map[string]string{}
	for _, s := range v.Systems {
		orders[s.Name] = s.Order
	}
	if orders["unit"] != softwarelist.ManagerAPK || orders["linux"] != "" || len(orders) != 2 {
		t.Errorf("the units state the orders %v, want apk for unit and none for linux", orders)
	}

	m, err = New(softwarelist.ManagerDpkg, vulnrecord.FixClears, nil, []softwarelist.SoftwareEntry{other}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Add(held); err != nil {
		t.Fatal(err)
	}
	if v := m.Result(); len(v.Packages) != 0 || v.Systems[0].NotJudged == "" {
		t.Errorf("a dpkg record judged a unit of another manager: %+v, %+v", v.Packages, v.Systems)
	}
}

// The counts line's totals count the system's vulnerabilities with the
// packages', so each names the units it is in: the packages, the system, or
// both, and never a count of packages for vulnerabilities that are in none.
func TestCountsLineNamesTheUnits(t *testing.T) {
	v := View{Order: softwarelist.ManagerDpkg, Installed: 2, Packages: []PackageMatches{
		{Package: "Kernel", Installed: "6.18.58", System: true, Vulnerabilities: []Vulnerability{
			{ID: "CVE-2026-1", Status: StatusFixAvailable}, {ID: "CVE-2026-2", Status: StatusFixUpstream}, {ID: "CVE-2026-3", Status: StatusUnfixed}}},
		{Package: "openssl", Installed: "3.0.2-1", Vulnerabilities: []Vulnerability{
			{ID: "CVE-2026-4", Status: StatusFixAvailable}, {ID: "CVE-2026-5", Status: StatusFixNotReleased}}},
	}}
	v.count()
	const want = "2 packages matched: 2 vulnerabilities with a fix available in 1 package and the system, 1 fixed upstream in the system, " +
		"1 with a fix not released for this edition in 1 package, 1 unfixed in the system, 0 pairs not matched, 0 packages no record covers"
	if got := countsLine(v); got != want {
		t.Errorf("the counts line is %q, want %q", got, want)
	}
}

// A fix published upstream is counted by unit under its own heading, with
// nothing after the count, and in the counts line, the summary, and the
// JSON; a source that names no product for it, as one whose records are the
// project's own, has its fix read as the version alone.
func TestFixUpstreamText(t *testing.T) {
	r := record("CVE-2026-72", []string{"CVE-2026-72"}, "openssl")
	r.Affected = []vulnrecord.Affected{{Package: "openssl", Ecosystem: "Project", Terms: vulnrecord.Upstream,
		Ranges: [][]vulnrecord.Bound{events("introduced", "0", "fixed", "1.3-1")}}}
	v := matched(t, "rpm", []softwarelist.SoftwareEntry{{Name: "openssl", Version: "1.0-1", Manager: "rpm"}}, r)
	var b strings.Builder
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"1 fixed upstream in 1 package",
		"\nFixed upstream, by package:\n  openssl 1.0-1: 1\n",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the text lacks %q:\n%s", want, b.String())
		}
	}
	if got := v.Summary(); !strings.Contains(got, "1 fixed upstream") {
		t.Errorf("the summary is %q", got)
	}
	found := v.Packages[0].Vulnerabilities[0]
	if got := found.FixText(); found.Status != StatusFixUpstream || got != "fixed in 1.3-1" {
		t.Errorf("the fix reads %q, %s", got, found.Status)
	}
	if asJSON, err := json.Marshal(v); err != nil || !strings.Contains(string(asJSON), `"fix_upstream":1,"packages_with_fix_upstream":1`) {
		t.Errorf("JSON %s, %v", asJSON, err)
	}
	carried := matched(t, "rpm", []softwarelist.SoftwareEntry{{Name: "openssl", Version: "1.0-1", Manager: "rpm"}}, record("CVE-2026-73", []string{"CVE-2026-73"}, "openssl", events("introduced", "0", "fixed", "1.3-1")))
	if asJSON, err := json.Marshal(carried); err != nil || strings.Contains(string(asJSON), "upstream") {
		t.Errorf("a match with no fix upstream encodes one: %s, %v", asJSON, err)
	}
}

// said is a record that names cves in curl below 2.0-1, with the address of
// its advisory and the text it states.
func said(id, advisory, text string, cut bool, cves ...string) vulnrecord.Record {
	r := record(id, cves, "curl", events("introduced", vulnrecord.First, "fixed", "2.0-1"))
	r.Advisory, r.Description = advisory, vulnrecord.Text{Text: text, Cut: cut}
	return r
}

// describedIn is the descriptions v holds of each vulnerability, by its
// identifier: each one's text, whether it was cut, its records, and its
// address.
func describedIn(v View) map[string][]string {
	out := map[string][]string{}
	for _, m := range v.InOrder() {
		out[m.Vulnerability.ID] = []string{}
		for _, d := range m.Vulnerability.Descriptions {
			cut := ""
			if d.Cut {
				cut = " (cut)"
			}
			out[m.Vulnerability.ID] = append(out[m.Vulnerability.ID], d.Text+cut+" by "+strings.Join(d.Records, ",")+" at "+d.Address)
		}
	}
	return out
}

// A vulnerability holds each text its records state of it once: records that
// state one text are named together, with the address of the first that
// gives one, a text's own before its record's advisory, and records that
// state different texts, or one text whole and cut, are each held with their
// own. A record that states a text of each
// vulnerability it names gives each its own, and its text of itself to any
// other, and one that states several of a vulnerability gives it each; a
// record that names a package twice is named once; and records that state
// nothing give no description.
func TestDescriptions(t *testing.T) {
	entries := []softwarelist.SoftwareEntry{{Name: "curl", Version: "1.0-1", Manager: softwarelist.ManagerDpkg}}
	each := said("UPDATE-1", "https://updates.example/1", "curl-2.0-1", false, "CVE-2026-1", "CVE-2026-2")
	each.Described = map[string][]vulnrecord.Text{"CVE-2026-1": {{Text: "curl: a heap overflow", Cut: true}}}
	several := said("UPDATE-2", "https://updates.example/2", "", false, "CVE-2026-1")
	several.Described = map[string][]vulnrecord.Text{"CVE-2026-1": {{Text: "curl: a heap overflow"}, {Text: "libcurl: a heap overflow"}}}
	paged := said("PAGED-1", "https://notices.example/1", "a heap overflow", false, "CVE-2026-1")
	paged.Description.Address = "https://pages.example/CVE-2026-1"
	twice := said("TWICE-1", "", "named twice", false, "CVE-2026-1")
	twice.Affected = append(twice.Affected, twice.Affected[0])
	for name, c := range map[string]struct {
		records []vulnrecord.Record
		want    map[string][]string
	}{
		"no text": {[]vulnrecord.Record{said("A-1", "https://a.example/1", "", false, "CVE-2026-1")},
			map[string][]string{"CVE-2026-1": {}}},
		"one text of two records": {[]vulnrecord.Record{said("A-1", "", "a heap overflow", false, "CVE-2026-1"), said("B-1", "https://b.example/1", "a heap overflow", false, "CVE-2026-1"), said("C-1", "https://c.example/1", "a heap overflow", false, "CVE-2026-1")},
			map[string][]string{"CVE-2026-1": {"a heap overflow by A-1,B-1,C-1 at https://b.example/1"}}},
		"two texts": {[]vulnrecord.Record{said("A-1", "", "a heap overflow", false, "CVE-2026-1"), said("B-1", "https://b.example/1", "curl - security update", false, "CVE-2026-1")},
			map[string][]string{"CVE-2026-1": {"a heap overflow by A-1 at ", "curl - security update by B-1 at https://b.example/1"}}},
		"one text, whole and cut": {[]vulnrecord.Record{said("A-1", "", "a heap overflow", false, "CVE-2026-1"), said("B-1", "", "a heap overflow", true, "CVE-2026-1")},
			map[string][]string{"CVE-2026-1": {"a heap overflow by A-1 at ", "a heap overflow (cut) by B-1 at "}}},
		"a text of each vulnerability": {[]vulnrecord.Record{each},
			map[string][]string{"CVE-2026-1": {"curl: a heap overflow (cut) by UPDATE-1 at https://updates.example/1"}, "CVE-2026-2": {"curl-2.0-1 by UPDATE-1 at https://updates.example/1"}}},
		"several texts of one vulnerability": {[]vulnrecord.Record{several, said("A-1", "", "libcurl: a heap overflow", false, "CVE-2026-1")},
			map[string][]string{"CVE-2026-1": {"curl: a heap overflow by UPDATE-2 at https://updates.example/2", "libcurl: a heap overflow by UPDATE-2,A-1 at https://updates.example/2"}}},
		"a text read at its own address": {[]vulnrecord.Record{paged, said("B-1", "https://b.example/1", "a heap overflow", false, "CVE-2026-1")},
			map[string][]string{"CVE-2026-1": {"a heap overflow by PAGED-1,B-1 at https://pages.example/CVE-2026-1"}}},
		"a package named twice": {[]vulnrecord.Record{twice},
			map[string][]string{"CVE-2026-1": {"named twice by TWICE-1 at "}}},
	} {
		if got := describedIn(matched(t, softwarelist.ManagerDpkg, entries, c.records...)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: described %q, want %q", name, got, c.want)
		}
	}
}

// A view states the data it was matched against, and a description none of
// whose records gives an address is given the address their own dataset was
// fetched from, the match's or another's, where one whose record gives an
// address keeps it. A report writes a description under the keys every
// report has, and none for a vulnerability that has none.
func TestReadFrom(t *testing.T) {
	entries := []softwarelist.SoftwareEntry{{Name: "curl", Version: "1.0-1", Manager: softwarelist.ManagerDpkg}}
	m, err := New(softwarelist.ManagerDpkg, vulnrecord.FixClears, entries, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []vulnrecord.Record{said("A-1", "", "a heap overflow", true, "CVE-2026-1"), said("B-1", "https://b.example/1", "curl - security update", false, "CVE-2026-1"), said("D-1", "", "", false, "CVE-2026-3")} {
		if err := m.Add(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.From("tracking", softwarelist.ManagerDpkg, vulnrecord.FixClears)(said("bug-1", "", "curl: an overflow", false, "CVE-2026-1")); err != nil {
		t.Fatal(err)
	}
	v := m.Result()
	use := dataset.Use{Provenance: dataset.Provenance{ID: "records", Source: "https://data.example/records"}}
	also := []dataset.Use{{Provenance: dataset.Provenance{ID: "tracking", Source: "https://data.example/tracking"}}, {Provenance: dataset.Provenance{ID: "other"}, NotDone: "other is not held"}}
	v.ReadFrom(use, also)
	if v.Use != use || !slices.Equal(v.Also, also) {
		t.Errorf("the view states %+v and %+v", v.Use, v.Also)
	}
	want := map[string][]string{"CVE-2026-3": {}, "CVE-2026-1": {
		"a heap overflow (cut) by A-1 at https://data.example/records",
		"curl - security update by B-1 at https://b.example/1",
		"curl: an overflow by bug-1 at https://data.example/tracking"}}
	if got := describedIn(v); !reflect.DeepEqual(got, want) {
		t.Errorf("described %q, want %q", got, want)
	}

	found := v.Packages[0].Vulnerabilities
	if len(found) != 2 || found[0].ID != "CVE-2026-1" {
		t.Fatalf("the vulnerabilities are %+v", found)
	}
	const keys = `"descriptions":[{"text":"a heap overflow","cut":true,"records":["A-1"],"address":"https://data.example/records"},{"text":"curl - security update","records":["B-1"],"address":"https://b.example/1"},`
	if data, err := json.Marshal(found[0]); err != nil || !strings.Contains(string(data), keys) {
		t.Errorf("the JSON report writes %s, %v; want %s", data, err, keys)
	}
	const yamlKeys = "descriptions:\n    - text: a heap overflow\n      cut: true\n      records:\n        - A-1\n      address: https://data.example/records\n    - text: curl - security update\n      records:\n        - B-1\n      address: https://b.example/1\n"
	if data, err := yaml.Marshal(found[0]); err != nil || !strings.Contains(string(data), yamlKeys) {
		t.Errorf("the YAML report writes %s, %v; want %s", data, err, yamlKeys)
	}
	for _, marshal := range []func(any) ([]byte, error){json.Marshal, yaml.Marshal} {
		if data, err := marshal(found[1]); err != nil || strings.Contains(string(data), "descriptions") {
			t.Errorf("a vulnerability no record describes is written %s, %v", data, err)
		}
	}
}

// The text report writes, under each vulnerability it lists, what its records
// state of it: one description alone, several each led by the records that
// state it, several the same records state with no lead, and a cut one
// saying that it was cut and where the whole text is,
// in the lists of the known exploited, of those with a fix available, and of
// those a status lists. A text that holds a character a terminal would act
// on is written quoted, a vulnerability no record describes has no such
// line, and one the report counts and does not list has its description in
// no line.
func TestWriteTextDescribes(t *testing.T) {
	fixable := func(id string, records []string, descriptions ...Description) Vulnerability {
		return Vulnerability{ID: id, Status: StatusFixAvailable, Fixed: "2.0-1", Records: records, Descriptions: descriptions}
	}
	exploited := fixable("CVE-2026-4", []string{"F-1"}, Description{Text: "a stack overflow", Cut: true, Records: []string{"F-1"}})
	exploited.KnownExploited = &kev.Entry{Added: "2026-11-21", Ransomware: "Unknown"}
	kevUse := dataset.Use{Provenance: dataset.Provenance{ID: "kev", Version: "2026.11.21", DataDate: "2026-11-21", State: dataset.StateCurrent}}
	v := View{KnownExploited: &kevUse, Installed: 1, Packages: []PackageMatches{{Package: "curl", Installed: "1.0-1", Vulnerabilities: []Vulnerability{
		fixable("CVE-2026-1", []string{"A-1", "B-1", "C-1"},
			Description{Text: "a heap overflow", Cut: true, Records: []string{"A-1"}, Address: "https://a.example/1"},
			Description{Text: "curl - security update", Records: []string{"B-1", "C-1"}, Address: "https://b.example/1"}),
		fixable("CVE-2026-2", []string{"D-1"}, Description{Text: "curl: an overflow", Records: []string{"D-1"}, Address: "https://d.example/1"}),
		fixable("CVE-2026-3", []string{"E-1"}),
		fixable("CVE-2026-8", []string{"H-1"},
			Description{Text: "curl: an underflow", Records: []string{"H-1"}},
			Description{Text: "libcurl: an underflow", Records: []string{"H-1"}}),
		exploited,
		{ID: "CVE-2026-5", Status: StatusTracked, Records: []string{"bug-1"}, Descriptions: []Description{{Text: "curl: tracked", Records: []string{"bug-1"}}}},
		{ID: "CVE-2026-6", Status: StatusUnversioned, Records: []string{"KB1"}, Descriptions: []Description{{Text: "curl: no build\x1b[2J", Records: []string{"KB1"}}}},
		{ID: "CVE-2026-7", Status: StatusUnfixed, Records: []string{"G-1"}, Descriptions: []Description{{Text: "never listed", Records: []string{"G-1"}}}},
	}}}}
	v.count()
	var b strings.Builder
	if err := WriteText(&b, v); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"  -               CVE-2026-4           curl 1.0-1, fixed in 2.0-1; named by F-1; added 2026-11-21, ransomware use Unknown\n" +
			"      a stack overflow ... (cut)\n",
		"\nFix available:\n" +
			"  -               CVE-2026-1           curl 1.0-1, fixed in 2.0-1; named by A-1, B-1, C-1\n" +
			"      A-1: a heap overflow ... (cut; full text at https://a.example/1)\n" +
			"      B-1, C-1: curl - security update\n" +
			"  -               CVE-2026-2           curl 1.0-1, fixed in 2.0-1; named by D-1\n" +
			"      curl: an overflow\n" +
			"  -               CVE-2026-3           curl 1.0-1, fixed in 2.0-1; named by E-1\n" +
			"  -               CVE-2026-8           curl 1.0-1, fixed in 2.0-1; named by H-1\n" +
			"      curl: an underflow\n" +
			"      libcurl: an underflow\n" +
			"\n",
		"  CVE-2026-5           curl 1.0-1, bug-1\n      curl: tracked\n",
		"  CVE-2026-6           curl 1.0-1, KB1\n      \"curl: no build\\x1b[2J\"\n",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the report lacks\n%s\nin\n%s", want, b.String())
		}
	}
	if strings.Contains(b.String(), "never listed") {
		t.Errorf("the report describes a vulnerability it does not list:\n%s", b.String())
	}
}

// A package a source names at no version names the snaps that carry it, as
// every line that counts a package's vulnerabilities does.
func TestUnconfirmedNamesItsSnaps(t *testing.T) {
	v := View{Packages: []PackageMatches{{Package: "sudo", Installed: "1.9.9", CarriedBy: []Carrier{{Snap: "core22", Revision: "3177"}},
		Vulnerabilities: []Vulnerability{{ID: "CVE-2026-1", Status: StatusUnconfirmed}}}}}
	v.count()
	var b strings.Builder
	writeUnconfirmed(render.NewErrWriter(&b), v)
	if want := "  sudo 1.9.9: 1; in core22 3177\n"; !strings.HasSuffix(b.String(), want) {
		t.Errorf("wrote %q, want it to end %q", b.String(), want)
	}
}

// Each status a match gives has a place in the one order and is counted in
// a place of its own, and only one no claim gives is confirmed.
func TestEveryStatusIsTalliedApart(t *testing.T) {
	statuses := []string{StatusUnfixed}
	for _, f := range fixStatuses {
		statuses = append(statuses, f.status)
	}
	claimed := map[string]bool{}
	for _, c := range claimStatuses {
		statuses, claimed[c.status] = append(statuses, c.status), true
	}
	counted := map[string]string{}
	for _, status := range statuses {
		want := Confirmed
		switch {
		case status == StatusUnconfirmed:
			want = Unconfirmed
		case claimed[status]:
			want = Undetermined
		}
		if got := (Vulnerability{Status: status}).Certainty(); got != want {
			t.Errorf("%q is taken as %s, want %s", status, got.Heading(), want.Heading())
		}
		if _, ok := statusOrder[status]; !ok {
			t.Errorf("%q has no place in the order", status)
		}
		tally := reflect.ValueOf(PackageMatches{Vulnerabilities: []Vulnerability{{Status: status}}}.Tally())
		var in []string
		for i := range tally.NumField() {
			if tally.Field(i).Int() > 0 {
				in = append(in, tally.Type().Field(i).Name)
			}
		}
		if len(in) != 1 {
			t.Errorf("%q is counted in %v", status, in)
			continue
		}
		if other, ok := counted[in[0]]; ok {
			t.Errorf("%q and %q are both counted in %s", status, other, in[0])
		}
		counted[in[0]] = status
	}
	if len(counted) != len(statusOrder) {
		t.Errorf("%d statuses are counted apart, %d are ordered", len(counted), len(statusOrder))
	}
}

// A vulnerability one record names with a fix and no version and another at
// no version is shown with its fix unversioned, since that says a fix
// exists, whichever is given first; one named at no version beside a
// tracking bug is shown as that.
func TestClaimsRankByWhatTheySay(t *testing.T) {
	entries := []softwarelist.SoftwareEntry{{Name: "zstd", Version: "1.5.7-1.fc44", Manager: "rpm", Source: "zstd"}}
	fix := unversioned("MS-1", "CVE-2026-1", "zstd")
	atNoVersion := unversioned("NVD-1", "CVE-2026-1", "zstd")
	atNoVersion.Claim = vulnrecord.NoVersion
	bug := trackingBug("rhbz#1", "CVE-2026-1", "zstd")
	for _, combining := range []vulnrecord.Combining{vulnrecord.FixClears, vulnrecord.AnyRange} {
		for name, tt := range map[string]struct {
			records []vulnrecord.Record
			want    string
		}{
			"no version, then a fix": {[]vulnrecord.Record{atNoVersion, fix}, "no fixed version stated  NVD-1,MS-1"},
			"a fix, then no version": {[]vulnrecord.Record{fix, atNoVersion}, "no fixed version stated  MS-1,NVD-1"},
			"a bug and no version":   {[]vulnrecord.Record{bug, atNoVersion}, "unconfirmed  rhbz#1,NVD-1"},
		} {
			if got := statuses(combined(t, combining, entries, tt.records...))["zstd CVE-2026-1"]; got != tt.want {
				t.Errorf("%v, %s: %q, want %q", combining, name, got, tt.want)
			}
		}
	}
}

// An application and a package of one name and version are listed in one
// order on every match, the match's own manager first.
func TestUnitsOfOneNameAreListedInOneOrder(t *testing.T) {
	entries := []softwarelist.SoftwareEntry{
		{Name: "atlas", Version: "1.4", Manager: "rpm"},
		application("atlas", "1.4", "Kite"),
	}
	for range 50 {
		m, err := New("rpm", vulnrecord.FixClears, entries, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Add(record("CVE-2026-1", nil, "atlas", events("introduced", "0"))); err != nil {
			t.Fatal(err)
		}
		if err := m.From("applications", softwarelist.ManagerApplication, vulnrecord.FixClears)(ofVendor("CVE-2026-2", "kite", "atlas", events("introduced", "0"))); err != nil {
			t.Fatal(err)
		}
		v := m.Result()
		var got []string
		for _, pkg := range v.Packages {
			got = append(got, pkg.Order)
		}
		if want := []string{"", softwarelist.ManagerApplication}; !slices.Equal(got, want) {
			t.Fatalf("listed by order %q, want %q", got, want)
		}
	}
}
