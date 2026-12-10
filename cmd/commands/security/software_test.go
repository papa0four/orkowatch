// cmd/commands/security/software_test.go

package security

import (
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/tone"
	"github.com/papa0four/orkowatch/internal/tui"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
)

// inventory is a dpkg host: two binaries of openssl, bash, coreutils, which
// nothing is matched to, and a package of another manager.
func inventory() softwarelist.SoftwareView {
	return softwarelist.View([]softwarelist.SoftwareEntry{
		{Name: "bash", Version: "5.1-6ubuntu1", Manager: "dpkg", Source: "bash", SourceVersion: "5.1-6ubuntu1"},
		{Name: "coreutils", Version: "8.32-4", Manager: "dpkg", Source: "coreutils", SourceVersion: "8.32-4"},
		{Name: "libssl3", Version: "3.0.2-1", Manager: "dpkg", Source: "openssl", SourceVersion: "3.0.2-1"},
		{Name: "openssl", Version: "3.0.2-1", Manager: "dpkg", Source: "openssl", SourceVersion: "3.0.2-1"},
		{Name: "snapd-thing", Version: "1.0", Manager: "rpm"},
	})
}

// windowsMatch is a match of a Windows host's build, which found one
// vulnerability with no fixed version stated in it when found is set and
// nothing otherwise, and the host's applications, which no dataset covers.
func windowsMatch(found bool) (softwarelist.SoftwareView, vulnmatch.View) {
	const windows, build = "Microsoft Windows 11 Home", "10.0.26300.10075"
	v := vulnmatch.View{Use: dataset.Use{Provenance: dataset.Provenance{ID: "msrc-windows", Version: "10.0.26300 x64 client", DataDate: "2026-11-10", State: dataset.StateCurrent}},
		Order: "windows", Systems: []vulnmatch.System{{Name: windows, Installed: build}}, Packages: []vulnmatch.PackageMatches{}}
	if found {
		v.Packages = []vulnmatch.PackageMatches{{Package: windows, Installed: build, System: true, Vulnerabilities: []vulnmatch.Vulnerability{
			{ID: "CVE-2026-1", Status: vulnmatch.StatusUnversioned, Severity: vulnmatch.Severity{Label: "Important", Level: vulnmatch.LevelHigh, Basis: "advisory rating"}, Records: []string{"KB5132043"}},
		}}}
		v.Counts.Unversioned = 1
	}
	apps := softwarelist.View([]softwarelist.SoftwareEntry{{Name: windows, Version: build}, {Name: "An Application", Version: "1.0", Manager: softwarelist.ManagerApplication}})
	return apps, v
}

// A unit of the host's system has no record in the Software tab, whatever
// was found in it, and a tab no package of which was matched has no filter
// and no switch. An application of a system whose applications no dataset
// covers says so, even one named as the system is, in a match that was made
// of the system and in one that was not made; a tab of matched packages keeps
// its filter and its switch.
func TestSoftwareTabApplications(t *testing.T) {
	const note = "not matched: no dataset covers Windows applications"
	for _, found := range []bool{true, false} {
		apps, v := windowsMatch(found)
		v.Applications = "Windows"
		tab := softwareTab(apps, &v)
		if len(tab.Records) != len(apps.Packages) || len(tab.Filters) != 0 || tab.Switch.Key != "" {
			t.Fatalf("found %v: records %+v, filters %+v, switch %+v", found, tab.Records, tab.Filters, tab.Switch)
		}
		for _, app := range tab.Records {
			if len(app.Filters) != 0 || field(app, "vulnerabilities") != note || field(app, "system") != "" || field(app, "package manager") != "" {
				t.Errorf("found %v: the application %s is under %q with %+v", found, app.Title, app.Filters, app.Fields)
			}
		}
	}

	apps, _ := windowsMatch(false)
	notMade := vulnmatch.View{Use: dataset.Use{NotDone: "no dataset owatch knows covers the applications installed on Windows."}, Applications: "Windows"}
	for _, app := range softwareTab(apps, &notMade).Records {
		if got := field(app, "vulnerabilities"); got != note {
			t.Errorf("with no match made the application %s says %q", app.Title, got)
		}
	}

	linux := matchedView()
	linux.Order = "dpkg"
	linux.Systems = []vulnmatch.System{{Name: "linux", Installed: "7.0.0-44.44", Kernel: "7.0.0-44-generic", Running: true}}
	tab := softwareTab(inventory(), &linux)
	if len(tab.Records) != len(inventory().Packages) || len(tab.Filters) != 1 || tab.Switch.Key != "a" {
		t.Errorf("a match of packages and a system gives %d records for %d packages, filters %+v, switch %+v", len(tab.Records), len(inventory().Packages), tab.Filters, tab.Switch)
	}
}

// A package the match holds as part of the system, as the modules of the
// running kernel, is joined to the system's match and says so when nothing
// was found; one of a kernel installed beside it is joined to its own.
func TestSoftwareTabPackageOfTheSystem(t *testing.T) {
	modules := softwarelist.SoftwareEntry{Name: "linux-modules-7.0.0-44-generic", Version: "7.0.0-44.44", Manager: "dpkg", Source: "linux", SourceVersion: "7.0.0-44.44"}
	older := softwarelist.SoftwareEntry{Name: "linux-modules-7.0.0-43-generic", Version: "7.0.0-43.43", Manager: "dpkg", Source: "linux", SourceVersion: "7.0.0-43.43"}
	inventory := softwarelist.View([]softwarelist.SoftwareEntry{modules, older})
	v := vulnmatch.View{Use: dataset.Use{Provenance: dataset.Provenance{ID: "osv-ubuntu", Version: "Ubuntu:26.04:LTS", DataDate: "2026-12-01", State: dataset.StateCurrent}},
		Order: "dpkg", Counts: vulnmatch.Counts{Packages: 1}, Systems: []vulnmatch.System{{Name: "linux", Installed: "7.0.0-44.44"}}, Packages: []vulnmatch.PackageMatches{
			{Package: "linux", Installed: "7.0.0-44.44", System: true, Vulnerabilities: []vulnmatch.Vulnerability{
				{ID: "CVE-2026-4", Status: vulnmatch.StatusFixAvailable, Fixed: "7.0.0-45.45", Severity: vulnmatch.Severity{Label: "high", Level: vulnmatch.LevelHigh}, Records: []string{"UBUNTU-CVE-2026-4"}},
			}},
		}}
	tab := softwareTab(inventory, &v)
	if got := recordOf(t, tab, modules.Name); !slices.Equal(got.Filters[0], []string{"affected", "fix available"}) || !strings.Contains(field(got, "vulnerabilities"), "1 fixable") {
		t.Errorf("the running kernel's modules are under %q with %+v; want the system's match", got.Filters, got.Fields)
	}
	if got := recordOf(t, tab, older.Name); got.Filters[0] != nil || field(got, "vulnerabilities") != "none matched; this does not say the package has none" {
		t.Errorf("an older kernel's modules are under %q with %+v; want their own match", got.Filters, got.Fields)
	}

	v.Packages = []vulnmatch.PackageMatches{}
	if got := recordOf(t, softwareTab(inventory, &v), modules.Name); field(got, "vulnerabilities") != "none matched; this does not say the system has none" {
		t.Errorf("the running kernel's modules with nothing found say %q", field(got, "vulnerabilities"))
	}
}

// A package part of a unit of the system not judged says why and falls under
// no option of the filter, and the unit itself has no record; a package of
// its own is joined to its own match.
func TestSoftwareTabSystemNotJudged(t *testing.T) {
	kernel := softwarelist.SoftwareEntry{Name: "linux-virt", Version: "6.18.60-r0", Manager: "apk", Source: "linux-lts", Kernel: "6.18.60-0-virt"}
	busybox := softwarelist.SoftwareEntry{Name: "busybox", Version: "1.37.0-r30", Manager: "apk", Source: "busybox"}
	v := vulnmatch.View{Use: dataset.Use{Provenance: dataset.Provenance{ID: "osv-alpine", Version: "Alpine:v3.24", DataDate: "2026-12-01", State: dataset.StateCurrent}},
		Order: "apk", Systems: []vulnmatch.System{
			{Name: "linux-lts", Installed: "6.18.60-r0", NotJudged: "no record names it"},
			{Name: "Linux kernel", Installed: "6.18.60-0-virt", NotJudged: "no installed package the inventory lists installs it"},
		}, Counts: vulnmatch.Counts{Packages: 1}, Packages: []vulnmatch.PackageMatches{}}
	tab := softwareTab(softwarelist.View([]softwarelist.SoftwareEntry{kernel, busybox}), &v)
	if len(tab.Records) != 2 {
		t.Fatalf("the tab holds %+v, want the two packages alone", tab.Records)
	}
	for title, want := range map[string]string{
		"linux-virt": "not judged: no record names it",
		"busybox":    "none matched; this does not say the package has none",
	} {
		if got := recordOf(t, tab, title); got.Filters[0] != nil || field(got, "vulnerabilities") != want {
			t.Errorf("%s is under %q and says %q, want %q", title, got.Filters, field(got, "vulnerabilities"), want)
		}
	}
}

// record returns the record titled title.
func recordOf(t *testing.T, tab tui.Tab, title string) tui.Record {
	t.Helper()
	for _, r := range tab.Records {
		if r.Title == title {
			return r
		}
	}
	t.Fatalf("no record %q", title)
	return tui.Record{}
}

// Each package of the manager matched shows its counts and worst severity,
// joined to its match by the source the records name, so both binaries of
// openssl share its vulnerabilities; its detail lists them in the match's order,
// each with the records that name it;
// it falls under affected, and under fix available when one has a fix; a
// package nothing is matched to says so without being called clean; and one
// of another manager is left as the inventory has it.
func TestSoftwareTabCounts(t *testing.T) {
	v := matchedView()
	v.Order = "dpkg"
	tab := softwareTab(inventory(), &v)

	for _, name := range []string{"libssl3", "openssl"} {
		r := recordOf(t, tab, name)
		if r.Subtitle.String() != "3.0.2-1  1 fixable, 1 unfixed; worst Important" || !slices.Equal(r.Filters[0], []string{"affected", "fix available"}) {
			t.Errorf("%s: %q under %q", name, r.Subtitle.String(), r.Filters)
		}
		if got := field(r, "matched against osv-ubuntu, Ubuntu:22.04, data of 2026-11-24, current"); got != "CVE-2026-1  fixed in 3.0.2-2  Important  UBUNTU-CVE-2026-1, USN-1-1\nCVE-2026-2  unfixed  low  UBUNTU-CVE-2026-2" {
			t.Errorf("%s lists %q", name, got)
		}
	}
	if r := recordOf(t, tab, "bash"); r.Subtitle.String() != "5.1-6ubuntu1  1 unfixed" || !slices.Equal(r.Filters[0], []string{"affected"}) {
		t.Errorf("bash: %q under %q", r.Subtitle.String(), r.Filters)
	}
	if r := recordOf(t, tab, "coreutils"); r.Subtitle.String() != "8.32-4" || len(r.Filters[0]) != 0 || !strings.Contains(field(r, "vulnerabilities"), "does not say the package has none") {
		t.Errorf("coreutils: %q under %q, %q", r.Subtitle.String(), r.Filters, field(r, "vulnerabilities"))
	}
	if r := recordOf(t, tab, "snapd-thing"); r.Subtitle.String() != "1.0" || len(r.Filters[0]) != 0 || field(r, "vulnerabilities") != "" {
		t.Errorf("a package of another manager: %+v", r)
	}

	if len(tab.Filters) != 1 || !slices.Equal(tab.Filters[0].Options, []string{tui.All, "affected", "fix available"}) || tab.Filters[0].Start != tui.All {
		t.Errorf("filters %+v", tab.Filters)
	}
	if want := (tui.Switch{Key: "a", Filter: "vulnerabilities", A: tui.All, B: "affected", Hint: "affected or all"}); tab.Switch != want {
		t.Errorf("switch %+v", tab.Switch)
	}
}

// With no match made the tab is the inventory, with no filter and no switch,
// and each package says why; with no match in the report at all it is the
// inventory alone.
func TestSoftwareTabWithoutAMatch(t *testing.T) {
	tab := softwareTab(inventory(), &vulnmatch.View{Use: dataset.Use{NotDone: "osv-ubuntu is not held"}})
	if r := recordOf(t, tab, "bash"); len(tab.Filters) != 0 || tab.Switch.Key != "" || r.Subtitle.String() != "5.1-6ubuntu1" ||
		field(r, "vulnerabilities") != "Matching was not done: osv-ubuntu is not held" {
		t.Errorf("with no match made: filters %+v, switch %+v, record %+v", tab.Filters, tab.Switch, r)
	}
	tab = softwareTab(inventory(), nil)
	if r := recordOf(t, tab, "bash"); len(tab.Filters) != 0 || field(r, "vulnerabilities") != "" || len(r.Filters) != 0 {
		t.Errorf("with no match in the report: %+v, %+v", tab.Filters, r)
	}
}

// A package's row colors only the level after worst, in that level's tone, and
// leaves its version and counts in the terminal's color.
func TestSoftwareRowColorsTheWorstLevel(t *testing.T) {
	v := matchedView()
	v.Order = "dpkg"
	r := recordOf(t, softwareTab(inventory(), &v), "openssl")
	var toned []tui.Span
	for _, s := range r.Subtitle {
		if s.Tone != tone.Plain {
			toned = append(toned, s)
		}
	}
	if len(toned) != 1 || toned[0] != (tui.Span{Text: "Important", Tone: tone.High}) {
		t.Errorf("the row's toned words are %+v, want Important in the high tone alone", toned)
	}
}
