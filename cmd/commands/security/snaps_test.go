// cmd/commands/security/snaps_test.go

package security

import (
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/tui"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
)

// The release the packages inside the judged snaps of snapsView are of, and
// the dataset they were matched against as a record states it.
const (
	snapRelease = "ubuntu 22.04"
	snapAgainst = "osv-ubuntu-snaps"
)

// snapsView is matchedView with snaps beside the host's own match: two
// revisions of core22, one disabled, and one of gnome, of one release, whose
// match found bash, at the name and version of the host's own and with the
// host's own vulnerability among its two, in all three, dbus in the enabled
// core22 alone, and one pair of a package of gnome's it could not judge;
// themes, of a release whose match found nothing; and firefox, not judged.
func snapsView() vulnmatch.View {
	v := matchedView()
	v.Order = softwarelist.ManagerDpkg
	old, core, gnome := vulnmatch.Carrier{Snap: "core22", Revision: "3129", Disabled: true}, vulnmatch.Carrier{Snap: "core22", Revision: "3177"}, vulnmatch.Carrier{Snap: "gnome", Revision: "10"}
	v.Snaps = []vulnmatch.SnapJudged{
		{Name: "core22", Revision: "3129", Disabled: true, Release: snapRelease, Packages: 1},
		{Name: "core22", Revision: "3177", Release: snapRelease, Packages: 2},
		{Name: "firefox", Revision: "7", NotJudged: "it records no packages"},
		{Name: "gnome", Revision: "10", Release: snapRelease, Packages: 2},
		{Name: "themes", Revision: "5", Release: "ubuntu 20.04", Packages: 1},
	}
	v.Carried = []vulnmatch.CarriedMatch{
		{Release: "ubuntu 20.04", View: vulnmatch.View{Use: dataset.Use{Provenance: dataset.Provenance{ID: snapAgainst, Version: "Ubuntu:20.04"}}, Order: softwarelist.ManagerDpkg, Packages: []vulnmatch.PackageMatches{}}},
		{Release: snapRelease, View: vulnmatch.View{Use: dataset.Use{Provenance: dataset.Provenance{ID: snapAgainst, Version: "Ubuntu:22.04"}}, Order: softwarelist.ManagerDpkg,
			Packages: []vulnmatch.PackageMatches{
				{Package: "bash", Installed: "5.1-6ubuntu1", CarriedBy: []vulnmatch.Carrier{old, core, gnome}, Vulnerabilities: []vulnmatch.Vulnerability{
					{ID: "CVE-2026-9", Status: vulnmatch.StatusUnfixed, Severity: vulnmatch.Severity{Label: "high", Level: vulnmatch.LevelHigh, Basis: "Ubuntu priority"}, Records: []string{"UBUNTU-CVE-2026-9"}},
					{ID: "CVE-2026-3", Status: vulnmatch.StatusFixUpstream, Fixed: "5.1-6ubuntu1.2", Severity: vulnmatch.Severity{Label: "medium", Level: vulnmatch.LevelMedium, Basis: "Ubuntu priority"}, Records: []string{"UBUNTU-CVE-2026-3"}},
				}},
				{Package: "dbus", Installed: "1.12", CarriedBy: []vulnmatch.Carrier{core}, Vulnerabilities: []vulnmatch.Vulnerability{
					{ID: "CVE-2026-8", Status: vulnmatch.StatusUnfixed, Severity: vulnmatch.Severity{Label: "low", Level: vulnmatch.LevelLow, Basis: "Ubuntu priority"}, Records: []string{"UBUNTU-CVE-2026-8"}},
				}},
			},
			NotMatched: []vulnmatch.NotMatched{{ID: "CVE-2026-7", Package: "zlib", Installed: "1:x", CarriedBy: []vulnmatch.Carrier{gnome}, Reason: "its version is in no form the order reads"}},
			Counts:     vulnmatch.Counts{Packages: 3, FixUpstream: 1, Unfixed: 2, NotMatched: 1},
		}},
	}
	return v
}

// snapsInventory is inventory with the snaps snapsView states.
func snapsInventory() softwarelist.SoftwareView {
	packages := inventory().Packages
	for _, s := range snapsView().Snaps {
		packages = append(packages, softwarelist.SoftwareEntry{Name: s.Name, Version: "1.0", Manager: softwarelist.ManagerSnap, Revision: s.Revision, Disabled: s.Disabled})
	}
	return softwarelist.View(packages)
}

// hostNotDone is v with the host's own match not made, as a host no dataset
// covers has its snaps judged.
func hostNotDone(v vulnmatch.View) vulnmatch.View {
	return vulnmatch.View{Use: dataset.Use{NotDone: "no dataset covers this host"}, Snaps: v.Snaps, Carried: v.Carried}
}

// titled is the records of tab with title, in the tab's order.
func titled(tab tui.Tab, title string) []tui.Record {
	var found []tui.Record
	for _, r := range tab.Records {
		if r.Title == title {
			found = append(found, r)
		}
	}
	return found
}

// The vulnerabilities of the packages inside snaps are records beside the
// host's own, in the one order: each states the revisions that carry its
// package, the release, and its own dataset, falls under each snap that
// carries it of the filter by what carries a package, and is another record
// than the host's of the same vulnerability, name, and version; the host's
// fall under the host; a pair not judged of a snap's package says what
// carries it; the filter lists the host and each snap, and the statuses
// those of the snaps' packages too. A view with no snaps has no such filter.
func TestVulnerabilitiesTabSnaps(t *testing.T) {
	v := snapsView()
	tab := vulnerabilitiesTab(v)
	software := snapsInventory()
	if err := BrowserReport(BrowserSource{Software: &software, Vulns: &v}).Check(); err != nil {
		t.Fatal(err)
	}
	if len(tab.Records) != 8 || tab.Records[0].Title != "CVE-2026-1  openssl" || tab.Records[1].Title != "CVE-2026-9  bash" {
		t.Fatalf("%d records, the first %q and %q; want 8, the host's fixable high and then the snaps' unfixed high", len(tab.Records), tab.Records[0].Title, tab.Records[1].Title)
	}
	last := len(tab.Filters) - 1
	if f := tab.Filters[last]; f.Name != "carried by" || f.Start != tui.All || !slices.Equal(f.Options, []string{tui.All, "the host", "snap core22", "snap gnome"}) {
		t.Errorf("the last filter is %+v", f)
	}
	if got := tab.Filters[0].Options; !slices.Contains(got, vulnmatch.StatusFixUpstream) {
		t.Errorf("the statuses are %q, without the snaps' packages' fixed upstream", got)
	}

	both := titled(tab, "CVE-2026-3  bash")
	if len(both) != 2 {
		t.Fatalf("the host's and the snaps' bash are %d records", len(both))
	}
	inside, own := both[0], both[1]
	if field(inside, "carried by") != "core22 3129 (disabled)\ncore22 3177\ngnome 10" || field(inside, "packages of") != snapRelease || !strings.HasPrefix(field(inside, "matched against"), snapAgainst) {
		t.Errorf("the snaps' bash states carried by %q, packages of %q, matched against %q", field(inside, "carried by"), field(inside, "packages of"), field(inside, "matched against"))
	}
	if got := inside.Filters[last]; !slices.Equal(got, []string{"snap core22", "snap gnome"}) || !strings.HasSuffix(inside.Subtitle.String(), "in a snap") {
		t.Errorf("the snaps' bash falls under %q, with the subtitle %q", got, inside.Subtitle.String())
	}
	if got := own.Filters[last]; !slices.Equal(got, []string{"the host"}) || field(own, "carried by") != "" || !strings.HasPrefix(field(own, "matched against"), "osv-ubuntu,") || strings.Contains(own.Subtitle.String(), "snap") {
		t.Errorf("the host's bash falls under %q, carried by %q, matched against %q", got, field(own, "carried by"), field(own, "matched against"))
	}

	for title, want := range map[string]string{"CVE-2026-4  nodejs": "the host", "CVE-2026-7  zlib": "snap gnome"} {
		r := titled(tab, title)[0]
		if got := r.Filters[last]; !slices.Equal(got, []string{want}) || (want != "the host") != (field(r, "carried by") == "gnome 10") {
			t.Errorf("%s, not matched, falls under %q and is carried by %q", title, got, field(r, "carried by"))
		}
	}

	if plain := vulnerabilitiesTab(matchedView()); len(plain.Filters) != 2 || len(plain.Records[0].Filters) != 2 {
		t.Errorf("a view with no snaps has %d filters", len(plain.Filters))
	}
}

// A host whose own match was not made and whose snaps' packages were has
// the reason as the first record, under the host and in no band, then the
// snaps' records, which its note would hide.
func TestVulnerabilitiesTabSnapsOfAHostNotMatched(t *testing.T) {
	v := hostNotDone(snapsView())
	tab := vulnerabilitiesTab(v)
	software := snapsInventory()
	if err := BrowserReport(BrowserSource{Software: &software, Vulns: &v}).Check(); err != nil {
		t.Fatal(err)
	}
	if tab.Note != "" || len(tab.Records) != 5 || tab.Filters[0].Start != tui.All {
		t.Fatalf("note %q, %d records, opening on %q; want no note, the reason and four of the snaps, on all", tab.Note, len(tab.Records), tab.Filters[0].Start)
	}
	first, last := tab.Records[0], len(tab.Filters)-1
	if first.Title != "the host" || first.Band != "" || first.Key != "" || field(first, "not matched") != "Matching was not done: no dataset covers this host" || !slices.Equal(first.Filters[last], []string{"the host"}) || !slices.Equal(first.Filters[0], []string{statusNotMatched}) {
		t.Errorf("the first record is %+v", first)
	}
	if got := tab.Records[1]; got.Title != "CVE-2026-9  bash" || !slices.Equal(got.Filters[last], []string{"snap core22", "snap gnome"}) {
		t.Errorf("the second record is %q under %q", got.Title, got.Filters[last])
	}
}

// snapSaid is what a snap's record of the Software tab is to state: its
// vulnerabilities field, the affected packages it lists, a line each, and
// whether it falls under affected.
type snapSaid struct {
	title, revision, vulnerabilities, references string
	affected                                     bool
}

// check reports where r, the record of want's snap in the run name, differs
// from want, or lists a package that does not lead to a record of led, the
// Vulnerabilities tab's records by key, of that package inside snaps.
func (want snapSaid) check(t *testing.T, name string, r tui.Record, led map[string]string) {
	t.Helper()
	const group = "affected packages inside, matched against " + snapAgainst + ", Ubuntu:22.04"
	var listed string
	for _, g := range r.References {
		if !strings.HasPrefix(g.Label, group) {
			t.Errorf("%s: %s %s lists under %q", name, want.title, want.revision, g.Label)
		}
		listed = texts(g.References)
		for _, ref := range g.References {
			unit, _, _ := strings.Cut(ref.Text, " ")
			if to := led[ref.Key]; ref.Tab != tui.TabVulnerabilities || !strings.HasSuffix(to, "  "+unit+" of "+snapRelease) {
				t.Errorf("%s: %q leads to %q", name, ref.Text, to)
			}
		}
	}
	if got := field(r, "vulnerabilities"); got != want.vulnerabilities || listed != want.references || slices.Contains(r.Filters[0], optionAffected) != want.affected {
		t.Errorf("%s: %s %s states %q, lists %q, under %q", name, want.title, want.revision, got, listed, r.Filters[0])
	}
	if want.affected != strings.HasSuffix(r.Subtitle.String(), "; worst high") {
		t.Errorf("%s: %s %s has the subtitle %q", name, want.title, want.revision, r.Subtitle.String())
	}
}

// A snap's record states how many packages of which release were judged
// with the tally and worst severity across those it carries that were found
// affected, lists each such package as a reference to the first of its
// vulnerabilities, and falls under affected; a revision that carries fewer
// states fewer; one nothing was found in says so without being called
// clean; one not judged says why. All of it holds on a host whose own match
// was not made, where the tab keeps its filter.
func TestSoftwareTabSnaps(t *testing.T) {
	for name, v := range map[string]vulnmatch.View{"matched": snapsView(), "host not matched": hostNotDone(snapsView())} {
		tab := softwareTab(snapsInventory(), &v)
		if len(tab.Filters) != 1 || tab.Switch.Key != affectedSwitchKey {
			t.Fatalf("%s: the tab has filters %+v", name, tab.Filters)
		}
		led := map[string]string{}
		for _, r := range vulnerabilitiesTab(v).Records {
			led[r.Key] = r.Title + " of " + field(r, "packages of")
		}
		for _, want := range []snapSaid{
			{"core22", "3129", "1 package of ubuntu 22.04 judged: 1 fixed upstream, 1 unfixed; worst high", "bash 5.1-6ubuntu1: 1 fixed upstream, 1 unfixed; worst high", true},
			{"core22", "3177", "2 packages of ubuntu 22.04 judged: 1 fixed upstream, 2 unfixed; worst high", "bash 5.1-6ubuntu1: 1 fixed upstream, 1 unfixed; worst high\ndbus 1.12: 1 unfixed; worst low", true},
			{"themes", "5", "1 package of ubuntu 20.04 judged: none matched; this does not say the snap has none", "", false},
			{"firefox", "7", "not judged: it records no packages", "", false},
		} {
			at := slices.IndexFunc(tab.Records, func(r tui.Record) bool { return r.Title == want.title && field(r, "revision") == want.revision })
			want.check(t, name, tab.Records[at], led)
		}
	}
}

// A snap's packages' key differs from the host's own of the same
// vulnerability, name, and version, and by release.
func TestCarriedKeyNamesOneRecord(t *testing.T) {
	keys := []string{vulnerabilityKey("CVE-2026-1", "bash", "5.1", false), carriedKey("ubuntu 22.04", "CVE-2026-1", "bash", "5.1"), carriedKey("ubuntu 20.04", "CVE-2026-1", "bash", "5.1")}
	slices.Sort(keys)
	if len(slices.Compact(keys)) != 3 {
		t.Errorf("the keys are %q", keys)
	}
}
