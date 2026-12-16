// internal/vulnmatch/associated_test.go

package vulnmatch

import (
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

// A condition's vulnerabilities are written under their count by unit, each
// unit with its own count: a line for each with its severity, its fix or its
// status, and its ties, and under it what its sources state of a mitigation
// and a workaround. A kernel installed and not running is counted and not
// listed, and a condition that lists none writes nothing.
func TestWriteAssociated(t *testing.T) {
	path := []ConditionTie{{Kind: TieSourcePath, On: "netfilter", By: []string{"net/netfilter/core.c", "net/ipv6/netfilter.c"}}}
	listed := []Associated{
		{ID: "CVE-1", Package: "shadow", Installed: "4.13", Status: StatusFixAvailable, Fixed: "4.14", Severity: Severity{Label: "high", Level: LevelHigh},
			Ties: []ConditionTie{{Kind: TiePackage, On: "passwd"}, {Kind: TiePackage, On: "uidmap"}}},
		{ID: "CVE-2", Package: "linux", Installed: "7.0", System: true, Kernel: kernelRunning, Status: StatusUnfixed, Ties: path,
			Mitigations: []vulnrecord.Text{{Text: "block the port\n\n  and the address"}}, Workarounds: []vulnrecord.Text{{Text: "unload the module", Cut: true, Address: "https://example.test/a"}}},
		{ID: "CVE-3", Package: "linux", Installed: "7.0", System: true, Kernel: kernelRunning, Status: StatusFixUpstream, Fixed: "7.1",
			Ties: []ConditionTie{{Kind: TieComponentName, On: "windows-firewall", By: []string{"Windows Filtering Platform (WFP)"}}}},
		{ID: "CVE-2", Package: "linux", Installed: "6.8", System: true, Kernel: kernelNotRunning, Status: StatusUnfixed, Ties: path},
		{ID: "CVE-4", Package: "linux", Installed: "6.8", System: true, Kernel: kernelNotRunning, Status: StatusUnfixed, Ties: path},
		{ID: "CVE-5", Package: "zlib", Installed: "1.3", Status: StatusUnfixed, Ties: []ConditionTie{{Kind: TiePackage, On: "zlib1g"}}},
	}
	write := func(listed []Associated) string {
		var out strings.Builder
		ew := render.NewErrWriter(&out)
		WriteAssociated(ew, "  ", listed)
		if err := ew.Err(); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	high, none := severityColumn(Severity{Label: "high"}), severityColumn(Severity{})
	if high == none {
		t.Fatal("a severity stated and none stated are written alike")
	}
	want := "  Vulnerabilities in what it rests on (6):\n" +
		"    shadow 4.13: 1\n" +
		"      " + high + "CVE-1                fixed in 4.14; package passwd; package uidmap\n" +
		"    linux 7.0, kernel running: 2\n" +
		"      " + none + "CVE-2                unfixed; source path net/netfilter/core.c, net/ipv6/netfilter.c (netfilter)\n" +
		"        mitigation: block the port\n" +
		"\n" +
		"            and the address\n" +
		"        workaround: unload the module ... (cut; full text at https://example.test/a)\n" +
		"      " + none + "CVE-3                fixed upstream in 7.1; component name Windows Filtering Platform (WFP) (windows-firewall)\n" +
		"    linux 6.8, kernel installed, not running: 2\n" +
		"    zlib 1.3: 1\n" +
		"      " + none + "CVE-5                unfixed; package zlib1g\n"
	if got := write(listed); got != want {
		t.Errorf("wrote:\n%s\nwant:\n%s", got, want)
	}
	if got := write(nil); got != "" {
		t.Errorf("a condition that lists none wrote %q", got)
	}
}

// A vulnerability the text lists names the conditions it bears on under what
// its records state of it, each with what its rule concluded and the
// severity of its finding where it has one; one that bears on none says
// nothing of conditions.
func TestTextNamesTheConditionsAVulnerabilityBearsOn(t *testing.T) {
	found := Vulnerability{ID: "CVE-1", Detail: &vulnrecord.Detail{Files: []string{"net/netfilter/core.c"}}, Conditions: []Condition{
		{Check: "firewall", Key: "firewall.ufw_inactive", Result: finding.ResultFail, Title: "ufw is inactive", Severity: "HIGH"},
		{Check: "firewall", Key: "firewall.iptables_default_accept", Result: finding.ResultPass},
	}}
	write := func(found Vulnerability) string {
		var out strings.Builder
		writeDescribed(render.NewErrWriter(&out), found)
		return out.String()
	}
	if got, want := write(found), "      files: net/netfilter/core.c\n      bears on: firewall.ufw_inactive (FAIL, HIGH), firewall.iptables_default_accept (PASS)\n"; got != want {
		t.Errorf("wrote %q, want %q", got, want)
	}
	found.Conditions = nil
	if got := write(found); strings.Contains(got, "bears on") {
		t.Errorf("a vulnerability that bears on no condition wrote %q", got)
	}
}

// What a match was made against and left out is its dataset, each further
// dataset, the units not judged, and the packages not judged, stated in the
// lines the text of a match states them in, then why no inventory was read;
// a unit that was judged is no part of it, and a match not made says why.
func TestAgainstStatesWhatAMatchLeftOut(t *testing.T) {
	v := View{
		Use: dataset.Use{Provenance: dataset.Provenance{ID: "records", Attribution: "Records of the tests"}},
		Also: []dataset.Use{
			{Provenance: dataset.Provenance{ID: "tracker", Attribution: "The tracker"}},
			{Provenance: dataset.Provenance{ID: "other"}, NotDone: "other is not held"},
		},
		Systems: []System{
			{Name: "linux", Installed: "6.1.192-3", Kernel: "6.1.0-57-amd64", Running: true, NotJudged: "no record names it"},
			{Name: "linux", Installed: "6.1.193-1", Kernel: "6.1.0-58-amd64"},
		},
		NotJudged: []Unjudged{{Order: "apk", Count: 2, Reason: "other is not held"}},
	}
	against := v.Against()
	if len(against.Systems) != 1 || against.Systems[0].Installed != "6.1.192-3" || len(against.Also) != 2 || len(against.NotJudged) != 1 {
		t.Fatalf("the match was made against %+v", against)
	}
	against.PackagesNotRead = "no package manager"
	want := []string{
		v.About(),
		"Records of the tests",
		"Also matched against " + v.Also[0].About(),
		"  The tracker",
		"Also not read: other is not held",
		"The system, linux 6.1.192-3, kernel running: not judged: no record names it",
		"The 2 packages installed were not judged: other is not held",
		"The installed software was not judged: its inventory was not read: no package manager",
	}
	if got := against.Lines(); !slices.Equal(got, want) {
		t.Errorf("the lines are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	var text strings.Builder
	if err := WriteText(&text, v); err != nil {
		t.Fatal(err)
	}
	for _, line := range want[2:7] {
		if !strings.Contains(text.String(), line+"\n") {
			t.Errorf("the text of the match lacks %q:\n%s", line, text.String())
		}
	}
	if got := (View{Use: dataset.Use{NotDone: "records is not held"}}).Against().Lines(); !slices.Equal(got, []string{"not read: records is not held"}) {
		t.Errorf("a match not made states %q", got)
	}
}

// A vulnerability of a package inside snaps is listed with the release the
// package is of and each revision that carries it, which its unit names, so
// it is a unit apart from the host's own package of that name and version.
// What the match was made against names the dataset of each release's
// packages inside snaps, with its attribution, after the packages not
// judged and before the file lists.
func TestAssociatedOfAPackageInsideSnaps(t *testing.T) {
	carriers := []Carrier{{Snap: "core22", Revision: "3129", Disabled: true}, {Snap: "core22", Revision: "3177"}}
	sudo := PackageMatches{Package: "sudo", Installed: "1.9.9", Binaries: []string{"sudo"}, CarriedBy: carriers}
	found := Vulnerability{ID: "CVE-1", Status: StatusFixUpstream, Fixed: "1.9.10"}
	ties := []ConditionTie{{Kind: TiePackage, On: "sudo"}}
	jammy := CarriedMatch{Release: "ubuntu 22.04", View: View{Use: dataset.Use{Provenance: dataset.Provenance{ID: "snap-records", Version: "Ubuntu:22.04", Attribution: "Ubuntu's records"}}}}

	inside := jammy.Associated(sudo, found, ties)
	if inside.Release != "ubuntu 22.04" || !slices.Equal(inside.CarriedBy, carriers) || inside.ID != "CVE-1" || inside.Fixed != "1.9.10" {
		t.Fatalf("listed as %+v", inside)
	}
	if got, want := inside.Unit(), "sudo 1.9.9, of ubuntu 22.04; in core22 3129 (disabled), core22 3177"; got != want {
		t.Errorf("the unit is %q, want %q", got, want)
	}
	sudo.CarriedBy = nil
	own := View{}.Associated(sudo, found, ties)
	if own.Release != "" || own.CarriedBy != nil || own.Unit() != "sudo 1.9.9" {
		t.Errorf("the host's own is listed as %+v, of the unit %q", own, own.Unit())
	}
	if units := ByUnit([]Associated{own, inside}); len(units) != 2 || units[1].Text() != inside.Unit()+": 1" {
		t.Errorf("the units are %+v", units)
	}

	v := View{NotJudged: []Unjudged{{Order: "rpm", Count: 2, Reason: "no dataset"}}, Carried: []CarriedMatch{jammy, {Release: "ubuntu 24.04", View: View{Use: dataset.Use{Provenance: dataset.Provenance{ID: "snap-records", Version: "Ubuntu:24.04"}}}}},
		SnapFileData: &dataset.Use{NotDone: "ubuntu-contents is not held"}}
	against := v.Against()
	if len(against.Carried) != 2 || against.Carried[0].Release != "ubuntu 22.04" || against.Carried[0].ID != "snap-records" {
		t.Fatalf("matched against %+v", against.Carried)
	}
	want := []string{
		"The 2 packages installed were not judged: no dataset",
		"Packages inside snaps, of ubuntu 22.04, matched against " + jammy.About(),
		"  Ubuntu's records",
		"Packages inside snaps, of ubuntu 24.04, matched against " + v.Carried[1].About(),
		"The packages inside snaps were not named: ubuntu-contents is not held",
	}
	if got := against.Lines()[1:]; !slices.Equal(got, want) {
		t.Errorf("the lines are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// What a match was made against states each snap whose packages were not
// judged that holds a file whose package is known, with why, after the
// datasets of the snaps' packages and before the file lists, and no snap
// that was judged, that holds no file a condition rests on, or whose file's
// package is not known, which the condition itself says.
func TestAgainstStatesTheSnapsNotJudged(t *testing.T) {
	known := finding.Inside{Package: "sudo", Version: "1.9.9", Release: "ubuntu 22.04"}
	v := View{
		Snaps: []SnapJudged{
			{Name: "core22", Revision: "3129", Disabled: true, NotJudged: "the records of ubuntu 22.04 are not held"},
			{Name: "core22", Revision: "3177", NotJudged: "the records of ubuntu 22.04 are not held"},
			{Name: "core20", Revision: "2599", Release: "ubuntu 20.04", Packages: 3},
			{Name: "firefox", Revision: "7", NotJudged: "its manifest lists no package"},
			{Name: "gnome", Revision: "3177", NotJudged: "the records of ubuntu 22.04 are not held"},
		},
		SnapFiles: []SnapFile{
			{File: "/snap/core22/3177/usr/bin/sudo", Inside: known, Snap: "core22", Revision: "3177"},
			{File: "/snap/core22/3177/usr/bin/sudoedit", Inside: known, Snap: "core22", Revision: "3177"},
			{File: "/snap/core20/2599/usr/bin/sudo", Inside: known, Snap: "core20", Revision: "2599"},
			{File: "/snap/firefox/7/usr/lib/helper", Inside: finding.Inside{NotKnown: "its manifest lists no package"}, Snap: "firefox", Revision: "7"},
		},
		SnapFileData: &dataset.Use{NotDone: "ubuntu-contents is not held"},
	}
	against := v.Against()
	if len(against.Snaps) != 1 || against.Snaps[0] != v.Snaps[1] {
		t.Fatalf("the snaps not judged are %+v", against.Snaps)
	}
	want := []string{
		"The packages inside the snap core22 3177: not judged: the records of ubuntu 22.04 are not held",
		"The packages inside snaps were not named: ubuntu-contents is not held",
	}
	if got := against.Lines()[1:]; !slices.Equal(got, want) {
		t.Errorf("the lines are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
