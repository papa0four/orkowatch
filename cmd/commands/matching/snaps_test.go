// cmd/commands/matching/snaps_test.go

package matching

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/cmd/commands/matching/matchingtest"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/dataset/osv"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/vulnmatch"
)

// ubuntuRecord is a record of Ubuntu's dump: id, of cve, naming the source
// package in ecosystem, fixed at fixed where it is not empty, and listing
// binaries as built from it at that version.
func ubuntuRecord(id, cve, source, ecosystem, fixed string, binaries ...string) [2][]byte {
	events := []map[string]string{{"introduced": "0"}}
	if fixed != "" {
		events = append(events, map[string]string{"fixed": fixed})
	}
	var listed []map[string]string
	for _, b := range binaries {
		listed = append(listed, map[string]string{"binary_name": b, "binary_version": cmpOr(fixed, "1")})
	}
	data, err := json.Marshal(map[string]any{"id": id, "modified": "2026-12-01T10:00:00Z", "published": "2026-11-01T10:00:00Z", "upstream": []string{cve},
		"affected": []map[string]any{{
			"package":            map[string]string{"name": source, "ecosystem": ecosystem},
			"ranges":             []map[string]any{{"type": "ECOSYSTEM", "events": events}},
			"ecosystem_specific": map[string]any{"binaries": listed},
		}}})
	if err != nil {
		panic(err)
	}
	return [2][]byte{[]byte(id + ".json"), data}
}

// cmpOr is a, or b where a is empty.
func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// ubuntuDump is a dump of Ubuntu's records of 20.04, 22.04, its Ubuntu Pro,
// and 24.04, as a zip.
func ubuntuDump(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, e := range [][2][]byte{
		ubuntuRecord("UBUNTU-CVE-2026-3001", "CVE-2026-3001", "openssl", "Ubuntu:22.04:LTS", "3.0.2-2", "libssl3", "openssl"),
		ubuntuRecord("UBUNTU-CVE-2026-3002", "CVE-2026-3002", "bash", "Ubuntu:20.04:LTS", "5.0-7", "bash"),
		ubuntuRecord("UBUNTU-CVE-2026-3003", "CVE-2026-3003", "zlib", "Ubuntu:Pro:22.04:LTS", "1.2.11-9", "zlib1g"),
		ubuntuRecord("UBUNTU-CVE-2026-3004", "CVE-2026-3004", "openssl", "Ubuntu:22.04:LTS", "", "libssl3", "openssl"),
		ubuntuRecord("UBUNTU-CVE-2026-3005", "CVE-2026-3005", "curl", "Ubuntu:24.04:LTS", "8.5.0-3", "curl", "libcurl4"),
	} {
		f, err := w.Create(string(e[0]))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(e[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// snapsHost is a Linux host of platform at version whose snaps list
// packages of the Ubuntu releases given.
func snapsHost(platform, version string, releases ...string) *osfingerprint.OSInfo {
	host := &osfingerprint.OSInfo{OS: osfingerprint.OSLinux, Platform: platform, PlatformVersion: version, Snaps: &osfingerprint.SnapReleases{}}
	for _, r := range releases {
		host.Snaps.Listed = append(host.Snaps.Listed, softwarelist.Release{Distribution: "ubuntu", Release: r})
	}
	return host
}

// snapsHeld is the matching of the datasets owatch knows over a store that
// holds what Ubuntu's own dataset keeps of the test dump for host, where
// host is Ubuntu, and what the snaps' dataset keeps of it for a host whose
// snaps list packages of kept, where any are given.
func snapsHeld(t *testing.T, host *osfingerprint.OSInfo, kept ...string) (Matching, *held.Run, store.Store) {
	t.Helper()
	s := store.At(filepath.Join(t.TempDir(), "store"))
	dumped := ubuntuDump(t)
	put := func(d dataset.Keeper, of *osfingerprint.OSInfo) {
		var out bytes.Buffer
		if err := d.Keep(datasettest.Fetched(dumped, d.Origin(of).Places()[0]), of, &out); err != nil {
			t.Fatal(err)
		}
		datasettest.Put(t, s.Root(), d, out.String(), matchingtest.Now.Add(-time.Hour), nil)
	}
	if host.Platform == "ubuntu" {
		put(osv.Ubuntu(), host)
	}
	if len(kept) > 0 {
		put(osv.Snaps{}, snapsHost(host.Platform, host.PlatformVersion, kept...))
	}
	m := Matching{Host: func(context.Context) (*osfingerprint.OSInfo, error) { return host, nil }, Matched: held.Matched(), Snaps: held.SnapSources(), Coverage: "what is covered"}
	return m, matchingtest.HeldIn(s, held.Known()...), s
}

// snap is a revision of a snap that lists packages, each a name and a
// version, as of an Ubuntu release, or of none where release is empty.
func snap(name, revision, release string, packages ...string) softwarelist.SoftwareEntry {
	c := &softwarelist.Carried{Release: release}
	if release != "" {
		c.Distribution = "ubuntu"
	}
	for _, p := range packages {
		pkg, version, _ := strings.Cut(p, " ")
		c.Packages = append(c.Packages, softwarelist.SoftwareEntry{Name: pkg, Version: version, Manager: softwarelist.ManagerDpkg})
	}
	return softwarelist.SoftwareEntry{Name: name, Version: "1", Manager: softwarelist.ManagerSnap, Revision: revision, Carries: c}
}

// desktopSnaps is the snaps of a desktop: two revisions of core22, one
// disabled, core20, core24, a snap of a release whose records are not kept,
// and snaps that list no package, were not read, name no release or a
// distribution and no release of it, and are of another distribution.
func desktopSnaps() []softwarelist.SoftwareEntry {
	old := snap("core22", "3129", "22.04", "libssl3 3.0.2-1")
	old.Disabled = true
	debian := snap("oddity", "4", "12", "bash 5.2-1")
	debian.Carries.Distribution = "debian"
	unnumbered := snap("unnumbered", "3", "", "bash 5.0-6")
	unnumbered.Carries.Distribution = "ubuntu"
	return []softwarelist.SoftwareEntry{
		{Name: "bare", Version: "1.0", Manager: softwarelist.ManagerSnap, Revision: "5"},
		snap("core18", "2900", "18.04", "bash 4.4-1"),
		snap("core20", "2599", "20.04", "bash 5.0-6", "bash 5.0-6", "tar 1.30-1"),
		old,
		snap("core22", "3177", "22.04", "libssl3 3.0.2-1", "zlib1g 1.2.11-8", "tar 1.34-1"),
		snap("core24", "1100", "24.04", "libcurl4 8.5.0-2"),
		{Name: "firefox", Version: "140", Manager: softwarelist.ManagerSnap, Revision: "5187", Carries: &softwarelist.Carried{NotListed: "its manifest lists no package"}},
		snap("nameless", "2", "", "bash 5.0-6"),
		debian,
		unnumbered,
	}
}

// snapsSaid is what v states of each snap, one a line.
func snapsSaid(v *vulnmatch.View) []string {
	var lines []string
	for _, s := range v.Snaps {
		lines = append(lines, fmt.Sprintf("%s %s disabled=%t: %s %d %s", s.Name, s.Revision, s.Disabled, s.Release, s.Packages, s.NotJudged))
	}
	return lines
}

// found is what a match found: each vulnerability with its package, its
// status, what its fix is, and the revisions that carry the package.
func found(v vulnmatch.View) []string {
	var lines []string
	for _, pkg := range v.Packages {
		var by []string
		for _, c := range pkg.CarriedBy {
			by = append(by, c.String())
		}
		for _, f := range pkg.Vulnerabilities {
			fix := ""
			if f.Fixed != "" {
				fix = f.FixText()
			}
			lines = append(lines, fmt.Sprintf("%s %s %s: %s, %s; in %s", f.ID, pkg.Package, pkg.Installed, f.Status, fix, strings.Join(by, ", ")))
		}
	}
	return lines
}

// On an Ubuntu host, the packages inside its snaps are judged release by
// release by the records kept for its snaps, those of the release it runs
// among them. A package in two revisions is
// one unit that names both, a fix is one published upstream of the snap,
// named with the release or the product that publishes it, and the host's
// own match counts and lists what it did without the snaps. A snap that
// lists no package, was not read, names no release, is of a release no
// dataset judges, or is of one whose records are not kept, says so, and
// the others are judged.
func TestSnapsAreJudgedByTheirPackages(t *testing.T) {
	host := snapsHost("ubuntu", "24.04", "18.04", "20.04", "22.04", "24.04")
	m, data, _ := snapsHeld(t, host, "20.04", "22.04", "24.04")
	own := []softwarelist.SoftwareEntry{{Name: "libcurl4", Version: "8.5.0-2", Manager: softwarelist.ManagerDpkg, Source: "curl", SourceVersion: "8.5.0-2"}}

	alone := m.Match(context.Background(), data, host, collected(host, own))
	v := m.Match(context.Background(), data, host, collected(host, slices.Concat(desktopSnaps(), own)))
	if v.NotDone != "" || v.Counts != alone.Counts || !slices.Equal(found(*v), found(*alone)) || len(v.NotJudged) != 0 || len(found(*alone)) != 1 {
		t.Errorf("the host's own match is %+v, %q, not judged %+v; without its snaps %+v, %q", v.Counts, found(*v), v.NotJudged, alone.Counts, found(*alone))
	}
	if len(alone.Snaps)+len(alone.Carried) != 0 {
		t.Errorf("a host with no snap states %+v, %+v", alone.Snaps, alone.Carried)
	}

	wantSnaps := []string{
		"bare 5 disabled=false:  0 what it records of the packages inside it was not read",
		"core18 2900 disabled=false:  0 the records of ubuntu 18.04 are not held; fetch them with owatch data refresh",
		"core20 2599 disabled=false: ubuntu 20.04 2 ",
		"core22 3129 disabled=true: ubuntu 22.04 1 ",
		"core22 3177 disabled=false: ubuntu 22.04 3 ",
		"core24 1100 disabled=false: ubuntu 24.04 1 ",
		"firefox 5187 disabled=false:  0 its manifest lists no package",
		"nameless 2 disabled=false:  0 it does not name the release its packages are of",
		"oddity 4 disabled=false:  0 no dataset owatch knows judges the packages of debian 12",
		"unnumbered 3 disabled=false:  0 it does not name the release its packages are of",
	}
	for _, e := range desktopSnaps() {
		want := ""
		if e.Name == "firefox" {
			want = "not judged: its manifest lists no package"
		}
		if got := v.Unmatched(e); (e.Name == "firefox" || e.Name == "core22") && got != want {
			t.Errorf("%s %s is stated as %q, want %q", e.Name, e.Revision, got, want)
		}
	}
	if got := snapsSaid(v); !slices.Equal(got, wantSnaps) {
		t.Errorf("the snaps are stated as\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(wantSnaps, "\n"))
	}

	want := map[string]struct {
		id      string
		matched int
		found   []string
	}{
		"ubuntu 20.04": {"osv-ubuntu-snaps", 2, []string{"CVE-2026-3002 bash 5.0-6: fixed upstream, fixed in 5.0-7 for Ubuntu:20.04:LTS (upstream); in core20 2599"}},
		"ubuntu 22.04": {"osv-ubuntu-snaps", 3, []string{
			"CVE-2026-3001 libssl3 3.0.2-1: fixed upstream, fixed in 3.0.2-2 for Ubuntu:22.04:LTS (upstream); in core22 3129 (disabled), core22 3177",
			"CVE-2026-3004 libssl3 3.0.2-1: unfixed, ; in core22 3129 (disabled), core22 3177",
			"CVE-2026-3003 zlib1g 1.2.11-8: fixed upstream, fixed in 1.2.11-9 for Ubuntu:Pro:22.04:LTS (upstream); in core22 3177"}},
		"ubuntu 24.04": {"osv-ubuntu-snaps", 1, []string{"CVE-2026-3005 libcurl4 8.5.0-2: fixed upstream, fixed in 8.5.0-3 for Ubuntu:24.04:LTS (upstream); in core24 1100"}},
	}
	if len(v.Carried) != len(want) {
		t.Fatalf("%d releases are matched, want %d: %+v", len(v.Carried), len(want), v.Carried)
	}
	for _, c := range v.Carried {
		w := want[c.Release]
		if c.NotDone != "" || c.ID != w.id || c.Counts.Packages != w.matched || !slices.Equal(found(c.View), w.found) {
			t.Errorf("%s is matched against %s %q, %d packages:\n%s\nwant %s, %d:\n%s", c.Release, c.ID, c.NotDone, c.Counts.Packages,
				strings.Join(found(c.View), "\n"), w.id, w.matched, strings.Join(w.found, "\n"))
		}
		if c.KnownExploited == nil || c.ExploitPrediction == nil || len(c.Detail) == 0 {
			t.Errorf("%s is not marked, scored, and detailed as the host's match is: %+v, %+v, %+v", c.Release, c.KnownExploited, c.ExploitPrediction, c.Detail)
		}
	}
}

// The text states each snap after the host's match, then the match of each
// release's packages as the host's is written, each line that counts a
// package's vulnerabilities naming where its fix is published and the
// revisions that carry it, with the scores and detail stated once.
func TestSnapsInTheText(t *testing.T) {
	host := snapsHost("ubuntu", "24.04", "20.04", "22.04", "24.04")
	m, data, s := snapsHeld(t, host, "20.04", "22.04", "24.04")
	datasettest.PutCatalog(t, s.Root(), matchingtest.Now.Add(-time.Hour), `{"cveID": "CVE-2026-3002", "dateAdded": "2026-11-20", "knownRansomwareCampaignUse": "Known"}`)
	v := m.Match(context.Background(), data, host, collected(host, desktopSnaps()))

	var out bytes.Buffer
	if err := vulnmatch.WriteText(&out, *v); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"\nSnaps, judged by the distribution packages each records inside it:\n",
		"  core22 3129 (disabled): 1 package of ubuntu 22.04 judged\n",
		"  core22 3177: 3 packages of ubuntu 22.04 judged\n",
		"  firefox 5187: not judged: its manifest lists no package\n",
		"\nPackages inside snaps, of ubuntu 20.04:\nMatched against osv-ubuntu-snaps, Ubuntu:20.04, Ubuntu:22.04, Ubuntu:24.04,",
		"\nPackages inside snaps, of ubuntu 24.04:\nMatched against osv-ubuntu-snaps, Ubuntu:20.04, Ubuntu:22.04, Ubuntu:24.04,",
		"  libssl3 3.0.2-1: 1, fixed in Ubuntu:22.04:LTS; in core22 3129 (disabled), core22 3177\n",
		"  zlib1g 1.2.11-8: 1, fixed in Ubuntu:Pro:22.04:LTS; in core22 3177\n",
		"  libssl3 3.0.2-1: 1 unfixed; in core22 3129 (disabled), core22 3177\n",
		"1 vulnerability known to be exploited, by kev",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
	for _, once := range []string{"Exploit prediction was not read", "Detail was not read", "Every match, the unfixed included"} {
		if n := strings.Count(text, once); n != 1 {
			t.Errorf("the text says %q %d times, want once:\n%s", once, n, text)
		}
	}
	if v.Carried[0].Counts.KnownExploited != 1 || v.Counts.KnownExploited != 0 {
		t.Errorf("the catalog marks %d of ubuntu 20.04's and %d of the host's own", v.Carried[0].Counts.KnownExploited, v.Counts.KnownExploited)
	}
}

// A host no dataset covers has its snaps judged all the same: its own
// match says why it was not made, and the snaps' matches follow, with the
// scores and detail stated by the first of them. With the snaps' records
// not held, each snap says so and what to run.
func TestSnapsOfAHostNoDatasetCovers(t *testing.T) {
	host := snapsHost("arch", "rolling", "22.04")
	packages := []softwarelist.SoftwareEntry{snap("core22", "3177", "22.04", "libssl3 3.0.2-1")}
	m, data, _ := snapsHeld(t, host, "22.04")

	v := m.Match(context.Background(), data, host, collected(host, packages))
	if !strings.HasPrefix(v.NotDone, "no dataset owatch knows covers this host") || len(v.Carried) != 1 || len(found(v.Carried[0].View)) != 2 || v.KnownExploited != nil {
		t.Fatalf("the host's match is %q, marked %+v, and its snaps' %+v", v.NotDone, v.KnownExploited, v.Carried)
	}
	var out bytes.Buffer
	if err := vulnmatch.WriteText(&out, *v); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"Matching was not done: no dataset owatch knows covers this host", "  core22 3177: 1 package of ubuntu 22.04 judged\n",
		"\nPackages inside snaps, of ubuntu 22.04:\nMatched against osv-ubuntu-snaps", "Exploit prediction was not read", "Every match, the unfixed included"} {
		if strings.Count(text, want) != 1 {
			t.Errorf("the text says %q %d times, want once:\n%s", want, strings.Count(text, want), text)
		}
	}
	if !slices.ContainsFunc(m.PackageReads(host), func(d dataset.Dataset) bool { return d.ID() == "osv-ubuntu-snaps" }) || len(m.SystemReads(host)) != 0 {
		t.Errorf("a run that inventories the host reads %v, and one that fingerprints it %v", m.PackageReads(host), m.SystemReads(host))
	}

	m, data, _ = snapsHeld(t, host)
	v = m.Match(context.Background(), data, host, collected(host, packages))
	if len(v.Carried) != 0 || len(v.Snaps) != 1 || !strings.HasPrefix(v.Snaps[0].NotJudged, "osv-ubuntu-snaps is not held; fetch it with owatch data refresh") {
		t.Errorf("with the records not held the snaps are %+v, %+v", v.Snaps, v.Carried)
	}
}

// A vulnerability of a package inside snaps that could not be judged names
// the revisions that carry the package, in the view and in the text.
func TestAPairNotJudgedNamesItsSnaps(t *testing.T) {
	host := snapsHost("ubuntu", "24.04", "22.04")
	m, data, _ := snapsHeld(t, host, "22.04")
	old := snap("core22", "3129", "22.04", "libssl3 ")
	old.Disabled = true
	v := m.Match(context.Background(), data, host, collected(host, []softwarelist.SoftwareEntry{old, snap("core22", "3177", "22.04", "libssl3 ")}))
	if len(v.Carried) != 1 || len(v.Carried[0].NotMatched) != 1 {
		t.Fatalf("the snaps' match is %+v", v.Carried)
	}
	for _, n := range v.Carried[0].NotMatched {
		if len(n.CarriedBy) != 2 || n.CarriedBy[0].String() != "core22 3129 (disabled)" || n.CarriedBy[1].String() != "core22 3177" {
			t.Errorf("%s of %s is carried by %v", n.ID, n.Package, n.CarriedBy)
		}
	}
	var out bytes.Buffer
	if err := vulnmatch.WriteText(&out, *v); err != nil {
		t.Fatal(err)
	}
	if text := out.String(); !strings.Contains(text, "it is empty; in core22 3129 (disabled), core22 3177\n") || !strings.Contains(text, "\nNot matched:\n") {
		t.Errorf("the text does not name the revisions of each pair:\n%s", text)
	}
}
