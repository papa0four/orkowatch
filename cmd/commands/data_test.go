// cmd/commands/data_test.go

package cmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/cmd/commands/delivery"
	"github.com/papa0four/orkowatch/cmd/commands/delivery/deliverytest"
	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/cmd/commands/matching/matchingtest"
	"github.com/papa0four/orkowatch/cmd/commands/refresh/refreshtest"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/duration"
	"github.com/papa0four/orkowatch/internal/notices"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/softwarelist"
	"github.com/papa0four/orkowatch/internal/tui"
)

// dataNow is when the tests read their data, the time the shared records
// are read at.
var dataNow = matchingtest.Now

// testData is the data command over a store in a temporary directory that
// knows the test dataset, answering any question with answer.
func testData(t *testing.T, interactive bool, answer string) (*dataCmd, store.Store) {
	t.Helper()
	s := store.At(filepath.Join(t.TempDir(), "store"))
	d := &dataCmd{
		known:       []dataset.Dataset{datasettest.Dataset{Name: "wanted", Applies: true}},
		open:        func(context.Context) (store.Store, error) { return s, nil },
		host:        func(context.Context) (*osfingerprint.OSInfo, error) { return &osfingerprint.OSInfo{}, nil },
		now:         func() time.Time { return dataNow },
		interactive: func() bool { return interactive },
		in:          strings.NewReader(answer),
		elevated:    func() bool { return false },
	}
	// The store is read as it is opened, with nothing installed on the way,
	// unless a test gives its own.
	installing(d, store.Adoption{})
	return d, s
}

// installing makes status read d's store through a run that, on opening it,
// did what adoption says with the operator's datasets.
func installing(d *dataCmd, adoption store.Adoption) {
	d.run = func() *held.Run {
		return held.New(func(ctx context.Context, _ []dataset.Dataset, _ *osfingerprint.OSInfo, _ time.Time) (store.Store, store.Adoption, error) {
			opened, err := d.open(ctx)
			return opened, adoption, err
		}, d.known, dataNow)
	}
}

// run executes owatch data with args over d and returns what it printed.
func run(d *dataCmd, args ...string) (string, error) {
	cmd := dataCommand(d)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

// installedLines is a pattern of the lines an install of id that succeeds
// writes: each attempt as it begins, each that failed for a reason that
// passes, the one that installed it, and its outcome, with the attempts when
// there was more than one. An install may take more than one attempt where
// another process holds a new file open for a moment, as a virus scanner on
// Windows does, and the store tries it again by design.
func installedLines(id string) string {
	return triedLines(id, "installing", "installed") + regexp.QuoteMeta(id) + `: installed( after \d attempts)?\n`
}

// checkedLines is a pattern of the lines a check of id that succeeds writes:
// each attempt as it begins, each that failed for a reason that passes, and
// the one that checked it. The check is tried again as an install is.
func checkedLines(id string) string {
	return triedLines(id, "checking", "checked")
}

// triedLines is a pattern of the lines of a step of id that succeeds, doing
// as it begins and done as it ends: each attempt that failed for a reason
// that passes, its line quoted when its error spans lines, as one that joins
// a failed rename and its cleanup does, then the attempt that succeeded.
func triedLines(id, doing, done string) string {
	id = regexp.QuoteMeta(id)
	attempt := `( \(attempt \d\))?`
	took := `[0-9a-z.]+`
	return `(` + id + `: ` + doing + attempt + `\n"?` + id + `: ` + doing + attempt + ` failed after ` + took + `: [^\n]*\n)*` +
		id + `: ` + doing + attempt + `\n` + id + `: ` + done + attempt + ` in ` + took + `\n`
}

// downloadedLines is a pattern of the lines a download of id that succeeds
// writes, where size is how large it was said to be and got what came: each
// attempt as it begins, then how it ended, the last having downloaded it.
// Staging a download is tried again when a step after it fails for a reason
// that passes, as when Windows holds the new file open for a moment, so an
// attempt may end downloaded and still be followed by another.
func downloadedLines(id, size, got string) string {
	id, size, got = regexp.QuoteMeta(id), regexp.QuoteMeta(size), regexp.QuoteMeta(got)
	attempt := `( \(attempt \d\))?`
	took := `[0-9a-z.]+`
	begin := id + `: downloading` + attempt + ` ` + size + `\n`
	ended := id + `: downloaded` + attempt + ` ` + got + ` in ` + took + `(, [^\n]*)?\n`
	failed := id + `: downloading` + attempt + ` failed after ` + took + `: [^\n]*\n`
	return `(` + begin + `(` + ended + `|` + failed + `))*` + begin + ended
}

// matchesWhole reports whether text is wholly what pattern describes.
func matchesWhole(pattern, text string) bool {
	return regexp.MustCompile(`^` + pattern + `$`).MatchString(text)
}

// The patterns of an install and of a check take one that succeeded at once
// and one the store tried again, its error quoted or not, and not one that
// failed.
func TestTriedLines(t *testing.T) {
	install, check := installedLines("wanted"), checkedLines("wanted")
	for name, tt := range map[string]struct {
		pattern, out string
		want         bool
	}{
		"install at once": {install, "wanted: installing\nwanted: installed in 0s\nwanted: installed\n", true},
		"install tried again": {install, "wanted: installing\nwanted: installing failed after 0s: the file is in use\n" +
			"wanted: installing (attempt 2)\nwanted: installed (attempt 2) in 0s\nwanted: installed after 2 attempts\n", true},
		// As Windows printed it: the rename's failure and its cleanup's,
		// joined across a line, so the line is quoted.
		"install tried again, its error quoted": {install, "wanted: installing\n" +
			`"wanted: installing failed after 0s: rename C:\\store\\wanted\\manifest.json.partial C:\\store\\wanted\\manifest.json: The process cannot access the file because it is being used by another process.\nremove C:\\store\\wanted\\manifest.json.partial: The process cannot access the file because it is being used by another process."` + "\n" +
			"wanted: installing (attempt 2)\nwanted: installed (attempt 2) in 0s\nwanted: installed after 2 attempts\n", true},
		"install failed": {install, "wanted: installing\nwanted: installing failed after 0s: the disk is full\nwanted: failed after 1 attempt: the disk is full\n", false},
		"check at once":  {check, "wanted: checking\nwanted: checked in 0s\n", true},
		"check tried again": {check, "wanted: checking\nwanted: checking failed after 0s: dataset unusable: the file is in use\n" +
			"wanted: checking (attempt 2)\nwanted: checked (attempt 2) in 0s\n", true},
		"check tried again, its error quoted": {check, "wanted: checking\n" + `"wanted: checking failed after 0s: dataset unusable: one\ntwo"` + "\n" +
			"wanted: checking (attempt 2)\nwanted: checked (attempt 2) in 0s\n", true},
		"check failed": {check, "wanted: checking\nwanted: checking failed after 0s: dataset unusable: not the test dataset\n", false},
	} {
		if got := matchesWhole(tt.pattern, tt.out); got != tt.want {
			t.Errorf("%s: matched %v, want %v", name, got, tt.want)
		}
	}
}

// The pattern of a download takes one at once, one whose staging was tried
// again after it downloaded, and one tried again after it failed, and not one
// that never downloaded; fetchedOnly takes the dataset fetched more than once
// and nothing else.
func TestDownloadedLines(t *testing.T) {
	for name, tt := range map[string]struct {
		out  string
		want bool
	}{
		"at once": {"wanted: downloading 39 B\nwanted: downloaded 39 B in 0s\n", true},
		"staged again": {"wanted: downloading 100.0 MiB\nwanted: downloaded 39 B in 0s\n" +
			"wanted: downloading (attempt 2) 100.0 MiB\nwanted: downloaded (attempt 2) 39 B in 0s\n", true},
		"failed once": {"wanted: downloading 39 B\nwanted: downloading failed after 1m0s: the download stalled\n" +
			"wanted: downloading (attempt 2) 39 B\nwanted: downloaded (attempt 2) 39 B in 0s\n", true},
		"never": {"wanted: downloading 39 B\nwanted: downloading failed after 0s: refused\n", false},
	} {
		size := "39 B"
		if strings.Contains(tt.out, "100.0 MiB") {
			size = "100.0 MiB"
		}
		if got := matchesWhole(downloadedLines("wanted", size, "39 B"), tt.out); got != tt.want {
			t.Errorf("%s: matched %v, want %v", name, got, tt.want)
		}
	}
	if !refreshtest.FetchedOnly([]string{"wanted", "wanted"}, "wanted") || refreshtest.FetchedOnly(nil, "wanted") || refreshtest.FetchedOnly([]string{"wanted", "other"}, "wanted") {
		t.Error("fetchedOnly does not take the dataset alone, once or more")
	}
}

// A directory of sound datasets is imported with each step shown, a line for
// each dataset, and no error; one with a refused dataset ends in an error
// naming how many; an empty one is an error.
func TestDataImport(t *testing.T) {
	d, _ := testData(t, false, "")
	src := t.TempDir()
	datasettest.Put(t, src, datasettest.Dataset{Name: "wanted"}, datasettest.Content, dataNow.Add(-time.Hour), nil)

	out, err := run(d, "import", src)
	if err != nil || !matchesWhole(checkedLines("wanted")+installedLines("wanted"), out) {
		t.Errorf("import printed %q, %v", out, err)
	}

	datasettest.Put(t, src, datasettest.Dataset{Name: "retired"}, datasettest.Content, dataNow.Add(-time.Hour), nil)
	out, err = run(d, "import", src)
	if err == nil || err.Error() != "1 of 2 datasets in "+src+" not imported" {
		t.Errorf("a refused dataset gave %v", err)
	}
	if !strings.Contains(out, "retired: refused: this version of owatch does not know the dataset") ||
		!strings.Contains(out, "wanted: kept") {
		t.Errorf("import printed %q", out)
	}

	if _, err := run(d, "import", t.TempDir()); err == nil || !strings.Contains(err.Error(), "no dataset found") {
		t.Errorf("an empty directory gave %v", err)
	}
}

// A dataset is deleted with --yes, or when the operator says yes; it is kept
// when the answer is no, and when no one is at the terminal to ask.
func TestDataRemove(t *testing.T) {
	for _, tt := range []struct {
		name        string
		args        []string
		interactive bool
		answer      string
		deleted     bool
		fails       bool
	}{
		{"with --yes", []string{"remove", "--yes", "wanted"}, false, "", true, false},
		{"answered yes", []string{"remove", "wanted"}, true, "y\n", true, false},
		{"answered no", []string{"remove", "wanted"}, true, "n\n", false, false},
		{"no one to ask", []string{"remove", "wanted"}, false, "", false, true},
		{"not held", []string{"remove", "--yes", "absent"}, false, "", false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d, s := testData(t, tt.interactive, tt.answer)
			datasettest.Put(t, s.Root(), datasettest.Dataset{Name: "wanted"}, datasettest.Content, dataNow.Add(-time.Hour), nil)

			out, err := run(d, tt.args...)
			if (err != nil) != tt.fails {
				t.Errorf("printed %q, error %v", out, err)
			}
			_, statErr := os.Stat(filepath.Join(s.Root(), "wanted"))
			if deleted := errors.Is(statErr, os.ErrNotExist); deleted != tt.deleted {
				t.Errorf("deleted %v, want %v (%q)", deleted, tt.deleted, out)
			}
		})
	}
}

// A store that cannot be used, as a protected one open to others cannot, is
// refused by import and remove with the reason.
func TestDataRefusesAnOpenStore(t *testing.T) {
	d, _ := testData(t, false, "")
	d.open = func(context.Context) (store.Store, error) { return store.Store{}, store.ErrOpen }
	for _, args := range [][]string{{"import", t.TempDir()}, {"remove", "--yes", "wanted"}} {
		if _, err := run(d, args...); !errors.Is(err, store.ErrOpen) {
			t.Errorf("%v gave %v, want ErrOpen", args, err)
		}
	}
}

// owatch data status saves a report named for the datasets module, which
// owatch browse reads back to the rows status found, in its own tab, opened
// first; its text is the store's own text.
func TestDataStatusReport(t *testing.T) {
	d, s := testData(t, false, "")
	datasettest.Put(t, s.Root(), datasettest.Dataset{Name: "wanted"}, datasettest.Content, dataNow.Add(-8*duration.Day), nil)
	dir, saving := deliverytest.ReportFile(t)

	for _, format := range []string{"json", "yaml"} {
		if _, err := run(d, append([]string{"status", "-o", format}, saving...)...); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		saved, err := filepath.Glob(filepath.Join(dir, "owatch-*-m.d-*."+format))
		if err != nil || len(saved) != 1 {
			t.Fatalf("%s: saved %v, %v", format, saved, err)
		}
		data, err := os.ReadFile(saved[0])
		if err != nil {
			t.Fatal(err)
		}
		f, _ := delivery.ParseFormat(format)
		_, report, err := openSaved(saved[0], f, delivery.FormatText, data)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if report.Start != tui.TabDatasets {
			t.Errorf("%s: opens on %q, want the datasets", format, report.Start)
		}
		at := slices.IndexFunc(report.Tabs, func(tab tui.Tab) bool { return tab.ID == tui.TabDatasets })
		if at < 0 || len(report.Tabs[at].Records) != 1 || report.Tabs[at].Records[0].Subtitle.String() != string(dataset.StateOutOfSync) {
			t.Errorf("%s: tabs %+v, want the dataset out of sync", format, report.Tabs)
		}
		if !strings.HasPrefix(report.Text, "Store: "+s.Root()) || !strings.Contains(report.Text, "wanted  out of sync: data of 2026-11-20") {
			t.Errorf("%s: text %q", format, report.Text)
		}
		if err := os.Remove(saved[0]); err != nil {
			t.Fatal(err)
		}
	}
}

// Status reads the store through the run's store, and says what an
// elevated run installed from the operator's store on the way, what it left
// alone with the command that installs it deliberately, and, with no one
// behind the run, how datasets reach the host. A run that installed and
// refused nothing says nothing of the operator.
func TestDataStatusSaysWhatWasInstalled(t *testing.T) {
	for name, tt := range map[string]struct {
		adoption store.Adoption
		want     []string
		absent   string
	}{
		"installed": {store.Adoption{From: "/home/a/store", Outcomes: []store.Outcome{{ID: "wanted", Result: store.Installed}}},
			[]string{"Installed from /home/a/store: wanted\n"}, "deliberate"},
		"refused": {store.Adoption{From: "/home/a/store", Outcomes: []store.Outcome{{ID: "wanted", Result: store.Refused, Reason: "manifest.json: it is not owned"}}},
			[]string{"Not installed from /home/a/store: wanted: manifest.json: it is not owned\n",
				"To install what was not installed, as a deliberate act, run owatch data import /home/a/store\n"}, "Installed from"},
		"kept":         {store.Adoption{From: "/home/a/store", Outcomes: []store.Outcome{{ID: "wanted", Result: store.Kept}}}, nil, "/home/a/store"},
		"nothing new":  {store.Adoption{From: "/home/a/store"}, nil, "/home/a/store"},
		"no operator":  {store.Adoption{NoOperator: true}, []string{"No account is behind this elevated run", "owatch data import <directory> here."}, "Installed from"},
		"not elevated": {store.Adoption{}, nil, "elevated"},
	} {
		d, _ := testData(t, false, "")
		installing(d, tt.adoption)
		dir, saving := deliverytest.ReportFile(t)
		if _, err := run(d, append([]string{"status", "-o", "text"}, saving...)...); err != nil {
			t.Fatal(err)
		}
		saved, err := filepath.Glob(filepath.Join(dir, "owatch-*"))
		if err != nil || len(saved) != 1 {
			t.Fatalf("%s: saved reports: %v, %v", name, saved, err)
		}
		report, err := os.ReadFile(saved[0])
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range tt.want {
			if !strings.Contains(string(report), want) {
				t.Errorf("%s: the report lacks %q:\n%s", name, want, report)
			}
		}
		if strings.Contains(string(report), tt.absent) {
			t.Errorf("%s: the report holds %q:\n%s", name, tt.absent, report)
		}
	}
}

// A store that cannot be used is refused by status with the reason.
func TestDataStatusRefusesAnOpenStore(t *testing.T) {
	d, _ := testData(t, false, "")
	d.open = func(context.Context) (store.Store, error) { return store.Store{}, store.ErrOpen }
	if _, err := run(d, "status", "--plain"); err == nil || !strings.Contains(err.Error(), store.ErrOpen.Error()) {
		t.Errorf("status gave %v, want the refusal of an open store", err)
	}
}

// The help of owatch data names every dataset owatch knows by its name, OSV's
// by the first of them and the others, so a dataset added is named there.
func TestDataHelpNamesEveryDataset(t *testing.T) {
	help := dataCommand(&dataCmd{}).Long
	for _, k := range held.Known() {
		name := "(" + k.ID() + ")"
		if strings.HasPrefix(k.ID(), "osv-") {
			name = "(osv-almalinux and the others)"
		}
		if !strings.Contains(help, name) {
			t.Errorf("the help of owatch data does not name %s", name)
		}
	}
}

// The help of owatch data refresh, and the notices for each place fetched in
// pages, state how many pages are asked for at a time, the number a fetch
// holds to.
func TestTextsStateThePagesAtATime(t *testing.T) {
	refresh, _, err := dataCommand(&dataCmd{}).Find([]string{"refresh"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(refresh.Long, "fetched up to four pages at a time") {
		t.Error("the help of owatch data refresh does not say pages are fetched up to four at a time")
	}
	paged := 0
	for _, k := range held.Known() {
		if at := slices.IndexFunc(matchedHosts, k.AppliesTo); at >= 0 {
			origin := k.Origin(matchedHosts[at])
			for _, place := range origin.Places() {
				if origin.PagesAt(place) != nil {
					paged++
				}
			}
		}
	}
	if n := strings.Count(notices.Text(), "at most four requests at a time"); n != paged {
		t.Errorf("the notices say at most four requests at a time of %d places, want the %d fetched in pages", n, paged)
	}
}

// matchedHosts are a host of each system owatch matches.
var matchedHosts = []*osfingerprint.OSInfo{
	{OS: "linux", Platform: "almalinux", PlatformVersion: "9.4"},
	{OS: "linux", Platform: "alpine", PlatformVersion: "3.20.3"},
	{OS: "linux", Platform: "centos-stream", PlatformVersion: "9"},
	{OS: "linux", Platform: "debian", PlatformVersion: "12.15"},
	{OS: "linux", Platform: "debian", PlatformVersion: "11.11"},
	{OS: "linux", Platform: "opensuse-leap", PlatformVersion: "15.6"},
	{OS: "linux", Platform: "opensuse-tumbleweed", PlatformVersion: "20261128"},
	{OS: "linux", Platform: "fedora", PlatformVersion: "44"},
	{OS: "linux", Platform: "oracle", PlatformVersion: "9.7", Architecture: "amd64"},
	{OS: "linux", Platform: "redhat", PlatformVersion: "9.4"},
	{OS: "linux", Platform: "rocky", PlatformVersion: "9.4"},
	{OS: "linux", Platform: "sles", PlatformVersion: "15.6"},
	{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04"},
	{OS: "linux", Platform: "ubuntu", PlatformVersion: "22.04", KernelVersion: "6.18.58.1-microsoft-standard-WSL2",
		WSL: &osfingerprint.WSL{Kernel: osfingerprint.WSLKernelMicrosoft, Upstream: "6.18.58"}},
	{OS: "linux", Platform: "ubuntu", PlatformVersion: "26.04", Architecture: "amd64",
		Snaps: &osfingerprint.SnapReleases{Listed: []softwarelist.Release{{Distribution: "ubuntu", Release: "22.04"}}}},
	{OS: "linux", Platform: "fedora", PlatformVersion: "44", Architecture: "arm64",
		Snaps: &osfingerprint.SnapReleases{Listed: []softwarelist.Release{{Distribution: "ubuntu", Release: "22.04"}}}},
	{OS: "linux", Platform: "arch", PlatformVersion: "rolling", KernelVersion: "7.0.0-44-generic",
		KernelBuild: &osfingerprint.KernelBuild{Distribution: osfingerprint.KernelUbuntu, Version: "7.0.0-44.44", Flavour: "generic", Upstream: "7.0.14"}},
	{OS: "freebsd", Platform: "freebsd", PlatformVersion: "15.1-RELEASE"},
	{OS: "windows", Platform: "Microsoft Windows 11 Pro", PlatformVersion: "10.0.26300.9711", Architecture: "amd64"},
	{OS: "darwin", Platform: "darwin", PlatformVersion: "26.1"},
}

// fetchable fails the test unless k applies to a host of the systems owatch
// matches, its origin for that host is one a fetch can start from, and it
// states a limit on what it may hold and a license its manifest records.
func fetchable(t *testing.T, k dataset.Dataset) {
	t.Helper()
	at := slices.IndexFunc(matchedHosts, k.AppliesTo)
	if at < 0 {
		t.Errorf("%s applies to none of the systems owatch matches", k.ID())
		return
	}
	origin := k.Origin(matchedHosts[at])
	if hosts, err := origin.Hosts(); err != nil || len(hosts) == 0 {
		t.Errorf("%s: hosts a fetch may reach = %q, %v", k.ID(), hosts, err)
	}
	if k.MaxBytes() <= 0 || origin.License == "" {
		t.Errorf("%s: may hold %d bytes under the license %q", k.ID(), k.MaxBytes(), origin.License)
	}
}

// Every dataset owatch knows can be held and fetched: a name the store can
// hold that no other dataset has, a host of the systems owatch matches that it
// applies to, an origin a fetch for that host can start from, a limit on what
// it may hold, and a license its manifest records. They are listed in name
// order. CISA's catalog, FIRST's scores, OSV's data for nine releases of distributions and for the Linux kernel,
// Freexian's Extended LTS tracker, Fedora's updates and tracking bugs, Oracle's advisories, Microsoft's Security Update Guide, NVD's CVEs of applications, Ubuntu's records for the packages inside snaps, the file lists of Ubuntu's archive, and VuXML are among them, and a store without them lists
// each that applies to the host as not held.
func TestKnownDatasets(t *testing.T) {
	seen := map[string]bool{}
	var ids []string
	for _, k := range held.Known() {
		id := k.ID()
		if !dataset.ValidID(id) || seen[id] {
			t.Errorf("%q is not a name one dataset can have", id)
		}
		seen[id] = true
		ids = append(ids, id)
		fetchable(t, k)
	}
	for _, id := range []string{"apple-macos", "epss", "fedora-tracking-bugs", "fedora-updates", "freexian-elts", "kev", "msrc-windows", "msrc-wsl", "nvd-applications", "oracle-oval", "osv-almalinux", "osv-alpine", "osv-centos-stream", "osv-debian", "osv-linux", "osv-opensuse-leap", "osv-opensuse-tumbleweed", "osv-redhat", "osv-rocky", "osv-suse", "osv-ubuntu", "osv-ubuntu-kernel", "osv-ubuntu-snaps", "ubuntu-contents", "vuxml"} {
		if !seen[id] {
			t.Errorf("the known datasets are %v, want %s among them", ids, id)
		}
	}
	if !slices.IsSorted(ids) {
		t.Errorf("the known datasets are %v, want them in name order", ids)
	}

	d, _ := testData(t, false, "")
	d.known = held.Known()
	dir, saving := deliverytest.ReportFile(t)
	if _, err := run(d, append([]string{"status", "-o", "text"}, saving...)...); err != nil {
		t.Fatal(err)
	}
	saved, err := filepath.Glob(filepath.Join(dir, "owatch-*"))
	if err != nil || len(saved) != 1 {
		t.Fatalf("saved reports: %v, %v", saved, err)
	}
	report, err := os.ReadFile(saved[0])
	if err != nil || !strings.Contains(string(report), "cve-list  not held\nepss      not held\nkev       not held\n") {
		t.Errorf("status of an empty store saved %q, %v", report, err)
	}
}

// The data commands and the browser's refresh read the host through one
// dataCmd, every part of which is given: what owatch knows, the store, the
// host, the clock, the terminal, elevation, and the fetcher. The width is
// left out where standard output is not a terminal.
func TestHostData(t *testing.T) {
	d := hostData()
	if len(d.known) == 0 || d.open == nil || d.run == nil || d.host == nil || d.now == nil ||
		d.interactive == nil || d.in == nil || d.elevated == nil || d.fetcher == nil {
		t.Errorf("hostData left a part out: %+v", d)
	}
}
