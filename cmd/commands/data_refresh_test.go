// cmd/commands/data_refresh_test.go

package cmd

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/cmd/commands/refresh"
	"github.com/papa0four/orkowatch/cmd/commands/refresh/refreshtest"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/tui"
)

// refreshing is the data command over a store in a temporary directory that
// knows one dataset for every host and one for Debian, fetched from origins.
func refreshing(t *testing.T, interactive bool, answer string) (*dataCmd, store.Store, *refreshtest.Served) {
	t.Helper()
	d, s := testData(t, interactive, answer)
	origins := refreshtest.New()
	d.known = refreshtest.Known()
	d.fetcher = func() (refresh.Fetcher, error) { return origins, nil }
	return d, s, origins
}

// refresh says it is sizing the datasets, fetches those that apply to the
// host, and no other, prints each one's size and where it comes from, shows
// each step as it begins and ends, and installs what it fetched; with no
// dataset to size, it does not say it is sizing them.
func TestDataRefresh(t *testing.T) {
	d, s, origins := refreshing(t, false, "")
	out, err := run(d, "refresh")
	if err != nil || !matchesWhole(regexp.QuoteMeta(tui.SizingDatasets+"\nwanted: 39 B from https://data.example/wanted, allowed 10m0s\n")+
		downloadedLines("wanted", "39 B", "39 B")+checkedLines("wanted")+installedLines("wanted"), out) {
		t.Errorf("refresh printed %q, %v", out, err)
	}
	if !refreshtest.FetchedOnly(origins.Fetched, "wanted") || !refreshtest.Holds(s.Root(), "wanted") || refreshtest.Holds(s.Root(), "debian-data") {
		t.Errorf("fetched %q; the store holds wanted %v", origins.Fetched, refreshtest.Holds(s.Root(), "wanted"))
	}

	d.known = nil
	out, err = run(d, "refresh")
	if err != nil || !strings.Contains(out, "knows no dataset for this host") || strings.Contains(out, tui.SizingDatasets) {
		t.Errorf("with no dataset known: %q, %v", out, err)
	}
}

// With no network, refresh stops at the first dataset it cannot reach, prints
// what happened to it, says the network could not be reached, and names the
// route for a host with no network, with this host's target for --for.
func TestDataRefreshWithNoNetwork(t *testing.T) {
	d, _, origins := refreshing(t, false, "")
	d.host = func(context.Context) (*osfingerprint.OSInfo, error) {
		return &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12"}, nil
	}
	origins.Fails["wanted"] = refreshtest.Unreachable{}
	out, err := run(d, "refresh")
	if !strings.Contains(out, "wanted: failed after 1 attempt: no connection could be made") {
		t.Errorf("refresh printed %q", out)
	}
	if slices.Contains(origins.Fetched, "debian-data") {
		t.Errorf("fetched %q after the network could not be reached", origins.Fetched)
	}
	if err == nil || !errors.Is(err, store.ErrUnreachable) ||
		!strings.Contains(err.Error(), `owatch data refresh --to <directory> --for "linux/debian/12" on a host with one, and owatch data import <directory> here`) {
		t.Errorf("with no network refresh ended with %v", err)
	}
}

// A dataset that could not be fetched is reported with the reason, and the
// command ends in an error.
func TestDataRefreshReportsAFailure(t *testing.T) {
	d, s, origins := refreshing(t, false, "")
	origins.Fails["wanted"] = errors.New("https://data.example/wanted answered 404 Not Found")
	out, err := run(d, "refresh")
	if err == nil || !strings.Contains(err.Error(), "1 of 1 dataset not refreshed") {
		t.Errorf("a failed fetch gave %v", err)
	}
	if !strings.Contains(out, "wanted: failed after 1 attempt: https://data.example/wanted answered 404 Not Found") || refreshtest.Holds(s.Root(), "wanted") {
		t.Errorf("refresh printed %q", out)
	}
}

// A dataset larger than 100 MiB is fetched with --yes, or when the operator
// agrees; it is not fetched when the operator declines, or when no one is at
// the terminal, and the command then ends in an error. A server that does not
// state a size is taken at the most the dataset may hold, which is small.
func TestDataRefreshAsksBeforeALargeDownload(t *testing.T) {
	for _, tt := range []struct {
		name        string
		args        []string
		interactive bool
		answer      string
		fetched     bool
	}{
		{"with --yes", []string{"refresh", "--yes"}, false, "", true},
		{"agreed to", []string{"refresh"}, true, "y\n", true},
		{"declined", []string{"refresh"}, true, "n\n", false},
		{"no one to ask", []string{"refresh"}, false, "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d, s, origins := refreshing(t, tt.interactive, tt.answer)
			origins.Sizes["wanted"] = refresh.LargeDownload + 1

			out, err := run(d, tt.args...)
			if (err == nil) != tt.fetched || refreshtest.Holds(s.Root(), "wanted") != tt.fetched || refreshtest.FetchedOnly(origins.Fetched, "wanted") != tt.fetched {
				t.Errorf("printed %q, error %v, fetched %q", out, err, origins.Fetched)
			}
			if !strings.Contains(out, "wanted: 100.0 MiB from") {
				t.Errorf("the size was not stated: %q", out)
			}
		})
	}

	d, s, origins := refreshing(t, false, "")
	delete(origins.Sizes, "wanted")
	out, err := run(d, "refresh")
	if err != nil || !refreshtest.Holds(s.Root(), "wanted") || !strings.Contains(out, "wanted: up to 1.0 KiB from") {
		t.Errorf("with no size stated: %q, %v", out, err)
	}
}

// --to with --for fetches the datasets of the host named into a directory,
// which import then installs on that host; --for alone, and a host that is
// not one, are refused before anything is fetched.
func TestDataRefreshForAnotherHost(t *testing.T) {
	d, s, origins := refreshing(t, false, "")
	origins.Sizes["debian-data"] = int64(len(datasettest.Content))
	carried := filepath.Join(t.TempDir(), "carried")

	out, err := run(d, "refresh", "--to", carried, "--for", "linux/debian/12.8")
	if err != nil || !refreshtest.Holds(carried, "wanted") || !refreshtest.Holds(carried, "debian-data") || refreshtest.Holds(s.Root(), "wanted") {
		t.Fatalf("refresh --to --for printed %q, %v", out, err)
	}

	d.host = func(context.Context) (*osfingerprint.OSInfo, error) {
		return &osfingerprint.OSInfo{OS: "linux", Platform: "debian"}, nil
	}
	out, err = run(d, "import", carried)
	if err != nil || !refreshtest.Holds(s.Root(), "wanted") || !refreshtest.Holds(s.Root(), "debian-data") {
		t.Errorf("import of the directory printed %q, %v", out, err)
	}

	fetched := len(origins.Fetched)
	for _, args := range [][]string{
		{"refresh", "--for", "linux/debian/12"},
		{"refresh", "--to", carried, "--for", "plan9"},
		{"refresh", "--to", carried, "--for", "linux/debian/12/extra"},
		{"refresh", "--to", carried, "--for", "/debian"},
	} {
		if _, err := run(d, args...); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
	if len(origins.Fetched) != fetched {
		t.Errorf("a refused refresh fetched: %q", origins.Fetched)
	}
}

// refresh refuses in an elevated process, with or without --to and whatever
// else is given, says what to do instead and not that it is sizing, and
// builds nothing that connects.
func TestDataRefreshRefusesElevated(t *testing.T) {
	d, s, origins := refreshing(t, true, "y\n")
	d.elevated = func() bool { return true }
	d.fetcher = func() (refresh.Fetcher, error) {
		t.Error("an elevated refresh asked for a fetcher")
		return origins, nil
	}
	for _, args := range [][]string{{"refresh"}, {"refresh", "--yes"}, {"refresh", "--to", t.TempDir(), "--for", "windows"}} {
		out, err := run(d, args...)
		if !errors.Is(err, refresh.ErrElevated) || !strings.Contains(err.Error(), "owatch data import") || strings.Contains(out, tui.SizingDatasets) {
			t.Errorf("%v printed %q and gave %v, want the elevated refusal alone", args, out, err)
		}
	}
	if len(origins.Fetched) != 0 || refreshtest.Holds(s.Root(), "wanted") {
		t.Errorf("an elevated refresh fetched %q", origins.Fetched)
	}
}

// A download of a request more than 100 is asked about, named by its
// requests: a question at a terminal, and with no one there, not fetched
// unless --yes is given.
func TestDataRefreshAtTheRequestLimit(t *testing.T) {
	d, s, origins := refreshing(t, false, "")
	origins.Pages = map[string]int{"wanted": refresh.ManyRequests + 1}
	if out, err := run(d, "refresh"); err == nil || refreshtest.Holds(s.Root(), "wanted") || !strings.Contains(out, "wanted: not fetched: it is more than 100 requests; pass --yes to fetch it") {
		t.Errorf("past the limit with no one at the terminal: %q, %v", out, err)
	}
	if out, err := run(d, "refresh", "--yes"); err != nil || !refreshtest.Holds(s.Root(), "wanted") || !strings.Contains(out, "wanted: 101 requests, 39 B from https://data.example/wanted") {
		t.Errorf("past the limit with --yes: %q, %v", out, err)
	}
	asking, _, origins := refreshing(t, true, "n\n")
	origins.Pages = map[string]int{"wanted": refresh.ManyRequests + 1}
	if out, err := run(asking, "refresh"); err == nil || !strings.Contains(out, "Fetch wanted, 101 requests, 39 B?") {
		t.Errorf("at a terminal, declined, the question was %q and the refresh ended with %v", out, err)
	}
}

// A download of exactly 100 MiB is not large: it is fetched without a
// question, where one byte more is asked about.
func TestDataRefreshAtTheLargeLimit(t *testing.T) {
	d, s, origins := refreshing(t, false, "")
	origins.Sizes["wanted"] = refresh.LargeDownload
	if out, err := run(d, "refresh"); err != nil || !refreshtest.Holds(s.Root(), "wanted") || strings.Contains(out, "not fetched") {
		t.Errorf("at the limit refresh printed %q, %v", out, err)
	}
}

// A refresh for a host --for names that no dataset applies to says so, by
// that host's name, and fetches nothing.
func TestDataRefreshForAHostNoDatasetCovers(t *testing.T) {
	d, _, origins := refreshing(t, false, "")
	d.known = d.known[1:]
	out, err := run(d, "refresh", "--to", t.TempDir(), "--for", "linux/ubuntu/26.04")
	if err != nil || !strings.Contains(out, "knows no dataset for the host linux/ubuntu/26.04; nothing was fetched") || len(origins.Fetched) != 0 {
		t.Errorf("printed %q, %v, fetched %q", out, err, origins.Fetched)
	}
}

// In an elevated process, a malformed --for, or --for without --to, is
// refused for what is wrong with it, before anything is planned: no fetcher
// is built and no store is opened.
func TestDataRefreshElevatedWithAMalformedFor(t *testing.T) {
	d, _, _ := refreshing(t, false, "")
	d.elevated = func() bool { return true }
	d.fetcher = func() (refresh.Fetcher, error) {
		t.Error("an elevated refresh asked for a fetcher")
		return nil, errors.New("not built")
	}
	d.open = func(context.Context) (store.Store, error) {
		t.Error("an elevated refresh opened a store")
		return store.Store{}, errors.New("not opened")
	}
	for _, args := range [][]string{
		{"refresh", "--for", "linux/debian/12"},
		{"refresh", "--to", t.TempDir(), "--for", "plan9"},
	} {
		if _, err := run(d, args...); err == nil || errors.Is(err, refresh.ErrElevated) || !strings.Contains(err.Error(), "--for") {
			t.Errorf("%v gave %v, want the --for refusal", args, err)
		}
	}
}

// keptWhole is a test dataset that keeps what it fetches, so it holds what
// it keeps and not the file.
type keptWhole struct{ datasettest.Dataset }

func (keptWhole) FetchMaxBytes() int64 { return datasettest.MaxBytes }

func (keptWhole) Keep(fetched dataset.Fetched, _ *osfingerprint.OSInfo, kept io.Writer) error {
	_, err := io.Copy(kept, io.NewSectionReader(fetched.Data, 0, fetched.Size))
	return err
}

// Two datasets fetched as one file are fetched once: the second's line says
// it is the same file as the first, and a large file agreed to for the first
// is not asked about again. Declined for the first, the second is asked
// about on its own, as a download of its own.
func TestDataRefreshFetchesASharedFileOnce(t *testing.T) {
	sharing := func(t *testing.T, interactive bool, answer string) (*dataCmd, store.Store, *refreshtest.Served) {
		d, s, origins := refreshing(t, interactive, answer)
		d.known = []dataset.Dataset{
			keptWhole{datasettest.Dataset{Name: "first", Applies: true, From: refreshtest.At("shared")}},
			keptWhole{datasettest.Dataset{Name: "second", Applies: true, From: refreshtest.At("shared")}},
			datasettest.Dataset{Name: "wanted", Applies: true, From: refreshtest.At("wanted")},
		}
		return d, s, origins
	}
	const same = "; the same file as first, fetched once for both"
	d, s, origins := sharing(t, false, "")
	out, err := run(d, "refresh")
	if err != nil || !slices.Equal(origins.Fetched, []string{"first", "wanted"}) || !refreshtest.Holds(s.Root(), "first") || !refreshtest.Holds(s.Root(), "second") || !refreshtest.Holds(s.Root(), "wanted") {
		t.Fatalf("printed %q, error %v, fetched %q", out, err, origins.Fetched)
	}
	if !strings.Contains(out, "second: up to 1.0 KiB from https://data.example/shared, allowed 10m0s"+same+"\n") || strings.Count(out, "the same file as") != 1 ||
		strings.Contains(out, "second: downloading") || !strings.Contains(out, "second: kept the records this host needs") {
		t.Errorf("printed %q", out)
	}

	for name, tt := range map[string]struct {
		answer  string
		asked   int
		fetched []string
		held    []string
	}{
		"agreed to once": {"y\n", 1, []string{"first", "wanted"}, []string{"first", "second", "wanted"}},
		"declined":       {"n\n", 2, []string{"wanted"}, []string{"wanted"}},
	} {
		d, s, origins := sharing(t, true, tt.answer)
		origins.Sizes["first"], origins.Sizes["second"] = refresh.LargeDownload+1, refresh.LargeDownload+1
		out, err := run(d, "refresh")
		if n := strings.Count(out, "? [y/N]"); (err == nil) != (tt.asked == 1) || n != tt.asked || !slices.Equal(origins.Fetched, tt.fetched) || (tt.asked == 2) == strings.Contains(out, "the same file as") {
			t.Errorf("%s: asked %d times and fetched %q, want %d and %q; printed %q", name, n, origins.Fetched, tt.asked, tt.fetched, out)
		}
		for _, id := range []string{"first", "second", "wanted"} {
			if refreshtest.Holds(s.Root(), id) != slices.Contains(tt.held, id) {
				t.Errorf("%s: the store holds %s: %v", name, id, refreshtest.Holds(s.Root(), id))
			}
		}
	}
}

// A dataset whose pages were read as it was located and named none states
// that nothing is fetched, is not asked about, and is still kept, checked,
// and installed.
func TestDataRefreshStatesWhatItWillFetch(t *testing.T) {
	d, s, origins := refreshing(t, false, "")
	origins.Ahead = map[string]bool{"wanted": true}
	origins.Sizes["wanted"] = 0
	out, err := run(d, "refresh")
	if err != nil || !strings.HasPrefix(out, tui.SizingDatasets+"\nwanted: nothing to fetch, the copy held is current\nwanted: checking\n") || strings.Contains(out, "download") ||
		!refreshtest.FetchedOnly(origins.Fetched, "wanted") || !refreshtest.Holds(s.Root(), "wanted") {
		t.Errorf("with nothing to fetch refresh printed %q, %v, and fetched %q", out, err, origins.Fetched)
	}
}
