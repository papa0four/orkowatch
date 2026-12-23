// internal/dataset/store/refresh_test.go

package store

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

// served is the test dataset with an origin, as a fetch needs.
var served = testDataset{Name: "wanted", Applies: true, From: dataset.Origin{
	URL: "https://data.example/wanted", License: "CC0 1.0", Attribution: "Served for the tests",
}}

// errBrief is a failure of the network, which a fetch has tried again itself
// before it returns it.
type errBrief struct{}

func (errBrief) Error() string { return "the server is briefly unable to answer" }

// testAddress is the address the test fetches write their data as fetched
// from.
const testAddress = "https://data.example/wanted"

// serving returns a fetch that fails with each of fails in turn and then
// writes data, and a count of how many times it ran.
func serving(data string, fails ...error) (Fetch, *int) {
	calls := new(int)
	return func(_ context.Context, d dataset.Dataset, _ dataset.Held, _ string, w dataset.Sink) (dataset.Place, error) {
		*calls++
		source := dataset.Place{URL: d.Origin(nil).URL}
		if *calls <= len(fails) {
			// A failed fetch may have written part of the data first.
			if err := datasettest.Write(w, testAddress, data[:len(data)/2]); err != nil {
				return source, err
			}
			return source, fails[*calls-1]
		}
		err := datasettest.Write(w, testAddress, data)
		return source, err
	}, calls
}

// refresh runs a refresh of served with fetch and returns its one outcome.
func refresh(t *testing.T, s Store, fetch Fetch) Outcome {
	t.Helper()
	outcomes, err := s.Refresh(context.Background(), fetch, []dataset.Dataset{served}, &osfingerprint.OSInfo{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(outcomes) != 1 {
		t.Fatalf("outcomes %+v, want one", outcomes)
	}
	entries, err := os.ReadDir(s.root)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), stagingPrefix) {
			t.Errorf("the refresh left %s", e.Name())
		}
	}
	return outcomes[0]
}

// What is fetched is installed with a manifest recording its origin, the
// time, and the terms its source states, and staging an earlier refresh left
// is removed.
func TestRefreshInstalls(t *testing.T) {
	s, _ := stores(t)
	if err := os.MkdirAll(s.dir(stagingPrefix+"left"), 0o700); err != nil {
		t.Fatal(err)
	}
	fetch, calls := serving(content)

	if got := refresh(t, s, fetch); !installedWanted(got) || *calls < 1 || *calls > maxAttempts {
		t.Fatalf("outcome %+v after %d fetches", got, *calls)
	}
	row := rowOf(t, s, []dataset.Dataset{served}, "wanted")
	want := dataset.Row{Provenance: dataset.Provenance{
		ID: "wanted", State: dataset.StateCurrent, Source: "https://data.example/wanted", DataDate: "2026-11-20", Version: datasettest.Version,
		Fetched: "2026-11-22T12:00:00Z", License: "CC0 1.0", Attribution: "Served for the tests",
	}, Size: int64(len(content))}
	if row != want {
		t.Errorf("row %+v, want %+v", row, want)
	}
}

// The manifest's source and standing are those of the place the fetch says
// it fetched from, which for an origin with more than one place or an index
// is not the origin's own address; a fetch that gives no address is refused at the check, as a
// manifest with no source is.
func TestRefreshRecordsWhereItFetched(t *testing.T) {
	s, _ := stores(t)
	from := func(address, standing string) Fetch {
		return func(_ context.Context, _ dataset.Dataset, _ dataset.Held, _ string, w dataset.Sink) (dataset.Place, error) {
			err := datasettest.Write(w, testAddress, content)
			return dataset.Place{URL: address, Standing: standing}, err
		}
	}
	const mirror = "https://mirror.example/repodata/0123-wanted.zst"
	if got := refresh(t, s, from(mirror, "archived")); got.Result != Installed {
		t.Fatalf("outcome %+v", got)
	}
	if row := rowOf(t, s, []dataset.Dataset{served}, "wanted"); row.Source != mirror || row.Standing != "archived" || row.License != "CC0 1.0" {
		t.Errorf("row %+v, want the source %s, its standing, and the origin's terms", row, mirror)
	}
	plain, _ := stores(t)
	if got := refresh(t, plain, from(mirror, "")); got.Result != Installed {
		t.Fatalf("outcome %+v", got)
	}
	if row := rowOf(t, plain, []dataset.Dataset{served}, "wanted"); row.Standing != "" {
		t.Errorf("a refresh from a place with no standing kept %q", row.Standing)
	}
	if got := refresh(t, s, from("", "")); got.Result == Installed {
		t.Errorf("a fetch that gave no address was installed: %+v", got)
	}
}

// A staging that fails because a file is briefly held is tried again, and
// what is fetched once it clears is installed.
func TestRefreshRetriesAPassingFailure(t *testing.T) {
	s, _ := stores(t)
	put(t, s, served, content, now.Add(-48*time.Hour), nil)
	fetch, calls := serving(strings.Replace(content, "2026-11-20", "2026-11-21", 1), errPassing, errPassing)

	if got := refresh(t, s, fetch); got.Result != Installed || *calls != 3 {
		t.Fatalf("outcome %+v after %d fetches, want it installed on the third", got, *calls)
	}
	if row := rowOf(t, s, []dataset.Dataset{served}, "wanted"); row.DataDate != "2026-11-21" || row.Attention != "" {
		t.Errorf("row %+v, want the newer data", row)
	}
}

// A staging whose file stays held fails after three attempts, and one that
// fails for a lasting reason after one, as does a failure of the network,
// which the fetch has already tried again. Each leaves the copy held as it
// was and is recorded for status.
func TestRefreshRecordsAFailure(t *testing.T) {
	for name, fails := range map[string][]error{
		"never clears": {errPassing, errPassing, errPassing},
		"the network":  {errBrief{}},
		"lasting":      {errors.New("the server answered 404")},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := stores(t)
			put(t, s, served, content, now.Add(-48*time.Hour), nil)
			fetch, calls := serving(content, fails...)

			got := refresh(t, s, fetch)
			if got.Result != Failed || *calls != len(fails) || got.Attempts != len(fails) || !got.NeedsAttention() {
				t.Fatalf("outcome %+v after %d fetches, want it failed after %d", got, *calls, len(fails))
			}
			row := rowOf(t, s, []dataset.Dataset{served}, "wanted")
			if row.State != dataset.StateCurrent || row.DataDate != "2026-11-20" || !strings.Contains(row.Attention, "failed after") {
				t.Errorf("row %+v, want the held copy current and the failure named", row)
			}
			wantFailureOf(t, row.Attention, opRefresh)
		})
	}
}

// An install that fails after the fetch succeeded is a failed refresh, and
// status names the refresh and the command to run again.
func TestRefreshRecordsAFailedInstall(t *testing.T) {
	s, _ := stores(t)
	put(t, s, served, content, now.Add(-48*time.Hour), nil)
	newer := strings.Replace(content, "2026-11-20", "2026-11-21", 1)
	blocker := dataFile(s, served, newer)
	if err := os.MkdirAll(filepath.Join(blocker, "inside"), 0o700); err != nil {
		t.Fatal(err)
	}
	fetch, _ := serving(newer)

	if got := refresh(t, s, fetch); got.Result != Failed {
		t.Fatalf("outcome %+v, want the install failed", got)
	}
	row := rowOf(t, s, []dataset.Dataset{served}, "wanted")
	if row.DataDate != "2026-11-20" {
		t.Errorf("row %+v, want the held copy unchanged", row)
	}
	wantFailureOf(t, row.Attention, opRefresh)
}

// Data that is not what the source publishes, and data past the dataset's
// limit, are not installed: the copy held stays and the refresh is recorded
// as failed.
func TestRefreshRefusesBadData(t *testing.T) {
	for name, data := range map[string]string{
		"not the format": strings.Replace(content, "owatch-test-dataset", "owatch-other-format", 1),
		"over the limit": content + strings.Repeat("x", int(served.MaxBytes())),
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := stores(t)
			put(t, s, served, content, now.Add(-48*time.Hour), nil)
			fetch, _ := serving(data)

			if got := refresh(t, s, fetch); got.Result != Failed || got.Attempts != 1 {
				t.Fatalf("outcome %+v, want one failed attempt", got)
			}
			row := rowOf(t, s, []dataset.Dataset{served}, "wanted")
			if row.State != dataset.StateCurrent || row.DataDate != "2026-11-20" || row.Attention == "" {
				t.Errorf("row %+v, want the held copy current and the failure named", row)
			}
			wantFailureOf(t, row.Attention, opRefresh)
		})
	}
}

// A directory refreshed to carry is one import reads on another host.
func TestRefreshToADirectoryThenImport(t *testing.T) {
	carried, _ := stores(t)
	fetch, _ := serving(content)
	if got := refresh(t, carried, fetch); got.Result != Installed {
		t.Fatalf("refresh into the directory: %+v", got)
	}

	s, _ := stores(t)
	outcomes, err := s.Import(context.Background(), carried.root, []dataset.Dataset{served}, &osfingerprint.OSInfo{}, now)
	if err != nil || len(outcomes) != 1 || outcomes[0].Result != Installed {
		t.Fatalf("import of the directory: %+v, %v", outcomes, err)
	}
	if row := rowOf(t, s, []dataset.Dataset{served}, "wanted"); row.State != dataset.StateCurrent || row.Source != "https://data.example/wanted" {
		t.Errorf("row %+v", row)
	}
}

// keeping is the served test dataset keeping less than its origin serves:
// the origin may serve 4 KiB, and what is kept is the fetched file's first
// keep bytes, or an error when keep is negative. When gave is set, Keep
// records there where the file came from and the parts it was fetched in.
type keeping struct {
	testDataset
	keep   int
	gave   *dataset.Fetched
	before *[]string
}

func (keeping) FetchMaxBytes() int64 { return 4 << 10 }

func (k keeping) Keep(fetched dataset.Fetched, _ *osfingerprint.OSInfo, kept io.Writer) error {
	if k.gave != nil {
		k.gave.From, k.gave.Size, k.gave.Parts = fetched.From, fetched.Size, fetched.Parts
	}
	if k.keep < 0 {
		return errors.New("not what the source publishes")
	}
	if k.before != nil {
		if err := readBefore(fetched.Held, k.before); err != nil {
			return err
		}
	}
	_, err := io.Copy(kept, io.NewSectionReader(fetched.Data, 0, min(fetched.Size, int64(k.keep))))
	return err
}

// readBefore adds to read what before holds, or that it holds nothing.
func readBefore(before dataset.Held, read *[]string) error {
	if before == nil {
		*read = append(*read, "none")
		return nil
	}
	return before(func(r io.Reader) error {
		data, err := io.ReadAll(r)
		*read = append(*read, string(data))
		return err
	})
}

// A refresh gives what fetches a dataset, and what keeps it, the copy the
// store holds as it begins: none where none is held or the one held cannot
// be read, and otherwise the data that copy holds, not what the refresh is
// installing.
func TestRefreshGivesTheCopyHeld(t *testing.T) {
	var fetching, kept []string
	d := keeping{testDataset: served, keep: 4 << 10, before: &kept}
	s, _ := stores(t)
	serve := func(data string) Fetch {
		return func(_ context.Context, _ dataset.Dataset, before dataset.Held, _ string, w dataset.Sink) (dataset.Place, error) {
			if err := readBefore(before, &fetching); err != nil {
				return dataset.Place{}, err
			}
			return dataset.Place{URL: served.From.URL}, datasettest.Write(w, testAddress, data)
		}
	}
	for i, data := range []string{content, content + "\n"} {
		outcomes, err := s.Refresh(context.Background(), serve(data), []dataset.Dataset{d}, &osfingerprint.OSInfo{}, now.Add(time.Duration(i)*time.Minute))
		if err != nil || len(outcomes) != 1 || outcomes[0].Result != Installed {
			t.Fatalf("outcomes %+v, %v", outcomes, err)
		}
	}
	put(t, s, d, content, now.Add(-time.Hour), func(m *dataset.Manifest) { m.Size++ })
	if _, err := s.Refresh(context.Background(), serve(content), []dataset.Dataset{d}, &osfingerprint.OSInfo{}, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	want := []string{"none", content, "none"}
	if !slices.Equal(fetching, want) || !slices.Equal(kept, want) {
		t.Errorf("the fetches were given %q and the keeping %q, want %q", fetching, kept, want)
	}
}

// heldKeep is keeping whose Keep fails with err, as many times as fails says,
// before it keeps as keeping does.
type heldKeep struct {
	keeping
	fails *int
	err   error
}

func (k heldKeep) Keep(fetched dataset.Fetched, host *osfingerprint.OSInfo, kept io.Writer) error {
	if *k.fails > 0 {
		*k.fails--
		return k.err
	}
	return k.keeping.Keep(fetched, host, kept)
}

// Keeping from a file that fails because a file is briefly held, as a virus
// scanner holds one just downloaded, is tried again from the file fetched,
// each attempt told, and the file is not fetched again; one whose file stays
// held fails after the attempts, and one that fails for a lasting reason
// after one, each with the one fetch and the copy held left as it was.
func TestRefreshKeepsAgainWithoutFetchingAgain(t *testing.T) {
	const downloaded = "wanted began download 1\nwanted ended download ok\n"
	const refused = "wanted began keep 1\nwanted ended keep failed\n"
	for name, tt := range map[string]struct {
		fails    int
		err      error
		attempts int
		events   string
	}{
		"clears":       {1, errPassing, 0, downloaded + refused + "wanted began keep 2\nwanted ended keep ok\n" + tried("check") + tried("install")},
		"never clears": {maxAttempts, errPassing, maxAttempts, downloaded + refused + "wanted began keep 2\nwanted ended keep failed\nwanted began keep 3\nwanted ended keep failed\n"},
		"lasting":      {1, fs.ErrPermission, 1, downloaded + refused},
	} {
		s, _ := stores(t)
		fails := tt.fails
		d := heldKeep{keeping{testDataset: served, keep: len(content)}, &fails, tt.err}
		put(t, s, d, content, now.Add(-48*time.Hour), nil)
		newer := strings.Replace(content, "2026-11-20", "2026-11-21", 1)
		fetch, calls := serving(newer + strings.Repeat("x", 2<<10))
		p := &recorded{}
		outcomes, err := s.Reporting(p).Refresh(context.Background(), fetch, []dataset.Dataset{d}, &osfingerprint.OSInfo{}, now)
		if err != nil || len(outcomes) != 1 || *calls != 1 {
			t.Fatalf("%s: outcomes %+v, %v, after %d fetches, want one fetch", name, outcomes, err, *calls)
		}
		if !eventsMatch(p.events, tt.events) {
			t.Errorf("%s: events\n%s\ndo not match\n%s", name, strings.Join(p.events, "\n"), tt.events)
		}
		row := rowOf(t, s, []dataset.Dataset{d}, "wanted")
		if tt.attempts == 0 {
			if outcomes[0].Result != Installed || row.DataDate != "2026-11-21" || row.Attention != "" {
				t.Errorf("%s: outcome %+v and row %+v, want the newer data installed", name, outcomes[0], row)
			}
			continue
		}
		if outcomes[0].Result != Failed || outcomes[0].Attempts != tt.attempts || row.DataDate != "2026-11-20" || !strings.Contains(row.Attention, "failed after") {
			t.Errorf("%s: outcome %+v and row %+v, want it failed after %d attempts and the held copy left", name, outcomes[0], row, tt.attempts)
		}
	}
}

// The manifest records the terms of the place the data came from where the
// fetch gives them, and the origin's where it gives none.
func TestTheManifestRecordsThePlacesTerms(t *testing.T) {
	for name, tt := range map[string]struct {
		from        dataset.Place
		attribution string
	}{
		"a place's own": {dataset.Place{URL: "https://other.example/wanted", Attribution: "The other publication"}, "The other publication"},
		"the origin's":  {dataset.Place{URL: "https://data.example/wanted"}, served.From.Attribution},
	} {
		s, _ := stores(t)
		fetch := func(_ context.Context, _ dataset.Dataset, _ dataset.Held, _ string, w dataset.Sink) (dataset.Place, error) {
			err := datasettest.Write(w, testAddress, content)
			return tt.from, err
		}
		if got := refresh(t, s, fetch); got.Result != Installed {
			t.Fatalf("%s: outcome %+v", name, got)
		}
		m, err := readManifest(filepath.Join(s.dir("wanted"), manifestName))
		if err != nil {
			t.Fatal(err)
		}
		if m.Attribution != tt.attribution || m.License != served.From.License {
			t.Errorf("%s: the manifest records %q, %q", name, m.License, m.Attribution)
		}
	}
}

// A fetch is given the dataset's own directory in the refresh's staging, in
// the store, where it may hold its files while it runs, and the directory is
// gone once the refresh ends.
func TestAFetchIsGivenTheDatasetsStagingDirectory(t *testing.T) {
	s, _ := stores(t)
	var gave string
	fetch := func(_ context.Context, d dataset.Dataset, _ dataset.Held, scratch string, w dataset.Sink) (dataset.Place, error) {
		gave = scratch
		held := filepath.Join(scratch, "page-1")
		if err := os.WriteFile(held, []byte("held"), 0o600); err != nil {
			return dataset.Place{}, err
		}
		if err := os.Remove(held); err != nil {
			return dataset.Place{}, err
		}
		err := datasettest.Write(w, testAddress, content)
		return dataset.Place{URL: d.Origin(nil).URL}, err
	}
	if got := refresh(t, s, fetch); got.Result != Installed {
		t.Fatalf("outcome %+v, want it installed", got)
	}
	staging := filepath.Dir(gave)
	if filepath.Base(gave) != "wanted" || !strings.HasPrefix(filepath.Base(staging), stagingPrefix) || filepath.Dir(staging) != s.Root() {
		t.Errorf("the fetch was given %s, want the dataset's directory in the store's staging", gave)
	}
	if _, err := os.Stat(gave); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s is left after the refresh: %v", gave, err)
	}
}

// What a dataset keeps from is given the place its download came from, as
// the fetch found it, which is also the place the manifest records.
func TestKeepIsGivenWhereTheDownloadCameFrom(t *testing.T) {
	var gave dataset.Fetched
	d := keeping{testDataset: served, keep: len(content), gave: &gave}
	s, _ := stores(t)
	from := dataset.Place{URL: "https://archive.example/wanted", Standing: "from the archive"}
	fetch := func(_ context.Context, _ dataset.Dataset, _ dataset.Held, _ string, w dataset.Sink) (dataset.Place, error) {
		if err := datasettest.Write(w, "https://archive.example/broken", "lost"); err != nil {
			return from, err
		}
		if err := w.Restart(); err != nil {
			return from, err
		}
		if err := datasettest.Write(w, "https://archive.example/1", content); err != nil {
			return from, err
		}
		err := datasettest.Write(w, "https://archive.example/2", "more")
		return from, err
	}
	outcomes, err := s.Refresh(context.Background(), fetch, []dataset.Dataset{d}, &osfingerprint.OSInfo{}, now)
	if err != nil || len(outcomes) != 1 || outcomes[0].Result != Installed {
		t.Fatalf("outcomes %+v, %v", outcomes, err)
	}
	size := int64(len(content))
	want := []dataset.Part{{URL: "https://archive.example/1", Size: size}, {URL: "https://archive.example/2", Offset: size, Size: 4}}
	if gave.From != from || gave.Size != size+4 || !slices.Equal(gave.Parts, want) {
		t.Errorf("Keep was given %+v from %+v, want %d bytes in %+v from %+v", gave.Parts, gave.From, size+4, want, from)
	}
}

// A dataset that keeps less than its origin serves is fetched up to the
// origin's limit and holds only what it keeps, under that data's checksum,
// with the fetched file recorded beside it and not held. A file past the
// origin's limit, kept data past the dataset's own, and a file the dataset
// will not keep from are each refused, leaving the copy held.
func TestRefreshKeepsLessThanItFetches(t *testing.T) {
	fetched := content + strings.Repeat("x", 2<<10)
	refreshWith := func(t *testing.T, d keeping, data string) (Store, Outcome) {
		t.Helper()
		s, _ := stores(t)
		put(t, s, d, content, now.Add(-48*time.Hour), nil)
		fetch, _ := serving(data)
		outcomes, err := s.Refresh(context.Background(), fetch, []dataset.Dataset{d}, &osfingerprint.OSInfo{}, now)
		if err != nil || len(outcomes) != 1 {
			t.Fatalf("outcomes %+v, %v", outcomes, err)
		}
		return s, outcomes[0]
	}

	d := keeping{testDataset: served, keep: len(content)}
	s, got := refreshWith(t, d, fetched)
	if got.Result != Installed {
		t.Fatalf("outcome %+v, want it installed", got)
	}
	m, err := readManifest(filepath.Join(s.dir("wanted"), manifestName))
	if err != nil {
		t.Fatal(err)
	}
	if want := datasettest.DataName(content); m.SHA256+dataSuffix != want || m.Size != int64(len(content)) ||
		m.OriginSHA256+dataSuffix != datasettest.DataName(fetched) || m.OriginSize != int64(len(fetched)) {
		t.Errorf("manifest %+v, want the kept data's checksum and size and the fetched file's beside them", m)
	}
	if held := names(t, s, "wanted"); len(held) != 2 || !slices.Contains(held, datasettest.DataName(content)) {
		t.Errorf("the dataset holds %q, want its manifest and the kept data only", held)
	}

	// Each is refused as it is written, before anything is installed.
	for name, tt := range map[string]struct {
		d      keeping
		data   string
		reason string
	}{
		"a file past the origin's limit":   {d, content + strings.Repeat("x", 4<<10), "more than 4096 bytes"},
		"kept data past the dataset's":     {keeping{testDataset: served, keep: datasettest.MaxBytes + 1}, content + strings.Repeat("x", 2<<10), "more than 1024 bytes"},
		"a file the dataset will not keep": {keeping{testDataset: served, keep: -1}, fetched, "not what the source publishes"},
	} {
		t.Run(name, func(t *testing.T) {
			s, got := refreshWith(t, tt.d, tt.data)
			if got.Result != Failed || !strings.Contains(got.Reason, tt.reason) {
				t.Fatalf("outcome %+v, want it failed naming %q", got, tt.reason)
			}
			if row := rowOf(t, s, []dataset.Dataset{tt.d}, "wanted"); row.DataDate != "2026-11-20" || row.Fetched != "2026-11-20T12:00:00Z" {
				t.Errorf("row %+v, want the copy held", row)
			}
		})
	}
}

// errAway is a fetch that could make no connection at all, as on a host with
// no network.
type errAway struct{}

func (errAway) Error() string     { return "no connection could be made" }
func (errAway) Unreachable() bool { return true }

// A fetch that can make no connection stops the refresh there: the datasets
// after it are not fetched, the one that failed is recorded, and the refresh
// says the network could not be reached.
func TestRefreshStopsWhenUnreachable(t *testing.T) {
	s, _ := stores(t)
	other := testDataset{Name: "other", Applies: true, From: served.From}
	var fetched []string
	fetch := func(_ context.Context, d dataset.Dataset, _ dataset.Held, _ string, _ dataset.Sink) (dataset.Place, error) {
		fetched = append(fetched, d.ID())
		return dataset.Place{}, errAway{}
	}
	outcomes, err := s.Refresh(context.Background(), fetch, []dataset.Dataset{served, other}, &osfingerprint.OSInfo{}, now)
	if !errors.Is(err, ErrUnreachable) || !strings.Contains(err.Error(), "no connection could be made") {
		t.Errorf("the refresh ended with %v, want the network unreachable", err)
	}
	if slices.Contains(fetched, "other") {
		t.Errorf("fetched %q after the network could not be reached", fetched)
	}
	if len(outcomes) != 1 || outcomes[0].ID != "wanted" || outcomes[0].Result != Failed {
		t.Errorf("outcomes %+v, want the one that failed", outcomes)
	}
}

// smaller is a dataset that keeps from a file whose origin may serve less
// than a keeping dataset's.
type smaller struct{ keeping }

func (smaller) FetchMaxBytes() int64 { return 1 << 10 }

// fetchedFile is what a refresh of the datasets below fetches, of which each
// keeps content.
var fetchedFile = content + strings.Repeat("x", 2<<10)

// keepingFrom is a dataset named name that keeps content from the file at
// address.
func keepingFrom(name, address string) keeping {
	return keeping{testDataset: testDataset{Name: name, Applies: true, From: dataset.Origin{URL: address, License: "CC0 1.0", Attribution: "Served for the tests"}}, keep: len(content)}
}

// ownPlace is the place of d's own address.
func ownPlace(d dataset.Dataset) dataset.Place { return dataset.Place{URL: d.Origin(nil).URL} }

// refreshAll refreshes datasets into a new store with fetch and returns the
// store and each one's outcome.
func refreshAll(t *testing.T, fetch Fetch, datasets ...dataset.Dataset) (Store, map[string]Outcome) {
	t.Helper()
	s, _ := stores(t)
	outcomes, err := s.Refresh(context.Background(), fetch, datasets, &osfingerprint.OSInfo{}, now)
	if err != nil || len(outcomes) != len(datasets) {
		t.Fatalf("outcomes %+v, %v", outcomes, err)
	}
	by := map[string]Outcome{}
	for _, o := range outcomes {
		by[o.ID] = o
	}
	return s, by
}

// counting returns a fetch that writes data as from the place from gives,
// and the datasets it was asked to fetch, in order.
func counting(data string, from func(dataset.Dataset) dataset.Place) (Fetch, *[]string) {
	var asked []string
	return func(_ context.Context, d dataset.Dataset, _ dataset.Held, _ string, w dataset.Sink) (dataset.Place, error) {
		asked = append(asked, d.ID())
		err := datasettest.Write(w, testAddress, data)
		return from(d), err
	}, &asked
}

// Two datasets of one refresh that keep from the same file fetch it once:
// each after the first keeps from the first's download, its manifest records
// the same file, and none holds the download once all are installed.
func TestRefreshFetchesASharedFileOnce(t *testing.T) {
	fetch, asked := counting(fetchedFile, ownPlace)
	address := served.From.URL
	var gave [3]dataset.Fetched
	keepers := []dataset.Dataset{keepingFrom("wanted", address), keepingFrom("second", address), keepingFrom("third", address)}
	for i := range keepers {
		k := keepers[i].(keeping)
		k.gave = &gave[i]
		keepers[i] = k
	}
	s, got := refreshAll(t, fetch, keepers...)
	for i, g := range gave {
		if want := []dataset.Part{{URL: testAddress, Size: int64(len(fetchedFile))}}; !slices.Equal(g.Parts, want) {
			t.Errorf("%s was given the parts %+v, want %+v", keepers[i].ID(), g.Parts, want)
		}
	}
	if !slices.Equal(*asked, []string{"wanted"}) {
		t.Errorf("fetched for %q, want the first alone", *asked)
	}
	for _, id := range []string{"wanted", "second", "third"} {
		if got[id].Result != Installed {
			t.Fatalf("%s: outcome %+v, want it installed", id, got[id])
		}
		m, err := readManifest(filepath.Join(s.dir(id), manifestName))
		if err != nil {
			t.Fatal(err)
		}
		if m.Source != address || m.SHA256+dataSuffix != datasettest.DataName(content) ||
			m.OriginSHA256+dataSuffix != datasettest.DataName(fetchedFile) || m.OriginSize != int64(len(fetchedFile)) {
			t.Errorf("%s: manifest %+v, want the kept data and the one fetched file", id, m)
		}
		if held := names(t, s, id); len(held) != 2 || !slices.Contains(held, datasettest.DataName(content)) {
			t.Errorf("%s holds %q, want its manifest and the kept data only", id, held)
		}
	}
}

// The download is held while a later dataset reads it, and no longer: it is
// there while a dataset of another address is fetched before the one that
// reads it, and gone when one is fetched after. A download no later dataset
// reads is gone once its own dataset has kept from it.
func TestASharedDownloadIsHeldOnlyWhileRead(t *testing.T) {
	var held []bool
	unshared, watched := false, false
	watching := func(_ context.Context, d dataset.Dataset, _ dataset.Held, scratch string, w dataset.Sink) (dataset.Place, error) {
		if d.ID() != "wanted" {
			_, err := os.Stat(filepath.Join(filepath.Dir(scratch), "wanted", downloadName))
			held = append(held, err == nil)
		}
		if d.ID() == "zlast" {
			_, err := os.Stat(filepath.Join(filepath.Dir(scratch), "between", downloadName))
			unshared, watched = err == nil, true
		}
		err := datasettest.Write(w, testAddress, fetchedFile)
		return ownPlace(d), err
	}
	address := served.From.URL
	_, got := refreshAll(t, watching, keepingFrom("wanted", address), keepingFrom("between", "https://data.example/between"),
		keepingFrom("second", address), keepingFrom("zlast", "https://data.example/last"))
	if !slices.Equal(held, []bool{true, false}) || got["second"].Result != Installed || got["zlast"].Result != Installed {
		t.Errorf("while datasets of another address were fetched, the first's download was held %v: %+v", held, got)
	}
	if unshared || !watched {
		t.Error("a download no later dataset reads was still there after its dataset kept from it")
	}
}

// Datasets that share no file each fetch their own. A download that came
// from another place than the first's own address is not read by the second,
// a first dataset that fails leaves the second to fetch for itself, and a
// file larger than the second's origin may serve is refused for it alone.
func TestRefreshFetchesItsOwnWhereNoFileIsShared(t *testing.T) {
	address := served.From.URL
	first, second := keepingFrom("wanted", address), keepingFrom("second", address)

	fetch, asked := counting(content, ownPlace)
	whole := testDataset{Name: "whole", Applies: true, From: served.From}
	if _, got := refreshAll(t, fetch, first, keepingFrom("elsewhere", "https://data.example/other"), whole); !slices.Equal(*asked, []string{"wanted", "elsewhere", "whole"}) ||
		got["wanted"].Result != Installed || got["elsewhere"].Result != Installed || got["whole"].Result != Installed {
		t.Errorf("datasets that share nothing fetched for %q: %+v", *asked, got)
	}

	fetch, asked = counting(fetchedFile, func(dataset.Dataset) dataset.Place { return dataset.Place{URL: "https://archive.example/wanted"} })
	if _, got := refreshAll(t, fetch, first, second); !slices.Equal(*asked, []string{"wanted", "second"}) || got["second"].Result != Installed {
		t.Errorf("a download from another place was fetched for %q: %+v", *asked, got)
	}

	fetch, asked = counting(fetchedFile, ownPlace)
	if _, got := refreshAll(t, fetch, keeping{testDataset: served, keep: -1}, second); !slices.Equal(*asked, []string{"wanted", "second"}) ||
		got["wanted"].Result != Failed || got["second"].Result != Installed {
		t.Errorf("after the first failed, fetched for %q: %+v", *asked, got)
	}

	fetch, asked = counting(fetchedFile, ownPlace)
	s, got := refreshAll(t, fetch, first, smaller{second}, keepingFrom("third", address))
	if !slices.Equal(*asked, []string{"wanted"}) || got["wanted"].Result != Installed || got["third"].Result != Installed ||
		got["second"].Result != Failed || !strings.Contains(got["second"].Reason, "more than 1024 bytes") {
		t.Errorf("a file past the second's limit: fetched for %q, %+v", *asked, got)
	}
	if held := names(t, s, "wanted"); len(held) != 2 {
		t.Errorf("after a sharer failed, the first holds %q", held)
	}
}

// Two datasets are fetched as one file when each keeps less than it fetches
// and their origins are one address, found through no index and no pages.
func TestSharesDownload(t *testing.T) {
	address := served.From.URL
	first := keepingFrom("wanted", address)
	paged, indexed := keepingFrom("paged", address), keepingFrom("indexed", address)
	paged.From.Pages, indexed.From.Index = &dataset.Pages{}, &dataset.Index{}
	filed := keepingFrom("filed", address)
	filed.From.Files = []string{"https://data.example/more"}
	for name, tt := range map[string]struct {
		a, b dataset.Dataset
		want bool
	}{
		"one file":             {first, keepingFrom("second", address), true},
		"another address":      {first, keepingFrom("elsewhere", "https://data.example/other"), false},
		"the second holds it":  {first, testDataset{Name: "whole", Applies: true, From: served.From}, false},
		"the first holds it":   {served, keepingFrom("second", address), false},
		"the second is paged":  {first, paged, false},
		"the first is indexed": {indexed, keepingFrom("second", address), false},
		"no address":           {keepingFrom("a", ""), keepingFrom("b", ""), false},
		"the second has files": {first, filed, false},
		"the first has files":  {filed, keepingFrom("second", address), false},
	} {
		if got := SharesDownload(tt.a, tt.b, nil); got != tt.want {
			t.Errorf("%s: shares %v, want %v", name, got, tt.want)
		}
	}
}
