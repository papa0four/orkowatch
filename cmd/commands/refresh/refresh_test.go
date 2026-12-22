// cmd/commands/refresh/refresh_test.go

package refresh

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/cmd/commands/refresh/refreshtest"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/datasettest"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

// planNow is when the tests plan and fetch.
var planNow = time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)

// planner is a planner with the store its plans fetch into.
type planner struct {
	Planner
	open func(context.Context) (store.Store, error)
}

// planning is a planner over a store in a temporary directory that knows one
// dataset for every host and one for Debian, fetched from origins.
func planning(t *testing.T) (*planner, store.Store, *refreshtest.Served) {
	t.Helper()
	s := store.At(filepath.Join(t.TempDir(), "store"))
	origins := refreshtest.New()
	return &planner{
		Planner: Planner{
			Known:    refreshtest.Known(),
			Now:      func() time.Time { return planNow },
			Elevated: func() bool { return false },
			Fetcher:  func() (Fetcher, error) { return origins, nil },
		},
		open: func(context.Context) (store.Store, error) { return s, nil },
	}, s, origins
}

// A dataset whose size is not stated is planned at the most its place may
// serve, which a place may state below the dataset's limit.
func TestPlanRefreshTakesThePlacesLimit(t *testing.T) {
	d, _, origins := planning(t)
	delete(origins.Sizes, "wanted")
	origins.Limits = map[string]int64{"wanted": 512}
	plan, err := d.Plan(context.Background(), &osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu"}, d.open)
	if err != nil || len(plan.datasets) != 1 {
		t.Fatalf("plan %+v, %v", plan, err)
	}
	if p := plan.datasets[0]; p.stated || p.size != 512 || p.String() != "wanted: up to 512 B from https://data.example/wanted, allowed 10m0s" {
		t.Errorf("planned as %+v, %q", p, p.String())
	}
}

// A plan holds each dataset that applies to the host with its download as its
// origin states it, or the most a fetch may read when it states none, and
// whether it is large; it tells Sizing once, before the first dataset is
// located, and not at all when nothing applies or the process is elevated; it
// fetches nothing, builds no fetcher when nothing applies, and refuses an
// elevated process before building one.
func TestPlanRefresh(t *testing.T) {
	debian := &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12"}
	d, _, origins := planning(t)
	origins.Sizes["debian-data"] = LargeDownload + 1
	var sized []int
	d.Sizing = func() { sized = append(sized, len(origins.Located)) }
	plan, err := d.Plan(context.Background(), debian, d.open)
	if err != nil || len(plan.datasets) != 2 || plan.host != debian {
		t.Fatalf("plan %+v, %v", plan, err)
	}
	if !slices.Equal(sized, []int{0}) {
		t.Errorf("Sizing was told with these many located: %v, want once before any", sized)
	}
	wanted, debianData := plan.datasets[0], plan.datasets[1]
	if wanted.dataset.ID() != "wanted" || wanted.size != int64(len(datasettest.Content)) || !wanted.stated || wanted.allowed != 10*time.Minute || wanted.large() {
		t.Errorf("wanted planned as %+v", wanted)
	}
	if debianData.dataset.ID() != "debian-data" || !debianData.large() {
		t.Errorf("debian-data planned as %+v", debianData)
	}
	if got, want := wanted.String(), "wanted: 39 B from https://data.example/wanted, allowed 10m0s"; got != want {
		t.Errorf("the line is %q, want %q", got, want)
	}
	if got, want := wanted.brief(), "wanted: 39 B, allowed 10m0s"; got != want {
		t.Errorf("the brief line is %q, want %q", got, want)
	}

	delete(origins.Sizes, "wanted")
	d.Sizing = nil
	plan, err = d.Plan(context.Background(), &osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu"}, d.open)
	if err != nil || len(plan.datasets) != 1 || plan.datasets[0].stated || plan.datasets[0].size != dataset.FetchLimit(plan.datasets[0].dataset) ||
		!strings.HasPrefix(plan.datasets[0].String(), "wanted: up to ") {
		t.Errorf("with no size stated, on a host only wanted applies to: %+v, %v", plan, err)
	}

	built := false
	d.Fetcher = func() (Fetcher, error) { built = true; return origins, nil }
	opened := false
	open := func(ctx context.Context) (store.Store, error) {
		opened = true
		return d.open(ctx)
	}
	sized = nil
	d.Sizing = func() { sized = append(sized, len(origins.Located)) }
	d.Known = nil
	if plan, err := d.Plan(context.Background(), debian, open); err != nil || len(plan.datasets) != 0 || built || opened || sized != nil {
		t.Errorf("with nothing known: %+v, %v, a fetcher built %v, the store opened %v, Sizing told %v", plan, err, built, opened, sized)
	}
	d.Known = []dataset.Dataset{datasettest.Dataset{Name: "wanted", Applies: true}}
	d.Elevated = func() bool { return true }
	if _, err := d.Plan(context.Background(), debian, open); !errors.Is(err, ErrElevated) || built || opened || sized != nil {
		t.Errorf("elevated: %v, a fetcher built %v, the store opened %v, Sizing told %v", err, built, opened, sized)
	}
	if len(origins.Fetched) != 0 {
		t.Errorf("planning fetched %q", origins.Fetched)
	}
}

// steps records the steps a store reports, as id and step.
type steps []string

func (s *steps) Began(id string, step store.Step, _ int) { *s = append(*s, id+" "+string(step)) }
func (*steps) Received(string, int64)                    {}
func (*steps) Ended(string, store.Step, error)           {}

// A plan fetches what was chosen of it and no other, telling the progress it
// is given each step, and a fetch that can make no connection ends the
// refresh as unreachable.
func TestRefreshPlanFetch(t *testing.T) {
	debian := &osfingerprint.OSInfo{OS: "linux", Platform: "debian", PlatformVersion: "12"}
	d, s, origins := planning(t)
	plan, err := d.Plan(context.Background(), debian, d.open)
	if err != nil || len(plan.datasets) != 2 {
		t.Fatalf("plan %+v, %v", plan, err)
	}
	var told steps
	outcomes, err := plan.fetch(context.Background(), plan.datasets[:1], planNow, &told)
	if err != nil || len(outcomes) != 1 || outcomes[0].ID != "wanted" || outcomes[0].Result != store.Installed {
		t.Errorf("outcomes %+v, %v", outcomes, err)
	}
	if !refreshtest.FetchedOnly(origins.Fetched, "wanted") || !refreshtest.Holds(s.Root(), "wanted") || refreshtest.Holds(s.Root(), "debian-data") {
		t.Errorf("fetched %q", origins.Fetched)
	}
	if !slices.Contains(told, "wanted download") || !slices.Contains(told, "wanted check") || !slices.Contains(told, "wanted install") {
		t.Errorf("the progress was told %q", told)
	}

	origins.Fails["debian-data"] = refreshtest.Unreachable{}
	if _, err := plan.fetch(context.Background(), plan.datasets[1:], planNow, &told); !errors.Is(err, store.ErrUnreachable) {
		t.Errorf("with no network the fetch ended with %v", err)
	}
}

// The further requests a download may take for pages at a second address are
// stated after the requests it takes, and counted with them toward the limit:
// 90 and 10 more are not asked about, where 90 and 11 more are.
func TestDataRefreshStatesFurtherRequests(t *testing.T) {
	d, _, origins := planning(t)
	origins.Pages = map[string]int{"wanted": 90}
	origins.Further = map[string]int{"wanted": 10}
	plan, err := d.Plan(context.Background(), &osfingerprint.OSInfo{}, d.open)
	if err != nil || len(plan.datasets) != 1 || plan.datasets[0].large() || plan.datasets[0].described() != "90 requests and up to 10 more for pages not at their first address, 39 B" {
		t.Fatalf("at the limit planned %+v as %q, %v", plan, plan.datasets[0].described(), err)
	}
	origins.Further["wanted"] = 11
	plan, err = d.Plan(context.Background(), &osfingerprint.OSInfo{}, d.open)
	if err != nil || !plan.datasets[0].large() || plan.datasets[0].why() != "more than 100 requests" {
		t.Fatalf("past the limit planned %+v, %v", plan, err)
	}
}

// The further requests a download may take for pages named by what is
// fetched are stated after the requests it takes, and after those for pages
// at a second address, and counted with both toward the limit: 80, 10 more,
// and 10 more are not asked about, where 80, 10, and 11 more are.
func TestDataRefreshStatesRequestsNamedByWhatIsFetched(t *testing.T) {
	d, _, origins := planning(t)
	origins.Pages = map[string]int{"wanted": 80}
	origins.Then = map[string]int{"wanted": 20}
	plan, err := d.Plan(context.Background(), &osfingerprint.OSInfo{}, d.open)
	if err != nil || len(plan.datasets) != 1 || plan.datasets[0].large() || plan.datasets[0].described() != "80 requests and up to 20 more for pages named by what is fetched, 39 B" {
		t.Fatalf("at the limit planned %+v as %q, %v", plan, plan.datasets[0].described(), err)
	}
	origins.Further = map[string]int{"wanted": 10}
	origins.Then["wanted"] = 10
	plan, err = d.Plan(context.Background(), &osfingerprint.OSInfo{}, d.open)
	if want := "80 requests and up to 10 more for pages not at their first address and up to 10 more for pages named by what is fetched, 39 B"; err != nil || plan.datasets[0].large() || plan.datasets[0].described() != want {
		t.Fatalf("with both planned %+v as %q, %v", plan, plan.datasets[0].described(), err)
	}
	origins.Then["wanted"] = 11
	plan, err = d.Plan(context.Background(), &osfingerprint.OSInfo{}, d.open)
	if err != nil || !plan.datasets[0].large() || plan.datasets[0].why() != "more than 100 requests" {
		t.Fatalf("past the limit planned %+v, %v", plan, err)
	}
}

// A dataset that could not be located is taken as no size stated: the most
// the dataset may hold, named as up to that from its origin's own address.
// It is located again when it is fetched, and fetched from where it is then
// found.
// TestPlanIsOverTheCopyHeld shows a dataset is located with the copy the
// plan's store holds, and with none where the store holds none.
func TestPlanIsOverTheCopyHeld(t *testing.T) {
	d, _, origins := planning(t)
	for i := range 2 {
		plan, err := d.Plan(context.Background(), &osfingerprint.OSInfo{}, d.open)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := plan.fetch(context.Background(), plan.datasets, planNow.Add(time.Duration(i)*time.Minute), &steps{}); err != nil {
			t.Fatal(err)
		}
	}
	if want := []bool{false, true}; !slices.Equal(origins.Over, want) {
		t.Errorf("the datasets were located over a copy held: %v, want %v", origins.Over, want)
	}
}

func TestPlanRefreshWithALocateThatFails(t *testing.T) {
	d, _, origins := planning(t)
	origins.LocateErrs = map[string]error{"wanted": errors.New("HEAD answered 500")}
	plan, err := d.Plan(context.Background(), &osfingerprint.OSInfo{}, d.open)
	if err != nil || len(plan.datasets) != 1 {
		t.Fatalf("plan %+v, %v", plan, err)
	}
	p := plan.datasets[0]
	if p.stated || p.size != dataset.FetchLimit(p.dataset) || p.String() != fmt.Sprintf("wanted: up to %s from https://data.example/wanted, allowed 10m0s", dataset.Size(p.size)) {
		t.Errorf("with locating failing, planned %+v as %q", p, p.String())
	}

	delete(origins.LocateErrs, "wanted")
	origins.Addresses = map[string]string{"wanted": "https://mirror.example/wanted"}
	if _, err := plan.fetch(context.Background(), plan.datasets, planNow, &steps{}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(origins.Located, []string{"wanted", "wanted"}) || !refreshtest.FetchedOnly(origins.From, "https://mirror.example/wanted") {
		t.Errorf("located %q and fetched from %q", origins.Located, origins.From)
	}
}

// A dataset that could not be located is planned at the most its origin's
// own place may serve, when the origin states less than the dataset's limit.
func TestPlanRefreshOfAnUnlocatedDatasetTakesItsOwnPlacesLimit(t *testing.T) {
	d, _, origins := planning(t)
	from := refreshtest.At("wanted")
	from.MaxBytes = 512
	d.Known = []dataset.Dataset{datasettest.Dataset{Name: "wanted", Applies: true, From: from}}
	origins.LocateErrs = map[string]error{"wanted": errors.New("HEAD answered 500")}
	plan, err := d.Plan(context.Background(), &osfingerprint.OSInfo{}, d.open)
	if err != nil || len(plan.datasets) != 1 {
		t.Fatalf("plan %+v, %v", plan, err)
	}
	if p := plan.datasets[0]; p.stated || p.size != 512 || p.String() != "wanted: up to 512 B from https://data.example/wanted, allowed 10m0s" {
		t.Errorf("planned %+v as %q", p, p.String())
	}
}

// A dataset found somewhere other than its origin's own address is named by
// where it was found, fetched from there without being located again, and
// held with where it was found and that place's standing.
func TestPlanRefreshNamesWhereItWasFound(t *testing.T) {
	d, s, origins := planning(t)
	origins.Addresses = map[string]string{"wanted": "https://mirror.example/repodata/0123-wanted.zst"}
	origins.Standings = map[string]string{"wanted": "the release is archived"}
	origins.Attributions = map[string]string{"wanted": "The mirror's own publication"}
	plan, err := d.Plan(context.Background(), &osfingerprint.OSInfo{}, d.open)
	if err != nil || len(plan.datasets) != 1 {
		t.Fatalf("plan %+v, %v", plan, err)
	}
	if got, want := plan.datasets[0].String(), "wanted: 39 B from https://mirror.example/repodata/0123-wanted.zst, allowed 10m0s"; got != want {
		t.Errorf("the line is %q, want %q", got, want)
	}
	if _, err := plan.fetch(context.Background(), plan.datasets, planNow, &steps{}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(origins.Located, []string{"wanted"}) || !refreshtest.FetchedOnly(origins.From, "https://mirror.example/repodata/0123-wanted.zst") {
		t.Errorf("located %q and fetched from %q", origins.Located, origins.From)
	}
	view, err := s.Status(d.Known, &osfingerprint.OSInfo{}, planNow)
	if err != nil || len(view.Datasets) != 1 || view.Datasets[0].Source != "https://mirror.example/repodata/0123-wanted.zst" || view.Datasets[0].Standing != "the release is archived" ||
		view.Datasets[0].Attribution != "The mirror's own publication" {
		t.Errorf("the store holds %+v, %v, want the source where it was found and its attribution", view, err)
	}
}

// A fetcher that cannot be built ends the plan with its error and plans
// nothing.
func TestPlanRefreshWithNoFetcher(t *testing.T) {
	d, _, _ := planning(t)
	broken := errors.New("no trusted roots")
	d.Fetcher = func() (Fetcher, error) { return nil, broken }
	if plan, err := d.Plan(context.Background(), &osfingerprint.OSInfo{}, d.open); !errors.Is(err, broken) || len(plan.datasets) != 0 || plan.f != nil {
		t.Errorf("with no fetcher: %+v, %v", plan, err)
	}
}

// A plan of which nothing is chosen fetches nothing, as when every large
// dataset is declined.
func TestRefreshPlanFetchesNothingChosen(t *testing.T) {
	d, s, origins := planning(t)
	plan, err := d.Plan(context.Background(), &osfingerprint.OSInfo{}, d.open)
	if err != nil {
		t.Fatal(err)
	}
	var told steps
	outcomes, err := plan.fetch(context.Background(), nil, planNow, &told)
	if err != nil || len(outcomes) != 0 || len(origins.Fetched) != 0 || len(told) != 0 || refreshtest.Holds(s.Root(), "wanted") {
		t.Errorf("outcomes %+v, %v, fetched %q, told %q", outcomes, err, origins.Fetched, told)
	}
}

// A dataset the plan could not locate is located again as it is fetched,
// over the copy held as its fetch begins.
func TestDataRefreshLocatesAgainOverTheCopyHeld(t *testing.T) {
	d, _, origins := planning(t)
	held, err := d.Plan(context.Background(), &osfingerprint.OSInfo{}, d.open)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := held.Fetch(context.Background(), planNow, &steps{}); err != nil {
		t.Fatal(err)
	}
	origins.LocateErrs = map[string]error{"wanted": errors.New("the origin did not answer")}
	plan, err := d.Plan(context.Background(), &osfingerprint.OSInfo{}, d.open)
	if err != nil || plan.datasets[0].missed == nil {
		t.Fatalf("planned %+v, %v", plan, err)
	}
	origins.LocateErrs, origins.Over = nil, nil
	if _, err := plan.fetch(context.Background(), plan.datasets, planNow.Add(time.Minute), &steps{}); err != nil {
		t.Fatal(err)
	}
	if want := []bool{true}; !slices.Equal(origins.Over, want) {
		t.Errorf("located again over a copy held: %v, want %v", origins.Over, want)
	}
}

// A download of exactly 100 requests is not asked about, where one of a
// request more is, named by its requests.
func TestPlanAtTheRequestLimit(t *testing.T) {
	d, _, origins := planning(t)
	origins.Pages = map[string]int{"wanted": ManyRequests}
	plan, err := d.Plan(context.Background(), &osfingerprint.OSInfo{}, d.open)
	if err != nil || len(plan.datasets) != 1 || plan.datasets[0].large() || plan.datasets[0].described() != "100 requests, 39 B" {
		t.Fatalf("at the limit planned %+v as %q, %v", plan, plan.datasets[0].described(), err)
	}
	origins.Pages["wanted"] = ManyRequests + 1
	plan, err = d.Plan(context.Background(), &osfingerprint.OSInfo{}, d.open)
	if err != nil || !plan.datasets[0].large() || plan.datasets[0].why() != "more than 100 requests" {
		t.Fatalf("past the limit planned %+v, %v", plan, err)
	}
}

// A download of exactly 100 MiB is planned as not large.
func TestPlanAtTheLargeLimit(t *testing.T) {
	d, _, origins := planning(t)
	origins.Sizes["wanted"] = LargeDownload
	plan, err := d.Plan(context.Background(), &osfingerprint.OSInfo{}, d.open)
	if err != nil || len(plan.datasets) != 1 || plan.datasets[0].large() {
		t.Fatalf("at the limit planned %+v, %v", plan, err)
	}
}

// A dataset whose pages were read as it was located is planned as what a
// refresh will fetch: the pages those named, by their number and size, and
// that nothing is fetched where they named none, which is not asked about.
// The results browser's line says the same.
func TestPlanStatesWhatItWillFetch(t *testing.T) {
	d, _, origins := planning(t)
	origins.Ahead = map[string]bool{"wanted": true}
	origins.Sizes["wanted"] = 0
	plan, err := d.Plan(context.Background(), &osfingerprint.OSInfo{}, d.open)
	if err != nil || len(plan.datasets) != 1 || plan.datasets[0].large() || plan.datasets[0].brief() != "wanted: nothing to fetch, the copy held is current" {
		t.Fatalf("with nothing to fetch planned %+v, %v", plan, err)
	}
	origins.Sizes["wanted"] = 5 << 20
	for pages, want := range map[int]string{
		1: "wanted: 5.0 MiB from https://data.example/wanted?page=0, allowed 10m0s",
		3: "wanted: 3 requests, 5.0 MiB from https://data.example/wanted, allowed 10m0s",
	} {
		origins.Pages = map[string]int{"wanted": pages}
		plan, err := d.Plan(context.Background(), &osfingerprint.OSInfo{}, d.open)
		if err != nil || plan.datasets[0].large() || plan.datasets[0].String() != want {
			t.Errorf("with %d pages left planned %q, %v; want %q", pages, plan.datasets[0], err, want)
		}
	}
	delete(origins.Sizes, "wanted")
	origins.Pages = map[string]int{"wanted": 3}
	plan, err = d.Plan(context.Background(), &osfingerprint.OSInfo{}, d.open)
	if err != nil || plan.datasets[0].large() || plan.datasets[0].described() != "3 requests, up to 1.0 KiB" {
		t.Errorf("with no size stated planned %q, %v", plan.datasets[0], err)
	}
}
