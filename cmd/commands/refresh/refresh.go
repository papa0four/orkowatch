// cmd/commands/refresh/refresh.go

// Package refresh plans and fetches the datasets a host needs: the steps
// owatch data refresh runs, and r in the results browser of every command
// whose report was matched against them. Each command gives it what it
// refreshes with and how its report is matched again, so one plan and one
// fetch serve them all. It is the one way owatch opens a network connection,
// and this is the only file that may import the package that connects.
package refresh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/dataset/fetch"
	"github.com/papa0four/orkowatch/internal/dataset/progress"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/elevation"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/render"
)

// LargeDownload is the size past which a dataset is asked about before it is
// fetched, so a first refresh over a metered or slow link is a choice, and
// ManyRequests the number of requests past which one is, so a refresh that
// takes minutes of a source's server is one too.
const (
	LargeDownload = 100 << 20
	ManyRequests  = 100
)

// Fetcher is what brings a dataset from its origin: where its data is for a
// host, given the copy held, and how large it is there, how long a download
// of that size is allowed, and the data from where it was found.
type Fetcher interface {
	Locate(ctx context.Context, d dataset.Dataset, host *osfingerprint.OSInfo, held dataset.Held) (fetch.Source, error)
	TimeLimit(size int64) time.Duration
	Fetch(ctx context.Context, d dataset.Dataset, src fetch.Source, scratch string, w dataset.Sink) error
}

// NewFetcher returns the fetcher that connects to the datasets' origins.
func NewFetcher() (Fetcher, error) {
	return fetch.New()
}

// ErrElevated is the refusal of an elevated refresh, with what to do
// instead.
var ErrElevated = errors.New("owatch data refresh does not run as root or from an elevated terminal: " +
	"run it as an ordinary account, and an elevated owatch data status then installs what it fetched; " +
	"or run it on another host with --to and bring the directory here for owatch data import")

// Planner is what a refresh is planned with, held apart so a test can give
// each its own: the datasets owatch knows, the time, whether the process is
// elevated, and what builds the fetcher. Sizing, when set, is told as the
// datasets begin to be sized, since sizing waits on their servers; the
// results browser says so from its own key, and leaves it unset.
type Planner struct {
	Known    []dataset.Dataset
	Now      func() time.Time
	Elevated func() bool
	Fetcher  func() (Fetcher, error)
	Sizing   func()
}

// OnHost is the browser's refresh for this host with nothing yet to match
// again: the planner, the account's store, and the run a report is matched
// again through. Every command that refreshes on this host takes these from
// here, so all refresh through one fetcher, one store, and one check of
// elevation.
func OnHost() Browser {
	return Browser{
		Planner: Planner{Known: held.Known(), Now: time.Now, Elevated: elevation.Elevated, Fetcher: NewFetcher},
		Open:    store.ForProcess,
		NewRun:  held.ForHost,
	}
}

// planned is a dataset a refresh would fetch and what its download is to be:
// where its data was found, given the copy held, or why it was not; the
// address the download is named by, the one it asks where that is one; its size, as its origin states it or,
// when the origin states none, the most a fetch may read; and the time the
// download is allowed.
// shares names the dataset planned before it whose download it reads, when
// the two are fetched as one file, which the store then fetches once.
type planned struct {
	dataset dataset.Dataset
	source  fetch.Source
	missed  error
	address string
	size    int64
	stated  bool
	allowed time.Duration
	shares  string
}

// large reports whether the download is asked about before it is fetched:
// it is larger than LargeDownload, or may take more than ManyRequests.
func (p planned) large() bool { return p.size > LargeDownload || p.manyRequests() }

// manyRequests reports whether the download may take more than ManyRequests,
// counting the further requests it may take.
func (p planned) manyRequests() bool {
	return p.source.Requests()+p.source.Further()+p.source.ThenMost > ManyRequests
}

// why is what makes the download one asked about, as a refresh names it.
func (p planned) why() string {
	if p.manyRequests() {
		return fmt.Sprintf("more than %d requests", ManyRequests)
	}
	return "larger than " + dataset.Size(LargeDownload)
}

// described is the download's size as a refresh names it: as stated, or as
// what it may be at most, after the number of requests it takes when it
// takes more than one, and the further requests it may take.
func (p planned) described() string {
	size := dataset.Size(p.size)
	if !p.stated {
		size = "up to " + size
	}
	n, further, then := p.source.Requests(), p.source.Further(), p.source.ThenMost
	if n == 1 && further == 0 && then == 0 {
		return size
	}
	requests := fmt.Sprintf("%d requests", n)
	if further > 0 {
		requests += fmt.Sprintf(" and up to %d more for pages not at their first address", further)
	}
	if then > 0 {
		requests += fmt.Sprintf(" and up to %d more for pages named by what is fetched", then)
	}
	return requests + ", " + size
}

// String is the line a refresh states the download in before it begins.
func (p planned) String() string { return p.line(" from " + p.address) }

// brief is the line without the address the data is fetched from, for the
// results browser, where a long address would not fit beside the size. The
// address is in owatch data refresh and owatch data status.
func (p planned) brief() string { return p.line("") }

// line is the download's line, with from where it says where the data is
// fetched from, or that nothing is fetched, where the source was located
// over the copy held and names nothing to ask for.
func (p planned) line(from string) string {
	if p.nothing() {
		return p.dataset.ID() + ": nothing to fetch, the copy held is current"
	}
	return fmt.Sprintf("%s: %s%s, allowed %s%s", p.dataset.ID(), p.described(), from, p.allowed, p.shared())
}

// nothing reports whether nothing is fetched for the dataset: its source was
// located over the copy held and names nothing to ask for.
func (p planned) nothing() bool { return p.source.Requests() == 0 }

// expect tells report how large the download is to be, or that there is
// none.
func (p planned) expect(report *progress.Report) {
	if p.nothing() {
		report.Nothing(p.dataset.ID())
		return
	}
	report.Expect(p.dataset.ID(), p.size, p.stated)
}

// shared is what a download's line says of the dataset whose download it
// reads, and nothing for a download of its own.
func (p planned) shared() string {
	if p.shares == "" {
		return ""
	}
	return "; the same file as " + p.shares + ", fetched once for both"
}

// Plan is what a refresh for a host would fetch into a store: each dataset
// that applies to the host with its download, and the fetcher that sized
// them, which alone fetches them.
type Plan struct {
	host     *osfingerprint.OSInfo
	dest     store.Store
	datasets []planned
	f        Fetcher
}

// Len is how many datasets the plan holds.
func (p Plan) Len() int { return len(p.datasets) }

// Plan is the refresh of the datasets that apply to host into the store open
// gives, each located over the copy that store holds and sized by its origin,
// telling Sizing first, and only, when there is a dataset to size.
// It writes and asks nothing, opens no connection but those that locate and
// size the data, and refuses an elevated process before opening the store or
// building a fetcher, so no caller can plan a refresh that runs elevated. A
// dataset that could not be located is still planned, by its origin's first
// address, and is located again when it is fetched.
func (r Planner) Plan(ctx context.Context, host *osfingerprint.OSInfo, open func(context.Context) (store.Store, error)) (Plan, error) {
	if r.Elevated() {
		return Plan{}, ErrElevated
	}
	plan := Plan{host: host}
	var wanted []dataset.Dataset
	for _, known := range r.Known {
		if known.AppliesTo(host) {
			wanted = append(wanted, known)
		}
	}
	if len(wanted) == 0 {
		return plan, nil
	}
	dest, err := open(ctx)
	if err != nil {
		return Plan{}, err
	}
	f, err := r.Fetcher()
	if err != nil {
		return Plan{}, err
	}
	plan.dest, plan.f = dest, f
	if r.Sizing != nil {
		r.Sizing()
	}
	for _, w := range wanted {
		src, err := f.Locate(ctx, w, host, dest.Held(w, r.Now()))
		p := planned{dataset: w, source: src, missed: err, address: src.From(), size: src.Size, stated: src.Stated && err == nil}
		if !p.stated {
			// The server did not say, so the most its file may hold is
			// what a fetch could read: what its place may serve.
			p.size = src.Limit
		}
		if err != nil {
			// It could not be located, so it is planned by its origin's
			// own place: that address, and the most it may serve.
			own := w.Origin(host).Places()[0]
			p.address, p.size = own.URL, own.Limit(w)
		}
		p.allowed = f.TimeLimit(p.size)
		if at := slices.IndexFunc(plan.datasets, func(earlier planned) bool { return store.SharesDownload(earlier.dataset, w, host) }); at >= 0 {
			p.shares = plan.datasets[at].dataset.ID()
		}
		plan.datasets = append(plan.datasets, p)
	}
	return plan, nil
}

// Fetch fetches every dataset of the plan into its store, telling progress
// each step, and returns what came of each.
func (p Plan) Fetch(ctx context.Context, now time.Time, progress store.Progress) ([]store.Outcome, error) {
	return p.fetch(ctx, p.datasets, now, progress)
}

// fetch fetches chosen, datasets of the plan, into its store, telling
// progress each step, and returns what came of each. Each is fetched from
// where the plan found it, through every attempt, so what is fetched is what
// was named; one the plan could not locate is located again first, over the
// copy held as its fetch begins. A refresh that can make no connection ends
// with store.ErrUnreachable.
func (p Plan) fetch(ctx context.Context, chosen []planned, now time.Time, progress store.Progress) ([]store.Outcome, error) {
	datasets := make([]dataset.Dataset, len(chosen))
	found := make(map[string]*planned, len(chosen))
	for i := range chosen {
		datasets[i] = chosen[i].dataset
		found[chosen[i].dataset.ID()] = &chosen[i]
	}
	from := func(ctx context.Context, d dataset.Dataset, before dataset.Held, scratch string, w dataset.Sink) (dataset.Place, error) {
		c := found[d.ID()]
		if c.missed != nil {
			src, err := p.f.Locate(ctx, d, p.host, before)
			if err != nil {
				return dataset.Place{}, err
			}
			c.source, c.missed = src, nil
		}
		return dataset.Place{URL: c.source.URL, Standing: c.source.Standing, License: c.source.License, Attribution: c.source.Attribution}, p.f.Fetch(ctx, d, c.source, scratch, w)
	}
	return p.dest.Reporting(progress).Refresh(ctx, from, datasets, p.host, now)
}

// Asking is who a refresh asks about a large download: whether a person is
// at the terminal, and where their answer is read.
type Asking struct {
	Interactive func() bool
	In          io.Reader
}

// Choose prints the download of each dataset of the plan, tells report how
// large each is to be, and returns the plan of those to fetch: every one that
// is not large, and each large one the operator agrees to, or all with yes.
// One that reads the download of a dataset already chosen downloads nothing
// more, so it is chosen with it and not asked about. It returns how many
// large ones were declined, or could not be asked about.
func (p Plan) Choose(out, prompt io.Writer, ask Asking, yes bool, report *progress.Report) (chosen Plan, declined int, err error) {
	chosen = Plan{host: p.host, dest: p.dest, f: p.f}
	ew := render.NewErrWriter(out)
	for _, w := range p.datasets {
		if !slices.ContainsFunc(chosen.datasets, func(c planned) bool { return c.dataset.ID() == w.shares }) {
			// The dataset whose download it would read is not fetched, so
			// it is fetched, and asked about, as its own.
			w.shares = ""
		}
		w.expect(report)
		ew.Printf("%s\n", w.String())

		switch {
		case !w.large() || yes || w.shares != "":
			chosen.datasets = append(chosen.datasets, w)
		case !ask.Interactive():
			ew.Printf("%s: not fetched: it is %s; pass --yes to fetch it\n", w.dataset.ID(), w.why())
			declined++
		default:
			ok, err := render.Confirm(ask.In, prompt, render.HostText(fmt.Sprintf("Fetch %s, %s?", w.dataset.ID(), w.described())))
			if err != nil {
				return Plan{}, 0, err
			}
			if ok {
				chosen.datasets = append(chosen.datasets, w)
			} else {
				ew.Printf("%s: not fetched\n", w.dataset.ID())
				declined++
			}
		}
	}
	return chosen, declined, ew.Err()
}

// NoNetwork is the end of a refresh that could make no connection, with the
// route for a host with no network.
func NoNetwork(cause error, host *osfingerprint.OSInfo) error {
	return fmt.Errorf("%w; nothing after it was fetched. %s", cause, held.Carried(host))
}

// PrintOutcomes writes one line per dataset an import or a refresh dealt
// with, and returns how many need the operator.
func PrintOutcomes(out io.Writer, outcomes []store.Outcome) (int, error) {
	ew := render.NewErrWriter(out)
	refused := 0
	for _, o := range outcomes {
		line := fmt.Sprintf("%s: %s", o.ID, o.Result)
		if o.Attempts > 1 || o.Result == store.Failed {
			line += " after " + render.Count(o.Attempts, "attempt", "attempts")
		}
		if o.Reason != "" {
			line += ": " + o.Reason
		}
		ew.Printf("%s\n", line)
		if o.NeedsAttention() {
			refused++
		}
	}
	return refused, ew.Err()
}
