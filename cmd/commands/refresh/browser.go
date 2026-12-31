// cmd/commands/refresh/browser.go

package refresh

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/internal/dataset/progress"
	"github.com/papa0four/orkowatch/internal/dataset/store"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/tui"
)

// Help is what the help of owatch osinfo, owatch software, owatch audit, and
// owatch all says of r in the results browser, so the four say it alike.
const Help = `In the results browser, r refreshes every dataset this version of owatch knows
that applies to the host, those of the packages inside its snaps among them,
after naming each with its size and asking, and matches the system and the
packages again; under owatch audit and owatch all it also recounts the audit's
counts of known-exploited vulnerabilities. It is offered where the system or
the packages were matched against a dataset, or the packages inside the host's
snaps were. Elevated, it fetches nothing and prints what to run instead.`

// Browser is the r of the results browser of a report whose system or
// packages were matched against a dataset, or whose packages inside snaps
// were: it refreshes the host's datasets through owatch data refresh's own
// plan and fetch, into the store Open gives, then matches the report again by
// Rematch through the data NewRun gives, since a run's data reads each
// dataset once. Run is the data of the run that built the report, which says
// what an elevated run is to do instead; Host identifies the host; and Check,
// when set, refuses a report that cannot be matched here. OnHost gives the
// planner, the store, and the new run every command refreshes through; each
// command sets Run, Host, and Rematch, and a saved report's refresh sets Check.
type Browser struct {
	Planner Planner
	Open    func(context.Context) (store.Store, error)
	NewRun  func() *held.Run
	Run     *held.Run
	Host    func(context.Context) (*osfingerprint.OSInfo, error)
	Check   func(host *osfingerprint.OSInfo) error
	Rematch func(ctx context.Context, data *held.Run, host *osfingerprint.OSInfo) (tui.Report, error)

	plan Plan
}

// Plan is each dataset that applies to the host, with its download, once the
// report is found to be one that can be matched here. An elevated run fetches
// nothing: it leaves the browser with what a run that does not hold its
// datasets is told to run, and then this command again.
func (r *Browser) Plan(ctx context.Context) ([]string, error) {
	host, err := r.Host(ctx)
	if err != nil {
		return nil, fmt.Errorf("the host could not be identified: %w", err)
	}
	if r.Check != nil {
		if err := r.Check(host); err != nil {
			return nil, err
		}
	}
	plan, err := r.Planner.Plan(ctx, host, r.Open)
	switch {
	case errors.Is(err, ErrElevated):
		return nil, tui.Leave{Text: r.Run.ToFetch(ctx, host) + " Then run this command again."}
	case err != nil:
		return nil, err
	case plan.Len() == 0:
		return nil, errors.New("this version of owatch knows no dataset for this host")
	}
	r.plan = plan
	lines := make([]string, len(plan.datasets))
	for i, p := range plan.datasets {
		lines[i] = p.brief()
		if p.large() {
			lines[i] += ", " + p.why()
		}
	}
	return lines, nil
}

// Fetch fetches every dataset the plan named into the account's store,
// telling line each line of its progress as owatch data refresh words it,
// then matches the report again through a new run's data. A refresh that
// does not bring every dataset is an error with what happened to each, and
// nothing is matched again.
func (r *Browser) Fetch(ctx context.Context, line func(string)) (tui.Report, error) {
	report := progress.New(lineWriter(line), progress.Stdout(), r.Planner.Now)
	for _, p := range r.plan.datasets {
		p.expect(report)
	}
	report.Start()
	outcomes, err := r.plan.Fetch(ctx, r.Planner.Now(), report)
	err = errors.Join(err, report.Stop())
	switch {
	case errors.Is(err, store.ErrUnreachable):
		return tui.Report{}, NoNetwork(err, r.plan.host)
	case err != nil:
		return tui.Report{}, err
	}
	var said strings.Builder
	if failed, err := PrintOutcomes(&said, outcomes); err != nil {
		return tui.Report{}, err
	} else if failed > 0 {
		return tui.Report{}, fmt.Errorf("%d of %s not refreshed: %s", failed, render.Count(len(outcomes), "dataset", "datasets"),
			strings.Join(strings.Split(strings.TrimSpace(said.String()), "\n"), "; "))
	}
	matched, err := r.Rematch(ctx, r.NewRun(), r.plan.host)
	if err != nil {
		return tui.Report{}, err
	}
	matched.Refresh = r
	return matched, nil
}

// lineWriter gives line the last line of what the progress writes, as a
// terminal would show it: the line under way rewritten in place, or the line
// a step ended on, without color.
type lineWriter func(string)

func (w lineWriter) Write(b []byte) (int, error) {
	text := ansi.Strip(string(b))
	parts := strings.FieldsFunc(text, func(r rune) bool { return r == '\r' || r == '\n' })
	if len(parts) > 0 {
		w(parts[len(parts)-1])
	}
	return len(b), nil
}
