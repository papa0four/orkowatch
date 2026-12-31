// cmd/commands/refresh/browser_test.go

package refresh

import (
	"context"
	"testing"

	"github.com/papa0four/orkowatch/cmd/commands/held"
	"github.com/papa0four/orkowatch/cmd/commands/refresh/refreshtest"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
	"github.com/papa0four/orkowatch/internal/tui"
)

// The browser's refresh matches again through the data of a new run, not the
// run that built the report, whose data has read its datasets already, and
// for the host the plan was made for; the report it gives offers the refresh
// again.
func TestBrowserMatchesAgainThroughANewRun(t *testing.T) {
	d, s, origins := planning(t)
	built, fresh := held.New(nil, nil, planNow), held.New(nil, nil, planNow)
	host := &osfingerprint.OSInfo{OS: "linux", Platform: "ubuntu"}
	var through *held.Run
	var judged *osfingerprint.OSInfo
	b := &Browser{
		Planner: d.Planner,
		Open:    d.open,
		NewRun:  func() *held.Run { return fresh },
		Run:     built,
		Host:    func(context.Context) (*osfingerprint.OSInfo, error) { return host, nil },
		Rematch: func(_ context.Context, data *held.Run, of *osfingerprint.OSInfo) (tui.Report, error) {
			through, judged = data, of
			return tui.Report{Title: "matched again"}, nil
		},
	}
	if lines, err := b.Plan(context.Background()); err != nil || len(lines) != 1 {
		t.Fatalf("plan %q, %v", lines, err)
	}
	report, err := b.Fetch(context.Background(), func(string) {})
	if err != nil || report.Title != "matched again" || report.Refresh != tui.Refresher(b) {
		t.Fatalf("fetch gave %+v, %v", report, err)
	}
	if through != fresh || judged != host || !refreshtest.FetchedOnly(origins.Fetched, "wanted") || !refreshtest.Holds(s.Root(), "wanted") {
		t.Errorf("matched again through the new run: %v, for the planned host: %v; fetched %q", through == fresh, judged == host, origins.Fetched)
	}
}
