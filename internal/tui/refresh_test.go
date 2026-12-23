// internal/tui/refresh_test.go

package tui

import (
	"context"
	"errors"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// planned is what the fake refresh says it would fetch.
var planned = []string{"epss: 2.7 MiB from https://data.example/epss, allowed 10m0s"}

// fakeRefresher plans planned, or fails with planErr, and fetches by calling
// fetch, counting how often it was asked to do each.
type fakeRefresher struct {
	planErr error
	fetch   func(ctx context.Context, line func(string)) (Report, error)
	plans   int
	fetches int
}

func (f *fakeRefresher) Plan(context.Context) ([]string, error) {
	f.plans++
	if f.planErr != nil {
		return nil, f.planErr
	}
	return planned, nil
}

func (f *fakeRefresher) Fetch(ctx context.Context, line func(string)) (Report, error) {
	f.fetches++
	return f.fetch(ctx, line)
}

// refreshable is a browser over a report with refresh, sized to show it.
func refreshable(refresh Refresher) browser {
	report := sidebarReport(2)
	report.Refresh = refresh
	return sized(newBrowser(report), 120, 30)
}

// pressing presses key and returns the browser with the command it gave.
func pressing(b browser, key string) (browser, tea.Cmd) {
	m, cmd := b.Update(tea.KeyPressMsg{Code: rune(key[0]), Text: key})
	return m.(browser), cmd
}

// settle runs cmd and feeds what it gives back into the browser until no
// command is left, returning the browser and whether it quit.
func settle(t *testing.T, b browser, cmd tea.Cmd) (browser, bool) {
	t.Helper()
	for cmd != nil {
		msg := cmd()
		if _, ok := msg.(tea.QuitMsg); ok {
			return b, true
		}
		var m tea.Model
		m, cmd = b.Update(msg)
		b = m.(browser)
	}
	return b, false
}

// A report with no refresh offers no r: the key does nothing and no hint
// names it.
func TestNoRefreshWithoutARefresher(t *testing.T) {
	b := sized(newBrowser(sidebarReport(2)), 120, 30)
	b, cmd := pressing(b, "r")
	if cmd != nil || b.refreshing.phase != refreshIdle || strings.Contains(plain(b.render()), "refresh") {
		t.Errorf("r with no refresher: phase %v, command %v", b.refreshing.phase, cmd != nil)
	}
}

// r says it is sizing the datasets, then names what would be fetched and
// asks; anything but y fetches nothing.
func TestRefreshAsksFirst(t *testing.T) {
	refresh := &fakeRefresher{fetch: func(context.Context, func(string)) (Report, error) { return Report{}, nil }}
	b := refreshable(refresh)
	if !strings.Contains(plain(b.helpView()), "(r) refresh") {
		t.Errorf("the hints do not name r: %q", plain(b.helpView()))
	}
	b, cmd := pressing(b, "r")
	if screen := plain(b.render()); b.refreshing.phase != refreshSizing || !strings.Contains(screen, "Sizing the datasets; esc cancels") {
		t.Errorf("while sizing: phase %v, screen\n%s", b.refreshing.phase, screen)
	}
	b, _ = settle(t, b, cmd)
	screen := plain(b.render())
	if b.refreshing.phase != refreshAsking || !strings.Contains(screen, planned[0]) || !strings.Contains(screen, "Fetch these and match again? [y/N]") {
		t.Fatalf("after r: phase %v, screen\n%s", b.refreshing.phase, screen)
	}
	b, cmd = pressing(b, "n")
	if cmd != nil || b.refreshing.phase != refreshIdle || refresh.fetches != 0 {
		t.Errorf("answered no: phase %v, fetched %d times", b.refreshing.phase, refresh.fetches)
	}
}

// Yes fetches with the progress shown, then replaces the report, staying on
// the tab that was showing.
func TestRefreshReplacesTheReport(t *testing.T) {
	var shown string
	refresh := &fakeRefresher{}
	b := refreshable(refresh)
	refresh.fetch = func(_ context.Context, line func(string)) (Report, error) {
		line("epss: downloading 1.0 MiB of 2.7 MiB, 1s")
		report := sidebarReport(3)
		report.Title = "owatch software"
		report.Refresh = refresh
		return report, nil
	}
	b = press(b, "s")
	b, cmd := pressing(b, "r")
	b, _ = settle(t, b, cmd)
	b, cmd = pressing(b, "y")
	if b.refreshing.phase != refreshFetching {
		t.Fatalf("after yes the phase is %v", b.refreshing.phase)
	}
	// The first message is the progress line, drawn under the faded results.
	m, cmd := b.Update(cmd())
	b = m.(browser)
	shown = plain(b.render())
	if !strings.Contains(shown, "epss: downloading 1.0 MiB of 2.7 MiB, 1s") {
		t.Errorf("the progress line is not shown:\n%s", shown)
	}
	b, _ = settle(t, b, cmd)
	if b.report.Title != "owatch software" || len(b.report.Tabs[0].Records) != 3 || b.refreshing.phase != refreshIdle || b.tabs[b.active].id != TabSoftware {
		t.Errorf("after the fetch: title %q, %d rules, phase %v, tab %s", b.report.Title, len(b.report.Tabs[0].Records), b.refreshing.phase, b.tabs[b.active].id)
	}
	if b.width != 120 || b.height != 30 || b.report.Refresh == nil {
		t.Errorf("the replaced browser is %dx%d, refresh %v", b.width, b.height, b.report.Refresh != nil)
	}
}

// A fetch that fails keeps the results, shows the reason in their place with
// the footer saying a key returns to them, and the next key does.
func TestRefreshFailureKeepsTheResults(t *testing.T) {
	refresh := &fakeRefresher{fetch: func(context.Context, func(string)) (Report, error) {
		return Report{}, errors.New("1 of 3 datasets not refreshed")
	}}
	b := refreshable(refresh)
	b, cmd := pressing(b, "r")
	b, _ = settle(t, b, cmd)
	b, cmd = pressing(b, "y")
	b, _ = settle(t, b, cmd)
	screen := plain(b.render())
	if b.report.Title != "owatch all" || len(b.report.Tabs[0].Records) != 2 || !strings.Contains(screen, "The refresh failed:") ||
		!strings.Contains(screen, "1 of 3 datasets not refreshed") ||
		!strings.Contains(screen, "Refresh failed; any key returns to the results") {
		t.Errorf("after a failure: title %q, screen\n%s", b.report.Title, screen)
	}
	if b = press(b, "j"); strings.Contains(plain(b.render()), "refresh failed") || strings.Contains(plain(b.render()), "Refresh failed") {
		t.Errorf("the reason stayed after the next key:\n%s", plain(b.render()))
	}
}

// The key that leaves the screen of a failed refresh does nothing else, since
// what it would act on is not on screen: q does not quit, enter follows no
// reference, and a tab's letter opens no tab.
func TestRefreshFailureTakesTheKeyThatLeavesIt(t *testing.T) {
	for _, key := range []string{"q", "enter", "o", "t", "r", "esc", "/"} {
		b := pressAll(sized(newBrowser(fittingReport()), footerWidth, 30), "enter")
		before := state(b)
		b.refreshing.failed = "no connection could be made"
		if next, cmd := pressNamed(b, key); cmd != nil || state(next) != before {
			t.Errorf("%s on the screen of a failed refresh did more than return to the results", key)
		}
	}
}

// A reason longer than the window is wrapped to it in full, its last words
// included, and no line is wider than the window.
func TestRefreshFailureFitsTheWindow(t *testing.T) {
	reason := "This report was matched against osv-ubuntu Ubuntu:22.04; this host's packages are matched against osv-ubuntu Ubuntu:26.04, " +
		"so the report can be matched again only on a host of Ubuntu:22.04: open it there with owatch browse"
	refresh := &fakeRefresher{planErr: errors.New(reason)}
	report := sidebarReport(2)
	report.Refresh = refresh
	b := sized(newBrowser(report), 80, 30)
	b, cmd := pressing(b, "r")
	b, _ = settle(t, b, cmd)
	screen := b.render()
	for i, line := range strings.Split(screen, "\n") {
		if w := lipgloss.Width(line); w > 80 {
			t.Errorf("line %d is %d columns wide: %q", i, w, plain(line))
		}
	}
	if joined := strings.Join(strings.Fields(plain(screen)), " "); !strings.Contains(joined, reason) {
		t.Errorf("the reason is not on screen in full:\n%s", plain(screen))
	}
}

// esc during the fetch cancels it and waits for it, keeping the results:
// until the fetch has returned the footer says it is being canceled and r
// starts nothing, and once it has the footer says it was canceled, and what
// it gave, even a report it finished as it was canceled, is not taken.
func TestRefreshCanceled(t *testing.T) {
	started := make(chan struct{})
	refresh := &fakeRefresher{fetch: func(ctx context.Context, _ func(string)) (Report, error) {
		close(started)
		<-ctx.Done()
		return Report{Title: "late"}, nil
	}}
	b := refreshable(refresh)
	b, cmd := pressing(b, "r")
	b, _ = settle(t, b, cmd)
	b, cmd = pressing(b, "y")
	<-started
	b = pressCode(b, tea.KeyEscape)
	if b.refreshing.phase != refreshStopping || !strings.Contains(plain(b.render()), "Canceling the refresh") {
		t.Errorf("after esc: phase %v, screen\n%s", b.refreshing.phase, plain(b.render()))
	}
	b, again := pressing(b, "r")
	if again != nil || refresh.plans != 1 || b.refreshing.phase != refreshStopping {
		t.Errorf("r while canceling: command %v, %d plans, phase %v", again != nil, refresh.plans, b.refreshing.phase)
	}
	b, quit := settle(t, b, cmd)
	if quit || b.refreshing.phase != refreshIdle || b.report.Title != "owatch all" || !strings.Contains(plain(b.render()), "Refresh canceled") {
		t.Errorf("once the fetch returned: quit %v, phase %v, title %q, screen\n%s", quit, b.refreshing.phase, b.report.Title, plain(b.render()))
	}
}

// q during the fetch cancels it and quits only once it has returned, so the
// browser never closes on a fetch still under way.
func TestRefreshQuitWaitsForTheFetch(t *testing.T) {
	started, returned := make(chan struct{}), false
	refresh := &fakeRefresher{fetch: func(ctx context.Context, _ func(string)) (Report, error) {
		close(started)
		<-ctx.Done()
		returned = true
		return Report{}, ctx.Err()
	}}
	b := refreshable(refresh)
	b, cmd := pressing(b, "r")
	b, _ = settle(t, b, cmd)
	b, cmd = pressing(b, "y")
	<-started
	b, quitNow := pressing(b, "q")
	if quitNow != nil || b.refreshing.phase != refreshStopping || !strings.Contains(plain(b.render()), "Canceling the refresh to quit") {
		t.Fatalf("after q: command %v, phase %v, screen\n%s", quitNow != nil, b.refreshing.phase, plain(b.render()))
	}
	if _, quit := settle(t, b, cmd); !quit || !returned {
		t.Errorf("once the fetch returned: quit %v, returned %v", quit, returned)
	}
}

// A plan that cannot be made here closes the browser, leaving the text for
// the command to print.
func TestRefreshLeaves(t *testing.T) {
	refresh := &fakeRefresher{planErr: Leave{Text: "Run owatch data refresh as the account behind this run."}}
	b := refreshable(refresh)
	b, cmd := pressing(b, "r")
	b, quit := settle(t, b, cmd)
	if !quit || b.leave == nil || b.leave.Text != "Run owatch data refresh as the account behind this run." || refresh.fetches != 0 {
		t.Errorf("quit %v, leave %+v, fetched %d times", quit, b.leave, refresh.fetches)
	}
}

// The question fits the window: a plan line wider than it is cut at its edge,
// never wrapped onto a second line.
func TestRefreshQuestionFitsTheWindow(t *testing.T) {
	long := "osv-ubuntu: 806.9 MiB, allowed 53m48s, larger than 100.0 MiB" + strings.Repeat(" and more", 10)
	refresh := &longPlan{line: long}
	report := sidebarReport(2)
	report.Refresh = refresh
	b := sized(newBrowser(report), 80, 30)
	b, cmd := pressing(b, "r")
	b, _ = settle(t, b, cmd)
	screen := b.render()
	for i, line := range strings.Split(screen, "\n") {
		if w := lipgloss.Width(line); w > 80 {
			t.Errorf("line %d is %d columns wide: %q", i, w, plain(line))
		}
	}
	if !strings.Contains(plain(screen), "osv-ubuntu: 806.9 MiB, allowed 53m48s, larger than 100.0 MiB") || strings.Contains(plain(screen), "\nand more") {
		t.Errorf("the plan line was not cut at the edge:\n%s", plain(screen))
	}
}

// longPlan plans one line, and fetches nothing.
type longPlan struct{ line string }

func (l *longPlan) Plan(context.Context) ([]string, error) { return []string{l.line}, nil }
func (*longPlan) Fetch(context.Context, func(string)) (Report, error) {
	return Report{}, errors.New("not fetched")
}
