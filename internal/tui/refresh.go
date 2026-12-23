// internal/tui/refresh.go

package tui

import (
	"context"
	"errors"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/papa0four/orkowatch/internal/render"
)

type (
	// Refresher fetches the datasets a report was matched against and
	// matches it again, for the browser's r. The command that built the
	// report supplies it; a report with none offers no r. The browser calls
	// Plan or Fetch only when no call of either is under way, and waits for
	// one it canceled to return, so a Refresher may keep the plan for its
	// Fetch.
	Refresher interface {
		// Plan is what a refresh would fetch, a line for each dataset. A
		// Leave is a refresh that cannot be made here: the browser closes
		// and its text is for the command to print.
		Plan(ctx context.Context) ([]string, error)

		// Fetch fetches what Plan named, telling line each line of its
		// progress, and returns the report matched again.
		Fetch(ctx context.Context, line func(string)) (Report, error)
	}

	// Leave is a refresh the browser cannot make, such as one asked of an
	// elevated run, which never fetches. Text says what to run instead.
	Leave struct {
		Text string
	}

	// refreshPhase is where a refresh asked for with r stands.
	refreshPhase uint8

	// refreshState is the browser's refresh: its phase, what the plan named,
	// the last line of progress, why the last one failed, which is shown in
	// place of the results until the next key, a notice for the footer, such
	// as that the last one was canceled, the cancel of the one under way, and
	// whether the browser quits once a canceled one has returned.
	refreshState struct {
		phase    refreshPhase
		plan     []string
		progress string
		failed   string
		notice   string
		cancel   context.CancelFunc
		quitting bool
	}

	// The messages of a refresh. Only one refresh runs at a time, and the
	// browser waits for its end, so each is of the one under way.
	plannedMsg struct {
		plan []string
		err  error
	}
	progressMsg struct {
		line   string
		events <-chan tea.Msg
	}
	fetchedMsg struct {
		report Report
		err    error
	}
)

const (
	refreshIdle refreshPhase = iota
	refreshSizing
	refreshAsking
	refreshFetching

	// refreshStopping is a refresh canceled and not yet returned: the
	// browser starts no other, and takes nothing it gives, until it has.
	refreshStopping
)

// refreshQuestion is what the browser asks once the plan is shown.
const refreshQuestion = "Fetch these and match again? [y/N]"

// SizingDatasets is the step a refresh is at while each dataset's server is
// asked its size, which the browser and owatch data refresh name alike.
const SizingDatasets = "Sizing the datasets"

// Error is what to run instead, which the command prints once the browser
// closes.
func (l Leave) Error() string { return l.Text }

// startRefresh plans a refresh in the background, so sizing the datasets over
// the network does not hold the screen.
func (b *browser) startRefresh() tea.Cmd {
	ctx := b.beginRefresh(refreshSizing)
	refresh := b.report.Refresh
	return func() tea.Msg {
		plan, err := refresh.Plan(ctx)
		return plannedMsg{plan: plan, err: err}
	}
}

// startFetch fetches what the plan named in the background, its progress
// arriving as messages until the report matched again does.
func (b *browser) startFetch() tea.Cmd {
	ctx := b.beginRefresh(refreshFetching)
	refresh := b.report.Refresh
	events := make(chan tea.Msg)
	send := func(msg tea.Msg) {
		select {
		case events <- msg:
		case <-ctx.Done():
		}
	}
	go func() {
		report, err := refresh.Fetch(ctx, func(line string) {
			send(progressMsg{line: line, events: events})
		})
		// A canceled fetch still says how it ended, which the browser
		// waits for.
		events <- fetchedMsg{report: report, err: err}
	}()
	return listen(events)
}

// listen is the next message of a fetch.
func listen(events <-chan tea.Msg) tea.Cmd {
	return func() tea.Msg { return <-events }
}

// beginRefresh starts the step phase of a refresh and returns the context
// it runs under.
func (b *browser) beginRefresh(phase refreshPhase) context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	b.refreshing.phase, b.refreshing.cancel = phase, cancel
	b.refreshing.progress, b.refreshing.failed, b.refreshing.notice = "", "", ""
	return ctx
}

// endRefresh leaves the refresh idle, with why it failed, if it did. Nothing
// of it is under way: it has returned, or it was never started.
func (b *browser) endRefresh(failed string) {
	if b.refreshing.cancel != nil {
		b.refreshing.cancel()
	}
	b.refreshing.phase, b.refreshing.cancel, b.refreshing.plan = refreshIdle, nil, nil
	b.refreshing.progress, b.refreshing.failed, b.refreshing.notice = "", failed, ""
	b.refreshing.quitting = false
}

// stopRefresh cancels the refresh under way, which the browser then waits
// for, quitting once it has returned when quitting says to.
func (b *browser) stopRefresh(quitting bool) {
	b.refreshing.cancel()
	b.refreshing.phase, b.refreshing.progress = refreshStopping, ""
	b.refreshing.quitting = b.refreshing.quitting || quitting
}

// stopped is the browser once a canceled refresh has returned: quit, or idle
// with the results shown before it, whatever the refresh gave.
func (b browser) stopped() (tea.Model, tea.Cmd, bool) {
	quitting := b.refreshing.quitting
	b.endRefresh("")
	if quitting {
		return b, tea.Quit, true
	}
	b.refreshing.notice = "Refresh canceled; the results are those shown before it."
	return b, nil, true
}

// onRefreshMsg takes a refresh's message, reporting whether msg was one. A
// canceled refresh's end stops it, and its progress is not shown.
func (b browser) onRefreshMsg(msg tea.Msg) (tea.Model, tea.Cmd, bool) {
	switch msg := msg.(type) {
	case plannedMsg:
		if b.refreshing.phase == refreshStopping {
			return b.stopped()
		}
		var leave Leave
		switch {
		case errors.As(msg.err, &leave):
			b.endRefresh("")
			b.leave = &leave
			return b, tea.Quit, true
		case msg.err != nil:
			b.endRefresh(render.HostLines(msg.err.Error()))
		default:
			b.refreshing.phase, b.refreshing.plan = refreshAsking, safeNames(msg.plan)
		}
		return b, nil, true

	case progressMsg:
		if b.refreshing.phase == refreshFetching {
			b.refreshing.progress = render.HostText(msg.line)
		}
		return b, listen(msg.events), true

	case fetchedMsg:
		if b.refreshing.phase == refreshStopping {
			return b.stopped()
		}
		// A report with a reference that leads nowhere replaces nothing, as
		// one that could not be fetched does not.
		err := msg.err
		if err == nil {
			err = msg.report.Check()
		}
		if err != nil {
			b.endRefresh(render.HostLines(err.Error()))
			return b, nil, true
		}
		return b.replacedBy(msg.report), nil, true
	}
	return b, nil, false
}

// onRefreshKey takes a key while a refresh is under way, asking, or
// stopping, reporting whether it did. While sizing or fetching, esc cancels
// and q cancels to quit, each once the refresh has returned; while it
// stops, q quits once it has, and no other key acts; asked, y fetches and
// anything else fetches nothing.
func (b browser) onRefreshKey(key string) (tea.Model, tea.Cmd, bool) {
	quits := key == "q" || key == "ctrl+c"
	switch b.refreshing.phase {
	case refreshAsking:
		if key == "y" {
			return b, b.startFetch(), true
		}
		b.endRefresh("")
		return b, nil, true
	case refreshSizing, refreshFetching:
		if key == "esc" || quits {
			b.stopRefresh(quits)
		}
		return b, nil, true
	case refreshStopping:
		b.refreshing.quitting = b.refreshing.quitting || quits
		return b, nil, true
	}
	return b, nil, false
}

// replacedBy is the browser over report, the one matched again, on the tab
// that was showing and at the window's size.
func (b browser) replacedBy(report Report) browser {
	b.endRefresh("")
	next := newBrowser(report)
	next.width, next.height = b.width, b.height
	next.layout()
	next.showSelected()
	next.selectTab(next.tabOf(b.tabs[b.active].id))
	return next
}

// refreshBody is what the body shows while a refresh asks or runs, or once
// one has failed: the plan and the question, the results faded under the
// progress line, or why it failed, until the next key.
func (b browser) refreshBody(body string) (string, bool) {
	switch b.refreshing.phase {
	case refreshAsking:
		// Each line is cut at the window's edge, as every line the browser
		// draws is, since a wrapped line would break the frame.
		lines := append([]string{"A refresh fetches:"}, b.refreshing.plan...)
		lines = append(lines, "", refreshQuestion)
		return fitPane(styleText.Render(truncate(strings.Join(lines, "\n"), max(b.width, 1))), b.width, b.bodyHeight()), true
	case refreshSizing, refreshFetching, refreshStopping:
		return styleMuted.Faint(true).Render(ansi.Strip(body)), true
	}
	if b.refreshing.failed != "" {
		// The reason is wrapped to the window in full, since what it says to
		// do is often at its end, where a cut line would lose it.
		reason := styleNotice.Render("The refresh failed:") + "\n\n" + styleText.Render(detailWrap(b.width).Render(b.refreshing.failed))
		return fitPane(reason, b.width, b.bodyHeight()), true
	}
	return body, false
}

// refreshFooter is the footer while a refresh runs or has just ended without
// replacing the report: the step under way, that a key returns to the
// results from why one failed, or the notice of one canceled.
func (b browser) refreshFooter() (string, bool) {
	switch {
	case b.refreshing.phase == refreshSizing:
		return truncate(styleText.Render(SizingDatasets+"; esc cancels"), max(b.width, 1)), true
	case b.refreshing.phase == refreshStopping && b.refreshing.quitting:
		return truncate(styleText.Render("Canceling the refresh to quit"), max(b.width, 1)), true
	case b.refreshing.phase == refreshStopping:
		return truncate(styleText.Render("Canceling the refresh"), max(b.width, 1)), true
	case b.refreshing.phase == refreshFetching:
		line := b.refreshing.progress
		if line == "" {
			line = "Fetching"
		}
		return truncate(styleText.Render(line+"  (esc cancels)"), max(b.width, 1)), true
	case b.refreshing.failed != "":
		return truncate(styleNotice.Render("Refresh failed; any key returns to the results"), max(b.width, 1)), true
	case b.refreshing.notice != "":
		return truncate(styleNotice.Render(b.refreshing.notice), max(b.width, 1)), true
	}
	return "", false
}
