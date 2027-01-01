// internal/tui/footer_test.go

package tui

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// footerWidth is a window wide enough for every hint of any state.
const footerWidth = 260

// named are the keys the footer names by a word, as a terminal sends them.
var named = map[string]rune{
	"up": tea.KeyUp, "down": tea.KeyDown, "left": tea.KeyLeft, "right": tea.KeyRight,
	"pgup": tea.KeyPgUp, "pgdn": tea.KeyPgDown, "enter": tea.KeyEnter, "esc": tea.KeyEscape,
	"tab": tea.KeyTab, "backspace": tea.KeyBackspace,
}

// pressAll sends each of keys, as the footer names them, to b.
func pressAll(b browser, keys ...string) browser {
	for _, key := range keys {
		b, _ = pressNamed(b, key)
	}
	return b
}

// pressNamed sends key and returns the browser with the command it gave.
func pressNamed(b browser, key string) (browser, tea.Cmd) {
	msg := tea.KeyPressMsg{Code: rune(key[0]), Text: key}
	if code, ok := named[key]; ok {
		msg = tea.KeyPressMsg{Code: code}
	}
	m, cmd := b.Update(msg)
	return m.(browser), cmd
}

// shownKeys are the keys one key of a hint stands for: a pair, as up/down or
// the brackets, is two.
func shownKeys(key string) []string {
	if key == "/" {
		return []string{key}
	}
	return strings.FieldsFunc(key, func(r rune) bool { return r == '/' || r == ' ' })
}

// state is what of b a key can change: what is drawn and what the next key
// would act on.
func state(b browser) string {
	return fmt.Sprintf("%d %d %d %t %t %d\n%s", b.active, b.focus, b.filterCursor, b.searching, b.showText, b.refreshing.phase, b.render())
}

// footerReport has a tab of records that lead to another tab, fold, and are
// taller and wider than any window, a tab shown whole, and a tab with none.
func footerReport() Report {
	// Pressing the key that fetches starts a fetch, which the test leaves.
	refresh := &fakeRefresher{fetch: func(context.Context, func(string)) (Report, error) { return Report{}, errors.New("not fetched") }}
	wide := make([]string, linesPreview+1)
	for i := range wide {
		wide[i] = fmt.Sprintf("%d %s", i, strings.Repeat("wide ", footerWidth/4))
	}
	references := make([]Reference, footerWidth)
	for i := range references {
		references[i] = Reference{Text: fmt.Sprintf("the host, %d", i), Tab: TabSystem, Key: "host"}
	}
	some := [][]string{{"some"}}
	folding := []SummaryLine{{Label: "evidence", Lines: wide}}
	return Report{
		Title: "all", Text: strings.Join(wide, "\n"), Refresh: refresh,
		Summary: []SummaryLine{{Label: "findings", Value: "2"}},
		Tabs: []Tab{
			{ID: TabFindings, Name: "Findings",
				Records: []Record{
					{Title: "leads", Key: "leads", Filters: some, Fields: []SummaryLine{{Label: "path", Lines: wide[:1]}},
						References: []ReferenceGroup{{Label: "to", References: references}}},
					{Title: "second", Filters: some, Fields: folding},
					{Title: "third", Filters: some, Fields: folding},
				},
				Filters: []Filter{{Name: "show", Options: []string{All, "some"}, Start: All}},
				Switch:  Switch{Key: "a", Filter: "show", A: All, B: "some"}},
			{ID: TabSystem, Name: "System", Records: []Record{{Title: "host", Key: "host", Fields: folding}}},
			{ID: TabSoftware, Name: "Software", Note: "not selected"},
		},
	}
}

// asked is b once the plan of the refresh its r started has arrived.
func asked(b browser) browser {
	m, _ := pressAll(b, "r").Update(plannedMsg{plan: planned})
	return m.(browser)
}

// keyActs reports whether key, as a hint shows it, does something in the browser
// reach gives, whose state is before.
func keyActs(reach func() browser, before, key string) bool {
	return slices.ContainsFunc(shownKeys(key), func(k string) bool {
		next, cmd := pressNamed(reach(), k)
		return cmd != nil || state(next) != before
	})
}

// fittingReport is footerReport with everything small enough to be shown
// whole, so nothing scrolls or pans.
func fittingReport() Report {
	r := footerReport()
	r.Text = "a report of one line"
	short := []SummaryLine{{Label: "path", Value: "/etc/passwd"}}
	leads := &r.Tabs[0].Records[0]
	leads.Fields, leads.References = short, []ReferenceGroup{{Label: "to", References: leads.References[0].References[:2]}}
	r.Tabs[0].Records[1].Fields, r.Tabs[0].Records[2].Fields = short, short
	r.Tabs[1].Records[0].Fields = short
	return r
}

// In every state, with content larger than its pane and smaller, each key the
// footer offers does something, up, down, left, and right are offered where
// they do, and r is offered exactly where it starts a refresh. A browser's
// panes are shared by its copies, so each key is pressed in a browser of its
// own.
func TestFooterOffersOnlyKeysThatAct(t *testing.T) {
	states := map[string][]string{
		"list":                      nil,
		"detail":                    {"down", "enter"},
		"detail on a reference":     {"enter"},
		"record a reference led to": {"enter", "enter"},
		"sources":                   {"esc"},
		"filters":                   {"esc", "tab"},
		"typing a search":           {"/", "s"},
		"search kept":               {"/", "d", "enter"},
		"search one record matches": {"/", "third", "enter"},
		"search nothing matches":    {"/", "zzz", "enter"},
		"detail of nothing":         {"/", "zzz", "enter", "enter"},
		"tab shown whole":           {"o"},
		"sources, tab shown whole":  {"o", "esc"},
		"tab with a note":           {"s"},
		"sources, tab with a note":  {"s", "esc"},
		"full report":               {"t"},
	}
	for size, report := range map[string]func() Report{"larger": footerReport, "smaller": fittingReport} {
		opened := func() browser { return sized(newBrowser(report()), footerWidth, 30) }
		for name, keys := range states {
			holdsToFooter(t, size+", "+name, func() browser { return pressAll(opened(), keys...) })
		}
		holdsToFooter(t, size+", a refresh asks", func() browser { return asked(opened()) })
	}
}

// holdsToFooter fails where the browser reach gives has a footer that offers a
// key that does nothing, or leaves out one that moves or refreshes.
func holdsToFooter(t *testing.T, name string, reach func() browser) {
	t.Helper()
	b := reach()
	footer, before := plain(b.helpView()), state(b)
	offered := make(map[string]bool)
	for _, h := range b.help() {
		for _, key := range h.keys {
			offered[key] = true
			if key != "or" && !keyActs(reach, before, key) {
				t.Errorf("%s: (%s) %s does nothing; the footer: %s", name, key, h.action, footer)
			}
		}
	}
	// Any key acts while a refresh asks, which its footer says in words.
	if b.refreshing.phase == refreshAsking {
		return
	}
	for _, key := range []string{"up/down", "left/right"} {
		if keyActs(reach, before, key) && !offered[key] {
			t.Errorf("%s: (%s) moves and is not offered; the footer: %s", name, key, footer)
		}
	}
	if next, _ := pressNamed(reach(), "r"); (next.refreshing.phase == refreshSizing) != offered["r"] {
		t.Errorf("%s: r refreshes: %t, and is offered: %t; the footer: %s", name, !offered["r"], offered["r"], footer)
	}
}

// On the sources the footer names where enter goes and, in the narrowest window
// that shows the left pane, that tab goes to the filters of a source that has
// them; elsewhere it names the next pane.
func TestFooterNamesTheWayFromTheSources(t *testing.T) {
	const narrowest = filterWidth + paneRule + minWidth
	for source, want := range map[string]string{
		"f": "(up/down) source   (enter) list   (tab) filters",
		"o": "(up/down) source   (enter) detail",
		"s": "(up/down) source   (enter) detail",
	} {
		for _, width := range []int{narrowest, footerWidth} {
			footer := plain(pressAll(sized(newBrowser(fittingReport()), width, 30), source, "esc").helpView())
			if !strings.HasPrefix(footer, want) || strings.Count(footer, "(tab)") > 1 {
				t.Errorf("%s at %d columns: the footer is %q, want it to begin %q and name tab once", source, width, footer, want)
			}
		}
	}
}

// Quit is offered in any window it fits, and dropped after every other key.
func TestFooterKeepsQuitLongest(t *testing.T) {
	for width := footerWidth; width >= len("(q) quit"); width-- {
		if footer := plain(sized(newBrowser(fittingReport()), width, 30).helpView()); !strings.HasSuffix(footer, "(q) quit") {
			t.Fatalf("at %d columns the footer is %q", width, footer)
		}
	}
}

// While a refresh asks, the footer drawn names the key that fetches and that
// any other cancels, and q cancels without quitting.
func TestFooterWhileARefreshAsks(t *testing.T) {
	b := asked(sized(newBrowser(footerReport()), footerWidth, 30))
	lines := strings.Split(plain(b.render()), "\n")
	if footer := strings.TrimSpace(lines[len(lines)-1]); footer != "(y) fetch   any other key cancels" {
		t.Errorf("the footer while a refresh asks: %q", footer)
	}
	if next, cmd := pressNamed(b, "q"); cmd != nil || next.refreshing.phase != refreshIdle {
		t.Errorf("q while a refresh asks: quits %t, phase %v", cmd != nil, next.refreshing.phase)
	}
}

// The summary beside a tab other than the findings says it does not apply
// there, and not what the run found.
func TestSummaryOfAnotherTab(t *testing.T) {
	b := pressAll(sized(newBrowser(footerReport()), footerWidth, 40), "o")
	lines, _ := b.sidebarLines()
	if last := strings.TrimSpace(plain(lines[len(lines)-1])); last != "n/a" {
		t.Errorf("the summary beside the system: %q", last)
	}
}
