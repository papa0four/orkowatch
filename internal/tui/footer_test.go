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

// In every state, each key the footer offers does something, and r is offered
// exactly where it starts a refresh. A browser's panes are shared by its
// copies, so each key is pressed in a browser of its own.
func TestFooterOffersOnlyKeysThatAct(t *testing.T) {
	opened := func() browser { return sized(newBrowser(footerReport()), footerWidth, 30) }
	reached := func(keys ...string) func() browser {
		return func() browser { return pressAll(opened(), keys...) }
	}
	for name, reach := range map[string]func() browser{
		"list":                       opened,
		"detail":                     reached("down", "enter"),
		"detail on a reference":      reached("enter"),
		"record a reference led to":  reached("enter", "enter"),
		"left pane":                  reached("esc"),
		"typing a search":            reached("/", "s"),
		"search kept":                reached("/", "d", "enter"),
		"tab shown whole":            reached("o"),
		"left pane, tab shown whole": reached("o", "esc"),
		"tab with a note":            reached("s"),
		"left pane, tab with a note": reached("s", "esc"),
		"full report":                reached("t"),
		"a refresh asks":             func() browser { return asked(opened()) },
	} {
		b := reach()
		footer, before := plain(b.helpView()), state(b)
		// A note shorter than its pane has nothing to scroll to.
		noted := len(b.activePane().tab.Records) == 0
		for _, h := range b.help() {
			for _, key := range h.keys {
				if key == "or" || (noted && (h.action == "scroll" || h.action == "pan")) {
					continue
				}
				if !keyActs(reach, before, key) {
					t.Errorf("%s: (%s) %s does nothing; the footer: %s", name, key, h.action, footer)
				}
			}
		}
		next, _ := pressNamed(reach(), "r")
		refreshes := next.refreshing.phase == refreshSizing
		if offered := strings.Contains(footer, "(r) refresh"); offered != refreshes {
			t.Errorf("%s: r refreshes: %t, and is offered: %t; the footer: %s", name, refreshes, offered, footer)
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
