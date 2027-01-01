// internal/tui/browser_test.go

package tui

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/papa0four/orkowatch/internal/tone"
)

var escapes = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func plain(s string) string { return escapes.ReplaceAllString(s, "") }

// ruleRecord is a record of a Findings tab as the audit command builds one:
// a row of a mark, the severity in its tone and column, and the title with
// its check; a heading of the severity, the check, and the key; and its
// severity and check as the options it falls under.
func ruleRecord(check, key, severity, title string, fields ...SummaryLine) Record {
	toned := tone.ForSeverity(strings.ToUpper(severity))
	return Record{
		Title:   title,
		Key:     key,
		Row:     Line{{Text: "[!] "}, {Text: fmt.Sprintf("%-14s", severity), Tone: toned}, {Text: title + "  (" + check + ")"}},
		Heading: Line{{Text: strings.ToUpper(severity), Tone: toned}, {Text: "  " + check + "  " + key}},
		Fields:  fields,
		Filters: [][]string{{severity}, {check}},
	}
}

// findingsOf is a Findings tab of records, narrowed by severity, each option
// in its tone, and by the checks its records name.
func findingsOf(records ...Record) Tab {
	severity := Filter{Name: "severity", Options: []string{All}, Tones: map[string]tone.Tone{}}
	for _, level := range []string{"critical", "high", "medium", "low", "none"} {
		severity.Options = append(severity.Options, level)
		severity.Tones[level] = tone.ForSeverity(strings.ToUpper(level))
	}
	check := Filter{Name: "check", Options: []string{All}}
	for _, r := range records {
		if !slices.Contains(check.Options, r.Filters[1][0]) {
			check.Options = append(check.Options, r.Filters[1][0])
		}
	}
	return Tab{ID: TabFindings, Name: "Findings", Noun: "rules", Records: records, Filters: []Filter{severity, check}}
}

func sidebarReport(checks int) Report {
	var records []Record
	for i := 0; i < checks; i++ {
		records = append(records, ruleRecord(fmt.Sprintf("check%d", i), fmt.Sprintf("check%d.rule", i), "high", "a finding"))
	}
	return Report{
		Title:   "owatch all",
		Summary: []SummaryLine{{Label: "checks", Value: "3"}},
		Tabs: []Tab{
			findingsOf(records...),
			{ID: TabSystem, Name: "System", Note: "system note"},
			{ID: TabSoftware, Name: "Software", Note: "software note"},
		},
	}
}

func press(b browser, key string) browser {
	m, _ := b.Update(tea.KeyPressMsg{Code: rune(key[0]), Text: key})
	return m.(browser)
}

// pressCode presses a key that types nothing, such as esc or enter.
func pressCode(b browser, code rune) browser {
	m, _ := b.Update(tea.KeyPressMsg{Code: code})
	return m.(browser)
}

// keep types query into the search and keeps it with enter.
func keep(b browser, query string) browser {
	b = press(b, "/")
	for _, r := range query {
		b = press(b, string(r))
	}
	return pressCode(b, tea.KeyEnter)
}

// onFilters is b with the keyboard come to its filters, as by tab.
func onFilters(b browser) browser {
	b.focus = focusSources
	b.cycleFocus(1)
	return b
}

func sized(b browser, width, height int) browser {
	b.width, b.height = width, height
	b.layout()
	b.showSelected()
	return b
}

// The left pane stays on every source, lists them with the key that opens each,
// and says the findings summary does not apply to a source that has none.
func TestSidebarPersistsOnEverySource(t *testing.T) {
	b := sized(newBrowser(sidebarReport(2)), 100, 30)
	for _, tab := range []string{"f", "o", "s"} {
		b = press(b, tab)
		frame := plain(b.render())
		for _, want := range []*regexp.Regexp{
			regexp.MustCompile(`f\s+Findings`), regexp.MustCompile(`o\s+System`), regexp.MustCompile(`s\s+Software`), regexp.MustCompile(`summary`),
		} {
			if !want.MatchString(frame) {
				t.Errorf("after %q the left pane lacks %q:\n%s", tab, want, frame)
			}
		}
	}
	frame := plain(b.render())
	if !strings.Contains(frame, "n/a") || !strings.Contains(frame, "software note") {
		t.Errorf("a source with no findings shows no n/a and its note:\n%s", frame)
	}
}

// A left pane taller than the window scrolls with the cursor, and the keys
// that open a source still work while it has the keyboard.
func TestSidebarScrollsAndKeepsHotKeys(t *testing.T) {
	b := onFilters(sized(newBrowser(sidebarReport(20)), 100, 14))
	for range 18 {
		b.onSidebarKey("down")
	}
	if b.sideTop == 0 {
		t.Fatalf("the pane did not scroll to keep the cursor at row %d in view", b.filterCursor)
	}
	lines, cursorLine := b.sidebarLines()
	if cursorLine < b.sideTop || cursorLine >= b.sideTop+b.bodyHeight() || len(lines) <= b.bodyHeight() {
		t.Fatalf("cursor line %d is outside the window starting at %d of %d lines", cursorLine, b.sideTop, len(lines))
	}

	b = press(b, "s")
	if b.tabs[b.active].id != TabSoftware {
		t.Fatalf("the s key did not open Software from the left pane; active %q", b.tabs[b.active].id)
	}
	if lines, cursorLine = b.sidebarLines(); cursorLine < b.sideTop || cursorLine >= b.sideTop+b.bodyHeight() {
		t.Fatalf("after the jump the cursor line %d is outside the window at %d of %d", cursorLine, b.sideTop, len(lines))
	}
}

// Each key that moves the cursor among the sources opens the one it comes to
// and leaves the keyboard on the sources; one press of enter or space then goes
// into it, whether it lists records, is shown whole, or has only a note, and
// down moves what it shows.
func TestSourcesOpenUnderTheCursor(t *testing.T) {
	const window = 20
	long := make([]string, 2*window)
	for i := range long {
		long[i] = fmt.Sprintf("line %d", i)
	}
	r := sidebarReport(3)
	r.Tabs[1] = Tab{ID: TabSystem, Name: "System", Records: []Record{{Title: "host", Fields: []SummaryLine{{Label: "facts", Lines: long}}}}}
	r.Tabs[2].Note = strings.Join(long, "\n")
	last := len(r.Tabs) - 1
	moved := func(b browser) int { return b.activePane().cursor + b.activePane().detail.YOffset() }
	for _, step := range []struct {
		name string
		keys []rune
		want int
	}{
		{"none", nil, 0},
		{"down", []rune{tea.KeyDown}, 1},
		{"down twice", []rune{tea.KeyDown, tea.KeyDown}, last},
		{"down and up", []rune{tea.KeyDown, tea.KeyUp}, 0},
		{"end", []rune{tea.KeyEnd}, last},
		{"end and home", []rune{tea.KeyEnd, tea.KeyHome}, 0},
		{"pgdown", []rune{tea.KeyPgDown}, last},
		{"pgdown and pgup", []rune{tea.KeyPgDown, tea.KeyPgUp}, 0},
	} {
		for enter, code := range map[string]rune{"enter": tea.KeyEnter, "space": tea.KeySpace} {
			b := pressCode(sized(newBrowser(r), 100, window), tea.KeyEscape)
			for _, key := range step.keys {
				b = pressCode(b, key)
			}
			if b.active != step.want || b.filterCursor != step.want || b.focus != focusSources {
				t.Errorf("%s opened tab %d with the cursor on row %d and the keyboard on %d, want tab %d and the sources", step.name, b.active, b.filterCursor, b.focus, step.want)
			}
			if b = pressCode(b, code); b.active != step.want || b.focus != focusList {
				t.Errorf("%s and %s is on tab %d with the keyboard on %d, want tab %d and its list", step.name, enter, b.active, b.focus, step.want)
			}
			if b = pressCode(b, tea.KeyDown); moved(b) != 1 {
				t.Errorf("after %s and %s, down moved it by %d, want 1", step.name, enter, moved(b))
			}
		}
	}
}

// The keys that move among the filters stay on them and open no other source.
func TestFilterKeysKeepTheSource(t *testing.T) {
	b := onFilters(sized(newBrowser(sidebarReport(3)), 100, 40))
	first, last := b.sidebarRows()
	for _, step := range []struct {
		key  string
		want int
	}{{"down", last}, {"up", first}, {"end", last}, {"home", first}, {"pgdown", last}, {"pgup", first}} {
		sidebarWalk(t, &b, step.key, func() {
			if b.active != 0 || b.focus != focusFilters {
				t.Fatalf("%s to row %d left the keyboard on %d of tab %d", step.key, b.filterCursor, b.focus, b.active)
			}
		})
		if b.filterCursor != step.want {
			t.Errorf("%s came to rest on row %d, want %d", step.key, b.filterCursor, step.want)
		}
	}
}

// Tab goes through the sources, the filters, the list, and the detail, and
// shift+tab back through them; both pass over the filters of a source that has
// none, and over the left pane in a window too narrow for it.
func TestTabOrder(t *testing.T) {
	whole := []focus{focusList, focusDetail, focusSources, focusFilters}
	for _, c := range []struct {
		name  string
		tab   string
		width int
		want  []focus
	}{
		{"filters", "f", 100, whole},
		{"no filters", "o", 100, []focus{focusList, focusDetail, focusSources}},
		{"narrow", "f", 40, []focus{focusList, focusDetail}},
	} {
		start := press(sized(newBrowser(sidebarReport(3)), c.width, 30), c.tab)
		for name, by := range map[string]int{"tab": 1, "shift+tab": len(c.want) - 1} {
			b := start
			for i := range 2 * len(c.want) {
				if want := c.want[i*by%len(c.want)]; b.focus != want {
					t.Errorf("%s: %s pressed %d times is on %d, want %d", c.name, name, i, b.focus, want)
				}
				if first, last := b.sidebarRows(); b.inLeftPane() && (b.filterCursor < first || b.filterCursor > last) {
					t.Errorf("%s: %s pressed %d times has the cursor on row %d, outside %d to %d", c.name, name, i, b.filterCursor, first, last)
				}
				mod := tea.KeyMod(0)
				if name == "shift+tab" {
					mod = tea.ModShift
				}
				m, _ := b.Update(tea.KeyPressMsg{Code: tea.KeyTab, Mod: mod})
				b = m.(browser)
			}
		}
	}
}

// The filters are come to on the option chosen in the first of them, and come
// back to on the option the cursor was left on; the sources on the open one.
func TestLeftPaneKeepsItsRow(t *testing.T) {
	b := sized(newBrowser(filteredReport()), 120, 40)
	chosen := len(b.tabs) + b.filterGroups()[0].chosen
	if b = onFilters(b); b.filterCursor != chosen || chosen == len(b.tabs) {
		t.Fatalf("the filters were come to on row %d, want the chosen option's, %d, and not the first", b.filterCursor, chosen)
	}
	b = pressCode(b, tea.KeyDown)
	b = pressCode(pressCode(b, tea.KeyTab), tea.KeyEscape)
	if b.focus != focusFilters || b.filterCursor != chosen+1 {
		t.Errorf("esc came back to row %d of %d, want the option left, %d", b.filterCursor, b.focus, chosen+1)
	}
	b.focus = focusList
	if b.cycleFocus(focusCount - 1); b.focus != focusFilters || b.filterCursor != chosen+1 {
		t.Errorf("shift+tab from the list is on row %d of %d, want the option left, %d", b.filterCursor, b.focus, chosen+1)
	}
	b.cycleFocus(focusCount - 1)
	if b.focus != focusSources || b.filterCursor != b.active {
		t.Errorf("shift+tab from the filters is on row %d of %d, want the open source", b.filterCursor, b.focus)
	}
	b = pressCode(pressCode(b, tea.KeyEnter), tea.KeyEscape)
	if b.focus != focusSources || b.filterCursor != b.active {
		t.Errorf("esc after entering a source is on row %d of %d, want that source", b.filterCursor, b.focus)
	}
}

// Tab brings the row it comes to into view in a window too short for the whole
// left pane, and a window narrowed until the left pane is hidden hands the
// keyboard to the list from either part of it.
func TestLeftPaneInASmallWindow(t *testing.T) {
	b := tallSidebar(9)
	lines, cursorLine := b.sidebarLines()
	if first, end := b.sidebarSpan(b.sideTop, len(lines)); b.sideTop == 0 || cursorLine < first || cursorLine >= end {
		t.Errorf("tab came to line %d, outside the lines %d to %d in view from %d", cursorLine, first, end-1, b.sideTop)
	}
	for _, at := range []focus{focusSources, focusFilters} {
		b.focus = at
		m, _ := b.Update(tea.WindowSizeMsg{Width: 40, Height: 20})
		if narrowed := m.(browser); narrowed.sidebarShown() || narrowed.focus != focusList {
			t.Errorf("narrowed with the keyboard on %d, it is on %d, want the list", at, narrowed.focus)
		}
	}
}

// The heading of the sources is lit while they have the keyboard, and that of
// a filter while the filters have it, and the row under the cursor is drawn
// reversed while either has it.
func TestLeftPaneShowsTheKeyboard(t *testing.T) {
	b := sized(newBrowser(filteredReport()), 120, 40)
	for _, at := range []focus{focusSources, focusFilters, focusList} {
		b.focus = at
		lines, cursorLine := b.sidebarLines()
		for heading, pane := range map[string]focus{"  key  source": focusSources, "status": focusFilters} {
			if lit := slices.Contains(lines, styleTitle.Render(heading)); lit != (at == pane) {
				t.Errorf("with the keyboard on %d the heading %q is lit: %t", at, heading, lit)
			}
		}
		row := lines[cursorLine]
		if reversed := row == styleSelected.Render(plain(row)); reversed != b.inLeftPane() {
			t.Errorf("with the keyboard on %d the cursor's row is drawn reversed: %t", at, reversed)
		}
	}
}

// The keys that switch sources from any pane take a keyboard in the left pane
// to the source they open.
func TestSourceKeysKeepTheLeftPane(t *testing.T) {
	for _, key := range []string{"]", "o", "2"} {
		for name, b := range map[string]browser{
			"sources": pressCode(sized(newBrowser(sidebarReport(3)), 100, 40), tea.KeyEscape),
			"filters": onFilters(sized(newBrowser(sidebarReport(3)), 100, 40)),
		} {
			if b = press(b, key); b.tabs[b.active].id != TabSystem || b.focus != focusSources || b.filterCursor != b.active {
				t.Errorf("%s from the %s opened %q with the keyboard on row %d of %d", key, name, b.tabs[b.active].id, b.filterCursor, b.focus)
			}
		}
	}
}

// A source the cursor leaves and comes back to has the search, the filter, and
// the selection it was left with.
func TestSourceKeepsItsPlace(t *testing.T) {
	b := apply(sized(newBrowser(filteredReport()), 120, 40), 2)
	b = pressCode(keep(b, "a"), tea.KeyDown)
	p := b.activePane()
	was := fmt.Sprint(b.query, p.groups[0].chosen, p.visible, p.cursor)
	if p.cursor != 1 {
		t.Fatalf("the selection is at %d of %v, want the second", p.cursor, p.visible)
	}
	b.cycleFocus(focusCount - 1)
	b.cycleFocus(focusCount - 1)
	if b = pressCode(b, tea.KeyDown); b.tabs[b.active].id != TabSystem || b.query != "" {
		t.Fatalf("down opened %q with the search %q", b.tabs[b.active].id, b.query)
	}
	b = pressCode(b, tea.KeyUp)
	if now := fmt.Sprint(b.query, p.groups[0].chosen, p.visible, p.cursor); b.active != 0 || now != was {
		t.Errorf("back on tab %d with %s, want the first with %s", b.active, now, was)
	}
}

// A window too narrow for the left pane falls back to the tab bar, so the
// sources are still listed.
func TestNarrowWindowUsesTabBar(t *testing.T) {
	b := sized(newBrowser(sidebarReport(1)), 40, 20)
	if frame := plain(b.render()); !strings.Contains(frame, "o System") {
		t.Errorf("no way to see the sources at a narrow width:\n%s", frame)
	}
}

// A report that names a tab to start on opens there, with that source in the
// left pane's selection, and one that names none opens on the findings.
func TestStartTab(t *testing.T) {
	r := sidebarReport(2)
	if b := newBrowser(r); b.tabs[b.active].id != TabFindings {
		t.Errorf("no Start opened on %q", b.tabs[b.active].id)
	}
	r.Start = TabSoftware
	b := sized(newBrowser(r), 100, 30)
	if b.tabs[b.active].id != TabSoftware || b.filterCursor != b.active {
		t.Errorf("Start software opened on %q with the left pane on row %d", b.tabs[b.active].id, b.filterCursor)
	}
	r.Start = "no-such-tab"
	if b := newBrowser(r); b.tabs[b.active].id != TabFindings {
		t.Errorf("an unknown Start opened on %q", b.tabs[b.active].id)
	}
}

// A record's detail draws its heading above its title, the toned run in bold
// and the rest muted, has no title line for a record with no title, and at a
// narrow and a wide window no line of it runs past the pane.
func TestDetailDrawsAHeadingAboveTheTitle(t *testing.T) {
	record := ruleRecord("ssh", "ssh.root_login_permitted", "high", "Root login over SSH is permitted",
		SummaryLine{Label: "CVSS on this host", Value: "8.6 HIGH  CVSS-BE v4.0, Modified Base metrics derived from evidence recorded on this host  CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MAV:L"})
	for _, width := range []int{50, 160} {
		lines, _, at := recordLines(record, width, folding{})
		if want := tone.High.Style().Bold(true).Render("HIGH") + styleMuted.Render("  ssh  ssh.root_login_permitted"); lines[0] != wrapped(width, want) {
			t.Errorf("at width %d the detail begins %q, want %q", width, lines[0], want)
		}
		if strings.TrimSpace(plain(lines[1])) != "Root login over SSH is permitted" || at.top != -1 {
			t.Errorf("at width %d the title is %q and the fold at %d", width, plain(lines[1]), at.top)
		}
		for _, line := range lines {
			if w := lipgloss.Width(line); w > width {
				t.Errorf("at width %d a line is %d wide: %q", width, w, line)
			}
		}
	}
	record.Title = ""
	if lines, _, _ := recordLines(record, 160, folding{}); strings.TrimSpace(plain(lines[1])) != "" || strings.TrimSpace(plain(lines[2])) != "CVSS on this host" {
		t.Errorf("a record with no title is drawn %q", lines[:3])
	}
}

// wrapped is text as a detail width columns wide holds a line that fits it.
func wrapped(width int, text string) string {
	return strings.Split(detailWrap(width).Render(text), "\n")[0]
}

// A search finds a record by a word of any field, of its heading, and of any
// line of a field of many lines.
func TestSearchFindsFieldsHeadingsAndLines(t *testing.T) {
	r := sidebarReport(0)
	r.Tabs[0] = findingsOf(
		ruleRecord("ssh", "ssh.moved", "high", "moved",
			SummaryLine{Label: "CVSS on this host", Value: "8.6 HIGH  CVSS-BE v4.0\nMAV:L from listening loopback-only"},
			SummaryLine{Label: "evidence", Lines: []string{"- listening=Loopback-only", "- port=22"}}),
		ruleRecord("users", "users.kept", "critical", "kept",
			SummaryLine{Label: "CVSS on this host", Value: "none; the CVSS-B baseline stands"}),
	)
	b := sized(newBrowser(r), 120, 40)
	for query, want := range map[string][]int{"CVSS-BE": {0}, "mav:l": {0}, "cvss-b": {0, 1}, "users.kept": {1}, "port=22": {0}, "loopback-only": {0}, "critical": {1}} {
		b = pressCode(b, tea.KeyEscape)
		if b = keep(b, query); !slices.Equal(b.activePane().visible, want) {
			t.Errorf("searching %q leaves %v, want %v", query, b.activePane().visible, want)
		}
	}
}

// A kept search is cleared by esc on the list and on the left pane, on the
// findings tab and on a record tab. From the detail pane the first esc goes
// back to the list and the second clears. The footer names the key only while
// esc would clear a search.
func TestEscClearsAKeptSearch(t *testing.T) {
	r := sidebarReport(3)
	r.Tabs = append(r.Tabs, Tab{ID: TabSockets, Name: "Sockets", Records: []Record{{Title: "alpha"}, {Title: "beta"}, {Title: "gamma"}}})
	b := sized(newBrowser(r), 160, 40)
	offers := func(b browser) bool { return strings.Contains(plain(b.helpView()), "(esc) clear search") }

	if b = keep(b, "check1"); len(b.activePane().visible) != 1 || !offers(b) {
		t.Fatalf("a kept search lists %d and offers esc %v", len(b.activePane().visible), offers(b))
	}
	if b = pressCode(b, tea.KeyEscape); b.query != "" || len(b.activePane().visible) != 3 || offers(b) {
		t.Errorf("esc on the list left %q, %d listed, esc offered %v", b.query, len(b.activePane().visible), offers(b))
	}

	b = keep(b, "check1")
	b.focus = focusFilters
	if b = pressCode(b, tea.KeyEscape); b.query != "" || len(b.activePane().visible) != 3 {
		t.Errorf("esc on the left pane left %q and %d listed", b.query, len(b.activePane().visible))
	}

	b.focus = focusList
	b = pressCode(keep(b, "check1"), tea.KeyEnter)
	if b.focus != focusDetail || offers(b) {
		t.Fatalf("in the detail pane, focus %d and esc offered %v", b.focus, offers(b))
	}
	if b = pressCode(b, tea.KeyEscape); b.focus != focusList || b.query != "check1" {
		t.Errorf("the first esc in the detail pane gave focus %d and search %q", b.focus, b.query)
	}
	if b = pressCode(b, tea.KeyEscape); b.query != "" || len(b.activePane().visible) != 3 {
		t.Errorf("the second esc left %q and %d listed", b.query, len(b.activePane().visible))
	}

	b = keep(press(b, "l"), "beta")
	if p := b.activePane(); len(p.visible) != 1 || !offers(b) {
		t.Fatalf("a kept search on the sockets tab lists %d and offers esc %v", len(p.visible), offers(b))
	}
	if b = pressCode(b, tea.KeyEscape); b.query != "" || len(b.activePane().visible) != 3 {
		t.Errorf("esc on the sockets tab left %q and %d listed", b.query, len(b.activePane().visible))
	}
}

// linesReport is a report whose Findings tab holds two records, the first
// with a field of total lines.
func linesReport(total int) Report {
	var lines []string
	for i := 0; i < total; i++ {
		lines = append(lines, fmt.Sprintf("- /tmp/file%d", i))
	}
	r := sidebarReport(0)
	r.Tabs[0] = findingsOf(
		ruleRecord("permissions", "permissions.world_writable_file", "high", "a finding", SummaryLine{Label: "evidence", Lines: lines}),
		ruleRecord("ssh", "ssh.other", "low", "another"),
	)
	return r
}

// A record with a field of more lines than the detail pane loads says under
// the field's heading how much is shown and what x shows instead. Each press
// of x, from the list, the detail, and the left pane, switches between the
// two, moves the pane to the heading so the change is in view, and changes
// the notice and the footer's hint. The lines are drawn as they are, not
// wrapped.
func TestLinesFoldShowsWhatChanged(t *testing.T) {
	const extra = 3
	total := linesPreview + extra
	last := fmt.Sprintf("- /tmp/file%d", total-1)
	edge, past := fmt.Sprintf("- /tmp/file%d\n", linesPreview-1), fmt.Sprintf("- /tmp/file%d\n", linesPreview)
	preview := fmt.Sprintf("showing the first %d; press x to show all %d", linesPreview, total)
	all := fmt.Sprintf("showing all %d; press x to show the first %d", total, linesPreview)

	// The window is wide enough for the footer to keep the tab's toggles,
	// which a narrow one drops first.
	b := sized(newBrowser(linesReport(total)), 240, 40)
	state := func(b browser) (content, top, footer string) {
		p := b.activePane()
		view := strings.Split(plain(p.detail.View()), "\n")
		return plain(strings.Join(p.drawn, "\n")), strings.TrimSpace(view[0]) + "\n" + strings.TrimSpace(view[1]), plain(b.helpView())
	}

	content, _, footer := state(b)
	if !strings.Contains(content, preview) || strings.Contains(content, last) || !strings.Contains(footer, "(x) all evidence") {
		t.Fatalf("before x: notice %v, last line %v, footer %q", strings.Contains(content, preview), strings.Contains(content, last), footer)
	}
	if !strings.Contains(content, edge) || strings.Contains(content, past) {
		t.Errorf("the preview holds its last line %v and the line past it %v", strings.Contains(content, edge), strings.Contains(content, past))
	}

	b = press(b, "x")
	content, top, footer := state(b)
	if !strings.Contains(content, all) || !strings.Contains(content, last) || !strings.Contains(footer, "(x) less evidence") {
		t.Errorf("after x: notice %v, last line %v, footer %q", strings.Contains(content, all), strings.Contains(content, last), footer)
	}
	if want := fmt.Sprintf("evidence (%d)\n%s", total, all); top != want {
		t.Errorf("after x the pane begins %q, want %q", top, want)
	}

	b.focus = focusDetail
	b = press(b, "x")
	content, top, footer = state(b)
	if !strings.Contains(content, preview) || strings.Contains(content, last) || !strings.Contains(footer, "(x) all evidence") {
		t.Errorf("after a second x: notice %v, last line %v, footer %q", strings.Contains(content, preview), strings.Contains(content, last), footer)
	}
	if want := fmt.Sprintf("evidence (%d)\n%s", total, preview); top != want {
		t.Errorf("after a second x the pane begins %q, want %q", top, want)
	}

	b.focus = focusFilters
	if b = press(b, "x"); !b.activePane().fold.whole || !strings.Contains(plain(b.helpView()), "(x) less evidence") {
		t.Errorf("x from the left pane: whole %v, footer %q", b.activePane().fold.whole, plain(b.helpView()))
	}

	long := strings.Repeat("a long path ", 40)
	wide, _, _ := recordLines(Record{Title: "x", Fields: []SummaryLine{{Label: "evidence", Lines: []string{long}}}}, 60, folding{})
	if !slices.Contains(wide, long) {
		t.Errorf("a line of the field was wrapped: %q", wide)
	}
}

// On a record with no more lines than the preview, every line is drawn with
// no notice, x changes nothing, and the footer does not offer it; another
// record selected has the preview again.
func TestLinesFoldNeedsMoreThanThePreview(t *testing.T) {
	b := sized(newBrowser(linesReport(linesPreview)), 240, 40)
	before := slices.Clone(b.activePane().drawn)
	if content := plain(strings.Join(before, "\n")); strings.Contains(content, "showing") || !strings.Contains(content, fmt.Sprintf("- /tmp/file%d\n", linesPreview-1)) {
		t.Errorf("a field of as many lines as the preview has a notice or lacks its last line")
	}
	b = press(b, "x")
	if p := b.activePane(); p.fold.whole || !slices.Equal(p.drawn, before) || strings.Contains(plain(b.helpView()), "(x)") {
		t.Errorf("x on as many lines as the preview: whole %v, changed %v, footer %q", p.fold.whole, !slices.Equal(p.drawn, before), plain(b.helpView()))
	}

	b = press(sized(newBrowser(linesReport(linesPreview+1)), 240, 40), "x")
	b = pressCode(pressCode(b, tea.KeyDown), tea.KeyUp)
	if p := b.activePane(); p.fold.whole || p.folded.top < 0 {
		t.Errorf("back on the record: whole %v, fold at %d", p.fold.whole, p.folded.top)
	}
}

// A kept search leaves of a field of many lines only the lines that match
// it, and the field's heading says how many of how many; a record the search
// keeps by another field has none of the field's lines.
func TestSearchNarrowsAFieldOfManyLines(t *testing.T) {
	b := keep(sized(newBrowser(linesReport(30)), 240, 60), "file2")
	content := plain(strings.Join(b.activePane().drawn, "\n"))
	if !strings.Contains(content, "evidence (11 of 30 match the search)\n- /tmp/file2\n- /tmp/file20\n") || strings.Contains(content, "- /tmp/file3\n") {
		t.Errorf("the search leaves:\n%s", content)
	}
	b = keep(pressCode(b, tea.KeyEscape), "world_writable")
	if content = plain(strings.Join(b.activePane().drawn, "\n")); !strings.Contains(content, "evidence (0 of 30 match the search)\n") || strings.Contains(content, "/tmp/file") {
		t.Errorf("a record kept by its heading shows:\n%s", content)
	}
	if b = pressCode(b, tea.KeyEscape); !strings.Contains(plain(strings.Join(b.activePane().drawn, "\n")), "evidence (30)\n- /tmp/file0\n") {
		t.Errorf("with the search cleared the field is not whole")
	}
}

// A list whose filters admit nothing says so, and one a search empties says
// that.
func TestEmptyListSaysWhy(t *testing.T) {
	b := sized(newBrowser(linesReport(2)), 120, 40)
	p := b.activePane()
	p.groups[0].chosen = slices.Index(p.groups[0].options, "critical")
	b.refilter()
	if got := plain(p.detail.View()); !strings.Contains(got, "nothing matches the current filters") {
		t.Errorf("filters that admit nothing show %q", got)
	}
	p.groups[0].chosen = 0
	b.refilter()
	if b = keep(b, "no such text"); !strings.Contains(plain(b.activePane().detail.View()), "nothing matches the search") {
		t.Errorf("a search that matches nothing shows %q", plain(b.activePane().detail.View()))
	}
}

// tallSidebar is a browser whose filters have the keyboard and whose left pane
// ends in a summary of several lines, in a terminal of the given height.
func tallSidebar(height int) browser {
	r := sidebarReport(3)
	r.Summary = nil
	for i := range 6 {
		r.Summary = append(r.Summary, SummaryLine{Label: fmt.Sprintf("line%d", i), Value: "1"})
	}
	return onFilters(sized(newBrowser(r), 100, height))
}

// sidebarHeights are terminal heights from a body of one row to the tallest
// that does not hold the whole pane of tallSidebar.
func sidebarHeights(t *testing.T) []int {
	t.Helper()
	var heights []int
	for height := 1; ; height++ {
		b := tallSidebar(height)
		lines, _ := b.sidebarLines()
		if b.bodyHeight() >= len(lines) {
			return heights
		}
		if b.bodyHeight() == 1 {
			heights = heights[:0]
		}
		heights = append(heights, height)
	}
}

// sidebarWalk presses key in the left pane until the pane no longer changes,
// calling each with the browser before the first press and after every one.
func sidebarWalk(t *testing.T, b *browser, key string, each func()) {
	t.Helper()
	lines, _ := b.sidebarLines()
	each()
	for range 2 * len(lines) {
		before, cursor, top := b.filterView(), b.filterCursor, b.sideTop
		b.onSidebarKey(key)
		if b.filterView() == before && b.filterCursor == cursor && b.sideTop == top {
			return
		}
		each()
	}
	t.Fatalf("%q never came to rest in a pane of %d lines", key, len(lines))
}

const sidebarAbove, sidebarBelow = "  more above", "  more below"

// sidebarFrame is the left pane as it is drawn: its window without styling,
// where the window starts, and whether the cursor's line is in it.
type sidebarFrame struct {
	rows        []string
	top, total  int
	cursorShown bool
}

func (f sidebarFrame) String() string { return strings.Join(f.rows, "\n") }

// frameOf draws b's left pane, marking in seen each line shown as it is.
func frameOf(b browser, seen []bool) sidebarFrame {
	lines, cursorLine := b.sidebarLines()
	window, top := b.sidebarWindow()
	f := sidebarFrame{top: top, total: len(lines)}
	for i, row := range window {
		if row == lines[top+i] {
			seen[top+i] = true
		}
		f.cursorShown = f.cursorShown || row == lines[cursorLine]
		f.rows = append(f.rows, plain(row))
	}
	return f
}

// check holds a frame to what every frame keeps: the cursor's line in view
// wherever a second row leaves room for it, no marker in a body the two
// markers would fill, and, once the cursor has moved, a marker at each edge
// with more beyond it.
func (f sidebarFrame) check(t *testing.T, moved bool) {
	t.Helper()
	body := len(f.rows)
	if body > 1 && !f.cursorShown {
		t.Errorf("body %d, top %d: the cursor's line is not in the window:\n%s", body, f.top, f)
	}
	last := f.rows[body-1]
	marked := f.rows[0] == sidebarAbove || last == sidebarBelow
	if marked && body <= sidebarMarkers {
		t.Errorf("body %d: a marker takes a row:\n%s", body, f)
	}
	if !moved || body <= sidebarMarkers {
		return
	}
	if f.top > 0 && f.rows[0] != sidebarAbove {
		t.Errorf("body %d, top %d: the cursor moved and no more above is shown:\n%s", body, f.top, f)
	}
	if f.top+body < f.total && last != sidebarBelow {
		t.Errorf("body %d, top %d: the cursor moved and no more below is shown:\n%s", body, f.top, f)
	}
}

// Every line of the left pane, the summary's last included, is brought into
// view by the keys that move through it, at every height of the body; the
// cursor's line stays in view wherever a second row leaves room for it, under
// no marker; and a marker is drawn only where a key reveals more that way.
func TestSidebarShowsEveryLine(t *testing.T) {
	for _, height := range sidebarHeights(t) {
		b := tallSidebar(height)
		lines, _ := b.sidebarLines()
		seen := make([]bool, len(lines))
		cursor := b.filterCursor
		var f sidebarFrame
		look := func() {
			f = frameOf(b, seen)
			f.check(t, b.filterCursor != cursor)
			cursor = b.filterCursor
		}
		body, end := b.bodyHeight(), len(lines)-1

		sidebarWalk(t, &b, "down", look)
		if f.rows[body-1] != plain(lines[end]) || f.top+body != len(lines) {
			t.Errorf("body %d: down came to rest at top %d without the pane's last line:\n%s", body, f.top, f)
		}
		if _, at := b.sidebarLines(); body > sidebarMarkers && f.rows[0] != sidebarAbove && f.rows[0] != plain(lines[at]) {
			t.Errorf("body %d: neither more above nor the cursor's line at top %d:\n%s", body, f.top, f)
		}

		sidebarWalk(t, &b, "up", look)
		if f.top != 0 || f.rows[0] != plain(lines[0]) {
			t.Errorf("body %d: up came to rest at top %d without the pane's first line:\n%s", body, f.top, f)
		}
		if _, at := b.sidebarLines(); body > sidebarMarkers && f.rows[body-1] != sidebarBelow && f.rows[body-1] != plain(lines[at]) {
			t.Errorf("body %d: neither more below nor the cursor's line at the top of a pane of %d lines:\n%s", body, len(lines), f)
		}
		for i, was := range seen {
			if !was {
				t.Errorf("body %d: line %d of the pane, %q, was never shown", body, i, plain(lines[i]))
			}
		}
	}
}

// The keys that move by a page move the cursor a page of options, and they
// and the keys that go to an end scroll the left pane as up and down do once
// the cursor is at its last stop.
func TestSidebarPageAndEndKeysScroll(t *testing.T) {
	b := tallSidebar(9)
	page := b.bodyHeight() - 1
	first, _ := b.sidebarRows()
	b.onSidebarKey("pgdown")
	if b.filterCursor != first+page {
		t.Fatalf("pgdown moved the cursor from %d to %d in a body of %d rows", first, b.filterCursor, page+1)
	}
	b.onSidebarKey("end")
	last := b.filterCursor
	b.onSidebarKey("pgup")
	if b.filterCursor != last-page {
		t.Fatalf("pgup moved the cursor from %d to %d in a body of %d rows", last, b.filterCursor, page+1)
	}

	for _, keys := range [][2]string{{"pgdown", "pgup"}, {"end", "home"}} {
		b := tallSidebar(12)
		lines, _ := b.sidebarLines()
		sidebarWalk(t, &b, keys[0], func() {})
		if window, _ := b.sidebarWindow(); window[len(window)-1] != lines[len(lines)-1] {
			t.Errorf("%s came to rest without the pane's last line:\n%s", keys[0], plain(strings.Join(window, "\n")))
		}
		sidebarWalk(t, &b, keys[1], func() {})
		if window, top := b.sidebarWindow(); top != 0 || window[0] != lines[0] || b.filterCursor != first {
			t.Errorf("%s came to rest at top %d, cursor %d:\n%s", keys[1], top, b.filterCursor, plain(strings.Join(window, "\n")))
		}
	}
}

// The cursor of the filters stops on their options alone however far the pane
// scrolls, and enter on a cursor the pane has scrolled past applies
// the option the pane's first row shows.
func TestSidebarCursorStaysOnOptions(t *testing.T) {
	b := tallSidebar(9)
	first, last := b.sidebarRows()
	sidebarWalk(t, &b, "down", func() {
		if b.filterCursor < first || b.filterCursor > last {
			t.Fatalf("the cursor is at %d, outside the options %d to %d", b.filterCursor, first, last)
		}
	})
	lines, cursorLine := b.sidebarLines()
	window, top := b.sidebarWindow()
	if b.filterCursor != last || cursorLine >= top || window[0] != lines[cursorLine] {
		t.Fatalf("cursor %d of %d on line %d, top %d: the first row is not the last option:\n%s", b.filterCursor, last, cursorLine, top, plain(strings.Join(window, "\n")))
	}
	b.onSidebarKey("enter")
	check := b.activePane().groups[1]
	if check.chosen != len(check.options)-1 || b.focus != focusList {
		t.Fatalf("enter chose option %d of %d with focus %v", check.chosen, len(check.options), b.focus)
	}
}

// A step moves the cursor at once to an option on the very next line, in
// view, or next to come into view, at every height and however far the pane
// is scrolled, and scrolls the pane otherwise: the pane scrolls without the
// cursor only for lines the cursor cannot stop on.
func TestSidebarStepMovesToTheNextLine(t *testing.T) {
	for _, height := range sidebarHeights(t) {
		down := tallSidebar(height)
		stepsToTheNextLine(t, down, "down", 1)
		up := tallSidebar(height)
		sidebarWalk(t, &up, "end", func() {})
		stepsToTheNextLine(t, up, "up", -1)
	}
}

// stepsToTheNextLine presses key, a step of by, until the cursor has no
// option left that way, holding each press to moving the cursor exactly when
// the option is near.
func stepsToTheNextLine(t *testing.T, b browser, key string, by int) {
	t.Helper()
	lines, _ := b.sidebarLines()
	firstRow, lastRow := b.sidebarRows()
	for range 2 * len(lines) {
		was := b.filterCursor
		if was+by < firstRow || was+by > lastRow {
			return
		}
		_, from := b.sidebarLines()
		next := b
		next.filterCursor += by
		_, to := next.sidebarLines()
		first, end := b.sidebarSpan(b.sideTop, len(lines))
		near := to == from+by || (to >= first-1 && to <= end)
		if near != stepReaches(from, to, by, first, end) {
			t.Fatalf("body %d: stepReaches(%d, %d, %d, %d, %d) is %t", b.bodyHeight(), from, to, by, first, end, !near)
		}
		b.onSidebarKey(key)
		if near != (b.filterCursor == was+by) {
			t.Fatalf("body %d: %s from line %d to the option on line %d, with lines %d to %d in view, left the cursor at %d of %d", b.bodyHeight(), key, from, to, first, end-1, b.filterCursor, was)
		}
	}
	t.Fatalf("body %d: %s never reached the cursor's last stop", b.bodyHeight(), key)
}

// A step reaches a stop on the next line wherever the pane is scrolled, one
// in view, and the one on the line next to come into view at either edge, and
// no other.
func TestStepReaches(t *testing.T) {
	const first, end = 10, 15
	for _, c := range []struct {
		from, to, by int
		want         bool
	}{
		{from: 2, to: 3, by: 1, want: true},
		{from: 30, to: 29, by: -1, want: true},
		{from: 11, to: 14, by: 1, want: true},
		{from: 14, to: 10, by: -1, want: true},
		{from: 12, to: 15, by: 1, want: true},
		{from: 12, to: 9, by: -1, want: true},
		{from: 12, to: 16, by: 1},
		{from: 12, to: 8, by: -1},
		{from: 2, to: 4, by: 1},
		{from: 30, to: 28, by: -1},
		{from: 3, to: 2, by: 1},
	} {
		if got := stepReaches(c.from, c.to, c.by, first, end); got != c.want {
			t.Errorf("stepReaches(%d, %d, %d, %d, %d) = %t, want %t", c.from, c.to, c.by, first, end, got, c.want)
		}
	}
}

// textOf is count lines of prose, each its number, as one value.
func textOf(count int) string {
	lines := make([]string, count)
	for i := range lines {
		lines[i] = fmt.Sprintf("Step %d of the workaround", i+1)
	}
	return strings.Join(lines, "\n")
}

// A text that folds and is drawn on more lines than the preview shows its
// first lines over how many more it holds and what x shows; asked for whole
// it shows them all and says so under its label; and it is the record's
// fold. One of no more lines than the preview, one that does not fold, and
// one a kept search finds something in, are drawn whole with no notice and
// no fold. A text is counted by the lines it wraps to.
func TestTextFolds(t *testing.T) {
	record := func(f SummaryLine) Record { return Record{Title: "CVE-2026-1234", Fields: []SummaryLine{f}} }
	draw := func(f SummaryLine, width int, fold folding) (string, folded) {
		lines, _, at := recordLines(record(f), width, fold)
		for i, line := range lines {
			lines[i] = strings.TrimRight(plain(line), " ")
		}
		return strings.Join(lines, "\n"), at
	}
	long := SummaryLine{Label: "workaround", Value: textOf(textPreview + 13), Folds: true}

	content, at := draw(long, 80, folding{})
	if !strings.Contains(content, fmt.Sprintf("Step %d of the workaround\n+13 lines; press x to show all", textPreview)) || strings.Contains(content, fmt.Sprintf("Step %d ", textPreview+1)) ||
		at.top != 2 || !slices.Equal(at.labels, []string{"workaround"}) {
		t.Errorf("folded: fold %+v, drawn\n%s", at, content)
	}
	content, at = draw(long, 80, folding{whole: true})
	if !strings.Contains(content, fmt.Sprintf("workaround\nshowing all %d lines; press x to show the first %d\nStep 1 ", textPreview+13, textPreview)) ||
		!strings.Contains(content, fmt.Sprintf("Step %d ", textPreview+13)) || at.top != 2 {
		t.Errorf("whole: fold %+v, drawn\n%s", at, content)
	}
	content, at = draw(long, 80, folding{needle: "step 12 of"})
	if strings.Contains(content, "press x") || !strings.Contains(content, fmt.Sprintf("Step %d ", textPreview+13)) || at.top >= 0 || len(at.labels) != 0 {
		t.Errorf("searched for what it holds: fold %+v, drawn\n%s", at, content)
	}
	if content, _ = draw(long, 80, folding{needle: "nowhere"}); !strings.Contains(content, "+13 lines; press x to show all") {
		t.Errorf("searched for what it does not hold:\n%s", content)
	}

	for name, f := range map[string]SummaryLine{
		"as many lines as the preview": {Label: "workaround", Value: textOf(textPreview), Folds: true},
		"a text that does not fold":    {Label: "records", Value: textOf(textPreview + 13)},
	} {
		if content, at := draw(f, 80, folding{}); strings.Contains(content, "press x") || !strings.HasSuffix(strings.TrimSpace(content), "of the workaround") || at.top >= 0 {
			t.Errorf("%s: fold %+v, drawn\n%s", name, at, content)
		}
	}

	wrapped := SummaryLine{Label: "description", Value: strings.Repeat("a long sentence of the description. ", 40), Folds: true}
	if content, at := draw(wrapped, 60, folding{}); !strings.Contains(content, " lines; press x to show all") || at.top != 2 {
		t.Errorf("one line that wraps past the preview: fold %+v, drawn\n%s", at, content)
	}
}

// x shows a record's long text whole and folds it again, with the footer
// saying which it does, and a search kept for what the text holds shows it
// whole with no hint of x, which no longer acts on it.
func TestTextFoldInTheBrowser(t *testing.T) {
	r := sidebarReport(0)
	r.Tabs[0] = findingsOf(
		ruleRecord("permissions", "permissions.world_writable_file", "high", "a finding", SummaryLine{Label: "workaround", Value: textOf(textPreview + 13), Folds: true}),
		ruleRecord("ssh", "ssh.other", "low", "another"),
	)
	last := fmt.Sprintf("Step %d of", textPreview+13)
	b := sized(newBrowser(r), 240, 40)
	drawn := func(b browser) string { return plain(strings.Join(b.activePane().drawn, "\n")) }
	if content, footer := drawn(b), plain(b.helpView()); !strings.Contains(content, "+13 lines; press x to show all") || strings.Contains(content, last) || !strings.Contains(footer, "(x) all workaround") {
		t.Fatalf("before x: footer %q, drawn\n%s", footer, content)
	}
	b = press(b, "x")
	if content, footer := drawn(b), plain(b.helpView()); !strings.Contains(content, last) || !strings.Contains(footer, "(x) less workaround") {
		t.Errorf("after x: footer %q, drawn\n%s", footer, content)
	}
	b = press(b, "x")
	if content := drawn(b); strings.Contains(content, last) {
		t.Errorf("after a second x:\n%s", content)
	}
	b.query = "Step 19 OF"
	b.refilter()
	b.showSelected()
	if content, footer := drawn(b), plain(b.helpView()); !strings.Contains(content, last) || strings.Contains(content, "press x") || strings.Contains(footer, "(x)") {
		t.Errorf("searched for what the text holds: footer %q, drawn\n%s", footer, content)
	}
}

// twoFolds is a report whose first finding has two texts that fold, a
// workaround and then a description.
func twoFolds() Report {
	lines := make([]string, textPreview+4)
	for i := range lines {
		lines[i] = fmt.Sprintf("Sentence %d of the description", i+1)
	}
	r := sidebarReport(0)
	r.Tabs[0] = findingsOf(
		ruleRecord("permissions", "permissions.world_writable_file", "high", "a finding",
			SummaryLine{Label: "workaround", Value: textOf(textPreview + 13), Folds: true},
			SummaryLine{Label: "description", Value: strings.Join(lines, "\n"), Folds: true}),
		ruleRecord("ssh", "ssh.other", "low", "another"),
	)
	return r
}

// The footer names every field x opens and closes, in the order drawn, and
// leaves out one a kept search shows whole, which x does not act on.
func TestFoldHintNamesEveryField(t *testing.T) {
	b := sized(newBrowser(twoFolds()), 240, 40)
	if footer := plain(b.helpView()); !strings.Contains(footer, "(x) all workaround and description") {
		t.Errorf("before x: footer %q", footer)
	}
	b = press(b, "x")
	if footer := plain(b.helpView()); !strings.Contains(footer, "(x) less workaround and description") {
		t.Errorf("after x: footer %q", footer)
	}
	b = press(b, "x")
	b.query = "Step 19 OF"
	b.refilter()
	b.showSelected()
	if footer := plain(b.helpView()); !strings.Contains(footer, "(x) all description") || strings.Contains(footer, "workaround and") {
		t.Errorf("searched for what the workaround holds: footer %q", footer)
	}
}

// A footer too narrow for every hint drops search, the panes, the sources,
// refresh, and the full report before the fold, so x is still offered in a
// window short of all of those.
func TestNarrowFooterKeepsTheFold(t *testing.T) {
	report := twoFolds()
	report.Refresh = &fakeRefresher{}
	b := sized(newBrowser(report), 240, 40)
	const gap = 3
	full := lipgloss.Width(plain(b.helpView()))
	short := full
	for _, c := range []struct {
		drop hint
		gone string
	}{
		{keyHint("search", "/"), "(/) search"},
		{keyHint("switch pane", "tab"), "switch pane"},
		{keyHint("prev/next source", "[ ]"), "prev/next source"},
		{keyHint("refresh", "r"), "(r) refresh"},
		{keyHint("full report", "t"), "full report"},
	} {
		short -= c.drop.width() + gap
		footer := plain(sized(b, short, 40).helpView())
		if !strings.Contains(footer, "(x) all workaround and description") || strings.Contains(footer, c.gone) || !strings.HasSuffix(footer, "(q) quit") {
			t.Errorf("at %d columns of %d, short of %q: footer %q", short, full, c.gone, footer)
		}
	}
}

// The help of the fold key states the previews the browser folds at.
func TestFoldHelpStatesThePreviews(t *testing.T) {
	for _, want := range []string{foldKey + " shows whole", fmt.Sprintf("first %d lines", linesPreview), fmt.Sprintf("past its first %d.", textPreview)} {
		if !strings.Contains(FoldHelp, want) {
			t.Errorf("the help lacks %q: %s", want, FoldHelp)
		}
	}
}
