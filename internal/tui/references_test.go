// internal/tui/references_test.go

package tui

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// browseWait is how long a refusal by Browse is waited for.
const browseWait = 5 * time.Second

// Tabs the browser has no name for, so nothing here rests on a tab it knows.
const (
	tabShelves = "shelves"
	tabBooks   = "books"
)

// referring is a report of two tabs the browser has no name for: a shelf
// that leads to each of two books, the second by a line long enough to wrap.
func referring() Report {
	return Report{
		Title: "owatch all",
		Tabs: []Tab{
			{ID: tabShelves, Name: "Shelves", Records: []Record{
				{Title: "north wall", Fields: []SummaryLine{{Label: "room", Value: "reading room"}}, References: []ReferenceGroup{
					{Label: "books on it", References: []Reference{
						{Text: "atlas  folio", Tab: tabBooks, Key: "atlas"},
						{Text: "herbal  quarto  " + strings.Repeat("with a plate of every plant ", 6) + "bound in calf", Tab: tabBooks, Key: "herbal"},
					}},
				}},
				{Title: "south wall"},
			}},
			{ID: tabBooks, Name: "Books", Records: []Record{
				{Title: "An Atlas", Key: "atlas"},
				{Title: "A Herbal", Key: "herbal"},
				{Title: "A Psalter"},
			}},
		},
	}
}

// A report is refused when it holds no tab, two tabs share an identifier,
// two records of a tab share a key, or a reference names a tab it does not
// hold or a key that tab does not hold, and says which; one with no
// reference, and one whose references all lead somewhere, is not.
func TestReportCheck(t *testing.T) {
	if err := sidebarReport(2).Check(); err != nil {
		t.Errorf("a report with no reference is refused: %v", err)
	}
	if err := referring().Check(); err != nil {
		t.Errorf("a report whose references lead somewhere is refused: %v", err)
	}
	for name, c := range map[string]struct {
		spoil func(*Report)
		want  []string
	}{
		"no tab": {
			spoil: func(r *Report) { r.Tabs = nil },
			want:  []string{"no tab"},
		},
		"a tab with neither a record nor a note": {
			spoil: func(r *Report) { r.Tabs = append(r.Tabs, Tab{ID: "maps", Name: "Maps"}) },
			want:  []string{"Maps", "no record and no note"},
		},
		"a tab with records and a note": {
			spoil: func(r *Report) { r.Tabs[1].Note = "some were not read" },
			want:  []string{"Books", "records and a note"},
		},
		// The second tab holds every key the references name, so only the
		// identifier it shares with the first refuses the report.
		"two tabs with one identifier": {
			spoil: func(r *Report) {
				r.Tabs = append(r.Tabs, Tab{ID: tabBooks, Name: "More Books", Records: []Record{
					{Title: "Another Atlas", Key: "atlas"},
					{Title: "Another Herbal", Key: "herbal"},
				}})
			},
			want: []string{`"books"`, "two tabs"},
		},
		"two records with one key": {
			spoil: func(r *Report) { r.Tabs[1].Records[2].Key = "atlas" },
			want:  []string{"Books", `"atlas"`, "two records"},
		},
		"a tab the report does not hold": {
			spoil: func(r *Report) { r.Tabs[0].Records[0].References[0].References[1].Tab = "maps" },
			want:  []string{`"north wall"`, "Shelves", "herbal  quarto", `"maps"`, "does not hold"},
		},
		"a key the tab does not hold": {
			spoil: func(r *Report) { r.Tabs[0].Records[0].References[0].References[0].Key = "gazetteer" },
			want:  []string{`"north wall"`, "Shelves", "atlas  folio", `"gazetteer"`, `"books"`, "holds none"},
		},
		"a key held by another tab alone": {
			spoil: func(r *Report) {
				r.Tabs[0].Records[1].Key = "almanac"
				r.Tabs[0].Records[0].References[0].References[0].Key = "almanac"
			},
			want: []string{`"almanac"`, `"books"`, "holds none"},
		},
		"a reference with no key": {
			spoil: func(r *Report) { r.Tabs[0].Records[0].References[0].References[0].Key = "" },
			want:  []string{"atlas  folio", "holds none"},
		},
	} {
		report := referring()
		c.spoil(&report)
		err := report.Check()
		if err == nil {
			t.Errorf("%s: the report is not refused", name)
			continue
		}
		for _, want := range c.want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %q does not say %q", name, err, want)
			}
		}
	}
}

// Browse does not open a report with a reference that leads nowhere: it
// gives the check's error at once. A browser that opened would wait for a
// key, so the test gives it only so long to return.
func TestBrowseRefusesAReference(t *testing.T) {
	report := referring()
	report.Tabs[0].Records[0].References[0].References[0].Key = "gazetteer"
	refused := make(chan error, 1)
	go func() { refused <- Browse(report) }()
	select {
	case err := <-refused:
		if err == nil || !strings.Contains(err.Error(), `"gazetteer"`) {
			t.Fatalf("Browse gave %v", err)
		}
	case <-time.After(browseWait):
		t.Fatal("Browse opened the report")
	}
}

// A refresh whose report has a reference that leads nowhere fails as one
// that could not be fetched does: the results shown stay, under the label,
// the reason, and the footer of a failed refresh, until the next key.
func TestRefreshRefusesAReference(t *testing.T) {
	refresh := &fakeRefresher{fetch: func(context.Context, func(string)) (Report, error) {
		report := referring()
		report.Tabs[0].Records[0].References[0].References[0].Key = "gazetteer"
		return report, nil
	}}
	b := refreshable(refresh)
	b, cmd := pressing(b, "r")
	b, _ = settle(t, b, cmd)
	b, cmd = pressing(b, "y")
	b, _ = settle(t, b, cmd)
	screen := plain(b.render())
	if len(b.report.Tabs) != 3 || b.report.Tabs[1].ID != TabSystem {
		t.Fatalf("the report shown was replaced: tabs %v", b.report.Tabs)
	}
	for _, want := range []string{"The refresh failed:", `"gazetteer"`, "holds none with that key", "Refresh failed; any key returns to the results"} {
		if !strings.Contains(screen, want) {
			t.Errorf("the screen does not say %q:\n%s", want, screen)
		}
	}
	if b = press(b, "j"); strings.Contains(plain(b.render()), "efresh failed") || !strings.Contains(plain(b.render()), "a finding") {
		t.Errorf("the next key did not return to the results:\n%s", plain(b.render()))
	}
}

// A record's references are drawn after its fields, each group under its
// label and each reference on the lines its span names, wrapped or not, and
// no line is wider than the pane.
func TestRecordLinesDrawReferences(t *testing.T) {
	record := referring().Tabs[0].Records[0]
	for _, width := range []int{50, 200} {
		lines, spans, _ := recordLines(record, width, folding{})
		if len(spans) != 2 {
			t.Fatalf("width %d: %d spans, want one for each reference", width, len(spans))
		}
		label := spans[0].first - 1
		if got := plain(lines[label]); got != "books on it" || strings.TrimSpace(plain(lines[label-1])) != "" || !strings.Contains(plain(lines[label-2]), "reading room") {
			t.Errorf("width %d: the group is headed %q after %q", width, got, plain(lines[label-2]))
		}
		spansDraw(t, lines, spans, record.References[0].References)
		if spans[0].end != spans[1].first || spans[1].end != len(lines)-1 {
			t.Errorf("width %d: the spans %v do not follow one another to the detail's last line but one, %d", width, spans, len(lines)-2)
		}
		if wrapped := spans[1].end-spans[1].first > 1; wrapped != (width == 50) {
			t.Errorf("width %d: the long reference takes %d lines", width, spans[1].end-spans[1].first)
		}
		for _, line := range lines {
			if lipgloss.Width(line) > max(width-1, minWidth) {
				t.Errorf("width %d: the line %q is wider than the pane", width, plain(line))
			}
		}
	}
}

// spansDraw holds each span to its reference of want and to lines that read
// as the reference's text, however they are wrapped.
func spansDraw(t *testing.T, lines []string, spans []referenceSpan, want []Reference) {
	t.Helper()
	for i, span := range spans {
		drawn := strings.Join(strings.Fields(plain(strings.Join(lines[span.first:span.end], " "))), " ")
		if span.Reference != want[i] || drawn != strings.Join(strings.Fields(want[i].Text), " ") {
			t.Errorf("reference %d is drawn %q on lines %d to %d, want %q", i, drawn, span.first, span.end-1, want[i].Text)
		}
	}
}

// A record with no reference is drawn line for line as a record always was:
// its title, its subtitle, and each field under its label after an empty
// line, with one empty line at the end.
func TestRecordLinesWithoutReferences(t *testing.T) {
	record := Record{Title: "north wall", Subtitle: Plain("oak"), Fields: []SummaryLine{
		{Label: "room", Value: "reading room"},
		{Label: "holds", Value: "atlas\nherbal"},
	}}
	const width = 60
	wrap := detailWrap(width)
	want := styleText.Bold(true).Render(wrap.Render("north wall")) + "\n" + wrap.Render(styleMuted.Render("oak")) + "\n" +
		"\n" + styleMuted.Render("room") + "\n" + wrap.Render("reading room") + "\n" +
		"\n" + styleMuted.Render("holds") + "\n" + wrap.Render("atlas\nherbal") + "\n"
	lines, spans, _ := recordLines(record, width, folding{})
	if got := strings.Join(lines, "\n"); got != want || len(spans) != 0 {
		t.Errorf("the record is drawn\n%q\nwant\n%q\nwith %d spans", got, want, len(spans))
	}
}

// A search finds a record by the text of a reference and by a group's label,
// each key names its record, and a detail already drawn for the record and
// the width is left as it is.
func TestRecordPaneHoldsReferences(t *testing.T) {
	report := referring()
	p := newRecordPane(report.Tabs[0])
	for _, needle := range []string{"herbal  quarto", "bound in calf", "books on it"} {
		if p.refilter(needle); len(p.visible) != 1 || p.visible[0] != 0 {
			t.Errorf("a search for %q shows the records %v", needle, p.visible)
		}
	}
	books := newRecordPane(report.Tabs[1])
	if at, ok := books.keys["herbal"]; !ok || at != 1 || len(books.keys) != 2 {
		t.Errorf("the keys name %v", books.keys)
	}

	p.refilter("")
	p.detail.SetWidth(50)
	p.detail.SetHeight(4)
	p.show(4, 50)
	if len(p.spans) != 2 || p.shown != 0 {
		t.Fatalf("the detail holds record %d with %d spans", p.shown, len(p.spans))
	}
	p.detail.SetYOffset(3)
	drawn := &p.spans[0]
	if p.show(4, 50); &p.spans[0] != drawn || p.detail.YOffset() != 3 {
		t.Errorf("the same record at the same width was drawn again, at line %d", p.detail.YOffset())
	}
	if p.show(4, 200); &p.spans[0] == drawn || p.spans[1].end-p.spans[1].first != 1 {
		t.Errorf("another width did not draw the record again: the long reference takes %d lines", p.spans[1].end-p.spans[1].first)
	}
	p.cursor = 1
	if p.show(4, 200); p.shown != 1 || len(p.spans) != 0 {
		t.Errorf("another record left record %d and %d spans", p.shown, len(p.spans))
	}
}

// library is a report of two tabs the browser has no name for. The first
// shelf leads to each of the books, the fourth by a line that wraps, and to
// the second again under another label; the first book leads back to the
// other shelf, and to the second book, of its own tab. The books are filtered by binding, calf and cloth by turns,
// and the tab opens on calf.
func library(books int) Report {
	shelf := Record{Title: "north wall", Fields: []SummaryLine{{Label: "room", Value: "reading room"}, {Label: "wood", Value: "oak"}}}
	on := ReferenceGroup{Label: "books on it"}
	var records []Record
	for i := range books {
		key, binding := fmt.Sprintf("book%02d", i), []string{"calf", "cloth"}[i%2]
		text := key + "  " + binding
		if i == 3 {
			text += "  " + strings.Repeat("with a plate of every plant ", 6) + "and an index"
		}
		on.References = append(on.References, Reference{Text: text, Tab: tabBooks, Key: key})
		records = append(records, Record{Title: "Book " + key, Subtitle: Plain(binding), Key: key, Filters: [][]string{{binding}}})
	}
	records[0].References = []ReferenceGroup{{Label: "shelved on", References: []Reference{{Text: "south wall", Tab: tabShelves, Key: "south"}}},
		{Label: "bound with", References: []Reference{{Text: "book01", Tab: tabBooks, Key: "book01"}}}}
	shelf.References = []ReferenceGroup{on, {Label: "on loan", References: []Reference{{Text: "book01  cloth", Tab: tabBooks, Key: "book01"}}}}
	return Report{
		Title: "owatch all",
		Tabs: []Tab{
			{ID: tabShelves, Name: "Shelves", Records: []Record{shelf, {Title: "south wall", Key: "south"}}},
			{ID: tabBooks, Name: "Books", Records: records, Filters: []Filter{{Name: "binding", Options: []string{All, "calf", "cloth"}, Start: "calf"}}},
		},
	}
}

// librarian is the browser over library in a window of the given height, as
// the terminal's first message of its size leaves it.
func librarian(t *testing.T, books, height int) browser {
	t.Helper()
	report := library(books)
	if err := report.Check(); err != nil {
		t.Fatal(err)
	}
	m, _ := newBrowser(report).Update(tea.WindowSizeMsg{Width: 120, Height: height})
	return m.(browser)
}

// markedLines are the lines of the pane's detail drawn as the cursor's.
func markedLines(p *recordPane) []int {
	var marked []int
	for i, line := range strings.Split(p.detail.GetContent(), "\n") {
		if i < len(p.drawn) && line != p.drawn[i] {
			marked = append(marked, i)
		}
	}
	return marked
}

// spanLines are the lines span n of the pane's detail takes.
func spanLines(p *recordPane, n int) []int {
	var lines []int
	for i := p.spans[n].first; i < p.spans[n].end; i++ {
		lines = append(lines, i)
	}
	return lines
}

// Enter on a reference opens the tab it leads to on that record, its detail
// shown and the keyboard in that detail, between two tabs the browser has no
// name for; from the list esc goes to, the list, the search, and the filters
// work as they do when the tab is opened by its own key.
func TestFollowOpensTheRecord(t *testing.T) {
	b := librarian(t, 12, 40)
	b = pressCode(b, tea.KeyEnter)
	shelves := b.activePane()
	if ref, ok := shelves.selected(); !ok || ref.Key != "book00" || b.focus != focusDetail {
		t.Fatalf("in the detail the cursor is on %+v (%t), focus %v", ref, ok, b.focus)
	}
	b = pressCode(pressCode(b, tea.KeyDown), tea.KeyDown)
	b = pressCode(b, tea.KeyEnter)
	books := b.activePane()
	if b.tabs[b.active].id != tabBooks || b.focus != focusDetail || len(b.trail) != 1 {
		t.Fatalf("enter opened %q with focus %v and %d places kept", b.tabs[b.active].id, b.focus, len(b.trail))
	}
	if got := books.tab.Records[books.visible[books.cursor]].Key; got != "book02" || books.shown != books.visible[books.cursor] {
		t.Fatalf("the list is on %q and the detail holds record %d", got, books.shown)
	}
	if detail := plain(books.detail.View()); !strings.Contains(detail, "Book book02") {
		t.Errorf("the detail does not show the record:\n%s", detail)
	}
	if books.groups[0].option() != "calf" {
		t.Errorf("a record the list already showed moved the filter to %q", books.groups[0].option())
	}

	// From its list the tab is as if it had been reached there.
	b = pressCode(pressCode(b, tea.KeyEscape), tea.KeyDown)
	if got := books.tab.Records[books.visible[books.cursor]].Key; got != "book04" {
		t.Errorf("down in the list went to %q", got)
	}
	b = keep(b, "book10")
	if len(books.visible) != 1 || books.tab.Records[books.visible[0]].Key != "book10" {
		t.Errorf("a search shows %v", books.visible)
	}
	b = pressCode(b, tea.KeyEscape)
	b.focus = focusFilters
	b.filterCursor = len(b.tabs) + 2
	b = pressCode(b, tea.KeyEnter)
	if books.groups[0].option() != "cloth" || len(books.visible) != 6 {
		t.Errorf("the filter chose %q and shows %d books", books.groups[0].option(), len(books.visible))
	}
}

// After a reference is followed, the keys go to the detail of the record it
// opened: down moves from its first reference to its next and the list stays
// on the record, the footer names the list and the way back, and esc goes to
// the list on the record.
func TestFollowKeysTheDetail(t *testing.T) {
	b := librarian(t, 12, 40)
	b = pressCode(pressCode(b, tea.KeyEnter), tea.KeyEnter)
	books := b.activePane()
	opened := books.visible[books.cursor]
	if ref, ok := books.selected(); !ok || ref.Key != "south" {
		t.Fatalf("the record opened has the cursor on %+v (%t), want its first reference", ref, ok)
	}
	if hints := plain(b.helpView()); !strings.Contains(hints, "(esc) list") || !strings.Contains(hints, "(backspace) back") {
		t.Errorf("the detail's hints name no way to the list or back:\n%s", hints)
	}
	b = pressCode(b, tea.KeyDown)
	if ref, ok := books.selected(); !ok || ref.Key != "book01" {
		t.Errorf("down in the record opened left the cursor on %+v (%t), want its next reference", ref, ok)
	}
	for range 2 {
		b = pressCode(b, tea.KeyDown)
	}
	if books.visible[books.cursor] != opened || books.shown != opened || b.focus != focusDetail {
		t.Fatalf("down after the reference left the list on record %d and the detail on %d, focus %v, want both on %d", books.visible[books.cursor], books.shown, b.focus, opened)
	}
	b = pressCode(b, tea.KeyEscape)
	if b.focus != focusList || books.visible[books.cursor] != opened || books.shown != opened {
		t.Errorf("esc left focus %v with the list on record %d, want the list on %d", b.focus, books.visible[books.cursor], opened)
	}
}

// A reference to a rule opens the Findings tab on its record, with the
// filter that hid it set to show it, and backspace returns to the record the
// reference was followed from, on that reference.
func TestFollowOpensAFinding(t *testing.T) {
	report := sidebarReport(3)
	report.Tabs[0].Filters[0].Start = "critical"
	report.Tabs[1] = Tab{ID: TabSystem, Name: "System", Records: []Record{
		{Title: "the host", References: []ReferenceGroup{{Label: "rules that rest on it", References: []Reference{
			{Text: "check1.rule", Tab: TabFindings, Key: "check1.rule"},
		}}}},
		{Title: "another host"},
	}}
	if err := report.Check(); err != nil {
		t.Fatal(err)
	}
	b := sized(newBrowser(report), 150, 40)
	if rules := b.activePane(); len(rules.visible) != 0 {
		t.Fatalf("the severity filter shows %d rules", len(rules.visible))
	}

	b = pressCode(press(b, "2"), tea.KeyEnter)
	b = pressCode(b, tea.KeyEnter)
	rules := b.activePane()
	if b.tabs[b.active].id != TabFindings || b.focus != focusDetail || len(b.trail) != 1 || len(rules.visible) != 3 {
		t.Fatalf("enter opened %q with focus %v, %d places kept, and %d rules listed", b.tabs[b.active].id, b.focus, len(b.trail), len(rules.visible))
	}
	if got := rules.tab.Records[rules.visible[rules.cursor]].Key; got != "check1.rule" || rules.shown != rules.visible[rules.cursor] {
		t.Fatalf("the list is on %q and the detail holds record %d", got, rules.shown)
	}
	if detail := plain(rules.detail.View()); !strings.Contains(detail, "HIGH  check1  check1.rule") || rules.groups[0].options[rules.groups[0].chosen] != All {
		t.Errorf("the severity filter is at %q and the detail shows:\n%s", rules.groups[0].options[rules.groups[0].chosen], detail)
	}

	b = pressCode(b, tea.KeyBackspace)
	if ref, ok := b.activePane().selected(); b.tabs[b.active].id != TabSystem || b.focus != focusDetail || !ok || ref.Key != "check1.rule" || len(b.trail) != 0 {
		t.Errorf("backspace left tab %q, focus %v, on %+v (%t), %d places kept", b.tabs[b.active].id, b.focus, ref, ok, len(b.trail))
	}
}

// A reference whose record a filter hides, or a kept search, still opens on
// it: the filter goes to the option that admits every record and the search
// is cleared.
func TestFollowAdmitsAHiddenRecord(t *testing.T) {
	b := librarian(t, 12, 40)
	b = pressCode(pressCode(b, tea.KeyEnter), tea.KeyDown)
	b = pressCode(b, tea.KeyEnter)
	books := b.activePane()
	if got := books.tab.Records[books.visible[books.cursor]].Key; got != "book01" || books.groups[0].options[books.groups[0].chosen] != All {
		t.Fatalf("a cloth book under the calf filter opened on %q with the filter at %q", got, books.groups[0].options[books.groups[0].chosen])
	}

	b = librarian(t, 12, 40)
	b = keep(press(b, "2"), "book08")
	b = pressCode(press(b, "1"), tea.KeyEnter)
	b = pressCode(b, tea.KeyEnter)
	books = b.activePane()
	if got := books.tab.Records[books.visible[books.cursor]].Key; got != "book00" || b.query != "" {
		t.Fatalf("under a kept search for another book the tab opened on %q with the search %q", got, b.query)
	}
	if books.groups[0].option() != "calf" {
		t.Errorf("a filter that showed the record went to %q when the search was cleared", books.groups[0].option())
	}

	// A reference to a record of the same tab opens on it too, from the
	// detail the last reference left the keyboard in.
	b = pressCode(pressCode(b, tea.KeyDown), tea.KeyEnter)
	if got := books.tab.Records[books.visible[books.cursor]].Key; got != "book01" || b.focus != focusDetail || len(b.trail) != 2 {
		t.Fatalf("a reference within the tab opened %q with focus %v and %d places kept", got, b.focus, len(b.trail))
	}

	b = librarian(t, 12, 40)
	b = keep(press(b, "2"), "book")
	b = pressCode(press(b, "1"), tea.KeyEnter)
	b = pressCode(b, tea.KeyEnter)
	if b.query != "book" {
		t.Errorf("a kept search that shows the record was changed to %q", b.query)
	}
}

// A filter with no option that admits every record goes to the record's own
// option, and a report with a keyed record that no option of such a filter
// shows is refused.
func TestAdmitWithoutAll(t *testing.T) {
	report := library(4)
	report.Tabs[1].Filters[0].Options = []string{"calf", "cloth"}
	if err := report.Check(); err != nil {
		t.Fatalf("a filter that shows every keyed record under an option is refused: %v", err)
	}
	p := newRecordPane(report.Tabs[1])
	p.admit(1)
	if p.groups[0].option() != "cloth" {
		t.Errorf("the filter went to %q", p.groups[0].option())
	}
	p.admit(3)
	if p.groups[0].option() != "cloth" {
		t.Errorf("a filter that showed the record went to %q", p.groups[0].option())
	}

	report.Tabs[1].Records[1].Filters = [][]string{{"vellum"}}
	err := report.Check()
	if err == nil || !strings.Contains(err.Error(), `"Book book01"`) || !strings.Contains(err.Error(), `"binding"`) {
		t.Errorf("a keyed record no option shows gave %v", err)
	}
	report.Tabs[1].Filters[0].Spares = "rare"
	report.Tabs[1].Records[1].Band = "rare"
	if err := report.Check(); err != nil {
		t.Errorf("a record of the band the filter spares is refused: %v", err)
	}
}

// Backspace returns to the record a reference was followed from, with the
// keyboard in its detail, on the reference and at the line it was left at;
// places are returned to last first; and with none kept it does nothing.
func TestBackReturnsToThePlace(t *testing.T) {
	b := librarian(t, 12, 22)
	if b = pressCode(b, tea.KeyBackspace); b.active != 0 || b.focus != focusList || len(b.trail) != 0 {
		t.Fatalf("backspace with no place kept left tab %d, focus %v", b.active, b.focus)
	}
	b = pressCode(b, tea.KeyEnter)
	for range 9 {
		b = pressCode(b, tea.KeyDown)
	}
	shelves := b.activePane()
	left, offset := shelves.reference, shelves.detail.YOffset()
	if left != 9 || offset == 0 {
		t.Fatalf("nine steps left the cursor on reference %d with the detail at line %d", left, offset)
	}
	b = pressCode(b, tea.KeyEnter)
	if hints := plain(b.helpView()); !strings.Contains(hints, "(backspace) back") {
		t.Errorf("the hints name no way back:\n%s", hints)
	}

	// From the book reached, by its list to the first book, and from it to
	// its shelf.
	b = pressCode(pressCode(b, tea.KeyEscape), tea.KeyHome)
	b = pressCode(pressCode(b, tea.KeyEnter), tea.KeyEnter)
	if got := b.activePane().tab.Records[b.activePane().shown].Key; got != "south" || len(b.trail) != 2 {
		t.Fatalf("the second reference opened %q with %d places kept", got, len(b.trail))
	}

	b = pressCode(b, tea.KeyBackspace)
	books := b.activePane()
	if b.tabs[b.active].id != tabBooks || books.tab.Records[books.shown].Key != "book00" || b.focus != focusDetail || len(b.trail) != 1 {
		t.Fatalf("the first backspace left tab %q, focus %v, %d places", b.tabs[b.active].id, b.focus, len(b.trail))
	}
	if ref, ok := books.selected(); !ok || ref.Key != "south" {
		t.Errorf("the cursor came back on %+v (%t)", ref, ok)
	}
	b = pressCode(b, tea.KeyBackspace)
	if b.tabs[b.active].id != tabShelves || b.focus != focusDetail || shelves.reference != left || shelves.detail.YOffset() != offset || len(b.trail) != 0 {
		t.Fatalf("the second backspace left tab %q, focus %v, reference %d, line %d", b.tabs[b.active].id, b.focus, shelves.reference, shelves.detail.YOffset())
	}
	if got := markedLines(shelves); !slices.Equal(got, spanLines(shelves, left)) {
		t.Errorf("the lines %v are drawn as the cursor's, want %v", got, spanLines(shelves, left))
	}
	if hints := plain(b.helpView()); strings.Contains(hints, "backspace") {
		t.Errorf("the hints name a way back with no place kept:\n%s", hints)
	}
}

// Going back to a record whose fields were shown whole shows them whole
// again, so the line and the reference are the ones left; one left folded
// comes back folded.
func TestBackKeepsTheFold(t *testing.T) {
	r := footerReport()
	leads := &r.Tabs[0].Records[0]
	leads.Fields = r.Tabs[0].Records[1].Fields
	for _, whole := range []bool{true, false} {
		b := pressAll(sized(newBrowser(r), footerWidth, 30), "enter")
		if whole {
			b = pressAll(b, foldKey)
		}
		p := b.activePane()
		p.detail.SetYOffset(p.spans[40].first)
		b.keyReferences()
		left, offset := p.reference, p.detail.YOffset()
		if left < 0 || offset == 0 {
			t.Fatalf("shown whole %t: the cursor is on reference %d at line %d", whole, left, offset)
		}
		b = pressAll(b, "enter", "backspace")
		if b.active != 0 || p.fold.whole != whole || p.reference != left || p.detail.YOffset() != offset {
			t.Errorf("shown whole %t: back on tab %d, whole %t, reference %d of %d, line %d of %d",
				whole, b.active, p.fold.whole, p.reference, left, p.detail.YOffset(), offset)
		}
	}
}

// detailWalk records what a walk through a pane's detail has shown: each
// line that was in view and each reference the cursor was on.
type detailWalk struct {
	p    *recordPane
	seen []bool
	on   []bool
}

// look records the detail as it stands after key and holds it to what every
// frame keeps: the cursor's reference in view, and drawn as the cursor's on
// every line it takes and on no other.
func (w detailWalk) look(t *testing.T, key string) {
	t.Helper()
	p := w.p
	top, end := p.detail.YOffset(), min(p.detail.YOffset()+p.detail.Height(), len(p.drawn))
	for i := top; i < end; i++ {
		w.seen[i] = true
	}
	var want []int
	if p.reference >= 0 {
		w.on[p.reference] = true
		want = spanLines(p, p.reference)
		if span := p.spans[p.reference]; span.first >= end || span.end <= top {
			t.Fatalf("%s: the cursor's reference %d is on lines %d to %d, outside lines %d to %d", key, p.reference, span.first, span.end-1, top, end-1)
		}
	}
	if got := markedLines(p); !slices.Equal(got, want) {
		t.Fatalf("%s: the lines %v are drawn as the cursor's, want %v", key, got, want)
	}
}

// Up and down bring every line of a detail taller than its pane into view
// and put the cursor on every reference, each way by itself and at several
// heights, a pane of one line among them; the cursor's reference is always
// in view and is drawn as the cursor's on every line it takes, and on no
// other.
func TestDetailCursorReachesEveryReference(t *testing.T) {
	for _, height := range []int{9, 10, 14, 18, 26} {
		b := librarian(t, 12, height)
		b = pressCode(b, tea.KeyEnter)
		p := b.activePane()
		walk := detailWalk{p: p, seen: make([]bool, len(p.drawn)), on: make([]bool, len(p.spans))}
		walk.look(t, "enter")
		for _, key := range []rune{tea.KeyDown, tea.KeyUp} {
			name := fmt.Sprintf("height %d, %s", height, tea.KeyPressMsg{Code: key}.String())
			for range 3 * len(p.drawn) {
				b = pressCode(b, key)
				walk.look(t, name)
			}
			if slices.Contains(walk.seen, false) || slices.Contains(walk.on, false) {
				t.Errorf("%s: lines seen %v, references the cursor was on %v", name, walk.seen, walk.on)
			}
			clear(walk.seen)
			clear(walk.on)
			walk.look(t, name)
		}
		// At the top the cursor is on the first reference where the pane is
		// tall enough to hold it, and on none where it is not.
		want := -1
		if p.spans[0].first < p.detail.Height() {
			want = 0
		}
		if p.detail.YOffset() != 0 || p.reference != want {
			t.Errorf("height %d: up came to rest at line %d on reference %d, want %d", height, p.detail.YOffset(), p.reference, want)
		}
	}
}

// A reference scrolled out of view is not the one enter follows: the cursor
// goes to the nearest in view, and with none in view enter follows nothing.
func TestEnterFollowsOnlyAReferenceInView(t *testing.T) {
	b := librarian(t, 12, 18)
	b = pressCode(b, tea.KeyEnter)
	p := b.activePane()
	b = pressCode(b, tea.KeyEnd)
	top := p.detail.YOffset()
	if p.reference <= 0 || p.spans[p.reference].end <= top || p.spans[p.reference-1].end > top {
		t.Fatalf("at the end the cursor is on reference %d, not the first in view, with the detail at line %d", p.reference, top)
	}
	if ref, ok := p.selected(); !ok || ref != p.spans[p.reference].Reference {
		t.Fatalf("enter would follow %+v (%t)", ref, ok)
	}
	b = pressCode(b, tea.KeyPgUp)
	top = p.detail.YOffset()
	if p.reference < 0 || p.spans[p.reference].first >= top+p.detail.Height() || p.spans[p.reference+1].first < top+p.detail.Height() {
		t.Fatalf("a page up left the cursor on reference %d, not the last in view, with the detail at line %d", p.reference, top)
	}

	// A pane of one line at the top of the detail holds no reference.
	p.detail.SetHeight(1)
	p.detail.SetYOffset(0)
	p.key(true)
	if _, ok := p.selected(); ok || len(markedLines(p)) != 0 {
		t.Fatalf("with no reference in view the cursor is on %d", p.reference)
	}
	if b = pressCode(b, tea.KeyEnter); b.tabs[b.active].id != tabShelves || len(b.trail) != 0 {
		t.Errorf("enter with no reference in view opened %q", b.tabs[b.active].id)
	}

	// A list the search leaves empty has no record, and so no reference.
	b = librarian(t, 12, 40)
	b = pressCode(pressCode(b, tea.KeyEnter), tea.KeyEscape)
	b = pressCode(keep(b, "no such shelf"), tea.KeyEnter)
	p = b.activePane()
	if _, ok := p.selected(); ok || b.focus != focusDetail || !strings.Contains(plain(p.detail.View()), "nothing matches the search") {
		t.Fatalf("with no record listed the cursor is on reference %d and the detail shows:\n%s", p.reference, plain(p.detail.View()))
	}
	if b = pressCode(b, tea.KeyEnter); b.tabs[b.active].id != tabShelves || len(b.trail) != 0 {
		t.Errorf("enter with no record listed opened %q", b.tabs[b.active].id)
	}
}

// The cursor's reference is drawn as the cursor's only while the detail has
// the keyboard, and the hints then name enter; a tab that is its detail alone
// has the keyboard there whenever the left pane does not.
func TestReferenceCursorFollowsTheKeyboard(t *testing.T) {
	b := librarian(t, 12, 40)
	p := b.activePane()
	if len(markedLines(p)) != 0 || strings.Contains(plain(b.helpView()), "(enter) open") {
		t.Fatalf("with the keyboard in the list the lines %v are drawn as the cursor's", markedLines(p))
	}
	b = pressCode(b, tea.KeyEnter)
	if !slices.Equal(markedLines(p), spanLines(p, 0)) || !strings.Contains(plain(b.helpView()), "(enter) open") {
		t.Fatalf("in the detail the lines %v are drawn as the cursor's; hints:\n%s", markedLines(p), plain(b.helpView()))
	}
	for name, leave := range map[string]func(browser) browser{
		"esc":             func(b browser) browser { return pressCode(b, tea.KeyEscape) },
		"tab":             func(b browser) browser { return pressCode(b, tea.KeyTab) },
		"the search":      func(b browser) browser { return press(b, "/") },
		"the full report": func(b browser) browser { return press(b, "t") },
	} {
		if after := leave(b); len(markedLines(p)) != 0 {
			t.Errorf("after %s, focus %v, the lines %v are still drawn as the cursor's", name, after.focus, markedLines(p))
		}
		pressCode(b, tea.KeyDown)
		pressCode(b, tea.KeyUp)
		if !slices.Equal(markedLines(p), spanLines(p, 0)) {
			t.Fatalf("after %s and back the lines %v are drawn as the cursor's", name, markedLines(p))
		}
	}

	// The cursor is drawn again when the window's width draws the detail
	// again.
	if _, _ = b.Update(tea.WindowSizeMsg{Width: 100, Height: 40}); p.width == 93 || !slices.Equal(markedLines(p), spanLines(p, 0)) {
		t.Fatalf("at another width, %d, the lines %v are drawn as the cursor's, want %v", p.width, markedLines(p), spanLines(p, 0))
	}

	// One record alone is shown whole, and its detail has the keyboard from
	// the start.
	report := library(4)
	report.Tabs[0].Records = report.Tabs[0].Records[:1]
	report.Tabs[1].Records[0].References = nil
	m, _ := newBrowser(report).Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	b = m.(browser)
	alone := b.activePane()
	if !alone.listless() || !slices.Equal(markedLines(alone), spanLines(alone, 0)) {
		t.Fatalf("a record shown whole has the lines %v drawn as the cursor's", markedLines(alone))
	}
	b.focus = focusFilters
	if b = pressCode(b, tea.KeyDown); len(markedLines(alone)) != 0 {
		t.Errorf("with the keyboard in the left pane the lines %v are drawn as the cursor's", markedLines(alone))
	}
	b.focus = focusList
	if b = pressCode(pressCode(b, tea.KeyDown), tea.KeyEnter); b.tabs[b.active].id != tabBooks {
		t.Errorf("enter on the record shown whole opened %q", b.tabs[b.active].id)
	}
	if b = press(b, "1"); !strings.Contains(plain(b.helpView()), "(backspace) back") {
		t.Errorf("on the record shown whole, with a place kept, the hints name no way back:\n%s", plain(b.helpView()))
	}
}

// A step brings all of the reference it goes to into view, by its first line
// where the pane is too short for all of it, and the cursor of one record is
// not kept for the next.
func TestStepRevealsTheReference(t *testing.T) {
	report := library(12)
	report.Tabs[0].Records[1].References = []ReferenceGroup{{Label: "books on it", References: []Reference{
		{Text: "book00", Tab: tabBooks, Key: "book00"}, {Text: "book01", Tab: tabBooks, Key: "book01"},
	}}}
	p := newRecordPane(report.Tabs[0])
	p.refilter("")
	p.detail.SetWidth(60)
	wrapped := func() referenceSpan { return p.spans[3] }
	for _, c := range []struct {
		name         string
		height, from int
		by           int
		want         func() int
	}{
		{"down to a wrapped reference below the pane", 6, 2, 1, func() int { return wrapped().end - 6 }},
		{"down to one taller than the pane", 2, 2, 1, func() int { return wrapped().first }},
		{"up to a wrapped reference above the pane", 6, 4, -1, func() int { return wrapped().first }},
		{"up to one taller than the pane", 2, 4, -1, func() int { return wrapped().end - 2 }},
	} {
		p.shown = -1
		p.detail.SetHeight(c.height)
		p.show(4, 60)
		if lines := wrapped().end - wrapped().first; lines < 3 || lines > 5 {
			t.Fatalf("the fourth reference takes %d lines, which these panes of 2 and 6 lines do not test", lines)
		}
		p.reference = c.from
		at := p.spans[c.from].end - c.height
		if c.by < 0 {
			at = p.spans[c.from].first
		}
		p.detail.SetYOffset(at)
		if !p.step(c.by) || p.reference != 3 || p.detail.YOffset() != c.want() {
			t.Errorf("%s: the cursor is on reference %d with the detail at line %d, want line %d", c.name, p.reference, p.detail.YOffset(), c.want())
		}
	}

	p.detail.SetHeight(10)
	p.key(true)
	p.cursor = 1
	p.show(4, 60)
	p.key(true)
	if ref, ok := p.selected(); p.reference != 0 || !ok || ref.Key != "book00" {
		t.Errorf("another record's detail opened with the cursor on reference %d", p.reference)
	}
}

// A record with no reference scrolls line for line as its viewport does, and
// enter in its detail does nothing.
func TestDetailWithoutReferencesScrolls(t *testing.T) {
	report := library(4)
	var fields []SummaryLine
	for i := range 30 {
		fields = append(fields, SummaryLine{Label: fmt.Sprintf("field%d", i), Value: "value"})
	}
	report.Tabs[0].Records[1].Fields = fields
	m, _ := newBrowser(report).Update(tea.WindowSizeMsg{Width: 120, Height: 20})
	b := pressCode(pressCode(m.(browser), tea.KeyDown), tea.KeyEnter)
	p := b.activePane()
	want := 0
	for _, step := range []struct {
		key  rune
		move func(height, limit int) int
	}{
		{tea.KeyDown, func(int, int) int { return want + 1 }},
		{tea.KeyDown, func(int, int) int { return want + 1 }},
		{tea.KeyPgDown, func(height, limit int) int { return min(want+height, limit) }},
		{tea.KeyUp, func(int, int) int { return want - 1 }},
		{tea.KeyEnd, func(_, limit int) int { return limit }},
		{tea.KeyEnter, func(int, int) int { return want }},
		{tea.KeyHome, func(int, int) int { return 0 }},
	} {
		b = pressCode(b, step.key)
		want = step.move(p.detail.Height(), len(p.drawn)-p.detail.Height())
		if p.detail.YOffset() != want || len(markedLines(p)) != 0 || b.focus != focusDetail || b.active != 0 {
			t.Fatalf("after %s the detail is at line %d, want %d; focus %v", tea.KeyPressMsg{Code: step.key}.String(), p.detail.YOffset(), want, b.focus)
		}
	}
}
