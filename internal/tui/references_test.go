// internal/tui/references_test.go

package tui

import (
	"context"
	"strings"
	"testing"
	"time"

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

// A report is refused when two records of a tab share a key, or a reference
// names a tab it does not hold or a key that tab does not hold, and says
// which; one with no reference, and one whose references all lead somewhere,
// is not.
func TestReportCheck(t *testing.T) {
	if err := sidebarReport(2).check(); err != nil {
		t.Errorf("a report with no reference is refused: %v", err)
	}
	if err := referring().check(); err != nil {
		t.Errorf("a report whose references lead somewhere is refused: %v", err)
	}
	for name, c := range map[string]struct {
		spoil func(*Report)
		want  []string
	}{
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
		err := report.check()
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
	if len(b.report.Items) != 2 || len(b.report.Tabs) != 2 || b.report.Tabs[0].ID != TabSystem {
		t.Fatalf("the report shown was replaced: %d items, tabs %v", len(b.report.Items), b.report.Tabs)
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
		lines, spans := recordLines(record, width)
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
	lines, spans := recordLines(record, width)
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
