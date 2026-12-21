// internal/tui/safe_test.go

package tui

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/security/finding"
)

// acting is text a terminal would act on: it clears the screen.
const acting = "x\x1b[2J"

// fill sets every string v holds to acting, with one element in every slice
// and one entry in every map, so a field added to a type the browser is
// given is filled without the test naming it.
func fill(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		v.SetString(acting)
	case reflect.Struct:
		for i := range v.NumField() {
			fill(v.Field(i))
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0))
	case reflect.Map:
		key, value := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fill(key)
		fill(value)
		v.Set(reflect.MakeMap(v.Type()))
		v.SetMapIndex(key, value)
	}
}

// acts lists where v holds a string a terminal would act on.
func acts(v reflect.Value, at string) []string {
	var found []string
	switch v.Kind() {
	case reflect.String:
		if strings.ContainsRune(v.String(), '\x1b') {
			found = append(found, at)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			found = append(found, acts(v.Field(i), at+"."+v.Type().Field(i).Name)...)
		}
	case reflect.Slice:
		for i := range v.Len() {
			found = append(found, acts(v.Index(i), at+"[]")...)
		}
	case reflect.Map:
		for _, key := range v.MapKeys() {
			found = append(found, acts(key, at+" key")...)
			found = append(found, acts(v.MapIndex(key), at+" value")...)
		}
	}
	return found
}

// Every string of what the browser and the progress display are given is
// made safe, whatever field holds it: none of a report, a run's options, or
// a task's outcome can carry a control character to the terminal, and what
// was given is left as it was. A task's ID alone is kept: reports arrive
// under it, and it is never drawn.
func TestEverythingGivenIsMadeSafe(t *testing.T) {
	var report Report
	fill(reflect.ValueOf(&report).Elem())
	if got := acts(reflect.ValueOf(report.safe()), "Report"); len(got) > 0 {
		t.Errorf("a report made safe still acts on the terminal at %v", got)
	}
	if got := acts(reflect.ValueOf(report), "Report"); len(got) == 0 || report.Tabs[0].Records[0].Fields[0].Lines[0] != acting {
		t.Errorf("making a report safe changed the report given: %v", got)
	}

	var opts Options
	fill(reflect.ValueOf(&opts).Elem())
	if got := acts(reflect.ValueOf(opts.safe()), "Options"); !slices.Equal(got, []string{"Options.Tasks[].ID"}) {
		t.Errorf("options made safe still act on the terminal at %v, where only a task's ID may be kept", got)
	}
	var outcome Outcome
	fill(reflect.ValueOf(&outcome).Elem())
	if got := acts(reflect.ValueOf(outcome.safe()), "Outcome"); len(got) > 0 {
		t.Errorf("an outcome made safe still acts on the terminal at %v", got)
	}
}

// Names matched against each other still match once made safe: a record
// falls under the option of its filter, its band is the one alerted and
// spared, and a reference leads to its record.
func TestSafeNamesStillMatch(t *testing.T) {
	report := Report{Start: acting, Tabs: []Tab{{
		ID: acting, Name: "Shelves", Alert: acting,
		Filters: []Filter{{Name: "shelf", Options: []string{acting}, Start: acting, Spares: acting}},
		Records: []Record{{
			Title: "atlas", Key: acting, Band: acting, Filters: [][]string{{acting}},
			References: []ReferenceGroup{{Label: "see", References: []Reference{{Text: "itself", Tab: acting, Key: acting}}}},
		}},
	}}}.safe()
	tab := report.Tabs[0]
	record, filter, ref := tab.Records[0], tab.Filters[0], tab.Records[0].References[0].References[0]
	switch {
	case report.Start != tab.ID, ref.Tab != tab.ID, ref.Key != record.Key:
		t.Errorf("the tab %q is opened as %q and referred to as %q, its record %q as %q", tab.ID, report.Start, ref.Tab, record.Key, ref.Key)
	case filter.Options[0] != record.Filters[0][0], filter.Start != filter.Options[0]:
		t.Errorf("the option %q starts as %q and holds a record under %q", filter.Options[0], filter.Start, record.Filters[0][0])
	case record.Band != tab.Alert, record.Band != filter.Spares:
		t.Errorf("the band %q is alerted as %q and spared as %q", record.Band, tab.Alert, filter.Spares)
	}
	if err := report.Check(); err != nil {
		t.Errorf("the report made safe is refused: %v", err)
	}
}

// The browser draws nothing a terminal would act on, in the list, the
// detail, the filters, the summary, a tab's note, or the full report, and a
// value of several lines keeps them.
func TestBrowserDrawsNothingThatActs(t *testing.T) {
	report := Report{
		Title: acting, Host: acting, When: acting, Text: "first\n" + acting + "\nlast",
		Summary: []SummaryLine{{Label: acting, Value: acting}},
		Tabs: []Tab{
			{ID: TabFindings, Name: "Findings", Filters: []Filter{{Name: acting, Options: []string{All, acting}}},
				Records: []Record{{
					Title: acting, Subtitle: Line{{Text: acting}}, Band: acting, Filters: [][]string{{acting}},
					Fields: []SummaryLine{{Label: acting, Value: "one\n" + acting + "\nthree"}, {Label: "lines", Lines: []string{acting}}},
				}}},
			{ID: TabSockets, Name: "Sockets", Note: acting},
		},
	}
	b := sized(newBrowser(report), 160, 48)
	screens := []string{b.render()}
	b = press(b, "s")
	screens = append(screens, b.render())
	b = press(b, "t")
	screens = append(screens, b.render())
	for i, screen := range screens {
		if strings.Contains(plain(screen), "\x1b") {
			t.Errorf("screen %d holds an escape the browser did not write:\n%q", i, plain(screen))
		}
	}
	if first := plain(screens[0]); !strings.Contains(first, `"x\x1b[2J"`) || !strings.Contains(first, "one") || !strings.Contains(first, "three") {
		t.Errorf("the detail does not show the value quoted between its other lines:\n%s", first)
	}
}

// What a refresh says is drawn safe: its plan, its progress, and why it
// failed.
func TestRefreshSaysNothingThatActs(t *testing.T) {
	refresh := &fakeRefresher{fetch: func(_ context.Context, line func(string)) (Report, error) {
		line(acting)
		return Report{}, errors.New("first\n" + acting)
	}}
	b := refreshable(refresh)
	b, _ = pressing(b, "r")
	next, _, _ := b.onRefreshMsg(plannedMsg{plan: []string{acting}})
	b = next.(browser)
	if b.refreshing.plan[0] != `"x\x1b[2J"` {
		t.Errorf("the plan is held as %q", b.refreshing.plan)
	}
	fetching := b
	fetching.refreshing.phase = refreshFetching
	next, _, _ = fetching.onRefreshMsg(progressMsg{line: acting})
	if got := next.(browser).refreshing.progress; got != `"x\x1b[2J"` {
		t.Errorf("the progress is held as %q", got)
	}
	b, cmd := pressing(b, "y")
	b, _ = settle(t, b, cmd)
	if b.refreshing.failed != "first\n"+`"x\x1b[2J"` {
		t.Errorf("the failure is held as %q", b.refreshing.failed)
	}
	if screen := plain(b.render()); strings.Contains(screen, "\x1b") {
		t.Errorf("the failed refresh holds an escape:\n%q", screen)
	}
}

// The progress display holds nothing that acts: its title, a task's label
// and note, and why a task ended as it did, with the findings it gave.
func TestProgressHoldsNothingThatActs(t *testing.T) {
	m := newModel(Options{Title: acting, Tasks: []Task{{ID: "a", Label: acting}}}, func() {})
	next, _ := m.Update(taskProgressMsg{id: "a", note: acting})
	m = next.(model)
	next, _ = m.Update(taskFinishedMsg{id: "a", outcome: Outcome{Result: finding.ResultError, Reason: acting, Findings: []Finding{{Severity: acting, Title: acting}}}})
	m = next.(model)
	row := m.rows[0]
	for name, got := range map[string]string{
		"title": m.title, "label": row.Label, "note": row.note, "reason": row.outcome.Reason,
		"finding": row.outcome.Findings[0].Title, "feed": m.feed[0].Title, "feed task": m.feed[0].task,
	} {
		if got != `"x\x1b[2J"` {
			t.Errorf("the %s is held as %q", name, got)
		}
	}
	var lines strings.Builder
	newLineReporter(Options{Lines: &lines, Tasks: []Task{{ID: "a", Label: acting}}}).Start("a")
	if strings.Contains(lines.String(), "\x1b") {
		t.Errorf("the plain progress line holds an escape: %q", lines.String())
	}
}
