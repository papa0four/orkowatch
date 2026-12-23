// internal/tui/model_test.go

package tui

import (
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/papa0four/orkowatch/internal/security/finding"
)

// The clock shows milliseconds, so a check that takes less than a second does
// not read as taking none.
func TestClock(t *testing.T) {
	cases := map[time.Duration]string{
		0:                                    "00:00.000",
		7 * time.Millisecond:                 "00:00.007",
		7*time.Second + 250*time.Millisecond: "00:07.250",
		61*time.Second + 999*time.Millisecond + 999*time.Microsecond: "01:01.999",
		75 * time.Minute: "75:00.000",
	}
	for d, want := range cases {
		if got := clock(d); got != want {
			t.Errorf("clock(%v) = %q, want %q", d, got, want)
		}
	}
}

// Each line of a text is cut to the width on its own, colored or not, so a
// line after the first keeps the whole width rather than what the first left.
func TestTruncateCutsEachLine(t *testing.T) {
	text := styleMuted.Render("first line of the text") + "\n" + styleMuted.Render("second line, which is the longer of the two")
	got := strings.Split(ansi.Strip(truncate(text, 30)), "\n")
	want := []string{"first line of the text", "second line, which is the lon…"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("truncate cut the lines to %q, want %q", got, want)
	}
}

// A task's row and a reason of several lines under it are drawn within the
// display's width, each line of the reason at the label's column.
func TestReasonOfSeveralLinesStaysInItsRow(t *testing.T) {
	m := newModel(Options{Tasks: []Task{{ID: "ssh", Label: "ssh"}}}, func() {})
	next, _ := m.Update(tea.WindowSizeMsg{Width: minWidth})
	next, _ = next.(model).Update(taskFinishedMsg{id: "ssh", outcome: Outcome{Result: finding.ResultError,
		Reason: "first line of the reason\nsecond line of the reason, running well past the window"}})
	m = next.(model)
	drawn := strings.Split(ansi.Strip(m.render()), "\n")
	at := slices.IndexFunc(drawn, func(line string) bool { return strings.Contains(line, "ssh") })
	if at < 0 || at+3 > len(drawn) {
		t.Fatalf("the row is not drawn:\n%s", strings.Join(drawn, "\n"))
	}
	lines := drawn[at : at+3]
	want := []string{"    first line of the reason", "    second line of the reason, running …"}
	if len(lines) != 3 || strings.TrimRight(lines[1], " ") != want[0] || lines[2] != want[1] {
		t.Fatalf("the reason is drawn as %q, want %q under the row", lines[1:], want)
	}
	for _, line := range lines {
		if width := ansi.StringWidth(line); width > minWidth {
			t.Errorf("the line %q is %d cells, past the display's %d", line, width, minWidth)
		}
	}
}
