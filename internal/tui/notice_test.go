// internal/tui/notice_test.go

package tui

import (
	"strings"
	"testing"

	"charm.land/lipgloss/v2"
)

const testNotice = "Not running with elevated privileges. Some details may be missing. For a complete report, run it again with sudo or as root."

// The notice is drawn whole under the banner, on every tab and over the full
// report, and a report with none is drawn as before.
func TestNoticeIsOnEveryScreen(t *testing.T) {
	report := sidebarReport(3)
	without := sized(newBrowser(report), 100, 30)
	report.Notice = testNotice
	b := sized(newBrowser(report), 100, 30)
	for range b.tabs {
		for _, screen := range []browser{b, press(b, "t")} {
			rows := strings.Split(plain(screen.render()), "\n")
			got := strings.Join(strings.Fields(rows[1]+" "+rows[2]), " ")
			if got != "! "+testNotice {
				t.Errorf("under the banner of tab %d: %q", b.active, got)
			}
		}
		b = press(b, "]")
	}
	if strings.Contains(without.render(), "elevated privileges") || len(without.notice()) != 0 {
		t.Error("a report with no notice states one")
	}
}

// With a notice of any length, the frame is no taller or wider than the
// window at any size it was no taller or wider without one, and one too short
// for the notice keeps its list.
func TestNoticeKeepsTheFrame(t *testing.T) {
	for _, text := range []string{testNotice, strings.Repeat("long ", 400), strings.Repeat("x", 900), "one\ntwo\x1b[2J"} {
		report := sidebarReport(3)
		plainFrames := newBrowser(report)
		report.Notice = text
		noticed := newBrowser(report)
		for width := 1; width <= 140; width += 7 {
			for height := 1; height <= 40; height++ {
				before, after := sized(plainFrames, width, height).render(), sized(noticed, width, height).render()
				if lipgloss.Height(after) > max(height, lipgloss.Height(before)) || lipgloss.Width(after) > max(width, lipgloss.Width(before)) {
					t.Fatalf("%.10q at %dx%d is drawn %dx%d, and %dx%d without it", text, width, height,
						lipgloss.Width(after), lipgloss.Height(after), lipgloss.Width(before), lipgloss.Height(before))
				}
				if strings.Contains(after, "\x1b[2J") {
					t.Fatal("the notice acts on the terminal")
				}
			}
		}
		if n := len(sized(noticed, 30, 40).notice()); n < 1 || n > noticeLines {
			t.Errorf("%.10q takes %d lines", text, n)
		}
	}
}
