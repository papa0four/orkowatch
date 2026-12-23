// internal/render/tty_test.go

package render

import (
	"testing"

	"github.com/charmbracelet/colorprofile"
)

// The colors of standard output's terminal follow the environment as Bubble
// Tea reads it: NO_COLOR keeps text decoration and drops color, and a dumb
// terminal is given nothing it cannot draw. TTY_FORCE stands in for a
// terminal, since a test's output is not one.
func TestStdoutColorsHonorTheEnvironment(t *testing.T) {
	for name, tt := range map[string]struct {
		env  map[string]string
		want func(colorprofile.Profile) bool
	}{
		"a color terminal": {map[string]string{"TERM": "xterm-256color"}, func(p colorprofile.Profile) bool { return p > colorprofile.Ascii }},
		"NO_COLOR":         {map[string]string{"TERM": "xterm-256color", "NO_COLOR": "1"}, func(p colorprofile.Profile) bool { return p == colorprofile.Ascii }},
		"a dumb terminal":  {map[string]string{"TERM": "dumb"}, func(p colorprofile.Profile) bool { return p == colorprofile.NoTTY }},
	} {
		t.Run(name, func(t *testing.T) {
			for _, unset := range []string{"NO_COLOR", "CLICOLOR", "CLICOLOR_FORCE", "COLORTERM", "WT_SESSION", "TMUX"} {
				t.Setenv(unset, "")
			}
			t.Setenv("TTY_FORCE", "1")
			for key, value := range tt.env {
				t.Setenv(key, value)
			}
			if got := StdoutColors(); !tt.want(got) {
				t.Errorf("standard output shows %v", got)
			}
		})
	}
}
