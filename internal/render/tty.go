// internal/render/tty.go

package render

import (
	"os"

	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/term"
)

// AtTerminal reports whether a person is at a terminal: standard input and
// output are both one. It decides every interactive view, the live progress
// display, the results browser, and a question, since each reads what the
// person types. A view chosen by its output alone has no input to read where
// the process has no controlling terminal, and on Windows with its input
// redirected it never ends. This file is the single TTY detection point in
// the tree.
func AtTerminal() bool {
	return stdinIsTerminal() && StdoutIsTerminal()
}

// StdoutIsTerminal reports whether standard output is attached to a
// terminal, which is all output that is only written, as the dataset
// progress rewritten in place, needs.
func StdoutIsTerminal() bool {
	return isTerminal(os.Stdout)
}

// StdoutWidth is the width, in columns, of the terminal standard output is
// attached to, or 0 when it is not a terminal or does not say. A line
// rewritten in place must fit it, since one that wraps cannot be rewritten.
func StdoutWidth() int {
	width, _, err := term.GetSize(os.Stdout.Fd())
	if err != nil {
		return 0
	}
	return width
}

// StdoutColors is the colors the terminal standard output is attached to
// shows, as the terminal, NO_COLOR, and TERM say: what Bubble Tea converts its
// views to, and what text colored outside them is converted to.
func StdoutColors() colorprofile.Profile {
	return colorprofile.Detect(os.Stdout, os.Environ())
}

// stdinIsTerminal reports whether standard input is attached to a terminal.
func stdinIsTerminal() bool {
	return isTerminal(os.Stdin)
}

// isTerminal asks the console or the terminal driver rather than testing for
// a character device, because the null device is one on every platform: a
// run redirected to it would otherwise open an interface that no key press
// can ever leave.
func isTerminal(f *os.File) bool {
	return term.IsTerminal(f.Fd())
}
