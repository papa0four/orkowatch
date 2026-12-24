// internal/elevation/notice.go

package elevation

import (
	"io"

	"github.com/papa0four/orkowatch/internal/render"
)

// Notice is what a report says of itself when the run that made it was not
// elevated: that details may be missing, and how to make a complete one on the
// platform it ran on. The report carries the words rather than the fact, so
// one opened on another system still gives the advice of its own.
type Notice struct {
	Statement string `json:"statement" yaml:"statement"`
	Advice    string `json:"advice" yaml:"advice"`
}

// Unelevated is the notice of a run that an elevated one would see more than,
// or nil for a run that is elevated already.
func Unelevated() *Notice { return noticeOf(AdministratorInEffect()) }

func noticeOf(administrator bool) *Notice {
	if administrator {
		return nil
	}
	return &Notice{Statement: "Not running with elevated privileges. Some details may be missing.", Advice: elevateAdvice}
}

// Text is the notice as one paragraph, or empty for none.
func (n *Notice) Text() string {
	if n == nil {
		return ""
	}
	return n.Statement + " " + n.Advice
}

// WriteText writes the notice and a blank line after it, at the head of a
// report, or nothing for none. Every text report that states it writes it here.
func (n *Notice) WriteText(w io.Writer) error {
	if n == nil {
		return nil
	}
	ew := render.NewErrWriter(w)
	ew.Printf("! %s\n  %s\n\n", n.Statement, n.Advice)
	return ew.Err()
}
