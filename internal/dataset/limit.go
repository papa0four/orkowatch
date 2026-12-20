// internal/dataset/limit.go

package dataset

import (
	"errors"
	"io"
)

// ErrPast means a source held more than the limit it was read within.
var ErrPast = errors.New("the data holds more than it may")

// Counted reads a source within a limit, and one byte past it, so that a
// source that ran past the limit can be told from one that ended at it, and
// counts what it read. Every dataset that bounds what its data expands to
// reads through it, so the bound is judged alike whatever the source.
type Counted struct {
	r     io.Reader
	limit int64
	n     int64
}

// Limited returns r read within limit.
func Limited(r io.Reader, limit int64) *Counted {
	return &Counted{r: io.LimitReader(r, limit+1), limit: limit}
}

// Read reads from the source within its limit and one byte past it, and
// counts what it read. The read that takes the byte past the limit returns
// ErrPast with it, and so does every read after, so a source that ran past
// its limit never ends as one that ended within it does. A reader that
// stops before the source ends is not told, and asks Past.
func (c *Counted) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.n += int64(n); c.Past() {
		return n, ErrPast
	}
	return n, err
}

// N is how much has been read.
func (c *Counted) N() int64 { return c.n }

// Past reports whether the source ran past the limit.
func (c *Counted) Past() bool { return c.n > c.limit }
