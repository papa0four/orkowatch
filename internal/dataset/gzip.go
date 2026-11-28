// internal/dataset/gzip.go

package dataset

import (
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
)

// Gzipped is data kept as one gzip member, read within a limit on what it
// expands to. Every dataset that keeps its data compressed reads it here, so
// a member that expands past its limit, is damaged or cut short, or is
// followed by more data is refused alike whatever the dataset.
type Gzipped struct {
	what       string
	limit      int64
	compressed *bufio.Reader
	expanded   *Counted
}

// OpenGzipped opens data as one gzip member that may expand to limit bytes,
// what naming it in a refusal. gzip reads a byte at a time from a
// bufio.Reader, so nothing past the member is taken from data, and what
// follows it can be refused.
func OpenGzipped(data io.Reader, limit int64, what string) (*Gzipped, error) {
	compressed := bufio.NewReader(data)
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return nil, err
	}
	gz.Multistream(false)
	return &Gzipped{what: what, limit: limit, compressed: compressed, expanded: Limited(gz, limit)}, nil
}

// Read reads the member, expanded, within the limit.
func (g *Gzipped) Read(p []byte) (int, error) { return g.expanded.Read(p) }

// Past reports whether the member expanded past the limit.
func (g *Gzipped) Past() bool { return g.expanded.Past() }

// Err is err, or that the member expands past the limit when it did, which
// is what a read that failed there met.
func (g *Gzipped) Err(err error) error {
	if g.Past() {
		return fmt.Errorf("%s expands past %d bytes", g.what, g.limit)
	}
	return err
}

// End reads what is left of the member, so gzip judges its length and
// checksum, and refuses a member that is damaged or cut short, expands past
// the limit, or is followed by more data.
func (g *Gzipped) End() error {
	if _, err := io.Copy(io.Discard, g.expanded); err != nil {
		return fmt.Errorf("%s is damaged or cut short: %w", g.what, err)
	}
	if err := g.Err(nil); err != nil {
		return err
	}
	if _, err := g.compressed.ReadByte(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("data follows %s", g.what)
	}
	return nil
}
