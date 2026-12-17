// internal/dataset/gzip.go

package dataset

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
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

// Kept writes what a dataset keeps, compressed as one gzip member, one JSON
// object a line, as OpenGzipped and a JSON decoder read them back. Every
// dataset that keeps its data so writes it here, so each is written alike.
type Kept struct {
	gz  *gzip.Writer
	enc *json.Encoder
}

// BeginKept opens what a dataset keeps in w with head, its first line.
func BeginKept(w io.Writer, head any) (*Kept, error) {
	gz := gzip.NewWriter(w)
	k := &Kept{gz: gz, enc: json.NewEncoder(gz)}
	return k, k.Add(head)
}

// Add writes line, so a dataset too large to hold writes each record as it
// reads it.
func (k *Kept) Add(line any) error { return k.enc.Encode(line) }

// End ends the member. Nothing is kept whole until it returns.
func (k *Kept) End() error { return k.gz.Close() }

// DecodeLine reads raw, one line of what Kept wrote, into v, and refuses a
// member v does not name, a member named twice or in another case, and a
// line that holds more than one value, so a dataset that reads its lines
// apart, as Lines gives them, reads each as strictly as a decoder of the
// whole reads them. No decoder is built for a line, which is most of what
// reading one costs.
func DecodeLine(raw []byte, v any) error {
	err := jsonv2.Unmarshal(raw, v, jsonv2.RejectUnknownMembers(true))
	if err == nil {
		return nil
	}
	return lineRefused(raw, err)
}

// lineRefused is err, why Unmarshal refused raw, in owatch's own words where
// it names the refusal, since the decoder's wording may change: a member v
// does not name, and more after the line's value.
func lineRefused(raw []byte, err error) error {
	if sem, ok := errors.AsType[*jsonv2.SemanticError](err); ok && errors.Is(sem.Err, jsonv2.ErrUnknownName) {
		return fmt.Errorf("json: unknown field %q", sem.JSONPointer.LastToken())
	}
	if _, ok := errors.AsType[*jsontext.SyntacticError](err); ok && startsWithValue(raw) {
		return errors.New("it holds more than one value")
	}
	return err
}

// startsWithValue reports whether raw begins with a whole JSON value.
func startsWithValue(raw []byte) bool {
	_, err := jsontext.NewDecoder(bytes.NewReader(raw)).ReadValue()
	return err == nil
}

// FirstLine reads the first line of in, the line that opens a member, into
// head, as DecodeLine reads a line.
func FirstLine(in *bufio.Reader, head any) error {
	first, err := in.ReadBytes('\n')
	if err == nil || errors.Is(err, io.EOF) {
		err = DecodeLine(first, head)
	}
	return err
}

// WriteKept writes head, then each of records, as Kept writes them.
func WriteKept[H, R any](w io.Writer, head H, records []R) error {
	k, err := BeginKept(w, head)
	if err != nil {
		return err
	}
	for _, r := range records {
		if err := k.Add(r); err != nil {
			return err
		}
	}
	return k.End()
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
	if err := g.whole(); err != nil {
		return err
	}
	if _, err := g.compressed.ReadByte(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("data follows %s", g.what)
	}
	return nil
}

// Next is End for data kept as several members: it holds the member to
// what End does but for what follows it, which it opens as the next member,
// what naming it and limit bounding what it expands to. With nothing after
// the member it gives none.
func (g *Gzipped) Next(limit int64, what string) (*Gzipped, error) {
	if err := g.whole(); err != nil {
		return nil, err
	}
	if _, err := g.compressed.Peek(1); errors.Is(err, io.EOF) {
		return nil, nil
	}
	gz, err := gzip.NewReader(g.compressed)
	if err != nil {
		return nil, fmt.Errorf("what follows %s is not %s: %w", g.what, what, err)
	}
	gz.Multistream(false)
	return &Gzipped{what: what, limit: limit, compressed: g.compressed, expanded: Limited(gz, limit)}, nil
}

// whole reads what is left of the member and refuses one that is damaged
// or cut short, or expands past the limit.
func (g *Gzipped) whole() error {
	if _, err := io.Copy(io.Discard, g.expanded); err != nil {
		return fmt.Errorf("%s is damaged or cut short: %w", g.what, err)
	}
	return g.Err(nil)
}
