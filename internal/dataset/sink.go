// internal/dataset/sink.go

package dataset

import (
	"errors"
	"io"
)

// Sink is where a fetch writes a dataset's data, a part at a time, so what
// keeps it can tell each part from the next and where each came from, as
// pages in more than one form must be told apart. Part starts a part fetched
// from address and returns the writer its bytes go to, which is spent once
// another part starts or Restart empties the sink. Restart empties it of what
// was written, so a download that broke partway is fetched again from its
// start: not every origin answers a request for the rest of a file.
type Sink interface {
	Part(address string) (io.Writer, error)
	Restart() error
}

// ErrSpentPart is a write to a part's writer after another part started or
// the sink was emptied.
var ErrSpentPart = errors.New("a part's writer was written after its part ended")

// Partition is the parts a Sink was written in: where each starts, and which
// is being written. Each Sink keeps one, so every sink tells parts apart, and
// spends their writers, alike.
type Partition struct {
	parts []Part
	epoch int
}

// Start records that a part fetched from address starts at offset at, and
// returns a writer to w that is spent once another part starts or the
// partition is reset.
func (p *Partition) Start(address string, at int64, w io.Writer) io.Writer {
	p.epoch++
	p.parts = append(p.parts, Part{URL: address, Offset: at})
	return &partWriter{of: p, epoch: p.epoch, w: w}
}

// Reset forgets every part and spends their writers.
func (p *Partition) Reset() {
	p.epoch++
	p.parts = nil
}

// Parts are the parts of a sink that holds size bytes, each sized up to the
// start of the next and the last up to size.
func (p *Partition) Parts(size int64) []Part {
	parts := make([]Part, len(p.parts))
	for i, part := range p.parts {
		end := size
		if i+1 < len(p.parts) {
			end = p.parts[i+1].Offset
		}
		part.Size = end - part.Offset
		parts[i] = part
	}
	return parts
}

// partWriter writes a part to w while it is the part of's being written.
type partWriter struct {
	of    *Partition
	epoch int
	w     io.Writer
}

func (pw *partWriter) Write(b []byte) (int, error) {
	if pw.epoch != pw.of.epoch {
		return 0, ErrSpentPart
	}
	return pw.w.Write(b)
}
