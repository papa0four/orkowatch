// internal/dataset/keeper.go

package dataset

import (
	"io"

	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

// Keeper is a dataset that keeps less than its origin serves: a source that
// publishes every release of a system in one file, of which a host needs one.
// A refresh writes what Keep keeps from the fetched file, and the store holds
// that, judged by Check as any data is. MaxBytes bounds what is kept.
type Keeper interface {
	Dataset

	// FetchMaxBytes is the most the file the origin serves may hold. A
	// larger file is refused before it is read.
	FetchMaxBytes() int64

	// Keep reads the fetched file and writes to kept what host needs of it.
	// It refuses a file that is not what the source publishes, as Check
	// refuses data, so nothing is kept from a file that would not pass.
	Keep(fetched Fetched, host *osfingerprint.OSInfo, kept io.Writer) error
}

// Fetched is a file a refresh fetched for a Keeper: its data, Size bytes;
// From, where it came from, its address and its place's standing as the
// manifest records them, a listing's address for data in pages and the
// file's own for data an index named, so a source that publishes the same
// facts in more than one form reads each in its own; and Parts, the parts it
// was fetched in, in order, so parts in more than one form are each read in
// their own. Held is the copy held as the refresh began, for a dataset that
// keeps it current from less than its source serves whole.
type Fetched struct {
	Data  io.ReaderAt
	Size  int64
	From  Place
	Parts []Part
	Held  Held
}

// Held reads the copy of a dataset its store holds as a refresh of it
// begins, as the store reads any: every byte is checked against the copy's
// manifest, so nothing consume learned may be used unless Held returns nil.
// It is nil where the store holds no copy it can read.
type Held func(consume func(io.Reader) error) error

// Part is a part of a fetched file: the address it was fetched from, which
// for a page asked for at its second address is that address, and where its
// bytes are in the file.
type Part struct {
	URL    string
	Offset int64
	Size   int64
}

// FetchLimit is the most the file d's origin serves may hold: what d keeps
// when it keeps the file whole, and what it states apart when it keeps less.
// Every bound on a download is taken from here, so none is set by a caller
// choosing between the two.
func FetchLimit(d Dataset) int64 {
	if k, ok := d.(Keeper); ok {
		return k.FetchMaxBytes()
	}
	return d.MaxBytes()
}
