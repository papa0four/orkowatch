// internal/dataset/sink.go

package dataset

import "io"

// Sink is where a fetch writes a dataset's data. Restart empties it of what
// was written, so a download that broke partway is fetched again from its
// start: not every origin answers a request for the rest of a file.
type Sink interface {
	io.Writer
	Restart() error
}
