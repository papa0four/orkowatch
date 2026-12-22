// internal/render/errwriter.go

package render

import (
	"fmt"
	"io"
	"reflect"
)

// ErrWriter is how a text report is written: it remembers the first write
// error, so a renderer writes unconditionally and reports the error once, and
// its Printf escapes what it is given, so no renderer can print text from the
// host or a saved report that forges a line or acts on the terminal.
type ErrWriter struct {
	w   io.Writer
	err error
}

// NewErrWriter returns an ErrWriter wrapping w.
func NewErrWriter(w io.Writer) *ErrWriter {
	return &ErrWriter{w: w}
}

// Write forwards p to the underlying writer unless a previous write failed,
// in which case it returns that error and writes nothing. It is for what
// escapes its own text before it writes, as a tabwriter whose cells were
// escaped one by one, since a whole line escaped would merge its columns.
func (ew *ErrWriter) Write(p []byte) (int, error) {
	if ew.err != nil {
		return 0, ew.err
	}
	n, err := ew.w.Write(p)
	ew.err = err
	return n, err
}

// Printf formats to the underlying writer unless a previous write failed,
// in which case it is a no-op. The format is the renderer's own, and every
// argument that is text, a string, a Stringer, or an error, is written as
// HostText gives it: the renderer never escapes, so it cannot forget to.
func (ew *ErrWriter) Printf(format string, args ...any) {
	if ew.err != nil {
		return
	}
	escaped := make([]any, len(args))
	for i, arg := range args {
		escaped[i] = escapedArg(arg)
	}
	_, ew.err = fmt.Fprintf(ew.w, format, escaped...)
}

// escapedArg is arg as Printf writes it: text through HostText, and anything
// else, a number or a count, as it is. A type of string kind is text too, so a
// named string read from a saved report is escaped as a string is.
func escapedArg(arg any) any {
	switch v := arg.(type) {
	case fmt.Stringer:
		return HostText(v.String())
	case error:
		return HostText(v.Error())
	}
	if v := reflect.ValueOf(arg); v.Kind() == reflect.String {
		return HostText(v.String())
	}
	return arg
}

// Err returns the first write error encountered, or nil if every write
// succeeded.
func (ew *ErrWriter) Err() error {
	return ew.err
}
