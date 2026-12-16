// internal/dataset/lines.go

package dataset

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"iter"
	"runtime"
)

// lineBatch is how many lines are handed to a worker at once, so the
// handing over costs little beside the work.
const lineBatch = 256

// workedBatch is what a worker made of a batch of lines: the value of each
// in their order, up to the first that failed, and how it failed.
type workedBatch[T any] struct {
	values []T
	err    error
}

// Lines reads r a line at a time, gives each line, without its end, to work
// on one of several goroutines, and gives what work returns to each in the
// order of the lines, on the goroutine that called it, as InOrder does a
// batch of lines at a time. It returns the first error in that order, of
// work, of each, or of reading r, and what the lines before it gave is
// given first. Nothing reads r once Lines has returned.
func Lines[T any](r io.Reader, work func(line []byte) (T, error), each func(T) error) error {
	return lines(min(runtime.GOMAXPROCS(0), maxWorkers), r, work, each)
}

// lines is Lines on workers goroutines.
func lines[T any](workers int, r io.Reader, work func(line []byte) (T, error), each func(T) error) error {
	return inOrder(workers, batches(r),
		func(batch [][]byte) (workedBatch[T], error) { return workBatch(batch, work), nil },
		func(result workedBatch[T]) error {
			for _, value := range result.values {
				if err := each(value); err != nil {
					return err
				}
			}
			return result.err
		})
}

// batches is r in batches of lines until it ends or fails. The lines read
// before a failure are whole, and come before it.
func batches(r io.Reader) iter.Seq2[[][]byte, error] {
	return func(yield func([][]byte, error) bool) {
		in := bufio.NewReader(r)
		for {
			batch, err := readBatch(in)
			if len(batch) > 0 && !yield(batch, nil) {
				return
			}
			switch {
			case errors.Is(err, io.EOF):
				return
			case err != nil:
				yield(nil, err)
				return
			}
		}
	}
}

// workBatch is what work makes of each line of batch, up to the first it
// fails on.
func workBatch[T any](batch [][]byte, work func(line []byte) (T, error)) workedBatch[T] {
	out := workedBatch[T]{values: make([]T, 0, len(batch))}
	for _, line := range batch {
		value, err := work(line)
		if err != nil {
			out.err = err
			break
		}
		out.values = append(out.values, value)
	}
	return out
}

// readBatch reads up to lineBatch lines of in, each without its end, and
// how reading stopped: nil for a full batch, io.EOF at the end of in, where
// a last line with no end is still a line, or the failure, where the line
// it broke is left out.
func readBatch(in *bufio.Reader) ([][]byte, error) {
	batch := make([][]byte, 0, lineBatch)
	for len(batch) < lineBatch {
		line, err := in.ReadBytes('\n')
		switch {
		case err == nil:
			batch = append(batch, bytes.TrimSuffix(line, []byte("\n")))
		case errors.Is(err, io.EOF) && len(line) > 0:
			return append(batch, line), err
		default:
			return batch, err
		}
	}
	return batch, nil
}
