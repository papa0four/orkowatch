// internal/dataset/lines.go

package dataset

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"runtime"
	"sync"
)

const (
	// maxLineWorkers is the most goroutines Lines works on. What it reads
	// is expanded as one stream, which bounds what more can gain: measured
	// on 345,396 lines of kept CVEs, each decoded and checked, one took
	// 4.3 s, two 2.5 s, four 1.6 s, eight 1.4 s, and twelve 1.3 s, where
	// expanding them alone took 1.0 s.
	maxLineWorkers = 8

	// lineBatch is how many lines are handed to a worker at once, so the
	// handing over costs little beside the work.
	lineBatch = 256
)

// worked is what a worker made of a batch of lines: the value of each in
// their order, up to the first that failed, and how it failed.
type worked[T any] struct {
	values []T
	err    error
}

// Lines reads r a line at a time, gives each line, without its end, to work
// on one of several goroutines, and gives what work returns to each in the
// order of the lines, on the goroutine that called it. It returns the first
// error in that order, of work, of each, or of reading r, so data that fails
// fails alike on every run, whichever worker met a failure first. work is
// called from several goroutines at once and must not share what it
// changes. Lines are held back when each falls behind, so what is in memory
// does not grow with r, and nothing reads r once Lines has returned.
func Lines[T any](r io.Reader, work func(line []byte) (T, error), each func(T) error) error {
	return lines(min(runtime.GOMAXPROCS(0), maxLineWorkers), r, work, each)
}

// lineJob is a batch of lines and where what a worker makes of it is given.
type lineJob[T any] struct {
	batch [][]byte
	done  chan worked[T]
}

// lines is Lines on workers goroutines.
func lines[T any](workers int, r io.Reader, work func(line []byte) (T, error), each func(T) error) error {
	var running sync.WaitGroup
	quit := make(chan struct{})
	defer running.Wait()
	defer close(quit)

	// Each batch's result is awaited in the order the batches were read,
	// and no more batches are read than await their turn.
	jobs := make(chan lineJob[T])
	inOrder := make(chan chan worked[T], workers)
	running.Add(1)
	go func() {
		defer running.Done()
		defer close(inOrder)
		defer close(jobs)
		handOut(r, jobs, inOrder, quit)
	}()
	for range workers {
		running.Add(1)
		go func() {
			defer running.Done()
			for j := range jobs {
				j.done <- workBatch(j.batch, work)
			}
		}()
	}

	for done := range inOrder {
		result := <-done
		for _, value := range result.values {
			if err := each(value); err != nil {
				return err
			}
		}
		if result.err != nil {
			return result.err
		}
	}
	return nil
}

// handOut reads r in batches of lines and hands each to jobs, its result
// awaited on inOrder in the order read, until r ends, fails, or quit closes.
func handOut[T any](r io.Reader, jobs chan<- lineJob[T], inOrder chan<- chan worked[T], quit <-chan struct{}) {
	in := bufio.NewReader(r)
	for {
		batch, err := readBatch(in)
		if len(batch) > 0 {
			// A worker is never kept from taking a batch, since each
			// result has room where it is given.
			done, ok := awaited(inOrder, quit)
			if !ok {
				return
			}
			jobs <- lineJob[T]{batch, done}
		}
		switch {
		case errors.Is(err, io.EOF):
			return
		case err != nil:
			// The lines read before a failure are whole, and their
			// results come before it.
			if done, ok := awaited(inOrder, quit); ok {
				done <- worked[T]{err: err}
			}
			return
		}
	}
}

// awaited is where the next result in order is given, or false once quit
// has closed.
func awaited[T any](inOrder chan<- chan worked[T], quit <-chan struct{}) (chan worked[T], bool) {
	done := make(chan worked[T], 1)
	select {
	case inOrder <- done:
		return done, true
	case <-quit:
		return nil, false
	}
}

// workBatch is what work makes of each line of batch, up to the first it
// fails on.
func workBatch[T any](batch [][]byte, work func(line []byte) (T, error)) worked[T] {
	out := worked[T]{values: make([]T, 0, len(batch))}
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
