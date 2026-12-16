// internal/dataset/inorder.go

package dataset

import (
	"iter"
	"runtime"
	"sync"
)

// maxWorkers is the most goroutines InOrder works on. What it is given
// comes from one reader, which bounds what more can gain. Measured on
// 345,396 lines of kept CVEs, each decoded and checked, one took 4.3 s, two
// 2.5 s, four 1.6 s, eight 1.4 s, and twelve 1.3 s, where expanding them
// alone took 1.0 s; and on the 75,722 entries of Ubuntu's dump of OSV
// records, each expanded and decoded, one took 57.8 s, two 28.7 s, four
// 18.0 s, eight 13.9 s, and twelve no less.
const maxWorkers = 8

// awaitingPerWorker is how many items are taken for each worker before the
// first of them is given, so an item that takes long does not leave the
// other workers with nothing to take. Keeping Ubuntu 22.04's records from
// that dump took 17.0 s with one, 15.1 s with two, and no less with four.
const awaitingPerWorker = 2

// worked is what a worker made of an item, or how it failed.
type worked[T any] struct {
	value T
	err   error
}

// job is an item and where what a worker makes of it is given.
type job[S, T any] struct {
	item S
	done chan worked[T]
}

// InOrder gives each of items to work on one of several goroutines, and
// gives what work returns to each in the order of the items, on the
// goroutine that called it. It returns the first error in that order, of
// work, of each, or of items, which ends with the error it yields, so data
// that fails fails alike on every run, whichever worker met a failure
// first. work is called from several goroutines at once and must not share
// what it changes. Items are held back when each falls behind, so what is
// in memory does not grow with them, and nothing takes an item once InOrder
// has returned.
func InOrder[S, T any](items iter.Seq2[S, error], work func(S) (T, error), each func(T) error) error {
	return inOrder(min(runtime.GOMAXPROCS(0), maxWorkers), items, work, each)
}

// inOrder is InOrder on workers goroutines.
func inOrder[S, T any](workers int, items iter.Seq2[S, error], work func(S) (T, error), each func(T) error) error {
	var running sync.WaitGroup
	quit := make(chan struct{})
	defer running.Wait()
	defer close(quit)

	// Each item's result is awaited in the order the items were taken, and
	// no more items are taken than await their turn.
	jobs := make(chan job[S, T])
	awaiting := make(chan chan worked[T], workers*awaitingPerWorker)
	running.Add(1)
	go func() {
		defer running.Done()
		defer close(awaiting)
		defer close(jobs)
		for item, err := range items {
			// A worker is never kept from taking an item, since each
			// result has room where it is given.
			done, ok := awaited(awaiting, quit)
			if !ok {
				return
			}
			if err != nil {
				// The items taken before a failure are whole, and their
				// results come before it.
				done <- worked[T]{err: err}
				return
			}
			jobs <- job[S, T]{item, done}
		}
	}()
	for range workers {
		running.Add(1)
		go func() {
			defer running.Done()
			for j := range jobs {
				value, err := work(j.item)
				j.done <- worked[T]{value, err}
			}
		}()
	}

	for done := range awaiting {
		result := <-done
		if result.err != nil {
			return result.err
		}
		if err := each(result.value); err != nil {
			return err
		}
	}
	return nil
}

// awaited is where the next result in order is given, or false once quit
// has closed.
func awaited[T any](awaiting chan<- chan worked[T], quit <-chan struct{}) (chan worked[T], bool) {
	done := make(chan worked[T], 1)
	select {
	case awaiting <- done:
		return done, true
	case <-quit:
		return nil, false
	}
}
