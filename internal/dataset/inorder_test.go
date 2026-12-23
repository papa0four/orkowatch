// internal/dataset/inorder_test.go

package dataset

import (
	"errors"
	"fmt"
	"iter"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// countedTo is the numbers below count, in order, and how many were taken.
func countedTo(count int, taken *atomic.Int64) iter.Seq2[int, error] {
	return func(yield func(int, error) bool) {
		for i := range count {
			taken.Add(1)
			if !yield(i, nil) {
				return
			}
		}
	}
}

// Every item is worked and given in the order of the items, on one worker
// and on several, however many there are.
func TestInOrder(t *testing.T) {
	for _, workers := range []int{1, 2, 4, 9} {
		for _, count := range []int{0, 1, workers, 1000} {
			var taken atomic.Int64
			var got []int
			err := inOrder(workers, countedTo(count, &taken), func(n int) (string, error) { return fmt.Sprint(n), nil }, func(s string) error {
				got = append(got, len(got))
				if s != fmt.Sprint(len(got)-1) {
					return fmt.Errorf("item %d was given as %s", len(got)-1, s)
				}
				return nil
			})
			if err != nil || len(got) != count {
				t.Errorf("%d workers, %d items: %v after %d", workers, count, err, len(got))
			}
		}
	}
}

// The error is the first in the order of the items, whichever worker met
// one first, of work or of each, and every item before it was given and
// none after it.
func TestInOrderFirstError(t *testing.T) {
	const count, early, late = 400, 37, 300
	failing := func(n int) (int, error) {
		switch n {
		case early:
			time.Sleep(time.Millisecond)
			return 0, fmt.Errorf("item %d", n)
		case late:
			return 0, fmt.Errorf("item %d", n)
		}
		return n, nil
	}
	for _, workers := range []int{1, 4} {
		for range 20 {
			var taken atomic.Int64
			var given int
			err := inOrder(workers, countedTo(count, &taken), failing, func(int) error { given++; return nil })
			if err == nil || err.Error() != fmt.Sprintf("item %d", early) || given != early {
				t.Fatalf("%d workers: %v after %d items, want item %d after %d", workers, err, given, early, early)
			}
		}
		var taken atomic.Int64
		var given int
		stop := errors.New("stop")
		err := inOrder(workers, countedTo(count, &taken), func(n int) (int, error) { return n, nil }, func(n int) error {
			if n == early {
				return stop
			}
			given++
			return nil
		})
		if !errors.Is(err, stop) || given != early {
			t.Errorf("%d workers: each's error gave %v after %d items", workers, err, given)
		}
	}
}

// A failure of the items themselves is given after what the items before
// it gave, and nothing is taken after it.
func TestInOrderItemsFail(t *testing.T) {
	broken := errors.New("broken")
	const whole = 50
	items := func(yield func(int, error) bool) {
		for i := range whole {
			if !yield(i, nil) {
				return
			}
		}
		if yield(0, broken) {
			panic("an item was taken after the failure")
		}
	}
	for _, workers := range []int{1, 4} {
		var got []int
		err := inOrder(workers, items, func(n int) (int, error) { return n, nil }, func(n int) error { got = append(got, n); return nil })
		if !errors.Is(err, broken) || len(got) != whole || !slices.IsSorted(got) {
			t.Errorf("%d workers: %v after %d items, want the failure after %d", workers, err, len(got), whole)
		}
	}
}

// Once an item has failed no more are taken than were awaiting their turn,
// and none is taken once InOrder has returned.
func TestInOrderStopsTaking(t *testing.T) {
	const workers, count, failed = 4, 100_000, 10
	var taken atomic.Int64
	err := inOrder(workers, countedTo(count, &taken), func(n int) (int, error) { return n, nil }, func(n int) error {
		if n == failed {
			return errors.New("stop")
		}
		return nil
	})
	after := taken.Load()
	if err == nil || after > failed+(awaitingPerWorker+2)*workers {
		t.Errorf("%v with %d items taken, want a stop with no more than %d", err, after, failed+(awaitingPerWorker+2)*workers)
	}
	time.Sleep(20 * time.Millisecond)
	if now := taken.Load(); now != after {
		t.Errorf("%d items were taken after InOrder returned", now-after)
	}
}

// Items are worked on every worker at once: each of the first waits until
// as many are being worked as there are workers.
func TestInOrderWorksOnEveryWorker(t *testing.T) {
	const workers = 4
	var taken, inside atomic.Int64
	all := make(chan struct{})
	err := inOrder(workers, countedTo(2*workers, &taken), func(int) (int, error) {
		if inside.Add(1) == workers {
			close(all)
		}
		select {
		case <-all:
			return 0, nil
		case <-time.After(10 * time.Second):
			return 0, errors.New("the workers were never all at work")
		}
	}, func(int) error { return nil })
	if err != nil {
		t.Error(err)
	}
}
