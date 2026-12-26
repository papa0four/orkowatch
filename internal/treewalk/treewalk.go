// internal/treewalk/treewalk.go

// Package treewalk reads a directory tree with a bounded set of workers. A
// filesystem scan spends most of its time waiting on the operating system to
// list directories and answer per-entry queries, and several of those waits
// can overlap. The package owns the concurrency so its callers do not: a
// caller supplies what to do with one directory and what to do with each
// result, and neither needs a lock of its own.
package treewalk

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

type (
	// Dir is a directory waiting to be read. State is whatever its parent
	// decided its contents inherit, carried with the directory because
	// workers reach directories in no particular order and cannot rebuild
	// it from the path they took.
	Dir[S any] struct {
		Path  string
		State S
	}

	// Visit reads one directory. It returns the subdirectories to descend
	// into and what it found. Several visits run at once, so a Visit may
	// touch only its arguments, its own locals, and state that guards
	// itself; everything it wants kept goes in the result.
	Visit[S, R any] func(ctx context.Context, dir Dir[S]) (subdirs []Dir[S], result R)

	// Read is a Visit that calls alive after each answer the filesystem
	// gives it, so that a walk can tell a directory that is slow for its
	// size from one that has stopped answering.
	Read[S, R any] func(ctx context.Context, dir Dir[S], alive func()) (subdirs []Dir[S], result R)

	// Bound is how long a Read may go quiet before the walk gives up on it,
	// and what the walk collects in its place. A read of a filesystem that
	// has stopped answering cannot be interrupted, so the worker it holds is
	// left where it is and another takes its place; whatever the read
	// returns later is dropped.
	Bound[S, R any] struct {
		GaveUp func(dir Dir[S]) R
		Quiet  time.Duration
	}

	// queue hands directories to the workers. A worker that finds it empty
	// waits while any other worker is still reading, because that worker
	// may yet add subdirectories; once it is empty and nobody is reading,
	// the walk is over.
	queue[S any] struct {
		mu      sync.Mutex
		ready   *sync.Cond
		dirs    []Dir[S]
		reading int
	}

	// walk is one run: what its workers share.
	walk[S, R any] struct {
		ctx     context.Context
		q       *queue[S]
		read    Read[S, R]
		collect func(R)
		bound   Bound[S, R]
		began   time.Time
		mu      sync.Mutex
		wg      sync.WaitGroup
	}

	// worker is one reader as the watch sees it. turn is odd while it reads
	// dir and goes up by one at each start and each end, so that the worker
	// ending a read and the watch giving up on it cannot both succeed, and
	// the watch cannot give up on a read that began after it looked. last is
	// when the read last showed it was alive.
	worker[S any] struct {
		dir  Dir[S]
		turn atomic.Uint64
		last atomic.Int64
	}
)

// watchChecks is how many times in one bound the watch looks at the workers,
// which makes a quiet read given up on within a quarter more than the bound.
const watchChecks = 4

// Run walks the trees under roots with the given number of workers and
// returns when every directory has been visited or ctx is done, in which case
// it returns ctx's error and the walk is incomplete. Several roots share the
// workers, so a caller whose trees are bounded apart, as filesystems are, walks
// them as one.
//
// collect receives each visit's result. It is called by one goroutine at a
// time, so it may accumulate into ordinary variables. Results arrive in no
// particular order; a caller that needs a stable order sorts what it
// collected.
func Run[S, R any](ctx context.Context, workers int, roots []Dir[S], visit Visit[S, R], collect func(R)) error {
	read := func(ctx context.Context, dir Dir[S], _ func()) ([]Dir[S], R) { return visit(ctx, dir) }
	return run(ctx, workers, roots, Bound[S, R]{}, read, collect)
}

// RunBounded is Run for reads that may never return. A read that goes quiet
// for bound.Quiet is given up on: collect receives bound.GaveUp of its
// directory, its subdirectories are not walked, and the walk goes on with as
// many workers as before. Once ctx is done the reads still in flight are left
// and the walk returns.
func RunBounded[S, R any](ctx context.Context, workers int, roots []Dir[S], bound Bound[S, R], read Read[S, R], collect func(R)) error {
	return run(ctx, workers, roots, bound, read, collect)
}

func run[S, R any](ctx context.Context, workers int, roots []Dir[S], bound Bound[S, R], read Read[S, R], collect func(R)) error {
	w := &walk[S, R]{ctx: ctx, q: &queue[S]{dirs: slices.Clone(roots)}, read: read, collect: collect, bound: bound, began: time.Now()}
	w.q.ready = sync.NewCond(&w.q.mu)

	readers := make([]*worker[S], 0, max(workers, 1))
	for range max(workers, 1) {
		readers = append(readers, w.start())
	}
	if bound.Quiet > 0 {
		over := make(chan struct{})
		defer close(over)
		go w.watch(readers, over)
	}
	w.wg.Wait()

	return ctx.Err()
}

// start adds a worker to the walk.
func (w *walk[S, R]) start() *worker[S] {
	me := &worker[S]{}
	w.wg.Add(1)
	go w.work(me)
	return me
}

// work reads directories until the walk is over. A worker the watch gave up
// on finds that out when its read returns, and leaves without a word: the
// watch has already answered for it.
func (w *walk[S, R]) work(me *worker[S]) {
	alive := func() { me.last.Store(int64(time.Since(w.began))) }
	for {
		dir, ok := w.q.take(w.ctx)
		if !ok {
			w.wg.Done()
			return
		}
		me.dir = dir
		alive()
		turn := me.turn.Add(1)

		subdirs, result := w.read(w.ctx, dir, alive)
		if !me.turn.CompareAndSwap(turn, turn+1) {
			return
		}
		w.collected(result)
		w.q.done(subdirs)
	}
}

// collected hands one result to the caller, one goroutine at a time.
func (w *walk[S, R]) collected(result R) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.collect(result)
}

// watch gives up on each read that has gone quiet for the bound, until the
// walk is over. Once ctx is done it gives up on every read in flight, quiet
// or not, since one that will never return would otherwise hold the walk past
// its end, and it keeps looking, since a worker may have taken its directory
// just before.
func (w *walk[S, R]) watch(readers []*worker[S], over <-chan struct{}) {
	tick := time.NewTicker(w.bound.Quiet / watchChecks)
	defer tick.Stop()
	canceled := w.ctx.Done()
	for {
		select {
		case <-over:
			return
		case <-canceled:
			canceled = nil
		case <-tick.C:
		}

		ended := w.ctx.Err() != nil
		for i, me := range readers {
			turn := me.turn.Load()
			quiet := time.Since(w.began) - time.Duration(me.last.Load())
			if !reading(turn) || (!ended && quiet < w.bound.Quiet) || !me.turn.CompareAndSwap(turn, turn+1) {
				continue
			}
			if ended {
				w.q.done(nil)
				w.wg.Done()
				continue
			}
			// The one that takes its place is counted before the one given
			// up on is counted out, so the walk is never without a worker
			// it is waiting for.
			readers[i] = w.start()
			w.collected(w.bound.GaveUp(me.dir))
			w.q.done(nil)
			w.wg.Done()
		}
	}
}

// reading reports whether a worker's turn is one in which it reads.
func reading(turn uint64) bool { return turn%2 == 1 }

// take returns the next directory to read, waiting for one while other
// workers may still produce some. It reports false when the walk is over or
// ctx is done. A canceled walk ends as soon as the visits in flight return:
// each of them wakes the waiters when it finishes.
func (q *queue[S]) take(ctx context.Context) (Dir[S], bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	for len(q.dirs) == 0 && q.reading > 0 && ctx.Err() == nil {
		q.ready.Wait()
	}
	if len(q.dirs) == 0 || ctx.Err() != nil {
		// Wake the others so they see the same end and leave too.
		q.ready.Broadcast()
		return Dir[S]{}, false
	}

	last := len(q.dirs) - 1
	dir := q.dirs[last]
	q.dirs = q.dirs[:last]
	q.reading++
	return dir, true
}

// done records that a worker finished reading a directory and queues the
// subdirectories it found.
func (q *queue[S]) done(subdirs []Dir[S]) {
	q.mu.Lock()
	q.dirs = append(q.dirs, subdirs...)
	q.reading--
	q.mu.Unlock()
	q.ready.Broadcast()
}
