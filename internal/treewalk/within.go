// internal/treewalk/within.go

package treewalk

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"
)

// ReadBound is how long one read of a filesystem may go unanswered before its
// reader gives up on it. The slowest read measured across whole scans of the
// reference machines took under a tenth of a second, and a disk that has spun
// down answers within several, so nothing that is going to answer is given
// up on.
const ReadBound = 30 * time.Second

// ErrNoAnswer means a read went unanswered for ReadBound.
var ErrNoAnswer = fmt.Errorf("no answer within %s", ReadBound)

// Within runs read and returns what it returned, or reports false when read
// went quiet for bound or ctx ended first. A read of a filesystem that has
// stopped answering cannot be interrupted, so it is left running on its own
// goroutine and whatever it returns later is dropped: read may touch only
// its own locals and state that guards itself.
//
// read calls alive after each answer it gets, so a read made of many calls is
// held to bound for each of them and not for all of them together.
func Within[T any](ctx context.Context, bound time.Duration, read func(alive func()) T) (got T, answered bool) {
	start := time.Now()
	var last atomic.Int64
	done := make(chan T, 1)
	go func() {
		done <- read(func() { last.Store(int64(time.Since(start))) })
	}()

	timer := time.NewTimer(bound)
	defer timer.Stop()
	for {
		select {
		case got = <-done:
			return got, true
		case <-ctx.Done():
			return got, false
		case <-timer.C:
			quiet := time.Since(start) - time.Duration(last.Load())
			if quiet >= bound {
				return got, false
			}
			timer.Reset(bound - quiet)
		}
	}
}
