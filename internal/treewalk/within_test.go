// internal/treewalk/within_test.go

package treewalk

import (
	"context"
	"testing"
	"time"
)

const (
	testBound = 50 * time.Millisecond
	testPause = testBound * 3 / 5
)

func TestWithinReturnsWhatWasRead(t *testing.T) {
	got, answered := Within(context.Background(), testBound, func(func()) string { return "read" })
	if !answered || got != "read" {
		t.Errorf("got %q, answered %t", got, answered)
	}
}

// A read that never returns is given up on, and the caller is not held.
func TestWithinGivesUpOnAQuietRead(t *testing.T) {
	release := make(chan struct{})
	defer close(release)

	began := time.Now()
	_, answered := Within(context.Background(), testBound, func(func()) string {
		<-release
		return "late"
	})
	if answered {
		t.Error("a read that did not return was taken as answered")
	}
	if waited := time.Since(began); waited < testBound {
		t.Errorf("gave up after %s, before the bound of %s", waited, testBound)
	}
}

// Each answer starts the bound again: a read whose calls together outlast
// the bound, with none of them outlasting it, is not given up on.
func TestWithinHoldsEachCallToTheBound(t *testing.T) {
	const calls = 4
	got, answered := Within(context.Background(), testBound, func(alive func()) int {
		for range calls {
			time.Sleep(testPause)
			alive()
		}
		return calls
	})
	if !answered || got != calls {
		t.Errorf("got %d, answered %t: a read that kept answering was given up on", got, answered)
	}
}

// The bound runs from the last answer and not from when it was last looked
// at: a read that answers and then goes quiet is given up on one bound later.
func TestWithinMeasuresFromTheLastAnswer(t *testing.T) {
	release := make(chan struct{})
	defer close(release)

	began := time.Now()
	_, answered := Within(context.Background(), testBound, func(alive func()) string {
		time.Sleep(testPause)
		alive()
		<-release
		return "late"
	})
	waited := time.Since(began)
	if answered {
		t.Error("a read that went quiet was taken as answered")
	}
	if waited < testPause+testBound || waited > testPause+2*testBound {
		t.Errorf("gave up after %s, want about %s", waited, testPause+testBound)
	}
}

func TestWithinEndsWithItsContext(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	began := time.Now()
	_, answered := Within(ctx, time.Hour, func(func()) string {
		<-release
		return "late"
	})
	if answered || time.Since(began) > time.Minute {
		t.Errorf("answered %t after %s: a canceled read held its caller", answered, time.Since(began))
	}
}
