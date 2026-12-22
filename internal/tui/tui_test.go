// internal/tui/tui_test.go

package tui

import (
	"context"
	"errors"
	"testing"
	"time"
)

// How a run ended is read when its work returns. Work that returns inside
// its deadline finished, however long afterward the deadline passes while
// its results are being read; work the deadline cut short timed out; and work
// stopped by a cancel, whatever canceled it, was interrupted, unless it had
// returned by then.
func TestRunReadsTheEndingWhenTheWorkReturns(t *testing.T) {
	const deadline = 50 * time.Millisecond
	quick := func(context.Context, Reporter) error { return nil }
	untilCanceled := func(ctx context.Context, _ Reporter) error {
		<-ctx.Done()
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	ending, err := Run(ctx, Options{}, quick)
	<-ctx.Done()
	if err != nil || ending != Finished {
		t.Errorf("work that returned inside its deadline, read after the deadline passed: %v, %v", ending, err)
	}

	ctx, cancel = context.WithTimeout(context.Background(), deadline)
	defer cancel()
	if ending, err := Run(ctx, Options{}, untilCanceled); err != nil || ending != TimedOut {
		t.Errorf("work the deadline cut short: %v, %v", ending, err)
	}

	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if ending, err := Run(ctx, Options{}, untilCanceled); err != nil || ending != Interrupted {
		t.Errorf("work stopped by a cancel: %v, %v", ending, err)
	}

	ctx, cancel = context.WithTimeout(context.Background(), deadline)
	cancel()
	late := func(context.Context, Reporter) error {
		time.Sleep(2 * deadline)
		return nil
	}
	if ending, err := Run(ctx, Options{}, late); err != nil || ending != Interrupted {
		t.Errorf("work stopped before the deadline passed: %v, %v", ending, err)
	}

	failed := errors.New("the work failed")
	if _, err := Run(context.Background(), Options{}, func(context.Context, Reporter) error { return failed }); !errors.Is(err, failed) {
		t.Errorf("work that failed: %v", err)
	}
}
