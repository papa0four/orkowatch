// internal/treewalk/treewalk_test.go

package treewalk

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Every directory under every root is visited once, and each carries the
// state its own root started with.
func TestRunWalksEveryRoot(t *testing.T) {
	tree := map[string][]string{
		"/a":   {"/a/x", "/a/y"},
		"/a/x": {"/a/x/deep"},
		"/b":   {"/b/z"},
	}
	visit := func(_ context.Context, dir Dir[string]) ([]Dir[string], string) {
		var subdirs []Dir[string]
		for _, child := range tree[dir.Path] {
			subdirs = append(subdirs, Dir[string]{Path: child, State: dir.State})
		}
		return subdirs, dir.State + " " + dir.Path
	}

	var got []string
	roots := []Dir[string]{{Path: "/a", State: "first"}, {Path: "/b", State: "second"}}
	err := Run(context.Background(), 4, roots, visit, func(result string) { got = append(got, result) })
	if err != nil {
		t.Fatal(err)
	}

	slices.Sort(got)
	want := []string{"first /a", "first /a/x", "first /a/x/deep", "first /a/y", "second /b", "second /b/z"}
	if !slices.Equal(got, want) {
		t.Errorf("visited %v, want %v", got, want)
	}
	if len(roots) != 2 {
		t.Errorf("the caller's roots were changed: %v", roots)
	}
}

// With no root there is nothing to walk and Run returns.
func TestRunWithNoRoot(t *testing.T) {
	visit := func(context.Context, Dir[struct{}]) ([]Dir[struct{}], int) { return nil, 1 }
	var visits int
	if err := Run(context.Background(), 2, nil, visit, func(n int) { visits += n }); err != nil {
		t.Fatal(err)
	}
	if visits != 0 {
		t.Errorf("visited %d directories, want none", visits)
	}
}

// stuckTree is a tree in which every directory named stuck never answers
// until the test ends, read by a walk bounded at testBound.
func stuckTree(t *testing.T, tree map[string][]string) (Read[struct{}, string], Bound[struct{}, string]) {
	t.Helper()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	read := func(_ context.Context, dir Dir[struct{}], _ func()) ([]Dir[struct{}], string) {
		if strings.HasSuffix(dir.Path, "stuck") {
			<-release
		}
		var subdirs []Dir[struct{}]
		for _, child := range tree[dir.Path] {
			subdirs = append(subdirs, Dir[struct{}]{Path: child})
		}
		return subdirs, "read " + dir.Path
	}
	bound := Bound[struct{}, string]{
		Quiet:  testBound,
		GaveUp: func(dir Dir[struct{}]) string { return "gave up on " + dir.Path },
	}
	return read, bound
}

// A read that never returns is given up on and the rest of the tree is
// walked, with more reads stuck than there are workers: each worker a stuck
// read holds is replaced.
func TestRunBoundedGivesUpOnQuietReads(t *testing.T) {
	tree := map[string][]string{
		"/":        {"/a", "/1/stuck", "/2/stuck", "/3/stuck"},
		"/a":       {"/a/deep"},
		"/1/stuck": {"/1/stuck/never"},
	}
	read, bound := stuckTree(t, tree)

	var got []string
	began := time.Now()
	err := RunBounded(context.Background(), 2, []Dir[struct{}]{{Path: "/"}}, bound, read, func(result string) { got = append(got, result) })
	if err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(began); waited < testBound || waited > 20*testBound {
		t.Errorf("the walk took %s with a bound of %s", waited, testBound)
	}

	slices.Sort(got)
	want := []string{"gave up on /1/stuck", "gave up on /2/stuck", "gave up on /3/stuck", "read /", "read /a", "read /a/deep"}
	if !slices.Equal(got, want) {
		t.Errorf("collected %v, want %v", got, want)
	}
}

// A read that keeps showing it is alive is not given up on, however long all
// of it takes.
func TestRunBoundedLeavesAReadThatAnswers(t *testing.T) {
	read := func(_ context.Context, dir Dir[struct{}], alive func()) ([]Dir[struct{}], string) {
		for range 4 {
			time.Sleep(testPause)
			alive()
		}
		return nil, "read " + dir.Path
	}
	bound := Bound[struct{}, string]{Quiet: testBound, GaveUp: func(dir Dir[struct{}]) string { return "gave up on " + dir.Path }}

	var got []string
	if err := RunBounded(context.Background(), 2, []Dir[struct{}]{{Path: "/slow"}}, bound, read, func(result string) { got = append(got, result) }); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"read /slow"}) {
		t.Errorf("collected %v, want the read itself", got)
	}
}

// What a read given up on returns later is dropped: it is not collected, and
// its subdirectories are not walked.
func TestRunBoundedDropsALateRead(t *testing.T) {
	release := make(chan struct{})
	var late atomic.Bool
	read := func(_ context.Context, dir Dir[struct{}], alive func()) ([]Dir[struct{}], string) {
		if dir.Path == "/late" {
			<-release
			late.Store(true)
			return []Dir[struct{}]{{Path: "/late/child"}}, "read /late"
		}
		if dir.Path == "/" {
			return []Dir[struct{}]{{Path: "/late"}, {Path: "/wait"}}, "read /"
		}
		// Held until the other has been given up on and has then returned.
		for !late.Load() {
			time.Sleep(time.Millisecond)
			alive()
		}
		time.Sleep(testPause)
		return nil, "read " + dir.Path
	}
	bound := Bound[struct{}, string]{Quiet: testBound, GaveUp: func(dir Dir[struct{}]) string {
		close(release)
		return "gave up on " + dir.Path
	}}

	var got []string
	if err := RunBounded(context.Background(), 2, []Dir[struct{}]{{Path: "/"}}, bound, read, func(result string) { got = append(got, result) }); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	if want := []string{"gave up on /late", "read /", "read /wait"}; !slices.Equal(got, want) {
		t.Errorf("collected %v, want %v", got, want)
	}
}

// A walk that is canceled returns while a read still waits, and does not
// call that read one that was given up on.
func TestRunBoundedCanceledWhileAReadWaits(t *testing.T) {
	read, bound := stuckTree(t, map[string][]string{"/": {"/stuck"}})
	bound.Quiet = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), testBound)
	defer cancel()

	var got []string
	began := time.Now()
	err := RunBounded(ctx, 2, []Dir[struct{}]{{Path: "/"}}, bound, read, func(result string) { got = append(got, result) })
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(began) > time.Minute {
		t.Errorf("walk = %v after %s, want the deadline at once", err, time.Since(began))
	}
	if !slices.Equal(got, []string{"read /"}) {
		t.Errorf("collected %v, want the root alone", got)
	}
}
