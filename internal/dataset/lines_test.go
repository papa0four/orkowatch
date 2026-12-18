// internal/dataset/lines_test.go

package dataset

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"
)

// numbered is count lines, each its own number, the last with an end or not.
func numbered(count int, ended bool) string {
	var b strings.Builder
	for i := range count {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(strconv.Itoa(i))
	}
	if ended && count > 0 {
		b.WriteByte('\n')
	}
	return b.String()
}

// number is the number a line writes.
func number(line []byte) (int, error) { return strconv.Atoi(string(line)) }

// Every line is worked and given in the order of the lines, on one worker
// and on several, whether the lines fill batches or not and whether the last
// has an end, and a line is given without its end.
func TestLinesInOrder(t *testing.T) {
	for _, workers := range []int{1, 2, 4, 9} {
		for _, count := range []int{0, 1, lineBatch - 1, lineBatch, lineBatch + 1, 5*lineBatch + 7} {
			for _, ended := range []bool{true, false} {
				var got []int
				err := lines(workers, iotest.OneByteReader(strings.NewReader(numbered(count, ended))), number, func(n int) error {
					got = append(got, n)
					return nil
				})
				if err != nil || len(got) != count || !slices.IsSorted(got) || (count > 0 && got[count-1] != count-1) {
					t.Errorf("%d workers, %d lines, ended %v: %d given, sorted %v, %v", workers, count, ended, len(got), slices.IsSorted(got), err)
				}
			}
		}
	}
	var got []string
	work := func(line []byte) (string, error) { return string(line), nil }
	if err := Lines(strings.NewReader("a\n\nb \r\n"), work, func(s string) error { got = append(got, s); return nil }); err != nil ||
		!slices.Equal(got, []string{"a", "", "b \r"}) {
		t.Errorf("lines %q, %v", got, err)
	}
}

// The error is the first in the order of the lines, whichever worker met one
// first, and every line before it was given and none after it.
func TestLinesFirstError(t *testing.T) {
	const count, early, late = 6 * lineBatch, lineBatch + 3, 4*lineBatch + 1
	text := numbered(count, true)
	failing := func(line []byte) (int, error) {
		n, err := number(line)
		if err != nil {
			return 0, err
		}
		if n == early || n == late {
			return 0, fmt.Errorf("line %d", n)
		}
		return n, nil
	}
	for _, workers := range []int{1, 4} {
		for range 20 {
			var given int
			err := lines(workers, strings.NewReader(text), failing, func(int) error { given++; return nil })
			if err == nil || err.Error() != fmt.Sprintf("line %d", early) || given != early {
				t.Fatalf("%d workers: %v after %d lines, want line %d after %d", workers, err, given, early, early)
			}
		}
		var given int
		stop := errors.New("stop")
		err := lines(workers, strings.NewReader(text), number, func(n int) error {
			if n == early {
				return stop
			}
			given++
			return nil
		})
		if !errors.Is(err, stop) || given != early {
			t.Errorf("%d workers: each's error gave %v after %d lines", workers, err, given)
		}
	}
}

// A failure of reading is given after the whole lines read before it, a
// line it broke is not worked, and a line's failure before it is the error.
func TestLinesReadFailure(t *testing.T) {
	broken := errors.New("broken")
	source := func() io.Reader {
		return io.MultiReader(strings.NewReader(numbered(lineBatch+2, true)+"12"), iotest.ErrReader(broken))
	}
	for _, workers := range []int{1, 4} {
		var got []int
		err := lines(workers, source(), number, func(n int) error { got = append(got, n); return nil })
		if !errors.Is(err, broken) || len(got) != lineBatch+2 {
			t.Errorf("%d workers: %v after %d lines, want the failure after %d", workers, err, len(got), lineBatch+2)
		}
		err = lines(workers, source(), func(line []byte) (int, error) {
			if string(line) == "5" {
				return 0, errors.New("line 5")
			}
			return 0, nil
		}, func(int) error { return nil })
		if err == nil || err.Error() != "line 5" {
			t.Errorf("%d workers: %v, want the line's failure", workers, err)
		}
	}
}

// Nothing reads the source once Lines has returned, so its caller may read
// on, and lines are held back while each has not taken those before them.
func TestLinesStopsReading(t *testing.T) {
	var reads atomic.Int64
	source := &counting{r: strings.NewReader(numbered(400*lineBatch, true)), reads: &reads}
	stop := errors.New("stop")
	err := lines(4, source, number, func(n int) error {
		if n == 0 {
			time.Sleep(50 * time.Millisecond)
			if read := reads.Load(); read > 64 {
				t.Errorf("%d reads were made before the first line was given", read)
			}
		}
		if n == 10 {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) {
		t.Fatal(err)
	}
	after := reads.Load()
	for range 1000 {
		if reads.Load() != after {
			t.Fatal("the source was read after Lines returned")
		}
	}
	if after > 64 {
		t.Errorf("%d reads were made of a source stopped at its tenth line", after)
	}
}

// counting counts the reads made of r, each of a few bytes.
type counting struct {
	r     io.Reader
	reads *atomic.Int64
}

func (c *counting) Read(p []byte) (int, error) {
	c.reads.Add(1)
	return c.r.Read(p[:min(len(p), 512)])
}

// Lines are worked on every worker at once: each of the first lines waits
// until as many are being worked as there are workers.
func TestLinesWorksOnEveryWorker(t *testing.T) {
	const workers = 4
	var inside atomic.Int64
	all := make(chan struct{})
	err := lines(workers, strings.NewReader(numbered(2*workers*lineBatch, true)), func(line []byte) (int, error) {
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

// Lines does not return while a read of its source is under way, so its
// caller never reads the source beside it.
func TestLinesWaitsForAReadUnderWay(t *testing.T) {
	release, reading := make(chan struct{}), make(chan struct{})
	source := io.MultiReader(strings.NewReader(numbered(lineBatch+1, true)), readerFunc(func([]byte) (int, error) {
		close(reading)
		<-release
		return 0, io.EOF
	}))
	stop := errors.New("stop")
	returned := make(chan error, 1)
	go func() {
		returned <- lines(2, source, number, func(n int) error {
			if n == 10 {
				<-reading
				return stop
			}
			return nil
		})
	}()
	select {
	case err := <-returned:
		t.Fatalf("Lines returned %v while its source was being read", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-returned; !errors.Is(err, stop) {
		t.Error(err)
	}
}

// readerFunc is a function as a reader.
type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }
