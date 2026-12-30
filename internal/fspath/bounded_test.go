// internal/fspath/bounded_test.go

package fspath

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/papa0four/orkowatch/internal/treewalk"
)

// testBound is the bound the tests hold a read to: long enough that a read
// of a map answers within it, short enough to wait out.
const testBound = 50 * time.Millisecond

// The names of the file system the tests stall: hungDir does not answer when
// described, hungFile answers until what it holds is read, and fineName
// answers.
const (
	hungDir   = "mnt/share"
	underHung = hungDir + "/dir/file"
	besideIt  = "mnt/shared"
	hungFile  = "etc/hung"
	fineName  = "etc/fine"
	fineText  = "read"
)

type (
	// stalled is a file system where describing hungDir, and reading what
	// is opened at hungFile, does not answer until release is closed.
	stalled struct {
		fstest.MapFS
		release chan struct{}
		asked   atomic.Int32
	}

	// stalledFile is a file of stalled whose content does not answer, and
	// whose close waits for the read of it as the close of a host's file
	// does.
	stalledFile struct {
		fs.File
		release chan struct{}
	}
)

func (s *stalled) Lstat(name string) (fs.FileInfo, error) {
	if name == hungDir {
		s.asked.Add(1)
		<-s.release
	}
	return s.MapFS.Lstat(name)
}

func (s *stalled) Open(name string) (fs.File, error) {
	file, err := s.MapFS.Open(name)
	if err != nil || name != hungFile {
		return file, err
	}
	return stalledFile{File: file, release: s.release}, nil
}

func (f stalledFile) Read(p []byte) (int, error) {
	<-f.release
	return f.File.Read(p)
}

func (f stalledFile) Close() error {
	<-f.release
	return f.File.Close()
}

// stalledFS returns a file system that stalls and one bounded over it, with
// the reads left running released when the test ends.
func stalledFS(ctx context.Context, t *testing.T) (*stalled, bounded) {
	t.Helper()
	held := &fstest.MapFile{Data: []byte(fineText)}
	s := &stalled{
		MapFS:   fstest.MapFS{underHung: held, besideIt: held, hungFile: held, fineName: held},
		release: make(chan struct{}),
	}
	t.Cleanup(func() { close(s.release) })
	return s, bounded{ctx: ctx, fsys: s, bound: testBound, quiet: new(quietNames)}
}

// closesAtOnce fails the test where the close of file waits for the read
// left running.
func closesAtOnce(t *testing.T, file fs.File) {
	t.Helper()
	closed := make(chan error, 1)
	go func() { closed <- file.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Errorf("close: %v", err)
		}
	case <-time.After(treewalk.ReadBound):
		t.Error("the close waited for the read left running")
	}
}

func TestBoundedReadsWhatAnswers(t *testing.T) {
	_, b := stalledFS(t.Context(), t)
	if info, err := b.Lstat(fineName); err != nil || !info.Mode().IsRegular() {
		t.Errorf("Lstat: %v, %v", info, err)
	}
	files := In(b)
	found, err := files.Find(fineName)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := files.Read(found); err != nil || string(data) != fineText {
		t.Errorf("read %q, %v", data, err)
	}
}

// A name that does not answer is given up on at the bound. It and the names
// under it are refused from then on without the file system being asked,
// and every other name is read as before.
func TestBoundedGivesUpOnAQuietName(t *testing.T) {
	s, b := stalledFS(t.Context(), t)
	began := time.Now()
	if _, err := Follow(b, underHung); !errors.Is(err, treewalk.ErrNoAnswer) {
		t.Fatalf("a walk through a name that does not answer: %v", err)
	}
	if waited := time.Since(began); waited < testBound {
		t.Errorf("gave up after %s, before the bound of %s", waited, testBound)
	}
	for _, name := range []string{hungDir, underHung} {
		if _, err := b.ReadFile(name); !errors.Is(err, treewalk.ErrNoAnswer) {
			t.Errorf("%s after %s went unanswered: %v", name, hungDir, err)
		}
	}
	if _, err := Follow(b, underHung); !errors.Is(err, treewalk.ErrNoAnswer) {
		t.Errorf("the same walk again: %v", err)
	}
	if asked := s.asked.Load(); asked != 1 {
		t.Errorf("the file system was asked %d times, want once", asked)
	}
	for _, name := range []string{fineName, besideIt} {
		if data, err := b.ReadFile(name); err != nil || string(data) != fineText {
			t.Errorf("%s, which %s is not above: %q, %v", name, hungDir, data, err)
		}
	}
}

// What an open file holds is bounded as the file system is, and the file is
// closed without waiting for the read left running.
func TestBoundedFileGivesUpOnAQuietRead(t *testing.T) {
	_, b := stalledFS(t.Context(), t)
	file, err := b.Open(hungFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(file); !errors.Is(err, treewalk.ErrNoAnswer) {
		t.Errorf("read of a file that does not answer: %v", err)
	}
	closesAtOnce(t, file)
}

// A context that ends while a read is waited for ends the wait with its own
// error, and no name is taken for one that stopped answering. The file is
// closed without waiting, since its read is left running all the same.
func TestBoundedEndsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	s, b := stalledFS(ctx, t)
	b.bound = treewalk.ReadBound
	file, err := b.Open(hungFile)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(testBound, cancel)
	if _, err := io.ReadAll(file); !errors.Is(err, context.Canceled) {
		t.Errorf("a read whose context ended: %v", err)
	}
	closesAtOnce(t, file)
	if b.quiet.has(hungFile) {
		t.Error("a canceled read marked its name as not answering")
	}
	if _, err := b.Lstat(hungDir); !errors.Is(err, context.Canceled) {
		t.Errorf("a read after the context ended: %v", err)
	}
	// A read that was started all the same would reach the file system
	// within the bound.
	time.Sleep(testBound)
	if asked := s.asked.Load(); asked != 0 {
		t.Errorf("the file system was asked %d times after the context ended", asked)
	}
}

func TestHostEndsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := fs.Stat(Host(ctx, t.TempDir()), "."); !errors.Is(err, context.Canceled) {
		t.Errorf("a read of a host whose context ended: %v", err)
	}
}

// One HostPaths reads a volume through one file system, so what stopped
// answering for one path is remembered for the next.
func TestHostPathsReadAVolumeThroughOneHost(t *testing.T) {
	paths := OnHost(t.Context())
	root, _, err := Rooted(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	first, ok := paths.volume(root).(bounded)
	again, same := paths.volume(root).(bounded)
	if !ok || !same || first.quiet != again.quiet {
		t.Errorf("a volume asked for twice is read through %v and %v", first, again)
	}
}
