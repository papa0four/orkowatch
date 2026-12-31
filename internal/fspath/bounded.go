// internal/fspath/bounded.go

package fspath

import (
	"cmp"
	"context"
	"io/fs"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/papa0four/orkowatch/internal/treewalk"
)

type (
	// reader is a file system as a reader of a host's files uses one. A file
	// of it has an identity: identity reads that of what is at a name, and
	// openFile that of the regular file it opens.
	reader interface {
		fs.ReadLinkFS
		fs.ReadFileFS
		fs.ReadDirFS
		fs.StatFS
		identity(name string, info fs.FileInfo) (identity, error)
		openFile(name string) (fs.File, identity, error)
	}

	// bounded holds each read of fsys to bound, so a path on a filesystem
	// that has stopped answering cannot hold its reader. A read of one
	// cannot be interrupted and is left behind. A name that went unanswered
	// is refused from then on with every name under it, which the stalled
	// filesystem holds as well: its reader waits once, and the rest of the
	// file system is read as before. A context that has ended refuses each
	// read.
	bounded struct {
		ctx   context.Context
		fsys  reader
		bound time.Duration
		quiet *quietNames
	}

	// quietNames are the names that did not answer. The names are all that
	// is kept, and they are looked through only once there is one.
	quietNames struct {
		any   atomic.Bool
		mu    sync.Mutex
		names []string
	}

	// boundedFile is an open file of a bounded file system. left is set
	// once a read of it was not waited for.
	boundedFile struct {
		fs.File
		in   bounded
		name string
		left atomic.Bool
	}

	// identified is an open file and which file it is.
	identified struct {
		file fs.File
		id   identity
	}

	// answer is what a read returned.
	answer[T any] struct {
		got T
		err error
	}
)

// has reports whether name, or a name it is under, did not answer.
func (q *quietNames) has(name string) bool {
	if !q.any.Load() {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, quiet := range q.names {
		if quiet == "." || name == quiet || strings.HasPrefix(name, quiet+"/") {
			return true
		}
	}
	return false
}

// add records that name did not answer.
func (q *quietNames) add(name string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.names = append(q.names, name)
	q.any.Store(true)
}

// within runs read of name under the bound of b and returns what it
// returned, or why it was not waited for.
func within[T any](b bounded, op, name string, read func() (T, error)) (T, error) {
	got, _, err := awaited(b, op, name, read)
	return got, err
}

// awaited is within, and reports whether read was waited for to its end: a
// read that was not is left running.
func awaited[T any](b bounded, op, name string, read func() (T, error)) (got T, answered bool, err error) {
	if b.quiet.has(name) || b.ctx.Err() != nil {
		return got, true, b.unanswered(op, name)
	}
	given, answered := treewalk.Within(b.ctx, b.bound, func(func()) answer[T] {
		got, err := read()
		return answer[T]{got: got, err: err}
	})
	if answered {
		return given.got, true, given.err
	}
	if b.ctx.Err() == nil {
		b.quiet.add(name)
	}
	return got, false, b.unanswered(op, name)
}

// unanswered is the error of a read that was not waited for: the context's
// where it ended, and treewalk.ErrNoAnswer otherwise.
func (b bounded) unanswered(op, name string) error {
	return &fs.PathError{Op: op, Path: name, Err: cmp.Or(b.ctx.Err(), treewalk.ErrNoAnswer)}
}

// Open opens name. What is read from the file is bounded as well.
func (b bounded) Open(name string) (fs.File, error) {
	file, err := within(b, "open", name, func() (fs.File, error) { return b.fsys.Open(name) })
	if err != nil {
		return nil, err
	}
	return &boundedFile{File: file, in: b, name: name}, nil
}

// openFile opens the regular file name leads to. What is read from it is
// bounded as well.
func (b bounded) openFile(name string) (fs.File, identity, error) {
	opened, err := within(b, "open", name, func() (identified, error) {
		file, id, err := b.fsys.openFile(name)
		return identified{file: file, id: id}, err
	})
	if err != nil {
		return nil, identity{}, err
	}
	return &boundedFile{File: opened.file, in: b, name: name}, opened.id, nil
}

// identity reads which file name is.
func (b bounded) identity(name string, info fs.FileInfo) (identity, error) {
	return within(b, "identify", name, func() (identity, error) { return b.fsys.identity(name, info) })
}

// ReadFile reads name whole, held to the bound as one read.
func (b bounded) ReadFile(name string) ([]byte, error) {
	return within(b, "read", name, func() ([]byte, error) { return b.fsys.ReadFile(name) })
}

// ReadDir lists the directory name.
func (b bounded) ReadDir(name string) ([]fs.DirEntry, error) {
	return within(b, "readdir", name, func() ([]fs.DirEntry, error) { return b.fsys.ReadDir(name) })
}

// Lstat describes what name is itself.
func (b bounded) Lstat(name string) (fs.FileInfo, error) {
	return within(b, "lstat", name, func() (fs.FileInfo, error) { return b.fsys.Lstat(name) })
}

// ReadLink returns what the link name holds.
func (b bounded) ReadLink(name string) (string, error) {
	return within(b, "readlink", name, func() (string, error) { return b.fsys.ReadLink(name) })
}

// Stat describes what name leads to.
func (b bounded) Stat(name string) (fs.FileInfo, error) {
	return within(b, "stat", name, func() (fs.FileInfo, error) { return b.fsys.Stat(name) })
}

// readOpen runs a read of the open file under the bound, and marks the file
// where the read was left running.
func readOpen[T any](f *boundedFile, op string, from func() (T, error)) (T, error) {
	got, answered, err := awaited(f.in, op, f.name, from)
	if !answered {
		f.left.Store(true)
	}
	return got, err
}

// Stat describes the open file.
func (f *boundedFile) Stat() (fs.FileInfo, error) {
	return readOpen(f, "stat", f.File.Stat)
}

// Read reads into p. The read fills a buffer of its own, since one left
// behind would otherwise write to p after its caller had gone on.
func (f *boundedFile) Read(p []byte) (int, error) {
	size := len(p)
	held, err := readOpen(f, "read", func() (answer[[]byte], error) {
		into := make([]byte, size)
		n, err := f.File.Read(into)
		return answer[[]byte]{got: into[:n], err: err}, nil
	})
	if err != nil {
		return 0, err
	}
	return copy(p, held.got), held.err
}

// ReadDir lists the open directory.
func (f *boundedFile) ReadDir(n int) ([]fs.DirEntry, error) {
	dir, ok := f.File.(fs.ReadDirFile)
	if !ok {
		return nil, &fs.PathError{Op: "readdir", Path: f.name, Err: fs.ErrInvalid}
	}
	return readOpen(f, "readdir", func() ([]fs.DirEntry, error) { return dir.ReadDir(n) })
}

// Close closes the file. One with a read left running is closed without
// being waited for: the close of a file waits for the read of it to end,
// which on a filesystem that has stopped answering it does not.
func (f *boundedFile) Close() error {
	if !f.left.Load() {
		return f.File.Close()
	}
	go f.File.Close() //nolint:errcheck // a file given up on; nothing reads its close
	return nil
}
