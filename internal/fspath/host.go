// internal/fspath/host.go

package fspath

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// maxHostFile is the most of a host's file that is read whole. It is a
// chosen bound, not a measured one: far above any configuration or account
// file, and small enough to hold in memory.
const maxHostFile = 16 << 20

// ErrTooLarge means a file holds more than is read whole.
var ErrTooLarge = errors.New("larger than a file read whole may be")

// host is the file system under root, with limit the most of a file read
// whole.
type host struct {
	root  string
	limit int64
}

// Host is the file system under root as a reader of the host's own files
// takes it. A file is read only when it is a regular file, links followed,
// so a directory entry or an include that names a FIFO or a device is
// refused with ErrNotRegular and never waited on, and one too large to read
// whole fails with ErrTooLarge. os.DirFS does neither.
func Host(root string) fs.FS {
	return host{root: root, limit: maxHostFile}
}

// path is where name is on the host, or why name names nothing.
func (h host) path(op, name string) (string, error) {
	if !fs.ValidPath(name) {
		return "", &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	return filepath.Join(h.root, filepath.FromSlash(name)), nil
}

// Open opens a regular file or a directory.
func (h host) Open(name string) (fs.File, error) {
	path, err := h.path("open", name)
	if err != nil {
		return nil, err
	}
	file, err := OpenTarget(path)
	if info, statErr := os.Stat(path); errors.Is(err, ErrNotRegular) && statErr == nil && info.IsDir() {
		return os.Open(path) // #nosec G304 -- a directory of the host, to list
	}
	if err != nil {
		return nil, err
	}
	return file, nil
}

// ReadFile reads a regular file whole, up to the limit.
func (h host) ReadFile(name string) ([]byte, error) {
	path, err := h.path("read", name)
	if err != nil {
		return nil, err
	}
	file, err := OpenTarget(path)
	if err != nil {
		return nil, err
	}
	defer file.Close() //nolint:errcheck // read-only file; close error does not affect what was read

	data, err := io.ReadAll(io.LimitReader(file, h.limit+1))
	switch {
	case err != nil:
		return nil, err
	case int64(len(data)) > h.limit:
		return nil, &fs.PathError{Op: "read", Path: path, Err: ErrTooLarge}
	}
	return data, nil
}

// ReadDir lists a directory in the order of its names.
func (h host) ReadDir(name string) ([]fs.DirEntry, error) {
	path, err := h.path("readdir", name)
	if err != nil {
		return nil, err
	}
	return os.ReadDir(path)
}

// Stat describes what name leads to, links followed.
func (h host) Stat(name string) (fs.FileInfo, error) {
	path, err := h.path("stat", name)
	if err != nil {
		return nil, err
	}
	return os.Stat(path)
}
