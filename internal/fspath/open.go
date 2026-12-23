// internal/fspath/open.go

package fspath

import (
	"errors"
	"io/fs"
	"os"
)

// ErrNotRegular means the path names something other than a regular file: a
// link, a directory, a FIFO, or a device.
var ErrNotRegular = errors.New("not a regular file")

// OpenTarget opens for reading the regular file path leads to, links followed,
// and fails with ErrNotRegular when it leads to anything else. It is for a
// file an administrator may keep behind a link, where OpenRegular is for one
// that must not be swapped for a link. The open does not wait on a FIFO.
func OpenTarget(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|noWait, 0) // #nosec G304 -- the caller's path, judged below
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && info.Mode().IsRegular() {
		return f, nil
	}
	if err == nil {
		err = refused(path)
	}
	return nil, errors.Join(err, f.Close())
}

// refused states that path is not a regular file.
func refused(path string) error {
	return &fs.PathError{Op: "open", Path: path, Err: ErrNotRegular}
}

// classify turns the failure to open path into ErrNotRegular when what is
// there is not a regular file, since the system reports a refused link or
// directory in words that differ by platform. It decides only how the failure
// reads; the open has already refused.
func classify(path string, err error) error {
	if info, lerr := os.Lstat(path); lerr == nil && !info.Mode().IsRegular() {
		return refused(path)
	}
	return err
}
