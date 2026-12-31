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

// openTarget opens for reading the regular file path leads to, links followed,
// and fails with ErrNotRegular when it leads to anything else. It is for a
// file an administrator may keep behind a link, where OpenRegular is for one
// that must not be swapped for a link. The open does not wait on a FIFO.
func openTarget(path string) (*os.File, error) {
	return openWhere(path, fs.FileMode.IsRegular)
}

// openListed is openTarget for a file system whose directories are opened as
// well, to list.
func openListed(path string) (*os.File, error) {
	return openWhere(path, func(mode fs.FileMode) bool { return mode.IsRegular() || mode.IsDir() })
}

// openWhere opens for reading what path leads to, links followed, where its
// mode is wanted, and fails with ErrNotRegular where it is not. The mode is
// read from the open file and not from the path a second time.
func openWhere(path string, wanted func(fs.FileMode) bool) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|noWait, 0) // #nosec G304 -- the caller's path, judged below
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && wanted(info.Mode()) {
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
