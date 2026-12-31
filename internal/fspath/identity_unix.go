//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/fspath/identity_unix.go

package fspath

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// identityAt is the identity info holds: the system states it with the rest
// of what lstat describes, so path is not asked again.
func identityAt(path string, info fs.FileInfo) (identity, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return identity{}, &fs.PathError{Op: "identify", Path: path, Err: errors.ErrUnsupported}
	}
	return identity{volume: uint64(st.Dev), number: st.Ino}, nil // #nosec G115 -- compared for equality alone, which sign extension preserves
}

// identityOf is the identity of an open file.
func identityOf(file *os.File) (identity, error) {
	info, err := file.Stat()
	if err != nil {
		return identity{}, err
	}
	return identityAt(file.Name(), info)
}
