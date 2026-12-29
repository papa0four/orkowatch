//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/fspath/host_unix.go

package fspath

import (
	"io/fs"
	"os"
)

// lstat describes what path is itself.
func lstat(path string) (fs.FileInfo, error) { return os.Lstat(path) }
