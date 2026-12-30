//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/fspath/host_unix.go

package fspath

import (
	"io/fs"
	"os"
)

// lstat describes what path is itself.
func lstat(path string) (fs.FileInfo, error) { return os.Lstat(path) }

// linkText is a path or what a link holds as the system reads it: each
// element in turn, a link among them followed before two periods after it go
// up, so nothing of it is reduced beforehand.
func linkText(text string) string { return text }
