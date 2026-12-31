//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/fspath/host_unix.go

package fspath

import (
	"io/fs"
	"os"
	"path/filepath"
)

// lstat describes what path is itself.
func lstat(path string) (fs.FileInfo, error) { return os.Lstat(path) }

// linkText is a path or what a link holds as the system reads it: each
// element in turn, a link among them followed before two periods after it go
// up, so nothing of it is reduced beforehand.
func linkText(text string) string { return text }

// absolute is path from the root: as it is where it begins there, and from
// the working directory where it does not. Nothing of it is reduced, as
// linkText reduces nothing, where path/filepath.Abs takes two periods from
// the names before them.
func absolute(path string) (string, error) {
	if filepath.IsAbs(path) {
		return path, nil
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return dir + string(filepath.Separator) + path, nil
}
