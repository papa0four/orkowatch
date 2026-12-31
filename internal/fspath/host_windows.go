//go:build windows

// internal/fspath/host_windows.go

package fspath

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// volumePrefix begins what a junction holds when it mounts a volume, which
// is a directory of its own and leads to no other path.
const volumePrefix = `\\?\`

type (
	// junction is a junction described as the link it is.
	junction struct{ fs.FileInfo }

	// mounted is a junction that leads to no other path of its volume,
	// described as the directory it is: one a volume is mounted at.
	mounted struct{ fs.FileInfo }
)

func (j junction) Mode() fs.FileMode { return j.FileInfo.Mode()&^fs.ModeIrregular | fs.ModeSymlink }

func (m mounted) Mode() fs.FileMode { return m.FileInfo.Mode()&^fs.ModeIrregular | fs.ModeDir }
func (m mounted) IsDir() bool       { return true }

// lstat describes what path is itself. os.Lstat reports a junction as
// irregular, and os.Readlink reads what it holds: one to a directory is a
// link, and one a volume is mounted at is a directory. One that cannot be
// read is left a directory, for the system to follow or refuse. A name that
// Windows refuses as none, as one with a colon where no drive is, names no
// file, which os.Lstat does not say is one that does not exist.
func lstat(path string) (fs.FileInfo, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, windows.ERROR_INVALID_NAME) {
		return nil, &fs.PathError{Op: "lstat", Path: path, Err: fs.ErrNotExist}
	}
	if err != nil || info.Mode()&fs.ModeIrregular == 0 {
		return info, err
	}
	target, err := os.Readlink(path)
	switch attributes, ok := info.Sys().(*syscall.Win32FileAttributeData); {
	case err == nil && !strings.HasPrefix(target, volumePrefix):
		return junction{info}, nil
	case err == nil, ok && attributes.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0:
		return mounted{info}, nil
	}
	return info, nil
}

// linkText is a path or what a link holds as the system reads it. Windows
// takes two periods from the names before them and follows no link to do it,
// so the text is reduced the same way before it is walked. A separator at its
// end is kept: Windows opens only a directory by such a name.
func linkText(text string) string {
	if text == "" {
		return text
	}
	return endedAs(text, filepath.Clean(text))
}

// absolute is path as Windows resolves it: from the working directory, from
// the drive in use, or from the directory in use on the drive it names, and
// reduced as linkText reduces. path/filepath.Abs asks Windows for it.
func absolute(path string) (string, error) {
	full, err := filepath.Abs(path)
	if err != nil || path == "" {
		return full, err
	}
	return endedAs(path, full), nil
}

// endedAs is reduced with a separator at its end where text has one.
func endedAs(text, reduced string) string {
	if os.IsPathSeparator(text[len(text)-1]) && !os.IsPathSeparator(reduced[len(reduced)-1]) {
		reduced += string(filepath.Separator)
	}
	return reduced
}
