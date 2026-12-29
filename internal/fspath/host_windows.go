//go:build windows

// internal/fspath/host_windows.go

package fspath

import (
	"io/fs"
	"os"
	"strings"
)

// volumePrefix begins what a junction holds when it mounts a volume, which
// is a directory of its own and leads to no other path.
const volumePrefix = `\\?\`

// junction is a junction described as the link it is.
type junction struct{ fs.FileInfo }

func (j junction) Mode() fs.FileMode { return j.FileInfo.Mode()&^fs.ModeIrregular | fs.ModeSymlink }

// lstat describes what path is itself. A junction to a directory is a link:
// os.Lstat reports one as irregular, and os.Readlink reads what it holds.
func lstat(path string) (fs.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&fs.ModeIrregular == 0 {
		return info, err
	}
	if target, err := os.Readlink(path); err != nil || strings.HasPrefix(target, volumePrefix) {
		return info, nil
	}
	return junction{info}, nil
}
