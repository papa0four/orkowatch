// internal/fspath/identity.go

package fspath

import (
	"errors"
	"io/fs"
)

// identity is a file of a host apart from its names: the volume it is on and
// its number there. Two of them are compared with ==, as os.SameFile compares
// what it keeps to itself, so files can be looked up by it.
type identity struct {
	volume, number uint64
}

// identity reads which file name is, a link not followed. info is what Lstat
// said of it.
func (h host) identity(name string, info fs.FileInfo) (identity, error) {
	path, err := h.path("identify", name)
	if err != nil {
		return identity{}, err
	}
	return identityAt(path, info)
}

// openFile opens the regular file name leads to and reads which file it is
// from the open file, so what is at name later changes neither.
func (h host) openFile(name string) (fs.File, identity, error) {
	path, err := h.path("open", name)
	if err != nil {
		return nil, identity{}, err
	}
	file, err := openTarget(path)
	if err != nil {
		return nil, identity{}, err
	}
	id, err := identityOf(file)
	if err != nil {
		return nil, identity{}, errors.Join(err, file.Close())
	}
	return file, id, nil
}
