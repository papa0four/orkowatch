// internal/fspath/glob.go

package fspath

import (
	"errors"
	"io/fs"
	"path"
	"path/filepath"
	"strings"
	"syscall"
)

// globMeta are the characters that make a pattern's element more than a name.
const globMeta = `*?[\`

// Glob returns the paths under fsys that pattern matches, as glob(3) matches
// them: element by element, in the order of their names, with a name that
// begins with a period matched only by an element that begins with one. A
// directory that is there and could not be searched is returned as an error
// beside what was matched, where path/filepath.Glob and io/fs.Glob read it as
// holding nothing.
func Glob(fsys fs.FS, pattern string) ([]string, error) {
	return expand(fsys, pattern, true)
}

// Matching is Glob for a program that lists a directory and compares each
// name itself, to which a leading period is a character like any other.
func Matching(fsys fs.FS, pattern string) ([]string, error) {
	return expand(fsys, pattern, false)
}

// GlobDir is the directory every match of pattern is found under: the
// elements before the first that is more than a name, and before the last
// where every element is a name. Whoever can write there decides what the
// pattern matches, whether or not it matches anything now. It is a period
// for the root of the file system.
func GlobDir(pattern string) string {
	elements := strings.Split(pattern, "/")
	for i, element := range elements {
		if strings.ContainsAny(element, globMeta) {
			return path.Join(append([]string{"."}, elements[:i]...)...)
		}
	}
	return path.Dir(pattern)
}

// Rooted splits a path of the host into the root of its volume and its name
// in Host(root), which is a period for the root itself. A path that is not
// absolute is taken from the working directory.
func Rooted(path string) (root, name string, err error) {
	if path, err = filepath.Abs(path); err != nil {
		return "", "", err
	}
	root = filepath.VolumeName(path) + string(filepath.Separator)
	if name = filepath.ToSlash(strings.TrimPrefix(path, root)); name == "" {
		name = "."
	}
	return root, name, nil
}

// expand matches pattern one element at a time. hidden is set where a name
// that begins with a period needs an element that begins with one.
func expand(fsys fs.FS, pattern string, hidden bool) ([]string, error) {
	var unsearched []error
	dirs := []string{"."}
	elements := strings.Split(pattern, "/")
	for i, element := range elements {
		var found []string
		for _, dir := range dirs {
			var names []string
			var err error
			switch {
			case strings.ContainsAny(element, globMeta):
				names, err = named(fsys, dir, element, hidden)
			case i < len(elements)-1:
				names = []string{element}
			default:
				names, err = present(fsys, dir, element)
			}
			if errors.Is(err, path.ErrBadPattern) {
				return nil, err
			}
			if err != nil {
				unsearched = append(unsearched, err)
			}
			for _, name := range names {
				found = append(found, path.Join(dir, name))
			}
		}
		dirs = found
	}
	return dirs, errors.Join(unsearched...)
}

// named returns the names in dir that element matches, none where dir is
// absent or no directory.
func named(fsys fs.FS, dir, element string, hidden bool) ([]string, error) {
	info, err := fs.Stat(fsys, dir)
	switch {
	case absent(err):
		return nil, nil
	case err != nil:
		return nil, err
	case !info.IsDir():
		return nil, nil
	}
	entries, err := fs.ReadDir(fsys, dir)
	var names []string
	for _, entry := range entries {
		if hidden && strings.HasPrefix(entry.Name(), ".") && !strings.HasPrefix(element, ".") {
			continue
		}
		switch ok, malformed := path.Match(element, entry.Name()); {
		case malformed != nil:
			return nil, malformed
		case ok:
			names = append(names, entry.Name())
		}
	}
	return names, err
}

// present returns name where dir holds it, a link that leads to no file
// among what it holds: glob(3) asks what the name is and follows no link, so
// sshd was seen to refuse a configuration whose Include names such a link.
func present(fsys fs.FS, dir, name string) ([]string, error) {
	_, err := fs.Lstat(fsys, path.Join(dir, name))
	switch {
	case absent(err):
		return nil, nil
	case err != nil:
		return nil, err
	}
	return []string{name}, nil
}

// absent reports whether err says nothing is at a path: it does not exist,
// or what should be a directory on the way to it is none.
func absent(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}
