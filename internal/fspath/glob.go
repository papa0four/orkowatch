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
func Glob(fsys fs.ReadLinkFS, pattern string) ([]string, error) {
	return expand(fsys, pattern, true)
}

// Matching is Glob for a program that lists a directory and compares each
// name itself, to which a leading period is a character like any other.
func Matching(fsys fs.ReadLinkFS, pattern string) ([]string, error) {
	return expand(fsys, pattern, false)
}

// GlobDir is the directory every match of pattern is found under: the
// elements before the first that is more than a name, and before the last
// where every element is a name. Whoever can write there decides what the
// pattern matches, whether or not it matches anything now. It is a period
// for the root of the file system.
func GlobDir(pattern string) string {
	elements := patternElements(pattern)
	for i, element := range elements {
		if strings.ContainsAny(element, globMeta) {
			return under(elements[:i]...)
		}
	}
	return under(elements[:len(elements)-1]...)
}

// patternElements are the elements of pattern, a period alone for a pattern
// that names the root. None is reduced: two periods after a link go up from
// where the link leads, which the text alone does not say. A pattern that
// ends in a slash ends in a period, as a name does, so it matches a directory
// and no file: sshd was seen to read no file an Include names with one.
func patternElements(pattern string) []string {
	if names := elements(pattern); len(names) > 0 {
		return names
	}
	return []string{"."}
}

// under is the name elements make as they are written, and a period where
// there is none. path.Join would take two periods from the name before them.
func under(elements ...string) string {
	if len(elements) == 0 {
		return "."
	}
	return strings.Join(elements, "/")
}

// Below is the name of what a program opens as dir, a slash, and name, with
// nothing of either reduced: two periods in name go up from where a link
// before them leads. path.Join takes them from the text, which names another
// file.
func Below(dir, name string) string {
	if dir == "." {
		return name
	}
	return strings.TrimRight(dir, "/") + "/" + name
}

// FromRoot is the name in Host("/") of a slash path that begins at the root,
// as written, which Follow then walks as the system does. It is a period for
// the root itself.
func FromRoot(path string) string {
	if name := strings.TrimLeft(path, "/"); name != "" {
		return name
	}
	return "."
}

// Rooted splits a path of the host into the root of its volume and its name
// in Host(root), which is a period for the root itself. A path that is not
// absolute is taken from the working directory. Two periods in it are read
// as the system reads them, so on Unix the name still holds them, for the
// walk to take from where a link before them leads.
func Rooted(path string) (root, name string, err error) {
	if path, err = absolute(path); err != nil {
		return "", "", err
	}
	volume := filepath.VolumeName(path)
	return volume + string(filepath.Separator), FromRoot(filepath.ToSlash(path[len(volume):])), nil
}

// HostPath is the path of the host that name is in Host(root), as written.
func HostPath(root, name string) string {
	if name == "." {
		return root
	}
	return root + filepath.FromSlash(name)
}

// expand matches pattern one element at a time. hidden is set where a name
// that begins with a period needs an element that begins with one. Each
// directory searched is walked to first, so the walks made are as many as
// the directories the pattern's elements match.
func expand(fsys fs.ReadLinkFS, pattern string, hidden bool) ([]string, error) {
	var unsearched []error
	dirs := []string{"."}
	elements := patternElements(pattern)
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
				found = append(found, Below(dir, name))
			}
		}
		dirs = found
	}
	return dirs, errors.Join(unsearched...)
}

// searched is the directory dir leads to, and false where it is absent or no
// directory. What it is comes from the walk and is not asked for again: a
// walk that ends by going up ends at a directory.
func searched(fsys fs.ReadLinkFS, dir string) (string, bool, error) {
	trail, err := Follow(fsys, dir)
	switch {
	case absent(err):
		return "", false, nil
	case err != nil:
		return "", false, err
	}
	info, reached := trail.Reached()
	return trail.File, !reached || info.IsDir(), nil
}

// named returns the names in dir that element matches, none where dir is
// absent or no directory.
func named(fsys fs.ReadLinkFS, dir, element string, hidden bool) ([]string, error) {
	at, isDir, err := searched(fsys, dir)
	if err != nil || !isDir {
		return nil, err
	}
	entries, err := fs.ReadDir(fsys, at)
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
//
// A period or two periods is present in a directory and names no entry of
// it.
func present(fsys fs.ReadLinkFS, dir, name string) ([]string, error) {
	at, isDir, err := searched(fsys, dir)
	switch {
	case err != nil || !isDir:
		return nil, err
	case name == "." || name == "..":
		return []string{name}, nil
	}
	_, err = fsys.Lstat(path.Join(at, name))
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
