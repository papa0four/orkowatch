// internal/fspath/glob.go

package fspath

import (
	"errors"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/papa0four/orkowatch/internal/wildcard"
)

// Glob returns the paths under fsys that pattern matches, as Files.Glob does,
// for a caller to whom the directories searched are nothing more.
func Glob(fsys fs.ReadLinkFS, pattern string) ([]string, error) {
	return In(fsys).Glob(pattern)
}

// Matching is Glob for a program that lists a directory and compares each
// name itself, to which a leading period is a character like any other.
func Matching(fsys fs.ReadLinkFS, pattern string) ([]string, error) {
	return In(fsys).expand(pattern, false, nil)
}

// Glob returns the paths pattern matches, as glob(3) matches them: element
// by element, in the order of the whole paths, with a name that begins with a
// period matched only by an element that begins with one. What is between
// brackets is read as sshd reads it (wildcard.OpenSSH), whose Include is the
// one pattern here that a host's files give; the others are owatch's own. A
// directory that is there and could not be searched is returned as an error
// beside what was matched, where path/filepath.Glob and io/fs.Glob read it as
// holding nothing. One that failed with an error among passed holds nothing
// here too, for a program that was seen to go on past it.
//
// Each directory a wildcard is matched in, and each name looked for in what
// a wildcard matched, is among Walks, whether or not anything is there:
// whoever can add to one of them decides what the pattern matches.
func (f *Files) Glob(pattern string, passed ...error) ([]string, error) {
	return f.expand(pattern, true, passed)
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

// expand matches pattern one element at a time. None is reduced: two periods
// after a link go up from where the link leads, which the text alone does not
// say. A pattern that ends in a slash matches a directory and no file: sshd
// was seen to read no file an Include names with one. hidden is set where a
// name that begins with a period needs an element that begins with one, and a
// directory that failed with one of passed holds nothing. A name between
// two wildcards is walked with what follows it, so a pattern costs a listing
// for each directory a wildcard is matched in and a walk for each path its
// last name is looked for by.
func (f *Files) expand(pattern string, hidden bool, passed []error) ([]string, error) {
	var unsearched []error
	dirs := []string{"."}
	elements, possible := wildcard.OpenSSH.Path(pattern)
	if !possible {
		return nil, nil
	}
	for i, element := range elements {
		name, literal := element.Literal()
		last := i == len(elements)-1
		var found []string
		for _, dir := range dirs {
			var names []string
			var err error
			switch {
			case !literal && last:
				names, err = f.named(dir, element, SeeksFile, hidden)
			case !literal:
				names, err = f.named(dir, element, SeeksDirectory, hidden)
			case last:
				names, err = f.present(dir, name)
			default:
				names = []string{name}
			}
			if err != nil && !slices.ContainsFunc(passed, func(p error) bool { return errors.Is(err, p) }) {
				unsearched = append(unsearched, err)
			}
			for _, name := range names {
				found = append(found, Below(dir, name))
			}
		}
		dirs = found
	}
	slices.Sort(dirs)
	return dirs, errors.Join(unsearched...)
}

// named searches dir for sought and returns the names in it that element
// matches, none where dir is absent or no directory. The directory itself and
// the one it is in are among them where the system lists them: sshd was seen
// to read ../x for .*/x.
func (f *Files) named(dir string, element wildcard.Pattern, sought Sought, hidden bool) ([]string, error) {
	entries, err := f.List(dir, sought)
	if absent(err) {
		return nil, nil
	}
	var names []string
	if err == nil && hidden && element.Dotted() {
		for _, itself := range listedOfItself {
			if element.Match(itself) {
				names = append(names, itself)
			}
		}
	}
	for _, entry := range entries {
		if hidden && strings.HasPrefix(entry.Name(), ".") && !element.Dotted() {
			continue
		}
		if element.Match(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	return names, err
}

// present walks name in dir and returns it where dir holds it, a link that
// leads to no file among what it holds: glob(3) asks what the name is and
// follows no link, so sshd was seen to refuse a configuration whose Include
// names such a link. A walk that led somewhere, or ended at a name that no
// link gave and is not there, has answered. Any other may have ended before
// name or at the link name is, so dir is asked for it. It holds nothing where
// its links lead back to one another: sshd was seen to go on past one there,
// in the releases that refuse to list it as well.
func (f *Files) present(dir, name string) ([]string, error) {
	switch err := f.led(Below(dir, name)).err; {
	case err == nil:
		return []string{name}, nil
	case errors.Is(err, fs.ErrNotExist) && !errors.Is(err, ErrNowhere):
		return nil, nil
	}
	trail, err := Follow(f.fsys, Below(dir, "."))
	if err == nil {
		_, err = f.fsys.Lstat(path.Join(trail.File, name))
	}
	switch {
	case absent(err) || errors.Is(err, ErrLoop):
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
