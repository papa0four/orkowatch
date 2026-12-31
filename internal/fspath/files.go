// internal/fspath/files.go

package fspath

import (
	"errors"
	"io"
	"io/fs"
	"iter"
	"os"
)

// ErrChanged means the file opened is not the one the walk to it met: what
// is at the path was replaced between the two.
var ErrChanged = errors.New("replaced while it was read")

type (
	// Files finds and reads the files of one file system for one reader, and
	// knows each by the file itself, so two names of one file, a link or a
	// hard link, are one file to the reader. A name is walked once and where
	// it led is kept, a failure as well, so the reader has one account of
	// the file system however often it asks. asked is each name in the order
	// it was first asked for, and searched each directory something was looked
	// for in, which is apart from walked: a name can be asked for as a file
	// and searched as a directory. No content is kept. It is for one
	// goroutine.
	Files struct {
		fsys     fs.ReadLinkFS
		limit    int64
		walked   map[string]*walk
		searched map[string]*walk
		asked    []*walk
		names    map[string]string
		known    []knownFile
	}

	// walk is where a name led, or why it led to no file, and what was looked
	// for in the directory it led to.
	walk struct {
		name   string
		found  Found
		err    error
		sought Sought
	}

	// Found is the file a name led to. File is the name the file is known
	// by for as long as the Files that found it is used: where the first
	// name that reached it led. Trail is the way this name took, and leads
	// to another name where the file has more than one.
	Found struct {
		File  string
		Trail Trail
	}

	// Walked is one name asked for: the trail its walk took, as much of it
	// as was walked, the error the walk ended with, and what was looked for
	// in the directory it led to, nothing where the name was not searched.
	Walked struct {
		Name   string
		Trail  Trail
		Err    error
		Sought Sought
	}

	// knownFile is a file of a host and the name it is known by.
	knownFile struct {
		info fs.FileInfo
		name string
	}
)

// In returns the files of fsys, none of them found yet.
func In(fsys fs.ReadLinkFS) *Files {
	return &Files{fsys: fsys, limit: maxHostFile, walked: map[string]*walk{}, searched: map[string]*walk{}, names: map[string]string{}}
}

// Find returns the file name leads to, with the error of Follow where it
// leads to none. A file of a host is known by its volume and file number, as
// os.SameFile compares them, so the first sight of a path costs a comparison
// with each file found before it and a name asked again costs a lookup. A
// file system that states no such thing, as one made for a test, has its
// files known by where their names lead.
func (f *Files) Find(name string) (Found, error) {
	was := f.led(name)
	return was.found, was.err
}

// Walk walks name for its trail alone, so the path to it is among Walks
// whether or not a file is there. Whoever reads the file reports what cannot
// be read of it.
func (f *Files) Walk(name string) {
	f.led(name)
}

// Search walks dir as a directory sought is looked for in, so the path to it
// and what a new name there would decide are among Walks whether or not the
// directory is there. Whoever reads what is in it reports what cannot be.
func (f *Files) Search(dir string, sought Sought) {
	f.search(dir, sought)
}

// List searches dir for sought and returns what it holds, in the order of
// the names. It fails with the error of Follow where dir leads nowhere, and
// with ENOTDIR where it leads to what is no directory. What was listed before
// a read failed is returned with the error.
func (f *Files) List(dir string, sought Sought) ([]fs.DirEntry, error) {
	was := f.search(dir, sought)
	if was.err != nil {
		return nil, was.err
	}
	return fs.ReadDir(f.fsys, was.found.Trail.File)
}

// search is where dir led, walked the first time it is searched.
func (f *Files) search(dir string, sought Sought) *walk {
	was, searched := f.searched[dir]
	if !searched {
		trail, err := Follow(f.fsys, Below(dir, "."))
		was = &walk{name: dir, found: Found{Trail: trail}, err: err}
		f.searched[dir] = was
		f.asked = append(f.asked, was)
	}
	was.sought |= sought
	return was
}

// led is where name led, walked the first time it is asked for.
func (f *Files) led(name string) *walk {
	was, asked := f.walked[name]
	if !asked {
		found, err := f.find(name)
		was = &walk{name: name, found: found, err: err}
		f.walked[name] = was
		f.asked = append(f.asked, was)
	}
	return was
}

// Walks yields each name asked for and each directory searched, with the
// trail its walk took and the error it ended with, in the order they were
// first asked for. Whoever judges what a reader trusted takes it from here,
// so no file the reader found is left out, and no name whose walk was cut
// short is taken as walked.
func (f *Files) Walks() iter.Seq[Walked] {
	return func(yield func(Walked) bool) {
		for _, was := range f.asked {
			if !yield(Walked{Name: was.name, Trail: was.found.Trail, Err: was.err, Sought: was.sought}) {
				return
			}
		}
	}
}

// find walks name and names the file it leads to.
func (f *Files) find(name string) (Found, error) {
	trail, err := Follow(f.fsys, name)
	if err != nil {
		return Found{Trail: trail}, err
	}
	known, seen := f.names[trail.File]
	if !seen {
		known = trail.File
		if info, ok := trail.Reached(); ok && ofHost(info) {
			known = f.knownAs(info, trail.File)
		}
		f.names[trail.File] = known
	}
	return Found{File: known, Trail: trail}, nil
}

// ofHost reports whether info describes a file of a host, the only kind
// os.SameFile holds for. On Windows os reads a file's volume and index at the
// first comparison and not as it describes the file, so this is also where
// they are read: at the walk, and not from what is at the path later.
func ofHost(info fs.FileInfo) bool {
	return os.SameFile(info, info)
}

// knownAs returns the name the file of a host info describes is known by,
// which is name where it was not found before.
func (f *Files) knownAs(info fs.FileInfo, name string) string {
	for _, file := range f.known {
		if os.SameFile(file.info, info) {
			return file.name
		}
	}
	f.known = append(f.known, knownFile{info: info, name: name})
	return name
}

// Read reads whole the regular file found leads to. A file of a host, which
// is one os.SameFile holds for, is compared as opened with the one the walk
// met, so a file put in its place between the two fails with ErrChanged and
// is not read as the one found. Anything but a regular file fails with
// ErrNotRegular and a file over the limit with ErrTooLarge.
func (f *Files) Read(found Found) ([]byte, error) {
	path := found.Trail.File
	walked, ok := found.Trail.Reached()
	if !ok || !walked.Mode().IsRegular() {
		return nil, &fs.PathError{Op: "read", Path: path, Err: ErrNotRegular}
	}
	file, err := f.fsys.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close() //nolint:errcheck // read-only file; close error does not affect what was read

	opened, err := file.Stat()
	switch {
	case err != nil:
		return nil, err
	case !opened.Mode().IsRegular():
		return nil, &fs.PathError{Op: "read", Path: path, Err: ErrNotRegular}
	case ofHost(opened) && !os.SameFile(walked, opened):
		return nil, &fs.PathError{Op: "read", Path: path, Err: ErrChanged}
	}
	return readWhole(file, path, f.limit)
}

// readWhole reads file, which is at path, up to limit.
func readWhole(file io.Reader, path string, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	switch {
	case err != nil:
		return nil, err
	case int64(len(data)) > limit:
		return nil, &fs.PathError{Op: "read", Path: path, Err: ErrTooLarge}
	}
	return data, nil
}

// Reached describes what the trail leads to. It reports false where the last
// element walked is not that, as when the path ends in two periods.
func (t Trail) Reached() (fs.FileInfo, bool) {
	if len(t.Steps) == 0 {
		return nil, false
	}
	last := t.Steps[len(t.Steps)-1]
	return last.Info, last.Path == t.File && last.Info.Mode()&fs.ModeSymlink == 0
}

// ToDirectory reports whether the trail of a walk that ended without an
// error leads to a directory. One that ends in two periods does: they go up
// from one directory to another.
func (t Trail) ToDirectory() bool {
	info, reached := t.Reached()
	return !reached || info.IsDir()
}
