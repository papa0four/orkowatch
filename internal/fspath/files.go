// internal/fspath/files.go

package fspath

import (
	"errors"
	"io"
	"io/fs"
	"iter"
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
	// and searched as a directory. host is fsys where that is a host's, whose
	// files have an identity, and known the name each of them is known by. No
	// content is kept. It is for one goroutine.
	Files struct {
		fsys     fs.ReadLinkFS
		host     reader
		limit    int64
		walked   map[string]*walk
		searched map[string]*walk
		asked    []*walk
		known    map[identity]string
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
	// to another name where the file has more than one. id is which file of a
	// host the walk met, and unidentified why that could not be read.
	Found struct {
		File         string
		Trail        Trail
		id           identity
		unidentified error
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
)

// In returns the files of fsys, none of them found yet.
func In(fsys fs.ReadLinkFS) *Files {
	files := &Files{fsys: fsys, limit: maxHostFile, walked: map[string]*walk{}, searched: map[string]*walk{}, known: map[identity]string{}}
	if host, ok := fsys.(bounded); ok {
		files.host = host
	}
	return files
}

// Find returns the file name leads to, with the error of Follow where it
// leads to none. A file of a host is known by its volume and file number, and
// is looked up by them, so what a name costs does not grow with the files
// found before it. One whose number cannot be read is known by where its name
// leads, and Read refuses it. A file system that is not a host's, as one made
// for a test, has all its files known by where their names lead.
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

// find walks name and names the file it leads to. Which file a host has there
// is read now for each name, so Read compares with what this walk met and not
// with what is at the path by then.
func (f *Files) find(name string) (Found, error) {
	trail, err := Follow(f.fsys, name)
	if err != nil {
		return Found{Trail: trail}, err
	}
	found := Found{File: trail.File, Trail: trail}
	info, reached := trail.Reached()
	if f.host == nil || !reached {
		return found, nil
	}
	if found.id, found.unidentified = f.host.identity(trail.File, info); found.unidentified == nil {
		found.File = f.knownAs(found.id, trail.File)
	}
	return found, nil
}

// knownAs returns the name the file of a host is known by, which is name where
// it was not found before.
func (f *Files) knownAs(id identity, name string) string {
	if first, found := f.known[id]; found {
		return first
	}
	f.known[id] = name
	return name
}

// Read reads whole the regular file found leads to. A file of a host is
// compared as opened with the one the walk met, so a file put in its place
// between the two fails with ErrChanged and is not read as the one found, and
// one the walk could not tell from another fails with the reason. Anything but
// a regular file fails with ErrNotRegular and a file over the limit with
// ErrTooLarge.
func (f *Files) Read(found Found) ([]byte, error) {
	path := found.Trail.File
	walked, ok := found.Trail.Reached()
	if !ok || !walked.Mode().IsRegular() {
		return nil, &fs.PathError{Op: "read", Path: path, Err: ErrNotRegular}
	}
	file, err := f.open(found)
	if err != nil {
		return nil, err
	}
	defer file.Close() //nolint:errcheck // read-only file; close error does not affect what was read

	return readWhole(file, path, f.limit)
}

// open opens the file found leads to, and of a host only the one the walk met.
func (f *Files) open(found Found) (fs.File, error) {
	path := found.Trail.File
	switch {
	case f.host == nil:
		return f.fsys.Open(path)
	case found.unidentified != nil:
		return nil, found.unidentified
	}
	file, opened, err := f.host.openFile(path)
	if err != nil {
		return nil, err
	}
	if opened != found.id {
		return nil, errors.Join(&fs.PathError{Op: "read", Path: path, Err: ErrChanged}, file.Close())
	}
	return file, nil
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
