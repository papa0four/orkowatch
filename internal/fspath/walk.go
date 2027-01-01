// internal/fspath/walk.go

package fspath

import (
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
	"syscall"
)

// Errors Follow returns for a link that leads to no file.
var (
	// ErrNowhere means a link on the path points to a name that does not
	// exist. It is fs.ErrNotExist to errors.Is as well.
	ErrNowhere = errors.New("a link that leads nowhere")

	// ErrLoop means the links on the path lead back to one another, or are
	// more than the system crosses on one path.
	ErrLoop = errors.New("a link that leads back to itself")
)

// Step is one element met on the way to a file: its path, what it is itself,
// and, for a link, what the link holds.
type Step struct {
	Path string
	Info fs.FileInfo
	Link string
}

// Trail is the file a path leads to and every directory, link, and file met
// on the way to it, in the order they were met, the root of the file system
// first: whoever controls the root controls every name under it. Dead is the
// link the walk ended at with ErrNowhere or ErrLoop, which is the one whose
// text names what is not there and not always the last link met. Stopped is
// the element the walk could not go on from, for a refusal or for no answer,
// which is not among the steps. Absent is where the walk ended for want of a
// name.
type Trail struct {
	File    string
	Steps   []Step
	Dead    string
	Stopped string
	Absent  Absent
}

// Sought is what a program looks for in a directory it goes through, beyond
// the next name of the path, which is there. Whoever can add what is sought
// decides what the program finds.
type Sought uint8

const (
	// SeeksFile is set where a new file would be read: the program lists the
	// directory for files, or a file of the name it asks for is not there.
	SeeksFile Sought = 1 << iota

	// SeeksDirectory is set where a new directory would be gone through: the
	// program lists the directory for directories, or one of the name the
	// path goes on from is not there.
	SeeksDirectory
)

// Absent is a name a walk did not find: In is the directory it was looked for
// in, which is among the steps, and Sought what would be found there, a
// directory where the path goes on from the name and a file where it ends
// with it. The zero value is a walk that ended for no such reason.
type Absent struct {
	In     string
	Sought Sought
}

// Follow walks name in fsys one element at a time and returns where it leads.
// A link is read and followed as the system follows it: one that begins with
// a slash from the root of fsys, any other from the directory holding it,
// one that holds nothing to no file, and no more of them than the system
// crosses on one path. A period in name stays where it is and two periods go
// up from where the walk has led, never above the root, as the system takes
// them; fs.ValidPath refuses both, and reducing them beforehand would pass
// over a link. An element under what is no directory is refused, a period
// and two periods as well. The elements walked are those of name and of the
// links crossed, so their number is bounded by the length of name and by the
// link limit times the longest text a link holds.
func Follow(fsys fs.ReadLinkFS, name string) (Trail, error) {
	if name == "" || strings.HasPrefix(name, "/") {
		return Trail{}, &fs.PathError{Op: "follow", Path: name, Err: fs.ErrInvalid}
	}
	return follow(fsys, name, elements(name))
}

// follow walks pending, the elements of name, from the root of fsys.
func follow(fsys fs.ReadLinkFS, name string, pending []string) (Trail, error) {
	var trail Trail
	fail := func(err error) (Trail, error) {
		return trail, &fs.PathError{Op: "follow", Path: name, Err: err}
	}
	// at is the directory reached, or the file once the last element is
	// walked. linked counts the elements at the front of pending that a
	// link's text gave: only one of those, missing, is a link to nowhere.
	// from is the step of the link that gave each of them.
	at, isDir, links, linked := ".", true, 0, 0
	var from []int
	dead := func(link int, err error) (Trail, error) {
		trail.Dead = trail.Steps[link].Path
		return fail(err)
	}
	// stop is a walk that could not go on from element, which may be there.
	stop := func(element string, err error) (Trail, error) {
		trail.Stopped = element
		return trail, err
	}
	root, err := fsys.Lstat(at)
	if err != nil {
		return stop(at, err)
	}
	trail.Steps = append(trail.Steps, Step{Path: at, Info: root})
	for len(pending) > 0 {
		element := pending[0]
		pending = pending[1:]
		fromLink := linked > 0
		var gave int
		if fromLink {
			linked--
			gave, from = from[0], from[1:]
		}
		if !isDir {
			return fail(syscall.ENOTDIR)
		}
		switch element {
		case ".":
			continue
		case "..":
			at = path.Dir(at)
			continue
		}
		next := path.Join(at, element)
		info, err := fsys.Lstat(next)
		trail.Absent = absentIn(at, pending, err)
		switch {
		case err != nil && fromLink && errors.Is(err, fs.ErrNotExist):
			return dead(gave, nowhere{})
		case errors.Is(err, fs.ErrNotExist):
			return trail, err
		case err != nil:
			return stop(next, err)
		}
		step := Step{Path: next, Info: info}
		if info.Mode()&fs.ModeSymlink == 0 {
			trail.Steps = append(trail.Steps, step)
			at, isDir = next, info.IsDir()
			continue
		}
		if step.Link, err = fsys.ReadLink(next); err != nil {
			return stop(next, err)
		}
		trail.Steps = append(trail.Steps, step)
		link := len(trail.Steps) - 1
		if links++; links > maxLinks {
			return dead(link, ErrLoop)
		}
		text := elements(step.Link)
		switch {
		case strings.HasPrefix(step.Link, "/"):
			at = "."
		case len(text) == 0:
			return dead(link, nowhere{})
		}
		pending = append(text, pending...)
		from = append(slices.Repeat([]int{link}, len(text)), from...)
		linked += len(text)
	}
	trail.File = at
	return trail, nil
}

// absentIn is the name a walk did not find in the directory at, with pending
// the elements after it, where err says it is not there.
func absentIn(at string, pending []string, err error) Absent {
	if !errors.Is(err, fs.ErrNotExist) {
		return Absent{}
	}
	if len(pending) > 0 {
		return Absent{In: at, Sought: SeeksDirectory}
	}
	return Absent{In: at, Sought: SeeksFile}
}

// Unfinished reports whether err ended a walk with more of its path left
// that may be there: a refusal, a read that failed, or a name that cannot be
// walked. A path that ends where nothing is, at a link to nowhere, or at
// links that lead back to one another was walked as far as it goes.
func Unfinished(err error) bool {
	return err != nil && !absent(err) && !errors.Is(err, ErrLoop)
}

// elements are the names a slash path is made of. A path that ends in a
// slash names a directory, so it ends in a period here, which is refused
// under what is none.
func elements(name string) []string {
	names := strings.FieldsFunc(name, func(r rune) bool { return r == '/' })
	if len(names) > 0 && strings.HasSuffix(name, "/") {
		names = append(names, ".")
	}
	return names
}

// nowhere is ErrNowhere, and fs.ErrNotExist too, so a reader that passes
// over a file that is not there passes over a link to none unless it asks.
type nowhere struct{}

func (nowhere) Error() string { return ErrNowhere.Error() }
func (nowhere) Is(target error) bool {
	return target == ErrNowhere || target == fs.ErrNotExist
}
