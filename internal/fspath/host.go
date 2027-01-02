// internal/fspath/host.go

package fspath

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/papa0four/orkowatch/internal/treewalk"
)

// maxHostFile is the most of a host's file that is read whole. It is a
// chosen bound, not a measured one: far above any configuration or account
// file, and small enough to hold in memory.
const maxHostFile = 16 << 20

var (
	// ErrTooLarge means a file holds more than is read whole.
	ErrTooLarge = errors.New("larger than a file read whole may be")

	// ErrOutside means a link leads to a path that is not under the root of
	// the file system it is read in, another volume on Windows, or to one
	// its text alone does not give.
	ErrOutside = errors.New("a link that leads outside the file system read")
)

// Outside is ErrOutside with what the link holds, as the system reads it, for
// a reader that has to say where the link leads without opening it.
type Outside struct{ Text string }

func (Outside) Error() string { return ErrOutside.Error() }

// Is reports an Outside to be ErrOutside, for errors.Is.
func (Outside) Is(target error) bool { return target == ErrOutside }

// host is the file system under root, with limit the most of a file read
// whole. leads is where the text a link holds leads on this host, where that
// is not the text itself.
type host struct {
	root  string
	limit int64
	leads func(held string) string
}

// Host is the file system under root as a reader of the host's own files
// takes it. A file is read only when it is a regular file, links followed,
// so a directory entry or an include that names a FIFO or a device is
// refused with ErrNotRegular and never waited on, and one too large to read
// whole fails with ErrTooLarge. os.DirFS does neither. A link is described
// and read as itself for Follow. Each read is held to treewalk.ReadBound and
// ends with ctx. A path that went unanswered fails from then on with
// treewalk.ErrNoAnswer, as does every path under it, without being asked.
func Host(ctx context.Context, root string) fs.ReadLinkFS {
	return HostLeading(ctx, root, nil)
}

// HostLeading is Host on a host where the text a link holds may name a path
// by another name the host has for it, as a share of its own names a
// directory. leads gives the path of the host such text leads to, and the
// text itself for any other. It is called under the bound of a read, by more
// than one goroutine.
func HostLeading(ctx context.Context, root string, leads func(held string) string) fs.ReadLinkFS {
	return bounded{ctx: ctx, fsys: host{root: root, limit: maxHostFile, leads: leads}, bound: treewalk.ReadBound, quiet: new(quietNames)}
}

// path is where name is on the host, or why name names nothing.
func (h host) path(op, name string) (string, error) {
	if !fs.ValidPath(name) {
		return "", &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	return filepath.Join(h.root, filepath.FromSlash(name)), nil
}

// Open opens a regular file or a directory.
func (h host) Open(name string) (fs.File, error) {
	path, err := h.path("open", name)
	if err != nil {
		return nil, err
	}
	file, err := openListed(path)
	if err != nil {
		return nil, err
	}
	return file, nil
}

// ReadFile reads a regular file whole, up to the limit.
func (h host) ReadFile(name string) ([]byte, error) {
	path, err := h.path("read", name)
	if err != nil {
		return nil, err
	}
	file, err := openTarget(path)
	if err != nil {
		return nil, err
	}
	defer file.Close() //nolint:errcheck // read-only file; close error does not affect what was read

	return readWhole(file, path, h.limit)
}

// ReadDir lists a directory in the order of its names.
func (h host) ReadDir(name string) ([]fs.DirEntry, error) {
	path, err := h.path("readdir", name)
	if err != nil {
		return nil, err
	}
	return os.ReadDir(path)
}

// Lstat describes what name is itself, a link not followed.
func (h host) Lstat(name string) (fs.FileInfo, error) {
	path, err := h.path("lstat", name)
	if err != nil {
		return nil, err
	}
	return lstat(path)
}

// ReadLink returns what the link name holds, in the slashes of fs.FS. A link
// that holds an absolute path of the host is given from the root, with a
// slash before it, and one that leads out from under the root is an Outside.
func (h host) ReadLink(name string) (string, error) {
	path, err := h.path("readlink", name)
	if err != nil {
		return "", err
	}
	target, err := os.Readlink(path)
	if err != nil {
		return "", err
	}
	held := linkText(target)
	if h.leads != nil {
		held = h.leads(held)
	}
	text, ok := linkUnder(h.root, held)
	if !ok {
		return "", &fs.PathError{Op: "readlink", Path: path, Err: Outside{Text: held}}
	}
	return text, nil
}

// linkUnder is what a link holds as a name in the file system under root:
// text that is no whole path as it is, and a whole path from root with a
// slash before it. It reports false for a path that is not under root, and
// for a Windows drive with no path from its root, which is taken from that
// drive's working directory and so is not said by the link.
//
// The text is compared with root as written and nothing of it is reduced,
// since two periods after a link go up from where the link leads. Under the
// root of a volume, which is every root a host is read from, the walk stops
// them at the root as the system does. Under any other root they may lead
// above it, which only a tree made for a test can show.
func linkUnder(root, text string) (string, bool) {
	if filepath.VolumeName(text) == "" && strings.HasPrefix(text, string(filepath.Separator)) {
		text = filepath.VolumeName(root) + text
	}
	switch {
	case !filepath.IsAbs(text) && filepath.VolumeName(text) != "":
		return "", false
	case !filepath.IsAbs(text):
		return filepath.ToSlash(text), true
	}
	base := strings.TrimRight(root, string(filepath.Separator))
	if len(text) < len(base) || fold(text[:len(base)]) != fold(base) {
		return "", false
	}
	rest := text[len(base):]
	if rest != "" && !os.IsPathSeparator(rest[0]) {
		return "", false
	}
	return "/" + FromRoot(filepath.ToSlash(rest)), true
}

// Stat describes what name leads to, links followed.
func (h host) Stat(name string) (fs.FileInfo, error) {
	path, err := h.path("stat", name)
	if err != nil {
		return nil, err
	}
	return os.Stat(path)
}
