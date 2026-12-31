//go:build linux || freebsd

// internal/security/checker/sysctlconf.go

package checker

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/wildcard"
)

type (
	// sysctlPlaces are where a platform's programs read the kernel values they
	// set as the host starts, relative to the root of the file system read:
	// files, and directories of which each file named *.conf is read.
	// assignment reads one line as those programs do, giving the name with
	// dots between its parts, and patterns says that they take a name as a
	// pattern of names.
	sysctlPlaces struct {
		files, dirs []string
		assignment  func(line string) (key, value string, ok bool)
		patterns    bool
	}

	// sysctlLine is one line that sets a value. pattern is the name as the
	// line has it where that is a pattern, and empty where it is the name.
	sysctlLine struct {
		setting
		pattern string
	}

	// sysctlFiles are the lines of those files that set the values asked
	// for, by the value's name, in the order of the places and of the names
	// in each directory. A file is read once however many names lead to it.
	// unread says why a file could not be read.
	sysctlFiles struct {
		sets   map[string][]sysctlLine
		unread []string
	}
)

// sysctlConfSuffix ends the name of each file read from a directory
// (sysctl.d(5)).
const sysctlConfSuffix = ".conf"

// readSysctlFiles reads the lines that set one of names, each written with
// dots. Which line holds at the next start is the reading program's to
// decide, and the programs differ, so every line is kept and none is chosen.
func readSysctlFiles(fsys fs.ReadLinkFS, places sysctlPlaces, names ...string) sysctlFiles {
	read := sysctlFiles{sets: map[string][]sysctlLine{}}
	files := fspath.In(fsys)
	seen := map[string]bool{}
	for _, name := range read.candidates(fsys, places) {
		found, err := files.Find(name)
		switch {
		case errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fspath.ErrNowhere):
			continue
		case errors.Is(err, fspath.ErrNowhere) || errors.Is(err, fspath.ErrLoop):
			read.unread = append(read.unread, fmt.Sprintf("/%s is %v", name, fspath.Cause(err)))
			continue
		case err != nil:
			read.unread = append(read.unread, fmt.Sprintf("/%s could not be examined: %v", name, fspath.Cause(err)))
			continue
		case seen[found.File]:
			continue
		}
		seen[found.File] = true
		data, err := files.Read(found)
		if err != nil {
			read.unread = append(read.unread, fmt.Sprintf("/%s could not be read: %v", found.File, fspath.Cause(err)))
			continue
		}
		read.take(places, found.File, string(data), names)
	}
	return read
}

// candidates are the names a file may be read at: the files of places, then
// what each of its directories holds that is named as one, in the order of
// the names. A directory that cannot be listed is said to be.
func (read *sysctlFiles) candidates(fsys fs.FS, places sysctlPlaces) []string {
	names := slices.Clone(places.files)
	for _, dir := range places.dirs {
		entries, err := fs.ReadDir(fsys, dir)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			read.unread = append(read.unread, fmt.Sprintf("/%s could not be listed: %v", dir, fspath.Cause(err)))
		}
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), sysctlConfSuffix) {
				names = append(names, path.Join(dir, entry.Name()))
			}
		}
	}
	return names
}

// take keeps each line of one file's text that sets one of names.
func (read *sysctlFiles) take(places sysctlPlaces, file, text string, names []string) {
	for i, line := range strings.Split(text, "\n") {
		key, value, ok := places.assignment(line)
		if !ok {
			continue
		}
		set := setting{value: value, file: file, line: i + 1}
		for _, name := range names {
			switch {
			case key == name:
				read.sets[name] = append(read.sets[name], sysctlLine{setting: set})
			case places.patterns && sysctlPatternTakes(key, name):
				read.sets[name] = append(read.sets[name], sysctlLine{setting: set, pattern: key})
			}
		}
	}
}

// sysctlPatternTakes reports whether key, a name with shell wildcards in it,
// takes in name. The readers match a pattern against the kernel's files, so
// a wildcard stays within one part of a name.
func sysctlPatternTakes(key, name string) bool {
	slashed := func(dotted string) string { return strings.ReplaceAll(dotted, ".", "/") }
	return wildcard.Glibc.Match(slashed(key), slashed(name))
}
