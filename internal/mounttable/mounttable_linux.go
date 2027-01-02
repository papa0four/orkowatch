// internal/mounttable/mounttable_linux.go

// Package mounttable reads the mounts of the running host as its kernel lists
// them. No mounted filesystem is asked anything, so one whose server does not
// answer holds no reader of the table. What a mount is judged to be is its
// caller's to say.
package mounttable

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/papa0four/orkowatch/internal/radix"
)

// Where the kernel lists the mounts of this process's namespace, and the
// layout of a line as proc(5) gives it: fixed fields, then optional ones up
// to a lone hyphen, then the filesystem type.
const (
	mountInfoFile = "/proc/self/mountinfo"

	fieldID       = 0
	fieldParent   = 1
	fieldDevice   = 2
	fieldRoot     = 3
	fieldPoint    = 4
	fieldOptional = 6
	endOfOptional = "-"

	// Counted from the hyphen.
	fieldType    = 1
	fieldSource  = 2
	fieldOptions = 3
)

// How the kernel writes a character that would end a field, and how wide the
// halves of a device number are.
const (
	octalEscape = 3
	byteBits    = 8
	deviceBits  = 32
)

// Entry is one mount. Device is what stat reports for files on the
// filesystem, so two mounts of one filesystem share it, and Root is the
// directory of the filesystem the mount shows. Options are those of the
// filesystem and not of the mount, as the kernel writes them.
type Entry struct {
	ID      int
	Parent  int
	Device  uint64
	Root    string
	Point   string
	Type    string
	Source  string
	Options string
}

// Read reads the mounts of this process's namespace.
func Read() ([]Entry, error) {
	table, err := os.ReadFile(mountInfoFile)
	if err != nil {
		return nil, err
	}
	return Parse(string(table))
}

// Parse reads a mountinfo table. A line it cannot read fails the whole table,
// since a mount dropped from it is one its reader would take not to be there.
func Parse(table string) ([]Entry, error) {
	var entries []Entry
	for _, line := range strings.Split(table, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		entry, err := parseLine(line)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// parseLine reads one mount. The kernel puts one space between fields and
// escapes a space, a tab, a newline, and a backslash in a path, so any other
// white space is part of the path it is in.
func parseLine(line string) (Entry, error) {
	malformed := func(what string) (Entry, error) {
		return Entry{}, fmt.Errorf("mountinfo: %s in %q", what, line)
	}

	fields := strings.Split(line, " ")
	end := fieldOptional
	for end < len(fields) && fields[end] != endOfOptional {
		end++
	}
	if end+fieldType >= len(fields) {
		return malformed("no filesystem type")
	}

	id, err := strconv.Atoi(fields[fieldID])
	if err != nil {
		return malformed("no mount identifier")
	}
	parent, err := strconv.Atoi(fields[fieldParent])
	if err != nil {
		return malformed("no parent identifier")
	}
	major, minor, ok := strings.Cut(fields[fieldDevice], ":")
	high, errHigh := strconv.ParseUint(major, radix.Decimal, deviceBits)
	low, errLow := strconv.ParseUint(minor, radix.Decimal, deviceBits)
	if !ok || errHigh != nil || errLow != nil {
		return malformed("no device")
	}

	entry := Entry{
		ID:     id,
		Parent: parent,
		Device: high<<deviceBits | low,
		Root:   Unescape(fields[fieldRoot]),
		Point:  Unescape(fields[fieldPoint]),
		Type:   fields[end+fieldType],
	}
	if end+fieldOptions < len(fields) {
		entry.Source, entry.Options = Unescape(fields[end+fieldSource]), fields[end+fieldOptions]
	}
	return entry, nil
}

// Unescape restores the characters the kernel writes as a backslash and three
// octal digits so that a path holds no field separator. Options are left as
// they were written, since one may hold a path of its own.
func Unescape(field string) string {
	if !strings.Contains(field, `\`) {
		return field
	}
	var path strings.Builder
	for i := 0; i < len(field); i++ {
		if field[i] == '\\' && i+octalEscape < len(field) {
			if code, err := strconv.ParseUint(field[i+1:i+1+octalEscape], radix.Octal, byteBits); err == nil {
				path.WriteByte(byte(code))
				i += octalEscape
				continue
			}
		}
		path.WriteByte(field[i])
	}
	return path.String()
}
