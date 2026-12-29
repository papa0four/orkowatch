// internal/security/checker/filemode.go

package checker

import (
	"io/fs"
	"strings"
)

// triad is how ls writes one class's permissions: read, write, and execute.
const triad = "rwx"

// The classes a mode's permissions are given to, in the order ls writes
// their triads, and classes, how many there are.
const (
	ownerClass = iota
	groupClass
	otherClass
	classes
)

// formatMode renders mode the way ls does: a type character followed by nine
// permission characters, with the setuid, setgid and sticky bits shown in the
// execute position of their triad and capitalized when execute is not set.
// Go's own FileMode.String prefixes those bits instead, rendering a setuid
// binary as "urwxr-xr-x" where an operator reading a security report expects
// "-rwsr-xr-x".
func formatMode(mode fs.FileMode) string {
	permChars := strings.Repeat(triad, classes)
	out := []byte(strings.Repeat("-", 1+len(permChars)))

	switch {
	case mode&fs.ModeDir != 0:
		out[0] = 'd'
	case mode&fs.ModeSymlink != 0:
		out[0] = 'l'
	case mode&fs.ModeCharDevice != 0:
		out[0] = 'c'
	case mode&fs.ModeDevice != 0:
		out[0] = 'b'
	case mode&fs.ModeNamedPipe != 0:
		out[0] = 'p'
	case mode&fs.ModeSocket != 0:
		out[0] = 's'
	}

	perm := mode.Perm()
	for i := range permChars {
		if perm&(1<<(len(permChars)-1-i)) != 0 {
			out[i+1] = permChars[i]
		}
	}

	special := []struct {
		class int
		bit   fs.FileMode
		withX byte
		noX   byte
	}{
		{ownerClass, fs.ModeSetuid, 's', 'S'},
		{groupClass, fs.ModeSetgid, 's', 'S'},
		{otherClass, fs.ModeSticky, 't', 'T'},
	}
	for _, sp := range special {
		if mode&sp.bit == 0 {
			continue
		}
		// The class's execute character follows the type character and
		// every triad up to its own.
		pos := (sp.class + 1) * len(triad)
		if out[pos] == 'x' {
			out[pos] = sp.withX
			continue
		}
		out[pos] = sp.noX
	}

	return string(out)
}
