// internal/security/checker/filemode_test.go

package checker

import (
	"io/fs"
	"testing"
)

// A mode is written as ls writes it: the type, then each triad's read, write,
// and execute, with setuid, setgid, and sticky in their triad's execute place,
// lower case over an execute bit and upper case without one.
func TestFormatMode(t *testing.T) {
	for mode, want := range map[fs.FileMode]string{
		0:                                  "----------",
		0o644:                              "-rw-r--r--",
		fs.ModeDir | 0o755:                 "drwxr-xr-x",
		fs.ModeSymlink | 0o777:             "lrwxrwxrwx",
		fs.ModeSetuid | 0o755:              "-rwsr-xr-x",
		fs.ModeSetuid | 0o644:              "-rwSr--r--",
		fs.ModeSetgid | 0o755:              "-rwxr-sr-x",
		fs.ModeSetgid | 0o745:              "-rwxr-Sr-x",
		fs.ModeDir | fs.ModeSticky | 0o777: "drwxrwxrwt",
		fs.ModeDir | fs.ModeSticky | 0o776: "drwxrwxrwT",
		fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky | 0o777: "-rwsrwsrwt",
		fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky:         "---S--S--T",
	} {
		if got := formatMode(mode); got != want {
			t.Errorf("formatMode(%v) = %q, want %q", mode, got, want)
		}
	}
}
