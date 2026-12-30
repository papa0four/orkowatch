//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/fspath/glob_unix_test.go

package fspath

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// A directory that is there and may not be listed is an error beside what
// the other directories gave, for a wildcard in it and for a name in it,
// where path/filepath.Glob reads it as holding nothing.
func TestGlobReportsADirectoryItCouldNotSearch(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"open", "shut"} {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name, "x.conf"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	shut := filepath.Join(dir, "shut")
	if err := os.Chmod(shut, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(shut, 0o700) }) //nolint:errcheck,gosec // the directory is removed with the test whether or not this succeeds
	if _, err := os.ReadDir(shut); err == nil {
		t.Skip("this account lists a directory with no permissions, as root does")
	}

	for _, pattern := range []string{"*/*.conf", "*/x.conf"} {
		got, err := OnHost(t.Context()).Glob(filepath.Join(dir, filepath.FromSlash(pattern)))
		if !errors.Is(err, fs.ErrPermission) {
			t.Errorf("%s: error %v, want the directory that could not be searched", pattern, err)
		}
		if want := []string{filepath.Join(dir, "open", "x.conf")}; !slices.Equal(got, want) {
			t.Errorf("%s: matches %q, want %q", pattern, got, want)
		}
		if plain, err := filepath.Glob(filepath.Join(dir, filepath.FromSlash(pattern))); err != nil || len(plain) != 1 {
			t.Errorf("%s: path/filepath.Glob gave %q, %v, where it was expected to say nothing of the directory", pattern, plain, err)
		}
	}
}
