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

// A pattern that goes up after a link is searched where the system goes,
// and each match leads to the file the system opens by that name.
func TestHostPathsGlobGoesUpFromWhereALinkLeads(t *testing.T) {
	root, _ := planted(t)
	if err := os.MkdirAll(filepath.Join(root, "sub", "deep"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "real"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	symlink(t, filepath.Join("sub", "deep"), filepath.Join(root, "far"))

	written := root + "/far/../real"
	for _, pattern := range []string{root + "/far/../re*", written} {
		got, err := OnHost(t.Context()).Glob(pattern)
		if err != nil || !slices.Equal(got, []string{written}) {
			t.Fatalf("HostPaths.Glob(%q) = %q, %v; want %q", pattern, got, err, written)
		}
	}
	system, err := os.Stat(written)
	if err != nil {
		t.Fatal(err)
	}
	trail, err := OnHost(t.Context()).Follow(written)
	if err != nil {
		t.Fatal(err)
	}
	if walked, err := os.Lstat(trail.File); err != nil || !os.SameFile(system, walked) {
		t.Errorf("the match leads to %q (%v), which is not what the system opens", trail.File, err)
	}
}
