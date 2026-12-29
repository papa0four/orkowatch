// internal/fspath/host_test.go

package fspath

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// The host's file system reads a regular file, lists a directory, describes
// what is there, and refuses a directory read as a file, a file over the
// limit, and a name that is no path within it.
func TestHostReadsRegularFilesWithinTheLimit(t *testing.T) {
	const held = "held"
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "etc", "conf.d"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "etc", "file"), []byte(held), 0o600); err != nil {
		t.Fatal(err)
	}
	fsys := host{root: dir, limit: int64(len(held))}

	if got, err := fs.ReadFile(fsys, "etc/file"); err != nil || string(got) != held {
		t.Errorf("the file read as %q, %v", got, err)
	}
	if entries, err := fs.ReadDir(fsys, "etc"); err != nil || len(entries) != 2 || entries[0].Name() != "conf.d" {
		t.Errorf("the directory listed as %v, %v", entries, err)
	}
	if info, err := fs.Stat(fsys, "etc/conf.d"); err != nil || !info.IsDir() {
		t.Errorf("the directory was described as %v, %v", info, err)
	}
	if file, err := fsys.Open("etc"); err != nil {
		t.Errorf("the directory did not open: %v", err)
	} else if err := file.Close(); err != nil {
		t.Error(err)
	}

	if _, err := fs.ReadFile(fsys, "etc/conf.d"); !errors.Is(err, ErrNotRegular) {
		t.Errorf("a directory read as a file gave %v, want ErrNotRegular", err)
	}
	if _, err := fs.ReadFile(fsys, "etc/absent"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing file gave %v, want fs.ErrNotExist", err)
	}
	if _, err := fs.ReadFile(host{root: dir, limit: int64(len(held)) - 1}, "etc/file"); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a file over the limit gave %v, want ErrTooLarge", err)
	}
	for _, name := range []string{"/etc/file", "../etc/file", "etc/../file"} {
		if _, err := fs.ReadFile(fsys, name); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("%q gave %v, want fs.ErrInvalid", name, err)
		}
	}
}
