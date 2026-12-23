// internal/report/write_test.go

package report

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/fspath"
)

// A report is never written over what is already there: the write is refused
// and the file is left as it was.
func TestWriteRefusesExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := Write(path, []byte("{}"), Options{AllowElevatedWrite: true})
	if !errors.Is(err, fs.ErrExist) || !strings.HasPrefix(err.Error(), "create destination: ") {
		t.Errorf("writing over a file gave %v, want a refused creation", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "kept" {
		t.Errorf("the file holds %q, %v, want it untouched", got, err)
	}
}

// A report whose directory does not exist is refused as that, naming the
// directory asked for, and nothing is created.
func TestWriteRefusesMissingDirectory(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "absent")
	err := Write(filepath.Join(parent, "report.json"), []byte("{}"), Options{})
	if !errors.Is(err, ErrParentMissing) || !strings.Contains(err.Error(), parent) {
		t.Errorf("a missing directory gave %v, want ErrParentMissing naming %s", err, parent)
	}
	if _, statErr := os.Stat(parent); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("the directory was created: %v", statErr)
	}
}

// A report whose write fails is removed, so no part of one is left under a
// report's name.
func TestFailedWriteLeavesNoFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	closed := func(path string, mode os.FileMode) (*os.File, error) {
		f, err := fspath.CreateNew(path, mode)
		if err != nil {
			return nil, err
		}
		return f, f.Close()
	}
	err := openAndWrite(closed, path, []byte("{}"))
	if err == nil || !strings.HasPrefix(err.Error(), "write report: ") {
		t.Errorf("writing to a closed file gave %v, want a failed write", err)
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("the file was left behind: %v", statErr)
	}
}

// entries are the names in dir.
func entries(t *testing.T, dir string) []string {
	t.Helper()
	found, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(found))
	for i, entry := range found {
		names[i] = entry.Name()
	}
	return names
}

// A directory a report can be written into is accepted and left as it was:
// the empty file that told so is gone, and what was there is untouched.
func TestValidateDirLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kept"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := ValidateDir(dir, Options{AllowElevatedWrite: true}); err != nil {
			t.Fatal(err)
		}
	}
	if got := entries(t, dir); len(got) != 1 || got[0] != "kept" {
		t.Errorf("the directory holds %q after it was checked", got)
	}
}

// A path that is not a directory, and one that is not there, are refused.
func TestValidateDirRefuses(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{file: "is not a directory", filepath.Join(dir, "absent"): "directory is not accessible"} {
		if err := ValidateDir(path, Options{AllowElevatedWrite: true}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", path, err, want)
		}
	}
}
