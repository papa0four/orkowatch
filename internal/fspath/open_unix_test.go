//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/fspath/open_unix_test.go

package fspath

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO is refused, and at once, however it is opened: an open that waited
// for a writer would hang a run on a file planted for that.
func TestAFIFOIsRefusedAtOnce(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("no FIFO can be made here: %v", err)
	}
	for name, open := range map[string]func(string) (*os.File, error){
		"OpenRegular": OpenRegular, "openTarget": openTarget, "openListed": openListed,
	} {
		done := make(chan error, 1)
		go func() {
			_, err := open(fifo)
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, ErrNotRegular) {
				t.Errorf("%s: a FIFO gave %v, want ErrNotRegular", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s is waiting on the FIFO", name)
		}
	}
}

// A link is followed to the file it leads to, and refused where that is no
// regular file.
func TestOpenTargetFollowsALink(t *testing.T) {
	dir := t.TempDir()
	file, link, toDir := filepath.Join(dir, "file"), filepath.Join(dir, "link"), filepath.Join(dir, "to-dir")
	if err := errors.Join(os.WriteFile(file, []byte("text"), 0o600), os.Symlink(file, link), os.Symlink(dir, toDir)); err != nil {
		t.Fatal(err)
	}
	f, err := openTarget(link)
	if err != nil {
		t.Fatalf("a link to a file gave %v", err)
	}
	if text, err := io.ReadAll(f); err != nil || string(text) != "text" {
		t.Errorf("a link to a file read %q, %v", text, err)
	}
	if err := f.Close(); err != nil {
		t.Error(err)
	}
	if _, err := openTarget(toDir); !errors.Is(err, ErrNotRegular) {
		t.Errorf("a link to a directory gave %v, want ErrNotRegular", err)
	}
	if _, err := openTarget(filepath.Join(dir, "none")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a file that is not there gave %v", err)
	}
}
