//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/fspath/host_unix_test.go

package fspath

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO and a link to a device, each where a reader expects a file, are
// refused at once: read through os.DirFS the first waits for a writer and
// the second never ends.
func TestHostRefusesWhatIsNoRegularFile(t *testing.T) {
	const patience = 5 * time.Second
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600); err != nil {
		t.Skipf("no FIFO can be made here: %v", err)
	}
	if err := os.Symlink("/dev/zero", filepath.Join(dir, "endless")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"fifo", "endless"} {
		done := make(chan error, 1)
		go func() {
			_, err := fs.ReadFile(Host(t.Context(), dir), name)
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, ErrNotRegular) {
				t.Errorf("%s gave %v, want ErrNotRegular", name, err)
			}
		case <-time.After(patience):
			t.Fatalf("reading %s did not return", name)
		}
	}
}

func TestLinkUnderARoot(t *testing.T) {
	cases := []struct {
		root, text, want string
		ok               bool
	}{
		{"/", "name", "name", true},
		{"/", "../dir/name", "../dir/name", true},
		{"/", "/dir/name", "/dir/name", true},
		{"/", "/", "/.", true},
		{"/srv/root", "/srv/root/dir", "/dir", true},
		{"/srv/root", "/srv/rootless", "", false},
		{"/srv/root", "/etc/passwd", "", false},
	}
	for _, c := range cases {
		if got, ok := linkUnder(c.root, c.text); got != c.want || ok != c.ok {
			t.Errorf("linkUnder(%q, %q) = %q, %v; want %q, %v", c.root, c.text, got, ok, c.want, c.ok)
		}
	}
}
