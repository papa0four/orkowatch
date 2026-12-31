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
		{"/", "/var/link/../conf", "/var/link/../conf", true},
		{"/srv/root", "/srv/root/link/../conf", "/link/../conf", true},
		{"/srv/root", "/srv/root", "/.", true},
	}
	for _, c := range cases {
		if got, ok := linkUnder(c.root, c.text); got != c.want || ok != c.ok {
			t.Errorf("linkUnder(%q, %q) = %q, %v; want %q, %v", c.root, c.text, got, ok, c.want, c.ok)
		}
	}
}

// A path of a Unix host is split with nothing of it reduced.
func TestRootedReducesNothing(t *testing.T) {
	for path, want := range map[string]string{
		"/":                 ".",
		"/etc/ssh":          "etc/ssh",
		"//etc/ssh":         "etc/ssh",
		"/etc/ssh/":         "etc/ssh/",
		"/var/link/../conf": "var/link/../conf",
	} {
		if root, name, err := Rooted(path); err != nil || root != "/" || name != want {
			t.Errorf("Rooted(%q) = %q, %q, %v; want /, %q", path, root, name, err, want)
		}
	}
	dir := t.TempDir()
	t.Chdir(dir)
	held, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if _, name, err := Rooted("link/../conf"); err != nil || name != held[1:]+"/link/../conf" {
		t.Errorf("Rooted of a path that is not absolute = %q, %v; want it under %s, as written", name, err, held)
	}
}

// A name under a directory the run cannot enter is yielded among the walks
// with the refusal, and the trail as far as that directory.
func TestFilesYieldAWalkTheHostRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root enters every directory")
	}
	dir := t.TempDir()
	closed := filepath.Join(dir, "closed")
	if err := os.Mkdir(closed, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(closed, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) }) //nolint:errcheck // the temporary directory is removed either way
	files := In(Host(t.Context(), dir))
	files.Walk("closed/file")
	for walked := range files.Walks() {
		last := walked.Trail.Steps[len(walked.Trail.Steps)-1].Path
		if !errors.Is(walked.Err, fs.ErrPermission) || !Unfinished(walked.Err) || last != "closed" {
			t.Errorf("%s ended at %s with %v, want a refusal at closed", walked.Name, last, walked.Err)
		}
	}
}
