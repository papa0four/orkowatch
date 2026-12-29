// internal/dataset/store/protected_test.go

package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/elevation"
	"github.com/papa0four/orkowatch/internal/osfingerprint"
)

// guard is a protection a test controls: it records what was begun, ended,
// and made, and calls a directory open when open names it.
type guard struct {
	begun, ended int
	made         []string
	open         map[string]string
}

// guarded returns a protected store in a directory of the test's, with the
// guard that stands in for the host's protection, which needs an elevated
// process.
func guarded(t *testing.T) (Store, *guard) {
	t.Helper()
	g := &guard{open: map[string]string{}}
	s := Store{root: filepath.Join(t.TempDir(), "owatch", "datasets"), protect: &protection{
		begin: func() (func() error, error) {
			g.begun++
			return func() error { g.ended++; return nil }, nil
		},
		make: func(dir string) error {
			g.made = append(g.made, dir)
			return os.Mkdir(dir, dirMode)
		},
		judge: func(dir string) (string, error) {
			if _, err := os.Lstat(dir); err != nil {
				return "", err
			}
			return g.open[dir], nil
		},
	}}
	return s, g
}

// A protected store is made one directory at a time, each as its protection
// makes it, under what the protection begins and ends around the change; a
// store already there is not made again.
func TestProtectedStoreIsMadeProtected(t *testing.T) {
	s, g := guarded(t)
	src := Store{root: t.TempDir()}
	put(t, src, wanted, content, now.Add(-time.Hour), nil)

	if got := importFrom(t, s, src); len(got) != 1 || got[0].Result != Installed {
		t.Fatalf("outcomes %+v", got)
	}
	if want := []string{filepath.Dir(s.root), s.root}; !slices.Equal(g.made, want) {
		t.Errorf("made %q, want %q", g.made, want)
	}
	if g.begun != 1 || g.ended != 1 {
		t.Errorf("begun %d and ended %d, want once each", g.begun, g.ended)
	}
	if row := rowOf(t, s, known, "wanted"); row.State != dataset.StateCurrent {
		t.Errorf("row %+v, want the dataset current", row)
	}

	importFrom(t, s, src)
	if len(g.made) != 2 || g.begun != 2 || g.ended != 2 {
		t.Errorf("a second import made %q, begun %d, ended %d", g.made, g.begun, g.ended)
	}
}

// refusedOpen fails t unless err refuses a store open to others, and says
// nothing of making the store, which was there.
func refusedOpen(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, ErrOpen) || strings.Contains(err.Error(), "create") {
		t.Errorf("%s gave %v, want ErrOpen and nothing of creating the store", what, err)
	}
}

// An elevated run never reads a dataset from a directory someone who is not
// an administrator can change: with the store's own directory or the one
// above it open, status, import, and remove refuse and nothing is read or
// written; with a dataset's directory open, that dataset is unusable and the
// others are read.
func TestProtectedStoreIsNeverReadWhenOpen(t *testing.T) {
	host := &osfingerprint.OSInfo{}
	other := testDataset{Name: "other", Applies: true}
	both := []dataset.Dataset{wanted, other}

	for _, which := range []string{"the store", "the directory above it"} {
		s, g := guarded(t)
		src := Store{root: t.TempDir()}
		put(t, src, wanted, content, now.Add(-time.Hour), nil)
		importFrom(t, s, src)
		dir := s.root
		if which != "the store" {
			dir = filepath.Dir(s.root)
		}
		g.open[dir] = "writable by another"
		begun := g.begun

		if _, err := s.Status(known, host, now); !errors.Is(err, ErrOpen) || !strings.Contains(err.Error(), dir+" is writable by another") {
			t.Errorf("%s open: status gave %v, want ErrOpen naming it", which, err)
		}
		_, err := s.Import(context.Background(), src.root, known, host, now.Add(time.Hour))
		refusedOpen(t, which+" open: import", err)
		refusedOpen(t, which+" open: remove", s.Remove(context.Background(), "wanted"))
		if !slices.Contains(names(t, s, "wanted"), manifestName) {
			t.Errorf("%s open: the dataset was removed", which)
		}
		if g.ended != g.begun || g.begun == begun {
			t.Errorf("%s open: begun %d and ended %d after %d, want each refusal begun and ended", which, g.begun, g.ended, begun)
		}
	}

	s, g := guarded(t)
	src := Store{root: t.TempDir()}
	put(t, src, wanted, content, now.Add(-time.Hour), nil)
	put(t, src, other, content, now.Add(-time.Hour), nil)
	if _, err := s.Import(context.Background(), src.root, both, host, now); err != nil {
		t.Fatal(err)
	}
	g.open[s.dir("wanted")] = "owned by another"
	if row := rowOf(t, s, both, "wanted"); row.State != dataset.StateUnusable || !strings.Contains(row.Reason, "is owned by another") || row.DataDate != "" {
		t.Errorf("a dataset in an open directory: %+v, want it unusable and unread", row)
	}
	if row := rowOf(t, s, both, "other"); row.State != dataset.StateCurrent {
		t.Errorf("the dataset beside it: %+v, want it current", row)
	}
}

// The account's own store, and a directory to carry, are made as before, and
// a dataset's directory the store made passes its judgment.
func TestUnprotectedStoreAcceptsItsOwnDirectories(t *testing.T) {
	s, src := stores(t)
	put(t, src, wanted, content, now.Add(-time.Hour), nil)
	if got := importFrom(t, s, src); len(got) != 1 || got[0].Result != Installed {
		t.Fatalf("outcomes %+v", got)
	}
	if err := s.judged(s.dir("wanted")); err != nil {
		t.Errorf("an unprotected store refused its own directory: %v", err)
	}
}

// On this host, as an elevated process, the protected store's own making
// gives directories the host's rule accepts, and what is made in them under
// the store's lock passes it too. It needs an elevated process and says so
// where the test is not one.
func TestProtectionOnThisHost(t *testing.T) {
	if !elevation.Elevated() {
		t.Skip("making a directory only administrators may change takes an elevated process")
	}
	s := Store{root: filepath.Join(t.TempDir(), "owatch", "datasets"),
		protect: &protection{begin: beginProtected, make: makeProtected, judge: elevation.OpenBeyondAdmins}}
	src := Store{root: t.TempDir()}
	put(t, src, wanted, content, now.Add(-time.Hour), nil)

	// The directory the test makes the store in is the account's, as the
	// system's data directory is not, so only what the store made is judged.
	if got := importFrom(t, s, src); len(got) != 1 || got[0].Result != Installed {
		t.Fatalf("outcomes %+v", got)
	}
	for _, dir := range []string{filepath.Dir(s.root), s.root, s.dir("wanted")} {
		if reason, err := elevation.OpenBeyondAdmins(dir); err != nil || reason != "" {
			t.Errorf("%s: %q, %v; want it closed to all but administrators", dir, reason, err)
		}
	}
	if row := rowOf(t, s, known, "wanted"); row.State != dataset.StateCurrent {
		t.Errorf("row %+v, want the dataset current", row)
	}
}

// Nothing is installed into a dataset's directory of a protected store that
// someone who is not an administrator can change: the import refuses the
// dataset with the reason, and neither the copy offered nor a record of a
// failure is written there.
func TestNothingIsInstalledIntoAnOpenDatasetDirectory(t *testing.T) {
	s, g := guarded(t)
	src, newer := Store{root: t.TempDir()}, Store{root: t.TempDir()}
	put(t, src, wanted, content, now.Add(-48*time.Hour), nil)
	importFrom(t, s, src)
	before := names(t, s, "wanted")
	g.open[s.dir("wanted")] = "owned by another"

	put(t, newer, wanted, strings.Replace(content, "2026-11-20", "2026-11-21", 1), now.Add(-time.Hour), nil)
	got := importFrom(t, s, newer)
	if len(got) != 1 || got[0].Result != Refused || !strings.Contains(got[0].Reason, "is owned by another") {
		t.Errorf("outcomes %+v, want the dataset refused for its open directory", got)
	}
	err := s.recordFailure("wanted", failure{Operation: opRefresh, Attempts: 1, Reason: "no route", At: now})
	if !errors.Is(err, ErrOpen) {
		t.Errorf("recording a failure there gave %v, want ErrOpen", err)
	}
	if after := names(t, s, "wanted"); !slices.Equal(after, before) {
		t.Errorf("the open directory holds %q, want %q as before", after, before)
	}
}

// An adoption does not take the manifest in an open dataset directory as the
// copy held: the account's copy, though fetched earlier than that manifest
// says, is refused for the directory with the reason.
func TestAdoptDoesNotTrustAnOpenDatasetDirectory(t *testing.T) {
	s, g := guarded(t)
	src, from := Store{root: t.TempDir()}, Store{root: t.TempDir()}
	put(t, src, wanted, content, now.Add(-time.Hour), nil)
	importFrom(t, s, src)
	before := names(t, s, "wanted")
	g.open[s.dir("wanted")] = "owned by another"

	put(t, from, wanted, content, now.Add(-2*time.Hour), nil)
	got := adopt(t, s, from, ownerOf{})
	if len(got) != 1 || got[0].Result != Refused || !strings.Contains(got[0].Reason, "is owned by another") {
		t.Errorf("outcomes %+v, want the dataset refused for its open directory", got)
	}
	if after := names(t, s, "wanted"); !slices.Equal(after, before) {
		t.Errorf("the open directory holds %q, want %q as before", after, before)
	}
}

// Status shows nothing read from an open dataset directory as what needs
// attention: the record of a failure there is not read, and the row says the
// directory is open once, as the reason a dataset held cannot be used and as
// what needs attention for one that is not held.
func TestStatusReadsNoFailureFromAnOpenDatasetDirectory(t *testing.T) {
	s, g := guarded(t)
	other := testDataset{Name: "other", Applies: true}
	both := []dataset.Dataset{wanted, other}
	src := Store{root: t.TempDir()}
	put(t, src, wanted, content, now.Add(-time.Hour), nil)
	importFrom(t, s, src)
	for _, id := range []string{"wanted", "other"} {
		if err := s.recordFailure(id, failure{Operation: opRefresh, Attempts: 1, Reason: "no route", At: now}); err != nil {
			t.Fatal(err)
		}
		if row := rowOf(t, s, both, id); !strings.Contains(row.Attention, "no route") {
			t.Fatalf("%s before its directory is open: %+v, want the failure shown", id, row)
		}
		g.open[s.dir(id)] = "owned by another"
	}

	if row := rowOf(t, s, both, "wanted"); row.State != dataset.StateUnusable || !strings.Contains(row.Reason, "is owned by another") || row.Attention != "" {
		t.Errorf("a dataset held in an open directory: %+v, want it unusable for the directory and nothing more", row)
	}
	if row := rowOf(t, s, both, "other"); row.State != dataset.StateNotHeld || row.Reason != "" || !strings.HasSuffix(row.Attention, "is owned by another") {
		t.Errorf("a dataset not held in an open directory: %+v, want the directory as what needs attention", row)
	}
}
