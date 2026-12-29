// internal/dataset/store/linked_test.go

package store

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/papa0four/orkowatch/internal/dataset"
)

// refusesLinkedDataset checks a store that is not protected whose directory
// for the dataset wanted is what link makes of a directory elsewhere: an
// import and an elevated install are refused, a refresh fails as one does
// whose fetched dataset is refused, no failure is recorded through it, status
// says the dataset is not held and why, and what is elsewhere is left as it
// was. An install deletes what it finds beside the dataset, so one that
// followed the link would empty that directory.
func refusesLinkedDataset(t *testing.T, link func(t *testing.T, target, at string)) {
	t.Helper()
	const reason = "is not a directory"
	s, src := stores(t)
	if err := os.MkdirAll(s.root, dirMode); err != nil {
		t.Fatal(err)
	}
	elsewhere := t.TempDir()
	inner := filepath.Join(elsewhere, "sub", "inner.txt")
	if err := errors.Join(
		os.WriteFile(filepath.Join(elsewhere, "kept.txt"), []byte("kept"), 0o600),
		os.Mkdir(filepath.Dir(inner), 0o700),
		os.WriteFile(inner, []byte("kept"), 0o600),
	); err != nil {
		t.Fatal(err)
	}
	link(t, elsewhere, s.dir("wanted"))
	put(t, src, wanted, content, now.Add(-time.Hour), nil)

	stopped := func(what string, want Result, got ...Outcome) {
		t.Helper()
		if len(got) != 1 || got[0].Result != want || !strings.Contains(got[0].Reason, s.dir("wanted")+" "+reason) {
			t.Errorf("%s gave %+v, want it %s naming the directory", what, got, want)
		}
	}
	stopped("an import", Refused, importFrom(t, s, src)...)
	fetch, _ := serving(content)
	stopped("a refresh", Failed, refresh(t, s, fetch))
	stopped("an elevated install", Refused, adopt(t, s, src, ownerOf{})...)

	err := s.recordFailure("wanted", failure{Operation: opImport, Attempts: 1, Reason: "for the test", At: now})
	if err == nil || !strings.Contains(err.Error(), reason) {
		t.Errorf("recording a failure gave %v, want it refused", err)
	}
	if row := rowOf(t, s, known, "wanted"); row.State != dataset.StateNotHeld || !strings.Contains(row.Attention, reason) {
		t.Errorf("row %+v, want the dataset not held and the directory named", row)
	}

	entries, err := os.ReadDir(elsewhere)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, e := range entries {
		left = append(left, e.Name())
	}
	if want := []string{"kept.txt", "sub"}; !slices.Equal(left, want) {
		t.Errorf("what the link leads to holds %q, want %q", left, want)
	}
	if _, err := os.Stat(inner); err != nil {
		t.Errorf("a file under what the link leads to: %v", err)
	}
}

// A dataset's directory that is a symbolic link is refused, wherever it
// leads.
func TestALinkedDatasetDirectoryIsRefused(t *testing.T) {
	refusesLinkedDataset(t, func(t *testing.T, target, at string) {
		t.Helper()
		if err := os.Symlink(target, at); err != nil {
			t.Skipf("this account cannot make a link: %v", err)
		}
	})
}
