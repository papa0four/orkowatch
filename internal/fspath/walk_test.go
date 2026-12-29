// internal/fspath/walk_test.go

package fspath

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/fstest"
)

// link is a MapFS entry that is a link holding target.
func link(target string) *fstest.MapFile {
	return &fstest.MapFile{Data: []byte(target), Mode: fs.ModeSymlink}
}

// walked is a tree with one file, and every kind of link that leads to it,
// to nothing, and back to itself.
var walked = fstest.MapFS{
	"etc/pam.d/real":     {Data: []byte("rule")},
	"etc/pam.d/beside":   link("real"),
	"etc/pam.d/chained":  link("beside"),
	"etc/pam.d/rooted":   link("/etc/pam.d/real"),
	"etc/pam.d/climbs":   link("../pam.d/./real"),
	"etc/alias":          link("pam.d"),
	"etc/pam.d/nowhere":  link("absent"),
	"etc/pam.d/far":      link("../absent/real"),
	"etc/pam.d/itself":   link("itself"),
	"etc/pam.d/one":      link("other"),
	"etc/pam.d/other":    link("one"),
	"etc/pam.d/overroot": link("../../../etc/pam.d/real"),
}

func TestFollowReturnsTheFileEveryNameLeadsTo(t *testing.T) {
	const file = "etc/pam.d/real"
	names := []string{
		file, "etc/pam.d/beside", "etc/pam.d/chained", "etc/pam.d/rooted", "etc/pam.d/climbs",
		"etc/alias/real", "etc/alias/chained", "etc/pam.d/overroot",
	}
	for _, name := range names {
		trail, err := Follow(walked, name)
		if err != nil || trail.File != file {
			t.Errorf("Follow(%q) = %q, %v; want %q", name, trail.File, err, file)
		}
	}
}

func TestFollowRecordsEachElementMet(t *testing.T) {
	trail, err := Follow(walked, "etc/alias/chained")
	if err != nil {
		t.Fatal(err)
	}
	type met struct {
		path, link string
		isLink     bool
	}
	var got []met
	for _, step := range trail.Steps {
		got = append(got, met{step.Path, step.Link, step.Info.Mode()&fs.ModeSymlink != 0})
	}
	want := []met{
		{"etc", "", false},
		{"etc/alias", "pam.d", true},
		{"etc/pam.d", "", false},
		{"etc/pam.d/chained", "beside", true},
		{"etc/pam.d/beside", "real", true},
		{"etc/pam.d/real", "", false},
	}
	if !slices.Equal(got, want) {
		t.Errorf("steps = %v, want %v", got, want)
	}
}

func TestFollowNamesALinkToNowhereAndALinkToItself(t *testing.T) {
	cases := []struct {
		name    string
		is, not []error
	}{
		{"etc/pam.d/nowhere", []error{ErrNowhere, fs.ErrNotExist}, []error{ErrLoop}},
		{"etc/pam.d/far", []error{ErrNowhere, fs.ErrNotExist}, []error{ErrLoop}},
		{"etc/pam.d/itself", []error{ErrLoop}, []error{ErrNowhere, fs.ErrNotExist}},
		{"etc/pam.d/one", []error{ErrLoop}, []error{ErrNowhere, fs.ErrNotExist}},
		{"etc/pam.d/absent", []error{fs.ErrNotExist}, []error{ErrNowhere, ErrLoop}},
		{"etc/absent/real", []error{fs.ErrNotExist}, []error{ErrNowhere, ErrLoop}},
		{"../etc", []error{fs.ErrInvalid}, []error{fs.ErrNotExist}},
	}
	for _, c := range cases {
		trail, err := Follow(walked, c.name)
		if err == nil {
			t.Errorf("Follow(%q) = %q, want an error", c.name, trail.File)
			continue
		}
		for _, want := range c.is {
			if !errors.Is(err, want) {
				t.Errorf("Follow(%q) = %v, want it to be %v", c.name, err, want)
			}
		}
		for _, other := range c.not {
			if errors.Is(err, other) {
				t.Errorf("Follow(%q) = %v, which is not to be %v", c.name, err, other)
			}
		}
	}
}

// planted is a directory of the host holding dir/real.
func planted(t *testing.T) (root, file string) {
	t.Helper()
	root, err := Real(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	file = filepath.Join(root, "dir", "real")
	if err := os.Mkdir(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("rule"), 0o600); err != nil {
		t.Fatal(err)
	}
	return root, file
}

// symlink makes a link at path holding target, or skips the test where the
// host does not let one be made.
func symlink(t *testing.T, target, path string) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("this host does not let a link be made: %v", err)
	}
}

func TestFollowPathFollowsTheLinksOfAHost(t *testing.T) {
	root, file := planted(t)
	for name, target := range map[string]string{
		"beside":   filepath.Join("dir", "real"),
		"rooted":   file,
		"alias":    "dir",
		"nowhere":  "absent",
		"itself":   "itself",
		"dir/back": filepath.Join("..", "dir", "real"),
	} {
		symlink(t, target, filepath.Join(root, filepath.FromSlash(name)))
	}

	for _, name := range []string{"beside", "rooted", "alias/real", "dir/back", "dir/real"} {
		trail, err := FollowPath(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil || trail.File != file {
			t.Errorf("FollowPath(%s) = %q, %v; want %q", name, trail.File, err, file)
			continue
		}
		if last := trail.Steps[len(trail.Steps)-1].Path; last != file {
			t.Errorf("FollowPath(%s) ends its steps at %q, want %q", name, last, file)
		}
	}
	if _, err := FollowPath(filepath.Join(root, "nowhere")); !errors.Is(err, ErrNowhere) {
		t.Errorf("a link to nothing = %v, want ErrNowhere", err)
	}
	if _, err := FollowPath(filepath.Join(root, "itself")); !errors.Is(err, ErrLoop) {
		t.Errorf("a link to itself = %v, want ErrLoop", err)
	}
	if _, err := FollowPath(filepath.Join(root, "absent")); !errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrNowhere) {
		t.Errorf("an absent name = %v, want fs.ErrNotExist and not ErrNowhere", err)
	}
}

func TestHostRefusesALinkThatLeadsOutFromUnderItsRoot(t *testing.T) {
	_, file := planted(t)
	inside, _ := planted(t)
	symlink(t, file, filepath.Join(inside, "out"))
	if _, err := Follow(Host(inside), "out"); !errors.Is(err, ErrOutside) {
		t.Errorf("a link out of the root = %v, want ErrOutside", err)
	}
}
