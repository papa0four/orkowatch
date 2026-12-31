// internal/fspath/files_test.go

package fspath

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"testing/fstest"
)

// plantedRule is what planted writes to dir/real.
const plantedRule = "rule"

// counted is a file system that counts the names it is asked to describe, to
// show which calls walk.
type counted struct {
	fs.ReadLinkFS
	described int
}

func (c *counted) Lstat(name string) (fs.FileInfo, error) {
	c.described++
	return c.ReadLinkFS.Lstat(name)
}

// A file of a host is one file by each of its names, a hard link among them,
// and is known by where the first name asked led.
func TestFilesKnowAHostFileByEveryName(t *testing.T) {
	root, file := planted(t)
	if err := os.Link(file, filepath.Join(root, "dir", "hard")); err != nil {
		t.Skipf("this host does not let a hard link be made: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "dir", "another"), []byte(plantedRule), 0o600); err != nil {
		t.Fatal(err)
	}
	files := In(Host(t.Context(), root))

	first, err := files.Find("dir/hard")
	if err != nil || first.File != "dir/hard" {
		t.Fatalf("the first name led to %q, %v", first.File, err)
	}
	second, err := files.Find("dir/real")
	if err != nil || second.File != first.File || second.Trail.File != "dir/real" {
		t.Errorf("the file's other name is known as %q by the way %q, %v; want %q by dir/real", second.File, second.Trail.File, err, first.File)
	}
	if other, err := files.Find("dir/another"); err != nil || other.File != "dir/another" {
		t.Errorf("another file with the same content is known as %q, %v", other.File, err)
	}
	for _, found := range []Found{first, second} {
		if data, err := files.Read(found); err != nil || string(data) != plantedRule {
			t.Errorf("the file by %q read as %q, %v", found.Trail.File, data, err)
		}
	}
}

// A link and a hard link to a file, and a link to the hard link, are all the
// one file.
func TestFilesKnowAHostFileThroughItsLinks(t *testing.T) {
	root, file := planted(t)
	symlink(t, "real", filepath.Join(root, "dir", "soft"))
	if err := os.Link(file, filepath.Join(root, "dir", "hard")); err != nil {
		t.Skipf("this host does not let a hard link be made: %v", err)
	}
	symlink(t, "hard", filepath.Join(root, "dir", "softhard"))
	files := In(Host(t.Context(), root))

	for _, name := range []string{"dir/real", "dir/soft", "dir/hard", "dir/softhard"} {
		if found, err := files.Find(name); err != nil || found.File != "dir/real" {
			t.Errorf("%s is known as %q, %v; want dir/real", name, found.File, err)
		}
	}
}

// A file system that states no file identity has its files known by where
// their names lead.
func TestFilesKnowATestFileByWhereItsNameLeads(t *testing.T) {
	files := In(fstest.MapFS{
		"etc/real":  {Data: []byte(plantedRule)},
		"etc/twin":  {Data: []byte(plantedRule)},
		"etc/alias": link("real"),
	})
	for name, want := range map[string]string{"etc/alias": "etc/real", "etc/real": "etc/real", "etc/twin": "etc/twin"} {
		found, err := files.Find(name)
		if err != nil || found.File != want {
			t.Errorf("%s is known as %q, %v; want %q", name, found.File, err, want)
			continue
		}
		if data, err := files.Read(found); err != nil || string(data) != plantedRule {
			t.Errorf("%s read as %q, %v", name, data, err)
		}
	}
}

// A name is walked once: asked again, where it led and why it led nowhere
// are answered from what the first walk found, whatever is there since.
func TestFilesWalkANameOnce(t *testing.T) {
	tree := fstest.MapFS{
		"etc/real":    {Data: []byte(plantedRule)},
		"etc/nowhere": link("absent"),
	}
	fsys := &counted{ReadLinkFS: tree}
	files := In(fsys)

	held, heldErr := files.Find("etc/real")
	_, nowhereErr := files.Find("etc/nowhere")
	_, absentErr := files.Find("etc/absent")
	if heldErr != nil || !errors.Is(nowhereErr, ErrNowhere) || !errors.Is(absentErr, fs.ErrNotExist) {
		t.Fatalf("the first walks gave %v, %v, %v", heldErr, nowhereErr, absentErr)
	}

	walks := fsys.described
	delete(tree, "etc/real")
	tree["etc/absent"] = &fstest.MapFile{Data: []byte(plantedRule)}

	if again, err := files.Find("etc/real"); err != nil || again.File != held.File {
		t.Errorf("the file asked again is %q, %v", again.File, err)
	}
	if _, err := files.Find("etc/nowhere"); !errors.Is(err, ErrNowhere) {
		t.Errorf("the link asked again gave %v, want ErrNowhere", err)
	}
	if _, err := files.Find("etc/absent"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the absent name asked again gave %v, want fs.ErrNotExist", err)
	}
	if fsys.described != walks {
		t.Errorf("names asked again were described %d more times, want none", fsys.described-walks)
	}
}

// A file put at the path after the walk is not read as the file found, by the
// first name that led there or by another.
func TestFilesRefuseAFileReplacedSinceItWasFound(t *testing.T) {
	root, file := planted(t)
	files := In(Host(t.Context(), root))
	names := []string{"dir/real", "dir/./real", "dir/../dir/real"}
	for _, name := range names {
		if found, err := files.Find(name); err != nil || found.File != names[0] {
			t.Fatalf("%s is known as %q, %v; want %q", name, found.File, err, names[0])
		} else if data, err := files.Read(found); err != nil || string(data) != plantedRule {
			t.Fatalf("%s read as %q, %v before it was replaced", name, data, err)
		}
	}

	// The new file exists beside the old before it takes its name, so the
	// system cannot give it the old one's file number.
	swapped := filepath.Join(root, "dir", "swapped")
	if err := os.WriteFile(swapped, []byte("another rule"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(swapped, file); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		found, err := files.Find(name)
		if err != nil {
			t.Fatal(err)
		}
		if data, err := files.Read(found); !errors.Is(err, ErrChanged) {
			t.Errorf("the file put in its place read by %s as %q, %v; want ErrChanged", name, data, err)
		}
	}
}

// What is no regular file is not read, a file over the limit is refused, and
// one at the limit is read.
func TestFilesReadOnlyARegularFileWithinTheLimit(t *testing.T) {
	root, _ := planted(t)
	files := In(Host(t.Context(), root))

	dir, err := files.Find("dir")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := files.Read(dir); !errors.Is(err, ErrNotRegular) {
		t.Errorf("a directory gave %v, want ErrNotRegular", err)
	}
	if _, err := files.Read(Found{}); !errors.Is(err, ErrNotRegular) {
		t.Errorf("no file found gave %v, want ErrNotRegular", err)
	}

	found, err := files.Find("dir/real")
	if err != nil {
		t.Fatal(err)
	}
	files.limit = int64(len(plantedRule))
	if data, err := files.Read(found); err != nil || string(data) != plantedRule {
		t.Errorf("a file at the limit read as %q, %v", data, err)
	}
	files.limit--
	if _, err := files.Read(found); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a file over the limit gave %v, want ErrTooLarge", err)
	}
}

// Every name asked for is yielded once with the trail its walk took, in the
// order first asked, a name that led to no file with as much as was walked.
func TestFilesYieldTheirWalks(t *testing.T) {
	files := In(fstest.MapFS{
		"etc/real": {Data: []byte(plantedRule)},
		"etc/link": link("real"),
	})
	asked := []string{"etc/link", "etc/real", "absent/file", "etc/link"}
	for _, name := range asked {
		files.Walk(name)
	}
	want := map[string][]string{
		"etc/link":    {".", "etc", "etc/link", "etc/real"},
		"etc/real":    {".", "etc", "etc/real"},
		"absent/file": {"."},
	}
	var order []string
	for walked := range files.Walks() {
		name := walked.Name
		order = append(order, name)
		if absent := name == "absent/file"; errors.Is(walked.Err, fs.ErrNotExist) != absent || Unfinished(walked.Err) {
			t.Errorf("%s ended with %v", name, walked.Err)
		}
		var steps []string
		for _, step := range walked.Trail.Steps {
			steps = append(steps, step.Path)
		}
		if !slices.Equal(steps, want[name]) {
			t.Errorf("%s was walked through %q, want %q", name, steps, want[name])
		}
	}
	if !slices.Equal(order, asked[:len(want)]) {
		t.Errorf("the walks are of %q, want %q", order, asked[:len(want)])
	}
}

// A directory is listed where a link to it leads, one that is not there and
// a file in its place are each told, and it is among the walks once, with
// all that was looked for in it, apart from the name asked for as a file.
func TestFilesListADirectory(t *testing.T) {
	files := In(fstest.MapFS{
		"etc/d/b":  {},
		"etc/d/a":  {},
		"etc/to":   link("d"),
		"etc/file": {},
	})
	for _, sought := range []Sought{SeeksFile, SeeksDirectory} {
		entries, err := files.List("etc/to", sought)
		if err != nil || len(entries) != 2 || entries[0].Name() != "a" || entries[1].Name() != "b" {
			t.Errorf("the directory holds %v, %v", entries, err)
		}
	}
	if _, err := files.List("etc/file", SeeksFile); !errors.Is(err, syscall.ENOTDIR) {
		t.Errorf("a file was listed: %v", err)
	}
	if _, err := files.List("etc/none", SeeksFile); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a directory that is not there: %v", err)
	}
	if _, err := files.Find("etc/none"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a file that is not there: %v", err)
	}

	type looked struct {
		name           string
		sought, absent Sought
	}
	var got []looked
	for walked := range files.Walks() {
		got = append(got, looked{walked.Name, walked.Sought, walked.Trail.Absent.Sought})
	}
	want := []looked{
		{"etc/to", SeeksFile | SeeksDirectory, 0},
		{"etc/file", SeeksFile, 0},
		{"etc/none", SeeksFile, SeeksDirectory},
		{"etc/none", 0, SeeksFile},
	}
	if !slices.Equal(got, want) {
		t.Errorf("walked %+v, want %+v", got, want)
	}
}
