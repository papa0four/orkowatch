// internal/fspath/identity_test.go

package fspath

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// identify describes what path is itself and which file that is.
func identify(t *testing.T, path string) (fs.FileInfo, identity) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	id, err := identityAt(path, info)
	if err != nil {
		t.Fatal(err)
	}
	return info, id
}

// identifyOpen opens path and is which file was opened.
func identifyOpen(t *testing.T, path string) identity {
	t.Helper()
	file, err := os.Open(path) // #nosec G304 -- a path the test made
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close() //nolint:errcheck // read-only file; close error does not affect what was read

	id, err := identityOf(file)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// Two names have one identity where os.SameFile says they are one file and
// two where it says they are not, and an open file has that of its name. One
// of the files is deeper than the 260 characters Windows once held a path to.
func TestIdentityAgreesWithTheSystem(t *testing.T) {
	const longName = 100 // of three directories, together past 260
	root, file := planted(t)
	deep := filepath.Join(root, strings.Repeat("a", longName), strings.Repeat("b", longName), strings.Repeat("c", longName))
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	paths := []string{
		root, filepath.Dir(file), deep, file,
		filepath.Join(root, "dir", "twin"), filepath.Join(deep, "file"), filepath.Join(deep, "hard"),
	}
	for _, path := range paths[4:6] {
		if err := os.WriteFile(path, []byte(plantedRule), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(file, paths[6]); err != nil {
		t.Skipf("this host does not let a hard link be made: %v", err)
	}

	same := 0
	for i, path := range paths {
		info, id := identify(t, path)
		for _, other := range paths[i+1:] {
			otherInfo, otherID := identify(t, other)
			system := os.SameFile(info, otherInfo)
			if system {
				same++
			}
			if (id == otherID) != system {
				t.Errorf("%s and %s are %v and %v; the system says one file: %t", path, other, id, otherID, system)
			}
		}
		if opened := identifyOpen(t, path); opened != id {
			t.Errorf("%s is %v open and %v by its name", path, opened, id)
		}
	}
	if same != 1 {
		t.Errorf("the system says %d pairs are one file, want the hard link and its file", same)
	}
}

// A link is identified as itself and not as the file it leads to.
func TestIdentityOfALinkIsItsOwn(t *testing.T) {
	root, file := planted(t)
	link := filepath.Join(root, "dir", "link")
	symlink(t, "real", link)
	_, ofFile := identify(t, file)
	if _, ofLink := identify(t, link); ofLink == ofFile {
		t.Errorf("the link and its file are both %v", ofFile)
	}
}

// A file the walk could not identify is refused with the reason, and one found
// with no identity is not taken for the file that is there.
func TestAFileNotIdentifiedIsNotRead(t *testing.T) {
	root, _ := planted(t)
	files := In(Host(t.Context(), root))
	found, err := files.Find("dir/real")
	if err != nil {
		t.Fatal(err)
	}
	found.id, found.unidentified = identity{}, os.ErrPermission
	if data, err := files.Read(found); !errors.Is(err, os.ErrPermission) {
		t.Errorf("read as %q, %v; want the reason it was not identified", data, err)
	}
	if data, err := files.Read(Found{File: found.File, Trail: found.Trail}); !errors.Is(err, ErrChanged) {
		t.Errorf("a file with no identity read as %q, %v; want ErrChanged", data, err)
	}
}
