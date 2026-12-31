//go:build windows

// internal/fspath/walk_windows_test.go

package fspath

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/papa0four/orkowatch/internal/winfolder"
)

func TestHostPathsFollowFollowsAJunction(t *testing.T) {
	root, file := planted(t)
	junction := filepath.Join(root, "junction")
	shell, err := winfolder.System.Path("cmd.exe")
	if err != nil {
		t.Fatal(err)
	}
	// #nosec G204 -- the system's own command interpreter, and two paths of a temporary directory
	if out, err := exec.Command(shell, "/c", "mklink", "/J", junction, filepath.Dir(file)).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v: %s", err, out)
	}
	trail, err := OnHost(t.Context()).Follow(filepath.Join(junction, "real"))
	if err != nil || trail.File != file {
		t.Fatalf("HostPaths.Follow through a junction = %q, %v; want %q", trail.File, err, file)
	}
	for _, step := range trail.Steps {
		if step.Path == junction && step.Link != filepath.Dir(file) {
			t.Errorf("the junction is a step that holds %q, want %q", step.Link, filepath.Dir(file))
		}
	}
}

// A link made with text that goes up after going through another link is
// resolved by Windows on the names alone, where a Unix system follows the
// other link first. The system is asked.
func TestHostPathsFollowReadsLinkTextAsWindowsDoes(t *testing.T) {
	root, _ := planted(t)
	shell, err := winfolder.System.Path("cmd.exe")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "sub", "deep"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{filepath.Join(root, "sub", "real"), filepath.Join(root, "real")} {
		if err := os.WriteFile(file, []byte(file), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	symlink(t, filepath.Join("sub", "deep"), filepath.Join(root, "far"))
	climbs := filepath.Join(root, "climbs")
	// #nosec G204 -- the system's own command interpreter, and paths of a temporary directory
	if out, err := exec.Command(shell, "/c", "mklink", climbs, `far\..\real`).CombinedOutput(); err != nil {
		t.Skipf("mklink: %v: %s", err, out)
	}
	text, err := os.Readlink(climbs)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the link holds %q", text)
	system, err := os.Stat(climbs)
	if err != nil {
		t.Fatalf("the system does not open the link: %v", err)
	}
	trail, err := OnHost(t.Context()).Follow(climbs)
	if err != nil {
		t.Fatalf("the walk: %v", err)
	}
	walked, err := os.Lstat(trail.File)
	if err != nil || !os.SameFile(system, walked) {
		t.Errorf("the walk leads to %q (%v), which is not what Windows opens", trail.File, err)
	}
}

// What a link holds is read from the root of the volume it is on. Windows
// was seen to store a drive with no path from its root as a whole path, so
// that form is given to the reading alone.
func TestLinkUnderARootOnWindows(t *testing.T) {
	cases := []struct {
		text, want string
		ok         bool
	}{
		{`name`, "name", true},
		{`..\dir\name`, "../dir/name", true},
		{`C:\dir\name`, "/dir/name", true},
		{`\dir\name`, "/dir/name", true},
		{`C:\`, "/.", true},
		{`C:name`, "", false},
		{`dir\`, "dir/", true},
		{`D:\dir\name`, "", false},
		{`\\server\share\name`, "", false},
	}
	for _, c := range cases {
		if got, ok := linkUnder(`C:\`, c.text); got != c.want || ok != c.ok {
			t.Errorf("linkUnder(%q) = %q, %v; want %q, %v", c.text, got, ok, c.want, c.ok)
		}
	}
}

// Windows takes a path from the drive in use where it names none, from the
// directory in use on the drive it names where it gives no path from the
// root, and reads a slash as a separator. The walk leads where Windows
// opens each.
func TestHostPathsFollowReadsAPathAsWindowsDoes(t *testing.T) {
	root, file := planted(t)
	t.Chdir(root)
	volume := filepath.VolumeName(root)
	for name, path := range map[string]string{
		"slashes":                 filepath.ToSlash(file),
		"no drive":                file[len(volume):],
		"a drive and no root":     volume + filepath.Join("dir", "real"),
		"not absolute":            filepath.Join("dir", "real"),
		"two periods":             filepath.Join(root, "absent", "..", "dir", "real"),
		"a separator after a dir": filepath.Dir(file) + string(filepath.Separator),
	} {
		system, err := os.Stat(path)
		if err != nil {
			t.Fatalf("%s: Windows does not open %q: %v", name, path, err)
		}
		trail, err := OnHost(t.Context()).Follow(path)
		if err != nil {
			t.Errorf("%s: HostPaths.Follow(%q): %v", name, path, err)
			continue
		}
		if walked, err := os.Lstat(trail.File); err != nil || !os.SameFile(system, walked) {
			t.Errorf("%s: HostPaths.Follow(%q) leads to %q (%v), which is not what Windows opens", name, path, trail.File, err)
		}
	}
}

// A name Windows holds no file by is one that is not there, below a
// directory and as the directory of another name.
func TestFollowTakesANameWindowsRefusesAsAbsent(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{`C:\x.conf`, `a<b`, `a|b\x.conf`} {
		if _, err := OnHost(t.Context()).Follow(dir + `\` + name); !errors.Is(err, fs.ErrNotExist) || Unfinished(err) {
			t.Errorf("%s: %v, want fs.ErrNotExist", name, err)
		}
	}
}
