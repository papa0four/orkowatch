//go:build windows

// internal/fspath/walk_windows_test.go

package fspath

import (
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/papa0four/orkowatch/internal/winfolder"
)

func TestFollowPathFollowsAJunction(t *testing.T) {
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
	trail, err := FollowPath(filepath.Join(junction, "real"))
	if err != nil || trail.File != file {
		t.Fatalf("FollowPath through a junction = %q, %v; want %q", trail.File, err, file)
	}
	for _, step := range trail.Steps {
		if step.Path == junction && step.Link == "" {
			t.Errorf("the junction is a step that holds no link: %+v", step)
		}
	}
}
