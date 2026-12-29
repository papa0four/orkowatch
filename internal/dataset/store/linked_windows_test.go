//go:build windows

// internal/dataset/store/linked_windows_test.go

package store

import (
	"os/exec"
	"testing"

	"github.com/papa0four/orkowatch/internal/winfolder"
)

// A dataset's directory that is a junction is refused as a symbolic link is.
// Any account can make a junction, where a symbolic link takes a privilege.
func TestAJunctionForADatasetDirectoryIsRefused(t *testing.T) {
	shell, err := winfolder.System.Path("cmd.exe")
	if err != nil {
		t.Fatal(err)
	}
	refusesLinkedDataset(t, func(t *testing.T, target, at string) {
		t.Helper()
		if out, err := exec.Command(shell, "/c", "mklink", "/J", at, target).CombinedOutput(); err != nil { // #nosec G204 -- the system's own cmd.exe, on paths this test made
			t.Fatalf("the junction could not be made: %v: %s", err, out)
		}
	})
}
