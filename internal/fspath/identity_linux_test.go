// internal/fspath/identity_linux_test.go

package fspath

import (
	"os"
	"testing"
)

// Two volumes give the same number to files of their own, as Linux does to the
// roots of these two, and the files are not taken for one.
func TestFilesOfTwoVolumesAreNotOne(t *testing.T) {
	var ids []identity
	for _, path := range []string{"/proc", "/sys"} {
		info, err := os.Lstat(path)
		if err != nil {
			t.Skipf("this host does not mount it: %v", err)
		}
		id, err := identityAt(path, info)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if ids[0].number != ids[1].number {
		t.Skipf("this host numbers them apart: %v and %v", ids[0], ids[1])
	}
	if ids[0] == ids[1] {
		t.Errorf("/proc and /sys are both %v", ids[0])
	}
}
