//go:build windows

// internal/fspath/identity_windows_test.go

package fspath

import (
	"errors"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// A file another program holds to write and shares with no one is identified,
// though it cannot be read, so the failure to read it is Windows' own.
func TestAFileHeldByAnotherProgramIsIdentified(t *testing.T) {
	root, file := planted(t)
	p, err := windows.UTF16PtrFromString(file)
	if err != nil {
		t.Fatal(err)
	}
	const sharedWithNoOne = 0
	held, err := windows.CreateFile(p, windows.GENERIC_WRITE, sharedWithNoOne, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(held) //nolint:errcheck // the test is over

	files := In(Host(t.Context(), root))
	found, err := files.Find("dir/real")
	if err != nil || found.unidentified != nil {
		t.Fatalf("found with %v, identified with %v", err, found.unidentified)
	}
	if data, err := files.Read(found); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		t.Errorf("read as %q, %v; want ERROR_SHARING_VIOLATION", data, err)
	}
}

// The index is both of its halves, each in its own place.
func TestIdentityHoldsTheWholeIndex(t *testing.T) {
	info := windows.ByHandleFileInformation{VolumeSerialNumber: 0xfedcba98, FileIndexHigh: 0x89abcdef, FileIndexLow: 0x81234567}
	want := identity{volume: 0xfedcba98, number: 0x89abcdef81234567}
	if got := identityIn(info); got != want {
		t.Errorf("identity %#x, want %#x", got, want)
	}
}

// The volume of an identity is the one Windows gives for the drive.
func TestIdentityStatesItsVolume(t *testing.T) {
	_, file := planted(t)
	root, err := windows.UTF16PtrFromString(filepath.VolumeName(file) + `\`)
	if err != nil {
		t.Fatal(err)
	}
	var serial uint32
	if err := windows.GetVolumeInformation(root, nil, 0, &serial, nil, nil, nil, 0); err != nil {
		t.Fatal(err)
	}
	if id, err := identityAt(file, nil); err != nil || id.volume != uint64(serial) {
		t.Errorf("the volume is %d, %v; Windows says %d", id.volume, err, serial)
	}
}
