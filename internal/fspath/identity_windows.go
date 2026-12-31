//go:build windows

// internal/fspath/identity_windows.go

package fspath

import (
	"io/fs"
	"os"

	"golang.org/x/sys/windows"
)

// noAccess opens a file to describe it and for nothing else, which a file
// another program holds for itself allows as well.
const noAccess = 0

// identityAt reads the identity of what is at path, a link not followed. A
// description of a path does not hold it on Windows, so the path is opened.
func identityAt(path string, _ fs.FileInfo) (identity, error) {
	fail := func(err error) (identity, error) {
		return identity{}, &fs.PathError{Op: "identify", Path: path, Err: err}
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fail(err)
	}
	// Without BACKUP_SEMANTICS a directory is not opened.
	handle, err := windows.CreateFile(
		p,
		noAccess,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return fail(err)
	}
	defer windows.CloseHandle(handle) //nolint:errcheck // opened to describe alone; close error does not affect what was read

	id, err := handleIdentity(handle)
	if err != nil {
		return fail(err)
	}
	return id, nil
}

// identityOf is the identity of an open file.
func identityOf(file *os.File) (identity, error) {
	id, err := handleIdentity(windows.Handle(file.Fd()))
	if err != nil {
		return identity{}, &fs.PathError{Op: "identify", Path: file.Name(), Err: err}
	}
	return id, nil
}

// handleIdentity is the volume and file index Windows gives for handle.
func handleIdentity(handle windows.Handle) (identity, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return identity{}, err
	}
	return identityIn(info), nil
}

// identityIn is the identity info states.
func identityIn(info windows.ByHandleFileInformation) identity {
	const half = 32 // the index is stated in two halves of 32 bits
	return identity{
		volume: uint64(info.VolumeSerialNumber),
		number: uint64(info.FileIndexHigh)<<half | uint64(info.FileIndexLow),
	}
}
