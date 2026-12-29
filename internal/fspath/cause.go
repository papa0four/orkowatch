// internal/fspath/cause.go

package fspath

import (
	"errors"
	"io/fs"
)

// Cause is why a file system call failed, without the call and the path the
// file system put before it, for a message that names the file itself: "open
// /etc/krb5.conf: permission denied" is "permission denied". An error that
// carries no path is returned as it is.
func Cause(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}
	return err
}
