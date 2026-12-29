// internal/fspath/cause_test.go

package fspath

import (
	"errors"
	"fmt"
	"io/fs"
	"testing"
)

// The cause of a path error is the error without its call and path, still
// the error a caller tests for, wrapped or not; any other error is itself.
func TestCause(t *testing.T) {
	denied := &fs.PathError{Op: "open", Path: "/etc/krb5.conf", Err: fs.ErrPermission}
	for name, err := range map[string]error{"a path error": denied, "a wrapped path error": fmt.Errorf("reading: %w", denied)} {
		if got := Cause(err); got.Error() != fs.ErrPermission.Error() || !errors.Is(got, fs.ErrPermission) {
			t.Errorf("%s: cause %q, want %q", name, got, fs.ErrPermission)
		}
	}
	plain := errors.New("no path in it")
	if got := Cause(plain); got != plain {
		t.Errorf("an error with no path became %q", got)
	}
	if Cause(nil) != nil {
		t.Error("no error has a cause")
	}
}
