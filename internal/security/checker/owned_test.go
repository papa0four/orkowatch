//go:build linux || freebsd

// internal/security/checker/owned_test.go

package checker

import (
	"path/filepath"
	"testing"
)

// fileOf is the file path leads to, the one a package manager is asked
// about and a package rest names.
func fileOf(t *testing.T, path string) string {
	t.Helper()
	file, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return file
}
