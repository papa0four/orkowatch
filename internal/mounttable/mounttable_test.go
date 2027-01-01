//go:build linux || freebsd || openbsd || netbsd

// internal/mounttable/mounttable_test.go

package mounttable

import (
	"slices"
	"testing"
)

// The host the tests run on has a root, and every mount has a place and a
// type.
func TestReadOnThisHost(t *testing.T) {
	entries, err := Read()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(entries, func(e Entry) bool { return e.Point == "/" }) {
		t.Errorf("no mount at / in %+v", entries)
	}
	for _, e := range entries {
		if e.Point == "" || e.Type == "" {
			t.Errorf("a mount without a place or a type: %+v", e)
		}
	}
}
