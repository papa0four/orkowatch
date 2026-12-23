// cmd/commands/delivery/deliverytest/deliverytest.go

// Package deliverytest holds what the tests of the commands that save a
// report file save one with, so each does it one way. Nothing outside a test
// imports it.
package deliverytest

import "testing"

// ReportFile returns a temporary directory and the flags that save a
// command's report into it. They permit an elevated write: a temporary
// directory lies outside the roots a privileged run may write under without
// being told to, and the tests pass whoever runs them.
func ReportFile(t testing.TB) (dir string, flags []string) {
	t.Helper()
	dir = t.TempDir()
	return dir, []string{"--report-file", dir, "--allow-elevated-write"}
}
