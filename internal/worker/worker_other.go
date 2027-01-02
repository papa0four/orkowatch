//go:build !linux && !freebsd && !openbsd && !netbsd

// internal/worker/worker_other.go

package worker

// Run does work with args and returns the status to exit with. A process that
// reads an NFS mount whose server does not answer was seen to end by itself on
// macOS, and no filesystem is known to hold one on Windows, so neither starts a
// worker.
func Run(args []string, work func(args []string) int) int { return work(args) }
