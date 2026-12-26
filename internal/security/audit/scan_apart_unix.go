//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/audit/scan_apart_unix.go

package audit

import (
	"context"
	"io"

	"github.com/papa0four/orkowatch/internal/security/checker"
)

// ScanApartCommand is the command the permissions scan runs owatch as to walk
// the filesystems a program serves.
const ScanApartCommand = checker.ApartCommand

// WalkApart is what that command does: it walks the served filesystems
// beneath root and writes what it finds to out, for the owatch that started
// it to read.
func WalkApart(ctx context.Context, root string, out io.Writer) error {
	return checker.WalkApart(ctx, root, out)
}
