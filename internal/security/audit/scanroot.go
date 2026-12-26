// internal/security/audit/scanroot.go

package audit

import (
	"context"

	"github.com/papa0four/orkowatch/internal/security/checker"
)

// ScanRootAccessible reports why the permissions check could not scan the
// root an operator named, so that a command refuses it before any check runs.
func ScanRootAccessible(ctx context.Context, path string) error {
	return checker.ScanRootAccessible(ctx, path)
}
