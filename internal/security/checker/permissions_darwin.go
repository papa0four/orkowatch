//go:build darwin

// internal/security/checker/permissions_darwin.go

package checker

import (
	"context"
	"fmt"
	"strings"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/hostcmd"
)

// platformLocations adds none: macOS keeps home directories under /Users and
// temporary files under /private, which have not been verified on a macOS
// host here.
func platformLocations() []pathLocation { return nil }

// criticalPaths lists the common paths and the ones macOS adds.
func criticalPaths() []criticalPath {
	return append(commonCriticalPaths(),
		criticalPath{"/private/etc", "System configuration directory", permStandardDir},
		criticalPath{"/System", "System directory", permStandardDir},
		criticalPath{"/usr/local/bin", "User-installed binaries", permStandardDir},
	)
}

// nameServiceKnows asks Directory Services about a single identifier.
// dscacheutil reports absence through empty output rather than its exit
// status, so a failure says nothing of the identifier: it is an error and
// not an absence.
func nameServiceKnows(ctx context.Context, kind identityKind, id uint32) (bool, error) {
	out, err := hostcmd.RunProgram(ctx, "dscacheutil", "-q", string(kind), "-a", string(kind)+"id", account.FormatID(id))
	if err != nil {
		return false, fmt.Errorf("dscacheutil %s %s: %w", kind, account.FormatID(id), err)
	}
	return strings.TrimSpace(out) != "", nil
}
