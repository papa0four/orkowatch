//go:build darwin

// internal/security/checker/permissions_darwin.go

package checker

import (
	"context"
	"errors"

	"github.com/papa0four/orkowatch/internal/account"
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

// nameServiceKnows asks Directory Services about a single identifier. A
// lookup that failed says nothing of the identifier: it is an error and not
// an absence.
func nameServiceKnows(ctx context.Context, kind identityKind, id uint32) (bool, error) {
	var err error
	if kind == identityKindGroup {
		_, err = account.GroupByID(ctx, id)
	} else {
		_, err = account.ByID(ctx, id)
	}
	if errors.Is(err, account.ErrNotFound) || errors.Is(err, account.ErrGroupNotFound) {
		return false, nil
	}
	return err == nil, err
}
