//go:build darwin

// internal/security/checker/permissions_darwin.go

package checker

import (
	"context"
	"errors"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// platformLocations adds none: macOS keeps home directories under /Users and
// temporary files under /private, which have not been verified on a macOS
// host here.
func platformLocations() []pathLocation { return nil }

// criticalPaths lists the common paths and the ones macOS adds.
func criticalPaths(registry.OSContext) []criticalPath {
	return append(commonCriticalPaths(),
		criticalPath{"/private/etc", "System configuration directory", permStandardDir, nil},
		criticalPath{"/System", "System directory", permStandardDir, nil},
		criticalPath{"/usr/local/bin", "User-installed binaries", permStandardDir, nil},
	)
}

// readHostGroups reads the groups and the accounts from Directory Services,
// which holds members and accounts the files do not, and counts each account
// in its primary group. Where either cannot be read, who is in any group is not
// known.
func readHostGroups(ctx context.Context) hostGroups {
	accounts, err := account.All(ctx)
	if err != nil {
		return hostGroups{unread: err}
	}
	groups, err := account.AllGroups(ctx)
	if err != nil {
		return hostGroups{unread: err}
	}
	return newHostGroups(groups, accounts)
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
