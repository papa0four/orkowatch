//go:build linux || freebsd || openbsd || netbsd

// internal/security/checker/accountdb.go

// Account database access shared by the Linux and BSD readers: the records
// the account package reads, held as the checks hold them, and the name
// service switch that resolves identifiers the local files do not declare.

package checker

import (
	"context"
	"fmt"
	"strings"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/hostcmd"
)

// fromAccount holds the identity every POSIX platform records for an account
// as the checks hold it. What the identity means, and whether it is
// privileged, is the platform reader's judgment.
func fromAccount(a account.Account) userAccount {
	return userAccount{username: a.Name, uid: a.UID, gid: a.GID, homeDir: a.Home, shell: a.Shell}
}

// localAccounts returns the accounts the local passwd file declares.
func localAccounts() ([]userAccount, error) {
	local, err := account.Local()
	if err != nil {
		return nil, err
	}
	accounts := make([]userAccount, 0, len(local))
	for _, a := range local {
		accounts = append(accounts, fromAccount(a))
	}
	return accounts, nil
}

// nameServiceKnows asks the name service switch about a single identifier.
// getent reports absence through its not-found status, and an empty result
// is treated the same way. Any other failure says nothing of the identifier,
// so it is an error and not an absence.
func nameServiceKnows(ctx context.Context, kind identityKind, id uint32) (bool, error) {
	database := "passwd"
	if kind == identityKindGroup {
		database = "group"
	}
	out, err := hostcmd.Run(ctx, account.GetentProgram, database, account.FormatID(id))
	if code, exited := hostcmd.ExitCode(err); exited && code == account.GetentNotFound {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("getent %s %s: %w", database, account.FormatID(id), err)
	}
	return strings.TrimSpace(out) != "", nil
}
