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

// primaryAccounts are the local accounts, each of which a group is counted to
// hold as its primary group. Where they cannot be read, none is counted.
func primaryAccounts() []account.Account {
	accounts, _ := account.Local() //nolint:errcheck // a group is then not known to hold them, which is taken as it may
	return accounts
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
