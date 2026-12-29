//go:build linux || freebsd || openbsd || netbsd

// internal/security/checker/accountdb.go

// Account database access shared by the Linux and BSD readers: the records
// the account package reads, held as the checks hold them, and the name
// service switch that resolves identifiers the local files do not declare.

package checker

import (
	"context"
	"fmt"
	"os"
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

// readHostGroups reads the groups, and counts each local account in its
// primary group. Where either cannot be read, who is in any group is not known.
func readHostGroups(context.Context) hostGroups { return fileGroups(account.Local()) }

// fileGroups reads the group file, and counts each of accounts in its primary
// group. err is why the accounts could not be read.
func fileGroups(accounts []account.Account, err error) hostGroups {
	if err != nil {
		return hostGroups{unread: err}
	}
	data, err := os.ReadFile(unixGroupFile)
	if err != nil {
		return hostGroups{unread: fmt.Errorf("read %s: %w", unixGroupFile, err)}
	}
	return parseHostGroups(string(data), accounts)
}

// nameServiceKnows asks the name service switch about a single identifier.
// getent reports absence through its not-found status, and an empty result
// is treated the same way. Any other failure says nothing of the identifier,
// so it is an error and not an absence.
func nameServiceKnows(ctx context.Context, kind identityKind, id uint32) (bool, error) {
	database, file := "passwd", account.PasswdFile
	if kind == identityKindGroup {
		database, file = "group", unixGroupFile
	}
	out, err := hostcmd.Run(ctx, account.GetentProgram, database, account.FormatID(id))
	if code, exited := hostcmd.ExitCode(err); exited && code == account.GetentNotFound {
		return false, databaseUnread(file)
	}
	if err != nil {
		return false, fmt.Errorf("getent %s %s: %w", database, account.FormatID(id), err)
	}
	return strings.TrimSpace(out) != "", nil
}

// databaseUnread is why the name service's answer that a database holds no
// such identifier is no absence: this run cannot read the file the database is
// kept in, and getent answers the same for a file it could not read.
func databaseUnread(file string) error {
	f, err := os.Open(file) // #nosec G304 -- one of the two account databases
	if err != nil {
		return fmt.Errorf("getent found nothing, and its file could not be read: %w", err)
	}
	defer f.Close() //nolint:errcheck // it was only opened
	return nil
}
