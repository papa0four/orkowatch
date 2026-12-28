//go:build openbsd || netbsd

// internal/security/checker/users_otherbsd.go

// The users reader of the BSDs that have no finding definitions yet. It reads
// what it read before FreeBSD gained its own reader and is changed only when
// a host of its platform has been observed.

package checker

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

const (
	// minRegularUID is the first UID useradd assigns to a regular account.
	minRegularUID = 1000

	// unprivilegedUID is nobody's, the account both systems ship for work
	// given no privilege. It lies within the range useradd assigns from, so
	// no range sets it apart.
	unprivilegedUID = 32767
)

// regularAccount says which identifiers are those of regular accounts: each
// from the first useradd assigns to one, but nobody's.
func regularAccount() func(uid uint32) bool {
	return func(uid uint32) bool { return uid >= minRegularUID && uid != unprivilegedUID }
}

// readHostAccounts reads /etc/passwd and resolves administrative membership
// through each account's group list. It takes no password state. A
// membership that could not be read leaves the rule on administrative access
// without a judgment, for the first reason met; the account is still
// reported.
func readHostAccounts(ctx context.Context, _ hostPAM, _ []registry.Distro) (hostAccounts, error) {
	accounts, err := localAccounts()
	if err != nil {
		return hostAccounts{}, err
	}
	host := hostAccounts{accounts: accounts, warnings: []string{passwordsUnread}}

	regular := regularAccount()
	var unread error
	for i := range host.accounts {
		account := &host.accounts[i]
		account.isSystem = !regular(account.uid)

		switch admin, err := inWheel(ctx, account.username); {
		case err != nil && unread == nil:
			unread = err
		case err == nil:
			account.isAdmin = admin
		}
	}
	if unread != nil {
		host.unjudged = append(host.unjudged, groupLookupFailed(unread))
	}

	return host, nil
}

// inWheel reports whether username belongs to wheel, the group that confers
// administrative access on the BSDs. An error means membership could not be
// determined, which the caller must not mistake for a non-member.
func inWheel(ctx context.Context, username string) (bool, error) {
	if !account.Askable(username) {
		return false, fmt.Errorf("account %q: name is not safe to pass to id", username)
	}

	output, err := hostcmd.RunProgram(ctx, "id", "-Gn", username)
	if err != nil {
		return false, err
	}

	return slices.Contains(strings.Fields(output), "wheel"), nil
}
