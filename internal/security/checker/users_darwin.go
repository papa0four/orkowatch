//go:build darwin

// internal/security/checker/users_darwin.go

package checker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

const (
	// minRegularUID is the first UID Directory Services assigns to a regular
	// account.
	minRegularUID = 500

	// adminGroup is the group whose members macOS lets administer the host.
	adminGroup = "admin"
)

// readHostAccounts enumerates accounts through Directory Services, resolving
// administrative membership from the admin group and account state from
// each record's AuthenticationAuthority. It takes no password state. An
// account whose record or state cannot be read is counted and reported
// rather than dropped in silence, and a failed lookup of the admin group
// leaves the rule on administrative access without a judgment rather than
// presenting every account as unprivileged.
func readHostAccounts(ctx context.Context, _ hostPAM, _ []registry.Distro) (hostAccounts, error) {
	output, err := hostcmd.RunProgram(ctx, "dscl", ".", "list", "/Users")
	if err != nil {
		return hostAccounts{}, fmt.Errorf("failed to get macOS users: %w", err)
	}

	host := hostAccounts{credentialsUnread: "password state is not read from Directory Services"}
	admins, err := adminMembers(ctx)
	if err != nil {
		host.unjudged = append(host.unjudged, groupLookupFailed(err))
	}

	var unread, stateUnread int
	var unreadErr, stateErr error
	for _, username := range strings.Split(output, "\n") {
		username = strings.TrimSpace(username)
		if username == "" || username[0] == '_' {
			continue
		}

		account, err := readAccount(ctx, username)
		if err != nil {
			unread++
			unreadErr = cmp.Or(unreadErr, err)
			continue
		}
		account.isSystem = account.uid < minRegularUID
		account.isAdmin = admins[username]

		if state, err := readAccountState(ctx, username); err != nil {
			stateUnread++
			stateErr = cmp.Or(stateErr, err)
		} else {
			account.state = state
		}

		host.accounts = append(host.accounts, account)
	}

	if unread > 0 {
		host.warnings = append(host.warnings,
			fmt.Sprintf("%d account records could not be read and are missing from this report: %v", unread, unreadErr))
	}
	if stateUnread > 0 {
		host.warnings = append(host.warnings,
			fmt.Sprintf("%d accounts have an unreadable authentication state; a disabled account among them is not marked: %v", stateUnread, stateErr))
	}

	return host, nil
}

// adminMembers returns the members of the admin group.
func adminMembers(ctx context.Context) (map[string]bool, error) {
	members := make(map[string]bool)

	group, err := account.GroupByName(ctx, adminGroup)
	if err != nil {
		return members, err
	}
	for _, member := range group.Members {
		members[member] = true
	}
	return members, nil
}

// readAccount reads one account's identity as Directory Services resolves
// it, which is the identity a login and a file's owner take. A name dscl
// lists that resolves to no account is an error and not an account.
func readAccount(ctx context.Context, username string) (userAccount, error) {
	if !account.Askable(username) {
		return userAccount{}, fmt.Errorf("account %q: name is not safe to pass to dscl", username)
	}

	resolved, err := account.ByName(ctx, username)
	switch {
	case errors.Is(err, account.ErrNotFound):
		return userAccount{}, fmt.Errorf("account %q: dscl lists it and Directory Services resolves no account by that name", username)
	case err != nil:
		return userAccount{}, fmt.Errorf("account %q: %w", username, err)
	}
	return fromAccount(resolved), nil
}

// readAccountState reports whether the account's directory record allows it
// to authenticate. The caller has already validated username through
// readAccount.
func readAccountState(ctx context.Context, username string) (accountState, error) {
	output, err := hostcmd.RunProgram(ctx, "dscl", ".", "read", "/Users/"+username, "AuthenticationAuthority")
	if err != nil {
		return accountUnknown, fmt.Errorf("dscl . read /Users/%s AuthenticationAuthority: %w", username, err)
	}
	if strings.Contains(output, "DisabledUser") {
		return accountDisabled, nil
	}
	return accountEnabled, nil
}
