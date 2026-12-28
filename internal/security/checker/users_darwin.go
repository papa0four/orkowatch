//go:build darwin

// internal/security/checker/users_darwin.go

package checker

import (
	"context"
	"fmt"
	"strings"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/elevation"
	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

const (
	// minRegularUID is the first UID Directory Services assigns to a regular
	// account.
	minRegularUID = 500

	// unprivilegedUID is nobody's, the account macOS ships for work given no
	// privilege, which Directory Services holds as -2.
	unprivilegedUID = 4294967294

	// adminGroup is the group whose members macOS lets administer the host.
	adminGroup = "admin"

	// authorityAttribute is the attribute of an account's record that says
	// how the account authenticates, and disabledMark what it holds for an
	// account that may not. The directory gives the attribute of every record
	// to root, and to any other account that of its own record alone.
	authorityAttribute = "AuthenticationAuthority"
	disabledMark       = "DisabledUser"
)

// regularAccount says which identifiers are those of regular accounts: each
// from the first macOS assigns to one, but nobody's.
func regularAccount() func(uid uint32) bool {
	return func(uid uint32) bool { return uid >= minRegularUID && uid != unprivilegedUID }
}

// readHostAccounts reads every account the local directory lists, those
// macOS keeps under an underscore name among them: a name does not say what
// an account may do. It resolves each as Directory Services does, which is
// the identity a login and a file's owner take, administrative membership
// from the admin group, and account state from each record's
// AuthenticationAuthority, asking once for all accounts and not once for
// each. It takes no password state. A listed name that resolves to no
// account is named in the report rather than dropped in silence, a failed
// lookup of the admin group leaves the rule on administrative access without
// a judgment rather than presenting every account as unprivileged, and an
// account whose state a run that is not root's cannot see has none rather
// than that of an account that may authenticate.
func readHostAccounts(ctx context.Context, _ hostPAM, _ []registry.Distro) (hostAccounts, error) {
	listing, err := hostcmd.RunProgram(ctx, "dscl", ".", "list", "/Users")
	if err != nil {
		return hostAccounts{}, fmt.Errorf("failed to get macOS users: %w", err)
	}
	var names []string
	for _, line := range strings.Split(listing, "\n") {
		if name := strings.TrimSpace(line); name != "" {
			names = append(names, name)
		}
	}

	resolved, err := account.All(ctx)
	if err != nil {
		return hostAccounts{}, fmt.Errorf("failed to resolve macOS users: %w", err)
	}
	byName := make(map[string]account.Account, len(resolved))
	for _, a := range resolved {
		byName[a.Name] = a
	}

	host := hostAccounts{warnings: []string{passwordsUnread}}
	admins, err := adminMembers(ctx)
	if err != nil {
		host.unjudged = append(host.unjudged, groupLookupFailed(err))
	}
	seesAll := elevation.Elevated()
	states, err := accountStates(ctx, names)
	switch {
	case err != nil:
		host.warnings = append(host.warnings,
			fmt.Sprintf("the accounts' authentication state could not be read; a disabled account among them is not marked: %v", err))
	case !seesAll:
		host.warnings = append(host.warnings, statesUnseen)
	}

	regular := regularAccount()
	var unresolved []string
	for _, name := range names {
		a, ok := byName[name]
		if !ok {
			unresolved = append(unresolved, name)
			continue
		}
		user := fromAccount(a)
		user.isSystem = !regular(user.uid)
		user.isAdmin = admins[name]
		if err == nil {
			user.state = stateOf(states, name, seesAll)
		}
		host.accounts = append(host.accounts, user)
	}

	if len(unresolved) > 0 {
		host.warnings = append(host.warnings,
			fmt.Sprintf("%d accounts dscl lists resolve to no account and are missing from this report: %s",
				len(unresolved), strings.Join(unresolved, ", ")))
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

// statesUnseen is what a report says where the run is not root's.
const statesUnseen = "not running as root, so the authentication state of this account alone is read; a disabled account among the others is not marked"

// accountStates is the state of each of names whose record the directory
// lists with the attribute.
func accountStates(ctx context.Context, names []string) (map[string]accountState, error) {
	listing, err := hostcmd.RunProgram(ctx, "dscl", ".", "list", "/Users", authorityAttribute)
	if err != nil {
		return nil, fmt.Errorf("dscl . list /Users %s: %w", authorityAttribute, err)
	}
	return statesIn(listing, names), nil
}

// statesIn reads dscl's listing of an attribute: a line for each record
// that has it and that the caller may read it of, the record's name and then
// what the attribute holds. A line is the record's whose name is the longest
// of names it begins with, and the mark is looked for after the name, so a
// name that holds it is not read as the mark.
func statesIn(listing string, names []string) map[string]accountState {
	states := make(map[string]accountState)
	for _, line := range strings.Split(listing, "\n") {
		var owner, held string
		for _, name := range names {
			rest, ok := strings.CutPrefix(line, name)
			if ok && len(name) > len(owner) && strings.TrimLeft(rest, " \t") != rest {
				owner, held = name, rest
			}
		}
		switch {
		case owner == "":
		case strings.Contains(held, disabledMark):
			states[owner] = accountDisabled
		default:
			states[owner] = accountEnabled
		}
	}
	return states
}

// stateOf is the state of the account name, given those listed. A record
// that is not listed has no attribute, and so no mark, where the run sees
// every record's; where it sees its own alone, what the record holds is not
// known.
func stateOf(listed map[string]accountState, name string, seesAll bool) accountState {
	state, ok := listed[name]
	switch {
	case ok:
		return state
	case seesAll:
		return accountEnabled
	}
	return accountUnknown
}
