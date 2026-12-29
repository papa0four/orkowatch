//go:build darwin

// internal/account/lookup_darwin.go

package account

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/papa0four/orkowatch/internal/hostcmd"
)

// The categories dscacheutil is asked of.
const (
	categoryUser  = "user"
	categoryGroup = "group"
)

// ask is what dscacheutil prints for the records of category: the one whose
// attribute has the value that key names, which is nothing where Directory
// Services holds none, or every record where key is left out. It asks the
// system's own lookup, which holds local and directory accounts alike, from a
// process with no environment: asked from this one, a variable of the
// caller's turns Directory Services off.
func ask(ctx context.Context, category string, key ...string) (string, error) {
	args := []string{"-q", category}
	if len(key) > 0 {
		args = append(append(args, "-a"), key...)
	}
	out, err := hostcmd.RunProgram(ctx, "dscacheutil", args...)
	if err != nil {
		return "", fmt.Errorf("dscacheutil %s: %w", strings.Join(args, " "), err)
	}
	return out, nil
}

// All returns every account Directory Services lists, one of each name, from
// one process: a reader of all of them otherwise starts one for each.
func All(ctx context.Context) ([]Account, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	answer, err := ask(ctx, categoryUser)
	if err != nil {
		return nil, err
	}
	accounts, err := accountsIn(answer)
	if err != nil {
		return nil, fmt.Errorf("dscacheutil's answer for every user: %w", err)
	}
	return accounts, nil
}

// AllGroups returns every group record Directory Services lists, from one
// process. A group two sources hold comes once for each.
func AllGroups(ctx context.Context) ([]Group, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	answer, err := ask(ctx, categoryGroup)
	if err != nil {
		return nil, err
	}
	groups, err := groupsIn(answer)
	if err != nil {
		return nil, fmt.Errorf("dscacheutil's answer for every group: %w", err)
	}
	return groups, nil
}

// lookup finds the account match picks through Directory Services, asked by
// attribute, which the caller states: a name made of digits is still a name.
func lookup(ctx context.Context, attribute, key string, match func(Account) bool) (Account, error) {
	answer, err := ask(ctx, categoryUser, attribute, key)
	if err != nil {
		return Account{}, err
	}
	a, err := accountIn(answer, match)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return Account{}, fmt.Errorf("dscacheutil's answer for the user %s: %w", key, err)
	}
	return a, err
}

// GroupByID returns the group whose identifier is gid.
func GroupByID(ctx context.Context, gid uint32) (Group, error) {
	return group(ctx, attributeGID, FormatID(gid), func(g Group) bool { return g.GID == gid })
}

// GroupByName returns the group named name. A name that cannot be asked of
// names no group.
func GroupByName(ctx context.Context, name string) (Group, error) {
	if !Askable(name) {
		return Group{}, ErrGroupNotFound
	}
	return group(ctx, attributeName, name, func(g Group) bool { return g.Name == name })
}

// group finds the group match picks through Directory Services, within the
// time a lookup is given.
func group(ctx context.Context, attribute, value string, match func(Group) bool) (Group, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	answer, err := ask(ctx, categoryGroup, attribute, value)
	if err != nil {
		return Group{}, err
	}
	g, err := groupIn(answer, match)
	if err != nil && !errors.Is(err, ErrGroupNotFound) {
		return Group{}, fmt.Errorf("dscacheutil's answer for the group %s: %w", value, err)
	}
	return g, err
}
