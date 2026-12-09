//go:build darwin

// internal/account/lookup_darwin.go

package account

import (
	"context"
	"errors"
	"fmt"

	"github.com/papa0four/orkowatch/internal/hostcmd"
)

// The categories dscacheutil is asked of.
const (
	categoryUser  = "user"
	categoryGroup = "group"
)

// ask is what dscacheutil prints for the record of category whose attribute
// is value, which is nothing where Directory Services holds none. It asks
// the system's own lookup, which holds local and directory accounts alike,
// from a process with no environment: asked from this one, a variable of the
// caller's turns Directory Services off.
func ask(ctx context.Context, category, attribute, value string) (string, error) {
	out, err := hostcmd.RunProgram(ctx, "dscacheutil", "-q", category, "-a", attribute, value)
	if err != nil {
		return "", fmt.Errorf("dscacheutil -q %s -a %s %s: %w", category, attribute, value, err)
	}
	return out, nil
}

// lookup finds the account match picks through Directory Services. key is an
// identifier when it is numeric and a name otherwise.
func lookup(ctx context.Context, key string, match func(Account) bool) (Account, error) {
	attribute := attributeName
	if _, numeric := ParseID(key); numeric {
		attribute = attributeUID
	}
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
	if !askable(name) {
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
