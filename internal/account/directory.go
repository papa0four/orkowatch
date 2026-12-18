//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/account/directory.go

package account

import (
	"errors"
	"fmt"
	"strings"
)

// Group is one group's record. Members are the accounts the group lists,
// which the accounts whose primary group it is are not among.
type Group struct {
	Name    string
	GID     uint32
	Members []string
}

// ErrGroupNotFound means no group has the identifier or name asked for.
var ErrGroupNotFound = errors.New("no such group")

// The attributes dscacheutil prints of a user and of a group.
const (
	attributeName    = "name"
	attributeUID     = "uid"
	attributeGID     = "gid"
	attributeHome    = "dir"
	attributeShell   = "shell"
	attributeMembers = "users"
)

// record is one record of dscacheutil's answer: what it printed for each
// attribute.
type record map[string]string

// records reads dscacheutil's answer: a paragraph for each record, and in it
// a line for each attribute, its name before the first colon. A line that
// names no attribute is not dscacheutil's answer, and nothing is read from
// an answer that holds one.
func records(answer string) ([]record, error) {
	var all []record
	current := record{}
	for _, line := range strings.Split(answer, "\n") {
		if strings.TrimSpace(line) == "" {
			if len(current) > 0 {
				all = append(all, current)
				current = record{}
			}
			continue
		}
		attribute, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("the line %q names no attribute", line)
		}
		current[attribute] = strings.TrimSpace(value)
	}
	if len(current) > 0 {
		all = append(all, current)
	}
	return all, nil
}

// id is the identifier the record states for attribute, which dscacheutil
// prints signed.
func (r record) id(attribute string) (uint32, error) {
	id, ok := ParseSignedID(r[attribute])
	if !ok {
		return 0, fmt.Errorf("%s %q of %q is no identifier", attribute, r[attribute], r[attributeName])
	}
	return id, nil
}

// accountIn is the account match picks among the user records of
// dscacheutil's answer. No answer, or none match picks, is ErrNotFound, so an
// answer for another account is not taken for the one asked for.
func accountIn(answer string, match func(Account) bool) (Account, error) {
	all, err := records(answer)
	if err != nil {
		return Account{}, err
	}
	for _, r := range all {
		uid, err := r.id(attributeUID)
		if err != nil {
			return Account{}, err
		}
		gid, err := r.id(attributeGID)
		if err != nil {
			return Account{}, err
		}
		a := Account{Name: r[attributeName], UID: uid, GID: gid, Home: r[attributeHome], Shell: r[attributeShell]}
		if match(a) {
			return a, nil
		}
	}
	return Account{}, ErrNotFound
}

// groupIn is the group match picks among the group records of dscacheutil's
// answer, as accountIn picks an account.
func groupIn(answer string, match func(Group) bool) (Group, error) {
	all, err := records(answer)
	if err != nil {
		return Group{}, err
	}
	for _, r := range all {
		gid, err := r.id(attributeGID)
		if err != nil {
			return Group{}, err
		}
		g := Group{Name: r[attributeName], GID: gid, Members: strings.Fields(r[attributeMembers])}
		if match(g) {
			return g, nil
		}
	}
	return Group{}, ErrGroupNotFound
}
