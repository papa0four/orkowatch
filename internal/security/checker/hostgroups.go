//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/hostgroups.go

package checker

import (
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/account"
)

// /etc/group field indices as defined by POSIX. The identifier sits at
// account.IDField, as it does in /etc/passwd. groupMinFields is the fewest an
// entry has: FreeBSD's getent ends the entry of a group with no members
// at its identifier, where glibc's writes an empty member list.
const (
	groupFieldName    = 0
	groupFieldMembers = 3
	groupMinFields    = 3
)

type (
	// hostGroups is the host's groups as its own files state them: the name of
	// each, and the accounts in it, by its list or as their primary group. A
	// group the files do not state, as one a directory supplies, is not known.
	// unread is why none is, where the groups or the accounts could not be read.
	hostGroups struct {
		names   map[uint32]string
		members map[uint32][]groupMember
		unread  error
	}

	// groupMember is an account in a group. One a group lists and the local
	// accounts do not hold is not local, and its identifier is not known.
	groupMember struct {
		name  string
		uid   uint32
		local bool
	}

	// heldGroup is a group as the access a mode gives it is judged: its name,
	// and the regular accounts in it. known is whether the host's files state
	// the group, and unread why they could not be read.
	heldGroup struct {
		gid     uint32
		name    string
		regular []string
		known   bool
		unread  error
	}
)

// parseHostGroups reads the lines of group(5), and counts each of accounts in
// its primary group.
func parseHostGroups(data string, accounts []account.Account) hostGroups {
	var groups []account.Group
	for line := range strings.Lines(data) {
		fields := strings.Split(strings.TrimSpace(line), ":")
		if len(fields) < groupMinFields {
			continue
		}
		gid, ok := account.ParseID(fields[account.IDField])
		if !ok {
			continue
		}
		g := account.Group{Name: fields[groupFieldName], GID: gid}
		if len(fields) > groupFieldMembers {
			g.Members = strings.FieldsFunc(fields[groupFieldMembers], func(r rune) bool { return r == ',' })
		}
		groups = append(groups, g)
	}
	return newHostGroups(groups, accounts)
}

// newHostGroups counts in each group the members it lists and each of accounts
// in its primary group. Of two records for one identifier the first names the
// group, and the members of both are counted.
func newHostGroups(groups []account.Group, accounts []account.Account) hostGroups {
	g := hostGroups{names: make(map[uint32]string), members: make(map[uint32][]groupMember)}
	local := make(map[string]account.Account, len(accounts))
	for _, a := range accounts {
		local[a.Name] = a
	}
	for _, group := range groups {
		if _, stated := g.names[group.GID]; !stated {
			g.names[group.GID] = group.Name
		}
		for _, name := range group.Members {
			a, held := local[name]
			g.add(group.GID, groupMember{name: name, uid: a.UID, local: held})
		}
	}
	for _, a := range accounts {
		if _, stated := g.names[a.GID]; stated {
			g.add(a.GID, groupMember{name: a.Name, uid: a.UID, local: true})
		}
	}
	return g
}

// add counts a member once.
func (g hostGroups) add(gid uint32, m groupMember) {
	if !slices.ContainsFunc(g.members[gid], func(held groupMember) bool { return held.name == m.name }) {
		g.members[gid] = append(g.members[gid], m)
	}
}

// held is a group with the regular accounts in it, regular saying which
// identifiers are. An account whose identifier is not known is taken for one.
func (g hostGroups) held(gid uint32, regular func(uid uint32) bool) heldGroup {
	h := heldGroup{gid: gid, unread: g.unread}
	h.name, h.known = g.names[gid]
	for _, m := range g.members[gid] {
		if !m.local || regular(m.uid) {
			h.regular = append(h.regular, m.name)
		}
	}
	return h
}

// sharedBeyond reports whether a group has a member other than an account and
// root. One that is not known may have any.
func (g hostGroups) sharedBeyond(gid uint32, owner string) bool {
	if _, known := g.names[gid]; !known {
		return true
	}
	return slices.ContainsFunc(g.members[gid], func(m groupMember) bool { return m.name != owner && m.name != "root" })
}

// trusted reports whether what a mode gives the group goes to no regular
// account. A group that is not known may hold any.
func (h heldGroup) trusted() bool { return h.known && len(h.regular) == 0 }

// String names the group, and who makes it one that is not trusted.
func (h heldGroup) String() string {
	switch {
	case h.unread != nil:
		return "gid " + account.FormatID(h.gid) + ", whose members are not known: " + h.unread.Error()
	case !h.known:
		return "gid " + account.FormatID(h.gid) + ", which the host's files do not name, so who is in it is not known"
	case len(h.regular) == 0:
		return h.name
	}
	return h.name + ", which holds " + strings.Join(h.regular, ", ")
}
