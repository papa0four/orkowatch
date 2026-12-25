//go:build linux || freebsd || openbsd

// internal/sockets/accounts.go

package sockets

import (
	"context"

	"github.com/papa0four/orkowatch/internal/account"
)

// cachedAccountName returns a function that names the account with a given
// uid, or returns the uid when it has no name. Each uid is looked up once: a
// host has few accounts and many sockets, and a lookup can reach a directory
// service.
func cachedAccountName() func(uid string) string {
	names := make(map[string]string)
	return func(uid string) string {
		if name, ok := names[uid]; ok {
			return name
		}
		name := uid
		if id, ok := account.ParseID(uid); ok {
			if a, err := account.ByID(context.Background(), id); err == nil {
				name = a.Name
			}
		}
		names[uid] = name
		return name
	}
}
