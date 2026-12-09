//go:build linux || freebsd || openbsd || netbsd

// internal/account/lookup_nss.go

package account

import (
	"context"
	"fmt"
	"os"

	"github.com/papa0four/orkowatch/internal/hostcmd"
)

const (
	// GetentProgram reads a database through the name service switch, which
	// holds the entries of every source the host is configured for. It is
	// named by its full path, where the systems owatch supports install it,
	// and not looked up through PATH: an elevated run started with the
	// caller's PATH would otherwise run whichever getent came first.
	GetentProgram = "/usr/bin/getent"

	// GetentNotFound is the exit status getent(1) gives for a key the
	// database does not hold, which is an answer and not a failed lookup.
	GetentNotFound = 2
)

// Local returns the accounts the local passwd file declares.
func Local() ([]Account, error) {
	data, err := os.ReadFile(PasswdFile)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", PasswdFile, err)
	}
	return ParseAll(data), nil
}

// lookup finds the account match picks: in the local file first, which needs
// no other process, and then through the name service by key, which reaches a
// directory service. The name service's answer is held to match as well, so
// a reply for another account is not taken for this one. getent takes an
// identifier and a name alike, so which of them key is goes unused.
func lookup(ctx context.Context, _, key string, match func(Account) bool) (Account, error) {
	if accounts, err := Local(); err == nil {
		for _, a := range accounts {
			if match(a) {
				return a, nil
			}
		}
	}

	out, err := hostcmd.Run(ctx, GetentProgram, "passwd", key)
	switch code, exited := hostcmd.ExitCode(err); {
	case exited && code == GetentNotFound:
		return Account{}, ErrNotFound
	case err != nil:
		return Account{}, fmt.Errorf("%s passwd %s: %w", GetentProgram, key, err)
	}
	for _, a := range ParseAll([]byte(out)) {
		if match(a) {
			return a, nil
		}
	}
	return Account{}, ErrNotFound
}
