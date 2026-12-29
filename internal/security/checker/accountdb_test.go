//go:build linux || freebsd || openbsd || netbsd

// internal/security/checker/accountdb_test.go

package checker

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/papa0four/orkowatch/internal/account"
)

// An identifier the name service holds is known, and one it answers it does
// not hold, by getent's not-found status, is unknown and no error: that
// status is an answer, not a failed lookup.
func TestNameServiceKnows(t *testing.T) {
	const unheld = 4294967
	for _, tt := range []struct {
		kind identityKind
		id   uint32
		want bool
	}{
		{identityKindUser, rootUID, true},
		{identityKindGroup, rootGID, true},
		{identityKindUser, unheld, false},
		{identityKindGroup, unheld, false},
	} {
		if got, err := nameServiceKnows(context.Background(), tt.kind, tt.id); err != nil || got != tt.want {
			t.Errorf("%s %d: known %v, %v, want %v", tt.kind, tt.id, got, err, tt.want)
		}
	}
}

// getent answers not found for a database whose file it could not read, so
// that answer is an absence only where this run can read the file. Accounts
// that could not be read leave no group known, whatever the group file states.
func TestAnUnreadDatabaseIsNoAbsence(t *testing.T) {
	if err := databaseUnread(account.PasswdFile); err != nil {
		t.Errorf("%s, which this run reads: %v", account.PasswdFile, err)
	}
	if err := databaseUnread(filepath.Join(t.TempDir(), "passwd")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a file that cannot be opened: %v, want why", err)
	}

	why := errors.New("read " + account.PasswdFile + ": permission denied")
	if g := fileGroups(nil, why); !errors.Is(g.unread, why) || g.held(rootGID, func(uint32) bool { return true }).trusted() {
		t.Errorf("groups of accounts that were not read: %+v, want none known and why", g)
	}
	if g := fileGroups(nil, nil); g.unread != nil || !g.held(rootGID, func(uint32) bool { return false }).known {
		t.Errorf("groups of this host: %+v, want root's group known", g)
	}
}
