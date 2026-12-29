//go:build darwin

// internal/security/checker/permissions_darwin_test.go

package checker

import (
	"context"
	"os"
	"slices"
	"testing"

	"github.com/papa0four/orkowatch/internal/account"
)

// The groups are read from Directory Services with the accounts in them, so
// the primary group of the account running the test holds it and is not
// trusted, as the group file alone would have it.
func TestHostGroupsFromDirectoryServices(t *testing.T) {
	ctx := context.Background()
	g := readHostGroups(ctx)
	if g.unread != nil {
		t.Fatalf("the groups were not read: %v", g.unread)
	}
	if wheel := g.held(rootGID, regularAccount()); !wheel.known {
		t.Errorf("root's group is not known: %+v", wheel)
	}

	self, err := account.ByID(ctx, uint32(os.Getuid())) // #nosec G115 -- an identifier is 32 bits on macOS
	if err != nil {
		t.Fatal(err)
	}
	if !regularAccount()(self.UID) {
		t.Skipf("the test runs as %d, which is no regular account", self.UID)
	}
	if primary := g.held(self.GID, regularAccount()); primary.trusted() || !slices.Contains(primary.regular, self.Name) {
		t.Errorf("the primary group of the account running the test: %+v, want it to hold the account", primary)
	}
}
