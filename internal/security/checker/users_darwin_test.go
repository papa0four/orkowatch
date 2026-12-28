//go:build darwin

// internal/security/checker/users_darwin_test.go

package checker

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// The reader takes no password state and says so in the report, where a
// reason no rule carries would be said nowhere.
func TestHostAccountsSayPasswordsAreNotRead(t *testing.T) {
	host, err := readHostAccounts(context.Background(), hostPAM{}, nil)
	if err != nil {
		t.Fatalf("readHostAccounts: %v", err)
	}
	if host.credentialsUnread != "" || !slices.Contains(host.warnings, passwordsUnread) {
		t.Errorf("the reader gives the reason %q to the credential rules and warns %q, want it to warn %q", host.credentialsUnread, host.warnings, passwordsUnread)
	}
}

// nobody, whose identifier Directory Services prints as -2, is read with the
// identifier it holds, and so not with root's.
func TestReadAccountReadsNobody(t *testing.T) {
	const nobodyID = 4294967294

	nobody, err := readAccount(context.Background(), "nobody")
	if err != nil || nobody.username != "nobody" || nobody.uid != nobodyID || nobody.gid != nobodyID || nobody.homeDir == "" {
		t.Fatalf("readAccount(nobody) gave %+v, %v, want the identifier and group %d", nobody, err, nobodyID)
	}
}

// A name no account resolves by, and one unsafe to ask of, are errors and
// never an account with root's identifier.
func TestReadAccountRefusesWhatDoesNotResolve(t *testing.T) {
	got, err := readAccount(context.Background(), "no-such-account-owatch")
	if err == nil || !strings.Contains(err.Error(), "resolves no account") {
		t.Errorf("readAccount gave %+v, %v, want an error that no account resolves", got, err)
	}
	if got, err := readAccount(context.Background(), "a/b"); err == nil {
		t.Errorf("readAccount gave %+v for a name unsafe to ask of", got)
	}
}
