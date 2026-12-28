//go:build darwin || openbsd || netbsd

// internal/security/checker/users_group_test.go

package checker

import (
	"context"
	"slices"
	"testing"
)

// hostRead is what the reader gives of the host the test runs on.
func hostRead(t *testing.T) hostAccounts {
	t.Helper()
	host, err := readHostAccounts(context.Background(), hostPAM{}, nil)
	if err != nil {
		t.Fatalf("readHostAccounts: %v", err)
	}
	return host
}

// The reader takes no password state and says so in the report, where a
// reason no rule carries would be said nowhere. No account it reads has a
// state a rule on an empty password could be judged from.
func TestHostAccountsSayPasswordsAreNotRead(t *testing.T) {
	host := hostRead(t)
	if host.credentialsUnread != "" || !slices.Contains(host.warnings, passwordsUnread) {
		t.Errorf("the reader gives the reason %q to the credential rules and warns %q, want it to warn %q", host.credentialsUnread, host.warnings, passwordsUnread)
	}
	if len(host.accounts) == 0 {
		t.Fatal("the reader read no account")
	}
	for _, account := range host.accounts {
		if account.password != passwordUnknown {
			t.Errorf("%s has the password state %v, want none", account.username, account.password)
		}
	}
	if platformRules.emptyPassword != "" || platformRules.emptyPasswordShell != "" {
		t.Errorf("the platform names the rules %q and %q on an empty password, which its reader cannot observe", platformRules.emptyPassword, platformRules.emptyPasswordShell)
	}
}
