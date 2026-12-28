//go:build darwin

// internal/security/checker/users_darwin_test.go

package checker

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// macOS defines each rule its reader can observe, and none on an empty
// password, which the reader does not see: an account with one trips nothing
// of it.
func TestMacJudgesTheRulesItDefines(t *testing.T) {
	r := newReport(checkIdentity{osCtx: registry.DetectOS()})
	analyzeUsers(hostAccounts{accounts: []userAccount{
		{username: "_second", uid: rootUID, shell: "/usr/bin/false", isSystem: true},
		{username: "alice", uid: minRegularUID, shell: "/bin/zsh", isAdmin: true, password: passwordEmpty},
	}}, r)

	got := map[registry.FindingKey]finding.Result{}
	for _, condition := range r.finish(context.Background()).Conditions {
		got[registry.FindingKey(condition.Key)] = condition.Result
	}
	want := map[registry.FindingKey]finding.Result{
		ruleUIDZero:      finding.ResultFail,
		ruleLoginShell:   finding.ResultFail,
		ruleAdminAccount: finding.ResultFail,
	}
	if !maps.Equal(got, want) {
		t.Errorf("the rules concluded are %v, want %v", got, want)
	}
}

// hostRead is what the reader gives of the Mac the test runs on.
func hostRead(t *testing.T) hostAccounts {
	t.Helper()
	host, err := readHostAccounts(context.Background(), hostPAM{}, nil)
	if err != nil {
		t.Fatalf("readHostAccounts: %v", err)
	}
	return host
}

// The reader takes no password state and says so in the report, where a
// reason no rule carries would be said nowhere.
func TestHostAccountsSayPasswordsAreNotRead(t *testing.T) {
	host := hostRead(t)
	if host.credentialsUnread != "" || !slices.Contains(host.warnings, passwordsUnread) {
		t.Errorf("the reader gives the reason %q to the credential rules and warns %q, want it to warn %q", host.credentialsUnread, host.warnings, passwordsUnread)
	}
}

// Every account dscl lists is read, those macOS keeps under an underscore
// name among them, as system accounts, and each has a state.
func TestHostAccountsReadEveryAccount(t *testing.T) {
	listing, err := hostcmd.RunProgram(context.Background(), "dscl", ".", "list", "/Users")
	if err != nil {
		t.Fatalf("dscl . list /Users: %v", err)
	}
	listed := strings.Split(strings.TrimSpace(listing), "\n")

	host := hostRead(t)
	if len(host.accounts) != len(listed) {
		t.Errorf("%d accounts are read of the %d dscl lists; the reader warns %q", len(host.accounts), len(listed), host.warnings)
	}
	underscored := 0
	for _, account := range host.accounts {
		if account.state == accountUnknown {
			t.Errorf("%s has no state", account.username)
		}
		if strings.HasPrefix(account.username, "_") {
			underscored++
			if !account.isSystem {
				t.Errorf("%s (uid %d) is read as a regular account", account.username, account.uid)
			}
		}
	}
	if underscored == 0 {
		t.Errorf("no account with an underscore name is among the %d read", len(host.accounts))
	}
}

// nobody is read with the identifier it holds, which Directory Services
// prints as -2, and is a system account though no identifier but one is
// higher.
func TestNobodyIsASystemAccount(t *testing.T) {
	host := hostRead(t)
	i := slices.IndexFunc(host.accounts, func(a userAccount) bool { return a.username == "nobody" })
	if i < 0 {
		t.Fatalf("nobody is not among the %d accounts read", len(host.accounts))
	}
	if nobody := host.accounts[i]; nobody.uid != unprivilegedUID || nobody.gid != unprivilegedUID || !nobody.isSystem {
		t.Errorf("nobody is read as %+v, want a system account with the identifier and group %d", nobody, uint32(unprivilegedUID))
	}
}

// An account is disabled where its own line of the listing holds the mark:
// not where its name does, and not where the line is that of an account
// whose name begins with its own.
func TestDisabledIn(t *testing.T) {
	listing := strings.Join([]string{
		"alice       ;ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>",
		"bob         ;ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>",
		"bob smith   ;ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2> ;DisabledUser;",
		"carol       ;DisabledUser;;ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>",
		"DisabledUser ;ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>",
		"",
	}, "\n")
	names := []string{"alice", "bob", "bob smith", "carol", "DisabledUser", "dave"}

	got := slices.Sorted(maps.Keys(disabledIn(listing, names)))
	if want := []string{"bob smith", "carol"}; !slices.Equal(got, want) {
		t.Errorf("disabledIn gave %q, want %q", got, want)
	}
}
