//go:build darwin

// internal/security/checker/users_darwin_test.go

package checker

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/elevation"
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
// name among them, as system accounts. Root's run has a state for each, and
// any other says that it has one for its own account alone.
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
	underscored, stateless := 0, 0
	for _, account := range host.accounts {
		if account.state == accountUnknown {
			stateless++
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
	if root := elevation.Elevated(); root != (stateless == 0) || root == slices.Contains(host.warnings, statesUnseen) {
		t.Errorf("a run that is root's: %v; %d accounts have no state, and the reader warns %q", root, stateless, host.warnings)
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
// whose name begins with its own. One that is not listed has no mark where
// every record is seen, and is not known where the run sees its own alone.
func TestStatesIn(t *testing.T) {
	listing := strings.Join([]string{
		"alice       ;ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>",
		"bob         ;ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>",
		"bob smith   ;ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2> ;DisabledUser;",
		"carol       ;DisabledUser;;ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>",
		"DisabledUser ;ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>",
		"",
	}, "\n")
	names := []string{"alice", "bob", "bob smith", "carol", "DisabledUser", "dave"}

	got := statesIn(listing, names)
	want := map[string]accountState{
		"alice": accountEnabled, "bob": accountEnabled, "bob smith": accountDisabled,
		"carol": accountDisabled, "DisabledUser": accountEnabled,
	}
	if !maps.Equal(got, want) {
		t.Errorf("statesIn gave %v, want %v", got, want)
	}
	if asRoot, asAnother := stateOf(false, got, "dave", true), stateOf(false, got, "dave", false); asRoot != accountEnabled || asAnother != accountUnknown {
		t.Errorf("an account not listed is %v to root and %v to another, want %v and %v", asRoot, asAnother, accountEnabled, accountUnknown)
	}
	if listed := stateOf(false, got, "carol", false); listed != accountDisabled {
		t.Errorf("an account listed as disabled is %v to a run that is not root's", listed)
	}
	for _, name := range []string{"alice", "dave"} {
		for _, seesAll := range []bool{true, false} {
			if held := stateOf(true, got, name, seesAll); held != accountDisabled {
				t.Errorf("%s, in the group of disabled accounts, is %v where the run sees every record: %v", name, held, seesAll)
			}
		}
	}
}
