//go:build linux || darwin || freebsd || openbsd || netbsd

// internal/security/checker/users_unix.go

package checker

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/account"
	"github.com/papa0four/orkowatch/internal/fspath"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

type (
	// UnixUserChecker implements UserChecker for Unix-like systems. The
	// platform reader supplies readHostAccounts under its own build
	// constraint.
	UnixUserChecker struct {
		checkIdentity
	}

	// hostAccounts is what a platform's reader found: the accounts and what
	// bears on judging them. credentialsUnread says why the credential rules
	// have no judgment and is empty when the reader saw each account's
	// password state. unjudged holds the rules on administrative access the
	// reader could not decide, which are reported as such rather than every
	// account being presented as unprivileged. hostwide holds what the reader
	// observed of the host and of no one account. adminHeading titles the
	// list of administrative accounts by how the reader decided them.
	// emptyAdmitted names the services whose PAM policy admits an account
	// with an empty password, where the reader read the policies, and
	// pamUnixFile is the module the rules on that policy rest on. warnings
	// holds what else the reader could not see, so reduced coverage is stated
	// in the report rather than read as a complete account list.
	hostAccounts struct {
		accounts          []userAccount
		credentialsUnread string
		unjudged          []unjudged
		hostwide          []observation
		adminHeading      string
		emptyAdmitted     string
		pamUnixFile       string
		warnings          []string
	}

	// observation is a condition the reader saw, with its evidence.
	observation struct {
		rule     registry.FindingKey
		evidence finding.Evidence
	}

	// platformRuleSet names the rules only some platforms define, and what a
	// platform's own accounts are exempt from. An empty key is a rule the
	// platform does not define: it is neither observed nor passed there.
	// emptyPassword and emptyPasswordShell are named where the reader takes
	// password state, without which neither can be observed. shellExempt are
	// the system accounts systemShell does not judge, and shippedNames those
	// the platform ships under a name that would read as suspicious.
	platformRuleSet struct {
		rootUnlocked       registry.FindingKey
		emptyPassword      registry.FindingKey
		emptyPasswordShell registry.FindingKey
		systemShell        registry.FindingKey
		nologinPassword    registry.FindingKey
		suMember           registry.FindingKey
		hashExposed        registry.FindingKey
		nullok             registry.FindingKey
		weakHash           registry.FindingKey
		pamPaths           pathRules
		shellExempt        []string
		shippedNames       []string
	}

	// unjudged is why rules on administrative access or on the host's PAM
	// policy have no judgment, with what the reader did see that bears on
	// them.
	unjudged struct {
		rules    []registry.FindingKey
		result   finding.Result
		reason   string
		evidence []finding.Evidence
	}

	// userAccount is a parsed account from the platform's user database.
	// isSystem is true when the UID is not one the platform assigns to
	// regular accounts: outside its range where the platform states one, and
	// below its first where it states only that. password and state stay at
	// their unknown zero values unless the reader could inspect the
	// credential store or the account's directory record, so a reader that
	// cannot see either never reports an account as credential-less or
	// judges a disabled one as live. grants, unprompted and borrowed are what
	// sudo said of the account where the reader asked it: the entries behind
	// isAdmin, the entries that ask for no password, and the setting under
	// which sudo asks for a password that is not the account's. suGroup is
	// the group by which su admits the account to root, where the reader read
	// what su requires. passwordIn is the file the password was taken from,
	// where that is not the credential store, and hashExposed whether a hash of
	// it stands there for every account to read.
	userAccount struct {
		username   string
		uid        uint32
		gid        uint32
		homeDir    string
		shell      string
		isSystem   bool
		isAdmin    bool
		password   passwordState
		state      accountState
		grants     []string
		unprompted []string
		borrowed   string
		suGroup    string

		passwordIn  string
		hashExposed bool
	}

	// passwordState is what the credential store says about an account.
	passwordState uint8

	// accountState is whether the directory record allows the account to
	// authenticate at all, independent of its credential.
	accountState uint8
)

// fromAccount holds the identity every POSIX platform records for an account
// as the checks hold it. What the identity means, and whether it is
// privileged, is the platform reader's judgment.
func fromAccount(a account.Account) userAccount {
	return userAccount{username: a.Name, uid: a.UID, gid: a.GID, homeDir: a.Home, shell: a.Shell}
}

const (
	// passwordUnknown is the zero value: the credential store was not
	// readable or has no entry for the account. It never produces a finding.
	passwordUnknown passwordState = iota
	passwordEmpty
	passwordLocked
	passwordSet
)

const (
	// accountUnknown is the zero value: the reader did not or could not
	// inspect the record. Judgments that need a live account treat it as
	// live, so a reader that cannot see the state does not hide findings.
	accountUnknown accountState = iota
	accountEnabled
	accountDisabled
)

// rootUID and rootGID are the superuser identity on every POSIX platform.
const (
	rootUID = 0
	rootGID = 0
)

// The rules judged on each account, and those on administrative access, of
// which each platform's reader names the ones it judges in privilegeRules.
const (
	ruleUIDZero      registry.FindingKey = "users.uid_zero_non_root"
	ruleRootUnlocked registry.FindingKey = "users.root_account_unlocked"
	ruleLoginShell   registry.FindingKey = "users.login_shell_present"

	ruleAdminAccount   registry.FindingKey = "users.regular_user_admin_privileges"
	ruleSudoUnprompted registry.FindingKey = "users.sudo_nopasswd"
)

// defaultAdminHeading titles the administrative accounts of a reader that
// decides them by group.
const defaultAdminHeading = "Administrative Users:"

// grantDivider separates the entries sudo lists for one account in a fact.
const grantDivider = "; "

// accountRules are the rules judged per account whatever the reader could
// see of administrative access. credentialRules are the subset that needs
// the credential store to be readable.
var (
	accountRules = []registry.FindingKey{
		ruleUIDZero,
		platformRules.rootUnlocked,
		platformRules.emptyPassword,
		platformRules.emptyPasswordShell,
		ruleLoginShell,
		platformRules.systemShell,
		platformRules.nologinPassword,
		platformRules.hashExposed,
	}

	credentialRules = []registry.FindingKey{
		platformRules.rootUnlocked,
		platformRules.emptyPassword,
		platformRules.emptyPasswordShell,
		platformRules.nologinPassword,
	}
)

// nologinShell is the program that refuses a login.
const nologinShell = "nologin"

var (
	// systemBins are the directories a system installs its own programs in.
	systemBins = []string{"/bin", "/sbin", "/usr/bin", "/usr/sbin"}

	// refusingShells are the programs there that give an account no session,
	// as the supported systems ship them for a shell.
	refusingShells = []string{nologinShell, "false", "sync", "halt", "shutdown"}
)

// NewUserChecker returns the user account checker for Unix-like hosts.
func NewUserChecker(osCtx registry.OSContext) *UnixUserChecker {
	return &UnixUserChecker{checkIdentity: checkIdentity{
		domain:   "User Account Security",
		analyzes: "user accounts and security settings",
		osCtx:    osCtx,
	}}
}

// Check implements UserChecker interface for Unix systems
func (u *UnixUserChecker) Check(ctx context.Context) finding.AuditResult {
	r := newReport(u.checkIdentity)

	pam := newHostPAM(ctx, u.osCtx.Families)
	checkPAMPaths(ctx, r, pam)
	u.checkDirectoryClients(ctx, r, pam)
	for program, rules := range privilegePrograms {
		r.restsOnInstalled(program, rules...)
	}

	host, err := readHostAccounts(ctx, pam, u.osCtx.Families)
	if err != nil {
		reason := fmt.Sprintf("user accounts could not be read: %v", err)
		r.inconclusive(finding.ResultError, reason, accountRules...)
		r.inconclusive(finding.ResultError, reason, hostRules()...)
		return r.finish(ctx)
	}

	analyzeUsers(host, judgeShells(host.accounts, fspath.OnHost(ctx).Follow), r)
	return r.finish(ctx)
}

// analyzeUsers judges every account, then concludes the rules no account
// tripped. A rule the reader could not see enough to judge is an error
// rather than a pass: an unreadable credential store proves nothing about
// the credentials in it. shells holds the verdict of each account's shell.
func analyzeUsers(host hostAccounts, shells shellVerdicts, r *report) {
	var (
		regularUsers    []string
		adminUsers      []string
		suspiciousUsers []string
	)
	unrunnable := map[string]int{}

	for _, user := range host.accounts {
		details := fmt.Sprintf("%s (UID: %d, Shell: %s)", user.username, user.uid, user.shell)
		if user.state == accountDisabled {
			details += " (disabled)"
		}
		if user.borrowed != "" {
			details += fmt.Sprintf(" (sudo asks for another account's password: %s)", user.borrowed)
		}

		switch {
		case user.isAdmin:
			adminUsers = append(adminUsers, details)
		case isSuspiciousUser(user):
			suspiciousUsers = append(suspiciousUsers, details)
		case !user.isSystem:
			regularUsers = append(regularUsers, details)
		}

		verdict := shells[user.shell]
		if verdict.dead {
			unrunnable[user.shell]++
		}
		judgeAccount(user, verdict, host.emptyAdmitted, r)
	}

	if host.credentialsUnread != "" {
		r.inconclusive(finding.ResultError, host.credentialsUnread, credentialRules...)
	}
	for _, seen := range host.hostwide {
		r.observed(seen.rule, seen.evidence)
	}
	for _, rule := range append(platformRules.pamPaths.keys(), platformRules.nullok, platformRules.weakHash) {
		r.restsOnProgram(rule, host.pamUnixFile)
	}
	r.pass(accountRules...)
	concludePrivilege(host.unjudged, r)

	for _, warning := range host.warnings {
		r.note(finding.SymbolWarning, "%s", warning)
	}
	for _, shell := range slices.Sorted(maps.Keys(unrunnable)) {
		r.note(finding.SymbolInfo, "Shell %s leads to no file, so it gives no session (accounts that name it: %d)", shell, unrunnable[shell])
	}

	appendAccountSection(r, cmp.Or(host.adminHeading, defaultAdminHeading), finding.SymbolWarning, adminUsers)
	appendAccountSection(r, "Regular Users:", finding.SymbolOK, regularUsers)
	appendAccountSection(r, "Suspicious Users:", finding.SymbolWarning, suspiciousUsers)
}

// hostRules are the rules judged of the host and of no one account: those on
// administrative access, and those on what its PAM policy asks of pam_unix.
func hostRules() []registry.FindingKey {
	return append(slices.Clone(privilegeRules), platformRules.nullok, platformRules.weakHash)
}

// concludePrivilege concludes the host's rules nothing tripped. A rule the
// reader could not judge takes the reader's result, which pass must not
// follow: pass outranks a rule that does not apply.
func concludePrivilege(gaps []unjudged, r *report) {
	var undecided []registry.FindingKey
	for _, gap := range gaps {
		r.inconclusiveOn(gap.result, gap.reason, gap.evidence, gap.rules...)
		undecided = append(undecided, gap.rules...)
	}

	for _, key := range hostRules() {
		if !slices.Contains(undecided, key) {
			r.pass(key)
		}
	}
}

// judgeAccount records the rules a single account trips. UID 0 is judged
// before the disabled check because a duplicate root identity is a defect in
// the account database whether or not the record is live; the remaining
// conditions describe how the account can be used, which a disabled account
// cannot be. root's credential is judged from the same parsed entry as every
// other account, which is what passwd -S reports without the subprocess or
// the privilege it demands. emptyAdmitted names the services that admit an
// account with an empty password, and is stated on each such account.
// verdict is what the account's shell gives, and where it leads is stated
// with the shell.
func judgeAccount(user userAccount, verdict shellVerdict, emptyAdmitted string, r *report) {
	led := fact(finding.FactLeadsTo, verdict.leads)
	account := accountEvidence(user)

	if user.uid == rootUID && user.username != "root" {
		r.observed(ruleUIDZero, account)
	}

	if user.hashExposed {
		r.observed(platformRules.hashExposed, account)
	}

	if user.state == accountDisabled {
		return
	}

	if user.username == "root" && user.password == passwordSet {
		r.observed(platformRules.rootUnlocked, account)
	}

	// An empty credential field admits anyone who reaches a login prompt
	// or su for the account. An interactive shell turns that into a
	// session and is reported on top.
	if user.password == passwordEmpty {
		source := fact(finding.FactSource, user.passwordIn)
		r.observed(platformRules.emptyPassword, accountEvidence(user, source, fact(finding.FactServices, emptyAdmitted)))
		if verdict.session() {
			r.observed(platformRules.emptyPasswordShell, accountEvidence(user, led, source))
		}
	}

	if user.isAdmin && !user.isSystem {
		r.observed(ruleAdminAccount, accountEvidence(user, fact(finding.FactGrant, strings.Join(user.grants, grantDivider))))
	}
	if len(user.unprompted) > 0 {
		r.observed(ruleSudoUnprompted, accountEvidence(user, fact(finding.FactGrant, strings.Join(user.unprompted, grantDivider))))
	}

	if user.suGroup != "" && !user.isSystem {
		r.observed(platformRules.suMember, accountEvidence(user, fact(finding.FactGroup, user.suGroup)))
	}

	switch interactive := verdict.session(); {
	case interactive && !user.isSystem:
		r.observed(ruleLoginShell, accountEvidence(user, led))
	case interactive && !slices.Contains(platformRules.shellExempt, user.username):
		r.observed(platformRules.systemShell, accountEvidence(user, led))
	}

	// A shell that refuses a login does not stop a service that asks only
	// for the password, so a usable one is reported beside it.
	usable := user.password == passwordSet || user.password == passwordEmpty
	if usable && verdict.refuses == nologinShell {
		r.observed(platformRules.nologinPassword, account)
	}
}

// accountEvidence is the evidence of one account: its identifier and shell,
// then what else was observed of it.
func accountEvidence(user userAccount, facts ...finding.Fact) finding.Evidence {
	return evidence(finding.KindAccount, user.username, append([]finding.Fact{
		fact(finding.FactUID, account.FormatID(user.uid)),
		fact(finding.FactShell, user.shell),
	}, facts...)...)
}

// appendAccountSection narrates a titled list of accounts, each carrying
// symbol, and nothing at all when entries is empty.
func appendAccountSection(r *report, title, symbol string, entries []string) {
	if len(entries) == 0 {
		return
	}

	r.section(title)
	for _, entry := range entries {
		r.note(symbol, "%s", entry)
	}
}

// isSuspiciousUser reports whether an account's name is one to look at: a
// hidden name, one with a dollar sign, or one that reads as a test or
// temporary account. A system account the platform ships under such a name is
// not.
func isSuspiciousUser(user userAccount) bool {
	if user.isSystem && slices.Contains(platformRules.shippedNames, user.username) {
		return false
	}
	return strings.HasPrefix(user.username, ".") ||
		strings.Contains(user.username, "$") ||
		strings.Contains(user.username, "tmp") ||
		strings.Contains(user.username, "temp") ||
		strings.Contains(user.username, "test")
}
