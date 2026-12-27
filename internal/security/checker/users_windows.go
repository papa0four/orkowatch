//go:build windows

// internal/security/checker/users_windows.go

package checker

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/papa0four/orkowatch/internal/duration"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// The rules this check concludes.
const (
	ruleAdminActive      registry.FindingKey = "users.administrator_account_active"
	ruleBlankPermitted   registry.FindingKey = "users.no_password_required"
	ruleMicrosoftAccount registry.FindingKey = "users.microsoft_account_no_local_password"
	ruleMinLengthZero    registry.FindingKey = "users.password_min_length_zero"
	ruleLockoutDisabled  registry.FindingKey = "users.lockout_threshold_disabled"
	ruleUACDisabled      registry.FindingKey = "users.uac_disabled"
)

// accountComponents are the registry's names for what holds the local
// accounts and enforces sign-in on every Windows host, which each account
// and policy rule rests on.
var accountComponents = []string{"windows-sam", "windows-lsa", "winlogon"}

// WindowsUserChecker implements UserChecker for Windows systems.
type WindowsUserChecker struct {
	checkIdentity
}

// NewUserChecker returns the user account checker for Windows hosts.
func NewUserChecker(osCtx registry.OSContext) *WindowsUserChecker {
	return &WindowsUserChecker{checkIdentity: checkIdentity{
		domain:   "User Account Security",
		analyzes: "user accounts and security settings",
		osCtx:    osCtx,
	}}
}

// Check implements UserChecker interface for Windows systems. Accounts,
// group membership and policy are read through the Network Management API
// rather than parsed from command output, so nothing here depends on the
// display language or on a tool's formatting.
func (u *WindowsUserChecker) Check(ctx context.Context) finding.AuditResult {
	r := newReport(u.checkIdentity)
	for _, rule := range []registry.FindingKey{ruleAdminActive, ruleBlankPermitted, ruleMicrosoftAccount, ruleMinLengthZero, ruleLockoutDisabled} {
		for _, component := range accountComponents {
			r.restsOnComponent(rule, component)
		}
	}

	accounts, err := localAccounts()
	if err != nil {
		r.inconclusive(finding.ResultError,
			fmt.Sprintf("user accounts could not be read: %v", err), ruleAdminActive, ruleBlankPermitted, ruleMicrosoftAccount)
	} else {
		analyzeAccounts(accounts, r)
	}

	checkPasswordPolicy(r)
	checkUAC(r)

	return r.finish(ctx)
}

// analyzeAccounts judges every enabled account, then concludes the rules no
// account tripped. Administrator membership and the password requirement are
// independent, so each is its own rule. A disabled account cannot be logged
// into and is listed without being judged. The rule on Microsoft accounts
// records a state and is never passed, which would outrank an account seen:
// with none it states that.
func analyzeAccounts(accounts []windowsAccount, r *report) {
	admins, adminErr := administratorSIDs()
	if adminErr != nil {
		r.inconclusive(finding.ResultError,
			fmt.Sprintf("Administrators group membership could not be read: %v", adminErr), ruleAdminActive)
	}

	r.section("Local Accounts:")
	for _, account := range accounts {
		if !account.enabled {
			r.note(finding.SymbolInfo, "%s (Disabled)", account.name)
			continue
		}
		r.note(finding.SymbolInfo, "%s", account.name)
		judgeWindowsAccount(account, admins, r)
	}

	r.pass(ruleAdminActive, ruleBlankPermitted)
	r.inconclusive(finding.ResultNotApplicable, "no enabled account is connected to a Microsoft identity", ruleMicrosoftAccount)
}

// judgeWindowsAccount records the rules one enabled account trips. An account
// whose identity record could not be read is not guessed at: without it the
// account can be tied neither to the Administrators group nor to a Microsoft
// identity, so each rule that needs it reports that it could not be evaluated
// for it.
func judgeWindowsAccount(account windowsAccount, admins map[string]bool, r *report) {
	if account.identityErr != nil {
		r.inconclusive(finding.ResultError,
			fmt.Sprintf("account type of %s could not be determined: %v", account.name, account.identityErr),
			ruleAdminActive, ruleBlankPermitted, ruleMicrosoftAccount)
		return
	}

	subject := evidence(finding.KindAccount, account.name,
		fact(finding.FactSID, account.sid),
		fact(finding.FactPasswordRequired, strconv.FormatBool(account.passwordRequired)),
		fact(finding.FactInternetIdentity, strconv.FormatBool(account.internetIdentity)))

	if admins[account.sid] {
		r.observed(ruleAdminActive, subject)
	}

	// The flag says a blank password is permitted, not that one is set: the
	// stored credential cannot be read. An account Windows records as
	// connected to an Internet identity is validated by that provider, which
	// is why its local record requires no password.
	switch {
	case account.passwordRequired:
	case account.internetIdentity:
		r.observed(ruleMicrosoftAccount, subject)
	default:
		r.observed(ruleBlankPermitted, subject)
	}
}

// checkPasswordPolicy reports the local password and lockout policy and
// concludes the two rules a value of zero decides on its own: no minimum
// length, and no limit on failed logon attempts. The remaining values are
// narrated; judging them needs a baseline, which is tracked separately.
func checkPasswordPolicy(r *report) {
	r.section("Password Policy:")
	passwords, err := passwordPolicy()
	judgePasswordPolicy(r, passwords, err)
	limits, err := lockoutPolicy()
	judgeLockoutPolicy(r, limits, err)
}

// judgePasswordPolicy narrates the password policy and concludes the rule on
// its minimum length, or leaves that rule alone an error where the policy was
// not read.
func judgePasswordPolicy(r *report, policy windowsPasswordPolicy, err error) {
	if err != nil {
		r.inconclusive(finding.ResultError, err.Error(), ruleMinLengthZero)
		return
	}
	r.note(finding.SymbolInfo, "Minimum password length: %d", policy.minLength)
	r.note(finding.SymbolInfo, "Password history length: %d", policy.historyLength)
	r.note(finding.SymbolInfo, "Maximum password age: %s", policyAge(policy.maxAge, "passwords never expire"))
	r.note(finding.SymbolInfo, "Minimum password age: %s", policyAge(policy.minAge, policyNoLimit))

	if policy.minLength == 0 {
		r.observed(ruleMinLengthZero, evidence(finding.KindSetting, "minimum password length", fact(finding.FactValue, "0")))
	} else {
		r.pass(ruleMinLengthZero)
	}
}

// judgeLockoutPolicy does the same of the lockout policy and the rule on its
// threshold.
func judgeLockoutPolicy(r *report, policy windowsLockoutPolicy, err error) {
	if err != nil {
		r.inconclusive(finding.ResultError, err.Error(), ruleLockoutDisabled)
		return
	}
	r.note(finding.SymbolInfo, "Lockout threshold: %d", policy.threshold)
	r.note(finding.SymbolInfo, "Lockout duration: %s", policyAge(policy.duration, "until an administrator unlocks the account"))
	r.note(finding.SymbolInfo, "Lockout observation window: %s", policyAge(policy.window, policyNoLimit))

	if policy.threshold == 0 {
		r.observed(ruleLockoutDisabled, evidence(finding.KindSetting, "lockout threshold", fact(finding.FactValue, "0")))
	} else {
		r.pass(ruleLockoutDisabled)
	}
}

// policyNoLimit is a policy time with no end, where the policy gives that no
// meaning of its own.
const policyNoLimit = "no limit"

// policyAge renders a policy time: endless for one that never ends, which
// says what that means for the setting, and whole days or minutes as the
// policy holds them.
func policyAge(d time.Duration, endless string) string {
	switch {
	case d == noEnd:
		return endless
	case d == 0:
		return "not set"
	case d%duration.Day == 0:
		return render.Count(int(d/duration.Day), "day", "days")
	case d%time.Minute == 0:
		return render.Count(int(d/time.Minute), "minute", "minutes")
	default:
		return d.String()
	}
}

// checkUAC concludes the User Account Control rule. An unreadable setting is
// an error rather than a failure: failing the rule on a failed read would
// assert a weakness the check never observed.
func checkUAC(r *report) {
	value, err := uacPolicy()
	if err != nil {
		r.inconclusive(finding.ResultError,
			fmt.Sprintf("User Account Control state could not be determined: %v", err), ruleUACDisabled)
		return
	}
	judgeUAC(r, value)
}

// judgeUAC concludes the rule on the policy value read: any value but the
// one that enables User Account Control is observed, with the value itself.
func judgeUAC(r *report, value uint64) {
	if value == uacEnabledValue {
		r.pass(ruleUACDisabled)
		return
	}
	r.observed(ruleUACDisabled, evidence(finding.KindSetting, uacPolicyValue,
		fact(finding.FactValue, strconv.FormatUint(value, 10))))
}
