//go:build windows

// internal/security/checker/users_windows_test.go

package checker

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// Every account and policy rule this host concludes rests on the Security
// Account Manager, the Local Security Authority, and Winlogon, whatever it
// concludes, and the User Account Control rule rests on nothing.
func TestWindowsAccountRulesRestOnWhatEnforcesThem(t *testing.T) {
	result := NewUserChecker(registry.OSContext{Platform: registry.PlatformWindows}).Check(context.Background())
	want := []finding.RestsOn{
		{Kind: finding.RestComponent, Name: "windows-sam", Title: "The Windows Security Account Manager"},
		{Kind: finding.RestComponent, Name: "windows-lsa", Title: "The Windows Local Security Authority"},
		{Kind: finding.RestComponent, Name: "winlogon", Title: "Winlogon"},
	}
	concluded := make(map[registry.FindingKey]bool)
	for _, condition := range result.Conditions {
		key := registry.FindingKey(condition.Key)
		concluded[key] = true
		if key == ruleUACDisabled {
			if condition.RestsOn != nil {
				t.Errorf("%s rests on %+v, want nothing", condition.Key, condition.RestsOn)
			}
			continue
		}
		if !slices.Equal(condition.RestsOn, want) {
			t.Errorf("%s (%s) rests on %+v, want %+v", condition.Key, condition.Result, condition.RestsOn, want)
		}
	}
	for _, rule := range []registry.FindingKey{ruleAdminActive, ruleBlankPermitted, ruleMicrosoftAccount, ruleMinLengthZero, ruleLockoutDisabled, ruleUACDisabled} {
		if !concluded[rule] {
			t.Errorf("%s was not concluded: %+v", rule, result.Conditions)
		}
	}
}

// The User Account Control finding states the policy value the registry
// held, whichever value but the enabling one that was.
func TestUACEvidenceStatesTheValueRead(t *testing.T) {
	for value, want := range map[uint64]string{0: "0", 2: "2"} {
		r := newReport(checkIdentity{osCtx: registry.OSContext{Platform: registry.PlatformWindows}})
		judgeUAC(r, value)
		conditions := r.finish(context.Background()).Conditions
		if len(conditions) != 1 || conditions[0].Result != finding.ResultFail || len(conditions[0].Evidence) != 1 {
			t.Fatalf("value %d concluded %+v, want one failed condition with one subject", value, conditions)
		}
		facts := conditions[0].Evidence[0].Facts
		if len(facts) != 1 || facts[0].Name != finding.FactValue || facts[0].Value != want {
			t.Errorf("value %d recorded %+v, want %s %q", value, facts, finding.FactValue, want)
		}
	}

	r := newReport(checkIdentity{osCtx: registry.OSContext{Platform: registry.PlatformWindows}})
	judgeUAC(r, uacEnabledValue)
	if conditions := r.finish(context.Background()).Conditions; len(conditions) != 1 || conditions[0].Result != finding.ResultPass {
		t.Errorf("the enabling value concluded %+v, want one passed condition", conditions)
	}
}

// Each half of the policy concludes its own rule: one that was not read is an
// error, and the other is judged by what was read.
func TestPolicyHalvesAreJudgedApart(t *testing.T) {
	errUnread := errors.New("read lockout policy: access is denied")
	results := func(r *report) map[registry.FindingKey]finding.Result {
		got := map[registry.FindingKey]finding.Result{}
		for _, c := range r.finish(context.Background()).Conditions {
			got[registry.FindingKey(c.Key)] = c.Result
		}
		return got
	}

	r := newReport(checkIdentity{osCtx: registry.OSContext{Platform: registry.PlatformWindows}})
	judgePasswordPolicy(r, windowsPasswordPolicy{}, nil)
	judgeLockoutPolicy(r, windowsLockoutPolicy{}, errUnread)
	if got := results(r); got[ruleMinLengthZero] != finding.ResultFail || got[ruleLockoutDisabled] != finding.ResultError {
		t.Errorf("no minimum length with the lockout policy not read: %v", got)
	}

	r = newReport(checkIdentity{osCtx: registry.OSContext{Platform: registry.PlatformWindows}})
	judgePasswordPolicy(r, windowsPasswordPolicy{}, errUnread)
	judgeLockoutPolicy(r, windowsLockoutPolicy{}, nil)
	if got := results(r); got[ruleMinLengthZero] != finding.ResultError || got[ruleLockoutDisabled] != finding.ResultFail {
		t.Errorf("no lockout threshold with the password policy not read: %v", got)
	}
}

// The rule on Microsoft accounts is concluded whatever the accounts are: on
// the account seen, with none seen as not applying and saying so, and as an
// error beside the others for an account whose identity could not be read.
func TestMicrosoftAccountRuleIsAlwaysConcluded(t *testing.T) {
	local := windowsAccount{name: "local", sid: "S-1-5-21-1-2-3-1001", enabled: true, passwordRequired: true}
	linked := windowsAccount{name: "linked", sid: "S-1-5-21-1-2-3-1002", enabled: true, internetIdentity: true}
	unread := windowsAccount{name: "unread", enabled: true, identityErr: errors.New("no record")}

	for _, tc := range []struct {
		name     string
		accounts []windowsAccount
		result   finding.Result
		subjects int
	}{
		{"none", nil, finding.ResultNotApplicable, 0},
		{"none linked", []windowsAccount{local}, finding.ResultNotApplicable, 0},
		{"one linked", []windowsAccount{local, linked}, finding.ResultNotApplicable, 1},
		{"identity not read", []windowsAccount{linked, unread}, finding.ResultError, 0},
	} {
		r := newReport(checkIdentity{osCtx: registry.OSContext{Platform: registry.PlatformWindows}})
		analyzeAccounts(tc.accounts, r)
		i, concluded := r.index[ruleMicrosoftAccount]
		if !concluded {
			t.Errorf("%s: the rule was not concluded: %+v", tc.name, r.result.Conditions)
			continue
		}
		got := r.result.Conditions[i]
		if got.Result != tc.result || got.Reason == "" || len(got.Evidence) != tc.subjects || (got.Finding != nil) != (tc.subjects > 0) {
			t.Errorf("%s: concluded %+v, want %s with a reason on %d subjects", tc.name, got, tc.result, tc.subjects)
		}
	}
}

// A time with no end is told from one the policy does not set, as the policy
// calls report each on Windows 10: a lockout that never ends is not a lockout
// with no duration.
func TestPolicyTimeWithNoEnd(t *testing.T) {
	const tenMinutes, sixWeeks, day = 600, 3628800, 86400
	cases := []struct {
		seconds uint32
		want    string
	}{
		{policyForever, "until an administrator unlocks the account"},
		{0, "not set"},
		{tenMinutes, "10 minutes"},
		{sixWeeks, "42 days"},
		{day, "1 day"},
		{day + 1, "24h0m1s"},
	}
	for _, tc := range cases {
		if got := policyAge(policyDuration(tc.seconds), "until an administrator unlocks the account"); got != tc.want {
			t.Errorf("%#x seconds reads %q, want %q", tc.seconds, got, tc.want)
		}
	}
}
