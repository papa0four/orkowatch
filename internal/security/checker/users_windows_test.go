//go:build windows

// internal/security/checker/users_windows_test.go

package checker

import (
	"context"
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
	for _, rule := range []registry.FindingKey{ruleAdminActive, ruleBlankPermitted, ruleMinLengthZero, ruleLockoutDisabled, ruleUACDisabled} {
		if !concluded[rule] {
			t.Errorf("%s was not concluded: %+v", rule, result.Conditions)
		}
	}
}
