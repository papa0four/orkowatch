//go:build linux || freebsd

// internal/security/checker/users_privilege_test.go

package checker

import (
	"context"
	"slices"
	"testing"

	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// Each rule a program enforces rests on what installs that program on this
// host, naming the file its path leads to, whatever the rule concluded, and on nothing where the host does not
// have it; no other rule of the users check states a program.
func TestPrivilegeRulesRestOnTheirProgram(t *testing.T) {
	result := NewUserChecker(registry.DetectOS(t.Context())).Check(context.Background())
	enforcedBy := make(map[string]string)
	for program, rules := range privilegePrograms {
		for _, rule := range rules {
			enforcedBy[string(rule)] = program
		}
	}
	if len(enforcedBy) == 0 {
		t.Fatal("no rule names a program")
	}
	judged := 0
	for _, condition := range result.Conditions {
		program, enforced := enforcedBy[condition.Key]
		if !enforced {
			continue
		}
		judged++
		path, err := hostcmd.Find(program)
		if err != nil {
			if condition.RestsOn != nil {
				t.Errorf("with no %s, %s rests on %+v", program, condition.Key, condition.RestsOn)
			}
			continue
		}
		if len(condition.RestsOn) == 0 {
			t.Errorf("%s (%s) rests on nothing, want what installs %s", condition.Key, condition.Result, path)
		}
		file := fileOf(t, path)
		if slices.ContainsFunc(condition.RestsOn, func(on finding.RestsOn) bool {
			owned := on.Kind == finding.RestPackage && on.Name != "" && on.File == file
			unowned := on.Kind == finding.RestProgram && on.Name == path
			return !owned && !unowned
		}) {
			t.Errorf("%s rests on %+v, want only what installs %s", condition.Key, condition.RestsOn, path)
		}
	}
	if judged == 0 {
		t.Errorf("none of %v was concluded: %+v", enforcedBy, result.Conditions)
	}
}

// A rule on administrative access the reader could not judge is recorded by
// the report's own path, which refuses one that does not say why.
func TestConcludePrivilegeRefusesAGapWithNoReason(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("a gap with no reason was recorded")
		}
	}()
	concludePrivilege([]unjudged{{rules: []registry.FindingKey{ruleAdminAccount}, result: finding.ResultError}}, newReport(checkIdentity{osCtx: registry.DetectOS(t.Context())}))
}
