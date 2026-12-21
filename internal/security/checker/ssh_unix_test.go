//go:build linux || freebsd

// internal/security/checker/ssh_unix_test.go

package checker

import (
	"context"
	"testing"

	"github.com/papa0four/orkowatch/internal/hostcmd"
	"github.com/papa0four/orkowatch/internal/security/finding"
	"github.com/papa0four/orkowatch/internal/security/registry"
)

// On a host with sshd, every rule of the SSH check rests on the package that
// installs it, naming the file its path leads to, or on the program where
// none does, whatever the rule concluded; on a host without it the rules
// rest on nothing.
func TestSSHRulesRestOnTheServer(t *testing.T) {
	osCtx := registry.DetectOS()
	result := NewSSHChecker(osCtx, func(context.Context) Listeners { return Listeners{} }).Check(context.Background())
	if len(result.Conditions) == 0 {
		t.Fatal("no conditions")
	}
	program, err := hostcmd.Find("sshd")
	for _, condition := range result.Conditions {
		if err != nil {
			if condition.RestsOn != nil {
				t.Errorf("with no sshd, %s rests on %+v", condition.Key, condition.RestsOn)
			}
			continue
		}
		if len(condition.RestsOn) == 0 {
			t.Errorf("%s (%s) rests on nothing, want what installs %s", condition.Key, condition.Result, program)
		}
		for _, on := range condition.RestsOn {
			owned := on.Kind == finding.RestPackage && on.Name != "" && on.Manager != "" && on.File == fileOf(t, program)
			unowned := on.Kind == finding.RestProgram && on.Name == program
			if !owned && !unowned {
				t.Errorf("%s rests on %+v, want a package that installs %s or that program", condition.Key, on, program)
			}
		}
	}
	if err != nil {
		t.Skipf("this host has no sshd: %v", err)
	}
}
