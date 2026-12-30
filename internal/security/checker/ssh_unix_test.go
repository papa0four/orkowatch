//go:build linux || freebsd

// internal/security/checker/ssh_unix_test.go

package checker

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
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
	osCtx := registry.DetectOS(t.Context())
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

// An Include whose directory this account may not search leaves the
// configuration not read to the end: sshd, as root, reads what is there.
func TestIncludeFromADirectoryThatCannotBeSearched(t *testing.T) {
	dir := writeConfig(t, map[string]string{
		"sshd_config": "Include shut/*.conf\nPermitRootLogin no\n",
		"shut/a.conf": "PermitRootLogin yes\n",
	})
	shut := filepath.Join(dir, "shut")
	if err := os.Chmod(shut, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(shut, 0o700) }) //nolint:errcheck,gosec // the directory is removed with the test whether or not this succeeds
	if _, err := os.ReadDir(shut); err == nil {
		t.Skip("this account lists a directory with no permissions, as root does")
	}
	if _, err := parseIn(t, dir); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("error %v, want the directory that could not be searched", err)
	}
}
