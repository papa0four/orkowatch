// cmd/commands/cliargs/cliargs_test.go

package cliargs

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

// A word a shell split off a list goes back into it when the list ended in a
// comma or the word holds only names the flag accepts; a path, a word after
// another flag, and anything after -- stay where they are. The command is
// found from the root or given directly.
func TestRejoin(t *testing.T) {
	root := &cobra.Command{Use: "owatch"}
	audit := &cobra.Command{Use: "audit", RunE: func(*cobra.Command, []string) error { return nil }}
	var skip []string
	NameList(audit, &skip, "skip-checks", "", []string{"firewall", "fwall", "ssh", "users"})
	audit.Flags().Bool("ssh", false, "")
	root.AddCommand(audit)

	for _, tt := range []struct{ args, want []string }{
		{[]string{"audit", "--skip-checks", "ssh", "users"}, []string{"audit", "--skip-checks", "ssh,users"}},
		{[]string{"audit", "--skip-checks", "ssh", "USERS", "fwall"}, []string{"audit", "--skip-checks", "ssh,USERS,fwall"}},
		{[]string{"audit", "--skip-checks", "ssh,", "users"}, []string{"audit", "--skip-checks", "ssh,users"}},
		{[]string{"audit", "--skip-checks", "ssh,", "userz"}, []string{"audit", "--skip-checks", "ssh,userz"}},
		{[]string{"audit", "--skip-checks=ssh", "users,firewall"}, []string{"audit", "--skip-checks=ssh,users,firewall"}},
		{[]string{"audit", "--skip-checks", "ssh", "/dir"}, []string{"audit", "--skip-checks", "ssh", "/dir"}},
		{[]string{"audit", "--skip-checks", "ssh", "--ssh", "users"}, []string{"audit", "--skip-checks", "ssh", "--ssh", "users"}},
		{[]string{"audit", "--", "--skip-checks", "ssh", "users"}, []string{"audit", "--", "--skip-checks", "ssh", "users"}},
		{[]string{"audit", "--skip-checks"}, []string{"audit", "--skip-checks"}},
	} {
		if got := Rejoin(root, tt.args); !slices.Equal(got, tt.want) {
			t.Errorf("Rejoin(%q) = %q, want %q", tt.args, got, tt.want)
		}
	}
	if got := Rejoin(audit, []string{"--skip-checks", "ssh", "users"}); !slices.Equal(got, []string{"--skip-checks", "ssh,users"}) {
		t.Errorf("Rejoin on the command itself = %q", got)
	}

	// A name that is also a path here, as a directory audit is to scan can
	// be, stays the path; after a trailing comma it is still the list's.
	t.Chdir(t.TempDir())
	if err := os.Mkdir("users", 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ args, want []string }{
		{[]string{"audit", "--skip-checks", "ssh", "users"}, []string{"audit", "--skip-checks", "ssh", "users"}},
		{[]string{"audit", "--skip-checks", "ssh,", "users"}, []string{"audit", "--skip-checks", "ssh,users"}},
	} {
		if got := Rejoin(root, tt.args); !slices.Equal(got, tt.want) {
			t.Errorf("beside a directory named users, Rejoin(%q) = %q, want %q", tt.args, got, tt.want)
		}
	}
}

// The time a run is given is a duration greater than zero, and any other
// value is refused as the command line is read, with the default kept.
func TestTimeout(t *testing.T) {
	parse := func(args ...string) (time.Duration, error) {
		cmd := &cobra.Command{Use: "audit"}
		var given time.Duration
		Timeout(cmd, &given, 10*time.Minute, "")
		return given, cmd.ParseFlags(args)
	}

	for _, tt := range []struct {
		args []string
		want time.Duration
	}{
		{nil, 10 * time.Minute},
		{[]string{"--timeout", "90s"}, 90 * time.Second},
		{[]string{"--timeout=1ns"}, time.Nanosecond},
	} {
		if got, err := parse(tt.args...); err != nil || got != tt.want {
			t.Errorf("%v: %v, %v, want %v", tt.args, got, err, tt.want)
		}
	}
	for value, want := range map[string]string{
		"0":      "a run needs a time greater than zero",
		"0s":     "a run needs a time greater than zero",
		"-5s":    "a run needs a time greater than zero",
		"soon":   "invalid duration",
		"10":     "missing unit",
		"":       "invalid duration",
		"-1h30m": "a run needs a time greater than zero",
	} {
		got, err := parse("--timeout=" + value)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "--timeout") {
			t.Errorf("--timeout=%s: %v, want a refusal naming the flag and containing %q", value, err, want)
		}
		if got != 10*time.Minute {
			t.Errorf("--timeout=%s: a refused value left %v, want the default kept", value, got)
		}
	}
}

// No argument passes. A stray one is called an argument, whatever flags the
// command takes, and a word for a command that only holds others is called an
// unknown command.
func TestNone(t *testing.T) {
	root := &cobra.Command{Use: "owatch"}
	leaf := &cobra.Command{Use: "audit", RunE: func(*cobra.Command, []string) error { return nil }}
	plain := &cobra.Command{Use: "version", RunE: func(*cobra.Command, []string) error { return nil }}
	parent := &cobra.Command{Use: "data"}
	parent.AddCommand(&cobra.Command{Use: "status"})
	Parent(parent, "owatch data status")
	var skip []string
	NameList(leaf, &skip, "skip-checks", "", []string{"ssh"})
	root.AddCommand(leaf, plain, parent)

	if err := None(leaf, nil); err != nil {
		t.Errorf("no argument gave %v", err)
	}
	for cmd, want := range map[*cobra.Command]string{
		leaf:  `unexpected argument "permissions" to owatch audit`,
		plain: `unexpected argument "permissions" to owatch version`,
	} {
		if err := None(cmd, []string{"permissions"}); err == nil || err.Error() != want {
			t.Errorf("%s gave %v, want %s", cmd.Name(), err, want)
		}
	}
	if err, want := parent.Args(parent, []string{"permissions"}), `unknown command "permissions" for "owatch data"`; err == nil || err.Error() != want {
		t.Errorf("a command of commands gave %v, want %s", err, want)
	}
}
