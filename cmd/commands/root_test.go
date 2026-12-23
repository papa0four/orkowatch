// cmd/commands/root_test.go

package cmd

import (
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// takesArguments are the commands with no subcommands that take an argument.
// Every other one refuses a stray argument as an argument, by the rule the
// commands share, so a word a shell split from a list is not reported as an
// unknown command.
var takesArguments = map[string]bool{
	"owatch browse":      true,
	"owatch data import": true,
	"owatch data remove": true,
}

func TestEveryCommandRefusesAStrayArgument(t *testing.T) {
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			walk(sub)
		}
		path := c.CommandPath()
		if c.HasSubCommands() || takesArguments[path] || c.Name() == "help" || c.Name() == "completion" {
			return
		}
		if c.Args == nil {
			t.Errorf("%s states no rule for its arguments", path)
			return
		}
		want := `unexpected argument "stray" to ` + path
		if err := c.Args(c, []string{"stray"}); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%s refused a stray argument with %v, want %s", path, err, want)
		}
	}
	root := newRootCmd()
	root.InitDefaultHelpCmd()
	walk(root)
}

// A command's error is written so it cannot act on the terminal: a line of
// it holding what a command complained of, an escape in it, is written
// quoted, and its other lines as they are, one that opens with a quoted name
// among them.
func TestErrorsCannotActOnTheTerminal(t *testing.T) {
	var said strings.Builder
	reportError(&said, errors.New("software: dpkg-query: exit status 2: \x1b[2Jcleared\n\"north wall\" of the shelf: not found"))
	if want := `"software: dpkg-query: exit status 2: \x1b[2Jcleared"` + "\n" + `"north wall" of the shelf: not found` + "\n"; said.String() != want {
		t.Errorf("the error is written as %q, want %q", said.String(), want)
	}
}

// full is a writer that takes nothing, as a full disk does.
type full struct{}

func (full) Write([]byte) (int, error) { return 0, errFull }

var errFull = errors.New("no space left on device")

// A command that prints something other than a report fails when it cannot
// print it, so no command succeeds with its output lost.
func TestCommandsFailWhenTheirOutputIsLost(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"--version"}, {"notices"}} {
		root := newRootCmd()
		root.SetOut(full{})
		root.SetArgs(args)
		if err := root.Execute(); !errors.Is(err, errFull) {
			t.Errorf("owatch %s with its output lost: %v", args[0], err)
		}
	}
}

// answered is what owatch prints for args, and the error it ends with.
func answered(args ...string) (string, error) {
	var out strings.Builder
	root := newRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), err
}

// A command line owatch cannot run is answered with what is wrong, the
// commands near a mistyped one, and the help to run.
func TestARefusedCommandLineSaysWhatToRun(t *testing.T) {
	for line, want := range map[string]string{
		"adit":          "unknown command \"adit\" for \"owatch\"\nDid you mean: audit?\nFor help, run: owatch --help\n",
		"scan":          "unknown command \"scan\" for \"owatch\"\nDid you mean: all?\nFor help, run: owatch --help\n",
		"nonsense":      "unknown command \"nonsense\" for \"owatch\"\nFor help, run: owatch --help\n",
		"--json":        "unknown flag: --json\nFor help, run: owatch --help\n",
		"all --json":    "unknown flag: --json\nFor help, run: owatch all --help\n",
		"data refrsh":   "unknown command \"refrsh\" for \"owatch data\"\nDid you mean: refresh?\nFor help, run: owatch data --help\n",
		"data import":   "owatch data import needs a directory\nFor help, run: owatch data import --help\n",
		"data remove":   "owatch data remove needs the name of a dataset\nFor help, run: owatch data remove --help\n",
		"version stray": "unexpected argument \"stray\" to owatch version\nFor help, run: owatch version --help\n",
	} {
		_, err := answered(strings.Fields(line)...)
		if err == nil {
			t.Errorf("owatch %s is run", line)
			continue
		}
		var said strings.Builder
		if reportError(&said, err); said.String() != want {
			t.Errorf("owatch %s says %q, want %q", line, said.String(), want)
		}
	}
}

// A command that only holds others prints its help, and last the command to
// start with, and does not fail.
func TestACommandOfCommandsSaysWhereToStart(t *testing.T) {
	for args, start := range map[string]string{"": "owatch all", "data": "owatch data refresh"} {
		said, err := answered(strings.Fields(args)...)
		if err != nil || !strings.Contains(said, "Available Commands:") || !strings.HasSuffix(said, "\nStart with: "+start+"\n") {
			t.Errorf("owatch %s ends with %v and says %q", args, err, said)
		}
	}
}

// The help of every command states its usage, examples, and flags before its
// details, and holds the whole of each.
func TestHelpGivesUsageBeforeDetails(t *testing.T) {
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			walk(sub)
		}
		said, err := answered(append(strings.Fields(c.CommandPath())[1:], "--help")...)
		if err != nil {
			t.Errorf("%s --help: %v", c.CommandPath(), err)
			return
		}
		at := 0
		for _, part := range []string{c.Short, "Usage:", c.Example, "Flags:", strings.TrimSpace(c.Long)} {
			i := strings.Index(said[at:], part)
			if i < 0 {
				t.Errorf("%s --help lacks this, or has it too soon: %.80q", c.CommandPath(), part)
				return
			}
			at += i + len(part)
		}
	}
	walk(newRootCmd())
}
