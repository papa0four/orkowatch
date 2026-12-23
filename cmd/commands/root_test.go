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
