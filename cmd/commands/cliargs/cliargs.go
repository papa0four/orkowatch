// cmd/commands/cliargs/cliargs.go

// Package cliargs holds how the owatch commands read their command line: the
// flags that take a list of names, putting back a name a shell split off such
// a list, the time a run is given, the arguments a command takes, and what a
// command line that is refused, or that names no command, is answered with. It
// stands apart from cmd/commands and cmd/commands/security so both can use it,
// since the first imports the second.
package cliargs

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// namesKey is the annotation under which a list flag records the names it
// accepts.
const namesKey = "owatch-names"

// NameList defines on cmd a flag that takes a comma-separated list of names
// into p, and records the names it accepts, so Rejoin can tell a name a shell
// split off the list from an argument.
func NameList(cmd *cobra.Command, p *[]string, name, usage string, names []string) {
	cmd.Flags().StringSliceVar(p, name, []string{}, usage)
	if err := cmd.Flags().SetAnnotation(name, namesKey, names); err != nil {
		panic("cliargs: " + err.Error())
	}
}

// timeout is the value of a --timeout flag: a duration greater than zero.
type timeout time.Duration

// Timeout defines on cmd the --timeout flag, how long a run is given before
// it is canceled, into p. The flag refuses a duration that is not greater
// than zero as the command line is read: a run under a deadline that has
// passed would start and report every part of itself as interrupted.
func Timeout(cmd *cobra.Command, p *time.Duration, value time.Duration, usage string) {
	*p = value
	cmd.Flags().Var((*timeout)(p), "timeout", usage)
}

func (t *timeout) String() string { return time.Duration(*t).String() }

func (t *timeout) Type() string { return "duration" }

func (t *timeout) Set(value string) error {
	d, err := time.ParseDuration(value)
	if err != nil {
		return err
	}
	if d <= 0 {
		return errors.New("a run needs a time greater than zero")
	}
	*t = timeout(d)
	return nil
}

// Rejoin returns args with each word a shell split off a list flag's value
// put back into that list. A word joins the list it directly follows when the
// list ends in a comma, as "ssh, users" written without quotes leaves it, or
// when every name in it is one the flag accepts and it is not a path that
// exists, as a shell that splits a list on its commas leaves "ssh,users". Any
// other word stays an argument. The command the words are for is found from
// cmd and args as cobra finds it.
func Rejoin(cmd *cobra.Command, args []string) []string {
	target, _, err := cmd.Find(args)
	if err != nil {
		target = cmd
	}
	out := make([]string, 0, len(args))
	var names []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if last := len(out) - 1; names != nil && continues(out[last], arg, names) {
			if !strings.HasSuffix(out[last], ",") {
				out[last] += ","
			}
			out[last] += arg
			continue
		}
		names = nil
		out = append(out, arg)
		if arg == "--" {
			return append(out, args[i+1:]...)
		}
		flag, _, inline := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
		if !strings.HasPrefix(arg, "--") {
			continue
		}
		f := target.Flags().Lookup(flag)
		if f == nil || f.Annotations[namesKey] == nil {
			continue
		}
		if !inline {
			if i+1 == len(args) {
				continue
			}
			i++
			out = append(out, args[i])
		}
		names = f.Annotations[namesKey]
	}
	return out
}

// continues reports whether word goes on the list whose value ends last: the
// value ends in a comma, or every name in word is one of names and word is
// not a path that exists. A path a command takes, such as the one audit scans
// after --fperms, can share a name with a check; read as the path, it is what
// the command read before names were rejoined.
func continues(last, word string, names []string) bool {
	if strings.HasPrefix(word, "-") {
		return false
	}
	if strings.HasSuffix(last, ",") {
		return true
	}
	if _, err := os.Lstat(word); err == nil {
		return false
	}
	found := false
	for _, part := range strings.Split(word, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part == "" {
			continue
		}
		if !slices.Contains(names, part) {
			return false
		}
		found = true
	}
	return found
}

// None refuses any argument to cmd. It calls the word an argument, where cobra
// would call it an unknown command. A name a shell split off a list never
// arrives here, since Rejoin puts it back first.
func None(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	return fmt.Errorf("unexpected argument %q to %s", args[0], cmd.CommandPath())
}

// One takes the one argument a command needs, which what names.
func One(what string) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return fmt.Errorf("%s needs %s", cmd.CommandPath(), what)
		}
		return None(cmd, args[1:])
	}
}

// near is how many letters a word may differ by from a command it is taken
// for.
const near = 2

// Parent makes cmd a command that only holds others. Run with none, it prints
// its help and start, the command line to begin with. A word that names no
// command is refused with the names near it.
func Parent(cmd *cobra.Command, start string) {
	cmd.SuggestionsMinimumDistance = near
	cmd.Args = func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return nil
		}
		refusal := fmt.Sprintf("unknown command %q for %q", args[0], cmd.CommandPath())
		if names := cmd.SuggestionsFor(args[0]); len(names) > 0 {
			refusal += "\nDid you mean: " + strings.Join(names, ", ") + "?"
		}
		return errors.New(refusal)
	}
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		if err := cmd.Help(); err != nil {
			return fmt.Errorf("displaying help: %w", err)
		}
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "\nStart with: %s\n", start); err != nil {
			return fmt.Errorf("displaying help: %w", err)
		}
		return nil
	}
}

// PointToHelp has cmd, and every command under it, end the refusal of a flag
// or an argument with the help to run.
func PointToHelp(cmd *cobra.Command) {
	cmd.SetFlagErrorFunc(seeHelp)
	pointArgs(cmd)
}

func pointArgs(cmd *cobra.Command) {
	if check := cmd.Args; check != nil {
		cmd.Args = func(cmd *cobra.Command, args []string) error {
			if err := check(cmd, args); err != nil {
				return seeHelp(cmd, err)
			}
			return nil
		}
	}
	for _, sub := range cmd.Commands() {
		pointArgs(sub)
	}
}

// seeHelp is err with the help of cmd to run.
func seeHelp(cmd *cobra.Command, err error) error {
	return fmt.Errorf("%w\nFor help, run: %s --help", err, cmd.CommandPath())
}
