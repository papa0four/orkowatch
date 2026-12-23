// cmd/commands/root.go

package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/papa0four/orkowatch/cmd/commands/cliargs"
	"github.com/papa0four/orkowatch/cmd/commands/security"
	"github.com/papa0four/orkowatch/internal/render"
)

// newRootCmd returns the base command with every command under it attached,
// the one place they are: a command not listed here is unreachable from the
// binary. owatch data attaches its own subcommands.
func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "owatch",
		Version:       Version,
		Short:         "orkowatch is a lightweight scanner for host OS vulnerabilities",
		Long:          `orkowatch helps engineers and architects scan for vulnerabilities in OS, software, and security protocols`,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := cmd.Help(); err != nil {
				return fmt.Errorf("displaying help: %w", err)
			}
			return errors.New("owatch requires a subcommand (e.g., all, osinfo, software, listeners, audit)")
		},
	}

	root.AddCommand(
		newAllCmd(),
		newBrowseCmd(),
		newDataCmd(),
		newListenersCmd(),
		newNoticesCmd(),
		newOsinfoCmd(),
		newSoftwareCmd(),
		newVersionCmd(),
		security.NewCmd(),
	)
	root.Flags().BoolP("version", "V", false, "version for owatch")

	return root
}

// Execute runs the root command and exits with a non-zero status on error.
// SilenceErrors is set on the root command, so this is the single error-reporting
// point for the binary; errors go to stderr, never stdout, so they cannot
// interleave with report output or escape 2> redirection. The command line is
// read with each name a shell split off a list put back into it.
func Execute() {
	root := newRootCmd()
	root.SetArgs(cliargs.Rejoin(root, os.Args[1:]))
	if err := root.Execute(); err != nil {
		reportError(os.Stderr, err)
		os.Exit(1)
	}
}

// reportError writes a command's error to w. An error may hold what the
// host, a file, or a server said, a command's complaint among them, so it is
// written as render.HostLines gives it and cannot act on the terminal.
func reportError(w io.Writer, err error) {
	_, _ = fmt.Fprintln(w, render.HostLines(err.Error())) //nolint:errcheck // the error is the last thing written; nothing is left to report a failed write to
}
