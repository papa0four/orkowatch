// cmd/commands/root.go

package cmd

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/papa0four/orkowatch/cmd/commands/cliargs"
	"github.com/papa0four/orkowatch/cmd/commands/security"
	"github.com/papa0four/orkowatch/internal/render"
	"github.com/papa0four/orkowatch/internal/worker"
)

// helpLayout gives a command's usage, examples, and flags before its details,
// which can run to a page.
const helpLayout = `{{.Short}}

{{.UsageString}}{{with .Long}}
Details:
{{. | trimTrailingWhitespaces}}
{{end}}`

// newRootCmd returns the base command with every command under it attached,
// the one place they are: a command not listed here is unreachable from the
// binary. owatch data attaches its own subcommands.
func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "owatch",
		Version:       Version,
		Short:         "Audits the security of the machine it runs on, and matches its software against public vulnerability data",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	cliargs.Parent(root, "owatch all")
	root.SetHelpTemplate(helpLayout)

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
	cliargs.PointToHelp(root)

	return root
}

// Execute runs owatch with the arguments it was given and exits with its
// status. Where a mounted filesystem could keep this process from exiting,
// another does the work.
func Execute() {
	os.Exit(worker.Run(os.Args[1:], runRoot))
}

// runRoot runs the root command and returns the status to exit with, which is not
// zero on an error. SilenceErrors is set on the root command, so this is the
// single error-reporting point for the binary; errors go to stderr, never
// stdout, so they cannot interleave with report output or escape 2>
// redirection. The command line is read with each name a shell split off a
// list put back into it.
func runRoot(args []string) int {
	root := newRootCmd()
	root.SetArgs(cliargs.Rejoin(root, args))
	if err := root.Execute(); err != nil {
		reportError(os.Stderr, err)
		return 1
	}
	return 0
}

// reportError writes a command's error to w. An error may hold what the
// host, a file, or a server said, a command's complaint among them, so it is
// written as render.HostLines gives it and cannot act on the terminal.
func reportError(w io.Writer, err error) {
	_, _ = fmt.Fprintln(w, render.HostLines(err.Error())) //nolint:errcheck // the error is the last thing written; nothing is left to report a failed write to
}
