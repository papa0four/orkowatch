// cmd/commands/version.go

package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/papa0four/orkowatch/cmd/commands/cliargs"
)

/*
Version is the current application version.
It defaults to the active development stage and is overridden
at build time via -ldflags "-X github.com/papa0four/orkowatch/cmd/commands.Version=..."
*/
var Version = "dev"

// newVersionCmd returns the command that prints the application version
// matching the --version output
func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Args:  cliargs.None,
		Short: "Print the orkowatch version",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "owatch version %s\n", Version); err != nil {
				return fmt.Errorf("print the version: %w", err)
			}
			return nil
		},
	}
}
