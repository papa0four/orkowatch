// cmd/commands/notices.go

package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/papa0four/orkowatch/cmd/commands/cliargs"
	"github.com/papa0four/orkowatch/internal/notices"
)

// newNoticesCmd returns the command that prints the third-party notices
// embedded in the binary.
func newNoticesCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "notices",
		Args:  cliargs.None,
		Short: "Print the third-party notices and licenses for what owatch carries and reads",
		Long: `Print the notices and licenses of the third-party data and code owatch carries,
the Go modules it is built with among them, and the terms of the datasets
owatch data refresh fetches, which it does not carry. The same text is embedded
in the binary, so every copy of owatch has it.`,
		Example: `  # Print the notices
  owatch notices`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := fmt.Fprint(cmd.OutOrStdout(), notices.Text()); err != nil {
				return fmt.Errorf("print notices: %w", err)
			}
			return nil
		},
	}
}
