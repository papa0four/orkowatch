//go:build linux || darwin || freebsd || openbsd || netbsd

// cmd/commands/platform_unix.go

package cmd

import (
	"os"

	"github.com/spf13/cobra"

	"github.com/papa0four/orkowatch/cmd/commands/cliargs"
	"github.com/papa0four/orkowatch/internal/security/checker"
)

// platformCommands are the commands only Unix-like systems have.
func platformCommands() []*cobra.Command {
	return []*cobra.Command{newScanApartCmd()}
}

// newScanApartCmd returns the command the permissions scan runs owatch as to
// walk the filesystems a program serves. It is hidden: what it prints is read
// by the owatch that started it and by nothing else.
func newScanApartCmd() *cobra.Command {
	return &cobra.Command{
		Use:    checker.ApartCommand + " <scan root>",
		Short:  "Walks the served filesystems of a permissions scan for the owatch that started it",
		Hidden: true,
		Args:   cliargs.One("the scan root"),
		RunE: func(cmd *cobra.Command, args []string) error {
			return checker.WalkApart(cmd.Context(), args[0], os.Stdout)
		},
	}
}
