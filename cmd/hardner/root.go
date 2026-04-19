package main

import (
	"github.com/spf13/cobra"
)

func newRootCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:           "hardner",
		Short:         "Read-only Linux security assessment & hardening audit tool",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version,
	}
	cmd.AddCommand(newScanCmd())
	cmd.AddCommand(newChecksCmd())
	return cmd
}
