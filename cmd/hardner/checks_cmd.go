package main

import (
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/hardner/hardner/internal/check"
	_ "github.com/hardner/hardner/internal/checks/allchecks"
)

func newChecksCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "checks",
		Short: "List every registered check",
		RunE: func(cmd *cobra.Command, args []string) error {
			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tCATEGORY\tTITLE")
			for _, c := range check.All() {
				m := c.Meta()
				fmt.Fprintf(tw, "%s\t%s\t%s\n", m.ID, m.Category, m.Title)
			}
			return tw.Flush()
		},
	}
}
