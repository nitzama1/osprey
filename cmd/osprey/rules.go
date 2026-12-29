package main

import (
	"fmt"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/nitzama1/osprey/internal/rules"
)

func newRulesCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "Inspect the built-in toxic-combination rules",
	}
	cmd.AddCommand(newRulesListCommand())
	return cmd
}

func newRulesListCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the built-in toxic-combination rules",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			engine, err := rules.Builtin()
			if err != nil {
				return fmt.Errorf("load built-in rules: %w", err)
			}

			all := engine.Rules()
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "SEVERITY\tID\tTITLE")
			for i := range all {
				fmt.Fprintf(tw, "%s\t%s\t%s\n", all[i].Severity.Severity(), all[i].ID, all[i].Title)
			}
			if err := tw.Flush(); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "\n%d rules\n", len(all))
			return nil
		},
	}
}
