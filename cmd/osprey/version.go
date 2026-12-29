package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/nitzama1/osprey/internal/buildinfo"
)

func newVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the osprey version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "osprey %s\n", buildinfo.Version)
			if rev := buildinfo.Revision(); rev != "" {
				fmt.Fprintf(out, "commit  %s\n", rev)
			}
			if buildinfo.Date != "" {
				fmt.Fprintf(out, "built   %s\n", buildinfo.Date)
			}
			// `osprey version` is the first thing support asks for, so it has
			// to distinguish the three states, not two: no key compiled in
			// (a development build), a key that does not decode to 32 bytes
			// (a release whose pipeline mangled the secret), and a usable one.
			// While this only checked for the empty string, a mangled key made
			// version report a healthy signed build while every paying
			// customer's token was rejected as "unsigned development build".
			if _, err := embeddedPublicKey(); err != nil {
				fmt.Fprintf(out, "license %s\n", err)
			}
			return nil
		},
	}
}
