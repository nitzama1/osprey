package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/nitzama1/osprey/internal/scanner"
)

const toolsLong = `Inspect and install the third-party scanners osprey drives.

osprey links no scanner code and redistributes no scanner binary: it runs pinned
upstream releases as subprocesses and translates their output. Engines that ship
a standalone release are downloaded into ~/.osprey/tools and checked against a
pinned SHA-256; engines distributed only as language packages (Prowler, via
PyPI) are located on PATH and checked by version.`

func newToolsCommand(g *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tools",
		Short: "Inspect and install the pinned scanner engines",
		Long:  toolsLong,
	}
	cmd.AddCommand(newToolsListCommand(), newToolsInstallCommand(g))
	return cmd
}

func newToolsListCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "Show every pinned engine and whether it is available here",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pins, err := scanner.Pins()
			if err != nil {
				return err
			}

			// Listing must never install, so no downloader is wired: the
			// report is of what is already on this machine.
			provider := &scanner.Provider{Tools: &scanner.Manager{}}
			out := cmd.OutOrStdout()
			tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "TOOL\tPINNED\tSOURCE\tSTATE")
			for _, name := range scanner.PinNames() {
				spec := pins[name]
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n",
					name, spec.Version, spec.Source, toolState(cmd.Context(), provider, spec))
			}
			if err := tw.Flush(); err != nil {
				return err
			}
			fmt.Fprintf(out, "\nInstall or verify everything with: osprey tools install\n")
			return nil
		},
	}
}

// toolState describes one tool in a word or two, without changing anything.
func toolState(ctx context.Context, p scanner.Provisioner, spec scanner.ToolSpec) string {
	path, err := p.Provision(ctx, spec)

	var drift *scanner.VersionMismatchError
	if errors.As(err, &drift) {
		state := drift.Got + " installed at " + drift.Path
		if drift.Breaking() {
			return state + " (incompatible major version)"
		}
		return state + " (off pin)"
	}

	var missing *scanner.NotInstalledError
	if errors.As(err, &missing) {
		return "not installed"
	}
	var unavailable *scanner.InstallUnavailableError
	if errors.As(err, &unavailable) {
		return "not downloaded"
	}
	if err != nil {
		return firstLine(err.Error())
	}
	return "ready: " + path
}

func newToolsInstallCommand(g *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "install [tool...]",
		Short: "Download and verify the pinned engines, or check the ones you installed",
		Long: `Provision the pinned scanner engines, defaulting to all of them.

Release-distributed engines are downloaded from upstream GitHub releases and
rejected unless their SHA-256 matches the pin. PyPI-distributed engines are not
downloaded — osprey verifies the copy you installed and prints the install
command when it cannot find one.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			// The console gates the same download (internal/web/settings.go),
			// and an operation that is paid for in one surface cannot be free
			// in the other. It runs before the first byte is fetched, so a
			// refused install downloads nothing. `tools list` stays open:
			// reading what is already on the machine spends nothing.
			if err := gateEntitlement(cmd, g, "installing a scanner engine"); err != nil {
				return err
			}
			pins, err := scanner.Pins()
			if err != nil {
				return err
			}
			names := args
			if len(names) == 0 {
				names = scanner.PinNames()
			}

			provider := &scanner.Provider{
				Tools: &scanner.Manager{Downloader: scanner.HTTPDownloader{}},
			}
			out := cmd.OutOrStdout()
			var failed int
			for _, name := range names {
				spec, ok := pins[name]
				if !ok {
					return fmt.Errorf("no pinned tool named %q (have: %v)", name, scanner.PinNames())
				}

				fmt.Fprintf(out, "%s %s ...\n", name, spec.Version)
				path, err := provider.Provision(cmd.Context(), spec)

				var drift *scanner.VersionMismatchError
				switch {
				case errors.As(err, &drift) && !drift.Breaking():
					fmt.Fprintf(out, "  %s (off pin %s, usable)\n", drift.Path, drift.Want)
				case err != nil:
					failed++
					fmt.Fprintf(cmd.ErrOrStderr(), "  %v\n", err)
				default:
					fmt.Fprintf(out, "  %s\n", path)
				}
			}
			if failed > 0 {
				return fmt.Errorf("%d of %d tools could not be provisioned", failed, len(names))
			}
			return nil
		},
	}
}

// toolPaths turns the --prowler-bin / --trivy-bin overrides into the map
// awsscan hands the provisioner, dropping the empty ones.
func toolPaths(prowler, trivy string) map[string]string {
	paths := make(map[string]string, 2)
	if prowler != "" {
		paths[scanner.ToolNameProwler] = prowler
	}
	if trivy != "" {
		paths[scanner.ToolNameTrivy] = trivy
	}
	if len(paths) == 0 {
		return nil
	}
	return paths
}

// firstLine keeps a multi-line provisioning error to one table cell. The full
// text is printed by `osprey tools install`, which has room for it.
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
