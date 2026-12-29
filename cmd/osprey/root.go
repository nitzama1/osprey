package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/nitzama1/osprey/internal/store"
)

const rootLong = `osprey scans your cloud for the handful of findings that are
actually exploitable together, and runs entirely on this machine.

Cloud metadata never leaves your laptop. The only network calls osprey makes are
to your cloud provider, your chosen LLM endpoint, GitHub when you ask for a pull
request, and the upstream endpoints an external scanner engine needs when you
opt into one. There is no telemetry.`

// globalFlags are the options every subcommand shares.
type globalFlags struct {
	DBPath string
}

func newRootCommand() *cobra.Command {
	g := &globalFlags{}

	cmd := &cobra.Command{
		Use:           "osprey",
		Short:         "Privacy-first cloud security scanning that runs on your machine",
		Long:          rootLong,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	cmd.PersistentFlags().StringVar(&g.DBPath, "db", defaultDBPath(),
		"path to the local osprey database")
	cmd.AddCommand(
		newScanCommand(g),
		newServeCommand(g),
		newAppCommand(g),
		newOnboardCommand(),
		newImportCommand(g),
		newWorkerCommand(g),
		newReportCommand(g),
		newRulesCommand(),
		newConfigCommand(g),
		newAICommand(g),
		newToolsCommand(g),
		newLicenseCommand(g),
		newVersionCommand(),
	)
	return cmd
}

// defaultDBPath resolves ~/.osprey/osprey.db, falling back to the working
// directory when the home directory cannot be determined (locked-down CI
// containers), so the tool still runs instead of refusing to start.
func defaultDBPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".osprey", "osprey.db")
	}
	return filepath.Join(home, ".osprey", "osprey.db")
}

func (g *globalFlags) openStore() (*store.Store, error) {
	st, err := store.Open(g.DBPath)
	if err != nil {
		return nil, fmt.Errorf("open database %s: %w", g.DBPath, err)
	}
	return st, nil
}
