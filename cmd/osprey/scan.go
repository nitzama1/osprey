package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/nitzama1/osprey/internal/awsscan"
	"github.com/nitzama1/osprey/internal/engine"
	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/store"
)

const scanAWSLong = `Scan an AWS account.

Every call osprey makes is a read-only configuration-plane API request. It never
reads block storage, never creates a snapshot, and never touches your data
plane. Credentials come from the AWS SDK default chain or the profile you name,
and are never stored.

Findings and the identity graph stay on this machine, in the local database.

--with-prowler and --with-trivy additionally run the pinned Prowler and Trivy
releases as subprocesses. They are installed under ~/.osprey/tools on first use
and verified against a pinned SHA-256, except Prowler, which upstream publishes
only to PyPI: osprey locates the copy you installed and checks its version.
Trivy scans the ECR images the collectors discovered, plus any Terraform
directory passed with --terraform.`

func newScanCommand(g *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Scan a cloud account",
	}
	cmd.AddCommand(newScanAWSCommand(g))
	return cmd
}

func newScanAWSCommand(g *globalFlags) *cobra.Command {
	var (
		opts       awsscan.Options
		htmlOut    string
		jsonOut    string
		noStore    bool
		prowlerBin string
		trivyBin   string
	)

	cmd := &cobra.Command{
		Use:   "aws",
		Short: "Collect and correlate an AWS account",
		Long:  scanAWSLong,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// A scan is the capability people pay for, so it needs a licence
			// or trial time. Reading scans already recorded is not gated —
			// `osprey report` and the console stay open even after the trial
			// lapses, because locking someone out of data they already
			// collected would be ransom, not a paywall. Do not "fix" that
			// inconsistency; it is the deliberate line.
			//
			// The gate runs before anything else: a blocked run must make no
			// AWS call and launch no scanner.
			if err := gateEntitlement(cmd, g, "scanning an account"); err != nil {
				return err
			}

			// Stored settings fill in whatever was not asked for explicitly.
			// The flag wins wherever it was given, so the command line still
			// says exactly what this run will do.
			applyScanSettings(cmd.Flags(), &opts, storedSettings(cmd.Context(), g),
				&prowlerBin, &trivyBin)
			opts.ToolPaths = toolPaths(prowlerBin, trivyBin)
			out := cmd.OutOrStdout()

			outcome, err := awsscan.Run(cmd.Context(), opts, func(stage, detail string) {
				switch stage {
				case "collect", "graph", "identity", "tools", "scan":
					fmt.Fprintf(out, "  %-9s %s\n", stage, detail)
				}
			})
			if err != nil {
				return err
			}

			if !noStore {
				if err := persistAWSScan(cmd, g, outcome); err != nil {
					return err
				}
			}
			if err := writeReports(outcome.Analysis, outcome.AccountID, htmlOut, jsonOut); err != nil {
				return err
			}

			printSummary(out, outcome.Analysis)
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&opts.Profile, "profile", "", "AWS named profile (defaults to the SDK credential chain)")
	flags.StringVar(&opts.Region, "region", "", "AWS region (defaults to the profile or environment region)")
	flags.StringSliceVar(&opts.ProwlerFiles, "prowler", nil, "merge Prowler OCSF JSON from this file (repeatable)")
	flags.StringSliceVar(&opts.TrivyFiles, "trivy", nil, "merge Trivy JSON from this file (repeatable)")
	flags.StringVar(&htmlOut, "html", "", "write a self-contained HTML report to this path")
	flags.StringVar(&jsonOut, "json", "", "write an OCSF-aligned JSON report to this path")
	flags.BoolVar(&opts.RunProwler, "with-prowler", false,
		"run the pinned Prowler CSPM scan against the account")
	flags.DurationVar(&opts.EngineTimeout, "engine-timeout", 0,
		"deadline for each external engine invocation (0 uses 30m for Prowler, 10m per Trivy target)")
	flags.BoolVar(&opts.RunTrivy, "with-trivy", false,
		"scan the ECR images discovered in the account with the pinned Trivy")
	flags.StringSliceVar(&opts.TerraformDirs, "terraform", nil,
		"scan a local Terraform directory with the pinned Trivy (repeatable)")
	flags.IntVar(&opts.MaxImages, "max-images", 0,
		"cap how many images Trivy scans (0 uses the default, negative removes the cap)")
	flags.StringVar(&prowlerBin, "prowler-bin", "",
		"path to a Prowler executable that is not on PATH")
	flags.StringVar(&trivyBin, "trivy-bin", "",
		"path to a Trivy executable, bypassing the pinned download")
	flags.BoolVar(&noStore, "no-store", false, "analyze without recording the scan in the local database")

	return cmd
}

func persistAWSScan(cmd *cobra.Command, g *globalFlags, outcome awsscan.Outcome) error {
	st, err := g.openStore()
	if err != nil {
		return err
	}
	defer st.Close()

	scanID, err := saveScanAndGraph(cmd, st, outcome.AccountID, outcome.Graph, outcome.Analysis)
	if err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "recorded scan %d in %s\n", scanID, g.DBPath)
	return nil
}

func saveScanAndGraph(cmd *cobra.Command, st *store.Store, target string, collected *graph.Graph, analysis engine.Output) (int64, error) {
	ctx := cmd.Context()
	scanID, err := st.SaveScan(ctx, store.ScanRecord{
		Target:     target,
		StartedAt:  analysis.Result.StartedAt,
		FinishedAt: analysis.Result.FinishedAt,
		Partial:    analysis.Result.Partial,
		Findings:   analysis.Result.Findings,
		Errors:     analysis.Result.Errors,
	})
	if err != nil {
		return 0, fmt.Errorf("save scan: %w", err)
	}
	// The graph is stored alongside the findings so `osprey report` and the web
	// UI can re-run correlation offline without touching AWS again.
	if err := st.SaveGraph(ctx, scanID, collected); err != nil {
		return 0, fmt.Errorf("save graph: %w", err)
	}
	return scanID, nil
}
