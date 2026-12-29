package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/nitzama1/osprey/internal/buildinfo"
	"github.com/nitzama1/osprey/internal/engine"
	"github.com/nitzama1/osprey/internal/report"
	"github.com/nitzama1/osprey/internal/rules"
	"github.com/nitzama1/osprey/internal/store"
)

// reportMeta is the provenance a rendered report carries, shared by every
// command that writes one. The version is the build's rather than the scan's:
// the rules that decided each verdict are compiled into this binary, so a
// customer keeping the file — or handing it to an auditor — has to be able to
// say which one produced it. Unset, the HTML header rendered "Tool version —"
// and the JSON export shipped an empty string under a schema consumers are
// told to pin on.
func reportMeta(target string) report.Report {
	return report.Report{
		Tool:    "osprey",
		Version: buildinfo.Version,
		Target:  target,
	}
}

func newReportCommand(g *globalFlags) *cobra.Command {
	var (
		format  string
		outPath string
		scanID  int64
	)

	cmd := &cobra.Command{
		Use:   "report",
		Short: "Re-render a recorded scan without re-scanning",
		Long: `Re-render a scan already held in the local database.

Re-running the analysis from stored facts is cheap and offline, so changing
report format or reviewing an older scan never costs another cloud API call.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if format != "html" && format != "json" {
				return fmt.Errorf("unsupported format %q: want html or json", format)
			}

			st, err := g.openStore()
			if err != nil {
				return err
			}
			defer st.Close()

			ctx := cmd.Context()
			rec, err := loadScan(ctx, st, scanID)
			if err != nil {
				return err
			}

			storedGraph, err := st.LoadGraph(ctx, rec.ID)
			if err != nil {
				return fmt.Errorf("load graph for scan %d: %w", rec.ID, err)
			}

			ruleEngine, err := rules.Builtin()
			if err != nil {
				return fmt.Errorf("load built-in rules: %w", err)
			}

			out := engine.Analyze(engine.Input{
				Target:     rec.Target,
				Findings:   rec.Findings,
				Graph:      storedGraph,
				Partial:    rec.Partial,
				Errors:     rec.Errors,
				StartedAt:  rec.StartedAt,
				FinishedAt: rec.FinishedAt,
			}, ruleEngine)

			rep := engine.ToReport(out, reportMeta(rec.Target))

			render := report.WriteHTML
			if format == "json" {
				render = report.WriteJSON
			}

			if outPath == "" {
				return render(cmd.OutOrStdout(), rep)
			}
			return writeReportFile(outPath, rep, render)
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&format, "format", "html", "report format: html or json")
	flags.StringVar(&outPath, "out", "", "write to this path instead of stdout")
	flags.Int64Var(&scanID, "scan", 0, "scan ID to render; defaults to the most recent scan")

	return cmd
}

func loadScan(ctx context.Context, st *store.Store, scanID int64) (store.ScanRecord, error) {
	if scanID > 0 {
		rec, ok, err := st.ScanRecordByID(ctx, scanID)
		if err != nil {
			return store.ScanRecord{}, fmt.Errorf("load scan %d: %w", scanID, err)
		}
		if !ok {
			return store.ScanRecord{}, fmt.Errorf("scan %d does not exist", scanID)
		}
		return rec, nil
	}

	rec, ok, err := st.LatestScan(ctx)
	if err != nil {
		return store.ScanRecord{}, fmt.Errorf("load latest scan: %w", err)
	}
	if !ok {
		return store.ScanRecord{}, errors.New("no scans recorded yet: run 'osprey import' first")
	}
	return rec, nil
}
