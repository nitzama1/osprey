package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/nitzama1/osprey/internal/engine"
	"github.com/nitzama1/osprey/internal/model"
	"github.com/nitzama1/osprey/internal/report"
	"github.com/nitzama1/osprey/internal/rules"
	"github.com/nitzama1/osprey/internal/scanner"
	"github.com/nitzama1/osprey/internal/store"
)

const importLong = `Correlate scanner output you already have.

Point import at Prowler and Trivy JSON you produced elsewhere - in CI, on a
build box, or by hand - and osprey normalizes it, runs the deterministic
toxic-combination rules over it, and writes a report.

Identity and exposure rules stay dormant on imported findings: can-assume,
grants and exposes edges are facts only a live cloud collection can establish,
and inventing them from finding text would manufacture attack paths that do not
exist. Nothing here touches the network.`

func newImportCommand(g *globalFlags) *cobra.Command {
	var (
		prowlerFiles []string
		trivyFiles   []string
		target       string
		htmlOut      string
		jsonOut      string
		noStore      bool
	)

	cmd := &cobra.Command{
		Use:   "import",
		Short: "Correlate Prowler and Trivy output you already have",
		Long:  importLong,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Correlation is the paid capability here, so it is gated even
			// though nothing in this command touches the network.
			if err := gateEntitlement(cmd, g, "correlating scanner output"); err != nil {
				return err
			}

			if len(prowlerFiles) == 0 && len(trivyFiles) == 0 {
				return errors.New("nothing to import: pass at least one --prowler or --trivy file")
			}

			startedAt := time.Now().UTC()
			var (
				findings []model.Finding
				result   model.Result
			)

			for _, path := range prowlerFiles {
				parsed, err := parseFindingsFile(path, scanner.ParseProwler)
				if err != nil {
					result.AddError("prowler", "parse", fmt.Errorf("%s: %w", path, err), "")
					continue
				}
				findings = append(findings, parsed...)
			}
			for _, path := range trivyFiles {
				parsed, err := parseFindingsFile(path, scanner.ParseTrivy)
				if err != nil {
					result.AddError("trivy", "parse", fmt.Errorf("%s: %w", path, err), "")
					continue
				}
				findings = append(findings, parsed...)
			}

			if len(findings) == 0 && result.Partial {
				return fmt.Errorf("every input failed to parse; first error: %s", result.Errors[0].Err)
			}

			ruleEngine, err := rules.Builtin()
			if err != nil {
				return fmt.Errorf("load built-in rules: %w", err)
			}

			out := engine.Analyze(engine.Input{
				Target:     target,
				Findings:   findings,
				Graph:      engine.GraphFromFindings(findings),
				Partial:    result.Partial,
				Errors:     result.Errors,
				StartedAt:  startedAt,
				FinishedAt: time.Now().UTC(),
			}, ruleEngine)

			if !noStore {
				if err := persistScan(cmd, g, target, out); err != nil {
					return err
				}
			}

			if err := writeReports(out, target, htmlOut, jsonOut); err != nil {
				return err
			}

			printSummary(cmd.OutOrStdout(), out)
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringSliceVar(&prowlerFiles, "prowler", nil, "Prowler OCSF JSON file (repeatable)")
	flags.StringSliceVar(&trivyFiles, "trivy", nil, "Trivy JSON file (repeatable)")
	flags.StringVar(&target, "target", "imported", "label recorded with this scan")
	flags.StringVar(&htmlOut, "html", "", "write a self-contained HTML report to this path")
	flags.StringVar(&jsonOut, "json", "", "write an OCSF-aligned JSON report to this path")
	flags.BoolVar(&noStore, "no-store", false, "analyze without recording the scan in the local database")

	return cmd
}

func parseFindingsFile(path string, parse func(io.Reader) ([]model.Finding, error)) ([]model.Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parse(f)
}

func persistScan(cmd *cobra.Command, g *globalFlags, target string, out engine.Output) error {
	st, err := g.openStore()
	if err != nil {
		return err
	}
	defer st.Close()

	scanID, err := st.SaveScan(cmd.Context(), store.ScanRecord{
		Target:     target,
		StartedAt:  out.Result.StartedAt,
		FinishedAt: out.Result.FinishedAt,
		Partial:    out.Result.Partial,
		Findings:   out.Result.Findings,
		Errors:     out.Result.Errors,
	})
	if err != nil {
		return fmt.Errorf("save scan: %w", err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "recorded scan %d in %s\n", scanID, g.DBPath)
	return nil
}

func writeReports(out engine.Output, target, htmlOut, jsonOut string) error {
	if htmlOut == "" && jsonOut == "" {
		return nil
	}

	rep := engine.ToReport(out, reportMeta(target))

	if jsonOut != "" {
		if err := writeReportFile(jsonOut, rep, report.WriteJSON); err != nil {
			return err
		}
	}
	if htmlOut != "" {
		if err := writeReportFile(htmlOut, rep, report.WriteHTML); err != nil {
			return err
		}
	}
	return nil
}

func writeReportFile(path string, rep report.Report, render func(io.Writer, report.Report) error) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	if err := render(f, rep); err != nil {
		f.Close()
		return fmt.Errorf("render %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	return nil
}
