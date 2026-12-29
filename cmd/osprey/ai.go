package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/nitzama1/osprey/internal/ai"
	"github.com/nitzama1/osprey/internal/autopilot"
	"github.com/nitzama1/osprey/internal/settings"
	"github.com/nitzama1/osprey/internal/store"
)

const aiLong = `Inspect the AI accounts and review a scan with one.

An AI account reads a pseudonymized digest of a scan — no ARNs, no account ids,
no addresses — and answers with a ranked verdict. It cannot start a scan of its
own choosing, cannot reach your cloud, and cannot change anything: the pipeline
is fixed Go and the model's only output is JSON matching a schema.

Accounts are configured in the console (osprey serve → Settings), because they
carry API keys and a terminal is a poor place to paste one.`

func newAICommand(g *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ai",
		Short: "Inspect AI accounts and review a scan with one",
		Long:  aiLong,
	}
	cmd.AddCommand(newAIAccountsCommand(g), newAIReviewCommand(g))
	return cmd
}

func newAIAccountsCommand(g *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "accounts",
		Short: "List the configured AI accounts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := g.openStore()
			if err != nil {
				return err
			}
			defer st.Close()

			cfg, err := settings.Load(cmd.Context(), st)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if len(cfg.AI.Accounts) == 0 {
				fmt.Fprintln(out, "No AI accounts configured.")
				fmt.Fprintln(out, "Add one in the console: osprey serve → Settings → AI accounts.")
				return nil
			}

			tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tNAME\tPROVIDER\tMODEL\tTIER\tSTATE\tINFERENCE")
			for _, account := range cfg.AI.Accounts {
				state := "enabled"
				if !account.Enabled {
					state = "disabled"
				}
				// Where inference happens is the fact that decides whether any
				// prompt leaves the machine, so it gets a column.
				where := "remote"
				if account.Local() {
					where = "local"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					account.ID, account.Name, account.Provider, account.Model,
					account.Tier, state, where)
			}
			if err := tw.Flush(); err != nil {
				return err
			}

			auto := cfg.AI.Autopilot
			if !auto.Enabled {
				fmt.Fprintln(out, "\nAutopilot is off.")
				return nil
			}
			name := auto.AccountID
			if account, ok := cfg.AutopilotAccount(); ok {
				name = account.Name
			}
			fmt.Fprintf(out, "\nAutopilot runs as %s every %s (scan first: %v, alerts: %v).\n",
				name, auto.Interval, auto.ScanFirst, auto.Alert)
			return nil
		},
	}
}

func newAIReviewCommand(g *globalFlags) *cobra.Command {
	var (
		scanID    int64
		accountID string
	)

	cmd := &cobra.Command{
		Use:   "review",
		Short: "Review a recorded scan with a configured AI account",
		Long: `Review a scan and record the verdict.

Defaults to the most recent scan and to the account autopilot is configured to
use. The verdict is stored alongside the scan and shown in the console; nothing
is sent anywhere except to that account's own endpoint.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := g.openStore()
			if err != nil {
				return err
			}
			defer st.Close()

			// Anything that calls a model is gated; reading a verdict already
			// recorded is not.
			if err := requireEntitlement(cmd, st, "AI review"); err != nil {
				return err
			}

			ctx := cmd.Context()
			cfg, err := settings.Load(ctx, st)
			if err != nil {
				return err
			}
			account, err := pickAccount(cfg, accountID)
			if err != nil {
				return err
			}

			record, err := reviewTarget(ctx, st, scanID)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			runner := &autopilot.Runner{
				Store:    st,
				Settings: func(context.Context) (settings.Settings, error) { return cfg, nil },
				Log:      func(format string, args ...any) { fmt.Fprintf(out, format+"\n", args...) },
			}

			result, err := runner.Review(ctx, account, record)
			// A provider failure is still a recorded review, so the verdict —
			// including its notes about what could not be reviewed — is printed
			// either way.
			printVerdict(out, result)
			return err
		},
	}

	cmd.Flags().Int64Var(&scanID, "scan", 0, "scan to review; defaults to the most recent")
	cmd.Flags().StringVar(&accountID, "account", "", "AI account id; defaults to the autopilot account")
	return cmd
}

// reviewTarget resolves the scan an AI review will read.
func reviewTarget(ctx context.Context, st *store.Store, scanID int64) (store.ScanRecord, error) {
	if scanID > 0 {
		record, ok, err := st.ScanRecordByID(ctx, scanID)
		if err != nil {
			return store.ScanRecord{}, err
		}
		if !ok {
			return store.ScanRecord{}, fmt.Errorf("scan %d does not exist", scanID)
		}
		return record, nil
	}

	record, ok, err := st.LatestScan(ctx)
	if err != nil {
		return store.ScanRecord{}, err
	}
	if !ok {
		return store.ScanRecord{}, errors.New("no scan to review: run 'osprey scan aws' first")
	}
	return record, nil
}

// printVerdict renders a review for a terminal, worst first.
func printVerdict(w io.Writer, result autopilot.Result) {
	if result.Verdict.Summary != "" {
		fmt.Fprintf(w, "\n%s\n", result.Verdict.Summary)
	}
	for _, risk := range result.Verdict.Risks {
		fmt.Fprintf(w, "\n  [%s] %s (%s confidence, unit %s)\n", risk.Severity, risk.Title,
			risk.Confidence, risk.Unit)
		if risk.Why != "" {
			fmt.Fprintf(w, "      %s\n", risk.Why)
		}
		if risk.NextStep != "" {
			fmt.Fprintf(w, "      next: %s\n", risk.NextStep)
		}
	}
	for _, h := range result.Verdict.Hypotheses {
		fmt.Fprintf(w, "\n  [hypothesis, %s confidence] %s\n      %s\n", h.Confidence, h.Title, h.Why)
	}
	for _, note := range result.Verdict.Notes {
		fmt.Fprintf(w, "\n  note: %s\n", note)
	}
	fmt.Fprintf(w, "\n%d unit(s), %d+%d tokens\n",
		result.UnitCount, result.Usage.InputTokens, result.Usage.OutputTokens)
}

// pickAccount resolves which account does the reviewing, preferring an explicit
// choice and falling back to the one autopilot uses.
func pickAccount(cfg settings.Settings, id string) (ai.Account, error) {
	if id != "" {
		account, ok := cfg.Account(id)
		if !ok {
			return ai.Account{}, fmt.Errorf("no AI account with id %q (see 'osprey ai accounts')", id)
		}
		return account, nil
	}
	if account, ok := cfg.AutopilotAccount(); ok {
		return account, nil
	}
	if len(cfg.AI.Accounts) == 1 {
		return cfg.AI.Accounts[0], nil
	}
	return ai.Account{}, fmt.Errorf(
		"no AI account selected: pass --account, or choose one for autopilot in the console")
}
