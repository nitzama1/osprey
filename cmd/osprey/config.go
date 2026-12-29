package main

import (
	"context"
	"fmt"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/nitzama1/osprey/internal/awsscan"
	"github.com/nitzama1/osprey/internal/settings"
)

const configLong = `Show the configuration stored in the local database.

Settings are edited in the console (osprey serve → Settings). They are defaults,
never overrides: an explicit flag always wins, so a command line still says
exactly what it is going to do.

    flag  >  stored setting  >  built-in default`

func newConfigCommand(g *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Show the stored configuration defaults",
		Long:  configLong,
	}
	cmd.AddCommand(newConfigShowCommand(g))
	return cmd
}

func newConfigShowCommand(g *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Print every stored setting and where it came from",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := g.openStore()
			if err != nil {
				return err
			}
			defer st.Close()

			stored, err := settings.Load(cmd.Context(), st)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "SETTING\tVALUE")
			for _, row := range configRows(stored) {
				value := row.value
				if value == "" {
					value = "(default: " + row.fallback + ")"
				}
				fmt.Fprintf(tw, "%s\t%s\n", row.name, value)
			}
			if err := tw.Flush(); err != nil {
				return err
			}
			fmt.Fprintf(out, "\nstored in %s · edit them in the console: osprey serve\n", g.DBPath)
			return nil
		},
	}
}

type configRow struct {
	name     string
	value    string
	fallback string
}

// configRows flattens the settings for display. Secrets are reported as set or
// not: printing a webhook URL to a terminal puts a bearer credential into shell
// history and CI logs.
func configRows(s settings.Settings) []configRow {
	secret := func(v string) string {
		if v == "" {
			return ""
		}
		return "set"
	}
	yesNo := func(v bool) string {
		if v {
			return "true"
		}
		return ""
	}

	return []configRow{
		{"scan.profile", s.Scan.Profile, "SDK credential chain"},
		{"scan.region", s.Scan.Region, "profile or AWS_REGION"},
		{"scan.with_prowler", yesNo(s.Scan.WithProwler), "false"},
		{"scan.with_trivy", yesNo(s.Scan.WithTrivy), "false"},
		{"scan.terraform_dirs", fmt.Sprint(s.Scan.TerraformDirs), "none"},
		{"scan.max_images", nonZero(s.Scan.MaxImages), fmt.Sprint(awsscan.DefaultMaxImages)},
		{"scan.engine_timeout", s.Scan.EngineTimeout.String(), "30m prowler, 10m per trivy target"},
		{"tools.prowler_path", s.Tools.ProwlerPath, "PATH"},
		{"tools.trivy_path", s.Tools.TrivyPath, "~/.osprey/tools"},
		{"worker.interval", s.Worker.Interval.String(), settings.DefaultWorkerInterval.String()},
		{"worker.poll_interval", s.Worker.PollInterval.String(), settings.DefaultWorkerPollInterval.String()},
		{"worker.cloudtrail", yesNo(!s.Worker.CloudTrailDisabled), "enabled"},
		{"worker.slack_webhook", secret(s.Worker.SlackWebhook), "unset"},
		{"worker.teams_webhook", secret(s.Worker.TeamsWebhook), "unset"},
		{"console.port", nonZero(s.Console.Port), fmt.Sprint(settings.DefaultConsolePort)},
		{"license.token", secret(s.License.Token), "$OSPREY_LICENSE"},
	}
}

func nonZero(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprint(n)
}

// storedSettings reads the configuration a command is about to use as
// defaults. A database that cannot be opened or parsed is not fatal: the
// command still has its flags and its built-in defaults, and refusing to scan
// because a settings row was unreadable would be worse than scanning
// unconfigured.
func storedSettings(ctx context.Context, g *globalFlags) settings.Settings {
	st, err := g.openStore()
	if err != nil {
		return settings.Default()
	}
	defer st.Close()

	stored, err := settings.Load(ctx, st)
	if err != nil {
		return settings.Default()
	}
	return stored
}

// applyScanSettings fills scan options the user did not set explicitly from the
// stored configuration.
//
// Precedence is checked per flag with Changed rather than by testing for a zero
// value: `--with-prowler=false` and "no --with-prowler" are different
// instructions, and only the flag set knows which one happened. Getting this
// wrong would make a stored default impossible to turn off for a single run.
func applyScanSettings(flags *pflag.FlagSet, opts *awsscan.Options, s settings.Settings, prowlerBin, trivyBin *string) {
	if !flags.Changed("profile") && s.Scan.Profile != "" {
		opts.Profile = s.Scan.Profile
	}
	if !flags.Changed("region") && s.Scan.Region != "" {
		opts.Region = s.Scan.Region
	}
	if !flags.Changed("with-prowler") {
		opts.RunProwler = s.Scan.WithProwler
	}
	if !flags.Changed("with-trivy") {
		opts.RunTrivy = s.Scan.WithTrivy
	}
	if !flags.Changed("terraform") && len(s.Scan.TerraformDirs) > 0 {
		opts.TerraformDirs = s.Scan.TerraformDirs
	}
	if !flags.Changed("max-images") && s.Scan.MaxImages != 0 {
		opts.MaxImages = s.Scan.MaxImages
	}
	if !flags.Changed("engine-timeout") && s.Scan.EngineTimeout != 0 {
		opts.EngineTimeout = s.Scan.EngineTimeout.Duration()
	}
	if prowlerBin != nil && !flags.Changed("prowler-bin") && s.Tools.ProwlerPath != "" {
		*prowlerBin = s.Tools.ProwlerPath
	}
	if trivyBin != nil && !flags.Changed("trivy-bin") && s.Tools.TrivyPath != "" {
		*trivyBin = s.Tools.TrivyPath
	}
}
