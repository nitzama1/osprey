package main

import (
	"context"
	"fmt"
	"os"
	"time"

	awscloudtrail "github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/spf13/cobra"

	"github.com/nitzama1/osprey/internal/alert"
	"github.com/nitzama1/osprey/internal/autopilot"
	"github.com/nitzama1/osprey/internal/awsscan"
	"github.com/nitzama1/osprey/internal/collect/cloudtrail"
	"github.com/nitzama1/osprey/internal/settings"
	"github.com/nitzama1/osprey/internal/worker"
)

const workerLong = `Run osprey unattended: rescan on a schedule, alert on drift.

Two independent loops. The rescan repeats the same pass as 'osprey scan aws',
diffs it against the previous recorded scan, and posts only what appeared or was
fixed — an unchanged account is silent. The CloudTrail poll watches a fixed list
of fifteen high-risk management events and posts one alert per event.

The worker is read-only and alert-only. It has no writable AWS or Kubernetes
verb, no admission control and no runtime sensor: its entire output is a chat
message and a row in the local database.

The first pass on an empty database records a baseline and alerts on nothing;
every finding in an account is new the first time it is seen.

    osprey worker --slack-webhook "$SLACK_URL" --with-prowler
    osprey worker --once                      # one rescan, for a CronJob

Webhook URLs are secrets. Prefer OSPREY_SLACK_WEBHOOK / OSPREY_TEAMS_WEBHOOK in
the environment over a flag, which is visible in the process list.`

func newWorkerCommand(g *globalFlags) *cobra.Command {
	var (
		opts           awsscan.Options
		cfg            worker.Config
		once           bool
		slackURL       string
		teamsURL       string
		noCloudTrail   bool
		trailLookback  time.Duration
		prowlerBin     string
		trivyBin       string
		kubeconfigPath string
	)

	cmd := &cobra.Command{
		Use:   "worker",
		Short: "Rescan on a schedule and alert on new or resolved findings",
		Long:  workerLong,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Same precedence as every other command: an explicit flag wins,
			// otherwise the configuration the user saved in the console.
			flags := cmd.Flags()
			stored := storedSettings(cmd.Context(), g)
			applyScanSettings(flags, &opts, stored, &prowlerBin, &trivyBin)
			if !flags.Changed("interval") && stored.Worker.Interval != 0 {
				cfg.Interval = stored.Worker.Interval.Duration()
			}
			if !flags.Changed("cloudtrail-interval") && stored.Worker.PollInterval != 0 {
				cfg.PollInterval = stored.Worker.PollInterval.Duration()
			}
			if !flags.Changed("no-cloudtrail") && stored.Worker.CloudTrailDisabled {
				noCloudTrail = true
			}
			if !flags.Changed("slack-webhook") {
				slackURL = firstNonEmpty(slackURL, stored.Worker.SlackWebhook)
			}
			if !flags.Changed("teams-webhook") {
				teamsURL = firstNonEmpty(teamsURL, stored.Worker.TeamsWebhook)
			}

			opts.ToolPaths = toolPaths(prowlerBin, trivyBin)
			opts.Kubeconfig = kubeconfigPath
			cfg.Scan = opts

			notify := webhooks(slackURL, teamsURL)
			if notify.Empty() {
				fmt.Fprintln(cmd.ErrOrStderr(),
					"no webhook configured: the worker will record scans and alert nobody")
			}

			st, err := g.openStore()
			if err != nil {
				return err
			}
			defer st.Close()

			// The worker scans and can drive autopilot reviews, so it needs a
			// licence or trial time. The gate is here, before the CloudTrail
			// client is built, so a blocked worker makes no AWS call.
			if err := requireEntitlement(cmd, st, "the scheduled worker"); err != nil {
				return err
			}

			out := cmd.ErrOrStderr()
			w := &worker.Worker{
				Config: cfg,
				Store:  st,
				Notify: notify,
				Log: func(format string, args ...any) {
					fmt.Fprintf(out, time.Now().UTC().Format(time.RFC3339)+" "+format+"\n", args...)
				},
			}

			ctx := cmd.Context()
			// Autopilot only runs when it has been configured and switched on:
			// a worker deployment that started reviewing because a binary was
			// upgraded would be spending the user's money uninvited.
			if stored.AI.Autopilot.Enabled {
				w.Autopilot = &autopilot.Runner{
					Store:    st,
					Settings: func(context.Context) (settings.Settings, error) { return storedSettings(cmd.Context(), g), nil },
					Notify:   notify,
					Log:      w.Log,
				}
				// EffectiveInterval applies the default and the floor. Reading
				// the stored duration raw let a hand-edited row schedule a
				// one-minute loop against a metered API, with the monthly
				// token budget as the only thing between that and the whole
				// month's spend in an afternoon.
				w.AutopilotInterval = stored.AI.Autopilot.EffectiveInterval()
			}
			if !noCloudTrail {
				aws, err := awsscan.LoadConfig(ctx, opts.Profile, opts.Region)
				if err != nil {
					return err
				}
				w.Trail = &cloudtrail.Poller{
					API:      awscloudtrail.NewFromConfig(aws),
					Lookback: trailLookback,
				}
			}

			// --once is the CronJob shape from docs/01-mvp-scope.md §2: one
			// rescan, then exit with its status. The poll loop belongs to the
			// long-running Deployment, so it is skipped here.
			if once {
				return w.Rescan(ctx)
			}
			return w.Start(ctx)
		},
	}

	flags := cmd.Flags()
	flags.BoolVar(&once, "once", false, "run a single rescan and exit (for a CronJob)")
	flags.BoolVar(&cfg.RescanDisabled, "no-rescan", false,
		"run only the CloudTrail loop (the Deployment half of the Helm chart)")
	flags.DurationVar(&cfg.Interval, "interval", worker.DefaultInterval, "rescan cadence")
	flags.DurationVar(&cfg.PollInterval, "cloudtrail-interval", worker.DefaultPollInterval,
		"CloudTrail poll cadence")
	flags.DurationVar(&trailLookback, "cloudtrail-lookback", cloudtrail.DefaultLookback,
		"how far back the first CloudTrail poll reaches")
	flags.BoolVar(&noCloudTrail, "no-cloudtrail", false, "disable the CloudTrail poll loop")
	flags.StringVar(&slackURL, "slack-webhook", "", "Slack incoming webhook URL")
	flags.StringVar(&teamsURL, "teams-webhook", "", "Teams incoming webhook URL")

	flags.StringVar(&opts.Profile, "profile", "", "AWS named profile (defaults to the SDK credential chain)")
	flags.StringVar(&opts.Region, "region", "", "AWS region (defaults to the profile or environment region)")
	flags.BoolVar(&opts.RunProwler, "with-prowler", false, "run the pinned Prowler CSPM scan each pass")
	flags.BoolVar(&opts.RunTrivy, "with-trivy", false, "scan discovered ECR images each pass")
	flags.BoolVar(&opts.Kubernetes, "with-k8s", false,
		"scan the cluster this process can reach with `trivy k8s`")
	flags.StringVar(&kubeconfigPath, "kubeconfig", "", "kubeconfig for the cluster scan")
	flags.StringSliceVar(&opts.TerraformDirs, "terraform", nil,
		"scan a local Terraform directory each pass (repeatable)")
	flags.IntVar(&opts.MaxImages, "max-images", 0,
		"cap how many images Trivy scans (0 uses the default, negative removes the cap)")
	flags.DurationVar(&opts.EngineTimeout, "engine-timeout", 0,
		"deadline for each external engine invocation")
	flags.StringVar(&prowlerBin, "prowler-bin", "", "path to a Prowler executable that is not on PATH")
	flags.StringVar(&trivyBin, "trivy-bin", "", "path to a Trivy executable, bypassing the pinned download")

	return cmd
}

// webhooks builds the notifier list, preferring the environment over flags: a
// URL passed as a flag is readable in the process list of every container in
// the pod, and these URLs are bearer credentials.
func webhooks(slackFlag, teamsFlag string) alert.Multi {
	var notifiers alert.Multi
	if url := firstNonEmpty(os.Getenv("OSPREY_SLACK_WEBHOOK"), slackFlag); url != "" {
		notifiers = append(notifiers, alert.Slack{URL: url})
	}
	if url := firstNonEmpty(os.Getenv("OSPREY_TEAMS_WEBHOOK"), teamsFlag); url != "" {
		notifiers = append(notifiers, alert.Teams{URL: url})
	}
	return notifiers
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
