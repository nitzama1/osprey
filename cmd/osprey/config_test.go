package main

import (
	"testing"
	"time"

	"github.com/spf13/pflag"

	"github.com/nitzama1/osprey/internal/awsscan"
	"github.com/nitzama1/osprey/internal/settings"
)

// scanFlags mirrors the flag set `osprey scan aws` registers, which is what
// applyScanSettings consults to tell "the user asked for this" from "the user
// said nothing".
func scanFlags() *pflag.FlagSet {
	f := pflag.NewFlagSet("scan", pflag.ContinueOnError)
	f.String("profile", "", "")
	f.String("region", "", "")
	f.Bool("with-prowler", false, "")
	f.Bool("with-trivy", false, "")
	f.StringSlice("terraform", nil, "")
	f.Int("max-images", 0, "")
	f.Duration("engine-timeout", 0, "")
	f.String("prowler-bin", "", "")
	f.String("trivy-bin", "", "")
	return f
}

func configured() settings.Settings {
	s := settings.Default()
	s.Scan.Profile = "audit"
	s.Scan.Region = "eu-west-1"
	s.Scan.WithProwler = true
	s.Scan.WithTrivy = true
	s.Scan.TerraformDirs = []string{"/infra/prod"}
	s.Scan.MaxImages = 10
	s.Scan.EngineTimeout = settings.Duration(90 * time.Second)
	s.Tools.ProwlerPath = "/opt/prowler"
	s.Tools.TrivyPath = "/opt/trivy"
	return s
}

// With no flags at all, the stored configuration is what runs. This is the
// whole point of the settings page: it has to change what a bare
// `osprey scan aws` does.
func TestStoredSettingsFillEveryUnsetFlag(t *testing.T) {
	t.Parallel()

	flags := scanFlags()
	if err := flags.Parse(nil); err != nil {
		t.Fatal(err)
	}

	var (
		opts                 awsscan.Options
		prowlerBin, trivyBin string
	)
	applyScanSettings(flags, &opts, configured(), &prowlerBin, &trivyBin)

	if opts.Profile != "audit" || opts.Region != "eu-west-1" {
		t.Errorf("profile/region = %q/%q", opts.Profile, opts.Region)
	}
	if !opts.RunProwler || !opts.RunTrivy {
		t.Errorf("engines = prowler:%v trivy:%v, want both on", opts.RunProwler, opts.RunTrivy)
	}
	if len(opts.TerraformDirs) != 1 || opts.TerraformDirs[0] != "/infra/prod" {
		t.Errorf("terraform dirs = %v", opts.TerraformDirs)
	}
	if opts.MaxImages != 10 || opts.EngineTimeout != 90*time.Second {
		t.Errorf("caps = %d images, %s", opts.MaxImages, opts.EngineTimeout)
	}
	if prowlerBin != "/opt/prowler" || trivyBin != "/opt/trivy" {
		t.Errorf("tool paths = %q, %q", prowlerBin, trivyBin)
	}
}

// A flag always wins. Anything else would make the command line lie about what
// the run is going to do.
func TestExplicitFlagsBeatStoredSettings(t *testing.T) {
	t.Parallel()

	flags := scanFlags()
	if err := flags.Parse([]string{
		"--profile", "other",
		"--region", "us-east-1",
		"--max-images", "3",
		"--terraform", "/tmp/stack",
	}); err != nil {
		t.Fatal(err)
	}

	opts := awsscan.Options{
		Profile:       "other",
		Region:        "us-east-1",
		MaxImages:     3,
		TerraformDirs: []string{"/tmp/stack"},
	}
	applyScanSettings(flags, &opts, configured(), nil, nil)

	if opts.Profile != "other" || opts.Region != "us-east-1" || opts.MaxImages != 3 {
		t.Errorf("stored settings overrode explicit flags: %+v", opts)
	}
	if len(opts.TerraformDirs) != 1 || opts.TerraformDirs[0] != "/tmp/stack" {
		t.Errorf("terraform dirs = %v, want only the one passed", opts.TerraformDirs)
	}
}

// The case a zero-value check would get wrong: `--with-prowler=false` is an
// instruction, not an absence, and it must survive a stored `true`.
func TestExplicitFalseTurnsAStoredEngineOff(t *testing.T) {
	t.Parallel()

	flags := scanFlags()
	if err := flags.Parse([]string{"--with-prowler=false"}); err != nil {
		t.Fatal(err)
	}

	opts := awsscan.Options{}
	applyScanSettings(flags, &opts, configured(), nil, nil)

	if opts.RunProwler {
		t.Error("--with-prowler=false was overridden by the stored setting")
	}
	// The setting the user did not contradict still applies.
	if !opts.RunTrivy {
		t.Error("an unrelated stored engine was dropped")
	}
}

func TestEmptySettingsChangeNothing(t *testing.T) {
	t.Parallel()

	flags := scanFlags()
	if err := flags.Parse(nil); err != nil {
		t.Fatal(err)
	}

	opts := awsscan.Options{}
	applyScanSettings(flags, &opts, settings.Default(), nil, nil)

	if opts.Profile != "" || opts.Region != "" || opts.RunProwler || opts.RunTrivy ||
		opts.MaxImages != 0 || opts.EngineTimeout != 0 || len(opts.TerraformDirs) != 0 {
		t.Errorf("unconfigured settings altered the options: %+v", opts)
	}
}

// Secrets must not reach a terminal: shell history and CI logs keep them.
func TestConfigRowsHideSecrets(t *testing.T) {
	t.Parallel()

	s := configured()
	s.Worker.SlackWebhook = "https://hooks.example.test/T000/B000/xoxb-secret"
	s.License.Token = "eyJsaWNlbnNlZSI6InNlY3JldCJ9"

	for _, row := range configRows(s) {
		if row.value == "" {
			continue
		}
		for _, secret := range []string{"xoxb-secret", "eyJsaWNlbnNlZSI"} {
			if row.value == secret || len(row.value) > 20 {
				t.Errorf("row %s prints %q, which is too much of a secret", row.name, row.value)
			}
		}
	}

	var slack string
	for _, row := range configRows(s) {
		if row.name == "worker.slack_webhook" {
			slack = row.value
		}
	}
	if slack != "set" {
		t.Errorf("slack webhook row = %q, want \"set\"", slack)
	}
}
