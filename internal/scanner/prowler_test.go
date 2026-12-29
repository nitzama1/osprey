package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nitzama1/osprey/internal/model"
)

// findingView is the normalized surface a parser is responsible for. Raw and ID
// are asserted separately so a diff stays readable.
type findingView struct {
	Source       model.Source
	RuleID       string
	Severity     model.Severity
	ResourceARN  string
	ResourceType string
	Region       string
	Title        string
	Description  string
}

func views(findings []model.Finding) []findingView {
	out := make([]findingView, len(findings))
	for i := range findings {
		out[i] = findingView{
			Source:       findings[i].Source,
			RuleID:       findings[i].RuleID,
			Severity:     findings[i].Severity,
			ResourceARN:  findings[i].ResourceARN,
			ResourceType: findings[i].ResourceType,
			Region:       findings[i].Region,
			Title:        findings[i].Title,
			Description:  findings[i].Description,
		}
	}
	return out
}

func assertViews(t *testing.T, got []model.Finding, want []findingView) {
	t.Helper()
	gotViews := views(got)
	if slices.Equal(gotViews, want) {
		return
	}
	t.Errorf("got %d findings, want %d", len(gotViews), len(want))
	for i := range max(len(gotViews), len(want)) {
		var g, w findingView
		if i < len(gotViews) {
			g = gotViews[i]
		}
		if i < len(want) {
			w = want[i]
		}
		if g != w {
			t.Errorf("finding %d:\n got %+v\nwant %+v", i, g, w)
		}
	}
}

func openFixture(t *testing.T, name string) *os.File {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestParseProwler(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		fixture string
		want    []findingView
	}{
		{
			name:    "ocsf array",
			fixture: "prowler-ocsf-array.json",
			want: []findingView{
				{
					Source:       model.SourceProwler,
					RuleID:       "s3_bucket_public_access",
					Severity:     model.SeverityCritical,
					ResourceARN:  "arn:aws:s3:::acme-public-assets",
					ResourceType: "AwsS3Bucket",
					Region:       "us-east-1",
					Title:        "S3 bucket acme-public-assets is publicly accessible",
					Description:  "Ensure S3 buckets block public access at the bucket level.",
				},
				{
					// severity_id 99 (Other) falls back to the severity string.
					Source:       model.SourceProwler,
					RuleID:       "ec2_securitygroup_allow_ingress_from_internet_to_port_22",
					Severity:     model.SeverityHigh,
					ResourceARN:  "arn:aws:ec2:eu-west-1:111122223333:security-group/sg-0abc",
					ResourceType: "AwsEc2SecurityGroup",
					// The resource region wins over the account-level region.
					Region:      "eu-west-1",
					Title:       "SSH open to the internet",
					Description: "Security group sg-0abc allows 0.0.0.0/0 on port 22.",
				},
				{
					// severity_id 0 (Unknown) falls back to the string too, and
					// a resource-less record still carries the cloud region.
					Source:      model.SourceProwler,
					RuleID:      "cloudtrail_multi_region_enabled",
					Severity:    model.SeverityMedium,
					Region:      "us-east-2",
					Title:       "Multi-region CloudTrail",
					Description: "Verify manually that a multi-region trail exists.",
				},
			},
		},
		{
			name:    "jsonl stream",
			fixture: "prowler-ocsf.jsonl",
			want: []findingView{
				{
					Source:       model.SourceProwler,
					RuleID:       "kms_cmk_rotation_enabled",
					Severity:     model.SeverityMedium,
					ResourceARN:  "arn:aws:kms:us-east-1:111122223333:key/8d1f",
					ResourceType: "AwsKmsKey",
					Region:       "us-east-1",
					Title:        "KMS key rotation disabled",
					Description:  "Enable automatic rotation for customer managed keys.",
				},
				{
					Source:       model.SourceProwler,
					RuleID:       "lambda_function_url_public",
					Severity:     model.SeverityHigh,
					ResourceARN:  "arn:aws:lambda:eu-central-1:111122223333:function:invoice-render",
					ResourceType: "AwsLambdaFunction",
					Region:       "eu-central-1",
					Title:        "Lambda function URL is public",
					Description:  "The function URL is reachable without authentication.",
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			findings, err := ParseProwler(openFixture(t, tc.fixture))
			if err != nil {
				t.Fatalf("ParseProwler: %v", err)
			}
			assertViews(t, findings, tc.want)

			for i := range findings {
				f := &findings[i]
				if f.ID == "" || f.ID != f.ComputeID() {
					t.Errorf("finding %d ID = %q, want the deterministic id %q", i, f.ID, f.ComputeID())
				}
				// Raw must stay a usable copy of the source record.
				var record map[string]any
				if err := json.Unmarshal(f.Raw, &record); err != nil {
					t.Errorf("finding %d Raw is not the original JSON object: %v", i, err)
					continue
				}
				if _, ok := record["metadata"]; !ok {
					t.Errorf("finding %d Raw lost the OCSF metadata block", i)
				}
			}
		})
	}
}

func TestParseProwlerSkipsNonFindings(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		fixture string
		skipped []string
	}{
		// The fixtures contain a PASS record and a suppressed record; neither
		// may become a finding, or every severity count and diff downstream is
		// wrong.
		{name: "array", fixture: "prowler-ocsf-array.json", skipped: []string{"iam_root_mfa_enabled"}},
		{
			name:    "jsonl",
			fixture: "prowler-ocsf.jsonl",
			skipped: []string{"rds_instance_no_public_access", "iam_policy_allows_privilege_escalation"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			findings, err := ParseProwler(openFixture(t, tc.fixture))
			if err != nil {
				t.Fatal(err)
			}
			for _, ruleID := range tc.skipped {
				for i := range findings {
					if findings[i].RuleID == ruleID {
						t.Errorf("non-failing check %q became a finding", ruleID)
					}
				}
			}
		})
	}
}

func TestParseProwlerMalformed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
	}{
		{name: "truncated array", input: `[{"metadata":{"event_code":"a"}},`},
		{name: "garbage jsonl line", input: "{\"status_code\":\"FAIL\"}\nnot json at all\n"},
		{name: "plain text", input: "Traceback (most recent call last):\n"},
		{name: "wrong record type", input: `[{"severity_id": "critical"}]`},
		{name: "record is not an object", input: `["s3_bucket_public_access"]`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			findings, err := ParseProwler(strings.NewReader(tc.input))
			if err == nil {
				t.Fatalf("ParseProwler(%q) = %d findings, nil; want an error", tc.input, len(findings))
			}
			if findings != nil {
				t.Errorf("findings = %v, want nil on error", findings)
			}
			if !strings.Contains(err.Error(), "prowler") {
				t.Errorf("error %q does not identify the scanner", err)
			}
		})
	}
}

func TestParseProwlerEmptyOutput(t *testing.T) {
	t.Parallel()

	// A clean account produces no records at all; that is not an error.
	for _, input := range []string{"", "  \n\t", "[]"} {
		findings, err := ParseProwler(strings.NewReader(input))
		if err != nil {
			t.Errorf("ParseProwler(%q) error = %v, want nil", input, err)
		}
		if len(findings) != 0 {
			t.Errorf("ParseProwler(%q) = %d findings, want 0", input, len(findings))
		}
	}
}

func TestProwlerRun(t *testing.T) {
	t.Parallel()

	fixture, err := os.ReadFile(filepath.Join("testdata", "prowler-ocsf-array.json"))
	if err != nil {
		t.Fatal(err)
	}
	// writeReport imitates Prowler: it writes the OCSF artifact into the
	// directory osprey passed on the command line.
	writeReport := func(cmd Command) error {
		dir := flagValue(cmd.Args, "--output-directory")
		if dir == "" {
			return errors.New("prowler was invoked without --output-directory")
		}
		name := flagValue(cmd.Args, "--output-filename")
		if name == "" {
			return errors.New("prowler was invoked without --output-filename")
		}
		return os.WriteFile(filepath.Join(dir, name+".ocsf.json"), fixture, 0o644)
	}

	tests := []struct {
		name         string
		out          Output
		runErr       func(Command) error
		wantFindings int
		wantErr      bool
	}{
		{name: "clean exit", wantFindings: 3},
		{
			// Exit 3 is Prowler's "there are FAIL findings" status: a
			// successful scan, not a scanner failure.
			name:         "exit 3 means findings exist",
			runErr:       func(cmd Command) error { return &ExitError{Cmd: cmd.String(), ExitCode: 3} },
			wantFindings: 3,
		},
		{
			// A real failure still surfaces whatever was parseable so the
			// caller can mark the scan partial without losing findings.
			name:         "real failure keeps parsed findings",
			out:          Output{Stderr: "AccessDenied for ec2:DescribeInstances\n"},
			runErr:       func(cmd Command) error { return &ExitError{Cmd: cmd.String(), ExitCode: 1, Stderr: "AccessDenied"} },
			wantFindings: 3,
			wantErr:      true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			m, spec := installStub(t, ToolNameProwler, "5.14.0")
			bin, err := m.BinaryPath(spec)
			if err != nil {
				t.Fatal(err)
			}
			runner := &fakeRunner{fn: func(cmd Command) (Output, error) {
				if err := writeReport(cmd); err != nil {
					return Output{}, err
				}
				if tc.runErr != nil {
					return tc.out, tc.runErr(cmd)
				}
				return tc.out, nil
			}}

			p := NewProwler(spec, m, runner)
			if p.Name() != ToolNameProwler || p.Version() != "5.14.0" {
				t.Errorf("Name/Version = %q/%q", p.Name(), p.Version())
			}

			target := model.Target{
				Kind:    model.TargetAWSAccount,
				Profile: "audit",
				Regions: []string{"us-east-1", "eu-west-1"},
			}
			findings, err := p.Run(context.Background(), target)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Run error = %v, wantErr %v", err, tc.wantErr)
			}
			if len(findings) != tc.wantFindings {
				t.Errorf("got %d findings, want %d", len(findings), tc.wantFindings)
			}
			if len(runner.cmds) != 1 {
				t.Fatalf("runner invoked %d times, want 1", len(runner.cmds))
			}
			cmd := runner.cmds[0]
			if cmd.Path != bin {
				t.Errorf("exec path = %q, want the pinned binary %q", cmd.Path, bin)
			}
			if flagValue(cmd.Args, "--output-formats") != "json-ocsf" {
				t.Errorf("args %v do not request OCSF output", cmd.Args)
			}
			if flagValue(cmd.Args, "--profile") != "audit" {
				t.Errorf("args %v do not pass the AWS profile", cmd.Args)
			}
			if i := slices.Index(cmd.Args, "--region"); i < 0 || !slices.Equal(cmd.Args[i+1:i+3], target.Regions) {
				t.Errorf("args %v do not pass both regions", cmd.Args)
			}
			// The temp report directory must not outlive the scan.
			if _, err := os.Stat(flagValue(cmd.Args, "--output-directory")); err == nil {
				t.Error("prowler output directory leaked")
			}
		})
	}
}

func TestProwlerRunErrors(t *testing.T) {
	t.Parallel()

	t.Run("no output produced", func(t *testing.T) {
		t.Parallel()

		m, spec := installStub(t, ToolNameProwler, "5.14.0")
		runner := &fakeRunner{fn: func(Command) (Output, error) {
			return Output{Stderr: "prowler: error: unrecognized arguments\n"}, nil
		}}
		_, err := NewProwler(spec, m, runner).Run(context.Background(), model.Target{Kind: model.TargetAWSAccount})
		if err == nil {
			t.Fatal("expected an error when prowler writes no report")
		}
		if !strings.Contains(err.Error(), "unrecognized arguments") {
			t.Errorf("error %q does not carry the captured stderr", err)
		}
	})

	t.Run("unsupported target kind", func(t *testing.T) {
		t.Parallel()

		m, spec := installStub(t, ToolNameProwler, "5.14.0")
		runner := &fakeRunner{}
		_, err := NewProwler(spec, m, runner).Run(context.Background(), model.Target{Kind: model.TargetContainerImage})
		if err == nil {
			t.Fatal("expected an error for a non-AWS target")
		}
		if len(runner.cmds) != 0 {
			t.Error("prowler was executed for a target it cannot scan")
		}
	})

	t.Run("tool not installed", func(t *testing.T) {
		t.Parallel()

		spec := testSpec(ToolNameProwler, "5.14.0")
		spec.Checksums = map[string]string{"linux-amd64": strings.Repeat("0", 64)}
		m := testManager(t, nil)
		runner := &fakeRunner{}

		p := NewProwler(spec, m, runner)
		if err := p.EnsureInstalled(context.Background()); err == nil {
			t.Fatal("expected an offline install error")
		}
		if _, err := p.Run(context.Background(), model.Target{Kind: model.TargetAWSAccount}); err == nil {
			t.Fatal("expected Run to fail when the tool is missing")
		}
		if len(runner.cmds) != 0 {
			t.Error("an unverified binary was executed")
		}
	})
}
