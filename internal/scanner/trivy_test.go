package scanner

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nitzama1/osprey/internal/model"
)

// The image reference as the ECS collector stamps it and as `trivy image` is
// handed it. Every finding from an image scan has to be identified under this
// string, whatever Trivy decorated its own result target with, or the rule
// engine's containment join can never reach it.
const testImage = "111122223333.dkr.ecr.us-east-1.amazonaws.com/invoice-api:1.4.2"

func TestParseTrivy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		fixture string
		want    []findingView
	}{
		{
			name:    "image vulnerabilities",
			fixture: "trivy-vulnerabilities.json",
			want: []findingView{
				{
					Source:       model.SourceTrivy,
					RuleID:       "CVE-2024-3094",
					Severity:     model.SeverityCritical,
					ResourceARN:  testImage + "/liblzma5",
					ResourceType: "debian",
					Title:        "xz: malicious code in distributed source",
					Description:  "liblzma5 5.6.0-0.2 (fixed in 5.6.1+really5.4.5-1): Malicious code was discovered in the upstream tarballs of xz.",
				},
				{
					Source:       model.SourceTrivy,
					RuleID:       "CVE-2023-45853",
					Severity:     model.SeverityMedium,
					ResourceARN:  testImage + "/zlib1g",
					ResourceType: "debian",
					Title:        "zlib: integer overflow in zipOpenNewFileInZip4_64",
					Description:  "zlib1g 1:1.2.13.dfsg-1: MiniZip in zlib has an integer overflow.",
				},
				{
					// Unrecognized severities rank last rather than failing the
					// parse, and an untitled CVE falls back to its id.
					Source:   model.SourceTrivy,
					RuleID:   "CVE-2024-3094",
					Severity: model.SeverityUnknown,
					// Trivy reports language packages against a path inside the
					// image; the path stays, under the image reference, because
					// two binaries can carry the same package.
					ResourceARN:  testImage + "/app/server/golang.org/x/net",
					ResourceType: "gobinary",
					Title:        "CVE-2024-3094",
					Description:  "golang.org/x/net v0.22.0 (fixed in v0.23.0)",
				},
			},
		},
		{
			name:    "iac misconfigurations",
			fixture: "trivy-misconfigurations.json",
			want: []findingView{
				{
					Source:       model.SourceTrivy,
					RuleID:       "AVD-AWS-0088",
					Severity:     model.SeverityHigh,
					ResourceARN:  "s3.tf/aws_s3_bucket.assets",
					ResourceType: "Terraform Security Check",
					Title:        "Unencrypted S3 bucket",
					Description:  "S3 buckets should be encrypted at rest.",
				},
				{
					// No Description: the per-resource Message is the fallback.
					Source:       model.SourceTrivy,
					RuleID:       "AVD-AWS-0086",
					Severity:     model.SeverityLow,
					ResourceARN:  "s3.tf/aws_s3_bucket.assets",
					ResourceType: "Terraform Security Check",
					Title:        "S3 block public ACLs",
					Description:  "No public access block so not blocking public acls",
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			findings, err := ParseTrivy(openFixture(t, tc.fixture))
			if err != nil {
				t.Fatalf("ParseTrivy: %v", err)
			}
			assertViews(t, findings, tc.want)

			for i := range findings {
				f := &findings[i]
				if f.ID == "" || f.ID != f.ComputeID() {
					t.Errorf("finding %d ID = %q, want %q", i, f.ID, f.ComputeID())
				}
				var record map[string]any
				if err := json.Unmarshal(f.Raw, &record); err != nil {
					t.Errorf("finding %d Raw is not the original record: %v", i, err)
				}
			}
		})
	}
}

func TestParseTrivySkipsPassingMisconfigurations(t *testing.T) {
	t.Parallel()

	findings, err := ParseTrivy(openFixture(t, "trivy-misconfigurations.json"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range findings {
		if findings[i].RuleID == "AVD-AWS-0132" {
			t.Fatal("a PASS misconfiguration became a finding")
		}
	}
}

func TestParseTrivyKeepsSameCVEOnDistinctPackagesDistinct(t *testing.T) {
	t.Parallel()

	findings, err := ParseTrivy(openFixture(t, "trivy-vulnerabilities.json"))
	if err != nil {
		t.Fatal(err)
	}
	// The fixture reports CVE-2024-3094 against two different packages. They
	// are two problems to fix, so they must not collapse into one identity.
	var ids []string
	for i := range findings {
		if findings[i].RuleID == "CVE-2024-3094" {
			ids = append(ids, findings[i].ID)
		}
	}
	if len(ids) != 2 {
		t.Fatalf("found %d instances of CVE-2024-3094, want 2", len(ids))
	}
	if ids[0] == ids[1] {
		t.Errorf("both instances share id %q", ids[0])
	}
}

func TestParseTrivyMalformed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
	}{
		{name: "empty output", input: ""},
		{name: "truncated json", input: `{"Results":[{"Target":"a","Vulnerabilities":[`},
		{name: "array instead of report", input: `[{"Target":"a"}]`},
		{name: "wrong vulnerability type", input: `{"Results":[{"Target":"a","Vulnerabilities":["CVE-2024-3094"]}]}`},
		{name: "plain text", input: "FATAL failed to resolve image\n"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			findings, err := ParseTrivy(strings.NewReader(tc.input))
			if err == nil {
				t.Fatalf("ParseTrivy(%q) = %d findings, nil; want an error", tc.input, len(findings))
			}
			if findings != nil {
				t.Errorf("findings = %v, want nil on error", findings)
			}
			if !strings.Contains(err.Error(), "trivy") {
				t.Errorf("error %q does not identify the scanner", err)
			}
		})
	}
}

func TestTrivyArgs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		target  model.Target
		want    []string
		wantErr bool
	}{
		{
			name:   "container image",
			target: model.Target{Kind: model.TargetContainerImage, Image: "ecr.example/api:1"},
			want:   []string{"image", "--quiet", "--format", "json", "--scanners", "vuln", "ecr.example/api:1"},
		},
		{
			name:   "terraform directory",
			target: model.Target{Kind: model.TargetTerraformDir, Path: "infra/prod"},
			want:   []string{"config", "--quiet", "--format", "json", "infra/prod"},
		},
		{
			name:   "kubernetes with kubeconfig",
			target: model.Target{Kind: model.TargetKubernetes, Kubeconfig: "/tmp/kubeconfig"},
			want:   []string{"k8s", "--quiet", "--format", "json", "--report", "all", "--kubeconfig", "/tmp/kubeconfig"},
		},
		{name: "image without a reference", target: model.Target{Kind: model.TargetContainerImage}, wantErr: true},
		{name: "terraform without a path", target: model.Target{Kind: model.TargetTerraformDir}, wantErr: true},
		{name: "aws account is prowler's job", target: model.Target{Kind: model.TargetAWSAccount}, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := trivyArgs(tc.target)
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("args = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTrivyRun(t *testing.T) {
	t.Parallel()

	report, err := os.ReadFile(filepath.Join("testdata", "trivy-vulnerabilities.json"))
	if err != nil {
		t.Fatal(err)
	}

	m, spec := installStub(t, ToolNameTrivy, "0.55.0")
	bin, err := m.BinaryPath(spec)
	if err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{fn: func(Command) (Output, error) {
		return Output{Stdout: report, Stderr: "2026-08-28 INFO Vulnerability scanning is enabled\n"}, nil
	}}

	tr := NewTrivy(spec, m, runner)
	if tr.Name() != ToolNameTrivy || tr.Version() != "0.55.0" {
		t.Errorf("Name/Version = %q/%q", tr.Name(), tr.Version())
	}

	findings, err := tr.Run(context.Background(), model.Target{
		Kind:  model.TargetContainerImage,
		Image: "111122223333.dkr.ecr.us-east-1.amazonaws.com/invoice-api:1.4.2",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 3 {
		t.Errorf("got %d findings, want 3", len(findings))
	}
	if len(runner.cmds) != 1 || runner.cmds[0].Path != bin {
		t.Fatalf("commands = %+v, want one invocation of %q", runner.cmds, bin)
	}
}

func TestTrivyRunSurfacesScannerFailure(t *testing.T) {
	t.Parallel()

	m, spec := installStub(t, ToolNameTrivy, "0.55.0")
	exitErr := &ExitError{Cmd: "trivy image", ExitCode: 1, Stderr: "FATAL image scan error: unauthorized"}
	runner := &fakeRunner{fn: func(Command) (Output, error) {
		return Output{Stderr: exitErr.Stderr, ExitCode: 1}, exitErr
	}}

	_, err := NewTrivy(spec, m, runner).Run(context.Background(), model.Target{
		Kind:  model.TargetContainerImage,
		Image: "ecr.example/api:1",
	})
	if err != exitErr {
		t.Fatalf("error = %v, want the exit error to reach the caller unchanged", err)
	}
}
