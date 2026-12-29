package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nitzama1/osprey/internal/model"
)

func sampleReport() Report {
	at := time.Date(2026, 8, 28, 9, 30, 0, 0, time.UTC)
	return Report{
		GeneratedAt: at,
		Tool:        "osprey",
		Version:     "1.0.0",
		Account:     "acct-masked",
		Target:      "aws-account",
		Findings: []model.Finding{
			{
				Source:       model.SourceProwler,
				RuleID:       "s3_bucket_public_access",
				Severity:     model.SeverityLow,
				ResourceARN:  "arn:aws:s3:::assets",
				ResourceType: "AwsS3Bucket",
				Region:       "us-east-1",
				Title:        "Bucket allows public listing",
				FirstSeen:    at,
				LastSeen:     at,
			},
			{
				Source:                model.SourceTrivy,
				RuleID:                "CVE-2026-0001",
				Severity:              model.SeverityCritical,
				ResourceARN:           "arn:aws:ecr:us-east-1:1:repository/api",
				ResourceType:          "AwsEcrImage",
				Region:                "us-east-1",
				Title:                 "Remote code execution in libfoo",
				RemediationTemplateID: "ecr_rebuild",
				Raw:                   json.RawMessage(`{"pkg":"libfoo","note":"<b>bold</b>"}`),
				FirstSeen:             at,
				LastSeen:              at,
			},
			{
				Source:      model.SourceNative,
				RuleID:      "privesc/passrole-runinstances",
				Severity:    model.SeverityHigh,
				ResourceARN: "arn:aws:iam::1:role/deployer",
				Title:       "Role can escalate via iam:PassRole",
				FirstSeen:   at,
				LastSeen:    at,
			},
		},
		Combinations: []Combination{{
			RuleID:      "combo/public-ec2-passrole-cve",
			Title:       "Internet-facing EC2 with wildcard PassRole and a critical CVE",
			Severity:    model.SeverityCritical,
			Description: "Reachable from the internet, holds a role that can pass any role, runs a vulnerable image.",
			Remediation: "Scope iam:PassRole to explicit role ARNs.",
			Resources:   []string{"arn:aws:ec2:us-east-1:1:instance/i-0a1"},
			Evidence:    []string{"exposes edge from internet", "CVE-2026-0001 critical"},
		}},
		Paths: []AttackPath{{
			TechniqueID: "passrole-runinstances",
			Technique:   "iam:PassRole + ec2:RunInstances",
			Severity:    model.SeverityHigh,
			Principal:   "arn:aws:iam::1:user/ci",
			Target:      "arn:aws:iam::1:role/admin",
			Steps:       []string{"ci can iam:PassRole *", "ci can ec2:RunInstances", "instance profile assumes admin"},
		}},
	}
}

func TestWriteJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, sampleReport()); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	out := buf.String()

	t.Run("required keys present", func(t *testing.T) {
		for _, key := range []string{
			`"schema_version"`, `"summary"`, `"generated_at"`, `"tool"`, `"version"`,
			`"account"`, `"target"`, `"partial"`, `"errors"`, `"findings"`,
			`"combinations"`, `"attack_paths"`, `"rule_id"`, `"resource_arn"`,
			`"remediation_template_id"`, `"technique_id"`,
		} {
			if !strings.Contains(out, key) {
				t.Errorf("export is missing key %s", key)
			}
		}
	})

	t.Run("severities are lowercase text", func(t *testing.T) {
		for _, want := range []string{`"severity": "critical"`, `"severity": "high"`, `"severity": "low"`} {
			if !strings.Contains(out, want) {
				t.Errorf("export is missing %s", want)
			}
		}
		if strings.Contains(out, `"severity": 5`) {
			t.Error("severity leaked as a numeric enum value")
		}
	})

	t.Run("raw scanner payload is not html-escaped", func(t *testing.T) {
		// SetEscapeHTML(false): a data export must not mangle scanner text into
		// \u003c sequences. The payload is re-indented, so match on the value.
		if !strings.Contains(out, `"note": "<b>bold</b>"`) {
			t.Errorf("raw payload was altered:\n%s", out)
		}
	})

	var decoded struct {
		SchemaVersion string `json:"schema_version"`
		Summary       struct {
			Total  int `json:"total"`
			Counts []struct {
				Severity string `json:"severity"`
				Count    int    `json:"count"`
			} `json:"counts"`
		} `json:"summary"`
		Findings []struct {
			ID       string `json:"id"`
			Severity string `json:"severity"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("export is not valid JSON: %v", err)
	}

	t.Run("summary matches findings", func(t *testing.T) {
		if decoded.SchemaVersion != SchemaVersion {
			t.Errorf("schema_version = %q, want %q", decoded.SchemaVersion, SchemaVersion)
		}
		if decoded.Summary.Total != 3 {
			t.Errorf("summary.total = %d, want 3", decoded.Summary.Total)
		}
		want := []string{"critical", "high", "low"}
		if len(decoded.Summary.Counts) != len(want) {
			t.Fatalf("summary.counts = %+v, want %v", decoded.Summary.Counts, want)
		}
		for i, sev := range want {
			if decoded.Summary.Counts[i].Severity != sev || decoded.Summary.Counts[i].Count != 1 {
				t.Errorf("summary.counts[%d] = %+v, want %s:1", i, decoded.Summary.Counts[i], sev)
			}
		}
	})

	t.Run("findings sorted severity descending with ids filled", func(t *testing.T) {
		got := make([]string, len(decoded.Findings))
		for i, f := range decoded.Findings {
			got[i] = f.Severity
			if f.ID == "" {
				t.Errorf("finding %d exported without an id", i)
			}
		}
		if want := []string{"critical", "high", "low"}; strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("finding order = %v, want %v", got, want)
		}
	})
}

func TestWriteJSONEmptyReport(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, Report{Tool: "osprey"}); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	out := buf.String()

	// Consumers (jq, the GitHub Action gate) must never have to distinguish
	// null from an empty list.
	for _, key := range []string{"errors", "findings", "combinations", "attack_paths"} {
		if strings.Contains(out, `"`+key+`": null`) {
			t.Errorf("%s exported as null instead of []", key)
		}
		if !strings.Contains(out, `"`+key+`": []`) {
			t.Errorf("%s missing empty array\n%s", key, out)
		}
	}
	if !strings.Contains(out, `"total": 0`) {
		t.Errorf("empty export missing zero total\n%s", out)
	}
}

func TestWriteJSONIsStable(t *testing.T) {
	r := sampleReport()
	var first, second bytes.Buffer
	if err := WriteJSON(&first, r); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	// Findings are handed over in a different order; the export must not move.
	r.Findings[0], r.Findings[2] = r.Findings[2], r.Findings[0]
	if err := WriteJSON(&second, r); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	if !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Errorf("export is not order-stable:\n%s\n---\n%s", first.String(), second.String())
	}
	if !bytes.HasPrefix(first.Bytes(), []byte("{\n  \"schema_version\"")) {
		t.Errorf("schema_version is not the leading key:\n%s", first.String()[:64])
	}
}

func TestWriteJSONDoesNotMutateCaller(t *testing.T) {
	r := sampleReport()
	before := r.Findings[0].RuleID
	if err := WriteJSON(&bytes.Buffer{}, r); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	if r.Findings[0].RuleID != before {
		t.Errorf("caller's findings were reordered in place: [0] = %q, want %q", r.Findings[0].RuleID, before)
	}
}
