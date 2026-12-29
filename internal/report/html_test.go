package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/nitzama1/osprey/internal/model"
)

func renderHTML(t *testing.T, r Report) string {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteHTML(&buf, r); err != nil {
		t.Fatalf("WriteHTML: %v", err)
	}
	if buf.Len() == 0 {
		t.Fatal("WriteHTML produced no output")
	}
	return buf.String()
}

func TestWriteHTMLContent(t *testing.T) {
	out := renderHTML(t, sampleReport())

	tests := []struct {
		name string
		want string
	}{
		{"document is complete", "</html>"},
		{"declares charset so it renders from file://", `<meta charset="utf-8">`},
		{"styles are inline", "<style>"},
		{"toxic combinations section", "Toxic combinations"},
		{"combination title", "Internet-facing EC2 with wildcard PassRole"},
		{"combination evidence", "CVE-2026-0001 critical"},
		{"combination remediation", "Scope iam:PassRole to explicit role ARNs."},
		{"attack path section", "Privilege-escalation paths"},
		// html/template escapes "+" to &#43; in text context (UTF-7 defence).
		{"attack path technique", "iam:PassRole &#43; ec2:RunInstances"},
		{"attack path step", "instance profile assumes admin"},
		{"finding list", "All findings"},
		{"finding title", "Remote code execution in libfoo"},
		{"remediation template reference", "ecr_rebuild"},
		{"severity as text, not colour alone", "CRITICAL"},
		{"severity label for high", "HIGH"},
		{"severity label for low", "LOW"},
		{"summary total", "3 findings in total."},
		{"timestamps in utc", "2026-08-28 09:30 UTC"},
		{"names the build that produced it", "<dt>Tool version</dt><dd>1.0.0</dd>"},
		{"account when a producer knew it", "<dt>Account</dt><dd>acct-masked</dd>"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(out, tc.want) {
				t.Errorf("rendered report is missing %q", tc.want)
			}
		})
	}

	t.Run("correlated results precede the raw finding list", func(t *testing.T) {
		combos := strings.Index(out, "Toxic combinations")
		paths := strings.Index(out, "Privilege-escalation paths")
		findings := strings.Index(out, "All findings")
		if !(combos < paths && paths < findings) {
			t.Errorf("section order combos=%d paths=%d findings=%d, want ascending", combos, paths, findings)
		}
	})

	t.Run("findings sorted severity descending", func(t *testing.T) {
		critical := strings.Index(out, "Remote code execution in libfoo")
		high := strings.Index(out, "Role can escalate via iam:PassRole")
		low := strings.Index(out, "Bucket allows public listing")
		if !(critical < high && high < low) {
			t.Errorf("finding order critical=%d high=%d low=%d, want ascending", critical, high, low)
		}
	})
}

// TestWriteHTMLOmitsTheAccountItWasNotGiven guards the header against a row
// that can only ever hold an em dash. Nothing populates Report.Account today —
// an AWS scan records the account id as its target, which the Target row
// already names — and a blank "Account" beside it reads as osprey having failed
// to determine something it never asked for.
func TestWriteHTMLOmitsTheAccountItWasNotGiven(t *testing.T) {
	rep := sampleReport()
	rep.Account = ""
	out := renderHTML(t, rep)

	if strings.Contains(out, "<dt>Account</dt>") {
		t.Error("header renders an Account row for a report that carries no account")
	}
	if !strings.Contains(out, "<dt>Target</dt>") {
		t.Error("header dropped the Target row, which is what identifies the scan")
	}
}

// TestWriteHTMLNoExternalReferences defends the product's core promise: the
// report is self-contained and opening it triggers zero network requests.
func TestWriteHTMLNoExternalReferences(t *testing.T) {
	out := renderHTML(t, sampleReport())

	t.Run("rendered output has no remote references", func(t *testing.T) {
		for _, bad := range []string{"http://", "https://", "//"} {
			if i := strings.Index(out, bad); i >= 0 {
				t.Errorf("rendered report contains %q at offset %d: %q", bad, i, excerpt(out, i))
			}
		}
	})

	t.Run("template loads no subresources", func(t *testing.T) {
		// Checked against the template source rather than one rendering, so a
		// future CDN link cannot hide behind an unexercised branch.
		for _, bad := range []string{"href", "src=", "srcset", "url(", "@import", "<script", "<link", "<iframe", "<object", "<embed"} {
			if strings.Contains(templateSource, bad) {
				t.Errorf("template contains subresource construct %q", bad)
			}
		}
	})
}

func TestWriteHTMLEscapesHostileFindings(t *testing.T) {
	hostile := sampleReport()
	hostile.Findings[0].Title = `<script>alert(1)</script>`
	hostile.Findings[0].Description = `"><img onerror=alert(1)>`
	hostile.Combinations[0].Title = `<script>alert(2)</script>`
	hostile.Paths[0].Steps[0] = `<script>alert(3)</script>`
	out := renderHTML(t, hostile)

	if strings.Contains(out, "<script") {
		t.Error("hostile finding data produced a live script tag")
	}
	if strings.Contains(out, "<img") {
		t.Error("hostile description produced a live img tag")
	}
	for _, want := range []string{"&lt;script&gt;alert(1)&lt;/script&gt;", "&lt;script&gt;alert(2)&lt;/script&gt;", "&lt;script&gt;alert(3)&lt;/script&gt;"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected escaped payload %q in output", want)
		}
	}
}

func TestWriteHTMLPartialBanner(t *testing.T) {
	const bannerHeading = "Partial scan &mdash; these results are incomplete"

	tests := []struct {
		name       string
		mutate     func(*Report)
		wantBanner bool
	}{
		{
			name:       "complete scan has no banner",
			mutate:     func(*Report) {},
			wantBanner: false,
		},
		{
			name: "partial scan warns and lists failures",
			mutate: func(r *Report) {
				r.Partial = true
				r.Errors = []model.ScannerError{{
					Scanner: "prowler",
					Stage:   "run",
					Err:     "exit status 3",
					Stderr:  "AccessDenied: iam:GetAccountAuthorizationDetails",
				}}
			},
			wantBanner: true,
		},
		{
			name:       "partial scan without recorded errors still warns",
			mutate:     func(r *Report) { r.Partial = true },
			wantBanner: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := sampleReport()
			tc.mutate(&r)
			out := renderHTML(t, r)

			if got := strings.Contains(out, bannerHeading); got != tc.wantBanner {
				t.Errorf("banner present = %v, want %v", got, tc.wantBanner)
			}
			if tc.wantBanner {
				if !strings.Contains(out, "<dd>Partial</dd>") {
					t.Error("header does not report the scan as partial")
				}
			} else if strings.Contains(out, "<dd>Partial</dd>") {
				t.Error("complete scan reported as partial in the header")
			}
			for _, e := range r.Errors {
				if !strings.Contains(out, e.Err) {
					t.Errorf("scanner error %q not listed in the banner", e.Err)
				}
				if !strings.Contains(out, e.Stderr) {
					t.Errorf("scanner stderr %q not captured in the banner", e.Stderr)
				}
			}
		})
	}
}

func TestWriteHTMLEmptyState(t *testing.T) {
	tests := []struct {
		name  string
		r     Report
		wants []string
	}{
		{
			name: "clean scan",
			r:    Report{Tool: "osprey", GeneratedAt: time.Date(2026, 8, 28, 9, 0, 0, 0, time.UTC)},
			wants: []string{
				"No findings",
				"no toxic combinations",
				"No findings to summarize.",
				"This scan produced no findings.",
				"No privilege-escalation paths found.",
				"Re-run after any infrastructure change",
			},
		},
		{
			name: "clean but partial scan does not claim safety",
			r:    Report{Tool: "osprey", Partial: true},
			wants: []string{
				"No findings",
				"this is not a clean bill of health",
			},
		},
		{
			name: "findings but no correlations",
			r:    Report{Tool: "osprey", Findings: sampleReport().Findings},
			wants: []string{
				"No toxic combinations matched this scan.",
				"No privilege-escalation paths found.",
				"Remote code execution in libfoo",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := renderHTML(t, tc.r)
			for _, want := range tc.wants {
				if !strings.Contains(out, want) {
					t.Errorf("empty state is missing %q", want)
				}
			}
			// A blank page is the failure mode this test exists to prevent.
			if !strings.Contains(out, "</html>") {
				t.Error("document was truncated")
			}
		})
	}

	t.Run("clean panel absent when findings exist", func(t *testing.T) {
		out := renderHTML(t, sampleReport())
		if strings.Contains(out, "Re-run after any infrastructure change") {
			t.Error("clean-scan panel rendered for a report with findings")
		}
	})
}

func excerpt(s string, at int) string {
	start := max(at-40, 0)
	end := min(at+40, len(s))
	return s[start:end]
}
