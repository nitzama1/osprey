package model

import (
	"encoding/json"
	"testing"
	"time"
)

// baseFinding is the fixture the ID-stability assertions are pinned to. Do not
// change its Source/RuleID/Region/ResourceARN without also recomputing
// wantBaseID — that pairing is the point of the test.
func baseFinding() Finding {
	return Finding{
		Source:       SourceProwler,
		RuleID:       "s3_bucket_public_access",
		Severity:     SeverityHigh,
		ResourceARN:  "arn:aws:s3:::example-bucket",
		ResourceType: "AWS::S3::Bucket",
		Region:       "us-east-1",
		Title:        "Bucket allows public access",
		Description:  "The bucket policy permits anonymous reads.",
	}
}

const (
	wantBaseKey = "prowler|s3_bucket_public_access|us-east-1|arn:aws:s3:::example-bucket"
	wantBaseID  = "ce77a5b92e2a35e1"
)

func TestFindingKey(t *testing.T) {
	f := baseFinding()
	if got := f.Key(); got != wantBaseKey {
		t.Fatalf("Key() = %q, want %q", got, wantBaseKey)
	}

	// Every identity field must participate; every non-identity field must not.
	tests := []struct {
		name       string
		mutate     func(*Finding)
		wantChange bool
	}{
		{"source", func(f *Finding) { f.Source = SourceTrivy }, true},
		{"rule id", func(f *Finding) { f.RuleID = "s3_bucket_public_acl" }, true},
		{"region", func(f *Finding) { f.Region = "eu-west-1" }, true},
		{"resource arn", func(f *Finding) { f.ResourceARN = "arn:aws:s3:::other-bucket" }, true},
		{"source cleared", func(f *Finding) { f.Source = "" }, true},
		{"region cleared", func(f *Finding) { f.Region = "" }, true},

		{"severity", func(f *Finding) { f.Severity = SeverityCritical }, false},
		{"title", func(f *Finding) { f.Title = "rewritten title" }, false},
		{"description", func(f *Finding) { f.Description = "new evidence" }, false},
		{"resource type", func(f *Finding) { f.ResourceType = "AWS::S3::AccessPoint" }, false},
		{"remediation template", func(f *Finding) { f.RemediationTemplateID = "s3_public_access_block" }, false},
		{"raw payload", func(f *Finding) { f.Raw = json.RawMessage(`{"a":1}`) }, false},
		{"timestamps", func(f *Finding) {
			f.FirstSeen = time.Unix(1, 0)
			f.LastSeen = time.Unix(2, 0)
		}, false},
		{"id", func(f *Finding) { f.ID = "deadbeefdeadbeef" }, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mutated := baseFinding()
			tt.mutate(&mutated)
			changed := mutated.Key() != wantBaseKey
			if changed != tt.wantChange {
				t.Fatalf("changing %s: Key() = %q (changed=%v), want changed=%v",
					tt.name, mutated.Key(), changed, tt.wantChange)
			}
			// The derived ID must track the key exactly.
			idChanged := mutated.ComputeID() != wantBaseID
			if idChanged != tt.wantChange {
				t.Fatalf("changing %s: ComputeID() changed=%v, want %v", tt.name, idChanged, tt.wantChange)
			}
		})
	}
}

// TestComputeIDStability freezes the hash input. If someone adds a field to the
// Key composition or changes the truncation width, every stored finding ID in
// every user's SQLite database would silently change identity — this assertion
// makes that a compile-and-test failure instead.
func TestComputeIDStability(t *testing.T) {
	f := baseFinding()
	got := f.ComputeID()
	if got != wantBaseID {
		t.Fatalf("ComputeID() = %q, want %q (finding identity changed: stored IDs would break)", got, wantBaseID)
	}
	if len(got) != 16 {
		t.Fatalf("ComputeID() length = %d, want 16 hex characters (8 bytes)", len(got))
	}

	// Determinism across repeated calls and across separate values.
	for range 3 {
		if again := f.ComputeID(); again != got {
			t.Fatalf("ComputeID() is not deterministic: %q then %q", got, again)
		}
	}
	copied := baseFinding()
	if copied.ComputeID() != got {
		t.Fatalf("two equal findings produced different IDs: %q vs %q", got, copied.ComputeID())
	}

	// A second fixed vector, so a change to the separator or field order is
	// caught even if someone "fixes" the first constant.
	native := Finding{
		Source:      SourceNative,
		RuleID:      "iam_privesc_passrole",
		Region:      "global",
		ResourceARN: "arn:aws:iam::123456789012:role/app",
	}
	if want := "e23442e74ef2c5f0"; native.ComputeID() != want {
		t.Fatalf("native finding ComputeID() = %q, want %q", native.ComputeID(), want)
	}
}

func TestEnsureID(t *testing.T) {
	t.Run("fills an empty ID", func(t *testing.T) {
		f := baseFinding()
		f.EnsureID()
		if f.ID != wantBaseID {
			t.Fatalf("ID = %q, want %q", f.ID, wantBaseID)
		}
	})

	t.Run("preserves a scanner-provided ID", func(t *testing.T) {
		f := baseFinding()
		f.ID = "prowler-supplied-id"
		f.EnsureID()
		if f.ID != "prowler-supplied-id" {
			t.Fatalf("ID = %q, want the pre-existing %q", f.ID, "prowler-supplied-id")
		}
	})

	t.Run("is idempotent", func(t *testing.T) {
		f := baseFinding()
		f.EnsureID()
		first := f.ID
		f.EnsureID()
		if f.ID != first {
			t.Fatalf("second EnsureID changed the ID from %q to %q", first, f.ID)
		}
	})
}

// finding builds a minimal identity-bearing finding for diff tests.
func finding(rule string, sev Severity) Finding {
	return Finding{
		Source:      SourceProwler,
		RuleID:      rule,
		Severity:    sev,
		Region:      "us-east-1",
		ResourceARN: "arn:aws:s3:::bucket-" + rule,
	}
}

func ruleIDs(findings []Finding) []string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		out = append(out, f.RuleID)
	}
	return out
}

func equalRules(got []Finding, want []string) bool {
	ids := ruleIDs(got)
	if len(ids) != len(want) {
		return false
	}
	for i := range ids {
		if ids[i] != want[i] {
			return false
		}
	}
	return true
}

func TestDiff(t *testing.T) {
	a := finding("a", SeverityHigh)
	b := finding("b", SeverityLow)
	c := finding("c", SeverityCritical)

	tests := []struct {
		name          string
		prev, cur     []Finding
		wantNew       []string
		wantResolved  []string
		wantUnchanged []string
	}{
		{
			name: "both empty",
			prev: nil, cur: nil,
		},
		{
			name: "everything is new on a first scan",
			prev: nil,
			cur:  []Finding{a, b},
			// The K8s worker alerts on these.
			wantNew: []string{"a", "b"},
		},
		{
			name:         "everything is resolved when the current scan is clean",
			prev:         []Finding{a, b},
			cur:          nil,
			wantResolved: []string{"a", "b"},
		},
		{
			name:          "identical scans produce only unchanged",
			prev:          []Finding{a, b, c},
			cur:           []Finding{a, b, c},
			wantUnchanged: []string{"a", "b", "c"},
		},
		{
			name:          "mixed new, resolved and unchanged",
			prev:          []Finding{a, b},
			cur:           []Finding{b, c},
			wantNew:       []string{"c"},
			wantResolved:  []string{"a"},
			wantUnchanged: []string{"b"},
		},
		{
			name:          "reordering the current scan does not create churn",
			prev:          []Finding{a, b, c},
			cur:           []Finding{c, a, b},
			wantUnchanged: []string{"c", "a", "b"},
		},
		{
			name: "a changed severity on the same identity stays unchanged",
			prev: []Finding{finding("a", SeverityLow)},
			cur:  []Finding{finding("a", SeverityCritical)},
			// Key excludes severity, so this is the same finding, not a new one.
			wantUnchanged: []string{"a"},
		},
		{
			name:         "the same rule on a different region is a different finding",
			prev:         []Finding{a},
			cur:          []Finding{withRegion(a, "eu-west-1")},
			wantNew:      []string{"a"},
			wantResolved: []string{"a"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Copy so table fixtures are not mutated by EnsureID across cases.
			prev := append([]Finding(nil), tt.prev...)
			cur := append([]Finding(nil), tt.cur...)

			delta := Diff(prev, cur)

			if !equalRules(delta.New, tt.wantNew) {
				t.Errorf("New = %v, want %v", ruleIDs(delta.New), tt.wantNew)
			}
			if !equalRules(delta.Resolved, tt.wantResolved) {
				t.Errorf("Resolved = %v, want %v", ruleIDs(delta.Resolved), tt.wantResolved)
			}
			if !equalRules(delta.Unchanged, tt.wantUnchanged) {
				t.Errorf("Unchanged = %v, want %v", ruleIDs(delta.Unchanged), tt.wantUnchanged)
			}

			wantEmpty := len(tt.wantNew) == 0 && len(tt.wantResolved) == 0
			if got := delta.Empty(); got != wantEmpty {
				t.Errorf("Delta.Empty() = %v, want %v", got, wantEmpty)
			}

			// Every finding Diff hands back must carry an ID.
			for _, group := range [][]Finding{delta.New, delta.Resolved, delta.Unchanged} {
				for _, f := range group {
					if f.ID == "" {
						t.Errorf("Diff returned finding %q with an empty ID", f.RuleID)
					}
				}
			}
		})
	}
}

func withRegion(f Finding, region string) Finding {
	f.Region = region
	return f
}

// TestDiffAssignsIDsToInputs documents that Diff back-fills IDs in the slices
// it is given, which is what lets the caller persist LastSeen without a second
// identity pass.
func TestDiffAssignsIDsToInputs(t *testing.T) {
	prev := []Finding{finding("a", SeverityHigh), finding("b", SeverityLow)}
	cur := []Finding{finding("b", SeverityLow), finding("c", SeverityCritical)}
	for _, f := range append(append([]Finding(nil), prev...), cur...) {
		if f.ID != "" {
			t.Fatalf("fixture finding %q already had an ID", f.RuleID)
		}
	}

	Diff(prev, cur)

	for i := range prev {
		if prev[i].ID != prev[i].ComputeID() {
			t.Errorf("prev[%d] ID = %q, want the computed %q", i, prev[i].ID, prev[i].ComputeID())
		}
	}
	for i := range cur {
		if cur[i].ID != cur[i].ComputeID() {
			t.Errorf("cur[%d] ID = %q, want the computed %q", i, cur[i].ID, cur[i].ComputeID())
		}
	}
}

// TestDiffHonorsExplicitIDs proves identity comes from the ID field, so an
// adapter that supplies its own stable ID controls diffing.
func TestDiffHonorsExplicitIDs(t *testing.T) {
	prev := []Finding{{ID: "stable-1", RuleID: "a"}}
	// Same explicit ID, completely different key fields: still unchanged.
	cur := []Finding{{ID: "stable-1", RuleID: "b", ResourceARN: "arn:aws:s3:::other"}}

	delta := Diff(prev, cur)
	if len(delta.Unchanged) != 1 || len(delta.New) != 0 || len(delta.Resolved) != 0 {
		t.Fatalf("delta = %+v, want exactly one unchanged finding", delta)
	}
	if delta.Unchanged[0].RuleID != "b" {
		t.Fatalf("Unchanged carries RuleID %q, want the current scan's %q", delta.Unchanged[0].RuleID, "b")
	}
}

func TestDeltaEmpty(t *testing.T) {
	f := finding("a", SeverityHigh)
	tests := []struct {
		name  string
		delta Delta
		want  bool
	}{
		{"zero delta", Delta{}, true},
		{"only unchanged", Delta{Unchanged: []Finding{f}}, true},
		{"has new", Delta{New: []Finding{f}}, false},
		{"has resolved", Delta{Resolved: []Finding{f}}, false},
		{"new and resolved", Delta{New: []Finding{f}, Resolved: []Finding{f}}, false},
		{"new plus unchanged", Delta{New: []Finding{f}, Unchanged: []Finding{f}}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.delta.Empty(); got != tt.want {
				t.Fatalf("Empty() = %v, want %v", got, tt.want)
			}
		})
	}
}
