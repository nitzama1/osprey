package model

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

var (
	t10 = time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	t11 = time.Date(2026, 3, 1, 11, 0, 0, 0, time.UTC)
	t12 = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	t13 = time.Date(2026, 3, 1, 13, 0, 0, 0, time.UTC)
)

func TestResultAddError(t *testing.T) {
	t.Run("nil error is a no-op", func(t *testing.T) {
		var r Result
		r.AddError("prowler", "run", nil, "some stderr")
		if r.Partial {
			t.Error("Partial = true after a nil error; a nil error is not a failure")
		}
		if len(r.Errors) != 0 {
			t.Errorf("Errors = %+v, want none", r.Errors)
		}
	})

	t.Run("records the failure and marks the run partial", func(t *testing.T) {
		var r Result
		r.AddError("trivy", "parse", errors.New("invalid json"), "panic: boom")
		if !r.Partial {
			t.Error("Partial = false after a scanner failure, want true")
		}
		want := []ScannerError{{Scanner: "trivy", Stage: "parse", Err: "invalid json", Stderr: "panic: boom"}}
		if !reflect.DeepEqual(r.Errors, want) {
			t.Fatalf("Errors = %+v, want %+v", r.Errors, want)
		}
	})

	t.Run("appends in order", func(t *testing.T) {
		var r Result
		r.AddError("prowler", "install", errors.New("checksum mismatch"), "")
		r.AddError("trivy", "run", errors.New("exit status 2"), "err")
		if len(r.Errors) != 2 {
			t.Fatalf("len(Errors) = %d, want 2", len(r.Errors))
		}
		if r.Errors[0].Scanner != "prowler" || r.Errors[1].Scanner != "trivy" {
			t.Fatalf("Errors out of order: %+v", r.Errors)
		}
	})

	t.Run("partial is sticky across later successes", func(t *testing.T) {
		var r Result
		r.AddError("prowler", "run", errors.New("boom"), "")
		// A later scanner succeeding (nil error) must not clear Partial.
		r.AddError("trivy", "run", nil, "")
		r.Add(Finding{Source: SourceTrivy, RuleID: "CVE-2024-0001"})
		if !r.Partial {
			t.Error("Partial was cleared by a later successful scanner, want it sticky")
		}
	})
}

func TestResultAdd(t *testing.T) {
	t.Run("fills missing IDs and keeps supplied ones", func(t *testing.T) {
		var r Result
		supplied := baseFinding()
		supplied.ID = "adapter-supplied"
		missing := baseFinding()
		missing.RuleID = "s3_bucket_versioning"

		r.Add(supplied, missing)

		if len(r.Findings) != 2 {
			t.Fatalf("len(Findings) = %d, want 2", len(r.Findings))
		}
		if r.Findings[0].ID != "adapter-supplied" {
			t.Errorf("Findings[0].ID = %q, want the supplied %q", r.Findings[0].ID, "adapter-supplied")
		}
		if r.Findings[1].ID == "" {
			t.Error("Findings[1].ID is empty; Add must assign one")
		}
		if want := r.Findings[1].ComputeID(); r.Findings[1].ID != want {
			t.Errorf("Findings[1].ID = %q, want the computed %q", r.Findings[1].ID, want)
		}
	})

	t.Run("no arguments is a no-op", func(t *testing.T) {
		var r Result
		r.Add()
		if r.Findings != nil {
			t.Fatalf("Findings = %+v, want nil", r.Findings)
		}
	})

	t.Run("appends across calls preserving order", func(t *testing.T) {
		var r Result
		r.Add(finding("a", SeverityHigh))
		r.Add(finding("b", SeverityLow), finding("c", SeverityCritical))
		if got := ruleIDs(r.Findings); !equalRules(r.Findings, []string{"a", "b", "c"}) {
			t.Fatalf("Findings = %v, want [a b c]", got)
		}
	})

	t.Run("does not touch Partial", func(t *testing.T) {
		var r Result
		r.Add(finding("a", SeverityCritical))
		if r.Partial {
			t.Error("Partial = true after adding findings, want false")
		}
	})
}

func TestResultMerge(t *testing.T) {
	someErr := ScannerError{Scanner: "prowler", Stage: "run", Err: "boom"}
	otherErr := ScannerError{Scanner: "trivy", Stage: "parse", Err: "bad json"}

	tests := []struct {
		name           string
		r, other       Result
		wantPartial    bool
		wantFindings   int
		wantErrors     []ScannerError
		wantStarted    time.Time
		wantFinished   time.Time
		wantStartedNil bool
	}{
		{
			name:         "empty into empty",
			wantPartial:  false,
			wantFindings: 0,
		},
		{
			name:         "partial is inherited from other",
			r:            Result{StartedAt: t11, FinishedAt: t12},
			other:        Result{Partial: true, Errors: []ScannerError{someErr}, StartedAt: t11, FinishedAt: t12},
			wantPartial:  true,
			wantErrors:   []ScannerError{someErr},
			wantStarted:  t11,
			wantFinished: t12,
		},
		{
			name:         "partial survives a clean other",
			r:            Result{Partial: true, Errors: []ScannerError{someErr}, StartedAt: t11, FinishedAt: t12},
			other:        Result{StartedAt: t11, FinishedAt: t12},
			wantPartial:  true,
			wantErrors:   []ScannerError{someErr},
			wantStarted:  t11,
			wantFinished: t12,
		},
		{
			name:         "errors concatenate in receiver-then-other order",
			r:            Result{Partial: true, Errors: []ScannerError{someErr}, StartedAt: t11, FinishedAt: t12},
			other:        Result{Partial: true, Errors: []ScannerError{otherErr}, StartedAt: t11, FinishedAt: t12},
			wantPartial:  true,
			wantErrors:   []ScannerError{someErr, otherErr},
			wantStarted:  t11,
			wantFinished: t12,
		},
		{
			name:         "earlier other start widens the window",
			r:            Result{StartedAt: t11, FinishedAt: t12},
			other:        Result{StartedAt: t10, FinishedAt: t12},
			wantStarted:  t10,
			wantFinished: t12,
		},
		{
			name:         "later other start does not shrink the window",
			r:            Result{StartedAt: t11, FinishedAt: t12},
			other:        Result{StartedAt: t12, FinishedAt: t12},
			wantStarted:  t11,
			wantFinished: t12,
		},
		{
			name:         "later other finish widens the window",
			r:            Result{StartedAt: t11, FinishedAt: t12},
			other:        Result{StartedAt: t11, FinishedAt: t13},
			wantStarted:  t11,
			wantFinished: t13,
		},
		{
			name:         "earlier other finish does not shrink the window",
			r:            Result{StartedAt: t11, FinishedAt: t13},
			other:        Result{StartedAt: t11, FinishedAt: t12},
			wantStarted:  t11,
			wantFinished: t13,
		},
		{
			name:         "zero receiver adopts other's window",
			r:            Result{},
			other:        Result{StartedAt: t11, FinishedAt: t12},
			wantStarted:  t11,
			wantFinished: t12,
		},
		{
			// The receiver already has a window and other is a zero-valued
			// Result: a naive min() would rewind StartedAt to the zero time.
			name:         "zero other must not rewind the receiver's start",
			r:            Result{StartedAt: t11, FinishedAt: t12},
			other:        Result{},
			wantStarted:  t11,
			wantFinished: t12,
		},
		{
			name:           "both zero stays zero",
			r:              Result{},
			other:          Result{},
			wantStartedNil: true,
		},
		{
			name:         "other with only a finish time",
			r:            Result{StartedAt: t11, FinishedAt: t12},
			other:        Result{FinishedAt: t13},
			wantStarted:  t11,
			wantFinished: t13,
		},
		{
			name:         "zero receiver with only other's finish time",
			r:            Result{},
			other:        Result{FinishedAt: t13},
			wantFinished: t13,
			// StartedAt stays zero because other never started either.
			wantStartedNil: true,
		},
		{
			name:         "findings concatenate",
			r:            Result{Findings: []Finding{finding("a", SeverityHigh)}, StartedAt: t11, FinishedAt: t12},
			other:        Result{Findings: []Finding{finding("b", SeverityLow), finding("c", SeverityCritical)}, StartedAt: t11, FinishedAt: t12},
			wantFindings: 3,
			wantStarted:  t11,
			wantFinished: t12,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := tt.r
			r.Merge(tt.other)

			if r.Partial != tt.wantPartial {
				t.Errorf("Partial = %v, want %v", r.Partial, tt.wantPartial)
			}
			if tt.wantFindings != 0 || len(r.Findings) != 0 {
				if len(r.Findings) != tt.wantFindings {
					t.Errorf("len(Findings) = %d, want %d", len(r.Findings), tt.wantFindings)
				}
			}
			if len(tt.wantErrors) != 0 || len(r.Errors) != 0 {
				if !reflect.DeepEqual(r.Errors, tt.wantErrors) {
					t.Errorf("Errors = %+v, want %+v", r.Errors, tt.wantErrors)
				}
			}
			if tt.wantStartedNil {
				if !r.StartedAt.IsZero() {
					t.Errorf("StartedAt = %v, want the zero time", r.StartedAt)
				}
			} else if !r.StartedAt.Equal(tt.wantStarted) {
				t.Errorf("StartedAt = %v, want %v", r.StartedAt, tt.wantStarted)
			}
			if tt.wantFinished.IsZero() {
				if !r.FinishedAt.IsZero() {
					t.Errorf("FinishedAt = %v, want the zero time", r.FinishedAt)
				}
			} else if !r.FinishedAt.Equal(tt.wantFinished) {
				t.Errorf("FinishedAt = %v, want %v", r.FinishedAt, tt.wantFinished)
			}
		})
	}
}

// TestResultMergeIsAssociativeOverTheWindow folds three scanner results in the
// order the engine actually uses and checks the window spans all of them.
func TestResultMergeChain(t *testing.T) {
	total := Result{}
	parts := []Result{
		{Findings: []Finding{finding("a", SeverityHigh)}, StartedAt: t12, FinishedAt: t13},
		{Findings: []Finding{finding("b", SeverityLow)}, Partial: true, Errors: []ScannerError{{Scanner: "trivy", Err: "boom"}}, StartedAt: t10, FinishedAt: t11},
		{Findings: []Finding{finding("c", SeverityCritical)}, StartedAt: t11, FinishedAt: t12},
	}
	for _, p := range parts {
		total.Merge(p)
	}

	if !total.Partial {
		t.Error("Partial = false, want true (one part failed)")
	}
	if len(total.Errors) != 1 {
		t.Errorf("len(Errors) = %d, want 1", len(total.Errors))
	}
	if !equalRules(total.Findings, []string{"a", "b", "c"}) {
		t.Errorf("Findings = %v, want [a b c]", ruleIDs(total.Findings))
	}
	if !total.StartedAt.Equal(t10) {
		t.Errorf("StartedAt = %v, want the earliest %v", total.StartedAt, t10)
	}
	if !total.FinishedAt.Equal(t13) {
		t.Errorf("FinishedAt = %v, want the latest %v", total.FinishedAt, t13)
	}
}

func TestResultCountBySeverity(t *testing.T) {
	t.Run("empty result", func(t *testing.T) {
		var r Result
		if got := r.CountBySeverity(); len(got) != 0 {
			t.Fatalf("CountBySeverity() = %v, want an empty map", got)
		}
	})

	t.Run("tallies every level including unknown", func(t *testing.T) {
		var r Result
		r.Add(
			finding("a", SeverityCritical),
			finding("b", SeverityCritical),
			finding("c", SeverityHigh),
			finding("d", SeverityMedium),
			finding("e", SeverityLow),
			finding("f", SeverityInfo),
			finding("g", SeverityUnknown),
			finding("h", SeverityUnknown),
		)

		want := map[Severity]int{
			SeverityCritical: 2,
			SeverityHigh:     1,
			SeverityMedium:   1,
			SeverityLow:      1,
			SeverityInfo:     1,
			SeverityUnknown:  2,
		}
		if got := r.CountBySeverity(); !reflect.DeepEqual(got, want) {
			t.Fatalf("CountBySeverity() = %v, want %v", got, want)
		}
	})

	t.Run("absent levels are absent from the map", func(t *testing.T) {
		var r Result
		r.Add(finding("a", SeverityHigh))
		got := r.CountBySeverity()
		if _, ok := got[SeverityCritical]; ok {
			t.Errorf("CountBySeverity() has a critical entry with no critical findings: %v", got)
		}
		if got[SeverityHigh] != 1 {
			t.Errorf("CountBySeverity()[high] = %d, want 1", got[SeverityHigh])
		}
	})
}
