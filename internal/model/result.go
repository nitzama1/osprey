package model

import "time"

// ScannerError records why one scanner failed without aborting the run. A scan
// that hits any of these is reported as partial rather than silently short.
type ScannerError struct {
	Scanner string `json:"scanner"`
	Stage   string `json:"stage"`
	Err     string `json:"error"`
	Stderr  string `json:"stderr,omitempty"`
}

// Result is the output of a scan: findings plus an honest record of what did
// not work. Partial is sticky — once a scanner fails, the run is partial even
// if every later scanner succeeds.
type Result struct {
	Findings   []Finding      `json:"findings"`
	Partial    bool           `json:"partial"`
	Errors     []ScannerError `json:"errors,omitempty"`
	StartedAt  time.Time      `json:"started_at"`
	FinishedAt time.Time      `json:"finished_at"`
}

// AddError appends a scanner failure and marks the result partial.
func (r *Result) AddError(scanner, stage string, err error, stderr string) {
	if err == nil {
		return
	}
	r.Partial = true
	r.Errors = append(r.Errors, ScannerError{
		Scanner: scanner,
		Stage:   stage,
		Err:     err.Error(),
		Stderr:  stderr,
	})
}

// Add appends findings, assigning IDs to any that lack one.
func (r *Result) Add(findings ...Finding) {
	for i := range findings {
		findings[i].EnsureID()
		r.Findings = append(r.Findings, findings[i])
	}
}

// Merge folds another result into r, preserving partial state and errors.
func (r *Result) Merge(other Result) {
	r.Findings = append(r.Findings, other.Findings...)
	r.Errors = append(r.Errors, other.Errors...)
	r.Partial = r.Partial || other.Partial
	if r.StartedAt.IsZero() || (!other.StartedAt.IsZero() && other.StartedAt.Before(r.StartedAt)) {
		r.StartedAt = other.StartedAt
	}
	if other.FinishedAt.After(r.FinishedAt) {
		r.FinishedAt = other.FinishedAt
	}
}

// CountBySeverity tallies findings for report headlines.
func (r *Result) CountBySeverity() map[Severity]int {
	counts := make(map[Severity]int, 6)
	for i := range r.Findings {
		counts[r.Findings[i].Severity]++
	}
	return counts
}
