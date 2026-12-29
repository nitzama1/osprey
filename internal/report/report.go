// Package report renders a completed scan into the two artifacts promised by
// the MVP scope: a self-contained single-file HTML report and an OCSF-aligned
// JSON export.
//
// The package is deliberately decoupled from the engine. It imports only
// internal/model and the standard library, and owns its own view model
// (Combination, AttackPath) which the CLI adapts engine output into. Rules,
// privesc, graph and store must never appear in this package's import list:
// report is a leaf, so rendering can never drag the scanning machinery — or its
// I/O — into a caller that only wants to print.
package report

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/nitzama1/osprey/internal/model"
)

// SchemaVersion identifies the JSON export shape. Consumers pin on it; any
// breaking change to the envelope bumps it.
const SchemaVersion = "osprey.report/v1"

// Report is everything a rendered artifact needs. Findings are the raw scanner
// output; Combinations and Paths are the correlated results that justify the
// product, so both writers surface them ahead of the finding list.
type Report struct {
	GeneratedAt  time.Time            `json:"generated_at"`
	Tool         string               `json:"tool"`
	Version      string               `json:"version"`
	Account      string               `json:"account"`
	Target       string               `json:"target"`
	Partial      bool                 `json:"partial"`
	Errors       []model.ScannerError `json:"errors"`
	Findings     []model.Finding      `json:"findings"`
	Combinations []Combination        `json:"combinations"`
	Paths        []AttackPath         `json:"attack_paths"`
}

// Combination is one deterministic toxic-combination rule match: several
// individually-tolerable signals that are exploitable together.
type Combination struct {
	RuleID      string         `json:"rule_id"`
	Title       string         `json:"title"`
	Severity    model.Severity `json:"severity"`
	Description string         `json:"description"`
	Remediation string         `json:"remediation"`
	Resources   []string       `json:"resources"`
	Evidence    []string       `json:"evidence"`
}

// AttackPath is one privilege-escalation route from a principal to a target,
// rendered as the ordered steps an attacker would take.
type AttackPath struct {
	TechniqueID string         `json:"technique_id"`
	Technique   string         `json:"technique"`
	Severity    model.Severity `json:"severity"`
	Principal   string         `json:"principal"`
	Target      string         `json:"target"`
	Steps       []string       `json:"steps"`
}

// SeverityCount is one row of the severity histogram.
type SeverityCount struct {
	Severity model.Severity `json:"severity"`
	Count    int            `json:"count"`
}

// Summary is the finding histogram, ordered most urgent first. It is computed
// once and shared by both writers so the HTML headline and the JSON export can
// never disagree.
type Summary struct {
	Total  int             `json:"total"`
	Counts []SeverityCount `json:"counts"`
}

// summarize tallies findings, emitting only severities that actually occur:
// a report should not pad its headline with zeroes.
func summarize(findings []model.Finding) Summary {
	var tally [int(model.SeverityCritical) + 1]int
	for i := range findings {
		s := findings[i].Severity
		if int(s) >= len(tally) {
			s = model.SeverityUnknown
		}
		tally[s]++
	}

	sum := Summary{Total: len(findings)}
	for s := model.SeverityCritical; ; s-- {
		if tally[s] > 0 {
			sum.Counts = append(sum.Counts, SeverityCount{Severity: s, Count: tally[s]})
		}
		if s == model.SeverityUnknown {
			break
		}
	}
	return sum
}

// prepare normalizes a report for rendering: findings and correlated results
// are sorted most-urgent-first, IDs are filled, and no slice is nil. Both
// writers go through it, so HTML and JSON always present the same ordering and
// JSON consumers never have to distinguish null from empty.
//
// r is taken by value and its slices are cloned, so the caller's data is left
// untouched.
func prepare(r Report) Report {
	r.Errors = nonNil(slices.Clone(r.Errors))

	r.Findings = nonNil(slices.Clone(r.Findings))
	for i := range r.Findings {
		r.Findings[i].EnsureID()
	}
	slices.SortStableFunc(r.Findings, compareFindings)

	r.Combinations = nonNil(slices.Clone(r.Combinations))
	for i := range r.Combinations {
		r.Combinations[i].Resources = nonNil(r.Combinations[i].Resources)
		r.Combinations[i].Evidence = nonNil(r.Combinations[i].Evidence)
	}
	slices.SortStableFunc(r.Combinations, func(a, b Combination) int {
		if c := cmp.Compare(b.Severity, a.Severity); c != 0 {
			return c
		}
		return strings.Compare(a.RuleID, b.RuleID)
	})

	r.Paths = nonNil(slices.Clone(r.Paths))
	for i := range r.Paths {
		r.Paths[i].Steps = nonNil(r.Paths[i].Steps)
	}
	slices.SortStableFunc(r.Paths, func(a, b AttackPath) int {
		if c := cmp.Compare(b.Severity, a.Severity); c != 0 {
			return c
		}
		if c := strings.Compare(a.Principal, b.Principal); c != 0 {
			return c
		}
		return strings.Compare(a.TechniqueID, b.TechniqueID)
	})

	return r
}

// compareFindings orders severity-descending, then groups a severity band by
// resource so a reader scanning the table sees one resource's problems together.
// The ID tiebreak keeps the order total, hence the output byte-stable.
func compareFindings(a, b model.Finding) int {
	if c := cmp.Compare(b.Severity, a.Severity); c != 0 {
		return c
	}
	if c := strings.Compare(a.ResourceARN, b.ResourceARN); c != 0 {
		return c
	}
	if c := strings.Compare(a.RuleID, b.RuleID); c != 0 {
		return c
	}
	return strings.Compare(a.ID, b.ID)
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
