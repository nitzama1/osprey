package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// Source identifies which engine produced a finding.
type Source string

const (
	SourceProwler Source = "prowler"
	SourceTrivy   Source = "trivy"
	SourceNative  Source = "native"
)

// Finding is the normalized, OCSF-aligned record every scanner is translated
// into. It is the only finding shape that crosses package boundaries; scanner
// specific structures stay inside their adapter and survive only in Raw.
type Finding struct {
	ID                    string          `json:"id"`
	Source                Source          `json:"source"`
	RuleID                string          `json:"rule_id"`
	Severity              Severity        `json:"severity"`
	ResourceARN           string          `json:"resource_arn"`
	ResourceType          string          `json:"resource_type"`
	Region                string          `json:"region"`
	Title                 string          `json:"title"`
	Description           string          `json:"description"`
	RemediationTemplateID string          `json:"remediation_template_id,omitempty"`
	Raw                   json.RawMessage `json:"raw,omitempty"`
	FirstSeen             time.Time       `json:"first_seen"`
	LastSeen              time.Time       `json:"last_seen"`
}

// Key is the stable identity of a finding across scans: the same rule firing on
// the same resource in the same region is the same finding, even when its
// description or evidence changes. Diffing and de-duplication both key on this.
func (f *Finding) Key() string {
	// Sized to avoid regrowth on the common case.
	b := make([]byte, 0, len(f.Source)+len(f.RuleID)+len(f.Region)+len(f.ResourceARN)+3)
	b = append(b, f.Source...)
	b = append(b, '|')
	b = append(b, f.RuleID...)
	b = append(b, '|')
	b = append(b, f.Region...)
	b = append(b, '|')
	b = append(b, f.ResourceARN...)
	return string(b)
}

// ComputeID derives the deterministic finding ID from Key. It is a truncated
// SHA-256: short enough to read in a report, wide enough that collisions are
// not a practical concern at cloud-account scale.
func (f *Finding) ComputeID() string {
	sum := sha256.Sum256([]byte(f.Key()))
	return hex.EncodeToString(sum[:8])
}

// EnsureID fills ID when a scanner adapter has not set one.
func (f *Finding) EnsureID() {
	if f.ID == "" {
		f.ID = f.ComputeID()
	}
}

// Delta is the result of comparing two scans. Unchanged findings carry the
// current scan's timestamps so callers can persist LastSeen without a re-scan.
type Delta struct {
	New       []Finding `json:"new"`
	Resolved  []Finding `json:"resolved"`
	Unchanged []Finding `json:"unchanged"`
}

// Empty reports whether nothing appeared and nothing was fixed. The K8s worker
// alerts only when this is false.
func (d Delta) Empty() bool { return len(d.New) == 0 && len(d.Resolved) == 0 }

// Diff compares a previous scan against the current one by finding identity.
// Findings present only in cur are New, present only in prev are Resolved.
func Diff(prev, cur []Finding) Delta {
	prevByID := make(map[string]int, len(prev))
	for i := range prev {
		prev[i].EnsureID()
		prevByID[prev[i].ID] = i
	}

	delta := Delta{}
	curIDs := make(map[string]struct{}, len(cur))
	for i := range cur {
		cur[i].EnsureID()
		curIDs[cur[i].ID] = struct{}{}
		if _, ok := prevByID[cur[i].ID]; ok {
			delta.Unchanged = append(delta.Unchanged, cur[i])
		} else {
			delta.New = append(delta.New, cur[i])
		}
	}
	for i := range prev {
		if _, ok := curIDs[prev[i].ID]; !ok {
			delta.Resolved = append(delta.Resolved, prev[i])
		}
	}
	return delta
}
