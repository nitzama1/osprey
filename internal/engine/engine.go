// Package engine wires the deterministic analysis pipeline: collected findings
// plus the identity graph go in; privilege-escalation paths and ranked toxic
// combinations come out. Keeping the order of operations in one place is what
// stops the CLI, the Kubernetes worker and the GUI from drifting apart.
//
// The pipeline is deliberately LLM-free. Everything here is reproducible from
// the inputs alone; the AI layer described in docs/03-ai-llm-strategy.md
// consumes this output, it never gates it.
package engine

import (
	"time"

	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
	"github.com/nitzama1/osprey/internal/privesc"
	"github.com/nitzama1/osprey/internal/report"
	"github.com/nitzama1/osprey/internal/rules"
)

// Input is one analysis pass: what was collected, and how well collection went.
type Input struct {
	Target     string
	Findings   []model.Finding
	Graph      *graph.Graph
	Partial    bool
	Errors     []model.ScannerError
	StartedAt  time.Time
	FinishedAt time.Time
}

// Output is the deterministic verdict for one pass.
type Output struct {
	Result  model.Result
	Paths   []privesc.Path
	Matches []rules.Match
}

// Analyze runs the deterministic pipeline in its fixed order: derive
// privilege-escalation paths from the graph, fold them into the finding set as
// native findings, then evaluate the toxic-combination rules over everything.
//
// Escalation paths become ordinary findings on purpose: rules can then join
// them against CSPM and CVE findings without a second, parallel vocabulary.
//
// Running Analyze over its own output changes nothing: the fold drops any
// derived finding the input already carries. That is what makes re-analysis
// safe, and re-analysis is the point — a rule fix reaches scans already on
// disk because the console and `osprey report` analyze stored findings on
// every view rather than reading a rendered report back.
func Analyze(in Input, eng *rules.Engine) Output {
	g := in.Graph
	if g == nil {
		g = graph.New()
	}

	now := time.Now().UTC()
	paths := privesc.Detect(g)

	findings := make([]model.Finding, 0, len(in.Findings)+len(paths))
	findings = append(findings, in.Findings...)
	for i := range paths {
		findings = append(findings, paths[i].Finding())
	}
	// Re-analysis is a first-class path rather than a special case: the console
	// and `osprey report` run this pipeline over the findings a previous pass
	// already stored, so the escalation findings just folded in are usually
	// there twice over. Folding them in regardless counts every escalation
	// twice — in the severity histogram, in the findings list, and in the rule
	// input, where a duplicate can match a combination a second time — which
	// is how a scan recorded as 12 findings renders as 16. Dedup is by the
	// content fingerprint EnsureID derives, and the first copy wins: on the
	// re-analysis path that is the stored one, which carries the first_seen of
	// the scan that first saw the path. A fresh derivation cannot know that
	// date and would reset it to now, turning a finding a customer has been
	// carrying for a month into one that appeared this morning.
	seen := make(map[string]struct{}, len(findings))
	unique := findings[:0]
	for i := range findings {
		if findings[i].FirstSeen.IsZero() {
			findings[i].FirstSeen = now
		}
		if findings[i].LastSeen.IsZero() {
			findings[i].LastSeen = now
		}
		findings[i].EnsureID()
		if _, dup := seen[findings[i].ID]; dup {
			continue
		}
		seen[findings[i].ID] = struct{}{}
		// Compacted in place: the slice was built here a few lines up, so the
		// survivors are written back over it rather than into a second one.
		unique = append(unique, findings[i])
	}
	findings = unique

	var matches []rules.Match
	if eng != nil {
		matches = eng.Evaluate(findings, g)
	}

	started := in.StartedAt
	if started.IsZero() {
		started = now
	}
	finished := in.FinishedAt
	if finished.IsZero() {
		finished = now
	}

	return Output{
		Result: model.Result{
			Findings:   findings,
			Partial:    in.Partial,
			Errors:     in.Errors,
			StartedAt:  started,
			FinishedAt: finished,
		},
		Paths:   paths,
		Matches: matches,
	}
}

// GraphFromFindings builds a resource-only graph from imported findings so the
// pipeline has a consistent shape even without a live cloud collection.
//
// Identity and exposure rules stay dormant against such a graph, and that is
// correct: can-assume, grants and exposes edges are facts that only a real AWS
// collection can establish. Inventing them from finding text would manufacture
// attack paths that do not exist.
func GraphFromFindings(findings []model.Finding) *graph.Graph {
	g := graph.New()
	for i := range findings {
		arn := findings[i].ResourceARN
		if arn == "" {
			continue
		}
		g.AddNode(graph.Node{
			ID:     arn,
			Kind:   graph.NodeResource,
			Type:   findings[i].ResourceType,
			Region: findings[i].Region,
		})
	}
	return g
}

// ToReport adapts engine output into the report package's decoupled view model.
// The adaptation lives here, not in report, so that rendering never depends on
// the analysis engine's internals.
func ToReport(out Output, meta report.Report) report.Report {
	rep := meta
	if rep.GeneratedAt.IsZero() {
		rep.GeneratedAt = time.Now().UTC()
	}
	rep.Partial = out.Result.Partial
	rep.Errors = out.Result.Errors
	rep.Findings = out.Result.Findings

	rep.Combinations = make([]report.Combination, 0, len(out.Matches))
	for i := range out.Matches {
		m := out.Matches[i]
		rep.Combinations = append(rep.Combinations, report.Combination{
			RuleID:      m.RuleID,
			Title:       m.Title,
			Severity:    m.Severity,
			Description: m.Description,
			Remediation: m.Remediation,
			Resources:   m.Resources,
			Evidence:    m.Evidence,
		})
	}

	rep.Paths = make([]report.AttackPath, 0, len(out.Paths))
	for i := range out.Paths {
		p := out.Paths[i]
		steps := make([]string, 0, len(p.Steps))
		for _, s := range p.Steps {
			steps = append(steps, describeStep(s))
		}
		rep.Paths = append(rep.Paths, report.AttackPath{
			TechniqueID: p.TechniqueID,
			Technique:   p.Technique,
			Severity:    p.Severity,
			Principal:   p.Principal,
			Target:      p.Target,
			Steps:       steps,
		})
	}
	return rep
}

func describeStep(s privesc.Step) string {
	line := s.From + " --" + string(s.Via) + "--> " + s.To
	if len(s.Actions) > 0 {
		line += " ["
		for i, a := range s.Actions {
			if i > 0 {
				line += ", "
			}
			line += a
		}
		line += "]"
	}
	if s.Note != "" {
		line += " (" + s.Note + ")"
	}
	return line
}
