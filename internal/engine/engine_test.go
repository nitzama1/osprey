package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
	"github.com/nitzama1/osprey/internal/report"
	"github.com/nitzama1/osprey/internal/rules"
)

const (
	instanceARN = "arn:aws:ec2:us-east-1:111122223333:instance/i-0abcdef"
	appRoleARN  = "arn:aws:iam::111122223333:role/app-server"
	imageRef    = "111122223333.dkr.ecr.us-east-1.amazonaws.com/api:latest"
)

// exploitableAccount builds the motivating scenario from docs/01-mvp-scope.md:
// an internet-facing EC2 instance whose role can pass any role, running an
// image with a critical CVE. Three individually-unremarkable facts that are
// only dangerous together — which is the entire product thesis.
func exploitableAccount() (*graph.Graph, []model.Finding) {
	g := graph.New()
	g.AddNode(graph.Node{
		ID:     instanceARN,
		Kind:   graph.NodeResource,
		Type:   "AWS::EC2::Instance",
		Name:   "api-1",
		Region: "us-east-1",
		Attrs:  map[string]string{"image": imageRef},
	})
	g.AddNode(graph.Node{ID: appRoleARN, Kind: graph.NodePrincipal, Type: "AWS::IAM::Role", Name: "app-server"})
	g.AddEdge(graph.Edge{From: instanceARN, To: appRoleARN, Kind: graph.EdgeCanAssume})
	g.AddEdge(graph.Edge{
		From:    appRoleARN,
		To:      "*",
		Kind:    graph.EdgeGrants,
		Actions: []string{"iam:PassRole", "ec2:RunInstances"},
	})
	g.AddEdge(graph.Edge{From: instanceARN, To: graph.Internet, Kind: graph.EdgeExposes})

	findings := []model.Finding{{
		Source:       model.SourceTrivy,
		RuleID:       "CVE-2024-3094",
		Severity:     model.SeverityCritical,
		ResourceARN:  imageRef,
		ResourceType: "container-image",
	}}
	return g, findings
}

// TestAnalyzeCorrelatesAcrossSignals is the pipeline's reason to exist: neither
// the CVE nor the IAM grant is a finding worth paging anyone about, but the
// join of exposure, identity and vulnerability is. It must survive refactors of
// the ordering inside Analyze.
func TestAnalyzeCorrelatesAcrossSignals(t *testing.T) {
	g, findings := exploitableAccount()
	engine, err := rules.Builtin()
	if err != nil {
		t.Fatalf("rules.Builtin: %v", err)
	}

	out := Analyze(Input{Target: "test", Findings: findings, Graph: g}, engine)

	const wantRule = "toxic/exposed-ec2-passrole-critical-image-cve"
	var matched *rules.Match
	for i := range out.Matches {
		if out.Matches[i].RuleID == wantRule {
			matched = &out.Matches[i]
			break
		}
	}
	if matched == nil {
		ids := make([]string, 0, len(out.Matches))
		for _, m := range out.Matches {
			ids = append(ids, m.RuleID)
		}
		t.Fatalf("flagship rule %s did not fire; matches: %v", wantRule, ids)
	}
	if matched.Severity != model.SeverityCritical {
		t.Errorf("flagship severity = %s, want critical", matched.Severity)
	}
	if len(matched.Evidence) == 0 {
		t.Error("flagship match carries no evidence; the report and the LLM prompt both depend on it")
	}

	// The same grant is a privilege-escalation primitive, so the native
	// detector must independently report it.
	if len(out.Paths) == 0 {
		t.Fatal("expected at least one privilege-escalation path from iam:PassRole + ec2:RunInstances")
	}
}

// TestAnalyzeCorrelatesRealTrivyResourceARNs is a regression test for a
// cross-package integration defect: the Trivy adapter reports a vulnerability
// against "<image>/<package>" so two CVEs in two packages stay distinct
// findings, while the rule engine joined the image attribute by exact ARN
// equality. Each choice was defensible alone; together they meant the product's
// flagship combination could never fire on real scanner output, only on
// idealized fixtures. The join is now containment-aware.
func TestAnalyzeCorrelatesRealTrivyResourceARNs(t *testing.T) {
	g, _ := exploitableAccount()
	engine, err := rules.Builtin()
	if err != nil {
		t.Fatalf("rules.Builtin: %v", err)
	}

	// Exactly the shape internal/scanner produces for a container image.
	findings := []model.Finding{{
		Source:       model.SourceTrivy,
		RuleID:       "CVE-2024-3094",
		Severity:     model.SeverityCritical,
		ResourceARN:  imageRef + "/openssl",
		ResourceType: "container-image",
	}}

	out := Analyze(Input{Findings: findings, Graph: g}, engine)

	const wantRule = "toxic/exposed-ec2-passrole-critical-image-cve"
	for _, m := range out.Matches {
		if m.RuleID == wantRule {
			return
		}
	}
	t.Fatalf("flagship rule did not fire against a realistic Trivy ResourceARN (%s); "+
		"the image join must treat the package as a sub-resource", findings[0].ResourceARN)
}

// TestAnalyzeFoldsPathsIntoFindings pins the cross-package decision that
// escalation paths re-enter the pipeline as ordinary native findings, which is
// what lets YAML rules join against them without a second vocabulary.
func TestAnalyzeFoldsPathsIntoFindings(t *testing.T) {
	g, findings := exploitableAccount()
	before := len(findings)

	out := Analyze(Input{Findings: findings, Graph: g}, nil)

	if len(out.Result.Findings) <= before {
		t.Fatalf("findings after analyze = %d, want more than the %d inputs", len(out.Result.Findings), before)
	}

	var native int
	for _, f := range out.Result.Findings {
		if f.Source != model.SourceNative {
			continue
		}
		native++
		if !strings.HasPrefix(f.RuleID, "privesc/") {
			t.Errorf("native finding rule ID = %q, want a privesc/ prefix", f.RuleID)
		}
		if f.ID == "" {
			t.Error("native finding has no ID; diffing across scans would break")
		}
	}
	if native != len(out.Paths) {
		t.Errorf("folded %d native findings for %d paths", native, len(out.Paths))
	}
}

// TestAnalyzeIsIdempotentOverStoredFindings defends the property the console
// and `osprey report` rely on: both re-run this pipeline over the findings a
// scan already stored, and those include the escalation findings the first pass
// folded in. Without the dedup in Analyze the second pass appends them again,
// so a scan recorded as 12 findings renders as 16, every escalation path shows
// up twice in the list, and a toxic-combination rule can match the duplicate a
// second time. The reset first_seen is the quieter half of the same bug: a
// problem the customer has carried for a month is reported as new.
func TestAnalyzeIsIdempotentOverStoredFindings(t *testing.T) {
	g, findings := exploitableAccount()
	eng, err := rules.Builtin()
	if err != nil {
		t.Fatalf("rules.Builtin: %v", err)
	}

	first := Analyze(Input{Target: "test", Findings: findings, Graph: g}, eng)
	if len(first.Paths) == 0 {
		t.Fatal("fixture produced no escalation path, so there is nothing to fold twice")
	}

	// What the store hands back on the next view: the first pass's own
	// findings, timestamps included.
	stored := make([]model.Finding, len(first.Result.Findings))
	copy(stored, first.Result.Findings)

	second := Analyze(Input{Target: "test", Findings: stored, Graph: g}, eng)

	if len(second.Result.Findings) != len(first.Result.Findings) {
		t.Errorf("re-analysis produced %d findings from the %d it stored",
			len(second.Result.Findings), len(first.Result.Findings))
	}
	if len(second.Matches) != len(first.Matches) {
		t.Errorf("re-analysis found %d toxic combinations, the first pass found %d",
			len(second.Matches), len(first.Matches))
	}

	firstSeen := make(map[string]time.Time, len(first.Result.Findings))
	for _, f := range first.Result.Findings {
		firstSeen[f.ID] = f.FirstSeen
	}
	counts := make(map[string]int, len(second.Result.Findings))
	for _, f := range second.Result.Findings {
		counts[f.ID]++
		if counts[f.ID] > 1 {
			t.Errorf("finding %s (%s) appears %d times", f.ID, f.RuleID, counts[f.ID])
		}
		was, ok := firstSeen[f.ID]
		if !ok {
			t.Errorf("re-analysis invented finding %s (%s)", f.ID, f.RuleID)
			continue
		}
		if !f.FirstSeen.Equal(was) {
			t.Errorf("first_seen for %s moved from %s to %s", f.RuleID, was, f.FirstSeen)
		}
	}
}

func TestAnalyzeTimestamps(t *testing.T) {
	fixed := time.Date(2020, 3, 1, 12, 0, 0, 0, time.UTC)

	out := Analyze(Input{Findings: []model.Finding{
		{Source: model.SourceProwler, RuleID: "a", ResourceARN: "arn:a"},
		{Source: model.SourceProwler, RuleID: "b", ResourceARN: "arn:b", FirstSeen: fixed, LastSeen: fixed},
	}}, nil)

	for _, f := range out.Result.Findings {
		switch f.RuleID {
		case "a":
			if f.FirstSeen.IsZero() || f.LastSeen.IsZero() {
				t.Error("unset timestamps were not filled")
			}
		case "b":
			// A known sighting must never be overwritten, or every rescan
			// would reset how long a problem has been open.
			if !f.FirstSeen.Equal(fixed) || !f.LastSeen.Equal(fixed) {
				t.Errorf("existing timestamps overwritten: %s / %s", f.FirstSeen, f.LastSeen)
			}
		}
	}
	if out.Result.StartedAt.IsZero() || out.Result.FinishedAt.IsZero() {
		t.Error("result window not populated")
	}
}

func TestAnalyzeToleratesMissingInputs(t *testing.T) {
	out := Analyze(Input{}, nil)
	if len(out.Matches) != 0 || len(out.Paths) != 0 {
		t.Errorf("empty input produced %d matches and %d paths", len(out.Matches), len(out.Paths))
	}
	if out.Result.Partial {
		t.Error("empty input should not be reported as a partial scan")
	}
}

// TestGraphFromFindingsInventsNoRelationships guards the honesty property in
// the function's doc comment: imported findings may create resource nodes, but
// never identity or exposure edges. Fabricating those would manufacture attack
// paths that do not exist in the customer's account.
func TestGraphFromFindingsInventsNoRelationships(t *testing.T) {
	g := GraphFromFindings([]model.Finding{
		{ResourceARN: "arn:a", ResourceType: "AWS::S3::Bucket", Region: "us-east-1"},
		{ResourceARN: "arn:a", ResourceType: "AWS::S3::Bucket", Region: "us-east-1"},
		{ResourceARN: "arn:b", ResourceType: "AWS::EC2::Instance"},
		{ResourceARN: ""},
	})

	if got := g.NodeCount(); got != 2 {
		t.Errorf("NodeCount = %d, want 2 (duplicates collapsed, blank ARN skipped)", got)
	}
	if got := g.EdgeCount(); got != 0 {
		t.Errorf("EdgeCount = %d, want 0: no edge is inferable from a finding alone", got)
	}
	if g.IsInternetExposed("arn:a") {
		t.Error("imported finding must not imply internet exposure")
	}
	node, ok := g.Node("arn:a")
	if !ok {
		t.Fatal("resource node missing")
	}
	if node.Kind != graph.NodeResource || node.Type != "AWS::S3::Bucket" {
		t.Errorf("node = %+v, want a typed resource node", node)
	}
}

func TestToReportAdaptsEngineOutput(t *testing.T) {
	g, findings := exploitableAccount()
	engine, err := rules.Builtin()
	if err != nil {
		t.Fatalf("rules.Builtin: %v", err)
	}
	out := Analyze(Input{Findings: findings, Graph: g}, engine)

	rep := ToReport(out, report.Report{Tool: "osprey", Target: "acct"})

	if rep.Tool != "osprey" || rep.Target != "acct" {
		t.Errorf("caller metadata lost: %+v", rep)
	}
	if rep.GeneratedAt.IsZero() {
		t.Error("GeneratedAt not set")
	}
	if len(rep.Combinations) != len(out.Matches) {
		t.Errorf("combinations = %d, want %d", len(rep.Combinations), len(out.Matches))
	}
	if len(rep.Paths) != len(out.Paths) {
		t.Errorf("paths = %d, want %d", len(rep.Paths), len(out.Paths))
	}
	if len(rep.Findings) != len(out.Result.Findings) {
		t.Errorf("findings = %d, want %d", len(rep.Findings), len(out.Result.Findings))
	}

	for _, p := range rep.Paths {
		for _, step := range p.Steps {
			if !strings.Contains(step, "-->") {
				t.Errorf("step %q is not human-readable", step)
			}
		}
	}
}

func TestToReportPreservesExplicitGeneratedAt(t *testing.T) {
	fixed := time.Date(2021, 6, 1, 0, 0, 0, 0, time.UTC)
	rep := ToReport(Output{}, report.Report{GeneratedAt: fixed})
	if !rep.GeneratedAt.Equal(fixed) {
		t.Errorf("GeneratedAt = %s, want %s", rep.GeneratedAt, fixed)
	}
}
