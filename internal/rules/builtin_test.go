package rules

import (
	"strings"
	"testing"

	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
)

// minBuiltinRules is the shipped-coverage floor from docs/01-mvp-scope.md: the
// deterministic engine must carry at least fifteen built-in combinations.
const minBuiltinRules = 15

func TestBuiltinRules(t *testing.T) {
	engine, err := Builtin()
	if err != nil {
		t.Fatalf("Builtin: %v", err)
	}
	rules := engine.Rules()
	if len(rules) < minBuiltinRules {
		t.Fatalf("built-in rule count = %d, want at least %d", len(rules), minBuiltinRules)
	}

	seen := make(map[string]bool, len(rules))
	for _, r := range rules {
		if seen[r.ID] {
			t.Errorf("duplicate built-in rule ID %q", r.ID)
		}
		seen[r.ID] = true

		if !strings.HasPrefix(r.ID, "toxic/") {
			t.Errorf("rule %q: built-in IDs are namespaced under toxic/", r.ID)
		}
		if strings.TrimSpace(r.Title) == "" {
			t.Errorf("rule %q: empty title", r.ID)
		}
		if strings.TrimSpace(r.Description) == "" {
			t.Errorf("rule %q: empty description", r.ID)
		}
		if strings.TrimSpace(r.Remediation) == "" {
			t.Errorf("rule %q: empty remediation", r.ID)
		}
		if !r.Severity.Severity().Valid() {
			t.Errorf("rule %q: invalid severity %v", r.ID, r.Severity.Severity())
		}
		if r.Match.empty() {
			t.Errorf("rule %q: empty match block survived validation", r.ID)
		}
	}

	if !seen[flagshipRule] {
		t.Errorf("the flagship combination %q is not shipped", flagshipRule)
	}
}

// TestBuiltinRulesDoNotFireOnAnEmptyAccount guards against a rule whose match
// block is satisfiable by a bare node: those produce noise on every scan.
func TestBuiltinRulesDoNotFireOnAnEmptyAccount(t *testing.T) {
	engine, err := Builtin()
	if err != nil {
		t.Fatalf("Builtin: %v", err)
	}
	// Every node type the built-in rules anchor on, carrying no facts at all:
	// no exposure edge, no grants, no attrs, no findings.
	bare := graph.New()
	for id, kind := range map[string]graph.NodeKind{
		"arn:aws:ec2:us-east-1:1:instance/i-1":  graph.NodeResource,
		"arn:aws:lambda:us-east-1:1:function:f": graph.NodeResource,
		"arn:aws:s3:::bucket":                   graph.NodeResource,
		"arn:aws:rds:us-east-1:1:db:db-1":       graph.NodeResource,
		"arn:aws:sqs:us-east-1:1:queue":         graph.NodeResource,
		"arn:aws:ecr:us-east-1:1:repository/r":  graph.NodeResource,
		"arn:aws:eks:us-east-1:1:cluster/c":     graph.NodeResource,
		"arn:aws:iam::1:role/admin":             graph.NodePrincipal,
		"arn:aws:iam::1:user/u":                 graph.NodePrincipal,
	} {
		bare.AddNode(graph.Node{ID: id, Kind: kind})
	}
	if got := engine.Evaluate(nil, bare); len(got) != 0 {
		t.Fatalf("built-in rules fired on a factless graph: %+v", got)
	}
}

func TestBuiltinSeveritiesAreOrdered(t *testing.T) {
	engine, err := Builtin()
	if err != nil {
		t.Fatalf("Builtin: %v", err)
	}
	g, findings := busyFixture()
	matches := engine.Evaluate(findings, g)
	if len(matches) < 2 {
		t.Fatalf("busy fixture produced %d matches, need at least 2 to check ordering", len(matches))
	}
	prev := model.SeverityCritical
	for _, m := range matches {
		if m.Severity > prev {
			t.Fatalf("match %s severity %v appears after %v", m.RuleID, m.Severity, prev)
		}
		prev = m.Severity
	}
}
