package privesc

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
)

const (
	userDev   = "arn:aws:iam::111122223333:user/dev"
	userOps   = "arn:aws:iam::111122223333:user/ops"
	roleApp   = "arn:aws:iam::111122223333:role/app"
	roleAdmin = "arn:aws:iam::111122223333:role/admin"
	polTeam   = "arn:aws:iam::111122223333:policy/team"
	bucket    = "arn:aws:s3:::osprey-assets"
	anyRes    = "*"
)

func principalNode(g *graph.Graph, ids ...string) {
	for _, id := range ids {
		g.AddNode(graph.Node{ID: id, Kind: graph.NodePrincipal})
	}
}

func policyNode(g *graph.Graph, ids ...string) {
	for _, id := range ids {
		g.AddNode(graph.Node{ID: id, Kind: graph.NodePolicy})
	}
}

func resourceNode(g *graph.Graph, ids ...string) {
	for _, id := range ids {
		g.AddNode(graph.Node{ID: id, Kind: graph.NodeResource})
	}
}

func grant(g *graph.Graph, from, to string, actions ...string) {
	g.AddEdge(graph.Edge{From: from, To: to, Kind: graph.EdgeGrants, Actions: actions})
}

func assume(g *graph.Graph, from, to string) {
	g.AddEdge(graph.Edge{From: from, To: to, Kind: graph.EdgeCanAssume, Actions: []string{"sts:AssumeRole"}})
}

// summarize projects the parts of a path that are contractual: which technique
// fired, on whom, toward what, and how bad it is.
func summarize(paths []Path) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, fmt.Sprintf("%s %s -> %s (%s)", p.TechniqueID, p.Principal, p.Target, p.Severity))
	}
	return out
}

func TestDetectTechniques(t *testing.T) {
	tests := []struct {
		name  string
		build func(*graph.Graph)
		want  []string
	}{
		{
			name: "passrole with runinstances escalates",
			build: func(g *graph.Graph) {
				principalNode(g, userDev, roleApp)
				grant(g, userDev, roleApp, actionPassRole)
				grant(g, userDev, anyRes, actionRunInstances)
			},
			want: []string{
				"ec2-runinstances-passrole " + userDev + " -> " + roleApp + " (critical)",
			},
		},
		{
			name: "passrole without runinstances is not a path",
			build: func(g *graph.Graph) {
				principalNode(g, userDev, roleApp)
				grant(g, userDev, roleApp, actionPassRole)
				grant(g, userDev, anyRes, "ec2:DescribeInstances")
			},
			want: nil,
		},
		{
			name: "passrole scoped to a non-role resource is not a path",
			build: func(g *graph.Graph) {
				principalNode(g, userDev)
				resourceNode(g, bucket)
				grant(g, userDev, bucket, actionPassRole)
				grant(g, userDev, anyRes, actionRunInstances)
			},
			want: nil,
		},
		{
			name: "passrole with createfunction and invoke is critical",
			build: func(g *graph.Graph) {
				principalNode(g, userDev, roleApp)
				grant(g, userDev, roleApp, actionPassRole)
				grant(g, userDev, anyRes, actionCreateFunction, actionInvokeFunction)
			},
			want: []string{
				"lambda-createfunction-passrole " + userDev + " -> " + roleApp + " (critical)",
			},
		},
		{
			name: "passrole with createfunction but no invoke is high",
			build: func(g *graph.Graph) {
				principalNode(g, userDev, roleApp)
				grant(g, userDev, roleApp, actionPassRole)
				grant(g, userDev, anyRes, actionCreateFunction)
			},
			want: []string{
				"lambda-createfunction-passrole " + userDev + " -> " + roleApp + " (high)",
			},
		},
		{
			name: "invoke alone without createfunction is not a path",
			build: func(g *graph.Graph) {
				principalNode(g, userDev, roleApp)
				grant(g, userDev, roleApp, actionPassRole)
				grant(g, userDev, anyRes, actionInvokeFunction)
			},
			want: nil,
		},
		{
			name: "createpolicyversion on a managed policy escalates",
			build: func(g *graph.Graph) {
				principalNode(g, userDev)
				policyNode(g, polTeam)
				grant(g, userDev, polTeam, actionCreatePolicyVersion)
			},
			want: []string{
				"iam-policy-version " + userDev + " -> " + polTeam + " (critical)",
			},
		},
		{
			name: "setdefaultpolicyversion alone is high not critical",
			build: func(g *graph.Graph) {
				principalNode(g, userDev)
				policyNode(g, polTeam)
				grant(g, userDev, polTeam, actionSetDefaultVersion)
			},
			want: []string{
				"iam-policy-version " + userDev + " -> " + polTeam + " (high)",
			},
		},
		{
			name: "policy version actions scoped to a non-policy resource are not a path",
			build: func(g *graph.Graph) {
				principalNode(g, userDev)
				resourceNode(g, bucket)
				grant(g, userDev, bucket, actionCreatePolicyVersion, actionSetDefaultVersion)
			},
			want: nil,
		},
		{
			name: "read-only policy actions are not a path",
			build: func(g *graph.Graph) {
				principalNode(g, userDev)
				policyNode(g, polTeam)
				grant(g, userDev, polTeam, "iam:GetPolicyVersion", "iam:ListPolicyVersions")
			},
			want: nil,
		},
		{
			name: "attachuserpolicy escalates",
			build: func(g *graph.Graph) {
				principalNode(g, userDev, userOps)
				grant(g, userDev, userOps, actionAttachUserPolicy)
			},
			want: []string{
				"iam-attach-policy " + userDev + " -> " + userOps + " (critical)",
			},
		},
		{
			name: "attach variants collapse into one path per target",
			build: func(g *graph.Graph) {
				principalNode(g, userDev, roleApp)
				grant(g, userDev, roleApp, actionAttachRolePolicy, actionAttachGroupPolicy)
			},
			want: []string{
				"iam-attach-policy " + userDev + " -> " + roleApp + " (critical)",
			},
		},
		{
			name: "attach policy scoped to a non-principal resource is not a path",
			build: func(g *graph.Graph) {
				principalNode(g, userDev)
				resourceNode(g, bucket)
				grant(g, userDev, bucket, actionAttachUserPolicy)
			},
			want: nil,
		},
		{
			name: "listing attached policies is not a path",
			build: func(g *graph.Graph) {
				principalNode(g, userDev, userOps)
				grant(g, userDev, userOps, "iam:ListAttachedUserPolicies")
			},
			want: nil,
		},
		{
			name: "assume role chain reaching an admin role escalates",
			build: func(g *graph.Graph) {
				principalNode(g, userDev, roleApp, roleAdmin)
				assume(g, userDev, roleApp)
				assume(g, roleApp, roleAdmin)
				grant(g, roleAdmin, anyRes, "*")
			},
			// The admin role is itself a wildcard admin, so it keeps one
			// collapsed finding of its own alongside the two chains.
			want: []string{
				"ec2-runinstances-passrole " + roleAdmin + " -> " + anyRes + " (critical)",
				"sts-assume-role-chain " + roleApp + " -> " + roleAdmin + " (critical)",
				"sts-assume-role-chain " + userDev + " -> " + roleAdmin + " (critical)",
			},
		},
		{
			name: "assume role chain to an equally unprivileged role is not a path",
			build: func(g *graph.Graph) {
				principalNode(g, userDev, roleApp, roleAdmin)
				assume(g, userDev, roleApp)
				assume(g, roleApp, roleAdmin)
			},
			want: nil,
		},
		{
			name: "wildcard action patterns are honored",
			build: func(g *graph.Graph) {
				principalNode(g, userDev, roleApp)
				grant(g, userDev, roleApp, "iam:*")
				grant(g, userDev, anyRes, actionRunInstances)
			},
			want: []string{
				"ec2-runinstances-passrole " + userDev + " -> " + roleApp + " (critical)",
				"iam-attach-policy " + userDev + " -> " + roleApp + " (critical)",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := graph.New()
			tc.build(g)
			got := summarize(Detect(g))
			if !reflect.DeepEqual(got, tc.want) && !(len(got) == 0 && len(tc.want) == 0) {
				t.Fatalf("Detect() =\n  %v\nwant\n  %v", got, tc.want)
			}
		})
	}
}

// A principal that already holds "*" on "*" matches every technique. Reporting
// four routes to a privilege it already has is noise; exactly one finding must
// survive, and it must be the strongest by the documented ordering.
func TestWildcardAdminCollapsesToOnePath(t *testing.T) {
	g := graph.New()
	principalNode(g, userDev)
	grant(g, userDev, anyRes, "*")

	got := Detect(g)
	if len(got) != 1 {
		t.Fatalf("Detect() returned %d paths, want 1: %v", len(got), summarize(got))
	}
	if got[0].TechniqueID != TechniqueEC2PassRole || got[0].Severity != model.SeverityCritical {
		t.Fatalf("kept path = %s (%s), want %s (critical)", got[0].TechniqueID, got[0].Severity, TechniqueEC2PassRole)
	}
}

// A non-admin principal that also has a narrower escalation keeps reporting it.
func TestNonAdminIsNotCollapsed(t *testing.T) {
	g := graph.New()
	principalNode(g, userDev, roleApp)
	policyNode(g, polTeam)
	grant(g, userDev, roleApp, actionPassRole, actionAttachRolePolicy)
	grant(g, userDev, anyRes, actionRunInstances)
	grant(g, userDev, polTeam, actionCreatePolicyVersion)

	want := []string{
		"ec2-runinstances-passrole " + userDev + " -> " + roleApp + " (critical)",
		"iam-attach-policy " + userDev + " -> " + roleApp + " (critical)",
		"iam-policy-version " + userDev + " -> " + polTeam + " (critical)",
	}
	if got := summarize(Detect(g)); !reflect.DeepEqual(got, want) {
		t.Fatalf("Detect() =\n  %v\nwant\n  %v", got, want)
	}
}

func TestAssumeChainCycleTerminates(t *testing.T) {
	g := graph.New()
	principalNode(g, userDev, roleApp, roleAdmin)
	// A -> B -> A cycle, with an admin role hanging off the cycle.
	assume(g, roleApp, roleAdmin)
	assume(g, roleAdmin, roleApp)
	assume(g, userDev, roleApp)
	resourceNode(g, bucket)
	// The cycle's far role holds a plain grant the origins lack: enough to
	// outrank them, but not itself an escalation primitive, so the only
	// paths this graph can produce are chains.
	grant(g, roleAdmin, bucket, "s3:GetObject")

	got := Detect(g)
	for _, p := range got {
		if p.Principal == p.Target {
			t.Fatalf("self-referential path emitted: %+v", p)
		}
	}
	seen := make(map[string]struct{}, len(got))
	for _, s := range summarize(got) {
		if _, dup := seen[s]; dup {
			t.Fatalf("duplicate path emitted: %s", s)
		}
		seen[s] = struct{}{}
	}
	want := []string{
		"sts-assume-role-chain " + roleApp + " -> " + roleAdmin + " (medium)",
		"sts-assume-role-chain " + userDev + " -> " + roleAdmin + " (medium)",
	}
	if got := summarize(got); !reflect.DeepEqual(got, want) {
		t.Fatalf("Detect() =\n  %v\nwant\n  %v", got, want)
	}
}

func TestMaxChainDepthIsEnforced(t *testing.T) {
	g := graph.New()
	// origin -> r1 -> ... -> r7, admin privileges only at the far end.
	chain := make([]string, 0, MaxChainDepth+2)
	chain = append(chain, userDev)
	for i := 1; i <= MaxChainDepth+1; i++ {
		chain = append(chain, "arn:aws:iam::111122223333:role/r"+strconv.Itoa(i))
	}
	principalNode(g, chain...)
	for i := range len(chain) - 1 {
		assume(g, chain[i], chain[i+1])
	}
	atDepth, beyondDepth := chain[MaxChainDepth], chain[MaxChainDepth+1]
	grant(g, atDepth, anyRes, "*")
	grant(g, beyondDepth, anyRes, "*")

	var fromOrigin []string
	reachedBeyond := false
	for _, p := range Detect(g) {
		if p.Principal == userDev {
			fromOrigin = append(fromOrigin, p.Target)
			if len(p.Steps) > MaxChainDepth {
				t.Fatalf("path with %d steps exceeds MaxChainDepth=%d", len(p.Steps), MaxChainDepth)
			}
		}
		if p.Principal == chain[1] && p.Target == beyondDepth {
			reachedBeyond = true
		}
	}
	if want := []string{atDepth}; !reflect.DeepEqual(fromOrigin, want) {
		t.Fatalf("targets reachable from origin = %v, want %v (the role %d hops out must be dropped)",
			fromOrigin, want, MaxChainDepth+1)
	}
	// The bound is on hop count, not on graph shape: one hop closer, the
	// same far role is reachable.
	if !reachedBeyond {
		t.Fatalf("role at %d hops from origin was not reached from %d hops away", MaxChainDepth+1, MaxChainDepth)
	}
}

func TestDetectIsDeterministic(t *testing.T) {
	g := graph.New()
	principalNode(g, userDev, userOps, roleApp, roleAdmin)
	policyNode(g, polTeam)
	resourceNode(g, bucket)
	grant(g, userDev, roleApp, actionPassRole)
	grant(g, userDev, anyRes, actionRunInstances, actionCreateFunction, actionInvokeFunction)
	grant(g, userOps, polTeam, actionCreatePolicyVersion)
	grant(g, userOps, roleApp, actionAttachRolePolicy)
	grant(g, userOps, bucket, "s3:GetObject")
	grant(g, roleAdmin, anyRes, "*")
	assume(g, userOps, roleApp)
	assume(g, roleApp, roleAdmin)
	assume(g, roleAdmin, userOps)

	first := Detect(g)
	if len(first) == 0 {
		t.Fatal("fixture produced no paths")
	}
	for i := range 5 {
		if again := Detect(g); !reflect.DeepEqual(first, again) {
			t.Fatalf("run %d differed:\n  %v\nvs\n  %v", i+2, summarize(again), summarize(first))
		}
	}

	// Severity descending, then technique, principal, target.
	for i := 1; i < len(first); i++ {
		a, b := first[i-1], first[i]
		if a.Severity < b.Severity {
			t.Fatalf("severity out of order at %d: %s before %s", i, a.Severity, b.Severity)
		}
		if a.Severity == b.Severity && a.TechniqueID > b.TechniqueID {
			t.Fatalf("technique out of order at %d: %s before %s", i, a.TechniqueID, b.TechniqueID)
		}
	}
}

func TestPathFinding(t *testing.T) {
	p := Path{
		TechniqueID: TechniqueEC2PassRole,
		Technique:   "iam:PassRole with ec2:RunInstances",
		Severity:    model.SeverityCritical,
		Principal:   userDev,
		Target:      roleApp,
		Steps: []Step{{
			From: userDev, To: roleApp, Via: graph.EdgeGrants,
			Actions: []string{actionPassRole}, Note: "pass",
		}},
	}

	f := p.Finding()
	if f.ID == "" {
		t.Fatal("Finding() left ID empty")
	}
	if got := f.ComputeID(); got != f.ID {
		t.Fatalf("ID %q is not the deterministic ID %q", f.ID, got)
	}
	if again := p.Finding(); again.ID != f.ID {
		t.Fatalf("Finding() ID unstable: %q then %q", f.ID, again.ID)
	}
	if !strings.HasPrefix(f.RuleID, "privesc/") {
		t.Fatalf("RuleID = %q, want a privesc/ prefix", f.RuleID)
	}
	if f.RuleID != "privesc/"+TechniqueEC2PassRole {
		t.Fatalf("RuleID = %q, want privesc/%s", f.RuleID, TechniqueEC2PassRole)
	}
	if f.Source != model.SourceNative {
		t.Fatalf("Source = %q, want %q", f.Source, model.SourceNative)
	}
	if f.ResourceARN != userDev {
		t.Fatalf("ResourceARN = %q, want the principal %q", f.ResourceARN, userDev)
	}
	if f.Severity != model.SeverityCritical {
		t.Fatalf("Severity = %s, want critical", f.Severity)
	}
	if !strings.Contains(f.Title, userDev) || !strings.Contains(f.Title, roleApp) {
		t.Fatalf("Title %q does not name both ends of the path", f.Title)
	}
	if !strings.Contains(f.Description, actionPassRole) {
		t.Fatalf("Description %q does not carry the step actions", f.Description)
	}

	// A different technique on the same principal is a different finding.
	other := p
	other.TechniqueID = TechniqueAttachPolicy
	if other.Finding().ID == f.ID {
		t.Fatal("distinct techniques collapsed onto one finding ID")
	}
}

func TestDetectNilGraph(t *testing.T) {
	if got := Detect(nil); got != nil {
		t.Fatalf("Detect(nil) = %v, want nil", got)
	}
}
