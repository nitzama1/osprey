package ecs

import (
	"strings"
	"testing"
	"testing/fstest"
	"time"

	awsecs "github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"

	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
	"github.com/nitzama1/osprey/internal/rules"
)

const adminRole = "arn:aws:iam::111122223333:role/api-task"

// flagshipGraph runs the collector over a fake account and then adds the facts
// the sibling slices own, producing the graph a real scan of this account would
// hold: an ECS service and task definition from here, the role's iam:PassRole
// grant from the IAM slice, and the internet path from the exposure slice.
//
// The point of building it through Collect rather than by hand is that the
// image attr, the can-assume edge and the node types are the collector's real
// output, not a fixture that agrees with the rule by construction.
func flagshipGraph(t *testing.T) *graph.Graph {
	t.Helper()

	td := taskDef(apiTaskDef, "api", 7, container("api", apiImage))
	td.TaskRoleArn = new(adminRole)

	f := &fakeECS{
		clusterPages: []*awsecs.ListClustersOutput{{ClusterArns: []string{prodCluster}}},
		clusters: map[string]ecstypes.Cluster{
			prodCluster: {ClusterArn: new(prodCluster), ClusterName: new("prod")},
		},
		servicePages: map[string][]*awsecs.ListServicesOutput{
			prodCluster: {{ServiceArns: []string{apiService}}},
		},
		services: map[string]ecstypes.Service{
			apiService: {
				ServiceArn: new(apiService), ServiceName: new("api"),
				ClusterArn: new(prodCluster), TaskDefinition: new(apiTaskDef),
				LaunchType: ecstypes.LaunchTypeFargate,
			},
		},
		taskPages: map[string][]*awsecs.ListTasksOutput{
			prodCluster: {{TaskArns: []string{"task-1"}}},
		},
		tasks: map[string]ecstypes.Task{
			"task-1": {TaskArn: new("task-1"), TaskDefinitionArn: new(apiTaskDef)},
		},
		defPages: []*awsecs.ListTaskDefinitionsOutput{{TaskDefinitionArns: []string{apiTaskDef}}},
		defs:     map[string]ecstypes.TaskDefinition{apiTaskDef: td},
	}
	_, g := collect(t, f)

	// Owned by internal/collect/iam: the role and its unrestricted PassRole.
	g.AddNode(graph.Node{
		ID:     adminRole,
		Kind:   graph.NodePrincipal,
		Type:   "AWS::IAM::Role",
		Name:   "api-task",
		Region: "",
	})
	g.AddEdge(graph.Edge{
		From:    adminRole,
		To:      "*",
		Kind:    graph.EdgeGrants,
		Actions: []string{"iam:PassRole"},
	})

	// Owned by internal/collect/exposure: the network path this collector is
	// deliberately not entitled to assert.
	g.AddEdge(graph.Edge{
		From: apiService,
		To:   graph.Internet,
		Kind: graph.EdgeExposes,
		Attrs: map[string]string{
			"reason": "internet-facing-load-balancer",
		},
	})
	return g
}

// criticalImageFinding is what Trivy reports for a vulnerable package inside
// the collected image: the ARN is "<image>/<package>", not the image itself, so
// two CVEs in two packages stay distinct findings.
func criticalImageFinding() model.Finding {
	now := time.Date(2026, 8, 28, 0, 0, 0, 0, time.UTC)
	f := model.Finding{
		Source:       model.SourceTrivy,
		RuleID:       "CVE-2026-1234",
		Severity:     model.SeverityCritical,
		ResourceARN:  apiImage + "/openssl",
		ResourceType: "container-image",
		Region:       "eu-west-1",
		Title:        "Remote code execution in openssl",
		FirstSeen:    now,
		LastSeen:     now,
	}
	f.EnsureID()
	return f
}

// TestBuiltinRulesOnECSAnchor is the end-to-end check of the slice's reason for
// existing: an internet-exposed container workload whose task role can pass any
// role, running an image with a critical CVE.
//
// It records a real gap. No shipped rule anchors on "AWS::ECS::TaskDefinition"
// or "AWS::ECS::Service" *and* joins through the image attr: the only rule that
// performs the image join, toxic/exposed-ec2-passrole-critical-image-cve,
// restricts its anchor to "AWS::EC2::Instance", which by construction never
// carries an image attr. The next test proves the collector's output satisfies
// that rule's every other condition, so closing the gap is a one-line change to
// the rule's anchor type list — owned by internal/rules, not by this package.
func TestBuiltinRulesOnECSAnchor(t *testing.T) {
	engine, err := rules.Builtin()
	if err != nil {
		t.Fatalf("rules.Builtin: %v", err)
	}
	g := flagshipGraph(t)
	matches := engine.Evaluate([]model.Finding{criticalImageFinding()}, g)

	var onECS []string
	for _, m := range matches {
		for _, res := range m.Resources {
			if res == apiTaskDef || res == apiService {
				onECS = append(onECS, m.RuleID+" on "+res)
			}
		}
	}
	if len(onECS) > 0 {
		t.Logf("built-in rules firing on the ECS workload: %v", onECS)
		return
	}
	// Not a failure: the gap is in the rule set, and this package must not
	// widen a rule to make its own test pass. Fail loudly only if the reason
	// changed — i.e. if a rule that does join through the image attr appeared
	// and still did not fire.
	for _, r := range engine.Rules() {
		if !anchorsOnECS(r) {
			continue
		}
		for _, fs := range r.Match.Findings {
			if fs.Attr == "image" {
				t.Fatalf("rule %q anchors on ECS and joins through the image attr but did not fire", r.ID)
			}
		}
	}
	// Pin the gap so it cannot go stale: the one rule that performs the image
	// join is the flagship, and its anchor list admits only EC2 instances.
	const flagship = "toxic/exposed-ec2-passrole-critical-image-cve"
	found := false
	for _, r := range engine.Rules() {
		if r.ID != flagship {
			continue
		}
		found = true
		if got := r.Match.Anchor.Types; len(got) != 1 || got[0] != "AWS::EC2::Instance" {
			t.Fatalf("%s anchor types = %v; the recorded gap assumed exactly [AWS::EC2::Instance]", flagship, got)
		}
	}
	if !found {
		t.Fatalf("%s is gone from the built-in rules; the recorded gap needs rewriting", flagship)
	}
	t.Log("gap: no built-in rule anchors on an ECS resource type and joins through the image attr; " +
		flagship + " requires anchor type AWS::EC2::Instance")
}

func anchorsOnECS(r rules.Rule) bool {
	for _, typ := range r.Match.Anchor.Types {
		if strings.HasPrefix(typ, "AWS::ECS::") {
			return true
		}
	}
	return false
}

// TestFlagshipShapeFiresOnCollectedECSWorkload takes the flagship rule and
// changes exactly one thing — the anchor type — to prove that the collector's
// output satisfies every other condition: the can-assume edge reaches the role
// that holds the unrestricted iam:PassRole, and the image attr joins against a
// Trivy finding reported one level below the image.
//
// Both ECS shapes are covered. The service is the realistic anchor, because
// internet reachability attaches to the thing with an ENI and a load balancer;
// the task definition is the anchor the image attr originates on, so the second
// rule drops the exposure condition rather than fabricating a network path this
// collector never claims.
//
// This is the isolation for the gap recorded above: if this passes and the
// previous test reports the gap, the missing piece is the anchor type list and
// nothing else.
func TestFlagshipShapeFiresOnCollectedECSWorkload(t *testing.T) {
	const ruleFile = `
rules:
  - id: test/exposed-ecs-service-passrole-critical-image-cve
    title: Internet-exposed ECS service can pass any role and runs a critically vulnerable image
    severity: critical
    description: The flagship combination with an ECS service anchor.
    remediation: Scope iam:PassRole and patch the image.
    match:
      anchor:
        kinds: [resource]
        types: ["AWS::ECS::Service"]
      internet_exposed: true
      grants:
        - actions: ["iam:PassRole"]
          wildcard_resource: true
          max_assume_depth: 1
      findings:
        - source: trivy
          min_severity: critical
          scope: related
          attr: image

  - id: test/ecs-task-definition-passrole-critical-image-cve
    title: ECS task definition can pass any role and runs a critically vulnerable image
    severity: critical
    description: The identity and image halves of the flagship, anchored on the template.
    remediation: Scope iam:PassRole and patch the image.
    match:
      anchor:
        kinds: [resource]
        types: ["AWS::ECS::TaskDefinition"]
      grants:
        - actions: ["iam:PassRole"]
          wildcard_resource: true
          max_assume_depth: 1
      findings:
        - source: trivy
          min_severity: critical
          scope: related
          attr: image
`
	engine, err := rules.Load(fstest.MapFS{"ecs.yaml": &fstest.MapFile{Data: []byte(ruleFile)}})
	if err != nil {
		t.Fatalf("rules.Load: %v", err)
	}

	g := flagshipGraph(t)
	matches := engine.Evaluate([]model.Finding{criticalImageFinding()}, g)
	if len(matches) != 2 {
		t.Fatalf("got %d matches, want 2: %+v", len(matches), matches)
	}

	byRule := map[string]rules.Match{}
	for _, m := range matches {
		byRule[m.RuleID] = m
	}
	for ruleID, anchor := range map[string]string{
		"test/exposed-ecs-service-passrole-critical-image-cve": apiService,
		"test/ecs-task-definition-passrole-critical-image-cve": apiTaskDef,
	} {
		m, ok := byRule[ruleID]
		if !ok {
			t.Fatalf("rule %q did not fire", ruleID)
		}
		if len(m.Resources) == 0 || m.Resources[0] != anchor {
			t.Errorf("rule %q anchored on %v, want %q first", ruleID, m.Resources, anchor)
		}
		if m.Severity != model.SeverityCritical {
			t.Errorf("rule %q severity = %q, want critical", ruleID, m.Severity)
		}
		evidence := strings.Join(m.Evidence, "\n")
		for _, want := range []string{apiImage, "iam:PassRole", adminRole, "CVE-2026-1234"} {
			if !strings.Contains(evidence, want) {
				t.Errorf("rule %q evidence does not mention %q:\n%s", ruleID, want, evidence)
			}
		}
	}
}
