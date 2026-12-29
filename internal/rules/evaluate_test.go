package rules

import (
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
)

const (
	flagshipRule = "toxic/exposed-ec2-passrole-critical-image-cve"

	instanceARN = "arn:aws:ec2:us-east-1:111122223333:instance/i-0abcdef"
	appRoleARN  = "arn:aws:iam::111122223333:role/app-server"
	imageRef    = "111122223333.dkr.ecr.us-east-1.amazonaws.com/api:latest"
)

// flagshipFixture builds the exact scenario docs/01-mvp-scope.md names as the
// motivating combination: a public EC2 instance whose instance profile can pass
// any role, running an image with a critical CVE.
type flagshipFixture struct {
	exposed       bool
	grantActions  []string
	grantTarget   string
	image         string
	findingImage  string
	cveSeverity   model.Severity
	cveSourceOnly bool
}

func newFlagshipFixture() flagshipFixture {
	return flagshipFixture{
		exposed:      true,
		grantActions: []string{"iam:PassRole", "ec2:RunInstances"},
		grantTarget:  "*",
		image:        imageRef,
		findingImage: imageRef,
		cveSeverity:  model.SeverityCritical,
	}
}

func (f flagshipFixture) build() (*graph.Graph, []model.Finding) {
	g := graph.New()
	attrs := map[string]string{}
	if f.image != "" {
		attrs["image"] = f.image
	}
	g.AddNode(graph.Node{
		ID:     instanceARN,
		Kind:   graph.NodeResource,
		Type:   "AWS::EC2::Instance",
		Name:   "api-1",
		Region: "us-east-1",
		Attrs:  attrs,
	})
	g.AddNode(graph.Node{ID: appRoleARN, Kind: graph.NodePrincipal, Type: "AWS::IAM::Role", Name: "app-server"})
	// An instance reaching its instance-profile role is a can-assume edge.
	g.AddEdge(graph.Edge{From: instanceARN, To: appRoleARN, Kind: graph.EdgeCanAssume})
	g.AddEdge(graph.Edge{From: appRoleARN, To: f.grantTarget, Kind: graph.EdgeGrants, Actions: f.grantActions})
	if f.exposed {
		g.AddEdge(graph.Edge{From: instanceARN, To: graph.Internet, Kind: graph.EdgeExposes})
	}

	source := model.SourceTrivy
	if f.cveSourceOnly {
		source = model.SourceProwler
	}
	findings := []model.Finding{
		{Source: source, RuleID: "CVE-2024-3094", Severity: f.cveSeverity, ResourceARN: f.findingImage, ResourceType: "container-image"},
		// Noise: a low finding on the instance itself must not satisfy the rule.
		{Source: model.SourceProwler, RuleID: "ec2_instance_detailed_monitoring_enabled", Severity: model.SeverityLow, ResourceARN: instanceARN},
	}
	for i := range findings {
		findings[i].EnsureID()
	}
	return g, findings
}

func TestEvaluateFlagshipCombination(t *testing.T) {
	engine, err := Builtin()
	if err != nil {
		t.Fatalf("Builtin: %v", err)
	}
	g, findings := newFlagshipFixture().build()

	matches := engine.Evaluate(findings, g)
	if len(matches) != 1 {
		t.Fatalf("got %d matches, want exactly the flagship combination: %+v", len(matches), matches)
	}
	m := matches[0]
	if m.RuleID != flagshipRule {
		t.Fatalf("RuleID = %q, want %q", m.RuleID, flagshipRule)
	}
	if m.Severity != model.SeverityCritical {
		t.Errorf("Severity = %v, want critical", m.Severity)
	}
	if m.Title == "" || m.Description == "" || m.Remediation == "" {
		t.Errorf("match carries empty operator text: %+v", m)
	}

	// The anchor leads; supporting resources follow in sorted order.
	wantResources := []string{instanceARN, imageRef, appRoleARN}
	if !reflect.DeepEqual(m.Resources, wantResources) {
		t.Errorf("Resources = %q, want %q", m.Resources, wantResources)
	}

	// Evidence must state every fact that made the rule fire, on its own,
	// because the report and the LLM prompt have nothing else to go on.
	for _, want := range []string{
		"exposure: " + instanceARN,
		"grant: " + appRoleARN,
		"iam:PassRole",
		"unrestricted resource",
		"identity path: " + instanceARN + " -> " + appRoleARN,
		"finding: trivy/CVE-2024-3094 critical on " + imageRef,
	} {
		if !containsLine(m.Evidence, want) {
			t.Errorf("evidence missing %q; got:\n%s", want, strings.Join(m.Evidence, "\n"))
		}
	}
}

func TestEvaluateFlagshipRequiresEveryPrecondition(t *testing.T) {
	engine, err := Builtin()
	if err != nil {
		t.Fatalf("Builtin: %v", err)
	}

	tests := []struct {
		name  string
		mutet func(*flagshipFixture)
	}{
		{"no internet exposure", func(f *flagshipFixture) { f.exposed = false }},
		{"no PassRole grant", func(f *flagshipFixture) { f.grantActions = []string{"ec2:RunInstances", "s3:GetObject"} }},
		{"PassRole scoped to one role", func(f *flagshipFixture) {
			f.grantTarget = "arn:aws:iam::111122223333:role/worker"
		}},
		{"CVE below critical", func(f *flagshipFixture) { f.cveSeverity = model.SeverityHigh }},
		{"CVE on a different image", func(f *flagshipFixture) { f.findingImage = "other.dkr.ecr.us-east-1.amazonaws.com/x:1" }},
		{"instance records no image", func(f *flagshipFixture) { f.image = "" }},
		{"CVE not reported by trivy", func(f *flagshipFixture) { f.cveSourceOnly = true }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFlagshipFixture()
			tc.mutet(&f)
			g, findings := f.build()
			for _, m := range engine.Evaluate(findings, g) {
				if m.RuleID == flagshipRule {
					t.Fatalf("flagship rule fired with %s removed:\n%s", tc.name, strings.Join(m.Evidence, "\n"))
				}
			}
		})
	}
}

// TestEvaluateDeterministicOrdering pins the documented total order: severity
// descending, then rule ID, then first resource. Without it, report diffs churn
// and the LLM pre-filter ranks a different top-N on every run.
func TestEvaluateDeterministicOrdering(t *testing.T) {
	engine := mustLoad(t, map[string]string{
		"order.yaml": `
rules:
  - id: z/critical
    title: critical rule sorted last by ID
    severity: critical
    description: d
    remediation: r
    match:
      anchor: {kinds: [resource]}
      internet_exposed: true
  - id: a/high
    title: high rule sorted first by ID
    severity: high
    description: d
    remediation: r
    match:
      anchor: {kinds: [resource]}
      internet_exposed: true
`,
	})

	g := graph.New()
	for _, id := range []string{"arn:b", "arn:a"} {
		g.AddNode(graph.Node{ID: id, Kind: graph.NodeResource, Type: "AWS::S3::Bucket"})
		g.AddEdge(graph.Edge{From: id, To: graph.Internet, Kind: graph.EdgeExposes})
	}

	got := engine.Evaluate(nil, g)
	want := []struct {
		rule, resource string
	}{
		{"z/critical", "arn:a"},
		{"z/critical", "arn:b"},
		{"a/high", "arn:a"},
		{"a/high", "arn:b"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d matches, want %d", len(got), len(want))
	}
	for i, w := range want {
		if got[i].RuleID != w.rule || got[i].Resources[0] != w.resource {
			t.Errorf("match %d = (%s, %s), want (%s, %s)", i, got[i].RuleID, got[i].Resources[0], w.rule, w.resource)
		}
	}
}

// TestEvaluateIsRepeatable is the determinism contract itself: identical inputs,
// byte-identical output, including evidence lines and resource ordering.
func TestEvaluateIsRepeatable(t *testing.T) {
	engine, err := Builtin()
	if err != nil {
		t.Fatalf("Builtin: %v", err)
	}
	g, findings := busyFixture()

	first := engine.Evaluate(findings, g)
	if len(first) < 3 {
		t.Fatalf("fixture only produced %d matches; it must exercise several rules", len(first))
	}
	for range 5 {
		if next := engine.Evaluate(findings, g); !reflect.DeepEqual(first, next) {
			t.Fatalf("Evaluate is not deterministic:\nfirst = %+v\nnext  = %+v", first, next)
		}
	}
}

// busyFixture is a small but broad account: exposed compute with an escalation
// path, a public unencrypted bucket, an anonymously-trusted admin role, and a
// user whose privileges are only reachable by chaining roles.
func busyFixture() (*graph.Graph, []model.Finding) {
	g := graph.New()

	g.AddNode(graph.Node{ID: instanceARN, Kind: graph.NodeResource, Type: "AWS::EC2::Instance", Attrs: map[string]string{"image": imageRef}})
	g.AddNode(graph.Node{ID: appRoleARN, Kind: graph.NodePrincipal, Type: "AWS::IAM::Role"})
	g.AddEdge(graph.Edge{From: instanceARN, To: graph.Internet, Kind: graph.EdgeExposes})
	g.AddEdge(graph.Edge{From: instanceARN, To: appRoleARN, Kind: graph.EdgeCanAssume})
	g.AddEdge(graph.Edge{From: appRoleARN, To: "*", Kind: graph.EdgeGrants, Actions: []string{"iam:PassRole", "secretsmanager:GetSecretValue", "kms:Decrypt"}})

	const lambdaARN = "arn:aws:lambda:us-east-1:111122223333:function:public-api"
	const lambdaRole = "arn:aws:iam::111122223333:role/public-api-exec"
	g.AddNode(graph.Node{ID: lambdaARN, Kind: graph.NodeResource, Type: "AWS::Lambda::Function"})
	g.AddNode(graph.Node{ID: lambdaRole, Kind: graph.NodePrincipal, Type: "AWS::IAM::Role"})
	g.AddEdge(graph.Edge{From: lambdaARN, To: graph.Internet, Kind: graph.EdgeExposes})
	g.AddEdge(graph.Edge{From: lambdaARN, To: lambdaRole, Kind: graph.EdgeCanAssume})

	const bucketARN = "arn:aws:s3:::customer-exports"
	g.AddNode(graph.Node{ID: bucketARN, Kind: graph.NodeResource, Type: "AWS::S3::Bucket", Attrs: map[string]string{"encrypted": "false", "versioning": "disabled"}})
	g.AddEdge(graph.Edge{From: bucketARN, To: graph.Internet, Kind: graph.EdgeExposes})

	const adminRole = "arn:aws:iam::111122223333:role/break-glass-admin"
	const anonPrincipal = "principal:anonymous"
	g.AddNode(graph.Node{ID: adminRole, Kind: graph.NodePrincipal, Type: "AWS::IAM::Role"})
	g.AddNode(graph.Node{ID: anonPrincipal, Kind: graph.NodePrincipal})
	g.AddEdge(graph.Edge{From: adminRole, To: anonPrincipal, Kind: graph.EdgeTrusts, Attrs: map[string]string{"anonymous": "true"}})
	g.AddEdge(graph.Edge{From: adminRole, To: "*", Kind: graph.EdgeGrants, Actions: []string{"*"}})

	const userARN = "arn:aws:iam::111122223333:user/deploy"
	const hopRole = "arn:aws:iam::111122223333:role/deploy-hop"
	g.AddNode(graph.Node{ID: userARN, Kind: graph.NodePrincipal, Type: "AWS::IAM::User", Attrs: map[string]string{"mfa": "false", "access_keys": "active"}})
	g.AddNode(graph.Node{ID: hopRole, Kind: graph.NodePrincipal, Type: "AWS::IAM::Role"})
	g.AddEdge(graph.Edge{From: userARN, To: hopRole, Kind: graph.EdgeCanAssume})
	g.AddEdge(graph.Edge{From: hopRole, To: adminRole, Kind: graph.EdgeCanAssume})

	findings := []model.Finding{
		{Source: model.SourceTrivy, RuleID: "CVE-2024-3094", Severity: model.SeverityCritical, ResourceARN: imageRef},
		{Source: model.SourceProwler, RuleID: "s3_bucket_public_access", Severity: model.SeverityHigh, ResourceARN: bucketARN},
		{Source: model.SourceNative, RuleID: "privesc/lambda-createfunction-passrole", Severity: model.SeverityCritical, ResourceARN: lambdaRole},
		{Source: model.SourceNative, RuleID: "privesc/ec2-runinstances-passrole", Severity: model.SeverityHigh, ResourceARN: userARN},
	}
	for i := range findings {
		findings[i].EnsureID()
	}
	return g, findings
}

// TestEvaluateBusyFixtureRules checks the broader fixture fires the rules it is
// built to fire, so the determinism test above is not comparing empty output.
func TestEvaluateBusyFixtureRules(t *testing.T) {
	engine, err := Builtin()
	if err != nil {
		t.Fatalf("Builtin: %v", err)
	}
	g, findings := busyFixture()
	fired := map[string]bool{}
	for _, m := range engine.Evaluate(findings, g) {
		fired[m.RuleID] = true
	}
	for _, want := range []string{
		flagshipRule,
		"toxic/exposed-compute-secrets-wildcard-grant",
		"toxic/exposed-compute-kms-decrypt-wildcard",
		"toxic/exposed-lambda-escalation-path",
		"toxic/public-bucket-unencrypted-with-high-finding",
		"toxic/anonymous-trust-with-admin-grant",
		"toxic/long-lived-keys-without-mfa-and-escalation-path",
		"toxic/role-chain-reaches-admin",
	} {
		if !fired[want] {
			t.Errorf("rule %s did not fire on the busy fixture", want)
		}
	}
}

// The ordinary SNS-to-SQS subscription policy is `Principal:"*"` narrowed by
// `aws:SourceArn`, and respolicy stamps `anonymous` on every Principal:"*"
// statement while recording separately whether a condition constrains it. The
// queue rule matched `anonymous` alone, so every unencrypted subscribed queue
// in an account produced a HIGH "readable by anonymous principals" — noise in
// the one list whose value is that it is short.
func TestConditionedAnonymousGrantIsNotAnonymousAccess(t *testing.T) {
	const (
		queue = "arn:aws:sqs:us-east-1:111122223333:orders"
		topic = "arn:aws:sns:us-east-1:111122223333:order-events"
		rule  = "toxic/anonymous-queue-or-topic-unencrypted"
	)

	engine, err := Builtin()
	if err != nil {
		t.Fatalf("Builtin: %v", err)
	}

	// The shape respolicy emits for a subscription policy: anonymous, and
	// conditioned by aws:SourceArn.
	conditioned := graph.New()
	conditioned.AddNode(graph.Node{ID: queue, Kind: graph.NodeResource, Type: "AWS::SQS::Queue",
		Attrs: map[string]string{"encrypted": "false"}})
	conditioned.AddNode(graph.Node{ID: topic, Kind: graph.NodeResource, Type: "AWS::SNS::Topic"})
	conditioned.AddEdge(graph.Edge{From: "*", To: queue, Kind: graph.EdgeGrants,
		Actions: []string{"sqs:SendMessage"},
		Attrs:   map[string]string{"anonymous": "true", "conditioned": "true"}})

	for _, m := range engine.Evaluate(nil, conditioned) {
		if m.RuleID == rule {
			t.Errorf("%s fired on a grant narrowed by a condition: %+v", rule, m)
		}
	}

	// The same queue with a genuinely unconstrained grant must still fire, or
	// the fix above would have removed the rule rather than narrowed it.
	open := graph.New()
	open.AddNode(graph.Node{ID: queue, Kind: graph.NodeResource, Type: "AWS::SQS::Queue",
		Attrs: map[string]string{"encrypted": "false"}})
	open.AddEdge(graph.Edge{From: "*", To: queue, Kind: graph.EdgeGrants,
		Actions: []string{"sqs:ReceiveMessage"},
		Attrs:   map[string]string{"anonymous": "true", "conditioned": "false"}})

	var fired bool
	for _, m := range engine.Evaluate(nil, open) {
		fired = fired || m.RuleID == rule
	}
	if !fired {
		t.Errorf("%s did not fire on an unconditioned anonymous grant", rule)
	}
}

// respolicy names the anonymous principal "*", so every match driven by an
// anonymous grant listed it beside the real resource: the console, the HTML
// report and the AI prompt all render Resources verbatim, and "*" is not
// something an operator can go and fix.
func TestMatchResourcesNeverIncludeTheWildcardPrincipal(t *testing.T) {
	engine, err := Builtin()
	if err != nil {
		t.Fatalf("Builtin: %v", err)
	}

	const bucket = "arn:aws:s3:::customer-exports"
	g := graph.New()
	g.AddNode(graph.Node{ID: bucket, Kind: graph.NodeResource, Type: "AWS::S3::Bucket",
		Attrs: map[string]string{"encrypted": "false", "versioning": "disabled"}})
	g.AddEdge(graph.Edge{From: bucket, To: graph.Internet, Kind: graph.EdgeExposes})
	g.AddEdge(graph.Edge{From: "*", To: bucket, Kind: graph.EdgeGrants,
		Actions: []string{"s3:PutObject", "s3:DeleteObject"},
		Attrs:   map[string]string{"anonymous": "true", "conditioned": "false"}})

	matches := engine.Evaluate(nil, g)
	if len(matches) == 0 {
		t.Fatal("the fixture fired no rule, so this proves nothing")
	}
	for _, m := range matches {
		for _, r := range m.Resources {
			if r == "*" || r == graph.Internet {
				t.Errorf("%s lists %q as an affected resource: %v", m.RuleID, r, m.Resources)
			}
		}
	}
}

// TestGrantMinAssumeDepth defends the primitive that makes role-chain rules
// honest: a chain rule must not report the administrative role against itself.
func TestGrantMinAssumeDepth(t *testing.T) {
	const (
		user  = "arn:aws:iam::111122223333:user/dev"
		hop   = "arn:aws:iam::111122223333:role/hop"
		admin = "arn:aws:iam::111122223333:role/admin"
	)
	g := graph.New()
	g.AddNode(graph.Node{ID: user, Kind: graph.NodePrincipal, Type: "AWS::IAM::User"})
	g.AddNode(graph.Node{ID: hop, Kind: graph.NodePrincipal, Type: "AWS::IAM::Role"})
	g.AddNode(graph.Node{ID: admin, Kind: graph.NodePrincipal, Type: "AWS::IAM::Role"})
	g.AddEdge(graph.Edge{From: user, To: hop, Kind: graph.EdgeCanAssume})
	g.AddEdge(graph.Edge{From: hop, To: admin, Kind: graph.EdgeCanAssume})
	g.AddEdge(graph.Edge{From: admin, To: "*", Kind: graph.EdgeGrants, Actions: []string{"*"}})

	engine := mustLoad(t, map[string]string{
		"chain.yaml": `
rules:
  - id: t/chain
    title: chain reaches admin
    severity: high
    description: d
    remediation: r
    match:
      anchor: {kinds: [principal]}
      grants:
        - actions: ["*"]
          wildcard_resource: true
          min_assume_depth: 2
          max_assume_depth: 4
`,
	})

	var anchors []string
	for _, m := range engine.Evaluate(nil, g) {
		anchors = append(anchors, m.Resources[0])
	}
	if want := []string{user}; !reflect.DeepEqual(anchors, want) {
		t.Fatalf("anchors = %q, want %q (the admin role must not match itself)", anchors, want)
	}
}

func TestEvaluateNilGraph(t *testing.T) {
	engine, err := Builtin()
	if err != nil {
		t.Fatalf("Builtin: %v", err)
	}
	if got := engine.Evaluate([]model.Finding{{RuleID: "x", Severity: model.SeverityCritical}}, nil); got != nil {
		t.Fatalf("Evaluate with no graph = %+v, want nil", got)
	}
}

func containsLine(lines []string, want string) bool {
	for _, line := range lines {
		if strings.Contains(line, want) {
			return true
		}
	}
	return false
}

func mustLoad(t *testing.T, files map[string]string) *Engine {
	t.Helper()
	fsys := fstest.MapFS{}
	for name, body := range files {
		fsys[name] = &fstest.MapFile{Data: []byte(body)}
	}
	engine, err := Load(fsys)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return engine
}
