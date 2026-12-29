package units

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/nitzama1/osprey/internal/engine"
	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
	"github.com/nitzama1/osprey/internal/privesc"
	"github.com/nitzama1/osprey/internal/pseudonym"
	"github.com/nitzama1/osprey/internal/rules"
)

// The fixture identifiers. Every one of them is something a real account would
// consider its own: an account number, an ARN, a bucket name, an instance name,
// a registry path, a public address.
const (
	acctID      = "123456789012"
	bucketName  = "acme-prod-billing-exports"
	bucketARN   = "arn:aws:s3:::acme-prod-billing-exports"
	instanceID  = "i-0abc1234def567890"
	instanceARN = "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc1234def567890"
	roleName    = "acme-prod-app-role"
	roleARN     = "arn:aws:iam::123456789012:role/acme-prod-app-role"
	image       = "123456789012.dkr.ecr.us-east-1.amazonaws.com/acme-prod-api:1.4.2"
	publicIP    = "203.0.113.47"
)

func mapper(t *testing.T) *pseudonym.Mapper {
	t.Helper()
	return pseudonym.New([]byte("units-test-salt-0123456789abcdef"))
}

// exposedFixture is the flagship shape from docs/01: an internet-exposed
// instance that can assume a role with a wildcard grant, running an image with
// a critical CVE, plus a public bucket the role can read. Every free-text field
// deliberately repeats an identifier, because prose is where a leak hides.
func exposedFixture() (engine.Output, *graph.Graph) {
	g := graph.New()
	g.AddNode(graph.Node{
		ID:     instanceARN,
		Kind:   graph.NodeResource,
		Type:   "AWS::EC2::Instance",
		Name:   instanceID,
		Region: "us-east-1",
		Attrs:  map[string]string{"image": image, "encrypted": "false", "owner": bucketName},
	})
	g.AddNode(graph.Node{ID: roleARN, Kind: graph.NodePrincipal, Type: "AWS::IAM::Role", Name: roleName})
	g.AddNode(graph.Node{
		ID:    bucketARN,
		Kind:  graph.NodeResource,
		Type:  "AWS::S3::Bucket",
		Name:  bucketName,
		Attrs: map[string]string{"encrypted": "false"},
	})
	g.AddEdge(graph.Edge{From: instanceARN, To: graph.Internet, Kind: graph.EdgeExposes, Attrs: map[string]string{"anonymous": "true", "cidr": publicIP + "/32"}})
	g.AddEdge(graph.Edge{From: instanceARN, To: roleARN, Kind: graph.EdgeCanAssume})
	g.AddEdge(graph.Edge{From: roleARN, To: wildcard, Kind: graph.EdgeGrants, Actions: []string{"iam:PassRole"}})
	g.AddEdge(graph.Edge{From: roleARN, To: bucketARN, Kind: graph.EdgeGrants, Actions: []string{"s3:GetObject"}})

	findings := []model.Finding{{
		Source:       model.SourceTrivy,
		RuleID:       "CVE-2024-3094",
		Severity:     model.SeverityCritical,
		ResourceARN:  image + "/liblzma5",
		ResourceType: "debian",
		Title:        "CVE-2024-3094 in " + image,
		Description:  "Backdoored xz in " + image + ", pulled by instance " + instanceARN + ".",
	}, {
		Source:       model.SourceProwler,
		RuleID:       "s3_bucket_public_read",
		Severity:     model.SeverityHigh,
		ResourceARN:  bucketARN,
		ResourceType: "AWS::S3::Bucket",
		Region:       "us-east-1",
		Title:        "Bucket " + bucketName + " allows public read",
		Description: fmt.Sprintf("Account %s exposes %s to %s.",
			acctID, bucketARN, publicIP),
	}}
	for i := range findings {
		findings[i].EnsureID()
	}

	paths := []privesc.Path{{
		TechniqueID: privesc.TechniqueEC2PassRole,
		Technique:   "EC2 RunInstances with PassRole",
		Severity:    model.SeverityCritical,
		Principal:   instanceARN,
		Target:      roleARN,
		Steps: []privesc.Step{{
			From:    instanceARN,
			To:      roleARN,
			Via:     graph.EdgeCanAssume,
			Actions: []string{"sts:AssumeRole"},
			Note:    "instance " + instanceID + " reaches " + roleARN,
		}},
	}}

	matches := []rules.Match{{
		RuleID:      "toxic/exposed-ec2-passrole-critical-image-cve",
		Title:       "Internet-exposed instance " + instanceID + " can pass any role",
		Severity:    model.SeverityCritical,
		Description: "RCE in the image yields credentials for " + roleARN + ".",
		Remediation: "Scope iam:PassRole and patch " + image + ".",
		Resources:   []string{instanceARN, roleARN, bucketARN},
		Evidence: []string{
			"instance " + instanceARN + " is reachable from " + publicIP,
			"bucket " + bucketName + " is readable by " + roleName,
			"account " + acctID + " has no service control policy",
		},
	}}

	out := engine.Output{Result: model.Result{Findings: findings}, Paths: paths, Matches: matches}
	for i := range paths {
		f := paths[i].Finding()
		out.Result.Findings = append(out.Result.Findings, f)
	}
	return out, g
}

// A payload that carries any fixture identifier is a privacy breach, not a
// cosmetic defect: this is the boundary docs/03 §2 step 3 exists to hold, and
// prose fields are the part pseudonymizing identifier fields alone would miss.
func TestBuildLeaksNoIdentifierIntoAnyPayload(t *testing.T) {
	t.Parallel()
	out, g := exposedFixture()
	built := Build(out, g, mapper(t), Options{})
	if len(built) == 0 {
		t.Fatal("no units built; the leak check would be vacuous")
	}

	secrets := map[string]string{
		"account id":    acctID,
		"bucket name":   bucketName,
		"bucket arn":    bucketARN,
		"instance name": instanceID,
		"instance arn":  instanceARN,
		"role name":     roleName,
		"role arn":      roleARN,
		"image":         image,
		"public ip":     publicIP,
	}
	for i := range built {
		body := string(built[i].Payload)
		for what, secret := range secrets {
			if strings.Contains(body, secret) {
				t.Errorf("unit %d payload contains %s %q:\n%s", i, what, secret, body)
			}
		}
	}
}

// The unit is useless if pseudonymizing also erased the facts the model reasons
// about, so the same fixture must still carry types, exposure, action patterns
// and public catalog identifiers.
func TestBuildKeepsNonIdentifyingFacts(t *testing.T) {
	t.Parallel()
	out, g := exposedFixture()
	built := Build(out, g, mapper(t), Options{})
	if len(built) == 0 {
		t.Fatal("no units built")
	}
	body := string(built[0].Payload)

	for _, want := range []string{
		`"type":"AWS::EC2::Instance"`, // resource types are vendor vocabulary
		`"internet_exposed":true`,     // the entry an attacker can touch
		`"iam:PassRole"`,              // the IAM action pattern
		`"to":"*"`,                    // the bare wildcard must not become a token
		`"to":"internet"`,             // nor must the exposure sentinel
		`"CVE-2024-3094"`,             // public catalog id
		privesc.TechniqueEC2PassRole,  // technique id
		`"encrypted":"false"`,         // allowlisted posture boolean
		`"severity":"critical"`,       //
		`"unit":"` + built[0].ID,      // the token the model answers with
	} {
		if !strings.Contains(body, want) {
			t.Errorf("payload is missing %s:\n%s", want, body)
		}
	}
	// "owner" and "cidr" are not on the attribute allowlist; a collector adding
	// an attribute must not widen what is sent.
	for _, unwanted := range []string{`"owner"`, `"cidr"`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("payload carries non-allowlisted attribute %s:\n%s", unwanted, body)
		}
	}
	if built[0].Severity != model.SeverityCritical {
		t.Errorf("unit severity = %v, want critical", built[0].Severity)
	}
}

// Clustering exists so the model is billed once per attack surface: the role
// and bucket the exposed instance reaches belong in its unit, not in units of
// their own.
func TestBuildClustersReachableResourcesUnderTheExposedEntry(t *testing.T) {
	t.Parallel()
	out, g := exposedFixture()
	built := Build(out, g, mapper(t), Options{})
	if len(built) != 1 {
		t.Fatalf("built %d units, want 1 covering the whole cluster", len(built))
	}
	m := mapper(t)
	if built[0].ID != m.Pseudonym(instanceARN) {
		t.Errorf("unit entry = %q, want the internet-exposed instance", built[0].ID)
	}
	// The CVE reported against "<image>/<package>" must ride along with the
	// instance that runs the image rather than forming a lonely unit.
	if !strings.Contains(string(built[0].Payload), m.Pseudonym(image+"/liblzma5")) {
		t.Errorf("image CVE did not attach to the instance unit:\n%s", built[0].Payload)
	}
}

// Pre-filter (docs/03 §2 step 1): a resource with no finding, match or path is
// inventory, and inventory must never cost a token.
func TestBuildIgnoresResourcesWithoutEvidence(t *testing.T) {
	t.Parallel()
	g := graph.New()
	g.AddNode(graph.Node{ID: bucketARN, Kind: graph.NodeResource, Type: "AWS::S3::Bucket"})
	g.AddNode(graph.Node{ID: "arn:aws:sqs:us-east-1:123456789012:quiet-queue", Kind: graph.NodeResource, Type: "AWS::SQS::Queue"})
	out := engine.Output{Result: model.Result{Findings: []model.Finding{{
		Source:      model.SourceProwler,
		RuleID:      "s3_bucket_public_read",
		Severity:    model.SeverityHigh,
		ResourceARN: bucketARN,
	}}}}

	built := Build(out, g, mapper(t), Options{})
	if len(built) != 1 {
		t.Fatalf("built %d units, want 1", len(built))
	}
	quiet := mapper(t).Pseudonym("arn:aws:sqs:us-east-1:123456789012:quiet-queue")
	if strings.Contains(string(built[0].Payload), quiet) {
		t.Errorf("payload describes a resource with no evidence:\n%s", built[0].Payload)
	}
}

// Ranking decides what the budget is spent on, so the order must follow
// severity first, then escalation paths, then evidence count (docs/03 §2 step 4).
func TestBuildRanksBySeverityThenPathsThenFindings(t *testing.T) {
	t.Parallel()
	res := func(n string) string { return "arn:aws:s3:::rank-bucket-" + n }
	finding := func(n string, sev model.Severity, rule string) model.Finding {
		f := model.Finding{Source: model.SourceProwler, RuleID: rule, Severity: sev, ResourceARN: res(n), ResourceType: "AWS::S3::Bucket"}
		f.EnsureID()
		return f
	}
	// Six entries covering each step of the ladder. Severity accumulates, so
	// two mediums beat one; below that, an escalation path outweighs an extra
	// finding of no severity, which in turn outweighs nothing at all.
	out := engine.Output{Result: model.Result{Findings: []model.Finding{
		finding("low", model.SeverityLow, "cspm/one"),
		finding("medium-pair", model.SeverityMedium, "cspm/one"),
		finding("medium-pair", model.SeverityMedium, "cspm/two"),
		finding("medium-path", model.SeverityMedium, "cspm/one"),
		finding("medium-info", model.SeverityMedium, "cspm/one"),
		finding("medium-info", model.SeverityInfo, "cspm/two"),
		finding("medium-only", model.SeverityMedium, "cspm/one"),
		finding("critical", model.SeverityCritical, "cspm/one"),
	}}}
	out.Paths = []privesc.Path{{
		TechniqueID: privesc.TechniqueAttachPolicy,
		Severity:    model.SeverityInfo,
		Principal:   res("medium-path"),
		Target:      res("medium-path"),
	}}

	g := graph.New()
	for _, n := range []string{"low", "medium-pair", "medium-path", "medium-info", "medium-only", "critical"} {
		g.AddNode(graph.Node{ID: res(n), Kind: graph.NodeResource, Type: "AWS::S3::Bucket"})
	}

	built := Build(out, g, mapper(t), Options{})
	m := mapper(t)
	want := []string{
		m.Pseudonym(res("critical")),
		m.Pseudonym(res("medium-pair")),
		m.Pseudonym(res("medium-path")),
		m.Pseudonym(res("medium-info")),
		m.Pseudonym(res("medium-only")),
		m.Pseudonym(res("low")),
	}
	got := make([]string, 0, len(built))
	for i := range built {
		got = append(got, built[i].ID)
	}
	if len(got) != len(want) {
		t.Fatalf("built %d units, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("rank %d = %q, want %q (scores %v)", i, got[i], want[i], scores(built))
		}
	}
	// Scores must be strictly decreasing here: equal scores would mean the
	// ordering above was decided by the tie-break, not by the ranking.
	for i := 1; i < len(built); i++ {
		if built[i-1].Score <= built[i].Score {
			t.Errorf("scores not strictly decreasing: %v", scores(built))
		}
	}
}

func scores(built []Unit) []int {
	out := make([]int, 0, len(built))
	for i := range built {
		out = append(out, built[i].Score)
	}
	return out
}

// MaxUnits is the cost ceiling: the top N by rank are sent and the rest are
// dropped, not queued.
func TestBuildReturnsAtMostMaxUnits(t *testing.T) {
	t.Parallel()
	g := graph.New()
	var findings []model.Finding
	for i := range 40 {
		arn := fmt.Sprintf("arn:aws:s3:::cap-bucket-%02d", i)
		g.AddNode(graph.Node{ID: arn, Kind: graph.NodeResource, Type: "AWS::S3::Bucket"})
		f := model.Finding{
			Source:      model.SourceProwler,
			RuleID:      "cspm/public",
			Severity:    model.Severity(1 + i%5),
			ResourceARN: arn,
		}
		f.EnsureID()
		findings = append(findings, f)
	}
	out := engine.Output{Result: model.Result{Findings: findings}}

	for _, tc := range []struct {
		name string
		opts Options
		want int
	}{
		{name: "explicit cap", opts: Options{MaxUnits: 3}, want: 3},
		{name: "default cap of 20", opts: Options{}, want: defaultMaxUnits},
		{name: "negative falls back to the default", opts: Options{MaxUnits: -7}, want: defaultMaxUnits},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			built := Build(out, g, mapper(t), tc.opts)
			if len(built) != tc.want {
				t.Fatalf("built %d units, want %d", len(built), tc.want)
			}
			if built[0].Severity != model.SeverityCritical {
				t.Errorf("first unit severity = %v, want the worst to survive the cut", built[0].Severity)
			}
		})
	}
}

// A unit over budget must come back inside it, and must say so: a silently
// partial unit would have the model reason about evidence it cannot see.
func TestBuildTruncatesUnitOverTokenBudget(t *testing.T) {
	t.Parallel()
	g := graph.New()
	g.AddNode(graph.Node{ID: bucketARN, Kind: graph.NodeResource, Type: "AWS::S3::Bucket", Name: bucketName})

	findings := []model.Finding{{
		Source:       model.SourceProwler,
		RuleID:       "s3_bucket_public_read",
		Severity:     model.SeverityCritical,
		ResourceARN:  bucketARN,
		ResourceType: "AWS::S3::Bucket",
		Title:        "public read",
		Description:  strings.Repeat("the critical detail. ", 6),
	}}
	for i := range 40 {
		findings = append(findings, model.Finding{
			Source:       model.SourceProwler,
			RuleID:       fmt.Sprintf("s3_bucket_tag_%02d", i),
			Severity:     model.SeverityLow,
			ResourceARN:  bucketARN,
			ResourceType: "AWS::S3::Bucket",
			Title:        "missing tag",
			Description:  strings.Repeat("padding that costs tokens. ", 10),
		})
	}
	for i := range findings {
		findings[i].EnsureID()
	}

	const maxTokens = 300
	built := Build(engine.Output{Result: model.Result{Findings: findings}}, g, mapper(t), Options{MaxTokensPerUnit: maxTokens})
	if len(built) != 1 {
		t.Fatalf("built %d units, want 1", len(built))
	}
	u := built[0]
	if u.EstimatedTokens > maxTokens {
		t.Errorf("unit is %d tokens (%d bytes), over the %d-token budget", u.EstimatedTokens, len(u.Payload), maxTokens)
	}

	var got payload
	if err := json.Unmarshal(u.Payload, &got); err != nil {
		t.Fatalf("payload is not valid JSON: %v", err)
	}
	if !got.Truncated {
		t.Error(`shrunk unit is missing "truncated": true`)
	}
	if len(got.Findings) >= len(findings) {
		t.Errorf("kept %d of %d findings; nothing was shed", len(got.Findings), len(findings))
	}
	// The lowest severities go first, so the critical must survive, and the
	// severity vector still reports what the payload no longer carries.
	if len(got.Findings) == 0 || got.Findings[0].Severity != "critical" {
		t.Errorf("critical finding did not survive truncation: %+v", got.Findings)
	}
	if got.SeverityVector.Critical != 1 || got.SeverityVector.Low != 40 {
		t.Errorf("severity vector = %+v, want the pre-truncation counts", got.SeverityVector)
	}
	// Truncation must not be able to leak what the full payload would not.
	if strings.Contains(string(u.Payload), bucketName) {
		t.Errorf("truncated payload leaked the bucket name:\n%s", u.Payload)
	}
}

// The second rung of the ladder. A unit whose weight is rule-match evidence
// rather than findings still has to fit, and the match itself — the verdict the
// unit exists to explain — must survive.
func TestBuildTrimsMatchEvidenceToFitBudget(t *testing.T) {
	t.Parallel()
	g := graph.New()
	g.AddNode(graph.Node{ID: bucketARN, Kind: graph.NodeResource, Type: "AWS::S3::Bucket", Name: bucketName})

	evidence := make([]string, 0, 30)
	for i := range 30 {
		evidence = append(evidence, fmt.Sprintf("statement %02d of the resource policy grants %s", i, strings.Repeat("s3:GetObject ", 6)))
	}
	out := engine.Output{Matches: []rules.Match{{
		RuleID:      "toxic/public-bucket-with-sensitive-data",
		Title:       "Public bucket holds regulated data",
		Severity:    model.SeverityCritical,
		Description: "Anonymous principals can read the objects.",
		Resources:   []string{bucketARN},
		Evidence:    evidence,
	}}}

	const maxTokens = 120
	built := Build(out, g, mapper(t), Options{MaxTokensPerUnit: maxTokens})
	if len(built) != 1 {
		t.Fatalf("built %d units, want 1", len(built))
	}
	if built[0].EstimatedTokens > maxTokens {
		t.Errorf("unit is %d tokens, over the %d-token budget:\n%s", built[0].EstimatedTokens, maxTokens, built[0].Payload)
	}
	var got payload
	if err := json.Unmarshal(built[0].Payload, &got); err != nil {
		t.Fatalf("payload is not valid JSON: %v", err)
	}
	if !got.Truncated {
		t.Error(`trimmed unit is missing "truncated": true`)
	}
	if len(got.Matches) != 1 {
		t.Fatalf("kept %d matches, want the match itself to survive", len(got.Matches))
	}
	if n := len(got.Matches[0].Evidence); n >= len(evidence) {
		t.Errorf("kept %d of %d evidence lines; nothing was trimmed", n, len(evidence))
	}
}

// The last rung. An entry with a large fan-out can exceed the budget on graph
// structure alone, with no findings and no evidence to shed; the evidence-free
// context is what goes then, and the pass has to terminate.
func TestBuildDropsContextWhenStructureAloneExceedsBudget(t *testing.T) {
	t.Parallel()
	g := graph.New()
	g.AddNode(graph.Node{ID: roleARN, Kind: graph.NodePrincipal, Type: "AWS::IAM::Role"})
	for i := range 200 {
		peer := fmt.Sprintf("arn:aws:s3:::fanout-bucket-%03d", i)
		g.AddNode(graph.Node{ID: peer, Kind: graph.NodeResource, Type: "AWS::S3::Bucket", Region: "us-east-1"})
		g.AddEdge(graph.Edge{From: roleARN, To: peer, Kind: graph.EdgeGrants, Actions: []string{"s3:GetObject", "s3:PutObject"}})
	}
	out := engine.Output{Result: model.Result{Findings: []model.Finding{{
		Source:      model.SourceNative,
		RuleID:      "privesc/" + privesc.TechniqueAttachPolicy,
		Severity:    model.SeverityHigh,
		ResourceARN: roleARN,
		Title:       "Role can attach any policy",
	}}}}

	const maxTokens = 200
	built := Build(out, g, mapper(t), Options{MaxTokensPerUnit: maxTokens})
	if len(built) != 1 {
		t.Fatalf("built %d units, want 1", len(built))
	}
	var got payload
	if err := json.Unmarshal(built[0].Payload, &got); err != nil {
		t.Fatalf("payload is not valid JSON: %v", err)
	}
	if built[0].EstimatedTokens > maxTokens {
		t.Errorf("unit is %d tokens, over the %d-token budget:\n%s", built[0].EstimatedTokens, maxTokens, built[0].Payload)
	}
	if !got.Truncated {
		t.Error(`shrunk unit is missing "truncated": true`)
	}
	if len(got.Resources) >= 200 {
		t.Errorf("kept %d context resources; the fan-out was not shed", len(got.Resources))
	}
	// Every edge must still point at a resource the unit describes, otherwise
	// the model is reading dangling references.
	known := map[string]bool{}
	for _, r := range got.Resources {
		known[r.ID] = true
	}
	for _, e := range got.Edges {
		if e.From != built[0].ID && !known[e.From] {
			t.Errorf("edge from unknown resource %q", e.From)
		}
		if e.To != built[0].ID && e.To != wildcard && e.To != graph.Internet && !known[e.To] {
			t.Errorf("edge to unknown resource %q", e.To)
		}
	}
}

// The hash is the cache key from docs/03 §2 step 5: identical attack surfaces
// must skip the model call, and any change to what the model would see must not.
func TestBuildHashIsStableAndContentAddressed(t *testing.T) {
	t.Parallel()
	out, g := exposedFixture()

	first := Build(out, g, mapper(t), Options{})
	second := Build(out, g, mapper(t), Options{})
	if len(first) != 1 || len(second) != 1 {
		t.Fatalf("built %d and %d units, want 1 each", len(first), len(second))
	}
	if !bytes.Equal(first[0].Payload, second[0].Payload) {
		t.Errorf("payloads differ across identical builds:\n%s\n%s", first[0].Payload, second[0].Payload)
	}
	if first[0].Hash != second[0].Hash {
		t.Errorf("hash %q != %q for identical input", first[0].Hash, second[0].Hash)
	}

	changed, changedGraph := exposedFixture()
	changed.Result.Findings[1].Description += " Versioning is off."
	third := Build(changed, changedGraph, mapper(t), Options{})
	if len(third) != 1 {
		t.Fatalf("built %d units, want 1", len(third))
	}
	if third[0].Hash == first[0].Hash {
		t.Error("hash unchanged after a finding description changed; the cache would serve a stale verdict")
	}
}

// Build sits in the autopilot loop, where a panic takes the daemon with it.
// None of these inputs is a programming error the caller can be expected to
// have ruled out.
func TestBuildToleratesDegenerateInput(t *testing.T) {
	t.Parallel()
	full, g := exposedFixture()

	tests := []struct {
		name      string
		out       engine.Output
		g         *graph.Graph
		m         *pseudonym.Mapper
		wantUnits int
	}{
		{name: "zero output and nil graph", wantUnits: 0},
		// Without a graph the rule match still clusters the resources it names,
		// so the whole toxic combination stays in one unit and only the CVE
		// sub-resource, which no match mentions, stands alone.
		{name: "empty graph with findings", out: full, g: graph.New(), wantUnits: 2},
		{name: "nil graph with findings", out: full, wantUnits: 2},
		{
			name: "match naming a resource the graph never saw",
			out: engine.Output{Matches: []rules.Match{{
				RuleID:    "toxic/ghost",
				Severity:  model.SeverityHigh,
				Resources: []string{"arn:aws:s3:::ghost-bucket-not-in-graph"},
				Evidence:  []string{"the collector never saw this bucket"},
			}}},
			g:         graph.New(),
			wantUnits: 1,
		},
		{
			name:      "findings whose resource is empty",
			out:       engine.Output{Result: model.Result{Findings: []model.Finding{{RuleID: "cspm/orphan", Severity: model.SeverityHigh}}}},
			wantUnits: 0,
		},
		{
			// Every identifier is too short to scrub out of prose, so the
			// replacement table ends up empty. Scrubbing still has to work.
			name: "identifiers shorter than the scrub threshold",
			out: engine.Output{Result: model.Result{Findings: []model.Finding{{
				RuleID:      "cspm/tiny",
				Severity:    model.SeverityMedium,
				ResourceARN: "sqs",
				Title:       "queue sqs is unencrypted",
			}}}},
			wantUnits: 1,
		},
		{
			// The wildcard and the Internet sentinel are edge facts, not
			// resources: a unit rooted at either would describe nothing.
			name: "path through the wildcard and the internet sentinel",
			out: engine.Output{Paths: []privesc.Path{{
				TechniqueID: privesc.TechniqueAttachPolicy,
				Severity:    model.SeverityHigh,
				Principal:   wildcard,
				Target:      graph.Internet,
			}}},
			wantUnits: 0,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := tc.m
			if m == nil {
				m = mapper(t)
			}
			built := Build(tc.out, tc.g, m, Options{})
			if len(built) != tc.wantUnits {
				t.Fatalf("built %d units, want %d", len(built), tc.wantUnits)
			}
			for i := range built {
				if !json.Valid(built[i].Payload) {
					t.Errorf("unit %d payload is not valid JSON: %s", i, built[i].Payload)
				}
			}
		})
	}

	// A nil Mapper fails closed. Returning units would mean emitting raw ARNs.
	if built := Build(full, g, nil, Options{}); built != nil {
		t.Errorf("nil mapper produced %d units; it must fail closed", len(built))
	}
}
