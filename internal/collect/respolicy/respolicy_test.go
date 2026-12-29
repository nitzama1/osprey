package respolicy

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	ecrtypes "github.com/aws/aws-sdk-go-v2/service/ecr/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	snstypes "github.com/aws/aws-sdk-go-v2/service/sns/types"
	"github.com/aws/aws-sdk-go-v2/service/sqs"

	"github.com/nitzama1/osprey/internal/graph"
)

const (
	testAccount = "111122223333"
	testRegion  = "us-east-1"
	bucketName  = "assets"
	bucketARNv  = "arn:aws:s3:::assets"
)

func findEdge(g *graph.Graph, from, to string, kind graph.EdgeKind) (graph.Edge, bool) {
	for e := range g.OutKind(from, kind) {
		if e.To == to {
			return e, true
		}
	}
	return graph.Edge{}, false
}

func nodeAttr(t *testing.T, g *graph.Graph, id, key string) string {
	t.Helper()
	n, ok := g.Node(id)
	if !ok {
		t.Fatalf("node %q missing from graph", id)
	}
	return n.Attrs[key]
}

// runS3 drives a collection with S3 as the only configured service.
func runS3(t *testing.T, f *fakeS3) (*graph.Graph, *Collector) {
	t.Helper()
	c := &Collector{S3: f, Region: testRegion, AccountID: testAccount}
	g := graph.New()
	if err := c.Collect(context.Background(), g); err != nil {
		t.Fatalf("Collect: unexpected error %v", err)
	}
	return g, c
}

func oneBucket(policyDoc string, pab *s3.GetPublicAccessBlockOutput) *fakeS3 {
	f := &fakeS3{
		pages: []*s3.ListBucketsOutput{{
			Buckets: []s3types.Bucket{{
				Name:         aws.String(bucketName),
				BucketRegion: aws.String(testRegion),
			}},
		}},
	}
	if policyDoc != "" {
		f.policies = map[string]string{bucketName: policyDoc}
	}
	if pab != nil {
		f.pab = map[string]*s3.GetPublicAccessBlockOutput{bucketName: pab}
	}
	return f
}

func blockConfig(blockPolicy, restrict bool) *s3.GetPublicAccessBlockOutput {
	return &s3.GetPublicAccessBlockOutput{
		PublicAccessBlockConfiguration: &s3types.PublicAccessBlockConfiguration{
			BlockPublicAcls:       aws.Bool(false),
			IgnorePublicAcls:      aws.Bool(false),
			BlockPublicPolicy:     aws.Bool(blockPolicy),
			RestrictPublicBuckets: aws.Bool(restrict),
		},
	}
}

const (
	anonymousPolicy = `{
	  "Version": "2012-10-17",
	  "Statement": [{
	    "Sid": "PublicRead",
	    "Effect": "Allow",
	    "Principal": "*",
	    "Action": ["s3:GetObject", "s3:PutObject"],
	    "Resource": "arn:aws:s3:::assets/*"
	  }]
	}`

	conditionedAnonymousPolicy = `{
	  "Version": "2012-10-17",
	  "Statement": [{
	    "Sid": "OrgOnly",
	    "Effect": "Allow",
	    "Principal": "*",
	    "Action": "s3:GetObject",
	    "Resource": "arn:aws:s3:::assets/*",
	    "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}
	  }]
	}`

	crossAccountPolicy = `{
	  "Version": "2012-10-17",
	  "Statement": [{
	    "Sid": "PartnerRead",
	    "Effect": "Allow",
	    "Principal": {"AWS": "arn:aws:iam::999999999999:root"},
	    "Action": ["s3:GetObject", "s3:ListBucket"],
	    "Resource": "arn:aws:s3:::assets/*"
	  }]
	}`
)

// TestAnonymousBucketPolicy pins the distinction the whole collector exists to
// make: an unconditioned anonymous grant is internet exposure, the same grant
// behind a condition is not, and a public access block overrides both.
func TestAnonymousBucketPolicy(t *testing.T) {
	tests := []struct {
		name             string
		policy           string
		pab              *s3.GetPublicAccessBlockOutput
		wantInternetEdge bool
		wantAnonymous    string // node attr anonymous_access
		wantEdgeAttrs    map[string]string
		wantSuppressed   string // node attr public_policy_suppressed
	}{
		{
			name:             "unconditioned anonymous grant is internet exposure",
			policy:           anonymousPolicy,
			wantInternetEdge: true,
			wantAnonymous:    "true",
			wantEdgeAttrs: map[string]string{
				"anonymous":   "true",
				"conditioned": "false",
				"source":      sourceBucketPolicy,
				"sid":         "PublicRead",
			},
		},
		{
			name:             "conditioned anonymous grant is not internet exposure",
			policy:           conditionedAnonymousPolicy,
			wantInternetEdge: false,
			wantAnonymous:    "conditioned",
			wantEdgeAttrs: map[string]string{
				"anonymous":   "true",
				"conditioned": "true",
			},
		},
		{
			name:             "block public policy suppresses the internet edge",
			policy:           anonymousPolicy,
			pab:              blockConfig(true, false),
			wantInternetEdge: false,
			wantAnonymous:    "true",
			wantEdgeAttrs: map[string]string{
				"anonymous":     "true",
				"conditioned":   "false",
				"suppressed_by": "s3:BlockPublicPolicy",
			},
			wantSuppressed: "s3:BlockPublicPolicy",
		},
		{
			name:             "restrict public buckets also suppresses the internet edge",
			policy:           anonymousPolicy,
			pab:              blockConfig(false, true),
			wantInternetEdge: false,
			wantAnonymous:    "true",
			wantEdgeAttrs: map[string]string{
				"suppressed_by": "s3:RestrictPublicBuckets",
			},
			wantSuppressed: "s3:RestrictPublicBuckets",
		},
		{
			name:             "public access block off leaves the exposure visible",
			policy:           anonymousPolicy,
			pab:              blockConfig(false, false),
			wantInternetEdge: true,
			wantAnonymous:    "true",
			wantEdgeAttrs:    map[string]string{"anonymous": "true"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g, c := runS3(t, oneBucket(tt.policy, tt.pab))
			if len(c.Warnings()) != 0 {
				t.Fatalf("unexpected warnings: %v", c.Warnings())
			}

			if got := g.IsInternetExposed(bucketARNv); got != tt.wantInternetEdge {
				t.Errorf("IsInternetExposed = %v, want %v", got, tt.wantInternetEdge)
			}
			if got := nodeAttr(t, g, bucketARNv, "anonymous_access"); got != tt.wantAnonymous {
				t.Errorf("anonymous_access = %q, want %q", got, tt.wantAnonymous)
			}
			if got := nodeAttr(t, g, bucketARNv, "public_policy_suppressed"); got != tt.wantSuppressed {
				t.Errorf("public_policy_suppressed = %q, want %q", got, tt.wantSuppressed)
			}

			grantEdge, ok := findEdge(g, anonymousPrincipal, bucketARNv, graph.EdgeGrants)
			if !ok {
				t.Fatal("missing grants edge from the anonymous principal")
			}
			for k, want := range tt.wantEdgeAttrs {
				if got := grantEdge.Attrs[k]; got != want {
					t.Errorf("grants edge attr %q = %q, want %q", k, got, want)
				}
			}
			trustEdge, ok := findEdge(g, bucketARNv, anonymousPrincipal, graph.EdgeTrusts)
			if !ok {
				t.Fatal("missing trusts edge to the anonymous principal")
			}
			if trustEdge.Attrs["anonymous"] != "true" {
				t.Errorf("trusts edge anonymous = %q, want \"true\"", trustEdge.Attrs["anonymous"])
			}
			if len(trustEdge.Actions) != 0 {
				t.Errorf("trusts edge carries actions %v, want none", trustEdge.Actions)
			}
		})
	}
}

// TestCrossAccountBucketPolicy checks the pair of edges a named external
// principal produces, and that the action patterns survive verbatim.
func TestCrossAccountBucketPolicy(t *testing.T) {
	const partner = "arn:aws:iam::999999999999:root"

	g, c := runS3(t, oneBucket(crossAccountPolicy, nil))
	if len(c.Warnings()) != 0 {
		t.Fatalf("unexpected warnings: %v", c.Warnings())
	}

	if g.IsInternetExposed(bucketARNv) {
		t.Error("a cross-account grant must not be internet exposure")
	}
	if got := nodeAttr(t, g, bucketARNv, "external_access"); got != "true" {
		t.Errorf("external_access = %q, want \"true\"", got)
	}
	if got := nodeAttr(t, g, bucketARNv, "anonymous_access"); got != "false" {
		t.Errorf("anonymous_access = %q, want \"false\"", got)
	}

	trustEdge, ok := findEdge(g, bucketARNv, partner, graph.EdgeTrusts)
	if !ok {
		t.Fatal("missing trusts edge to the partner account")
	}
	if trustEdge.Attrs["external"] != "true" {
		t.Errorf("trusts edge external = %q, want \"true\"", trustEdge.Attrs["external"])
	}

	grantEdge, ok := findEdge(g, partner, bucketARNv, graph.EdgeGrants)
	if !ok {
		t.Fatal("missing inverse grants edge from the partner account")
	}
	want := []string{"s3:GetObject", "s3:ListBucket"}
	if len(grantEdge.Actions) != len(want) {
		t.Fatalf("grants actions = %v, want %v", grantEdge.Actions, want)
	}
	for i := range want {
		if grantEdge.Actions[i] != want[i] {
			t.Errorf("grants action %d = %q, want %q", i, grantEdge.Actions[i], want[i])
		}
	}

	principal, ok := g.Node(partner)
	if !ok {
		t.Fatal("partner principal node missing")
	}
	if principal.Kind != graph.NodePrincipal {
		t.Errorf("partner node kind = %q, want %q", principal.Kind, graph.NodePrincipal)
	}
	if principal.Type != "AWS::IAM::AccountRoot" {
		t.Errorf("partner node type = %q, want AWS::IAM::AccountRoot", principal.Type)
	}
}

// TestSameAccountPrincipalIsNotExternal guards the false-positive direction:
// the account under scan is not a third party.
func TestSameAccountPrincipalIsNotExternal(t *testing.T) {
	doc := `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:role/app"},
	         "Action":"s3:GetObject","Resource":"arn:aws:s3:::assets/*"}]}`
	g, _ := runS3(t, oneBucket(doc, nil))

	edge, ok := findEdge(g, "arn:aws:iam::111122223333:role/app", bucketARNv, graph.EdgeGrants)
	if !ok {
		t.Fatal("missing grants edge from the in-account role")
	}
	if got := edge.Attrs["external"]; got != "" {
		t.Errorf("external attr = %q, want unset", got)
	}
	if got := nodeAttr(t, g, bucketARNv, "external_access"); got != "false" {
		t.Errorf("external_access = %q, want \"false\"", got)
	}
}

// TestDenyStatementMarksGrantAsUpperBound checks that a deny is recorded as
// context rather than modeled as an edge.
func TestDenyStatementMarksGrantAsUpperBound(t *testing.T) {
	doc := `{"Statement":[
	  {"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::assets/*"},
	  {"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::assets/secret/*"}
	]}`
	g, _ := runS3(t, oneBucket(doc, nil))

	edge, ok := findEdge(g, anonymousPrincipal, bucketARNv, graph.EdgeGrants)
	if !ok {
		t.Fatal("missing anonymous grants edge")
	}
	if edge.Attrs["has_deny"] != "true" {
		t.Errorf("has_deny = %q, want \"true\"", edge.Attrs["has_deny"])
	}
	if g.EdgeCount() != 3 {
		// trusts + grants + exposes; the deny must not add a fourth.
		t.Errorf("EdgeCount = %d, want 3", g.EdgeCount())
	}
}

// TestUnconditionedStatementWinsAggregation covers the merge rule: when one
// statement fences a principal and another does not, the grant is
// unconditional, because the attacker only needs the weaker statement.
func TestUnconditionedStatementWinsAggregation(t *testing.T) {
	doc := `{"Statement":[
	  {"Sid":"Fenced","Effect":"Allow","Principal":"*","Action":"s3:GetObject",
	   "Resource":"arn:aws:s3:::assets/*","Condition":{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}},
	  {"Sid":"Open","Effect":"Allow","Principal":"*","Action":"s3:ListBucket",
	   "Resource":"arn:aws:s3:::assets"}
	]}`
	g, _ := runS3(t, oneBucket(doc, nil))

	edge, ok := findEdge(g, anonymousPrincipal, bucketARNv, graph.EdgeGrants)
	if !ok {
		t.Fatal("missing anonymous grants edge")
	}
	if edge.Attrs["conditioned"] != "false" {
		t.Errorf("conditioned = %q, want \"false\"", edge.Attrs["conditioned"])
	}
	if got := edge.Attrs["sid"]; got != "Fenced,Open" {
		t.Errorf("sid = %q, want \"Fenced,Open\"", got)
	}
	if len(edge.Actions) != 2 {
		t.Errorf("actions = %v, want both statements' actions", edge.Actions)
	}
	if !g.IsInternetExposed(bucketARNv) {
		t.Error("the unconditioned statement must still produce internet exposure")
	}
}

// TestAllowNotPrincipalIsAnonymous covers the third spelling of "everyone":
// an allow that excludes a list rather than naming one.
func TestAllowNotPrincipalIsAnonymous(t *testing.T) {
	doc := `{"Statement":[{"Effect":"Allow","NotPrincipal":{"AWS":"arn:aws:iam::111122223333:role/app"},
	         "Action":"s3:GetObject","Resource":"arn:aws:s3:::assets/*"}]}`
	g, _ := runS3(t, oneBucket(doc, nil))

	edge, ok := findEdge(g, anonymousPrincipal, bucketARNv, graph.EdgeGrants)
	if !ok {
		t.Fatal("missing anonymous grants edge for Allow + NotPrincipal")
	}
	if edge.Attrs["anonymous"] != "true" {
		t.Errorf("anonymous = %q, want \"true\"", edge.Attrs["anonymous"])
	}
	if got := edge.Attrs["not_principal"]; got != "arn:aws:iam::111122223333:role/app" {
		t.Errorf("not_principal = %q, want the excluded role", got)
	}
	if !g.IsInternetExposed(bucketARNv) {
		t.Error("Allow + NotPrincipal without a condition is internet exposure")
	}
}

// TestBucketPostureAttributes covers the facts the data rules select on.
func TestBucketPostureAttributes(t *testing.T) {
	f := oneBucket("", nil)
	f.encryption = map[string]*s3.GetBucketEncryptionOutput{
		bucketName: {ServerSideEncryptionConfiguration: &s3types.ServerSideEncryptionConfiguration{
			Rules: []s3types.ServerSideEncryptionRule{{
				ApplyServerSideEncryptionByDefault: &s3types.ServerSideEncryptionByDefault{
					SSEAlgorithm:   s3types.ServerSideEncryptionAwsKms,
					KMSMasterKeyID: aws.String("arn:aws:kms:us-east-1:111122223333:key/abc"),
				},
			}},
		}},
	}
	f.versioning = map[string]*s3.GetBucketVersioningOutput{
		bucketName: {Status: s3types.BucketVersioningStatusSuspended},
	}

	g, c := runS3(t, f)
	if len(c.Warnings()) != 0 {
		t.Fatalf("unexpected warnings: %v", c.Warnings())
	}

	want := map[string]string{
		"encrypted":            "true",
		"encryption_algorithm": "aws:kms",
		"kms_key":              "arn:aws:kms:us-east-1:111122223333:key/abc",
		"versioning":           "suspended",
		"mfa_delete":           "false",
		"public_access_block":  "false",
		"block_public_policy":  "false",
		"resource_policy":      "false",
		"anonymous_access":     "false",
		"location":             testRegion,
	}
	for k, v := range want {
		if got := nodeAttr(t, g, bucketARNv, k); got != v {
			t.Errorf("bucket attr %q = %q, want %q", k, got, v)
		}
	}
}

// TestUnencryptedBucketIsRecordedExplicitly checks the absent-encryption path,
// which is the value the data rules match on.
func TestUnencryptedBucketIsRecordedExplicitly(t *testing.T) {
	g, c := runS3(t, oneBucket("", nil))
	if len(c.Warnings()) != 0 {
		t.Fatalf("unexpected warnings: %v", c.Warnings())
	}
	if got := nodeAttr(t, g, bucketARNv, "encrypted"); got != "false" {
		t.Errorf("encrypted = %q, want \"false\"", got)
	}
	if got := nodeAttr(t, g, bucketARNv, "versioning"); got != "disabled" {
		t.Errorf("versioning = %q, want \"disabled\"", got)
	}
}

// TestUnknownPostureIsNotGuessed: an AccessDenied on the encryption read must
// leave the attribute unset, because stamping "false" would invent a finding.
func TestUnknownPostureIsNotGuessed(t *testing.T) {
	f := oneBucket("", nil)
	f.encErr = map[string]error{bucketName: apiErr("AccessDenied", "denied")}

	g, c := runS3(t, f)
	n, ok := g.Node(bucketARNv)
	if !ok {
		t.Fatal("bucket node missing")
	}
	if _, present := n.Attrs["encrypted"]; present {
		t.Errorf("encrypted attr = %q, want unset when the read failed", n.Attrs["encrypted"])
	}
	if len(c.Warnings()) != 1 || !strings.HasPrefix(c.Warnings()[0], "s3:GetBucketEncryption(assets):") {
		t.Errorf("warnings = %v, want one s3:GetBucketEncryption warning", c.Warnings())
	}
}

// TestUnknownPublicAccessBlockDoesNotSuppress: with the block state unreadable,
// reporting the possible exposure beats silently deciding the bucket is safe.
func TestUnknownPublicAccessBlockDoesNotSuppress(t *testing.T) {
	f := oneBucket(anonymousPolicy, nil)
	f.pabErr = map[string]error{bucketName: apiErr("AccessDenied", "denied")}

	g, c := runS3(t, f)
	if !g.IsInternetExposed(bucketARNv) {
		t.Error("unknown public access block must not suppress the internet edge")
	}
	if len(c.Warnings()) != 1 || !strings.HasPrefix(c.Warnings()[0], "s3:GetPublicAccessBlock(assets):") {
		t.Errorf("warnings = %v, want one s3:GetPublicAccessBlock warning", c.Warnings())
	}
}

// TestBucketARNSynthesis documents the construction rule: S3 ARNs carry no
// region or account, so only the partition varies, and it follows from the
// bucket's location.
func TestBucketARNSynthesis(t *testing.T) {
	tests := []struct {
		name, bucket, region, fallback, want string
	}{
		{"commercial", "assets", "us-east-1", "", "arn:aws:s3:::assets"},
		{"region falls back to the collector's", "assets", "", "eu-west-1", "arn:aws:s3:::assets"},
		{"china partition", "assets", "cn-north-1", "", "arn:aws-cn:s3:::assets"},
		{"govcloud partition", "assets", "us-gov-west-1", "", "arn:aws-us-gov:s3:::assets"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := bucketARN(tt.bucket, tt.region, tt.fallback); got != tt.want {
				t.Errorf("bucketARN(%q, %q, %q) = %q, want %q", tt.bucket, tt.region, tt.fallback, got, tt.want)
			}
		})
	}
}

// TestBucketARNUsesResolvedLocation exercises the GetBucketLocation fallback
// end to end: ListBuckets omitted the region, so the partition has to come
// from the location lookup.
func TestBucketARNUsesResolvedLocation(t *testing.T) {
	f := &fakeS3{
		pages: []*s3.ListBucketsOutput{{
			Buckets: []s3types.Bucket{{Name: aws.String(bucketName)}},
		}},
		location: map[string]*s3.GetBucketLocationOutput{
			bucketName: {LocationConstraint: s3types.BucketLocationConstraintCnNorth1},
		},
	}
	c := &Collector{S3: f, Region: testRegion, AccountID: testAccount}
	g := graph.New()
	if err := c.Collect(context.Background(), g); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	const want = "arn:aws-cn:s3:::assets"
	n, ok := g.Node(want)
	if !ok {
		t.Fatalf("node %q missing; graph has %d nodes", want, g.NodeCount())
	}
	if n.Region != "cn-north-1" {
		t.Errorf("node region = %q, want cn-north-1", n.Region)
	}
}

// TestBucketLocationLegacyEUAlias: GetBucketLocation answers "EU" for
// eu-west-1 and an empty constraint for us-east-1.
func TestBucketLocationAliases(t *testing.T) {
	tests := []struct {
		name       string
		constraint s3types.BucketLocationConstraint
		want       string
	}{
		{"empty means us-east-1", "", "us-east-1"},
		{"legacy EU alias", s3types.BucketLocationConstraintEu, "eu-west-1"},
		{"plain region", s3types.BucketLocationConstraintApSouth1, "ap-south-1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeS3{location: map[string]*s3.GetBucketLocationOutput{
				bucketName: {LocationConstraint: tt.constraint},
			}}
			c := &Collector{S3: f, Region: testRegion}
			if got := c.bucketLocation(context.Background(), bucketName); got != tt.want {
				t.Errorf("bucketLocation = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestQueueARNSynthesis documents the construction rule for SQS, whose list
// call returns URLs rather than ARNs.
func TestQueueARNSynthesis(t *testing.T) {
	tests := []struct {
		name, url, fallback, want string
		wantOK                    bool
	}{
		{
			name:   "current endpoint layout",
			url:    "https://sqs.eu-west-2.amazonaws.com/111122223333/orders",
			want:   "arn:aws:sqs:eu-west-2:111122223333:orders",
			wantOK: true,
		},
		{
			name:   "legacy endpoint layout",
			url:    "https://us-east-1.queue.amazonaws.com/111122223333/orders",
			want:   "arn:aws:sqs:us-east-1:111122223333:orders",
			wantOK: true,
		},
		{
			name:   "vpc endpoint host still names the region",
			url:    "https://vpce-0a1b-2c3d.sqs.ap-south-1.vpce.amazonaws.com/111122223333/orders",
			want:   "arn:aws:sqs:ap-south-1:111122223333:orders",
			wantOK: true,
		},
		{
			name:   "china partition",
			url:    "https://sqs.cn-north-1.amazonaws.com.cn/111122223333/orders",
			want:   "arn:aws-cn:sqs:cn-north-1:111122223333:orders",
			wantOK: true,
		},
		{
			name:   "fifo suffix is part of the name",
			url:    "https://sqs.us-east-1.amazonaws.com/111122223333/orders.fifo",
			want:   "arn:aws:sqs:us-east-1:111122223333:orders.fifo",
			wantOK: true,
		},
		{
			name:     "unknown host falls back to the collector region",
			url:      "https://queue.internal/111122223333/orders",
			fallback: "us-west-2",
			want:     "arn:aws:sqs:us-west-2:111122223333:orders",
			wantOK:   true,
		},
		{
			name:   "no region anywhere is a refusal, not a malformed ARN",
			url:    "https://queue.internal/111122223333/orders",
			wantOK: false,
		},
		{
			name:   "path too short",
			url:    "https://sqs.us-east-1.amazonaws.com/orders",
			wantOK: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := queueARNFromURL(tt.url, tt.fallback)
			if ok != tt.wantOK {
				t.Fatalf("queueARNFromURL ok = %v, want %v (got %q)", ok, tt.wantOK, got)
			}
			if ok && got != tt.want {
				t.Errorf("queueARNFromURL = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestQueueNodeUsesSynthesizedARN drives the synthesis through Collect: the
// attribute response omits QueueArn, so the node ID has to come from the URL.
func TestQueueNodeUsesSynthesizedARN(t *testing.T) {
	const queueURL = "https://sqs.us-east-1.amazonaws.com/111122223333/orders"
	f := &fakeSQS{
		pages: []*sqs.ListQueuesOutput{{QueueUrls: []string{queueURL}}},
		attrs: map[string]map[string]string{queueURL: {
			"Policy": `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"sqs:SendMessage",
			            "Resource":"arn:aws:sqs:us-east-1:111122223333:orders"}]}`,
			"SqsManagedSseEnabled": "true",
		}},
	}
	c := &Collector{SQS: f, Region: testRegion, AccountID: testAccount}
	g := graph.New()
	if err := c.Collect(context.Background(), g); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(c.Warnings()) != 0 {
		t.Fatalf("unexpected warnings: %v", c.Warnings())
	}

	const want = "arn:aws:sqs:us-east-1:111122223333:orders"
	n, ok := g.Node(want)
	if !ok {
		t.Fatalf("queue node %q missing; graph has %d nodes", want, g.NodeCount())
	}
	if n.Type != TypeQueue {
		t.Errorf("node type = %q, want %q", n.Type, TypeQueue)
	}
	if n.Name != "orders" {
		t.Errorf("node name = %q, want orders", n.Name)
	}
	if n.Attrs["encrypted"] != "true" {
		t.Errorf("encrypted = %q, want \"true\" for SQS-managed SSE", n.Attrs["encrypted"])
	}
	if n.Attrs["queue_url"] != queueURL {
		t.Errorf("queue_url = %q, want %q", n.Attrs["queue_url"], queueURL)
	}
	if !g.IsInternetExposed(want) {
		t.Error("anonymous unconditioned queue policy must expose the queue")
	}
}

// TestQueueARNAttributePreferred: when the API hands back the real ARN, that
// wins over anything synthesized from the URL.
func TestQueueARNAttributePreferred(t *testing.T) {
	const queueURL = "https://sqs.internal.example/111122223333/orders"
	const realARN = "arn:aws:sqs:eu-central-1:111122223333:orders"
	f := &fakeSQS{
		pages: []*sqs.ListQueuesOutput{{QueueUrls: []string{queueURL}}},
		attrs: map[string]map[string]string{queueURL: {"QueueArn": realARN}},
	}
	c := &Collector{SQS: f, Region: testRegion}
	g := graph.New()
	if err := c.Collect(context.Background(), g); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if _, ok := g.Node(realARN); !ok {
		t.Fatalf("queue node %q missing", realARN)
	}
	if n, _ := g.Node(realARN); n.Region != "eu-central-1" {
		t.Errorf("region = %q, want eu-central-1", n.Region)
	}
}

// fullAccount wires every service with exactly one object so the whole-collector
// tests can assert on all six at once.
func fullAccount() *Collector {
	return &Collector{
		Region:    testRegion,
		AccountID: testAccount,
		S3: &fakeS3{pages: []*s3.ListBucketsOutput{{
			Buckets: []s3types.Bucket{{Name: aws.String(bucketName), BucketRegion: aws.String(testRegion)}},
		}}},
		KMS: &fakeKMS{pages: []*kms.ListKeysOutput{{
			Keys: []kmstypes.KeyListEntry{{
				KeyId:  aws.String("abcd-1234"),
				KeyArn: aws.String("arn:aws:kms:us-east-1:111122223333:key/abcd-1234"),
			}},
		}}},
		Lambda: &fakeLambda{pages: []*lambda.ListFunctionsOutput{{
			Functions: []lambdatypes.FunctionConfiguration{{
				FunctionName: aws.String("api"),
				FunctionArn:  aws.String("arn:aws:lambda:us-east-1:111122223333:function:api"),
				Role:         aws.String("arn:aws:iam::111122223333:role/api-exec"),
				Runtime:      lambdatypes.RuntimeNodejs20x,
				Handler:      aws.String("index.handler"),
			}},
		}}},
		SQS: &fakeSQS{
			pages: []*sqs.ListQueuesOutput{{
				QueueUrls: []string{"https://sqs.us-east-1.amazonaws.com/111122223333/orders"},
			}},
			attrs: map[string]map[string]string{
				"https://sqs.us-east-1.amazonaws.com/111122223333/orders": {},
			},
		},
		SNS: &fakeSNS{
			pages: []*sns.ListTopicsOutput{{
				Topics: []snstypes.Topic{{TopicArn: aws.String("arn:aws:sns:us-east-1:111122223333:alerts")}},
			}},
			attrs: map[string]map[string]string{
				"arn:aws:sns:us-east-1:111122223333:alerts": {},
			},
		},
		ECR: &fakeECR{pages: []*ecr.DescribeRepositoriesOutput{{
			Repositories: []ecrtypes.Repository{{
				RepositoryName: aws.String("api"),
				RepositoryArn:  aws.String("arn:aws:ecr:us-east-1:111122223333:repository/api"),
				RepositoryUri:  aws.String("111122223333.dkr.ecr.us-east-1.amazonaws.com/api"),
				RegistryId:     aws.String(testAccount),
			}},
		}}},
	}
}

var allResourceARNs = []struct{ arn, kind string }{
	{"arn:aws:s3:::assets", TypeBucket},
	{"arn:aws:kms:us-east-1:111122223333:key/abcd-1234", TypeKey},
	{"arn:aws:lambda:us-east-1:111122223333:function:api", TypeFunction},
	{"arn:aws:sqs:us-east-1:111122223333:orders", TypeQueue},
	{"arn:aws:sns:us-east-1:111122223333:alerts", TypeTopic},
	{"arn:aws:ecr:us-east-1:111122223333:repository/api", TypeRepository},
}

// TestMissingPolicyIsNotAnError is the core failure-model contract: every
// service's "there is no policy here" error code resolves to no policy, no
// warning, and a resource node that still lands in the graph. The fakes return
// the real service codes — NoSuchBucketPolicy, NotFoundException,
// ResourceNotFoundException, RepositoryPolicyNotFoundException — because those
// are what a well-configured account actually answers.
func TestMissingPolicyIsNotAnError(t *testing.T) {
	c := fullAccount()
	g := graph.New()
	if err := c.Collect(context.Background(), g); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(c.Warnings()) != 0 {
		t.Fatalf("missing policies produced warnings: %v", c.Warnings())
	}

	for _, want := range allResourceARNs {
		n, ok := g.Node(want.arn)
		if !ok {
			t.Errorf("node %q missing", want.arn)
			continue
		}
		if n.Kind != graph.NodeResource {
			t.Errorf("%s kind = %q, want %q", want.arn, n.Kind, graph.NodeResource)
		}
		if n.Type != want.kind {
			t.Errorf("%s type = %q, want %q", want.arn, n.Type, want.kind)
		}
		if n.Attrs["resource_policy"] != "false" {
			t.Errorf("%s resource_policy = %q, want \"false\"", want.arn, n.Attrs["resource_policy"])
		}
		if n.Attrs["anonymous_access"] != "false" {
			t.Errorf("%s anonymous_access = %q, want \"false\"", want.arn, n.Attrs["anonymous_access"])
		}
	}

	for edge := range g.Edges() {
		if edge.Kind == graph.EdgeTrusts || edge.Kind == graph.EdgeExposes {
			t.Errorf("unexpected %s edge %s -> %s with no policies present", edge.Kind, edge.From, edge.To)
		}
	}
}

// TestGenuineErrorWarnsWithoutAbortingOtherServices: a real API failure in one
// service must cost that service only. The account scan keeps everything else.
func TestGenuineErrorWarnsWithoutAbortingOtherServices(t *testing.T) {
	c := fullAccount()
	c.KMS.(*fakeKMS).listErr = boom("kms")
	c.SQS.(*fakeSQS).attrErr = map[string]error{
		"https://sqs.us-east-1.amazonaws.com/111122223333/orders": boom("sqs"),
	}
	c.ECR.(*fakeECR).policyErr = map[string]error{"api": apiErr("AccessDeniedException", "denied")}

	g := graph.New()
	if err := c.Collect(context.Background(), g); err != nil {
		t.Fatalf("Collect returned an error for per-service failures: %v", err)
	}

	wantPrefixes := []string{
		"kms:ListKeys:",
		"sqs:GetQueueAttributes(https://sqs.us-east-1.amazonaws.com/111122223333/orders):",
		"ecr:GetRepositoryPolicy(api):",
	}
	got := c.Warnings()
	if len(got) != len(wantPrefixes) {
		t.Fatalf("warnings = %v, want %d entries", got, len(wantPrefixes))
	}
	for i, prefix := range wantPrefixes {
		if !strings.HasPrefix(got[i], prefix) {
			t.Errorf("warning %d = %q, want prefix %q", i, got[i], prefix)
		}
	}

	// The failed services contributed nothing; every other one still did.
	for _, want := range allResourceARNs {
		_, ok := g.Node(want.arn)
		failed := want.kind == TypeKey || want.kind == TypeQueue
		if ok == failed {
			t.Errorf("node %q present = %v, want %v", want.arn, ok, !failed)
		}
	}
	// ECR only lost its policy read, so the repository itself is still there.
	if got := nodeAttr(t, g, "arn:aws:ecr:us-east-1:111122223333:repository/api", "uri"); got == "" {
		t.Error("ECR repository lost its metadata after a policy read failure")
	}
}

// TestLambdaExecutionRoleIsCanAssume: the function's credentials are its
// execution role, which is what lets an exposure rule reach an escalation path
// hanging off that role.
func TestLambdaExecutionRoleIsCanAssume(t *testing.T) {
	c := fullAccount()
	c.Lambda.(*fakeLambda).policies = map[string]string{
		"api": `{"Statement":[{"Sid":"UrlInvoke","Effect":"Allow","Principal":"*",
		         "Action":"lambda:InvokeFunctionUrl",
		         "Resource":"arn:aws:lambda:us-east-1:111122223333:function:api",
		         "Condition":{"StringEquals":{"lambda:FunctionUrlAuthType":"NONE"}}}]}`,
	}
	g := graph.New()
	if err := c.Collect(context.Background(), g); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	const fn = "arn:aws:lambda:us-east-1:111122223333:function:api"
	const role = "arn:aws:iam::111122223333:role/api-exec"
	if !g.HasEdge(fn, role, graph.EdgeCanAssume) {
		t.Fatal("missing can-assume edge from the function to its execution role")
	}
	if got := nodeAttr(t, g, fn, "runtime"); got != "nodejs20.x" {
		t.Errorf("runtime = %q, want nodejs20.x", got)
	}
	if got := nodeAttr(t, g, fn, "role"); got != role {
		t.Errorf("role attr = %q, want %q", got, role)
	}
	// The invoke grant is anonymous but conditioned, so no internet edge.
	if g.IsInternetExposed(fn) {
		t.Error("a conditioned anonymous invoke grant must not be internet exposure")
	}
	if got := nodeAttr(t, g, fn, "anonymous_access"); got != "conditioned" {
		t.Errorf("anonymous_access = %q, want \"conditioned\"", got)
	}
}

// TestServicePrincipalIsNeitherAnonymousNorExternal: an AWS service principal
// belongs to no account, and calling it external would drown the report.
func TestServicePrincipalIsNeitherAnonymousNorExternal(t *testing.T) {
	c := fullAccount()
	c.SNS.(*fakeSNS).attrs["arn:aws:sns:us-east-1:111122223333:alerts"] = map[string]string{
		"Policy": `{"Statement":[{"Effect":"Allow","Principal":{"Service":"cloudwatch.amazonaws.com"},
		            "Action":"sns:Publish","Resource":"arn:aws:sns:us-east-1:111122223333:alerts"}]}`,
		"KmsMasterKeyId": "alias/aws/sns",
	}
	g := graph.New()
	if err := c.Collect(context.Background(), g); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	const topic = "arn:aws:sns:us-east-1:111122223333:alerts"
	edge, ok := findEdge(g, "cloudwatch.amazonaws.com", topic, graph.EdgeGrants)
	if !ok {
		t.Fatal("missing grants edge from the service principal")
	}
	if edge.Attrs["anonymous"] != "" || edge.Attrs["external"] != "" {
		t.Errorf("service principal edge attrs = %v, want neither anonymous nor external", edge.Attrs)
	}
	if g.IsInternetExposed(topic) {
		t.Error("a service principal grant is not internet exposure")
	}
	if got := nodeAttr(t, g, topic, "encrypted"); got != "true" {
		t.Errorf("encrypted = %q, want \"true\"", got)
	}
	n, _ := g.Node("cloudwatch.amazonaws.com")
	if n.Type != "AWS::IAM::ServicePrincipal" {
		t.Errorf("service principal node type = %q, want AWS::IAM::ServicePrincipal", n.Type)
	}
}

// TestKMSAndECRPolicies covers the two remaining resource policies end to end.
func TestKMSAndECRPolicies(t *testing.T) {
	c := fullAccount()
	c.KMS.(*fakeKMS).policies = map[string]string{
		"abcd-1234": `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::999999999999:root"},
		               "Action":["kms:Decrypt","kms:DescribeKey"],"Resource":"*"}]}`,
	}
	c.ECR.(*fakeECR).policies = map[string]string{
		"api": `{"Statement":[{"Effect":"Allow","Principal":"*","Action":["ecr:BatchGetImage"],"Resource":"*"}]}`,
	}
	g := graph.New()
	if err := c.Collect(context.Background(), g); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(c.Warnings()) != 0 {
		t.Fatalf("unexpected warnings: %v", c.Warnings())
	}

	const key = "arn:aws:kms:us-east-1:111122223333:key/abcd-1234"
	keyEdge, ok := findEdge(g, "arn:aws:iam::999999999999:root", key, graph.EdgeGrants)
	if !ok {
		t.Fatal("missing cross-account grants edge on the KMS key")
	}
	if keyEdge.Attrs["external"] != "true" {
		t.Errorf("key grant external = %q, want \"true\"", keyEdge.Attrs["external"])
	}
	if keyEdge.Attrs["source"] != sourceKeyPolicy {
		t.Errorf("key grant source = %q, want %q", keyEdge.Attrs["source"], sourceKeyPolicy)
	}
	// A key policy's Resource:"*" means "this key", not every resource in the
	// account, so the grant must stay scoped to the key node.
	if keyEdge.Attrs["resource"] != "" {
		t.Errorf("key grant resource attr = %q, want unset", keyEdge.Attrs["resource"])
	}
	if g.IsInternetExposed(key) {
		t.Error("a named cross-account KMS grant is not internet exposure")
	}

	const repo = "arn:aws:ecr:us-east-1:111122223333:repository/api"
	if !g.IsInternetExposed(repo) {
		t.Error("an anonymous unconditioned ECR policy must expose the repository")
	}
	if got := nodeAttr(t, g, repo, "registry_id"); got != testAccount {
		t.Errorf("registry_id = %q, want %q", got, testAccount)
	}
	if got := nodeAttr(t, g, repo, "scan_on_push"); got != "false" {
		t.Errorf("scan_on_push = %q, want \"false\"", got)
	}
}

// TestNilClientsSkipTheirService keeps a partially-wired collector usable
// instead of panicking.
func TestNilClientsSkipTheirService(t *testing.T) {
	c := &Collector{Region: testRegion}
	g := graph.New()
	if err := c.Collect(context.Background(), g); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if g.NodeCount() != 0 || len(c.Warnings()) != 0 {
		t.Errorf("empty collector produced %d nodes and warnings %v", g.NodeCount(), c.Warnings())
	}
}

// TestCollectAbortsOnCancelledContext is the one case that is a total failure
// rather than a warning.
func TestCollectAbortsOnCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	c := fullAccount()
	g := graph.New()
	err := c.Collect(ctx, g)
	if err == nil {
		t.Fatal("Collect returned nil for a cancelled context")
	}
	if !strings.Contains(err.Error(), "context canceled") {
		t.Errorf("error = %v, want a context cancellation", err)
	}
	if g.NodeCount() != 0 {
		t.Errorf("cancelled collection wrote %d nodes", g.NodeCount())
	}
}

func TestCollectRejectsNilGraph(t *testing.T) {
	if err := (&Collector{}).Collect(context.Background(), nil); err == nil {
		t.Fatal("Collect(nil graph) returned nil")
	}
}

// TestPaginationFollowsTokens checks that a second page is read and that a
// server repeating its token cannot spin the collector forever.
func TestPaginationFollowsTokens(t *testing.T) {
	f := &fakeS3{pages: []*s3.ListBucketsOutput{
		{
			Buckets:           []s3types.Bucket{{Name: aws.String("one"), BucketRegion: aws.String(testRegion)}},
			ContinuationToken: aws.String("page-2"),
		},
		{
			Buckets:           []s3types.Bucket{{Name: aws.String("two"), BucketRegion: aws.String(testRegion)}},
			ContinuationToken: aws.String("page-2"), // repeated: must terminate
		},
	}}
	g, _ := runS3(t, f)

	for _, name := range []string{"one", "two"} {
		if _, ok := g.Node("arn:aws:s3:::" + name); !ok {
			t.Errorf("bucket %q missing from graph", name)
		}
	}
	if f.calls != 2 {
		t.Errorf("ListBuckets called %d times, want 2", f.calls)
	}
}

// TestMalformedPolicyWarnsAndKeepsTheNode: an unparseable document is a
// warning, not a dropped resource.
func TestMalformedPolicyWarnsAndKeepsTheNode(t *testing.T) {
	g, c := runS3(t, oneBucket("{not json", nil))

	if _, ok := g.Node(bucketARNv); !ok {
		t.Fatal("bucket node dropped because its policy failed to parse")
	}
	if len(c.Warnings()) != 1 || !strings.Contains(c.Warnings()[0], "parse policy") {
		t.Errorf("warnings = %v, want one parse warning", c.Warnings())
	}
	if got := nodeAttr(t, g, bucketARNv, "resource_policy"); got != "false" {
		t.Errorf("resource_policy = %q, want \"false\" for an unparseable document", got)
	}
}

func TestPrincipalClassification(t *testing.T) {
	tests := []struct{ principal, wantType, wantAccount string }{
		{"arn:aws:iam::999999999999:root", "AWS::IAM::AccountRoot", "999999999999"},
		{"arn:aws:iam::999999999999:role/app", "AWS::IAM::Role", "999999999999"},
		{"arn:aws:iam::999999999999:user/dev", "AWS::IAM::User", "999999999999"},
		{"arn:aws:sts::999999999999:assumed-role/app/session", "AWS::IAM::Role", "999999999999"},
		{"999999999999", "AWS::IAM::AccountRoot", "999999999999"},
		{"lambda.amazonaws.com", "AWS::IAM::ServicePrincipal", ""},
		{"arn:aws:iam::999999999999:saml-provider/okta", "AWS::IAM::SAMLProvider", "999999999999"},
	}
	for _, tt := range tests {
		t.Run(tt.principal, func(t *testing.T) {
			if got := principalType(tt.principal); got != tt.wantType {
				t.Errorf("principalType = %q, want %q", got, tt.wantType)
			}
			if got := accountOf(tt.principal); got != tt.wantAccount {
				t.Errorf("accountOf = %q, want %q", got, tt.wantAccount)
			}
		})
	}
}

func TestAbsentClassification(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"bucket without a policy", apiErr("NoSuchBucketPolicy", ""), true},
		{"function without a policy", apiErr("ResourceNotFoundException", ""), true},
		{"repository without a policy", apiErr("RepositoryPolicyNotFoundException", ""), true},
		{"queue that vanished", apiErr("AWS.SimpleQueueService.NonExistentQueue", ""), true},
		{"no public access block", apiErr("NoSuchPublicAccessBlockConfiguration", ""), true},
		{"no default encryption", apiErr("ServerSideEncryptionConfigurationNotFoundError", ""), true},
		{"access denied is a real failure", apiErr("AccessDenied", ""), false},
		{"throttling is a real failure", apiErr("Throttling", ""), false},
		{"transport failure is a real failure", boom("net"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := absent(tt.err); got != tt.want {
				t.Errorf("absent(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}
