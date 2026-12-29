// Package respolicy collects AWS resource-based policies — S3 bucket policies,
// KMS key policies, Lambda function policies, SQS queue policies, SNS topic
// policies and ECR repository policies — plus the posture facts that decide
// whether those policies are actually reachable.
//
// Resource policies are the half of AWS authorization an identity-only view
// cannot see. A principal's own IAM policies say nothing about a bucket that
// grants s3:GetObject to "*", or a queue whose policy names another company's
// account: the grant lives on the resource, not on the identity. Cross-account
// and anonymous access happen here, so this is where the graph learns about
// them (docs/01-mvp-scope.md §1, "IAM graph").
//
// # What lands in the graph
//
// Each object becomes a resource node keyed by its ARN. Every allow statement
// in its policy produces a pair of edges: a trusts edge from the resource to
// each named principal, and the inverse grants edge from that principal back to
// the resource, carrying the statement's action patterns verbatim. Deny
// statements are never modeled as edges — a deny needs condition and boundary
// context the graph does not carry — but their presence is recorded as
// has_deny="true" on the grants edge so downstream consumers read the grant as
// an upper bound rather than an exact permission set.
//
// # Anonymous versus conditioned
//
// The headline signal is an anonymous principal, and the distinction that keeps
// it from being noise is the condition. An unconditioned Principal:"*" is a
// world-readable resource and gets an exposes edge to graph.Internet. The same
// statement fenced by aws:SourceVpce, aws:PrincipalOrgID or aws:SourceIp is a
// deliberate, bounded grant: it still records anonymous="true", but it gets no
// internet edge, and conditioned="true" says why. Treating the second as public
// is the single fastest way to make a security tool ignorable.
//
// S3's public access block overrides the policy entirely. When BlockPublicPolicy
// or RestrictPublicBuckets is on, an anonymous statement cannot be exercised, so
// no internet edge is emitted and public_policy_suppressed records the control
// that stopped it.
//
// # Failure model
//
// A missing policy is the normal state of a well-configured account, not an
// error: AWS answers NoSuchBucketPolicy, ResourceNotFoundException and friends,
// and those mean "no policy". Any other API failure is recorded via Warnings
// and collection continues — one unreadable bucket must never discard an
// otherwise complete account scan. Collect returns an error only when the whole
// pass is abandoned, which in practice means the context was cancelled.
//
// Every call is read-only and config-plane. Nothing here reads object bodies,
// queue messages, image layers or block storage (docs/04-legal-guardrails.md §1).
package respolicy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/smithy-go"

	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/policy"
)

// CloudFormation-style node types, matching the vocabulary the rule files
// match on (internal/rules, "Collector conventions").
const (
	TypeBucket     = "AWS::S3::Bucket"
	TypeKey        = "AWS::KMS::Key"
	TypeFunction   = "AWS::Lambda::Function"
	TypeQueue      = "AWS::SQS::Queue"
	TypeTopic      = "AWS::SNS::Topic"
	TypeRepository = "AWS::ECR::Repository"
)

// Provenance tags stamped on every edge a resource policy produces, so a report
// can say which document granted the access.
const (
	sourceBucketPolicy     = "s3-bucket-policy"
	sourceKeyPolicy        = "kms-key-policy"
	sourceFunctionPolicy   = "lambda-function-policy"
	sourceQueuePolicy      = "sqs-queue-policy"
	sourceTopicPolicy      = "sns-topic-policy"
	sourceRepositoryPolicy = "ecr-repository-policy"
)

// anonymousPrincipal is the graph node every unconstrained principal points at.
// It is the literal policy element "*", which the rest of the codebase already
// treats as a sentinel rather than a real identity: privesc.isActor excludes it
// from traversal, so an anonymous grant cannot manufacture an escalation path.
const anonymousPrincipal = "*"

// Collector reads resource policies and resource posture from one AWS account.
//
// Each client is an interface so tests can inject fakes; a nil client skips
// that service entirely, which lets a caller collect a subset without building
// a partial-credential story. Region and AccountID are context the APIs do not
// return: Region seeds ARN synthesis when a queue URL does not name one, and
// AccountID is what makes a principal "external".
//
// A Collector is single-use per pass and is not safe for concurrent use.
type Collector struct {
	S3     S3API
	KMS    KMSAPI
	Lambda LambdaAPI
	SQS    SQSAPI
	SNS    SNSAPI
	ECR    ECRAPI

	Region    string
	AccountID string

	warnings []string
}

// New builds a Collector over the real AWS clients. accountID comes from
// sts:GetCallerIdentity, which the caller has already resolved; passing "" only
// costs the external="true" edge attribute.
func New(cfg aws.Config, accountID string) *Collector {
	return &Collector{
		S3:        s3.NewFromConfig(cfg),
		KMS:       kms.NewFromConfig(cfg),
		Lambda:    lambda.NewFromConfig(cfg),
		SQS:       sqs.NewFromConfig(cfg),
		SNS:       sns.NewFromConfig(cfg),
		ECR:       ecr.NewFromConfig(cfg),
		Region:    cfg.Region,
		AccountID: accountID,
	}
}

// Collect folds every reachable resource policy into g.
//
// Services run in a fixed order and are independent: a service that fails
// wholesale contributes a warning and the next one still runs. The returned
// error is reserved for abandoning the pass, which happens only when ctx is
// done — anything narrower would throw away good data.
func (c *Collector) Collect(ctx context.Context, g *graph.Graph) error {
	if g == nil {
		return errors.New("respolicy: nil graph")
	}
	c.warnings = nil

	steps := []struct {
		name string
		run  func(context.Context, *graph.Graph)
	}{
		{"s3", c.collectS3},
		{"kms", c.collectKMS},
		{"lambda", c.collectLambda},
		{"sqs", c.collectSQS},
		{"sns", c.collectSNS},
		{"ecr", c.collectECR},
	}
	for _, step := range steps {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("respolicy: aborted before %s: %w", step.name, err)
		}
		step.run(ctx, g)
	}
	return nil
}

// Warnings reports the per-object and per-service failures from the most recent
// Collect, each prefixed with the API call that produced it. The caller maps
// these onto model.ScannerError and marks the scan partial.
func (c *Collector) Warnings() []string { return c.warnings }

func (c *Collector) warnf(format string, args ...any) {
	c.warnings = append(c.warnings, fmt.Sprintf(format, args...))
}

// resourcePolicy is one policy document about to be folded into the graph.
type resourcePolicy struct {
	// resource is the ARN of the object the policy is attached to.
	resource string
	// source is the provenance tag stamped on the resulting edges.
	source string
	// raw is the policy document, JSON or URL-encoded; empty means none.
	raw string
	// suppress names the control that stops an anonymous statement from being
	// exercisable, if any. Non-empty suppresses the internet exposes edge.
	suppress string
}

// policySummary is the node-level verdict for one document, stamped onto the
// resource node so rules can select on it without walking edges.
type policySummary struct {
	present    bool
	anonymous  string // "true" (unconditioned), "conditioned", or "false"
	external   bool
	exposed    bool
	suppressed string
}

func (s policySummary) stamp(attrs map[string]string) {
	attrs["resource_policy"] = boolAttr(s.present)
	attrs["anonymous_access"] = s.anonymous
	attrs["external_access"] = boolAttr(s.external)
	if s.suppressed != "" {
		attrs["public_policy_suppressed"] = s.suppressed
	}
}

// grant accumulates every allow statement naming one principal. Aggregating
// before emitting matters: the graph merges duplicate edges last-write-wins on
// attributes, so two statements about the same principal — one fenced by a
// condition, one not — would otherwise resolve to whichever happened to be
// last. Aggregating keeps the weaker fence, which is the honest reading: if any
// statement grants unconditionally, the grant is unconditional.
type grant struct {
	principal     string
	actions       []string
	sids          []string
	notPrincipals []string
	anonymous     bool
	unconditioned bool
}

func (gr *grant) absorb(s *policy.Statement, excluded []string) {
	for _, action := range s.Actions {
		if !slices.Contains(gr.actions, action) {
			gr.actions = append(gr.actions, action)
		}
	}
	if s.SID != "" && !slices.Contains(gr.sids, s.SID) {
		gr.sids = append(gr.sids, s.SID)
	}
	for _, ex := range excluded {
		if !slices.Contains(gr.notPrincipals, ex) {
			gr.notPrincipals = append(gr.notPrincipals, ex)
		}
	}
	if !s.Conditioned() {
		gr.unconditioned = true
	}
}

// applyPolicy parses one resource policy and writes its trusts, grants and
// exposes edges into g.
func (c *Collector) applyPolicy(g *graph.Graph, rp resourcePolicy) policySummary {
	sum := policySummary{anonymous: "false"}
	if strings.TrimSpace(rp.raw) == "" {
		return sum
	}
	doc, err := policy.Parse(rp.raw)
	if err != nil {
		c.warnf("%s(%s): parse policy: %v", rp.source, rp.resource, err)
		return sum
	}
	sum.present = true

	hasDeny := false
	for i := range doc.Statements {
		if !doc.Statements[i].IsAllow() {
			hasDeny = true
			break
		}
	}

	order := make([]string, 0, len(doc.Statements))
	grants := make(map[string]*grant, len(doc.Statements))
	for i := range doc.Statements {
		s := &doc.Statements[i]
		if !s.IsAllow() {
			continue
		}
		names, excluded := statementPrincipals(s)
		for _, name := range names {
			gr, ok := grants[name]
			if !ok {
				gr = &grant{principal: name, anonymous: name == anonymousPrincipal}
				grants[name] = gr
				order = append(order, name)
			}
			gr.absorb(s, excluded)
		}
	}

	for _, name := range order {
		gr := grants[name]
		attrs := map[string]string{
			"source":      rp.source,
			"conditioned": boolAttr(!gr.unconditioned),
		}
		if hasDeny {
			attrs["has_deny"] = "true"
		}
		if len(gr.sids) > 0 {
			attrs["sid"] = strings.Join(gr.sids, ",")
		}
		if gr.anonymous {
			attrs["anonymous"] = "true"
			if len(gr.notPrincipals) > 0 {
				attrs["not_principal"] = strings.Join(gr.notPrincipals, ",")
			}
			if gr.unconditioned {
				sum.anonymous = "true"
				if rp.suppress != "" {
					attrs["suppressed_by"] = rp.suppress
				}
			} else if sum.anonymous == "false" {
				sum.anonymous = "conditioned"
			}
		} else {
			if c.isExternal(name) {
				attrs["external"] = "true"
				sum.external = true
			}
			// A named principal is a real identity: declare it so the graph
			// carries a typed node even when it lives in another account and
			// no IAM collection will ever see it.
			g.AddNode(graph.Node{
				ID:   name,
				Kind: graph.NodePrincipal,
				Type: principalType(name),
				Name: principalName(name),
			})
		}

		g.AddEdge(graph.Edge{From: rp.resource, To: name, Kind: graph.EdgeTrusts, Attrs: attrs})
		g.AddEdge(graph.Edge{From: name, To: rp.resource, Kind: graph.EdgeGrants, Actions: gr.actions, Attrs: attrs})
	}

	if sum.anonymous == "true" {
		if rp.suppress != "" {
			sum.suppressed = rp.suppress
		} else {
			g.AddEdge(graph.Edge{
				From: rp.resource,
				To:   graph.Internet,
				Kind: graph.EdgeExposes,
				Attrs: map[string]string{
					"reason":    rp.source,
					"anonymous": "true",
				},
			})
			sum.exposed = true
		}
	}
	return sum
}

// statementPrincipals resolves who an allow statement names, normalizing both
// spellings of "everyone" onto the anonymous sentinel.
//
// Allow combined with NotPrincipal is the third spelling: "everyone except this
// list". It is open to the world with a subtraction the graph records but
// cannot evaluate, so it is reported as anonymous with the exclusions attached
// rather than silently dropped.
func statementPrincipals(s *policy.Statement) (names, excluded []string) {
	if !s.Principals.Empty() {
		names = s.Principals.All()
		if s.Principals.Wildcard && !slices.Contains(names, anonymousPrincipal) {
			names = append(names, anonymousPrincipal)
		}
		return names, nil
	}
	if !s.NotPrincipals.Empty() {
		return []string{anonymousPrincipal}, s.NotPrincipals.All()
	}
	// A resource policy statement with no principal grants to nobody.
	return nil, nil
}

// isExternal reports whether a principal belongs to a different account than
// the one being scanned. Unknown account is not external: guessing would turn
// every service principal into a cross-account finding.
func (c *Collector) isExternal(principal string) bool {
	if c.AccountID == "" {
		return false
	}
	account := accountOf(principal)
	return account != "" && account != c.AccountID
}

// accountOf extracts the owning account from a principal element. Principals
// come as ARNs, as bare 12-digit account IDs, or as service and federated
// identifiers that belong to no account at all.
func accountOf(principal string) string {
	if isAccountID(principal) {
		return principal
	}
	if !strings.HasPrefix(principal, "arn:") {
		return ""
	}
	parts := strings.SplitN(principal, ":", 6)
	if len(parts) < 6 {
		return ""
	}
	return parts[4]
}

// regionOf extracts the region segment of an ARN, empty for the global
// services whose ARNs omit it.
func regionOf(arn string) string {
	if !strings.HasPrefix(arn, "arn:") {
		return ""
	}
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 {
		return ""
	}
	return parts[3]
}

// regionOrDefault falls back to the collector's own region when an ARN carries
// none, so every node reports where it was found.
func (c *Collector) regionOrDefault(arn string) string {
	if region := regionOf(arn); region != "" {
		return region
	}
	return c.Region
}

func isAccountID(s string) bool {
	if len(s) != 12 {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func principalType(principal string) string {
	switch {
	case isAccountID(principal):
		return "AWS::IAM::AccountRoot"
	case strings.HasSuffix(principal, ":root"):
		return "AWS::IAM::AccountRoot"
	case strings.Contains(principal, ":role/"):
		return "AWS::IAM::Role"
	case strings.Contains(principal, ":user/"):
		return "AWS::IAM::User"
	case strings.Contains(principal, ":assumed-role/"):
		return "AWS::IAM::Role"
	case strings.HasPrefix(principal, "arn:") && strings.Contains(principal, ":saml-provider/"):
		return "AWS::IAM::SAMLProvider"
	case strings.HasPrefix(principal, "arn:") && strings.Contains(principal, ":oidc-provider/"):
		return "AWS::IAM::OIDCProvider"
	case !strings.HasPrefix(principal, "arn:") && strings.Contains(principal, "."):
		return "AWS::IAM::ServicePrincipal"
	default:
		return ""
	}
}

func principalName(principal string) string {
	if i := strings.LastIndexByte(principal, '/'); i >= 0 && strings.HasPrefix(principal, "arn:") {
		return principal[i+1:]
	}
	return principal
}

// absent reports whether err is AWS saying "there is no such configuration".
// A bucket without a policy answers NoSuchBucketPolicy, a function without one
// answers ResourceNotFoundException, a repository answers
// RepositoryPolicyNotFoundException. All of them describe a normal account, so
// they resolve to "no policy" rather than a warning. NoSuchBucket is included
// because a bucket deleted between the list and the read is the same
// non-event.
func absent(err error) bool {
	var api smithy.APIError
	if !errors.As(err, &api) {
		return false
	}
	switch api.ErrorCode() {
	case "NoSuchBucketPolicy",
		"NoSuchBucket",
		"NoSuchPublicAccessBlockConfiguration",
		"ServerSideEncryptionConfigurationNotFoundError",
		"ResourceNotFoundException",
		"NotFoundException",
		"NotFound",
		"RepositoryPolicyNotFoundException",
		"RepositoryNotFoundException",
		"AWS.SimpleQueueService.NonExistentQueue",
		"QueueDoesNotExist":
		return true
	}
	return false
}

// partitionFor maps a region onto its ARN partition. Synthesized ARNs must
// match what AWS itself would emit, or the graph joins against nothing.
func partitionFor(region string) string {
	switch {
	case strings.HasPrefix(region, "cn-"):
		return "aws-cn"
	case strings.HasPrefix(region, "us-gov-"):
		return "aws-us-gov"
	case strings.HasPrefix(region, "us-iso-"):
		return "aws-iso"
	case strings.HasPrefix(region, "us-isob-"):
		return "aws-iso-b"
	case strings.HasPrefix(region, "eu-isoe-"):
		return "aws-iso-e"
	case strings.HasPrefix(region, "us-isof-"), strings.HasPrefix(region, "eu-isof-"):
		return "aws-iso-f"
	default:
		return "aws"
	}
}

func boolAttr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
