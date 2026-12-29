// Command demoseed writes a synthetic scan into a database, for screenshots and
// demos.
//
// It exists so that nothing published — a landing page, a screen recording, a
// conference slide — has to show a real account. Redacting a real scan by hand
// is one missed bucket name away from leaking the infrastructure of the person
// demoing a tool that promises to keep it local, and the mistake is only
// visible after publication.
//
// The account it invents is deliberately ordinary: an internet-facing service
// whose role can pass any role, a stale admin chain, a public bucket, a
// vulnerable image. Nothing here is exaggerated to make the product look good;
// these are the combinations the rules were written for.
//
//	go run ./scripts/demoseed --db /tmp/demo.db
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/nitzama1/osprey/internal/engine"
	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
	"github.com/nitzama1/osprey/internal/rules"
	"github.com/nitzama1/osprey/internal/store"
)

// account is fictional. 999999999999 is outside the range AWS assigns, so it
// cannot collide with a real account even by accident.
const (
	account = "999999999999"
	region  = "eu-west-1"
	image   = "999999999999.dkr.ecr.eu-west-1.amazonaws.com/checkout-api:2024.11"
)

func main() {
	dbPath := flag.String("db", "/tmp/osprey-demo.db", "database to write the demo scan into")
	flag.Parse()

	if err := run(*dbPath); err != nil {
		fmt.Fprintf(os.Stderr, "demoseed: %v\n", err)
		os.Exit(1)
	}
}

func run(dbPath string) error {
	st, err := store.Open(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	g, findings := build()

	ruleEngine, err := rules.Builtin()
	if err != nil {
		return err
	}
	started := time.Now().Add(-42 * time.Second).UTC()
	out := engine.Analyze(engine.Input{
		Target:     account,
		Findings:   findings,
		Graph:      g,
		StartedAt:  started,
		FinishedAt: time.Now().UTC(),
	}, ruleEngine)

	ctx := context.Background()
	scanID, err := st.SaveScan(ctx, store.ScanRecord{
		Target:     account,
		StartedAt:  out.Result.StartedAt,
		FinishedAt: out.Result.FinishedAt,
		Findings:   out.Result.Findings,
	})
	if err != nil {
		return err
	}
	if err := st.SaveGraph(ctx, scanID, g); err != nil {
		return err
	}

	fmt.Printf("scan %d: %d findings, %d combinations, %d escalation paths\n",
		scanID, len(out.Result.Findings), len(out.Matches), len(out.Paths))
	return nil
}

// arn keeps the fixture readable.
func arn(service, rest string) string {
	return fmt.Sprintf("arn:aws:%s:%s:%s:%s", service, region, account, rest)
}

func build() (*graph.Graph, []model.Finding) {
	g := graph.New()

	var (
		checkout     = arn("ecs", "service/prod/checkout-api")
		checkoutRole = arn("iam", "role/checkout-task-role")
		deployRole   = arn("iam", "role/deploy")
		adminRole    = arn("iam", "role/OrganizationAdmin")
		exports      = "arn:aws:s3:::acme-invoice-exports"
		backups      = "arn:aws:s3:::acme-db-backups"
		queue        = arn("sqs", "checkout-events")
	)

	// The exposed workload: a public ECS service running a container image.
	g.AddNode(graph.Node{
		ID: checkout, Kind: graph.NodeResource, Type: "AWS::ECS::Service",
		Name: "checkout-api", Region: region,
		Attrs: map[string]string{"image": image, "images": image, "image_count": "1"},
	})
	g.AddEdge(graph.Edge{From: checkout, To: graph.Internet, Kind: graph.EdgeExposes,
		Attrs: map[string]string{"via": "application load balancer", "listener": "443"}})

	// Its task role, and the grant that turns a foothold into an account.
	g.AddNode(graph.Node{ID: checkoutRole, Kind: graph.NodePrincipal, Type: "AWS::IAM::Role", Name: "checkout-task-role"})
	g.AddEdge(graph.Edge{From: checkout, To: checkoutRole, Kind: graph.EdgeCanAssume})
	g.AddEdge(graph.Edge{From: checkoutRole, To: "*", Kind: graph.EdgeGrants,
		Actions: []string{"iam:PassRole", "ec2:RunInstances", "sqs:*"}})

	// A stale deploy role the task role can reach, which in turn is an admin.
	g.AddNode(graph.Node{ID: deployRole, Kind: graph.NodePrincipal, Type: "AWS::IAM::Role", Name: "deploy"})
	g.AddNode(graph.Node{ID: adminRole, Kind: graph.NodePrincipal, Type: "AWS::IAM::Role", Name: "OrganizationAdmin"})
	g.AddEdge(graph.Edge{From: checkoutRole, To: deployRole, Kind: graph.EdgeCanAssume})
	g.AddEdge(graph.Edge{From: deployRole, To: adminRole, Kind: graph.EdgeCanAssume})
	g.AddEdge(graph.Edge{From: adminRole, To: "*", Kind: graph.EdgeGrants, Actions: []string{"*"}})

	// A bucket left open, unencrypted, holding what its name says it holds.
	g.AddNode(graph.Node{
		ID: exports, Kind: graph.NodeResource, Type: "AWS::S3::Bucket",
		Name: "acme-invoice-exports", Region: region,
		Attrs: map[string]string{"encrypted": "false", "versioning": "false"},
	})
	g.AddEdge(graph.Edge{From: exports, To: graph.Internet, Kind: graph.EdgeExposes,
		Attrs: map[string]string{"via": "bucket policy", "anonymous": "true"}})
	g.AddEdge(graph.Edge{From: exports, To: "*", Kind: graph.EdgeGrants,
		Actions: []string{"s3:GetObject", "s3:PutObject"},
		Attrs:   map[string]string{"anonymous": "true"}})

	// A backup bucket that is at least private, for contrast: a demo where
	// everything is on fire teaches nothing about what the tool filters out.
	g.AddNode(graph.Node{
		ID: backups, Kind: graph.NodeResource, Type: "AWS::S3::Bucket",
		Name: "acme-db-backups", Region: region,
		Attrs: map[string]string{"encrypted": "true", "versioning": "true"},
	})

	g.AddNode(graph.Node{
		ID: queue, Kind: graph.NodeResource, Type: "AWS::SQS::Queue",
		Name: "checkout-events", Region: region,
		Attrs: map[string]string{"encrypted": "false"},
	})
	g.AddEdge(graph.Edge{From: checkoutRole, To: queue, Kind: graph.EdgeGrants,
		Actions: []string{"sqs:ReceiveMessage", "sqs:DeleteMessage"}})

	return g, buildFindings(checkout, exports, queue)
}

func buildFindings(checkout, exports, queue string) []model.Finding {
	seen := time.Now().Add(-14 * 24 * time.Hour).UTC()

	findings := []model.Finding{
		{
			Source: model.SourceTrivy, RuleID: "CVE-2024-21626", Severity: model.SeverityCritical,
			ResourceARN: image + "/runc", ResourceType: "container-image", Region: region,
			Title:       "runc container escape",
			Description: "runc 1.1.11 allows a container process to escape to the host through a leaked file descriptor. Fixed in 1.1.12.",
		},
		{
			Source: model.SourceTrivy, RuleID: "CVE-2023-44487", Severity: model.SeverityHigh,
			ResourceARN: image + "/golang.org/x/net", ResourceType: "container-image", Region: region,
			Title:       "HTTP/2 rapid reset",
			Description: "Denial of service through rapid stream cancellation. Fixed in 0.17.0.",
		},
		{
			Source: model.SourceProwler, RuleID: "s3_bucket_public_access", Severity: model.SeverityCritical,
			ResourceARN: exports, ResourceType: "AWS::S3::Bucket", Region: region,
			Title:       "Bucket policy grants access to any principal",
			Description: "The bucket policy allows s3:GetObject and s3:PutObject with a wildcard principal.",
		},
		{
			Source: model.SourceProwler, RuleID: "s3_bucket_default_encryption", Severity: model.SeverityMedium,
			ResourceARN: exports, ResourceType: "AWS::S3::Bucket", Region: region,
			Title:       "Bucket has no default encryption",
			Description: "Objects written without an explicit key are stored unencrypted.",
		},
		{
			Source: model.SourceProwler, RuleID: "iam_role_wildcard_passrole", Severity: model.SeverityHigh,
			ResourceARN: checkout, ResourceType: "AWS::ECS::Service", Region: region,
			Title:       "Task role may pass any role",
			Description: "iam:PassRole is granted on * , so the workload can hand any role to a service it can create.",
		},
		{
			Source: model.SourceProwler, RuleID: "sqs_queue_encryption", Severity: model.SeverityMedium,
			ResourceARN: queue, ResourceType: "AWS::SQS::Queue", Region: region,
			Title:       "Queue is not encrypted at rest",
			Description: "Server-side encryption is disabled on this queue.",
		},
		{
			Source: model.SourceProwler, RuleID: "cloudtrail_multi_region_enabled", Severity: model.SeverityMedium,
			ResourceARN: arn("cloudtrail", "trail/prod"), ResourceType: "AWS::CloudTrail::Trail", Region: region,
			Title:       "Trail does not cover every region",
			Description: "Activity outside eu-west-1 is not recorded.",
		},
		{
			Source: model.SourceProwler, RuleID: "iam_user_mfa_enabled", Severity: model.SeverityMedium,
			ResourceARN: arn("iam", "user/ci-deploy"), ResourceType: "AWS::IAM::User", Region: region,
			Title:       "User has no MFA and a long-lived access key",
			Description: "The key is 431 days old.",
		},
	}

	for i := range findings {
		findings[i].FirstSeen = seen
		findings[i].LastSeen = time.Now().UTC()
		findings[i].EnsureID()
	}
	return findings
}
