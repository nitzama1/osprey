// Package awsscan runs one full AWS collection-and-analysis pass. It exists so
// the CLI and the local web server drive the identical pipeline: a GUI that
// collected differently from `osprey scan aws` would eventually disagree with
// it, and the disagreement would surface as a phantom finding nobody can
// reproduce from the command line.
package awsscan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	awsiam "github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	collectecs "github.com/nitzama1/osprey/internal/collect/ecs"
	"github.com/nitzama1/osprey/internal/collect/exposure"
	collectiam "github.com/nitzama1/osprey/internal/collect/iam"
	"github.com/nitzama1/osprey/internal/collect/respolicy"
	"github.com/nitzama1/osprey/internal/engine"
	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
	"github.com/nitzama1/osprey/internal/rules"
	"github.com/nitzama1/osprey/internal/scanner"
)

// Options selects what to scan and which already-collected scanner output to
// fold in. Credentials are deliberately absent: they come from the SDK default
// chain or a named profile and are never held by osprey.
type Options struct {
	Profile string
	Region  string

	// RunProwler runs the pinned Prowler against the account for CSPM
	// findings. It is off by default: Prowler is a multi-minute scan and the
	// caller decides when to pay for it.
	RunProwler bool
	// RunTrivy scans the ECR images the collectors discovered in the account.
	RunTrivy bool
	// TerraformDirs are local directories scanned with `trivy config`. They
	// enable Trivy on their own: an IaC scan needs no cloud discovery.
	TerraformDirs []string
	// Kubernetes scans the cluster the process can reach with `trivy k8s`. It
	// is the worker's case (docs/01-mvp-scope.md §2): a pass that runs inside
	// the cluster folds its misconfigurations into the same correlation and
	// the same finding diff as the account's.
	Kubernetes bool
	// Kubeconfig overrides the default kubeconfig for the cluster scan.
	Kubeconfig string
	// MaxImages caps how many images Trivy scans; zero selects
	// DefaultMaxImages, and a negative value removes the cap.
	MaxImages int
	// EngineTimeout overrides the per-invocation deadline for every external
	// engine. Zero uses the built-in budget for each one.
	EngineTimeout time.Duration
	// ToolPaths overrides where a named tool lives, for installs that are not
	// on PATH. Keys are scanner tool names.
	ToolPaths map[string]string

	// ProwlerFiles and TrivyFiles fold in output the user produced elsewhere.
	// They are independent of the live runs above, so a CI job can generate
	// scanner output once and correlate it repeatedly.
	ProwlerFiles []string
	TrivyFiles   []string

	// engines substitutes the external scanners. Only tests set it; production
	// always provisions from the pinned manifest.
	engines *engineSet
}

// maxImages resolves the effective image cap.
func (o Options) maxImages() int {
	if o.MaxImages == 0 {
		return DefaultMaxImages
	}
	if o.MaxImages < 0 {
		return 0
	}
	return o.MaxImages
}

// trivyWanted reports whether any option needs the Trivy engine.
func (o Options) trivyWanted() bool {
	return o.RunTrivy || o.Kubernetes || len(o.TerraformDirs) > 0
}

// engineTimeout resolves the deadline for one engine invocation.
func (o Options) engineTimeout(fallback time.Duration) time.Duration {
	if o.EngineTimeout > 0 {
		return o.EngineTimeout
	}
	return fallback
}

// Progress reports collection milestones so a caller can render them live. It
// is called from the scanning goroutine and must be safe for that caller.
type Progress func(stage, detail string)

// Outcome is everything one pass produced.
type Outcome struct {
	AccountID string
	Region    string
	Graph     *graph.Graph
	Analysis  engine.Output
}

// collectorEntry is one named collection slice. Every slice reports total
// failure as an error and per-object failures as warnings.
type collectorEntry struct {
	name string
	run  interface {
		Collect(ctx context.Context, g *graph.Graph) error
		Warnings() []string
	}
}

// Run executes the pipeline: verify credentials, collect, fold in external
// scanner output, then correlate. A collector that fails entirely downgrades
// the scan to partial rather than aborting it — losing exposure results because
// an IAM read was denied would be worse than reporting the gap.
func Run(ctx context.Context, opts Options, progress Progress) (Outcome, error) {
	report := func(stage, detail string) {
		if progress != nil {
			progress(stage, detail)
		}
	}

	startedAt := time.Now().UTC()

	cfg, err := LoadConfig(ctx, opts.Profile, opts.Region)
	if err != nil {
		return Outcome{}, err
	}

	report("identity", "verifying credentials")
	accountID, err := CallerAccount(ctx, cfg)
	if err != nil {
		return Outcome{}, err
	}
	report("identity", "account "+accountID+" in "+cfg.Region)

	g := graph.New()
	var result model.Result
	result.StartedAt = startedAt

	// Engines are provisioned before collection so a missing or unpinnable tool
	// surfaces in the first seconds, not after several minutes of AWS reads.
	engines := provisionEngines(ctx, opts, &result, report)

	for _, entry := range []collectorEntry{
		{"iam", collectiam.New(awsiam.NewFromConfig(cfg))},
		{"respolicy", respolicy.New(cfg, accountID)},
		{"ecs", collectecs.New(cfg)},
		{"exposure", &exposure.Collector{
			EC2:        ec2.NewFromConfig(cfg),
			ELB:        elasticloadbalancingv2.NewFromConfig(cfg),
			CloudFront: cloudfront.NewFromConfig(cfg),
			APIGateway: apigatewayv2.NewFromConfig(cfg),
			IAM:        awsiam.NewFromConfig(cfg),
			Account:    accountID,
			Region:     cfg.Region,
		}},
	} {
		report("collect", entry.name)
		if err := entry.run.Collect(ctx, g); err != nil {
			result.AddError(entry.name, "collect", err, "")
			report("collect", entry.name+" failed: "+err.Error())
			continue
		}
		warnings := entry.run.Warnings()
		for _, w := range warnings {
			result.AddError(entry.name, "collect", errors.New(w), "")
		}
		report("collect", fmt.Sprintf("%s ok (%d warnings)", entry.name, len(warnings)))
	}

	report("graph", fmt.Sprintf("%d nodes, %d edges", g.NodeCount(), g.EdgeCount()))

	findings := make([]model.Finding, 0, 64)
	findings = append(findings, runEngines(ctx, engines, opts, cfg.Region, g, &result, report)...)
	for _, path := range opts.ProwlerFiles {
		parsed, err := parseFile(path, scanner.ParseProwler)
		if err != nil {
			result.AddError("prowler", "parse", fmt.Errorf("%s: %w", path, err), "")
			continue
		}
		findings = append(findings, parsed...)
	}
	for _, path := range opts.TrivyFiles {
		parsed, err := parseFile(path, scanner.ParseTrivy)
		if err != nil {
			result.AddError("trivy", "parse", fmt.Errorf("%s: %w", path, err), "")
			continue
		}
		findings = append(findings, parsed...)
	}

	report("analyze", "correlating")
	ruleEngine, err := rules.Builtin()
	if err != nil {
		return Outcome{}, fmt.Errorf("load built-in rules: %w", err)
	}

	analysis := engine.Analyze(engine.Input{
		Target:     accountID,
		Findings:   findings,
		Graph:      g,
		Partial:    result.Partial,
		Errors:     result.Errors,
		StartedAt:  startedAt,
		FinishedAt: time.Now().UTC(),
	}, ruleEngine)

	report("done", fmt.Sprintf("%d findings, %d combinations, %d paths",
		len(analysis.Result.Findings), len(analysis.Matches), len(analysis.Paths)))

	return Outcome{AccountID: accountID, Region: cfg.Region, Graph: g, Analysis: analysis}, nil
}

// LoadConfig resolves SDK configuration for a profile and region.
func LoadConfig(ctx context.Context, profile, region string) (aws.Config, error) {
	var opts []func(*awsconfig.LoadOptions) error
	if profile != "" {
		opts = append(opts, awsconfig.WithSharedConfigProfile(profile))
	}
	if region != "" {
		opts = append(opts, awsconfig.WithRegion(region))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return aws.Config{}, fmt.Errorf("load AWS configuration: %w", err)
	}
	if cfg.Region == "" {
		return aws.Config{}, errors.New("no AWS region configured: pass a region or set AWS_REGION")
	}
	return cfg, nil
}

// CallerAccount resolves the account under scan and doubles as the credential
// pre-flight: failing here means nothing else would have worked either, so the
// user gets one clear error instead of a cascade of access denials.
func CallerAccount(ctx context.Context, cfg aws.Config) (string, error) {
	identity, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", fmt.Errorf("verify AWS credentials (sts:GetCallerIdentity): %w", err)
	}
	if identity.Account == nil || *identity.Account == "" {
		return "", errors.New("sts:GetCallerIdentity returned no account id")
	}
	return *identity.Account, nil
}

func parseFile(path string, parse func(io.Reader) ([]model.Finding, error)) ([]model.Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parse(f)
}
