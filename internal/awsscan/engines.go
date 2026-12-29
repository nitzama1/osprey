package awsscan

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
	"github.com/nitzama1/osprey/internal/scanner"
)

// Engine deadlines. An external engine that wedges must not wedge the scan:
// Trivy shells out to the machine's docker credential helper when it resolves
// its check bundle, and a broken helper blocks forever — a real failure mode,
// not a hypothetical one. Prowler gets the longer budget because a full-account
// CSPM pass legitimately runs for tens of minutes.
const (
	prowlerTimeout = 30 * time.Minute
	trivyTimeout   = 10 * time.Minute
)

// DefaultMaxImages caps how many container images one pass hands to Trivy.
// Every image scan pulls layers from the registry, so an account with hundreds
// of task definitions would otherwise turn a five-minute scan into an hour. The
// images left out are named in the result rather than dropped quietly.
const DefaultMaxImages = 25

// engineSet holds the live external scanners for one pass. A nil member means
// the engine was not requested or could not be provisioned; either way the pass
// continues without it.
type engineSet struct {
	prowler scanner.Scanner
	trivy   scanner.Scanner
}

// provisionEngines resolves the pinned tools the options ask for. A tool that
// cannot be provisioned is recorded and dropped: a missing Trivy must not cost
// the user the CSPM and identity results the rest of the pass produced.
func provisionEngines(ctx context.Context, opts Options, result *model.Result, report Progress) engineSet {
	if opts.engines != nil {
		return *opts.engines
	}

	var set engineSet
	// The downloader is wired here rather than into scanner's zero value, so
	// the only way osprey ever reaches GitHub releases is a scan that asked for
	// a pinned engine — the egress allowlist in docs/02-architecture.md §4
	// stays true by construction.
	provider := &scanner.Provider{
		Tools: &scanner.Manager{Downloader: scanner.HTTPDownloader{}},
		Paths: opts.ToolPaths,
	}

	if opts.RunProwler {
		if spec, path, ok := resolveTool(ctx, provider, scanner.ToolNameProwler, result, report); ok {
			set.prowler = scanner.NewProwler(spec, scanner.FixedPath(path), nil)
		}
	}
	if opts.trivyWanted() {
		if spec, path, ok := resolveTool(ctx, provider, scanner.ToolNameTrivy, result, report); ok {
			set.trivy = scanner.NewTrivy(spec, scanner.FixedPath(path), nil)
		}
	}
	return set
}

// resolveTool provisions one pinned tool. A version that differs from the pin
// in anything but its major number is reported and then used: refusing to run a
// working Prowler 5.41 because the manifest pins 5.40 would help nobody, while
// a major bump changes the output format osprey's parsers are written against
// and is treated as an unusable tool.
func resolveTool(ctx context.Context, p scanner.Provisioner, name string, result *model.Result, report Progress) (scanner.ToolSpec, string, bool) {
	spec, err := scanner.Pin(name)
	if err != nil {
		result.AddError(name, "install", err, "")
		return spec, "", false
	}

	path, err := p.Provision(ctx, spec)
	var drift *scanner.VersionMismatchError
	switch {
	case errors.As(err, &drift) && !drift.Breaking():
		report("tools", fmt.Sprintf("%s %s found, pin is %s — results may differ from a pinned run",
			name, drift.Got, drift.Want))
		return spec, drift.Path, true
	case err != nil:
		result.AddError(name, "install", err, "")
		report("tools", name+" unavailable: "+firstLine(err.Error()))
		return spec, "", false
	}
	report("tools", name+" "+spec.Version)
	return spec, path, true
}

// runEngines executes every live engine and returns their findings. Per the
// failure contract in docs/02-architecture.md §2, an engine that fails marks the
// scan partial and the pass continues with the engines that are left.
//
// Every invocation is bounded: an engine is a third-party subprocess reaching
// third-party networks, and "the scan never came back" is the one failure a
// user cannot act on.
func runEngines(ctx context.Context, set engineSet, opts Options, region string, g *graph.Graph, result *model.Result, report Progress) []model.Finding {
	var findings []model.Finding

	// run executes one target under its own deadline and folds the outcome into
	// the result. It returns nothing: every caller wants the same handling.
	run := func(engine scanner.Scanner, tool, stage, label string, budget time.Duration, target model.Target) {
		budget = opts.engineTimeout(budget)
		report("scan", label)

		runCtx, cancel := context.WithTimeout(ctx, budget)
		defer cancel()

		found, err := engine.Run(runCtx, target)
		// A failing target keeps whatever it managed to parse: half a report is
		// worth more than none, and the recorded error says it is half.
		findings = append(findings, found...)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
				err = fmt.Errorf("%s gave up after %s: %w", label, budget, err)
			}
			result.AddError(tool, stage, err, "")
			report("scan", label+" failed: "+firstLine(err.Error()))
			return
		}
		report("scan", fmt.Sprintf("%s: %d findings", label, len(found)))
	}

	if set.prowler != nil {
		target := model.Target{Kind: model.TargetAWSAccount, Profile: opts.Profile}
		if region != "" {
			// Prowler defaults to every enabled region. Pinning it to the
			// region the native collectors used keeps one scan internally
			// consistent: a toxic-combination rule joining a Prowler finding to
			// an exposure edge needs both sides to describe the same account
			// slice.
			target.Regions = []string{region}
		}
		run(set.prowler, scanner.ToolNameProwler, "scan", "prowler "+region, prowlerTimeout, target)
	}

	if set.trivy == nil {
		return findings
	}

	for _, dir := range opts.TerraformDirs {
		run(set.trivy, scanner.ToolNameTrivy, "config:"+dir, "trivy config "+dir, trivyTimeout,
			model.Target{Kind: model.TargetTerraformDir, Path: dir})
	}

	if opts.Kubernetes {
		run(set.trivy, scanner.ToolNameTrivy, "kubernetes", "trivy k8s", trivyTimeout,
			model.Target{Kind: model.TargetKubernetes, Kubeconfig: opts.Kubeconfig})
	}

	if !opts.RunTrivy {
		return findings
	}
	for _, image := range registryImages(g, opts.maxImages(), result) {
		run(set.trivy, scanner.ToolNameTrivy, "image:"+image, "trivy image "+image, trivyTimeout,
			model.Target{Kind: model.TargetContainerImage, Image: image})
	}
	return findings
}

// registryImages returns the distinct AWS-registry image references the
// collectors recorded, in a stable order.
//
// Only ECR is scanned. Handing Trivy a docker.io or ghcr.io reference would
// make osprey pull from a registry that is not in the egress allowlist
// (docs/02-architecture.md §4) and that the user never agreed to contact — an
// image scan is not worth silently widening the trust boundary.
func registryImages(g *graph.Graph, limit int, result *model.Result) []string {
	seen := make(map[string]struct{}, 16)
	for node := range g.Nodes() {
		// "images" carries every container in a task definition; "image" is the
		// primary one and is already included in it, but a collector may record
		// only the latter.
		for _, ref := range strings.Split(node.Attrs["images"], ",") {
			if ref = strings.TrimSpace(ref); ref != "" && isAWSRegistryImage(ref) {
				seen[ref] = struct{}{}
			}
		}
		if ref := strings.TrimSpace(node.Attrs["image"]); ref != "" && isAWSRegistryImage(ref) {
			seen[ref] = struct{}{}
		}
	}

	images := slices.Sorted(maps.Keys(seen))
	if limit > 0 && len(images) > limit {
		result.AddError(scanner.ToolNameTrivy, "scan", fmt.Errorf(
			"%d of %d container images were not scanned: the per-scan limit is %d",
			len(images)-limit, len(images), limit), "")
		images = images[:limit]
	}
	return images
}

// isAWSRegistryImage reports whether a reference points at private ECR
// (123456789012.dkr.ecr.eu-west-1.amazonaws.com/app:tag) or ECR Public
// (public.ecr.aws/org/app:tag). Both are AWS endpoints, which the privacy
// contract already covers; nothing else is.
func isAWSRegistryImage(ref string) bool {
	host, rest, ok := strings.Cut(ref, "/")
	if !ok || rest == "" {
		return false
	}
	if host == "public.ecr.aws" {
		return true
	}
	// .amazonaws.com covers commercial and GovCloud; .amazonaws.com.cn covers
	// the China partitions, whose ECR hosts are otherwise identical.
	return strings.Contains(host, ".dkr.ecr.") &&
		(strings.HasSuffix(host, ".amazonaws.com") || strings.HasSuffix(host, ".amazonaws.com.cn"))
}

// firstLine trims a multi-line error to its headline for progress output. The
// full text still reaches the report through model.ScannerError.
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
