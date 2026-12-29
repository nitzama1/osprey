package awsscan

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
	"github.com/nitzama1/osprey/internal/scanner"
)

// fakeScanner stands in for a pinned engine. It records every target it was
// handed so the tests can assert what osprey asked the engine to scan, which is
// the part that decides whether the run stays inside the egress allowlist.
type fakeScanner struct {
	name    string
	targets []model.Target
	// findings is returned per call, with the target folded into the key so
	// results from different targets stay distinguishable.
	findings int
	fail     error
	// failOn makes only some targets fail, for the partial-failure contract.
	failOn func(model.Target) error
	// block makes Run wait until the channel closes or the context ends,
	// standing in for an engine subprocess that never answers.
	block <-chan struct{}
}

func (f *fakeScanner) Name() string                          { return f.name }
func (f *fakeScanner) Version() string                       { return "0.0.0-test" }
func (f *fakeScanner) EnsureInstalled(context.Context) error { return nil }
func (f *fakeScanner) target(i int) model.Target             { return f.targets[i] }

func (f *fakeScanner) Run(ctx context.Context, t model.Target) ([]model.Finding, error) {
	f.targets = append(f.targets, t)

	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	err := f.fail
	if err == nil && f.failOn != nil {
		err = f.failOn(t)
	}
	findings := make([]model.Finding, 0, f.findings)
	for i := range f.findings {
		findings = append(findings, model.Finding{
			Source:      model.Source(f.name),
			RuleID:      "rule-" + string(rune('a'+i)),
			ResourceARN: t.Image + t.Path + string(t.Kind),
		})
	}
	if err != nil {
		// Engines return whatever they parsed alongside the failure; osprey
		// must keep those findings rather than discard the whole run.
		return findings, err
	}
	return findings, nil
}

func discard(string, string) {}

// graphWithImages builds the shape the ECS collector produces: task-definition
// nodes stamped with the container images they run.
func graphWithImages(images ...string) *graph.Graph {
	g := graph.New()
	for i, image := range images {
		g.AddNode(graph.Node{
			ID:    "arn:aws:ecs:eu-west-1:1234:task-definition/app-" + string(rune('a'+i)),
			Kind:  graph.NodeResource,
			Type:  "ecs-task-definition",
			Attrs: map[string]string{"image": image, "images": image},
		})
	}
	return g
}

func TestRunEnginesRunsProwlerAndTrivy(t *testing.T) {
	t.Parallel()

	prowler := &fakeScanner{name: "prowler", findings: 2}
	trivy := &fakeScanner{name: "trivy", findings: 1}
	opts := Options{
		Profile:       "audit",
		RunProwler:    true,
		RunTrivy:      true,
		TerraformDirs: []string{"infra/prod"},
	}
	g := graphWithImages("1234.dkr.ecr.eu-west-1.amazonaws.com/api:v3")

	var result model.Result
	findings := runEngines(context.Background(), engineSet{prowler: prowler, trivy: trivy},
		opts, "eu-west-1", g, &result, discard)

	// 2 from Prowler, 1 from the Terraform directory, 1 from the image.
	if len(findings) != 4 {
		t.Errorf("got %d findings, want 4", len(findings))
	}
	if result.Partial {
		t.Errorf("clean run reported partial: %+v", result.Errors)
	}

	if len(prowler.targets) != 1 {
		t.Fatalf("prowler ran %d times, want 1", len(prowler.targets))
	}
	got := prowler.target(0)
	if got.Kind != model.TargetAWSAccount || got.Profile != "audit" {
		t.Errorf("prowler target = %+v, want the audited account", got)
	}
	// Prowler defaults to every enabled region; pinning it to the collected
	// region is what keeps one scan internally consistent.
	if !slices.Equal(got.Regions, []string{"eu-west-1"}) {
		t.Errorf("prowler regions = %v, want [eu-west-1]", got.Regions)
	}

	if len(trivy.targets) != 2 {
		t.Fatalf("trivy ran %d times, want 2", len(trivy.targets))
	}
	if trivy.target(0).Kind != model.TargetTerraformDir || trivy.target(0).Path != "infra/prod" {
		t.Errorf("first trivy target = %+v, want the terraform directory", trivy.target(0))
	}
	if trivy.target(1).Kind != model.TargetContainerImage ||
		trivy.target(1).Image != "1234.dkr.ecr.eu-west-1.amazonaws.com/api:v3" {
		t.Errorf("second trivy target = %+v, want the ECR image", trivy.target(1))
	}
}

// docs/02-architecture.md §2: a failing engine marks the scan partial, keeps
// what it parsed, and never stops the engines behind it.
func TestRunEnginesKeepsGoingAfterFailure(t *testing.T) {
	t.Parallel()

	prowler := &fakeScanner{name: "prowler", findings: 1, fail: errors.New("exited 1: AccessDenied")}
	trivy := &fakeScanner{name: "trivy", findings: 1, failOn: func(target model.Target) error {
		if strings.Contains(target.Image, "broken") {
			return errors.New("MANIFEST_UNKNOWN")
		}
		return nil
	}}
	g := graphWithImages(
		"1234.dkr.ecr.eu-west-1.amazonaws.com/broken:v1",
		"1234.dkr.ecr.eu-west-1.amazonaws.com/ok:v1",
	)

	var result model.Result
	findings := runEngines(context.Background(), engineSet{prowler: prowler, trivy: trivy},
		Options{RunProwler: true, RunTrivy: true}, "eu-west-1", g, &result, discard)

	if !result.Partial {
		t.Error("a failing engine did not mark the scan partial")
	}
	if len(result.Errors) != 2 {
		t.Fatalf("recorded %d errors, want 2: %+v", len(result.Errors), result.Errors)
	}
	// Prowler's partial output survives its failure; so does the image that
	// scanned cleanly after the one that did not.
	if len(findings) != 3 {
		t.Errorf("got %d findings, want 3 (1 prowler + 1 broken image + 1 good image)", len(findings))
	}
	if len(trivy.targets) != 2 {
		t.Errorf("trivy ran %d times, want both images attempted", len(trivy.targets))
	}
}

// An engine that never returns must not hang the scan. Trivy consulting a wedged
// docker credential helper is the real case this defends.
func TestRunEnginesBoundsAHangingEngine(t *testing.T) {
	t.Parallel()

	blocked := make(chan struct{})
	t.Cleanup(func() { close(blocked) })
	hanging := &fakeScanner{name: "trivy", block: blocked}

	var result model.Result
	start := time.Now()
	findings := runEngines(context.Background(), engineSet{trivy: hanging},
		Options{TerraformDirs: []string{"infra"}, EngineTimeout: 50 * time.Millisecond},
		"eu-west-1", graph.New(), &result, discard)

	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("runEngines waited %s on a hanging engine", elapsed)
	}
	if len(findings) != 0 {
		t.Errorf("got %d findings from an engine that never answered", len(findings))
	}
	if !result.Partial || len(result.Errors) != 1 {
		t.Fatalf("timeout was not recorded: partial=%v errors=%+v", result.Partial, result.Errors)
	}
	// The message has to name the budget: "it timed out" without "after how
	// long" leaves the user unable to decide whether to raise it.
	if !strings.Contains(result.Errors[0].Err, "50ms") {
		t.Errorf("error %q does not name the deadline", result.Errors[0].Err)
	}
}

// An engine that could not be provisioned is simply absent. The rest of the
// pass must still produce results.
func TestRunEnginesWithNoEngines(t *testing.T) {
	t.Parallel()

	var result model.Result
	findings := runEngines(context.Background(), engineSet{},
		Options{RunProwler: true, RunTrivy: true}, "eu-west-1", graphWithImages("x/y:1"), &result, discard)

	if len(findings) != 0 || result.Partial {
		t.Errorf("findings = %d, partial = %v; want an empty, clean pass", len(findings), result.Partial)
	}
}

// Terraform directories enable Trivy on their own, and must not drag in an
// image scan the user did not ask for.
func TestRunEnginesTerraformOnlySkipsImages(t *testing.T) {
	t.Parallel()

	trivy := &fakeScanner{name: "trivy"}
	var result model.Result
	runEngines(context.Background(), engineSet{trivy: trivy},
		Options{TerraformDirs: []string{"infra"}}, "eu-west-1",
		graphWithImages("1234.dkr.ecr.eu-west-1.amazonaws.com/api:v3"), &result, discard)

	if len(trivy.targets) != 1 || trivy.target(0).Kind != model.TargetTerraformDir {
		t.Errorf("trivy targets = %+v, want only the terraform directory", trivy.targets)
	}
}

// Only AWS registries are scanned: pulling a docker.io image would contact a
// host the egress allowlist in docs/02-architecture.md §4 does not list.
func TestRegistryImagesOnlyAWSRegistries(t *testing.T) {
	t.Parallel()

	g := graphWithImages(
		"docker.io/library/nginx:1.27",
		"1234.dkr.ecr.eu-west-1.amazonaws.com/api:v3",
		"ghcr.io/acme/worker:sha-abc",
		"public.ecr.aws/lambda/python:3.12",
		"9999.dkr.ecr.cn-north-1.amazonaws.com.cn/cn-app:v1",
		"nginx:1.27",
	)
	// A second workload on the same image must not be scanned twice.
	g.AddNode(graph.Node{
		ID:    "arn:aws:ecs:eu-west-1:1234:service/dup",
		Kind:  graph.NodeResource,
		Attrs: map[string]string{"images": "1234.dkr.ecr.eu-west-1.amazonaws.com/api:v3"},
	})

	var result model.Result
	got := registryImages(g, 0, &result)

	want := []string{
		"1234.dkr.ecr.eu-west-1.amazonaws.com/api:v3",
		"9999.dkr.ecr.cn-north-1.amazonaws.com.cn/cn-app:v1",
		"public.ecr.aws/lambda/python:3.12",
	}
	if !slices.Equal(got, want) {
		t.Errorf("registryImages = %v, want %v", got, want)
	}
	if result.Partial {
		t.Errorf("filtering out non-AWS registries must not mark the scan partial: %+v", result.Errors)
	}
}

// Multi-container task definitions record every image in "images"; all of them
// are scannable, not just the primary.
func TestRegistryImagesReadsEveryContainer(t *testing.T) {
	t.Parallel()

	g := graph.New()
	g.AddNode(graph.Node{
		ID:   "arn:aws:ecs:eu-west-1:1234:task-definition/app",
		Kind: graph.NodeResource,
		Attrs: map[string]string{
			"image":  "1234.dkr.ecr.eu-west-1.amazonaws.com/app:v1",
			"images": "1234.dkr.ecr.eu-west-1.amazonaws.com/app:v1,1234.dkr.ecr.eu-west-1.amazonaws.com/sidecar:v2",
		},
	})

	var result model.Result
	if got := registryImages(g, 0, &result); len(got) != 2 {
		t.Errorf("registryImages = %v, want the primary image and its sidecar", got)
	}
}

// Skipping images is a data-loss event, so the cap has to be reported rather
// than applied quietly.
func TestRegistryImagesCapIsReported(t *testing.T) {
	t.Parallel()

	g := graphWithImages(
		"1234.dkr.ecr.eu-west-1.amazonaws.com/a:v1",
		"1234.dkr.ecr.eu-west-1.amazonaws.com/b:v1",
		"1234.dkr.ecr.eu-west-1.amazonaws.com/c:v1",
	)

	var result model.Result
	got := registryImages(g, 2, &result)

	if len(got) != 2 {
		t.Fatalf("registryImages returned %d images, want the cap of 2", len(got))
	}
	if !result.Partial || len(result.Errors) != 1 {
		t.Fatalf("the cap was applied silently: partial=%v errors=%+v", result.Partial, result.Errors)
	}
	if !strings.Contains(result.Errors[0].Err, "1 of 3") {
		t.Errorf("error %q does not say how many images were skipped", result.Errors[0].Err)
	}
}

func TestMaxImagesDefaults(t *testing.T) {
	t.Parallel()

	if got := (Options{}).maxImages(); got != DefaultMaxImages {
		t.Errorf("zero MaxImages = %d, want the default %d", got, DefaultMaxImages)
	}
	if got := (Options{MaxImages: 3}).maxImages(); got != 3 {
		t.Errorf("MaxImages 3 = %d", got)
	}
	// Negative means "scan everything", which registryImages spells as no cap.
	if got := (Options{MaxImages: -1}).maxImages(); got != 0 {
		t.Errorf("negative MaxImages = %d, want 0 (uncapped)", got)
	}
}

// Provisioning failures must not abort the pass: the native collectors already
// produced results that are worth reporting.
func TestResolveToolRecordsFailure(t *testing.T) {
	t.Parallel()

	var result model.Result
	var stages []string
	failing := provisionerFunc(func(scanner.ToolSpec) (string, error) {
		return "", &scanner.NotInstalledError{
			Tool: "prowler", Version: "5.40.0",
			InstallHint: "pipx install prowler==5.40.0", Err: scanner.ErrToolNotFound,
		}
	})

	_, path, ok := resolveTool(context.Background(), failing, scanner.ToolNameProwler, &result,
		func(stage, detail string) { stages = append(stages, stage+": "+detail) })

	if ok || path != "" {
		t.Errorf("resolveTool = %q, %v; want no tool", path, ok)
	}
	if !result.Partial || len(result.Errors) != 1 {
		t.Fatalf("missing tool was not recorded: %+v", result.Errors)
	}
	// The progress line is the only place a GUI user sees this, and it must be
	// one line, not a multi-line install essay.
	if len(stages) != 1 || strings.Contains(stages[0], "\n") {
		t.Errorf("progress = %q, want one single-line note", stages)
	}
}

// Version drift is not a failure: the tool runs, and the run says so.
func TestResolveToolAcceptsNonBreakingDrift(t *testing.T) {
	t.Parallel()

	var result model.Result
	var notes []string
	drifting := provisionerFunc(func(spec scanner.ToolSpec) (string, error) {
		return "", &scanner.VersionMismatchError{
			Tool: spec.Name, Want: spec.Version, Got: "5.41.0", Path: "/usr/local/bin/prowler",
		}
	})

	_, path, ok := resolveTool(context.Background(), drifting, scanner.ToolNameProwler, &result,
		func(_, detail string) { notes = append(notes, detail) })

	if !ok || path != "/usr/local/bin/prowler" {
		t.Fatalf("resolveTool = %q, %v; want the installed copy", path, ok)
	}
	if result.Partial {
		t.Errorf("version drift must not mark the scan partial: %+v", result.Errors)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "5.41.0") {
		t.Errorf("progress = %q, want the installed version reported", notes)
	}
}

// provisionerFunc adapts a function to scanner.Provisioner.
type provisionerFunc func(scanner.ToolSpec) (string, error)

func (f provisionerFunc) Provision(_ context.Context, spec scanner.ToolSpec) (string, error) {
	return f(spec)
}
