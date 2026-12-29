//go:build live

// Package scanner's live test provisions the pinned engines from their real
// upstream releases and runs them. It is behind the `live` tag because it
// downloads tens of megabytes and executes a subprocess — neither belongs in
// the default suite.
//
//	go test -tags live ./internal/scanner/
//
// Run it after every pin bump: it is the only check that the digests in
// pins.json match what upstream actually publishes, and that the adapter's
// arguments still work against the pinned release.
package scanner

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nitzama1/osprey/internal/model"
)

func TestLiveTrivyScansTerraform(t *testing.T) {
	spec, err := Pin(ToolNameTrivy)
	if err != nil {
		t.Fatal(err)
	}

	// Trivy consults the machine's docker credential helpers while resolving
	// its check bundle, and a helper belonging to a stopped Docker Desktop
	// blocks indefinitely. Point DOCKER_CONFIG at an empty directory so this
	// test measures osprey's plumbing rather than the host's docker state; the
	// production path bounds the same risk with a deadline instead.
	t.Setenv("DOCKER_CONFIG", t.TempDir())

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	// The default root is used deliberately: this exercises the same install
	// tree a user gets, and reuses it across runs instead of re-downloading.
	provider := &Provider{Tools: &Manager{Downloader: HTTPDownloader{}}}
	path, err := provider.Provision(ctx, spec)
	if err != nil {
		t.Fatalf("provision pinned trivy: %v", err)
	}
	t.Logf("pinned trivy %s at %s", spec.Version, path)

	trivy := NewTrivy(spec, FixedPath(path), nil)
	findings, err := trivy.Run(ctx, model.Target{
		Kind: model.TargetTerraformDir,
		Path: "testdata/terraform",
	})
	if err != nil {
		t.Fatalf("trivy config: %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("no findings from a fixture that opens SSH to 0.0.0.0/0")
	}

	var found bool
	for _, f := range findings {
		t.Logf("%s %s %s", f.Severity, f.RuleID, f.Title)
		if f.Source != model.SourceTrivy {
			t.Errorf("finding %s has source %q, want trivy", f.RuleID, f.Source)
		}
		if f.Severity == model.SeverityUnknown {
			t.Errorf("finding %s has no severity; the parser lost it", f.RuleID)
		}
		// Trivy has shipped this id both bare and AVD-prefixed depending on
		// whether the check carries an AVDID, and the adapter passes through
		// whichever it gets.
		if strings.TrimPrefix(f.RuleID, "AVD-") == "AWS-0107" {
			found = true
		}
	}
	if !found {
		t.Error("the public-ingress check AWS-0107 did not fire on the fixture")
	}
}

// Prowler is PyPI-distributed, so this asserts the pin against whatever the
// machine has rather than installing anything. It is skipped when Prowler is
// absent: not having it is a valid state, not a test failure.
func TestLiveProwlerVersionMatchesPin(t *testing.T) {
	spec, err := Pin(ToolNameProwler)
	if err != nil {
		t.Fatal(err)
	}

	provider := &Provider{}
	path, err := provider.Provision(context.Background(), spec)

	var missing *NotInstalledError
	if errors.As(err, &missing) {
		t.Skipf("prowler is not installed: %v", missing)
	}
	var drift *VersionMismatchError
	if errors.As(err, &drift) {
		if drift.Breaking() {
			t.Fatalf("installed prowler is a different major version: %v", drift)
		}
		t.Logf("prowler %s installed, pin is %s", drift.Got, drift.Want)
		return
	}
	if err != nil {
		t.Fatalf("provision prowler: %v", err)
	}
	t.Logf("prowler %s at %s matches the pin", spec.Version, path)
}
