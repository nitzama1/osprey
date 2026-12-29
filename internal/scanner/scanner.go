// Package scanner defines the exec-only integration contract for third-party
// scanning engines. No scanner code is linked into the osprey binary and no
// scanner binary is redistributed: adapters shell out to pinned upstream
// releases and translate their JSON into the normalized finding schema.
package scanner

import (
	"context"

	"github.com/nitzama1/osprey/internal/model"
)

// Target and Finding are aliased so the Scanner contract reads exactly as
// specified in docs/02-architecture.md while the types stay owned by model.
type (
	Target  = model.Target
	Finding = model.Finding
)

// Scanner is the contract every engine adapter implements.
type Scanner interface {
	Name() string
	Version() string
	EnsureInstalled(ctx context.Context) error
	Run(ctx context.Context, target Target) ([]Finding, error)
}

// ToolSource selects how a pinned tool is provisioned.
type ToolSource string

const (
	// SourceRelease downloads the pinned upstream release asset into
	// ~/.osprey/tools and verifies its SHA-256 before executing it.
	SourceRelease ToolSource = "release"
	// SourceSystem executes a tool the user installed, verified by its
	// reported version. It exists because not every upstream publishes a
	// standalone binary: Prowler ships to PyPI, Docker Hub and container
	// images only, so there is no release asset to pin a digest against.
	// See docs/02-architecture.md §2.
	SourceSystem ToolSource = "system"
)

// ToolSpec pins one external engine. Checksums are keyed by "<goos>-<goarch>"
// and verified after download; a mismatch is a hard failure, never a warning.
type ToolSpec struct {
	Name string `json:"name"`
	// Version is the exact upstream release tag, without a leading "v".
	Version string `json:"version"`
	// Source selects provisioning; empty means SourceRelease.
	Source ToolSource `json:"source,omitempty"`
	// URLTemplate expands {version}, {os}, {arch}, {exe} and {asset} to the
	// release asset URL. SourceSystem tools leave it empty.
	URLTemplate string `json:"url_template,omitempty"`
	// Assets maps "<goos>-<goarch>" to the release asset filename that
	// URLTemplate's {asset} expands to. Upstream asset names almost never
	// match Go's platform strings — Trivy ships "macOS-ARM64", not
	// "darwin-arm64" — so the mapping is pinned data rather than a naming
	// convention this package guesses at.
	Assets map[string]string `json:"assets,omitempty"`
	// Checksums maps "<goos>-<goarch>" to the expected lowercase hex SHA-256
	// of the executable osprey will run, which for an archived release is the
	// extracted member and not the archive.
	Checksums map[string]string `json:"checksums,omitempty"`
	// ArchiveBinaryPath is the path of the executable inside the release
	// archive, expanding the same tokens as URLTemplate; empty means the asset
	// is the executable itself.
	ArchiveBinaryPath string `json:"archive_binary_path,omitempty"`
	// InstallHint is the command that installs a SourceSystem tool. It is
	// quoted verbatim to the user when the tool is missing, so it must be
	// something they can paste into a shell.
	InstallHint string `json:"install_hint,omitempty"`
}
