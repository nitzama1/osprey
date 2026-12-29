package scanner

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// Provisioner yields the local path of the executable for a pinned tool. It is
// an interface so an adapter can be driven in tests without a real install
// tree, and so the two provisioning realities — a downloadable release asset
// and a user-installed interpreter package — stay behind one call.
type Provisioner interface {
	Provision(ctx context.Context, spec ToolSpec) (string, error)
}

// FixedPath is a Provisioner that always yields one already-resolved
// executable. It lets a caller apply provisioning policy — install, version
// drift, a user's --prowler-bin override — once, up front, and then hand
// adapters a decision that has already been made.
type FixedPath string

var _ Provisioner = FixedPath("")

func (f FixedPath) Provision(context.Context, ToolSpec) (string, error) {
	if f == "" {
		return "", errors.New("scanner: empty tool path")
	}
	return string(f), nil
}

// ErrToolNotFound is the cause reported when a SourceSystem tool is absent from
// PATH.
var ErrToolNotFound = errors.New("executable not found")

// NotInstalledError reports a SourceSystem tool osprey cannot locate. It exists
// as its own type because the remedy is a command the user runs, not something
// osprey can do for them: unlike a release asset there is nothing to download.
type NotInstalledError struct {
	Tool    string
	Version string
	// InstallHint is the pinned spec's install command, quoted verbatim.
	InstallHint string
	Err         error
}

func (e *NotInstalledError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "scanner: %s is not installed", e.Tool)
	if e.Err != nil && !errors.Is(e.Err, ErrToolNotFound) {
		fmt.Fprintf(&b, ": %v", e.Err)
	}
	if e.InstallHint != "" {
		fmt.Fprintf(&b, "\ninstall the pinned version with: %s", e.InstallHint)
	}
	fmt.Fprintf(&b, "\nosprey pins %s %s and runs it as a subprocess; it never links or ships the tool",
		e.Tool, e.Version)
	return b.String()
}

func (e *NotInstalledError) Unwrap() error { return e.Err }

// VersionMismatchError reports a system tool whose reported version differs
// from the pin. Path is always populated: a caller that judges the difference
// tolerable can still run the binary that was found, which is why this is a
// distinct type rather than a formatted string.
type VersionMismatchError struct {
	Tool string
	Want string
	Got  string
	Path string
}

func (e *VersionMismatchError) Error() string {
	return fmt.Sprintf("scanner: %s at %s reports version %s, but osprey pins %s",
		e.Tool, e.Path, e.Got, e.Want)
}

// Breaking reports whether the installed major version differs from the pin.
// Minor and patch drift changes findings; a major bump changes output formats,
// which is what osprey's parsers are written against — so only the latter is
// treated as fatal by callers.
func (e *VersionMismatchError) Breaking() bool {
	return majorOf(e.Got) != majorOf(e.Want)
}

func majorOf(version string) string {
	if i := strings.IndexByte(version, '.'); i >= 0 {
		return version[:i]
	}
	return version
}

// Provider provisions tools according to the Source declared by their pin. It
// is the single place that decides where a scanner binary comes from, so an
// adapter never has to know whether its engine is downloadable.
type Provider struct {
	// Tools installs SourceRelease specs. Nil rejects them rather than
	// silently falling back to whatever is on PATH: running an unpinned,
	// unverified binary is exactly what the pin exists to prevent.
	Tools *Manager
	// Runner probes `--version` for SourceSystem specs; nil uses ExecRunner.
	Runner Runner
	// Lookup resolves an executable name to a path; nil uses exec.LookPath.
	Lookup func(name string) (string, error)
	// Paths overrides where a named tool lives, bypassing PATH lookup. It
	// carries `--prowler-bin`-style flags for users whose install is not on
	// PATH.
	Paths map[string]string
}

var _ Provisioner = (*Provider)(nil)

func (p *Provider) Provision(ctx context.Context, spec ToolSpec) (string, error) {
	switch spec.Source {
	case SourceSystem:
		return p.system(ctx, spec)
	case SourceRelease, "":
		if p.Tools == nil {
			return "", fmt.Errorf("scanner: %s adapter has no tool manager", spec.Name)
		}
		return p.Tools.EnsureInstalled(ctx, spec)
	default:
		return "", fmt.Errorf("scanner: %s has unknown tool source %q", spec.Name, spec.Source)
	}
}

// system locates a user-installed tool and checks it against the pin. A version
// difference is returned alongside the resolved path, never instead of it: the
// caller decides whether to proceed and record the drift.
func (p *Provider) system(ctx context.Context, spec ToolSpec) (string, error) {
	path, ok := p.Paths[spec.Name]
	if !ok || path == "" {
		lookup := p.Lookup
		if lookup == nil {
			lookup = exec.LookPath
		}
		found, err := lookup(spec.Name)
		if err != nil {
			if errors.Is(err, exec.ErrNotFound) {
				err = ErrToolNotFound
			}
			return "", &NotInstalledError{
				Tool: spec.Name, Version: spec.Version,
				InstallHint: spec.InstallHint, Err: err,
			}
		}
		path = found
	}

	if spec.Version == "" {
		return path, nil
	}
	got, err := p.probeVersion(ctx, path)
	if err != nil {
		return "", &NotInstalledError{
			Tool: spec.Name, Version: spec.Version,
			InstallHint: spec.InstallHint, Err: err,
		}
	}
	if got != spec.Version {
		return path, &VersionMismatchError{
			Tool: spec.Name, Want: spec.Version, Got: got, Path: path,
		}
	}
	return path, nil
}

// probeVersion runs `<tool> --version` and extracts the first version-looking
// token. Both pinned CLIs wrap the number in prose ("Prowler 5.40.0 (You are
// running the latest version...)", "Version: 0.74.0"), so the number is
// extracted rather than compared against a whole line.
func (p *Provider) probeVersion(ctx context.Context, path string) (string, error) {
	runner := p.Runner
	if runner == nil {
		runner = ExecRunner{}
	}
	out, err := runner.Run(ctx, Command{Path: path, Args: []string{"--version"}})
	if err != nil {
		return "", fmt.Errorf("%s --version: %w", path, err)
	}
	text := string(out.Stdout)
	if v := findVersion(text); v != "" {
		return v, nil
	}
	// Some tools print their banner on stderr; the fallback costs nothing and
	// avoids a spurious "not installed" for a tool that is plainly there.
	if v := findVersion(out.Stderr); v != "" {
		return v, nil
	}
	return "", fmt.Errorf("%s --version printed no recognizable version", path)
}

// findVersion returns the first dotted numeric token in s, e.g. "5.40.0".
// Hand-rolled rather than a regexp: this runs once per scanner per scan and a
// package-level regexp would be more machinery than the scan is worth.
func findVersion(s string) string {
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			continue
		}
		start := i
		dots := 0
		for i < len(s) && (isDigit(s[i]) || s[i] == '.') {
			if s[i] == '.' {
				// A trailing dot ends a sentence, not a version.
				if i+1 >= len(s) || !isDigit(s[i+1]) {
					break
				}
				dots++
			}
			i++
		}
		if dots >= 1 {
			return s[start:i]
		}
	}
	return ""
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }
