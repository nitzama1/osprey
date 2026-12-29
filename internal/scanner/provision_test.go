package scanner

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// systemSpec is a tool osprey expects the user to have installed, which is the
// case Provider.system exists for.
func systemSpec(version string) ToolSpec {
	return ToolSpec{
		Name:        "prowler",
		Version:     version,
		Source:      SourceSystem,
		InstallHint: "pipx install prowler==" + version,
	}
}

func TestProviderResolvesSystemTool(t *testing.T) {
	t.Parallel()

	spec := systemSpec("5.40.0")
	installed := filepath.Join(t.TempDir(), "prowler")

	var probed Command
	p := &Provider{
		Lookup: func(name string) (string, error) {
			if name != "prowler" {
				t.Errorf("looked up %q, want prowler", name)
			}
			return installed, nil
		},
		Runner: &fakeRunner{fn: func(cmd Command) (Output, error) {
			probed = cmd
			return Output{Stdout: []byte("Prowler 5.40.0 (You are running the latest version, yay!)\n")}, nil
		}},
	}

	path, err := p.Provision(context.Background(), spec)
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if path != installed {
		t.Errorf("path = %q, want %q", path, installed)
	}
	if probed.Path != installed || len(probed.Args) != 1 || probed.Args[0] != "--version" {
		t.Errorf("version probe = %v, want %s --version", probed, installed)
	}
}

// A patch-level difference must not stop a scan: the tool works, it is just not
// the version the manifest pins, and the caller is told so it can say as much.
func TestProviderReportsVersionDrift(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		reported     string
		wantBreaking bool
	}{
		{name: "patch drift", reported: "Prowler 5.41.2", wantBreaking: false},
		{name: "major drift", reported: "Prowler 6.0.0", wantBreaking: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			installed := filepath.Join(t.TempDir(), "prowler")
			p := &Provider{
				Lookup: func(string) (string, error) { return installed, nil },
				Runner: &fakeRunner{fn: func(Command) (Output, error) {
					return Output{Stdout: []byte(tc.reported + "\n")}, nil
				}},
			}

			path, err := p.Provision(context.Background(), systemSpec("5.40.0"))

			var drift *VersionMismatchError
			if !errors.As(err, &drift) {
				t.Fatalf("Provision error = %v, want *VersionMismatchError", err)
			}
			if drift.Breaking() != tc.wantBreaking {
				t.Errorf("Breaking() = %v, want %v (got %q, want %q)",
					drift.Breaking(), tc.wantBreaking, drift.Got, drift.Want)
			}
			// The path is reported either way: whether an off-pin tool is good
			// enough is the caller's call, not this package's.
			if drift.Path != installed || path != installed {
				t.Errorf("path = %q / %q, want %q", path, drift.Path, installed)
			}
		})
	}
}

func TestProviderMissingSystemToolExplainsInstall(t *testing.T) {
	t.Parallel()

	p := &Provider{
		Lookup: func(string) (string, error) { return "", exec.ErrNotFound },
		Runner: &fakeRunner{fn: func(Command) (Output, error) {
			t.Error("a missing tool must not be executed")
			return Output{}, nil
		}},
	}

	_, err := p.Provision(context.Background(), systemSpec("5.40.0"))

	var missing *NotInstalledError
	if !errors.As(err, &missing) {
		t.Fatalf("Provision error = %v, want *NotInstalledError", err)
	}
	if !errors.Is(err, ErrToolNotFound) {
		t.Errorf("error does not unwrap to ErrToolNotFound: %v", err)
	}
	// The message is the whole remedy the user gets, so it has to carry the
	// install command verbatim.
	if !strings.Contains(err.Error(), "pipx install prowler==5.40.0") {
		t.Errorf("error omits the install hint:\n%s", err)
	}
}

// An explicit path is the escape hatch for installs PATH does not know about
// (a virtualenv, a Homebrew keg). It must skip lookup but not the version check.
func TestProviderExplicitPathSkipsLookup(t *testing.T) {
	t.Parallel()

	installed := filepath.Join(t.TempDir(), "prowler")
	p := &Provider{
		Paths: map[string]string{"prowler": installed},
		Lookup: func(string) (string, error) {
			t.Error("PATH was searched despite an explicit override")
			return "", exec.ErrNotFound
		},
		Runner: &fakeRunner{fn: func(Command) (Output, error) {
			return Output{Stdout: []byte("Prowler 5.40.0\n")}, nil
		}},
	}

	path, err := p.Provision(context.Background(), systemSpec("5.40.0"))
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if path != installed {
		t.Errorf("path = %q, want the override %q", path, installed)
	}
}

func TestProviderRejectsUnpinnedRelease(t *testing.T) {
	t.Parallel()

	// A release-sourced tool with no manager must fail rather than fall back to
	// whatever is on PATH: an unverified binary is exactly what the pin exists
	// to prevent.
	p := &Provider{Lookup: func(string) (string, error) { return "/usr/local/bin/trivy", nil }}
	if _, err := p.Provision(context.Background(), testSpec("trivy", "0.74.0")); err == nil {
		t.Fatal("Provision succeeded without a tool manager")
	}
}

func TestFixedPath(t *testing.T) {
	t.Parallel()

	got, err := FixedPath("/opt/trivy").Provision(context.Background(), ToolSpec{})
	if err != nil || got != "/opt/trivy" {
		t.Errorf("Provision = %q, %v", got, err)
	}
	if _, err := FixedPath("").Provision(context.Background(), ToolSpec{}); err == nil {
		t.Error("an empty FixedPath must not resolve")
	}
}

func TestFindVersion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		want string
	}{
		{"Prowler 5.40.0 (You are running the latest version, yay!)", "5.40.0"},
		{"Version: 0.74.0\nVulnerability DB:\n  Version: 2\n", "0.74.0"},
		{"trivy version v0.74.0-rc1", "0.74.0"},
		// A sentence-ending dot is not a version separator.
		{"installed 3 checks. nothing else", ""},
		{"no numbers here", ""},
	}

	for _, tc := range tests {
		if got := findVersion(tc.in); got != tc.want {
			t.Errorf("findVersion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
