package scanner

import (
	"strings"
	"testing"
)

// The manifest is the security boundary for every subprocess osprey runs: a
// missing digest means an unverified binary, and a missing asset means a
// platform that silently cannot scan. Both are checked here rather than
// discovered on a user's machine.
func TestPinsAreComplete(t *testing.T) {
	t.Parallel()

	pins, err := Pins()
	if err != nil {
		t.Fatalf("Pins: %v", err)
	}
	for _, want := range []string{ToolNameProwler, ToolNameTrivy} {
		if _, ok := pins[want]; !ok {
			t.Fatalf("no pin for %s; have %v", want, PinNames())
		}
	}

	for name, spec := range pins {
		if spec.Name != name {
			t.Errorf("%s: Name = %q, want the manifest key", name, spec.Name)
		}
		if spec.Version == "" {
			t.Errorf("%s: no pinned version", name)
		}

		if spec.Source == SourceSystem {
			if spec.InstallHint == "" {
				t.Errorf("%s: a system tool osprey cannot install needs an install hint", name)
			}
			if len(spec.Checksums) != 0 || spec.URLTemplate != "" {
				t.Errorf("%s: a system tool has nothing to download; drop its url/checksums", name)
			}
			continue
		}

		if spec.URLTemplate == "" {
			t.Errorf("%s: release tool has no url template", name)
		}
		for platform, asset := range spec.Assets {
			if _, ok := spec.Checksums[platform]; !ok {
				t.Errorf("%s: asset %q for %s has no pinned sha256", name, asset, platform)
			}
		}
		for platform, sum := range spec.Checksums {
			if _, ok := spec.Assets[platform]; !ok {
				t.Errorf("%s: checksum for %s names no asset", name, platform)
			}
			if len(sum) != 64 || strings.ToLower(sum) != sum || strings.Trim(sum, "0123456789abcdef") != "" {
				t.Errorf("%s: checksum for %s is not a lowercase hex sha256: %q", name, platform, sum)
			}
		}
	}
}

// Every platform osprey ships to must resolve to a concrete asset URL. A
// template that silently fails to expand would surface as a 404 during a scan.
func TestPinnedTrivyURLsExpandPerPlatform(t *testing.T) {
	t.Parallel()

	spec, err := Pin(ToolNameTrivy)
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]string{
		"darwin-arm64":  "trivy_" + spec.Version + "_macOS-ARM64.tar.gz",
		"linux-amd64":   "trivy_" + spec.Version + "_Linux-64bit.tar.gz",
		"windows-amd64": "trivy_" + spec.Version + "_windows-64bit.zip",
	}
	for platform, asset := range want {
		os, arch, _ := strings.Cut(platform, "-")
		m := &Manager{OS: os, Arch: arch}

		url, err := m.AssetURL(spec)
		if err != nil {
			t.Fatalf("%s: AssetURL: %v", platform, err)
		}
		if !strings.HasSuffix(url, "/"+asset) {
			t.Errorf("%s: url = %q, want it to end in %q", platform, url, asset)
		}
		if strings.ContainsAny(url, "{}") {
			t.Errorf("%s: url has unexpanded tokens: %q", platform, url)
		}

		// Windows names the archive member trivy.exe; every other platform
		// names it trivy. Getting this wrong makes extraction fail after a
		// 45 MB download.
		wantMember := "trivy"
		if os == "windows" {
			wantMember += ".exe"
		}
		if got := m.archiveMember(spec); got != wantMember {
			t.Errorf("%s: archive member = %q, want %q", platform, got, wantMember)
		}
	}
}

func TestPinUnknownTool(t *testing.T) {
	t.Parallel()

	if _, err := Pin("checkov"); err == nil {
		t.Fatal("Pin returned a spec for a tool that is not pinned")
	}
}

// Callers adjust specs (an operator overriding a version for one run); that
// must not rewrite the manifest every other caller reads.
func TestPinsAreCopied(t *testing.T) {
	t.Parallel()

	first, err := Pins()
	if err != nil {
		t.Fatal(err)
	}
	first[ToolNameTrivy] = ToolSpec{Version: "0.0.0"}

	second, err := Pins()
	if err != nil {
		t.Fatal(err)
	}
	if second[ToolNameTrivy].Version == "0.0.0" {
		t.Error("mutating a returned pin changed the shared manifest")
	}
}
