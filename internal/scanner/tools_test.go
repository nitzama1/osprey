package scanner

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeDownloader serves release assets from memory. Every test in this package
// uses it: nothing here is allowed to reach the network.
type fakeDownloader struct {
	assets map[string][]byte
	err    error
	calls  int
	urls   []string
}

func (d *fakeDownloader) Get(_ context.Context, url string) (io.ReadCloser, error) {
	d.calls++
	d.urls = append(d.urls, url)
	if d.err != nil {
		return nil, d.err
	}
	asset, ok := d.assets[url]
	if !ok {
		return nil, errors.New("404 no such asset")
	}
	return io.NopCloser(bytes.NewReader(asset)), nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

const testURLTemplate = "https://example.invalid/download/{version}/tool-{os}-{arch}"

func testSpec(name, version string) ToolSpec {
	return ToolSpec{Name: name, Version: version, URLTemplate: testURLTemplate}
}

// testManager returns an offline-rooted manager pinned to a fixed platform so
// checksum keys and expanded URLs are deterministic.
func testManager(t *testing.T, dl Downloader) *Manager {
	t.Helper()
	return &Manager{Root: t.TempDir(), Downloader: dl, OS: "linux", Arch: "amd64"}
}

func tarGz(t *testing.T, member string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	if err := tw.WriteHeader(&tar.Header{Name: "./LICENSE", Mode: 0o644, Size: 4, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("MIT\n")); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: member, Mode: 0o755, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func zipArchive(t *testing.T, member string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(member)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestManagerInstallsAndVerifiesPinnedTool(t *testing.T) {
	t.Parallel()

	payload := []byte("#!/bin/sh\necho trivy 0.55.0\n")
	tests := []struct {
		name        string
		archivePath string
		urlTemplate string
		asset       []byte
	}{
		{
			name:        "plain asset is the executable",
			urlTemplate: testURLTemplate,
			asset:       payload,
		},
		{
			name:        "tar.gz member is extracted",
			archivePath: "trivy_0.55.0_linux-amd64/trivy",
			urlTemplate: testURLTemplate + ".tar.gz",
			asset:       tarGz(t, "trivy_0.55.0_linux-amd64/trivy", payload),
		},
		{
			name:        "zip member is extracted",
			archivePath: "trivy",
			urlTemplate: testURLTemplate + ".zip",
			asset:       zipArchive(t, "trivy", payload),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			spec := testSpec("trivy", "0.55.0")
			spec.URLTemplate = tc.urlTemplate
			spec.ArchiveBinaryPath = tc.archivePath
			// The pin is always the digest of the executable osprey will run,
			// never of the archive that happened to carry it.
			spec.Checksums = map[string]string{"linux-amd64": sha256Hex(payload)}

			dl := &fakeDownloader{assets: map[string][]byte{}}
			m := testManager(t, dl)
			url, err := m.AssetURL(spec)
			if err != nil {
				t.Fatal(err)
			}
			dl.assets[url] = tc.asset

			got, err := m.EnsureInstalled(context.Background(), spec)
			if err != nil {
				t.Fatalf("EnsureInstalled: %v", err)
			}
			wantPath := filepath.Join(m.Root, "trivy", "0.55.0", "trivy")
			if got != wantPath {
				t.Errorf("path = %q, want %q", got, wantPath)
			}
			installed, err := os.ReadFile(got)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(installed, payload) {
				t.Errorf("installed content = %q, want %q", installed, payload)
			}
			info, err := os.Stat(got)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm()&0o111 == 0 {
				t.Errorf("mode = %v, want an executable file", info.Mode().Perm())
			}

			// A second call must be a no-op: the digest already matches.
			if _, err := m.EnsureInstalled(context.Background(), spec); err != nil {
				t.Fatalf("second EnsureInstalled: %v", err)
			}
			if dl.calls != 1 {
				t.Errorf("downloader called %d times, want 1", dl.calls)
			}

			// No temporary artifacts may survive a successful install.
			entries, err := os.ReadDir(filepath.Dir(got))
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 {
				names := make([]string, 0, len(entries))
				for _, e := range entries {
					names = append(names, e.Name())
				}
				t.Errorf("install dir contains %v, want only the binary", names)
			}
		})
	}
}

func TestManagerRejectsChecksumMismatch(t *testing.T) {
	t.Parallel()

	payload := []byte("legitimate scanner")
	wrong := sha256Hex([]byte("what we pinned"))

	t.Run("downloaded asset", func(t *testing.T) {
		t.Parallel()

		spec := testSpec("prowler", "5.14.0")
		spec.Checksums = map[string]string{"linux-amd64": wrong}
		dl := &fakeDownloader{assets: map[string][]byte{}}
		m := testManager(t, dl)
		url, err := m.AssetURL(spec)
		if err != nil {
			t.Fatal(err)
		}
		dl.assets[url] = payload

		_, err = m.EnsureInstalled(context.Background(), spec)
		var mismatch *ChecksumMismatchError
		if !errors.As(err, &mismatch) {
			t.Fatalf("error = %v (%T), want *ChecksumMismatchError", err, err)
		}
		if mismatch.Want != wrong || mismatch.Got != sha256Hex(payload) {
			t.Errorf("mismatch = %+v, want want=%s got=%s", mismatch, wrong, sha256Hex(payload))
		}
		if mismatch.Origin != url {
			t.Errorf("Origin = %q, want the asset URL %q", mismatch.Origin, url)
		}
		// A rejected download must leave nothing runnable behind.
		binPath, err := m.BinaryPath(spec)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(binPath); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("stat %s = %v, want the binary to be absent", binPath, err)
		}
		entries, err := os.ReadDir(filepath.Dir(binPath))
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Errorf("install dir is not empty after rejection: %d entries", len(entries))
		}
	})

	t.Run("already present binary", func(t *testing.T) {
		t.Parallel()

		spec := testSpec("prowler", "5.14.0")
		spec.Checksums = map[string]string{"linux-amd64": wrong}
		dl := &fakeDownloader{}
		m := testManager(t, dl)
		binPath, err := m.BinaryPath(spec)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(binPath, payload, 0o755); err != nil {
			t.Fatal(err)
		}

		_, err = m.EnsureInstalled(context.Background(), spec)
		var mismatch *ChecksumMismatchError
		if !errors.As(err, &mismatch) {
			t.Fatalf("error = %v (%T), want *ChecksumMismatchError", err, err)
		}
		if mismatch.Origin != binPath {
			t.Errorf("Origin = %q, want %q", mismatch.Origin, binPath)
		}
		if dl.calls != 0 {
			t.Errorf("downloader called %d times, want 0: a tampered binary must not be silently replaced", dl.calls)
		}
		// The file the user placed there is left untouched, not deleted.
		if got, err := os.ReadFile(binPath); err != nil || !bytes.Equal(got, payload) {
			t.Errorf("rejected binary was modified: %q, %v", got, err)
		}
	})
}

func TestManagerOfflineInstallInstructions(t *testing.T) {
	t.Parallel()

	payload := []byte("scanner")
	spec := testSpec("trivy", "0.55.0")
	spec.Checksums = map[string]string{"linux-amd64": sha256Hex(payload)}

	tests := []struct {
		name      string
		dl        Downloader
		wantCause error
	}{
		{name: "no downloader configured", dl: nil, wantCause: ErrNoDownloader},
		{name: "download fails", dl: &fakeDownloader{err: errors.New("dial tcp: no route to host")}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			m := testManager(t, tc.dl)
			if tc.dl == nil {
				m.Downloader = nil
			}
			binPath, err := m.BinaryPath(spec)
			if err != nil {
				t.Fatal(err)
			}
			url, err := m.AssetURL(spec)
			if err != nil {
				t.Fatal(err)
			}

			_, err = m.EnsureInstalled(context.Background(), spec)
			var unavailable *InstallUnavailableError
			if !errors.As(err, &unavailable) {
				t.Fatalf("error = %v (%T), want *InstallUnavailableError", err, err)
			}
			if tc.wantCause != nil && !errors.Is(err, tc.wantCause) {
				t.Errorf("error does not wrap %v", tc.wantCause)
			}
			msg := err.Error()
			for _, want := range []string{binPath, spec.Checksums["linux-amd64"], url, "offline install"} {
				if !strings.Contains(msg, want) {
					t.Errorf("message %q is missing %q", msg, want)
				}
			}
		})
	}
}

func TestManagerRequiresPinnedChecksum(t *testing.T) {
	t.Parallel()

	spec := testSpec("trivy", "0.55.0")
	spec.Checksums = map[string]string{"darwin-arm64": sha256Hex([]byte("other platform"))}
	dl := &fakeDownloader{assets: map[string][]byte{}}
	m := testManager(t, dl)

	_, err := m.EnsureInstalled(context.Background(), spec)
	if !errors.Is(err, ErrNoChecksum) {
		t.Fatalf("error = %v, want ErrNoChecksum", err)
	}
	if dl.calls != 0 {
		t.Errorf("downloader called %d times, want 0: an unpinned tool is never fetched", dl.calls)
	}
}

func TestManagerMissingArchiveMember(t *testing.T) {
	t.Parallel()

	payload := []byte("scanner")
	spec := testSpec("trivy", "0.55.0")
	spec.URLTemplate = testURLTemplate + ".tar.gz"
	spec.ArchiveBinaryPath = "dist/trivy"
	spec.Checksums = map[string]string{"linux-amd64": sha256Hex(payload)}

	dl := &fakeDownloader{assets: map[string][]byte{}}
	m := testManager(t, dl)
	url, err := m.AssetURL(spec)
	if err != nil {
		t.Fatal(err)
	}
	dl.assets[url] = tarGz(t, "somewhere/else/trivy", payload)

	_, err = m.EnsureInstalled(context.Background(), spec)
	var unavailable *InstallUnavailableError
	if !errors.As(err, &unavailable) {
		t.Fatalf("error = %v (%T), want *InstallUnavailableError", err, err)
	}
	if !strings.Contains(err.Error(), `"dist/trivy" not found`) {
		t.Errorf("message %q does not name the missing member", err)
	}
}

func TestManagerPathsAndURLExpansion(t *testing.T) {
	t.Parallel()

	spec := ToolSpec{
		Name:        "trivy",
		Version:     "0.55.0",
		URLTemplate: "https://example.invalid/v{version}/trivy_{version}_{os}-{arch}.tar.gz",
	}

	tests := []struct {
		goos, goarch string
		wantPlatform string
		wantBinary   string
		wantURL      string
	}{
		{
			goos: "linux", goarch: "amd64",
			wantPlatform: "linux-amd64",
			wantBinary:   filepath.Join("trivy", "0.55.0", "trivy"),
			wantURL:      "https://example.invalid/v0.55.0/trivy_0.55.0_linux-amd64.tar.gz",
		},
		{
			goos: "windows", goarch: "arm64",
			wantPlatform: "windows-arm64",
			wantBinary:   filepath.Join("trivy", "0.55.0", "trivy.exe"),
			wantURL:      "https://example.invalid/v0.55.0/trivy_0.55.0_windows-arm64.tar.gz",
		},
	}

	for _, tc := range tests {
		t.Run(tc.wantPlatform, func(t *testing.T) {
			t.Parallel()

			m := &Manager{Root: "/root", OS: tc.goos, Arch: tc.goarch}
			if got := m.Platform(); got != tc.wantPlatform {
				t.Errorf("Platform() = %q, want %q", got, tc.wantPlatform)
			}
			bin, err := m.BinaryPath(spec)
			if err != nil {
				t.Fatal(err)
			}
			if want := filepath.Join("/root", tc.wantBinary); bin != want {
				t.Errorf("BinaryPath() = %q, want %q", bin, want)
			}
			url, err := m.AssetURL(spec)
			if err != nil {
				t.Fatal(err)
			}
			if url != tc.wantURL {
				t.Errorf("AssetURL() = %q, want %q", url, tc.wantURL)
			}
		})
	}
}

// installStub places a verified fake executable in the install tree so adapter
// tests can call Run without any download.
func installStub(t *testing.T, name, version string) (*Manager, ToolSpec) {
	t.Helper()

	content := []byte("#!/bin/sh\nexit 0\n")
	spec := testSpec(name, version)
	spec.Checksums = map[string]string{"linux-amd64": sha256Hex(content)}

	m := testManager(t, nil)
	bin, err := m.BinaryPath(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, content, 0o755); err != nil {
		t.Fatal(err)
	}
	return m, spec
}
