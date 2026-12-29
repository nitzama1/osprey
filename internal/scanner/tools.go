package scanner

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

// ErrNoDownloader is the cause reported when an install is needed but osprey
// has no way to fetch the asset — the offline case from
// docs/02-architecture.md §2.
var ErrNoDownloader = errors.New("no downloader configured")

// ErrNoChecksum is returned when a ToolSpec has no pinned digest for the
// current platform. Installing an unverified scanner binary is never an option,
// so this is fatal rather than a fallback to trust-on-first-use.
var ErrNoChecksum = errors.New("no pinned sha256 for platform")

// ChecksumMismatchError reports a binary whose content does not match the pin.
// It is always fatal: a wrong digest at a version-pinned path means a corrupted
// download or a tampered file, and osprey refuses to execute either.
type ChecksumMismatchError struct {
	Tool     string
	Version  string
	Platform string
	// Origin is where the rejected bytes came from: a local path or a URL.
	Origin string
	Want   string
	Got    string
}

func (e *ChecksumMismatchError) Error() string {
	return fmt.Sprintf(
		"scanner: %s %s (%s) sha256 mismatch for %s: want %s, got %s",
		e.Tool, e.Version, e.Platform, e.Origin, e.Want, e.Got,
	)
}

// InstallUnavailableError is the hard error demanded by
// docs/02-architecture.md §2 when a tool cannot be downloaded. Its message
// carries everything a user needs to complete the install by hand on an
// air-gapped machine.
type InstallUnavailableError struct {
	Tool     string
	Version  string
	Platform string
	URL      string
	// Path is where osprey expects to find the executable.
	Path   string
	SHA256 string
	Err    error
}

func (e *InstallUnavailableError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "scanner: cannot install %s %s for %s", e.Tool, e.Version, e.Platform)
	if e.Err != nil {
		fmt.Fprintf(&b, ": %v", e.Err)
	}
	b.WriteString("\noffline install: ")
	if e.URL != "" {
		fmt.Fprintf(&b, "download %s on a connected machine, then ", e.URL)
	}
	fmt.Fprintf(&b, "place the %s executable at %s (mode 0755); its sha256 must be %s",
		e.Tool, e.Path, e.SHA256)
	return b.String()
}

func (e *InstallUnavailableError) Unwrap() error { return e.Err }

// Downloader fetches a release asset. It is an interface so every test runs
// offline: nothing in this package ever reaches the network by default.
type Downloader interface {
	Get(ctx context.Context, url string) (io.ReadCloser, error)
}

// HTTPDownloader fetches assets over HTTPS from upstream release hosting. It is
// the only outbound path in this package and is wired in explicitly by the CLI,
// never by default construction.
type HTTPDownloader struct {
	// Client is optional; nil uses http.DefaultClient.
	Client *http.Client
}

var _ Downloader = HTTPDownloader{}

func (d HTTPDownloader) Get(ctx context.Context, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	client := d.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("http %s for %s", resp.Status, url)
	}
	return resp.Body, nil
}

// Manager owns the pinned-tool install tree at ~/.osprey/tools. The zero value
// is usable and offline: it will report exactly what to install by hand.
type Manager struct {
	// Root is the install root. Empty resolves to ~/.osprey/tools.
	Root string
	// Downloader fetches missing assets. Nil means offline.
	Downloader Downloader
	// OS and Arch select the checksum key and expand the URL template. Empty
	// means runtime.GOOS / runtime.GOARCH; tests set them to pin the platform.
	OS   string
	Arch string
}

// DefaultToolsRoot is ~/.osprey/tools, per docs/02-architecture.md §2.
func DefaultToolsRoot() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("scanner: locate home directory: %w", err)
	}
	return filepath.Join(home, ".osprey", "tools"), nil
}

func (m *Manager) goos() string {
	if m.OS != "" {
		return m.OS
	}
	return runtime.GOOS
}

func (m *Manager) goarch() string {
	if m.Arch != "" {
		return m.Arch
	}
	return runtime.GOARCH
}

// Platform is the ToolSpec.Checksums key for this manager's target.
func (m *Manager) Platform() string { return m.goos() + "-" + m.goarch() }

func (m *Manager) rootDir() (string, error) {
	if m.Root != "" {
		return m.Root, nil
	}
	return DefaultToolsRoot()
}

// Dir is the versioned install directory for spec.
func (m *Manager) Dir(spec ToolSpec) (string, error) {
	if spec.Name == "" || spec.Version == "" {
		return "", fmt.Errorf("scanner: tool spec needs a name and a version, got %q %q", spec.Name, spec.Version)
	}
	root, err := m.rootDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, spec.Name, spec.Version), nil
}

// BinaryPath is where the pinned executable for spec lives once installed.
func (m *Manager) BinaryPath(spec ToolSpec) (string, error) {
	dir, err := m.Dir(spec)
	if err != nil {
		return "", err
	}
	name := spec.Name
	if m.goos() == "windows" {
		name += ".exe"
	}
	return filepath.Join(dir, name), nil
}

// expand substitutes the tokens a spec's URL template and archive member may
// carry. {exe} exists so one spec covers Windows, whose release archives name
// the member trivy.exe while every other platform names it trivy.
func (m *Manager) expand(spec ToolSpec, s string) string {
	exe := ""
	if m.goos() == "windows" {
		exe = ".exe"
	}
	return strings.NewReplacer(
		"{version}", spec.Version,
		"{os}", m.goos(),
		"{arch}", m.goarch(),
		"{exe}", exe,
	).Replace(s)
}

// archiveMember is the executable's path inside the release archive, or empty
// when the asset is the executable itself.
func (m *Manager) archiveMember(spec ToolSpec) string {
	return m.expand(spec, spec.ArchiveBinaryPath)
}

// AssetURL expands spec.URLTemplate for this manager's platform.
func (m *Manager) AssetURL(spec ToolSpec) (string, error) {
	if spec.URLTemplate == "" {
		return "", fmt.Errorf("scanner: %s %s has no URLTemplate", spec.Name, spec.Version)
	}
	url := spec.URLTemplate
	if strings.Contains(url, "{asset}") {
		asset := spec.Assets[m.Platform()]
		if asset == "" {
			return "", fmt.Errorf("scanner: %s %s has no release asset for %s",
				spec.Name, spec.Version, m.Platform())
		}
		url = strings.ReplaceAll(url, "{asset}", asset)
	}
	return m.expand(spec, url), nil
}

// Provision installs the pinned release asset, making *Manager directly usable
// as a Provisioner for release-sourced tools.
func (m *Manager) Provision(ctx context.Context, spec ToolSpec) (string, error) {
	return m.EnsureInstalled(ctx, spec)
}

// EnsureInstalled returns the path of the pinned executable, installing it if
// needed. It is idempotent: an already-present binary whose digest matches the
// pin is left untouched and no network call is attempted.
func (m *Manager) EnsureInstalled(ctx context.Context, spec ToolSpec) (string, error) {
	platform := m.Platform()
	want := strings.ToLower(strings.TrimSpace(spec.Checksums[platform]))
	if want == "" {
		return "", fmt.Errorf("scanner: %s %s: %w %q", spec.Name, spec.Version, ErrNoChecksum, platform)
	}

	binPath, err := m.BinaryPath(spec)
	if err != nil {
		return "", err
	}

	switch got, err := fileSHA256(binPath); {
	case err == nil && got == want:
		return binPath, nil
	case err == nil:
		// Present but wrong. Never silently overwrite: the user placed this
		// file or a previous download was corrupted, and both deserve a name.
		return "", &ChecksumMismatchError{
			Tool: spec.Name, Version: spec.Version, Platform: platform,
			Origin: binPath, Want: want, Got: got,
		}
	case !errors.Is(err, fs.ErrNotExist):
		return "", err
	}

	url, urlErr := m.AssetURL(spec)
	offline := func(cause error) error {
		return &InstallUnavailableError{
			Tool: spec.Name, Version: spec.Version, Platform: platform,
			URL: url, Path: binPath, SHA256: want, Err: cause,
		}
	}
	if m.Downloader == nil {
		return "", offline(ErrNoDownloader)
	}
	if urlErr != nil {
		return "", offline(urlErr)
	}

	dir := filepath.Dir(binPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("scanner: create %s: %w", dir, err)
	}

	got, tmpPath, err := m.fetch(ctx, spec, url, dir)
	if err != nil {
		return "", offline(err)
	}
	defer os.Remove(tmpPath) // no-op once the rename below succeeds

	if got != want {
		return "", &ChecksumMismatchError{
			Tool: spec.Name, Version: spec.Version, Platform: platform,
			Origin: url, Want: want, Got: got,
		}
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return "", fmt.Errorf("scanner: chmod %s: %w", tmpPath, err)
	}
	// Rename inside the same directory: either the fully verified binary is
	// visible at binPath or nothing is. No half-installed tool can be executed.
	if err := os.Rename(tmpPath, binPath); err != nil {
		return "", fmt.Errorf("scanner: install %s: %w", binPath, err)
	}
	return binPath, nil
}

// fetch downloads the asset into dir and returns the hex sha256 of the
// resulting candidate executable plus its temporary path. The digest is always
// taken over the executable osprey will actually run, including when it had to
// be extracted from an archive.
func (m *Manager) fetch(ctx context.Context, spec ToolSpec, url, dir string) (sum, tmpPath string, err error) {
	member := m.archiveMember(spec)
	body, err := m.Downloader.Get(ctx, url)
	if err != nil {
		return "", "", fmt.Errorf("download %s: %w", url, err)
	}
	defer body.Close()

	asset, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return "", "", fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	assetPath := asset.Name()
	keepAsset := false
	defer func() {
		asset.Close()
		if !keepAsset {
			os.Remove(assetPath)
		}
	}()

	h := sha256.New()
	// The asset is the executable itself, so hash it as it streams to disk and
	// avoid a second full read.
	var dst io.Writer = asset
	if member == "" {
		dst = io.MultiWriter(asset, h)
	}
	if _, err := io.Copy(dst, body); err != nil {
		return "", "", fmt.Errorf("download %s: %w", url, err)
	}
	if err := asset.Close(); err != nil {
		return "", "", fmt.Errorf("write %s: %w", assetPath, err)
	}

	if member == "" {
		keepAsset = true
		return hex.EncodeToString(h.Sum(nil)), assetPath, nil
	}

	bin, err := os.CreateTemp(dir, ".extract-*")
	if err != nil {
		return "", "", fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	binPath := bin.Name()
	keepBin := false
	defer func() {
		bin.Close()
		if !keepBin {
			os.Remove(binPath)
		}
	}()

	if err := extractMember(assetPath, url, member, io.MultiWriter(bin, h)); err != nil {
		return "", "", err
	}
	if err := bin.Close(); err != nil {
		return "", "", fmt.Errorf("write %s: %w", binPath, err)
	}
	keepBin = true
	return hex.EncodeToString(h.Sum(nil)), binPath, nil
}

// extractMember copies one named entry out of a release archive. The archive
// format is taken from the asset URL, since that is what upstream publishes.
func extractMember(assetPath, url, member string, dst io.Writer) error {
	switch {
	case hasArchiveSuffix(url, ".tar.gz", ".tgz"):
		return extractTarGz(assetPath, member, dst)
	case hasArchiveSuffix(url, ".tar"):
		return extractTar(assetPath, member, dst, false)
	case hasArchiveSuffix(url, ".zip"):
		return extractZip(assetPath, member, dst)
	default:
		return fmt.Errorf("unsupported archive format for %s (ArchiveBinaryPath %q is set)", url, member)
	}
}

func hasArchiveSuffix(url string, suffixes ...string) bool {
	// Release URLs may carry a query or fragment (signed links, mirrors).
	if i := strings.IndexAny(url, "?#"); i >= 0 {
		url = url[:i]
	}
	url = strings.ToLower(url)
	for _, s := range suffixes {
		if strings.HasSuffix(url, s) {
			return true
		}
	}
	return false
}

func extractTarGz(assetPath, member string, dst io.Writer) error {
	return extractTar(assetPath, member, dst, true)
}

func extractTar(assetPath, member string, dst io.Writer, compressed bool) error {
	f, err := os.Open(assetPath)
	if err != nil {
		return err
	}
	defer f.Close()

	var src io.Reader = f
	if compressed {
		zr, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("read gzip archive: %w", err)
		}
		defer zr.Close()
		src = zr
	}

	want := path.Clean(member)
	tr := tar.NewReader(src)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("archive member %q not found", member)
		}
		if err != nil {
			return fmt.Errorf("read tar archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || path.Clean(hdr.Name) != want {
			continue
		}
		if _, err := io.Copy(dst, tr); err != nil {
			return fmt.Errorf("extract %q: %w", member, err)
		}
		return nil
	}
}

func extractZip(assetPath, member string, dst io.Writer) error {
	zr, err := zip.OpenReader(assetPath)
	if err != nil {
		return fmt.Errorf("read zip archive: %w", err)
	}
	defer zr.Close()

	want := path.Clean(member)
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || path.Clean(f.Name) != want {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("extract %q: %w", member, err)
		}
		defer rc.Close()
		if _, err := io.Copy(dst, rc); err != nil {
			return fmt.Errorf("extract %q: %w", member, err)
		}
		return nil
	}
	return fmt.Errorf("archive member %q not found", member)
}

// fileSHA256 returns the lowercase hex digest of the file at path.
func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	buf := make([]byte, 32<<10)
	if _, err := io.CopyBuffer(h, f, buf); err != nil {
		return "", fmt.Errorf("scanner: read %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
