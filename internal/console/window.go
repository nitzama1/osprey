package console

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// ErrNoAppWindow reports that no browser capable of an application window was
// found. It is a fallback signal, not a failure: the caller drops to a normal
// browser tab.
var ErrNoAppWindow = errors.New("console: no chromium-family browser for an app window")

// Window shows a URL and blocks until the user is finished with it. Which
// implementation a build uses is the only difference between the desktop app
// and the CLI: the server, the API and the UI are identical.
type Window func(ctx context.Context, url string) error

// AppWindow opens url in a Chromium-family browser's application mode: a window
// with no tab strip, address bar or bookmarks, and its own entry in the dock or
// taskbar. It blocks until that window is closed.
//
// A dedicated profile directory is used, for two reasons. It keeps osprey out
// of the user's browsing profile — the console reads their cloud inventory and
// has no business sharing cookies with it — and it guarantees the launched
// process is the window rather than a message to an already-running browser
// that exits immediately, which is what makes waiting for the close meaningful.
func AppWindow(ctx context.Context, url string) error {
	bin, err := chromiumPath()
	if err != nil {
		return err
	}
	profile, err := windowProfileDir()
	if err != nil {
		return err
	}

	cmd := exec.CommandContext(ctx, bin,
		"--app="+url,
		"--user-data-dir="+profile,
		"--window-size=1360,900",
		// First-run prompts and default-browser nags belong to a browser the
		// user chose to open, not to an application window they double-clicked.
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-sync",
	)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard

	if err := cmd.Start(); err != nil {
		// A context that is already done is the session ending, not a browser
		// that failed to launch.
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("console: start app window: %w", err)
	}
	if err := cmd.Wait(); err != nil {
		// A window closed by the user, or killed with the context, is a normal
		// end of session rather than an error to report.
		if ctx.Err() != nil {
			return nil
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil
		}
		return fmt.Errorf("console: app window: %w", err)
	}
	return nil
}

// BrowserTab opens url in whatever the desktop considers the default browser
// and then waits for ctx, because a tab's lifetime is not observable: the
// handler process exits immediately and tells us nothing about the tab.
func BrowserTab(ctx context.Context, url string) error {
	OpenBrowser(url)
	<-ctx.Done()
	return nil
}

// OpenBrowser asks the desktop to open url and returns immediately. Failure is
// deliberately silent: the URL is already on stdout, and a machine without a
// browser — a container, a remote shell, a minimal desktop — must still get a
// running server.
func OpenBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "linux":
		cmd = exec.Command("xdg-open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		return
	}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return
	}
	// Reaped in the background so a launcher that lingers cannot become a
	// zombie for the lifetime of the server.
	go func() { _ = cmd.Wait() }()
}

// chromiumCandidates lists, in preference order, the browsers that support
// --app. They are absolute paths on macOS and Windows, where browsers are not
// on PATH, and command names on Linux, where they are.
func chromiumCandidates() []string {
	switch runtime.GOOS {
	case "darwin":
		return []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
			"/Applications/Vivaldi.app/Contents/MacOS/Vivaldi",
		}
	case "windows":
		var paths []string
		for _, root := range []string{
			os.Getenv("ProgramFiles"),
			os.Getenv("ProgramFiles(x86)"),
			os.Getenv("LocalAppData"),
		} {
			if root == "" {
				continue
			}
			paths = append(paths,
				filepath.Join(root, `Google\Chrome\Application\chrome.exe`),
				filepath.Join(root, `Microsoft\Edge\Application\msedge.exe`),
				filepath.Join(root, `BraveSoftware\Brave-Browser\Application\brave.exe`),
				filepath.Join(root, `Chromium\Application\chrome.exe`),
			)
		}
		return paths
	default:
		return []string{
			"google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
			"microsoft-edge", "brave-browser", "vivaldi-stable",
		}
	}
}

// chromiumPath returns the first candidate that exists on this machine.
func chromiumPath() (string, error) {
	for _, candidate := range chromiumCandidates() {
		if filepath.IsAbs(candidate) {
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				return candidate, nil
			}
			continue
		}
		if path, err := exec.LookPath(candidate); err == nil {
			return path, nil
		}
	}
	return "", ErrNoAppWindow
}

// windowProfileDir is the browser profile the app window runs in. It lives in
// the user's cache directory because it is disposable: deleting it costs a
// window position, nothing more.
func windowProfileDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("console: locate cache directory: %w", err)
	}
	dir := filepath.Join(base, "osprey", "window")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("console: create %s: %w", dir, err)
	}
	return dir, nil
}
