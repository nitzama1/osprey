package console

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// App is one desktop session: a local server, and a window showing it.
//
// The window is injected rather than chosen here, which is what lets one
// implementation serve three front ends. The packaged desktop binary passes the
// operating system's native webview; the CLI passes an application-mode browser
// window; a headless caller passes nothing and gets a browser tab. None of them
// changes the server, the API or the UI.
type App struct {
	Options

	// Window shows the console and returns when the user closes it. Nil falls
	// back to an application-mode browser window, then to a browser tab.
	Window Window
	// Log receives the one or two lines a desktop launch is allowed to print.
	Log func(format string, args ...any)
}

func (a App) logf(format string, args ...any) {
	if a.Log != nil {
		a.Log(format, args...)
	}
}

// Run opens the console and blocks until the window closes or ctx is cancelled.
//
// The window is shown on the calling goroutine, never on a spawned one. A
// native webview must be created on the thread the process started on — AppKit
// traps if it is not — so the server is what gets moved to the background here,
// and the caller is expected to have locked its thread.
//
// A console already running on this machine is reused: the second launch opens
// a window against it instead of starting a rival server. Two servers would
// both be right — they share one SQLite file — but only one of them would be
// the one the user's browser bookmark points at, and a scan started in the
// wrong window would appear to vanish.
func (a App) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	if url, ok := Existing(ctx, a.Options.port()); ok {
		a.logf("console already running at %s; opening a window", url)
		return a.show(ctx, url)
	}

	session, err := Start(a.Options)
	if err != nil {
		return err
	}
	a.logf("osprey console at %s", session.URL)

	var (
		wg       sync.WaitGroup
		serveErr error
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		serveErr = session.Serve()
		// However the server ended, the window must not outlive it: a window
		// pointing at a dead server is a blank page with no explanation.
		cancel()
	}()

	// The window owns the session's lifetime: closing it is how a desktop app
	// is quit, and leaving the server running afterwards would leave a process
	// holding the database with no way to reach it.
	showErr := a.show(ctx, session.URL)
	shutdownErr := session.Shutdown(ctx)
	wg.Wait()

	return errors.Join(serveErr, showErr, shutdownErr)
}

// show opens the configured window, degrading rather than failing: a missing
// native webview or a machine with no Chromium-family browser still gets the
// console, in whatever the desktop's default browser is.
func (a App) show(ctx context.Context, url string) error {
	if a.Window != nil {
		err := a.Window(ctx, url)
		if err == nil || !errors.Is(err, ErrNoAppWindow) {
			return err
		}
		a.logf("no native window available: %v", err)
	}

	switch err := AppWindow(ctx, url); {
	case err == nil:
		return nil
	case !errors.Is(err, ErrNoAppWindow):
		return err
	}

	a.logf("no browser supports an application window; opening a tab instead")
	a.logf("close this process with Ctrl-C when you are done")
	if err := BrowserTab(ctx, url); err != nil {
		return fmt.Errorf("console: open browser: %w", err)
	}
	return nil
}
