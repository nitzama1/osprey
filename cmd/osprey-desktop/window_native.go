//go:build desktop

package main

import (
	"context"

	webview "github.com/webview/webview_go"

	"github.com/nitzama1/osprey/internal/console"
)

// Window geometry. The console's densest view is the attack-path list, which
// needs about 1200 logical pixels before its columns start wrapping.
const (
	windowWidth     = 1360
	windowHeight    = 900
	windowMinWidth  = 960
	windowMinHeight = 640
)

// nativeWindow shows the console in the operating system's own webview:
// WKWebView on macOS, WebView2 on Windows, WebKitGTK on Linux. No browser
// engine is bundled — the window uses the one the OS already ships, which is
// why this binary is a few megabytes rather than a hundred.
//
// It blocks until the user closes the window, and closing the window ends the
// session: webview's Run returns when the window is destroyed.
func nativeWindow(ctx context.Context, url string) error {
	w := webview.New(false)
	defer w.Destroy()

	w.SetTitle("Osprey")
	w.SetSize(windowWidth, windowHeight, webview.HintNone)
	w.SetSize(windowMinWidth, windowMinHeight, webview.HintMin)
	w.Navigate(url)

	// A cancelled context — Ctrl-C, or a SIGTERM from the desktop session
	// shutting down — has to reach the UI thread, and Dispatch is the only
	// thread-safe way in. Terminate from any other goroutine would race the
	// event loop.
	stopped := make(chan struct{})
	defer close(stopped)
	go func() {
		select {
		case <-ctx.Done():
			w.Dispatch(w.Terminate)
		case <-stopped:
		}
	}()

	w.Run()
	return nil
}

// Compile-time proof that the native window satisfies the injected type, so a
// signature change in console cannot silently strand this build tag.
var _ console.Window = nativeWindow
