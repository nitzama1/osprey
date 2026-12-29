// Command osprey-desktop is the packaged desktop application: the same local
// console the CLI serves, in a native window.
//
// It is a separate binary from `osprey` on purpose. The native webview needs
// cgo, and `osprey` is a static CGO-free binary — that property is what lets
// the CLI cross-compile freely and the worker ship in a distroless image. This
// binary carries the platform-specific half so that one does not have to.
//
// Build it with the native window:
//
//	go build -tags desktop ./cmd/osprey-desktop
//
// Built without the tag it still works: the window falls back to an
// application-mode browser window, and then to a browser tab. That fallback is
// not a degraded mode to apologize for — it is the same UI, served by the same
// process, and it is what makes a machine with no WebView2 runtime or no
// WebKitGTK still able to run the app.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/nitzama1/osprey/internal/buildinfo"
	"github.com/nitzama1/osprey/internal/console"
	"github.com/nitzama1/osprey/internal/store"
)

func main() {
	// The native webview must own the first thread on macOS: AppKit refuses to
	// build a window on any other. Locking here rather than inside the window
	// implementation keeps that requirement true no matter which build tag is
	// in effect.
	runtime.LockOSThread()

	var (
		dbPath  = flag.String("db", defaultDBPath(), "path to the local osprey database")
		port    = flag.Int("port", console.DefaultPort, "port to serve the console on")
		version = flag.Bool("version", false, "print the version and exit")
	)
	flag.Parse()

	if *version {
		fmt.Printf("osprey-desktop %s\n", buildinfo.Version)
		return
	}

	if err := run(*dbPath, *port); err != nil {
		fmt.Fprintf(os.Stderr, "osprey-desktop: %v\n", err)
		// A packaged app has no terminal to print to, so a failure that only
		// reached stderr would look like nothing happening at all.
		reportFatal(err)
		os.Exit(1)
	}
}

func run(dbPath string, port int) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("open database %s: %w", dbPath, err)
	}
	defer st.Close()

	app := console.App{
		Options: console.Options{Store: st, Version: buildinfo.Version, Port: port},
		Window:  nativeWindow,
		Log:     func(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) },
	}
	return app.Run(ctx)
}

// defaultDBPath mirrors the CLI's, so the desktop app and `osprey scan` are
// looking at the same history.
func defaultDBPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".osprey", "osprey.db")
	}
	return filepath.Join(home, ".osprey", "osprey.db")
}
