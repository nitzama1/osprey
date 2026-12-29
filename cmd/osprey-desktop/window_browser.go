//go:build !desktop

package main

import (
	"context"

	"github.com/nitzama1/osprey/internal/console"
)

// nativeWindow is absent from this build. Reporting ErrNoAppWindow — rather
// than failing — is what makes the untagged binary useful: the caller degrades
// to an application-mode browser window, which looks and behaves like a desktop
// window on every platform, and then to a browser tab.
//
// This is also the build that cross-compiles without a C toolchain, so it is
// what CI produces for platforms it cannot link native UI for.
func nativeWindow(context.Context, string) error {
	return console.ErrNoAppWindow
}

var _ console.Window = nativeWindow
