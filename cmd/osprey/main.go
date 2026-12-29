// Command osprey is the local-first cloud security scanner. Every subcommand
// runs entirely on this machine; the only network calls are the ones described
// in docs/02-architecture.md §4, and each is triggered explicitly by the user.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := newRootCommand().ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "osprey: "+err.Error())
		os.Exit(1)
	}
}
