//go:build !windows

package main

// reportFatal is a no-op outside Windows: every other packaged form of this app
// is launched from a context where stderr is captured — the macOS bundle logs
// to the unified log, a Linux .desktop entry to the journal — so a second
// channel would only duplicate it.
func reportFatal(error) {}
