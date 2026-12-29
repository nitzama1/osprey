package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/nitzama1/osprey/internal/buildinfo"
	"github.com/nitzama1/osprey/internal/console"
	"github.com/nitzama1/osprey/internal/settings"
	"github.com/nitzama1/osprey/internal/store"
)

const serveLong = `Serve the local web UI.

The server binds 127.0.0.1 and nothing else, so it is reachable from this
machine only — there is no account, no token and no remote surface, because
there is nothing remote to defend. The interface itself is compiled into this
binary: it loads no script, font or image from the internet, and the
Content-Security-Policy it sends forbids any external origin.

Findings come from the same local database the CLI uses. Starting a scan from
the UI runs the identical pipeline as 'osprey scan aws'.

This opens a browser tab and keeps serving until Ctrl-C. For a window that
behaves like a desktop application instead, use 'osprey app'.`

const appLong = `Open the local console in an application window.

Same server, same UI, same database as 'osprey serve' — the difference is the
window. osprey uses a Chromium-family browser's application mode: a window with
no tab strip or address bar, its own dock or taskbar entry, and a private
profile that shares nothing with your browsing. The server stops when you close
the window.

The packaged desktop app (Osprey.app, or osprey-desktop built with -tags
desktop) uses the operating system's native webview instead, with no browser
involved. Where neither is available this falls back to a browser tab.

A console already running on this machine is reused rather than duplicated: a
second launch opens another window against the first one's server.`

func newServeCommand(g *globalFlags) *cobra.Command {
	var (
		port   int
		noOpen bool
	)

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Serve the local web UI on 127.0.0.1",
		Long:  serveLong,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := g.openStore()
			if err != nil {
				return err
			}
			defer st.Close()

			port = configuredPort(cmd, st, port)
			session, err := console.Start(console.Options{
				Store:   st,
				Version: buildinfo.Version,
				Port:    port,
			})
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if session.Port != port {
				fmt.Fprintf(out, "port %d was busy; using %d\n", port, session.Port)
			}
			fmt.Fprintf(out, "osprey %s serving %s\n", buildinfo.Version, session.URL)
			fmt.Fprintln(out, "press Ctrl-C to stop")

			if !noOpen {
				console.OpenBrowser(session.URL)
			}
			return session.Run(cmd.Context())
		},
	}

	flags := cmd.Flags()
	flags.IntVar(&port, "port", console.DefaultPort, "port to listen on; the next ten are tried if it is busy")
	flags.BoolVar(&noOpen, "no-open", false, "do not open a browser window")

	return cmd
}

func newAppCommand(g *globalFlags) *cobra.Command {
	var port int

	cmd := &cobra.Command{
		Use:   "app",
		Short: "Open the local console in an application window",
		Long:  appLong,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := g.openStore()
			if err != nil {
				return err
			}
			defer st.Close()

			port = configuredPort(cmd, st, port)
			out := cmd.ErrOrStderr()
			app := console.App{
				Options: console.Options{
					Store:   st,
					Version: buildinfo.Version,
					Port:    port,
				},
				Log: func(format string, args ...any) { fmt.Fprintf(out, format+"\n", args...) },
			}
			return app.Run(cmd.Context())
		},
	}

	cmd.Flags().IntVar(&port, "port", console.DefaultPort,
		"port to serve on; the next ten are tried if it is busy")

	return cmd
}

// configuredPort resolves the port for a console the user did not pin with
// --port. The store is already open here, so the setting is read from it
// directly rather than opening the database a second time.
func configuredPort(cmd *cobra.Command, st *store.Store, flagPort int) int {
	if cmd.Flags().Changed("port") {
		return flagPort
	}
	stored, err := settings.Load(cmd.Context(), st)
	if err != nil || stored.Console.Port == 0 {
		return flagPort
	}
	return stored.Console.Port
}
