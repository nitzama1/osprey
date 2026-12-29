package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/nitzama1/osprey/internal/buildinfo"
	"github.com/nitzama1/osprey/internal/entitle"
)

const licenseLong = `Show what this install is entitled to run.

osprey is free for now: every install runs every capability, with no trial and
no license key, and this reports "free". A token installed anyway is still
verified and reported, so one can be checked before it is needed.

Verification is offline by design: the signing public key is compiled into the
binary and the token is checked locally. osprey never contacts a licence server,
because a binary that phones home to count seats would falsify the privacy
contract this product is built on.`

func newLicenseCommand(g *globalFlags) *cobra.Command {
	var token string

	// `osprey license` answers the question directly rather than printing a
	// usage dump, because "am I still entitled to scan?" is the only question
	// anyone asks this command. `show` stays as the explicit spelling.
	run := func(cmd *cobra.Command, _ []string) error {
		return showEntitlement(cmd, g, token)
	}

	cmd := &cobra.Command{
		Use:   "license",
		Short: "Show your licence status",
		Long:  licenseLong,
		Args:  cobra.NoArgs,
		RunE:  run,
	}
	cmd.PersistentFlags().StringVar(&token, "token", "",
		"inspect this token instead of the installed one")
	cmd.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "Show your licence status",
		Long:  licenseLong,
		Args:  cobra.NoArgs,
		RunE:  run,
	})
	return cmd
}

// showEntitlement reports the entitlement without ever starting the trial:
// asking what you are entitled to must not spend the thing you are asking
// about. Only a gated command starts the clock.
func showEntitlement(cmd *cobra.Command, g *globalFlags, token string) error {
	st, err := g.openStore()
	if err != nil {
		return err
	}
	defer st.Close()

	ctx := cmd.Context()
	opts := entitleOptions(ctx, st)
	if token != "" {
		// --token inspects a token that is not installed, so it replaces
		// whatever the environment and the database hold.
		opts.Token = token
		opts.Source = "flag"
	}

	status, err := entitle.Resolve(ctx, st, opts)
	if err != nil {
		return err
	}
	printEntitlement(cmd.OutOrStdout(), status)
	return nil
}

// embeddedPublicKey decodes the release signing key. A development build has no
// key compiled in and says so, rather than silently accepting every token.
func embeddedPublicKey() (ed25519.PublicKey, error) {
	if buildinfo.LicensePublicKey == "" {
		return nil, errors.New("this is an unsigned development build: no license public key is compiled in")
	}
	raw, err := base64.StdEncoding.DecodeString(buildinfo.LicensePublicKey)
	if err != nil {
		return nil, fmt.Errorf("decode embedded license public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("embedded license public key is %d bytes, want %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}
