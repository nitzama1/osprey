package web

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"

	"github.com/nitzama1/osprey/internal/buildinfo"
	"github.com/nitzama1/osprey/internal/entitle"
	"github.com/nitzama1/osprey/internal/settings"
)

// freeForNow is entitle.FreeForNow held in a variable for one reason: the tests
// of the dormant paywall switch it off for their own duration. Nothing in the
// program assigns it.
var freeForNow = entitle.FreeForNow

// entitleOptions gathers what internal/entitle needs to judge this install: the
// token a deployment or this machine's database supplies, and the key this
// build is able to check it against. It is one function so that no surface can
// resolve the entitlement from a slightly different set of inputs than another.
//
// A settings row it cannot parse means "no stored token", not "refuse to
// answer", which is the rule installedToken already follows on the command
// line. Propagating the error instead would 500 every gated endpoint and
// /api/license on an install whose licence is in $OSPREY_LICENSE and perfectly
// valid — a half-written row would lock a paying customer out of the console
// while the CLI on the same machine kept working.
func (s *Server) entitleOptions(ctx context.Context) entitle.Options {
	stored, err := settings.Load(ctx, s.store)
	if err != nil {
		stored = settings.Default()
	}
	token, source := licenseTokenFrom(stored)
	return entitle.Options{
		Token:     token,
		Source:    source,
		PublicKey: licensePublicKey(),
		Free:      freeForNow,
	}
}

// licensePublicKey decodes the key injected at release build time. A value that
// is absent or unusable yields nil, which entitle reads as "this build cannot
// verify a token": a development binary must not be able to bless a forged
// licence, and a key mangled by the release pipeline is no more trustworthy
// than no key at all.
func licensePublicKey() ed25519.PublicKey {
	if buildinfo.LicensePublicKey == "" {
		return nil
	}
	key, err := base64.StdEncoding.DecodeString(buildinfo.LicensePublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(key)
}

// entitlement reports what this install is entitled to without touching the
// trial clock. Read-only surfaces use it: the console polls /api/health and
// /api/license, and opening a page is not a use of the product — a console left
// open over a weekend must not be able to spend the trial by itself.
func (s *Server) entitlement(ctx context.Context) (entitle.Status, error) {
	return entitle.Resolve(ctx, s.store, s.entitleOptions(ctx))
}

// requireEntitlement writes 402 and returns false when the install has neither
// a licence nor trial time left.
//
// It uses entitle.Begin rather than Resolve because reaching one of these
// endpoints is a first use of the product, so the trial must start here exactly
// as it does on the command line. Only mutations that spend the product's value
// — a scan, a model call, an engine download — go through this; every GET stays
// open, because data the user already collected is theirs to read.
func (s *Server) requireEntitlement(w http.ResponseWriter, r *http.Request, capability string) bool {
	status, _, err := entitle.Begin(r.Context(), s.store, s.entitleOptions(r.Context()))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return false
	}
	if err := entitle.Require(status, capability); err != nil {
		// 402 is the only status that says "this is about paying", which is
		// what lets the console offer a purchase link instead of an apology.
		writeError(w, http.StatusPaymentRequired, err.Error())
		return false
	}
	return true
}
