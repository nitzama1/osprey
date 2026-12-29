// Package license verifies Pro license keys entirely offline.
//
// A key is an Ed25519 signature over a JSON payload; the vendor's public key is
// embedded in the binary, so verification is a local signature check and
// nothing more. There is no phone-home, no seat server, and no activation
// endpoint — deliberately. A license check that called the vendor would falsify
// the privacy contract ("the only network calls are to your cloud provider,
// your chosen LLM endpoint, and GitHub when you ask for a PR"), which the whole
// product is sold on. Enforcement is therefore honor-system: the key proves a
// purchase, it does not police seat counts. Seats is recorded for the customer's
// own audit, not enforced here.
//
// Consequently this package imports no network package, and must not gain one.
// See docs/02-architecture.md §5.
package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Feature names identify capabilities a token grants. They live here so that
// the issuing tool and the enforcing code cannot drift.
//
// With a single paid tier (docs/02-architecture.md §5) every token carries all
// of them, so nothing checks an individual name today. They are kept because
// the token format is frozen: introducing a cheaper tier later must be a
// change to what is issued, not a change to what old tokens mean.
const (
	FeatureWebUI        = "web-ui"
	FeatureLLM          = "llm-analysis"
	FeatureRemediatePR  = "remediation-pr"
	FeatureMultiAccount = "multi-account"
)

// AllFeatures is what a full licence grants, in a stable order. The issuing
// tool uses it as its default so a new feature constant cannot be silently
// omitted from every licence minted after it was added.
func AllFeatures() []string {
	return []string{FeatureWebUI, FeatureLLM, FeatureRemediatePR, FeatureMultiAccount}
}

// Verification failures a caller can act on: a malformed key is a paste error,
// a signature failure is a forged or wrong-audience key, and an expired key is
// a renewal prompt. They are distinct values so the CLI can say which.
var (
	ErrMalformed = errors.New("license: malformed token")
	ErrSignature = errors.New("license: signature does not verify")
	ErrExpired   = errors.New("license: expired")
)

// License is the signed payload. Field names are frozen by the token format:
// renaming one invalidates every key already issued.
type License struct {
	Licensee  string    `json:"licensee"`
	Tier      string    `json:"tier"`
	Seats     int       `json:"seats"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Features  []string  `json:"features,omitempty"`
}

// HasFeature reports whether the license grants a capability. Matching is
// exact: feature names are constants in this package, never user input.
func (l License) HasFeature(name string) bool {
	for _, f := range l.Features {
		if f == name {
			return true
		}
	}
	return false
}

// Expired reports whether the license had lapsed at instant t.
func (l License) Expired(t time.Time) bool { return t.After(l.ExpiresAt) }

// tokens are base64url(payload) "." base64url(signature), unpadded. '.' is
// outside the base64url alphabet, so the separator can never be ambiguous.
const separator = "."

var enc = base64.RawURLEncoding

// Verify checks a token against the vendor public key and returns the license
// it carries. The signature is checked before the payload is parsed, so no
// unauthenticated JSON reaches the decoder.
//
// Every failure returns the zero License, so a caller that ignores the error
// still gets a license that grants nothing. The one exception is ErrExpired:
// the license verified, and the caller needs the licensee and expiry date to
// write a useful renewal message.
func Verify(pub ed25519.PublicKey, token string) (License, error) {
	var zero License
	if len(pub) != ed25519.PublicKeySize {
		return zero, fmt.Errorf("license: public key is %d bytes, want %d", len(pub), ed25519.PublicKeySize)
	}
	payloadPart, sigPart, ok := strings.Cut(token, separator)
	if !ok || strings.Contains(sigPart, separator) {
		return zero, fmt.Errorf("%w: want payload%ssignature", ErrMalformed, separator)
	}
	payload, err := enc.DecodeString(payloadPart)
	if err != nil {
		return zero, fmt.Errorf("%w: payload is not base64url: %w", ErrMalformed, err)
	}
	sig, err := enc.DecodeString(sigPart)
	if err != nil {
		return zero, fmt.Errorf("%w: signature is not base64url: %w", ErrMalformed, err)
	}
	if len(sig) != ed25519.SignatureSize {
		return zero, fmt.Errorf("%w: signature is %d bytes, want %d", ErrMalformed, len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(pub, payload, sig) {
		return zero, ErrSignature
	}
	// Unmarshal into a local: a partial decode must not reach the caller.
	var l License
	if err := json.Unmarshal(payload, &l); err != nil {
		return zero, fmt.Errorf("%w: payload is not a license: %w", ErrMalformed, err)
	}
	// Fail closed on a missing expiry rather than reading it as "never
	// expires": a truncated or hand-built payload must not grant a perpetual
	// license.
	if l.ExpiresAt.IsZero() {
		return zero, fmt.Errorf("%w: no expiry", ErrMalformed)
	}
	if l.Expired(time.Now()) {
		return l, fmt.Errorf("%w on %s", ErrExpired, l.ExpiresAt.UTC().Format(time.DateOnly))
	}
	return l, nil
}

// Issue signs a license. It is the vendor's key-issuing path and the only way
// tests can produce a valid token; the private key never ships in the product.
func Issue(priv ed25519.PrivateKey, l License) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("license: private key is %d bytes, want %d", len(priv), ed25519.PrivateKeySize)
	}
	// Refuse to mint a key that Verify would reject, so a bad expiry surfaces
	// at issuing time instead of in a customer's terminal.
	if l.ExpiresAt.IsZero() {
		return "", errors.New("license: ExpiresAt must be set")
	}
	if !l.IssuedAt.IsZero() && !l.ExpiresAt.After(l.IssuedAt) {
		return "", errors.New("license: ExpiresAt must be after IssuedAt")
	}
	payload, err := json.Marshal(l)
	if err != nil {
		return "", fmt.Errorf("license: marshal payload: %w", err)
	}
	sig := ed25519.Sign(priv, payload)

	b := make([]byte, 0, enc.EncodedLen(len(payload))+len(separator)+enc.EncodedLen(len(sig)))
	b = enc.AppendEncode(b, payload)
	b = append(b, separator...)
	b = enc.AppendEncode(b, sig)
	return string(b), nil
}
