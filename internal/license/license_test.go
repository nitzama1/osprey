package license

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// sign builds a token from an arbitrary payload, which Issue refuses to do.
// Malformed-payload cases need a valid signature over invalid content.
func sign(t *testing.T, priv ed25519.PrivateKey, payload []byte) string {
	t.Helper()
	return enc.EncodeToString(payload) + separator + enc.EncodeToString(ed25519.Sign(priv, payload))
}

func keypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

func validLicense() License {
	// Second precision: the token carries RFC 3339 text, and a wall-clock
	// monotonic reading would not survive the round trip.
	now := time.Now().UTC().Truncate(time.Second)
	return License{
		Licensee:  "Acme Consulting <ops@acme.example>",
		Tier:      "pro",
		Seats:     3,
		IssuedAt:  now,
		ExpiresAt: now.AddDate(1, 0, 0),
		Features:  []string{FeatureWebUI, FeatureLLM, FeatureRemediatePR, FeatureMultiAccount},
	}
}

func TestIssueVerifyRoundTrip(t *testing.T) {
	pub, priv := keypair(t)
	want := validLicense()

	token, err := Issue(priv, want)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if strings.Count(token, separator) != 1 {
		t.Fatalf("token %q is not payload%ssignature", token, separator)
	}

	got, err := Verify(pub, token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Licensee != want.Licensee || got.Tier != want.Tier || got.Seats != want.Seats {
		t.Errorf("identity fields lost: got %+v want %+v", got, want)
	}
	if !got.IssuedAt.Equal(want.IssuedAt) {
		t.Errorf("IssuedAt = %v, want %v", got.IssuedAt, want.IssuedAt)
	}
	if !got.ExpiresAt.Equal(want.ExpiresAt) {
		t.Errorf("ExpiresAt = %v, want %v", got.ExpiresAt, want.ExpiresAt)
	}
	if !slices.Equal(got.Features, want.Features) {
		t.Errorf("Features = %v, want %v", got.Features, want.Features)
	}
}

func TestVerifyRejections(t *testing.T) {
	pub, priv := keypair(t)
	otherPub, _ := keypair(t)

	good, err := Issue(priv, validLicense())
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	payloadPart, sigPart, _ := strings.Cut(good, separator)

	// Re-encode the payload with a different licensee, keeping the signature.
	var tampered License
	payload, err := enc.DecodeString(payloadPart)
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if err := json.Unmarshal(payload, &tampered); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	tampered.Licensee = "Freeloader"
	tampered.Seats = 10_000
	tamperedPayload, err := json.Marshal(tampered)
	if err != nil {
		t.Fatalf("marshal tampered payload: %v", err)
	}

	expired := validLicense()
	expired.IssuedAt = time.Now().UTC().AddDate(-2, 0, 0).Truncate(time.Second)
	expired.ExpiresAt = time.Now().UTC().AddDate(-1, 0, 0).Truncate(time.Second)
	expiredToken, err := Issue(priv, expired)
	if err != nil {
		t.Fatalf("Issue expired: %v", err)
	}

	noExpiry := validLicense()
	noExpiry.ExpiresAt = time.Time{}
	noExpiryPayload, err := json.Marshal(noExpiry)
	if err != nil {
		t.Fatalf("marshal no-expiry payload: %v", err)
	}

	tests := []struct {
		name  string
		pub   ed25519.PublicKey
		token string
		want  error
	}{
		{"empty", pub, "", ErrMalformed},
		{"no separator", pub, payloadPart, ErrMalformed},
		{"extra separator", pub, good + separator + sigPart, ErrMalformed},
		{"payload not base64url", pub, "not base64!!" + separator + sigPart, ErrMalformed},
		{"signature not base64url", pub, payloadPart + separator + "not base64!!", ErrMalformed},
		{"signature truncated", pub, payloadPart + separator + sigPart[:20], ErrMalformed},
		{"payload is not json", pub, sign(t, priv, []byte("this is not a license")), ErrMalformed},
		{"payload has no expiry", pub, sign(t, priv, noExpiryPayload), ErrMalformed},
		{"payload tampered", pub, enc.EncodeToString(tamperedPayload) + separator + sigPart, ErrSignature},
		{"wrong public key", otherPub, good, ErrSignature},
		{"expired", pub, expiredToken, ErrExpired},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Verify(tt.pub, tt.token)
			if !errors.Is(err, tt.want) {
				t.Fatalf("Verify error = %v, want %v", err, tt.want)
			}
			switch tt.want {
			case ErrExpired:
				// The caller needs the identity to write a renewal message.
				if got.Licensee != expired.Licensee || !got.ExpiresAt.Equal(expired.ExpiresAt) {
					t.Errorf("expired license not returned to the caller: %+v", got)
				}
			default:
				if got.Licensee != "" || got.Seats != 0 || got.Features != nil {
					t.Errorf("rejected token yielded a populated license: %+v", got)
				}
			}
		})
	}
}

func TestVerifyRejectsBadPublicKeySize(t *testing.T) {
	_, priv := keypair(t)
	good, err := Issue(priv, validLicense())
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := Verify(ed25519.PublicKey("short"), good); err == nil {
		t.Error("Verify accepted a truncated public key")
	}
}

func TestHasFeature(t *testing.T) {
	l := License{Features: []string{FeatureWebUI, FeatureRemediatePR}}
	tests := []struct {
		name string
		l    License
		feat string
		want bool
	}{
		{"granted", l, FeatureWebUI, true},
		{"granted second", l, FeatureRemediatePR, true},
		{"withheld", l, FeatureLLM, false},
		{"withheld multi account", l, FeatureMultiAccount, false},
		{"unknown name", l, "not-a-feature", false},
		{"case must match", l, strings.ToUpper(FeatureWebUI), false},
		{"empty name", l, "", false},
		{"oss license grants nothing", License{}, FeatureWebUI, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.l.HasFeature(tt.feat); got != tt.want {
				t.Errorf("HasFeature(%q) = %v, want %v", tt.feat, got, tt.want)
			}
		})
	}
}

func TestIssueRejectsUnusableLicenses(t *testing.T) {
	_, priv := keypair(t)
	now := time.Now().UTC()

	tests := []struct {
		name string
		priv ed25519.PrivateKey
		l    License
	}{
		{"no expiry", priv, License{Licensee: "x", Tier: "pro"}},
		{"expiry before issue", priv, License{Licensee: "x", IssuedAt: now, ExpiresAt: now.AddDate(0, 0, -1)}},
		{"private key too short", ed25519.PrivateKey("short"), validLicense()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if token, err := Issue(tt.priv, tt.l); err == nil {
				t.Errorf("Issue produced %q, want an error", token)
			}
		})
	}
}
