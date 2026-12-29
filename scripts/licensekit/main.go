// Command licensekit is the vendor-side tool: it generates the signing keypair
// and mints customer licence tokens.
//
// It exists because internal/license can verify and issue tokens but nothing
// could drive it - the product could check a licence it had no way to produce,
// which is a product you cannot sell.
//
// This is deliberately a script under scripts/, not a subcommand of osprey. The
// signing key must never be within reach of the shipped binary: a `osprey
// license issue` that existed in a customer's install would be one stolen
// private key away from a licence generator, and the temptation to "just embed
// a test key" would be permanent.
//
//	go run ./scripts/licensekit keygen --out ~/.osprey-vendor
//	go run ./scripts/licensekit issue --key ~/.osprey-vendor/signing.key \
//	    --licensee "Acme GmbH" --seats 5 --days 365
//	go run ./scripts/licensekit verify --pub <base64> --token <token>
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nitzama1/osprey/internal/license"
)

const usage = `licensekit - vendor-side licence tooling

  keygen  --out DIR              generate the signing keypair
  issue   --key FILE --licensee NAME [--seats N] [--days N] [--tier T]
                                 mint a licence token
  verify  --pub B64 --token TOK   check a token the way a customer's build will

The private key never leaves DIR and is never committed. The public key is
compiled into release builds via -ldflags -X of
github.com/nitzama1/osprey/internal/buildinfo.LicensePublicKey.
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "licensekit:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return errors.New("no subcommand")
	}
	switch args[0] {
	case "keygen":
		return keygen(args[1:])
	case "issue":
		return issue(args[1:])
	case "verify":
		return verify(args[1:])
	case "-h", "--help", "help":
		fmt.Print(usage)
		return nil
	default:
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

// keygen writes the keypair. It refuses to overwrite an existing private key:
// regenerating the vendor key invalidates every licence ever issued, which is
// not something a stray re-run should be able to do.
func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "directory to write signing.key into")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("keygen: --out is required")
	}

	dir, err := expand(*out)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("keygen: create %s: %w", dir, err)
	}
	keyPath := filepath.Join(dir, "signing.key")
	if _, err := os.Stat(keyPath); err == nil {
		return fmt.Errorf("keygen: %s already exists - regenerating would invalidate every licence already issued; move it aside deliberately if that is what you want", keyPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("keygen: stat %s: %w", keyPath, err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("keygen: generate: %w", err)
	}

	// 0600, and written with O_EXCL so a race cannot clobber a key either.
	f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("keygen: create %s: %w", keyPath, err)
	}
	enc := base64.StdEncoding.EncodeToString(priv)
	if _, err := f.WriteString(enc + "\n"); err != nil {
		f.Close()
		return fmt.Errorf("keygen: write %s: %w", keyPath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("keygen: close %s: %w", keyPath, err)
	}

	pubEnc := base64.StdEncoding.EncodeToString(pub)
	pubPath := filepath.Join(dir, "public.key")
	if err := os.WriteFile(pubPath, []byte(pubEnc+"\n"), 0o644); err != nil {
		return fmt.Errorf("keygen: write %s: %w", pubPath, err)
	}

	fmt.Printf("private key  %s (keep offline, never commit)\n", keyPath)
	fmt.Printf("public key   %s\n\n", pubPath)
	fmt.Printf("Build releases with:\n\n  OSPREY_LICENSE_PUBLIC_KEY=%s bash scripts/build-desktop.sh\n\n", pubEnc)
	fmt.Println("A build without that variable cannot verify any licence, and says so.")
	return nil
}

func issue(args []string) error {
	fs := flag.NewFlagSet("issue", flag.ContinueOnError)
	keyPath := fs.String("key", "", "path to signing.key")
	licensee := fs.String("licensee", "", "who the licence is for")
	seats := fs.Int("seats", 1, "seats recorded in the token")
	days := fs.Int("days", 365, "days until it expires")
	tier := fs.String("tier", "pro", "tier name recorded in the token")
	feats := fs.String("features", "", "comma-separated feature names; empty means all")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *licensee == "" {
		return errors.New("issue: --licensee is required")
	}
	if *days <= 0 {
		return errors.New("issue: --days must be positive")
	}

	priv, err := loadPrivate(*keyPath)
	if err != nil {
		return err
	}

	// Empty --features means every feature this build knows about. With one
	// paid tier that is the only correct default; listing them explicitly in
	// the token keeps the door open for tiering later without reissuing the
	// meaning of an old token.
	features := license.AllFeatures()
	if strings.TrimSpace(*feats) != "" {
		features = nil
		for _, f := range strings.Split(*feats, ",") {
			if f = strings.TrimSpace(f); f != "" {
				features = append(features, f)
			}
		}
	}

	now := time.Now().UTC().Truncate(time.Second)
	token, err := license.Issue(priv, license.License{
		Licensee:  *licensee,
		Tier:      *tier,
		Seats:     *seats,
		IssuedAt:  now,
		ExpiresAt: now.AddDate(0, 0, *days),
		Features:  features,
	})
	if err != nil {
		return err
	}

	fmt.Printf("licensee  %s\n", *licensee)
	fmt.Printf("tier      %s\n", *tier)
	fmt.Printf("seats     %d\n", *seats)
	fmt.Printf("expires   %s (%d days)\n", now.AddDate(0, 0, *days).Format(time.DateOnly), *days)
	fmt.Printf("features  %s\n\n", strings.Join(features, ", "))
	fmt.Println(token)
	return nil
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	pubEnc := fs.String("pub", "", "base64 public key")
	token := fs.String("token", "", "token to check")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pubEnc == "" || *token == "" {
		return errors.New("verify: --pub and --token are required")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(*pubEnc))
	if err != nil {
		return fmt.Errorf("verify: --pub is not base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return fmt.Errorf("verify: --pub is %d bytes, want %d", len(raw), ed25519.PublicKeySize)
	}
	lic, err := license.Verify(ed25519.PublicKey(raw), strings.TrimSpace(*token))
	if err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	fmt.Printf("ok: %s, tier %s, %d seat(s), expires %s\n",
		lic.Licensee, lic.Tier, lic.Seats, lic.ExpiresAt.UTC().Format(time.DateOnly))
	fmt.Printf("features %s\n", strings.Join(lic.Features, ", "))
	return nil
}

func loadPrivate(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		return nil, errors.New("--key is required")
	}
	p, err := expand(path)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("read signing key: %w", err)
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("signing key is not base64: %w", err)
	}
	if len(dec) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("signing key is %d bytes, want %d", len(dec), ed25519.PrivateKeySize)
	}
	return ed25519.PrivateKey(dec), nil
}

// expand resolves a leading ~ so the documented invocations work from a shell
// that did not expand it, which is every invocation from a script.
func expand(p string) (string, error) {
	if !strings.HasPrefix(p, "~") {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve %q: %w", p, err)
	}
	return filepath.Join(home, strings.TrimPrefix(p, "~")), nil
}
