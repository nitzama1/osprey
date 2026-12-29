// Package buildinfo carries values injected at release build time with
// -ldflags -X. Defaults describe an unsigned local development build.
package buildinfo

import "runtime/debug"

var (
	// Version is the release tag, e.g. "1.0.0".
	Version = "dev"
	// Commit is the git revision the binary was built from.
	Commit = ""
	// Date is the RFC3339 build timestamp.
	Date = ""
	// LicensePublicKey is the standard-base64 Ed25519 public key that Pro
	// license tokens are verified against. It is empty in development builds,
	// which is why such builds refuse to validate licenses rather than
	// pretending every token is good.
	LicensePublicKey = ""
)

// Revision returns the commit, falling back to the VCS stamp the Go toolchain
// embeds when the binary was built inside a repository.
func Revision() string {
	if Commit != "" {
		return Commit
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, setting := range info.Settings {
		if setting.Key == "vcs.revision" {
			return setting.Value
		}
	}
	return ""
}
