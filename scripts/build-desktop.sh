#!/usr/bin/env bash
# Build osprey for one platform and package it for release.
#
#   bash scripts/build-desktop.sh                        # host platform, full build
#   bash scripts/build-desktop.sh Linux                  # name the platform
#   bash scripts/build-desktop.sh --cli-only linux arm64
#   bash scripts/build-desktop.sh --cli-only linux/arm64
#
# A full build produces the double-clickable artifact for the machine it runs on:
#
#   macOS   -> build/Osprey.app        (native WKWebView bundle)
#   Linux   -> build/stage/<tree>/     (binaries + .desktop entry + icons + installer)
#   Windows -> build/stage/<tree>/     (GUI-subsystem exe + Start-menu shortcut)
#
# and every build, full or CLI-only, also writes a release archive and its
# sha256 line into build/dist/:
#
#   osprey_macos_arm64.zip      Osprey.app, CLI inside at Contents/Resources/osprey
#   osprey_linux_amd64.tar.gz   one version-stamped top-level directory
#   osprey_windows_amd64.zip    likewise
#   checksums.txt               "<sha256>  <archive>" for every archive built here
#
# The archive names carry no version on purpose: GitHub's
# releases/latest/download/<name> redirect only fires for a literal name, so a
# versioned file name makes an evergreen download link impossible without
# uploading the same bytes twice. The version is in the release tag, in the
# archive's top-level directory, and in `osprey version`.
#
# The native window needs cgo, and cgo does not cross-compile without a target
# toolchain, so a full build is always for the host. --cli-only exists for the
# platform that has no runner to build a window on: the CLI links no C at all
# (modernc.org/sqlite is pure Go), so one cheap Linux box cross-compiles it for
# anywhere.
#
# Every full artifact ships two binaries. `osprey` is the static CLI — scan,
# report, worker — and `osprey-desktop` is the window. They share one database
# and one UI; the desktop app is not a second implementation.
#
# Bash 3.2 only: that is what a stock macOS runner has, and a bash 4 builtin
# here fails on the one platform that cannot be tested anywhere else.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="$ROOT/build"
STAGE="$BUILD/stage"
DIST="$BUILD/dist"

CLI_ONLY=0
GOOS_TARGET=""
GOARCH_TARGET=""

if [[ "${1:-}" == "--cli-only" ]]; then
	CLI_ONLY=1
	shift
	# Both "linux arm64" and "linux/arm64" are accepted: the slash is how a
	# GOOS/GOARCH pair is written everywhere else, and a caller who types it
	# should not get "unsupported target" three steps later.
	if [[ "${1:-}" == */* ]]; then
		GOOS_TARGET="${1%%/*}"
		GOARCH_TARGET="${1##*/}"
	else
		GOOS_TARGET="${1:-}"
		GOARCH_TARGET="${2:-}"
	fi
	if [[ -z "$GOOS_TARGET" || -z "$GOARCH_TARGET" ]]; then
		echo "error: --cli-only needs a target, e.g. --cli-only linux arm64" >&2
		exit 2
	fi
fi

VERSION="${VERSION:-$(git -C "$ROOT" describe --tags --always --dirty 2>/dev/null || echo dev)}"
# The tag is v1.0.0 and the directory inside the archive is osprey_1.0.0_...:
# a leading v in a path is noise, and the two spellings must not both appear.
TREE_VERSION="${VERSION#v}"
COMMIT="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

# RELEASE=1 marks a build whose output reaches customers. It turns three things
# that are survivable on a laptop into refusals, because each one produces an
# artifact that looks built and is broken in the field.
RELEASE="${RELEASE:-0}"

if [[ "$RELEASE" == "1" ]]; then
	# Without a tag, VERSION falls back to git describe: "dev", a bare short
	# sha, "-dirty", or "1.0.0-3-gabc1234". A release that ships one of those
	# reports a version nobody can map back to a commit or to a download.
	if ! [[ "$TREE_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.]+)*$ ]] ||
		[[ "$TREE_VERSION" == *-dirty ]] ||
		[[ "$TREE_VERSION" =~ -[0-9]+-g[0-9a-f]+ ]]; then
		echo "error: RELEASE=1 but VERSION='$VERSION' is a development version" >&2
		echo "       pass the tag: VERSION=v1.0.0 RELEASE=1 bash scripts/build-desktop.sh" >&2
		exit 1
	fi
	if [[ -z "${OSPREY_LICENSE_PUBLIC_KEY:-}" ]]; then
		echo "error: RELEASE=1 but OSPREY_LICENSE_PUBLIC_KEY is unset" >&2
		echo "       the binary could not tell a real licence from a forged one, so it" >&2
		echo "       would reject every paying customer's token" >&2
		echo "       generate the pair with: go run ./scripts/licensekit keygen" >&2
		exit 1
	fi
fi

# The macOS signing inputs, read once so that `set -u` cannot trip on an unset
# one deep inside a build. All four are absent on a laptop, which is what the
# ad-hoc path exists for: a file this script wrote never carries the quarantine
# flag, so an ad-hoc bundle opens here and greets a customer who downloaded it
# with "Apple could not verify Osprey.app is free of malware". RELEASE=1
# therefore refuses to produce one; see require_macos_signing.
MACOS_SIGN_IDENTITY="${MACOS_SIGN_IDENTITY:-}"
MACOS_NOTARY_APPLE_ID="${MACOS_NOTARY_APPLE_ID:-}"
MACOS_NOTARY_PASSWORD="${MACOS_NOTARY_PASSWORD:-}"
MACOS_NOTARY_TEAM_ID="${MACOS_NOTARY_TEAM_ID:-}"
# MACOS_UNSIGNED=1 is the one way past that refusal: a release that ships
# ad-hoc on purpose because no Developer ID exists yet. It is a separate switch
# rather than "signing inputs absent" so that secrets which failed to arrive
# still stop the build instead of quietly producing the same unsigned archive.
MACOS_UNSIGNED="${MACOS_UNSIGNED:-0}"

LDFLAGS="-s -w \
  -X github.com/nitzama1/osprey/internal/buildinfo.Version=$VERSION \
  -X github.com/nitzama1/osprey/internal/buildinfo.Commit=$COMMIT \
  -X github.com/nitzama1/osprey/internal/buildinfo.Date=$DATE"

# The vendor public key licences are verified against. Without it a build
# cannot tell a real token from a forged one, so it refuses every licence and
# says why - which is the right failure for a local build and a fatal one for a
# release, already refused above. Generate the pair with scripts/licensekit
# keygen; the private half never comes near this script.
if [ -n "${OSPREY_LICENSE_PUBLIC_KEY:-}" ]; then
	LDFLAGS="$LDFLAGS \
  -X github.com/nitzama1/osprey/internal/buildinfo.LicensePublicKey=$OSPREY_LICENSE_PUBLIC_KEY"
else
	echo "==> WARNING: OSPREY_LICENSE_PUBLIC_KEY is unset"
	echo "    this build cannot verify licences; every customer token will be rejected"
fi

HOST_GOOS="$(go env GOOS)"
HOST_GOARCH="$(go env GOARCH)"

if ((CLI_ONLY == 0)); then
	# A full build is for the host, so the runner decides the architecture and
	# no caller has to pass one: macos-14 gives arm64, macos-13 amd64.
	GOARCH_TARGET="$HOST_GOARCH"
	case "${1:-$(uname -s)}" in
	Darwin | darwin | macos) GOOS_TARGET=darwin ;;
	Linux | linux) GOOS_TARGET=linux ;;
	Windows | windows | MINGW* | MSYS* | CYGWIN*) GOOS_TARGET=windows ;;
	*)
		echo "error: unsupported target '${1:-}' (expected Darwin, Linux or Windows)" >&2
		exit 2
		;;
	esac
fi

# "macos" rather than "darwin" in a user-facing file name: nobody downloading a
# desktop app calls their operating system Darwin.
case "$GOOS_TARGET" in
darwin) OS_LABEL=macos ;;
linux | windows) OS_LABEL="$GOOS_TARGET" ;;
*)
	echo "error: unsupported GOOS '$GOOS_TARGET' (expected darwin, linux or windows)" >&2
	exit 2
	;;
esac

ASSET_STEM="osprey_${OS_LABEL}_${GOARCH_TARGET}"
TREE="osprey_${TREE_VERSION}_${OS_LABEL}_${GOARCH_TARGET}"

build_cli() { # build_cli <output>
	echo "==> building osprey CLI $VERSION ($GOOS_TARGET/$GOARCH_TARGET)"
	CGO_ENABLED=0 GOOS="$GOOS_TARGET" GOARCH="$GOARCH_TARGET" \
		go build -trimpath -ldflags "$LDFLAGS" -o "$1" "$ROOT/cmd/osprey"
}

build_desktop() { # build_desktop <output> [extra ldflags]
	# -tags desktop selects cmd/osprey-desktop/window_native.go. Without the tag
	# the binary links window_browser.go and opens a browser instead of a
	# window: a reasonable fallback and an unacceptable release.
	echo "==> building osprey-desktop with the native webview"
	CGO_ENABLED=1 go build -trimpath -tags desktop \
		-ldflags "$LDFLAGS ${2:-}" -o "$1" "$ROOT/cmd/osprey-desktop"
}

require_ui() {
	if [[ ! -f "$ROOT/internal/web/dist/index.html" ]]; then
		echo "error: internal/web/dist is empty — run 'npm --prefix web run build' first" >&2
		exit 1
	fi
}

require_host() { # require_host <goos>
	if [[ "$HOST_GOOS" != "$1" ]]; then
		echo "error: a full $1 build needs a $1 machine — the native window is cgo" >&2
		echo "       for the CLI alone: bash scripts/build-desktop.sh --cli-only $1 $GOARCH_TARGET" >&2
		exit 2
	fi
}

# The CLI-only archives say what they are not, rather than leaving someone to
# hunt for a window that was never built.
write_cli_readme() { # write_cli_readme <path>
	cat >"$1" <<README
Osprey $VERSION — command-line interface only.

This archive holds the osprey CLI and no desktop window. The window links the
operating system's own webview through cgo, and cgo cannot cross-compile, so it
is built only where there is a native build runner. There is none for
$GOOS_TARGET/$GOARCH_TARGET.

Nothing is missing from the product: the window is a frame around the console
the CLI already serves.

  ./osprey serve

then open the address it prints.
README
}

# Rasterizing the SVG needs a QuickLook session. qlmanage is the only SVG
# renderer on a stock macOS, and on a headless login it can fail while still
# exiting 0, so the produced file is the thing to test, not the status. An app
# with the generic icon is a tolerable local build and an unshippable release.
render_icon() { # render_icon <app bundle>
	local iconset="$BUILD/osprey.iconset" png="$BUILD/icon-1024.png" size log
	echo "==> rendering icon"
	rm -rf "$iconset" "$png" "$BUILD/icon.svg.png"
	mkdir -p "$iconset"

	log="$(qlmanage -t -s 1024 -o "$BUILD" "$ROOT/scripts/icon.svg" 2>&1)" || true
	if [[ ! -f "$BUILD/icon.svg.png" ]]; then
		rm -rf "$iconset"
		echo "==> icon rendering failed: qlmanage produced no PNG from scripts/icon.svg" >&2
		if [[ -n "$log" ]]; then
			printf '%s\n' "$log" | sed 's/^/    qlmanage: /' >&2
		fi
		if [[ "$RELEASE" == "1" ]]; then
			echo "error: refusing to ship a release bundle with the generic icon" >&2
			exit 1
		fi
		echo "    continuing without one; the bundle still launches" >&2
		return 0
	fi
	mv "$BUILD/icon.svg.png" "$png"

	for size in 16 32 64 128 256 512; do
		sips -z $size $size "$png" --out "$iconset/icon_${size}x${size}.png" >/dev/null
		sips -z $((size * 2)) $((size * 2)) "$png" --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
	done
	cp "$png" "$iconset/icon_512x512@2x.png"
	iconutil -c icns "$iconset" -o "$1/Contents/Resources/osprey.icns"
	rm -rf "$iconset" "$png"
}

zip_tree() { # zip_tree <archive> <parent dir> <member>
	rm -f "$1"
	# zip is absent from the Git-for-Windows bash on GitHub's Windows runners;
	# 7-Zip is preinstalled there. Both write the same stored tree, so which one
	# ran never reaches the user.
	if command -v zip >/dev/null 2>&1; then
		# -X drops uid/gid and platform extras, so the same tree zipped on two
		# machines differs only where the files do.
		(cd "$2" && zip -X -q -r "$1" -- "$3")
	elif command -v 7z >/dev/null 2>&1; then
		(cd "$2" && 7z a -tzip -bso0 -bsp0 "$1" "$3" >/dev/null)
	else
		echo "error: neither zip nor 7z is available to package $1" >&2
		exit 1
	fi
}

packaged() { # packaged <archive>
	echo "==> packaged $(basename "$1") ($(du -h "$1" | cut -f1 | tr -d ' \t'))"
}

# Gatekeeper clears a downloaded app only when two independent things hold: it
# carries a Developer ID signature, and Apple has notarized those exact bytes.
# Neither is achievable ad-hoc, so the four functions below are the difference
# between an artifact that opens on a customer's machine and one that is
# accused of being malware.

# A release needs the identity and all three notary values, and it needs them
# before anything is compiled: the alternative is a twelve-minute build that
# ends in "no signing identity" and tempts someone to ship the unsigned output.
# They are one requirement rather than four. A Developer ID signature Apple has
# not notarized is still stopped on first launch, and a submission that is not
# Developer ID signed is rejected on arrival.
require_macos_signing() {
	local missing="" name value identities matched
	for name in MACOS_SIGN_IDENTITY MACOS_NOTARY_APPLE_ID \
		MACOS_NOTARY_PASSWORD MACOS_NOTARY_TEAM_ID; do
		value="${!name}"
		if [[ -z "$value" ]]; then
			missing="$missing $name"
		fi
	done
	if [[ -n "$missing" ]]; then
		echo "error: RELEASE=1 but the macOS signing inputs are incomplete:" >&2
		echo "      $missing" >&2
		echo "       an ad-hoc bundle cannot be notarized, and Gatekeeper stops" >&2
		echo "       every browser download of one" >&2
		echo "       MACOS_SIGN_IDENTITY is a Developer ID Application identity;" >&2
		echo "       security find-identity -v -p codesigning  lists what is here" >&2
		echo "       MACOS_NOTARY_PASSWORD is an app-specific password from" >&2
		echo "       appleid.apple.com, never the Apple ID password itself" >&2
		exit 1
	fi
	# An "Apple Development" certificate signs successfully and then fails
	# notarization, and that rejection arrives only after the bundle has been
	# built and uploaded. Reading the prefix costs a line and rules that
	# afternoon out. A bare 40-hex SHA-1 is also a legal identity and names one
	# certificate exactly, so it is accepted here and judged below by what it
	# turns out to be. The release workflow's preflight takes the name only: it
	# runs on Linux, where there is no keychain to resolve a hash in.
	if [[ "$MACOS_SIGN_IDENTITY" != "Developer ID Application:"* ]] &&
		[[ ! "$MACOS_SIGN_IDENTITY" =~ ^[0-9A-Fa-f]{40}$ ]]; then
		echo "error: MACOS_SIGN_IDENTITY is not a Developer ID Application identity" >&2
		echo "       got: $MACOS_SIGN_IDENTITY" >&2
		echo "       an Apple Development or Mac Developer certificate signs but" >&2
		echo "       cannot be notarized, so it ships the dialog it was meant to" >&2
		echo "       remove" >&2
		exit 1
	fi
	# The identity also has to be reachable in a keychain this process can see.
	# On a CI runner it is imported into a temporary keychain by the workflow,
	# and an import that silently failed looks exactly like a correct one until
	# codesign runs. find-identity exits 0 having found nothing, so its output
	# is what has to be read — captured rather than piped into grep -q, because
	# grep closing the pipe early leaves `security` killed by SIGPIPE and
	# pipefail then reports that signal as a missing identity.
	identities="$(security find-identity -v -p codesigning || true)"
	# -i because find-identity prints the SHA-1 in upper case while codesign
	# takes either, so a lower-case paste names the same certificate and must
	# not be reported as a missing one.
	matched="$(printf '%s\n' "$identities" | grep -iF "$MACOS_SIGN_IDENTITY" || true)"
	if [[ -z "$matched" ]]; then
		echo "error: no codesigning identity matching MACOS_SIGN_IDENTITY" >&2
		echo "       got: $MACOS_SIGN_IDENTITY" >&2
		echo "       security find-identity -v -p codesigning  lists what is here" >&2
		exit 1
	fi
	# What a hash resolves to is knowable only here, which is why the check
	# above lets one through: an Apple Development certificate named by its
	# SHA-1 otherwise walks past every gate and is rejected by the notary a
	# full build later.
	if [[ "$matched" != *"Developer ID Application"* ]]; then
		echo "error: MACOS_SIGN_IDENTITY names a certificate that is not a" >&2
		echo "       Developer ID Application one, so it cannot be notarized:" >&2
		printf '%s\n' "$matched" | sed 's/^/       /' >&2
		exit 1
	fi
}

# Signing is inside-out and explicit. --deep is deliberately not used: Apple
# deprecated it for signing, and it applies the outer code's options to nested
# code, which is how a bundle reaches the notary carrying a helper without the
# hardened runtime and comes back rejected. Two invocations, innermost first,
# is the supported way to say this.
sign_macos_bundle() { # sign_macos_bundle <app bundle>
	local app="$1" identity="-" what="ad-hoc" timestamp=""
	if [[ -n "$MACOS_SIGN_IDENTITY" ]]; then
		identity="$MACOS_SIGN_IDENTITY"
		what="$MACOS_SIGN_IDENTITY"
		# A secure timestamp is required for notarization and impossible
		# ad-hoc, where there is no certificate for one to be issued against.
		# Expanded unquoted below so that empty becomes no argument at all,
		# which "$timestamp" would not.
		timestamp="--timestamp"
	fi

	echo "==> signing with $what"
	# --options runtime is applied on the ad-hoc path too, on purpose: the
	# hardened runtime restricts what the process may do at runtime, and a
	# laptop build that skipped it would pass here and fail only in the field.
	codesign --force --options runtime $timestamp \
		--sign "$identity" "$app/Contents/Resources/osprey"
	codesign --force --options runtime $timestamp \
		--sign "$identity" "$app"

	# --deep means the opposite thing here that it means above: for
	# verification it is "check the nested code as well", which is exactly what
	# a two-binary bundle needs proving.
	codesign --verify --strict --deep "$app"
	echo "==> signature verified"
}

# ditto is the only thing on macOS that round-trips a bundle. `zip -r` resolves
# the framework symlinks into duplicate copies and drops the execute bit, so
# the extracted app does not launch. --keepParent puts Osprey.app at the zip
# root rather than spilling its contents, and no version directory wraps it:
# Info.plist already says which build this is, and a mac app inside a folder is
# not how anyone ships one.
zip_macos_bundle() { # zip_macos_bundle <app bundle> <archive>
	rm -f "$2"
	ditto -c -k --sequesterRsrc --keepParent "$1" "$2"
}

# notarytool prompts for the app-specific password when --password is absent,
# and reads that prompt from a pipe as readily as from a terminal. printf is a
# shell builtin, so the value never becomes an argument to any process — argv is
# readable by every other process on the machine, and a credential that can
# submit on the team's behalf is not something to publish to a shared runner or
# to whoever else is logged into a laptop.
notary_password() {
	printf '%s\n' "$MACOS_NOTARY_PASSWORD"
}

# A verdict on its own says nothing actionable: "Invalid" names neither the
# offending path nor the reason, and the per-submission log names both. It is
# fetched here rather than left for someone to rediscover the incantation for at
# the worst moment.
notary_log() { # notary_log <notarytool output>
	local id
	id="$(awk '/^ *id: / {print $2; exit}' "$1")"
	if [[ -z "$id" ]]; then
		return 0
	fi
	echo "==> the notary log for submission $id follows" >&2
	notary_password |
		xcrun notarytool log "$id" \
			--apple-id "$MACOS_NOTARY_APPLE_ID" \
			--team-id "$MACOS_NOTARY_TEAM_ID" >&2 || true
}

# Notarization is the half codesign cannot cover: Gatekeeper asks Apple whether
# these exact bytes were submitted and scanned. Stapling writes that answer
# into the bundle, so the first launch needs no network — a customer opening
# the app on a plane must not be told the developer cannot be verified.
notarize_macos_bundle() { # notarize_macos_bundle <app bundle> <archive>
	local app="$1" zip="$2" log="$BUILD/notarytool.txt" verdict="" assessment=""

	echo "==> submitting to the notary service (waits, typically 1-5 minutes)"
	if ! notary_password | xcrun notarytool submit "$zip" \
		--apple-id "$MACOS_NOTARY_APPLE_ID" \
		--team-id "$MACOS_NOTARY_TEAM_ID" \
		--wait --timeout 30m 2>&1 | tee "$log"; then
		echo "==> notarization failed" >&2
		notary_log "$log"
		exit 1
	fi

	# What notarytool exits with when a submission completes and is rejected is
	# not documented, so a zero exit is not taken as acceptance. The last status
	# line is unambiguous, and reading it is what turns "Invalid" into an error
	# naming the notary instead of stapler failing to find a ticket that was
	# never issued. An empty verdict is the --timeout case: Apple keeps
	# processing, and this build has nothing to ship.
	verdict="$(awk '/^ *status: / {v = $2} END {print v}' "$log")"
	if [[ "$verdict" != Accepted ]]; then
		echo "error: the notary service did not accept the archive" >&2
		echo "       status: ${verdict:-no verdict; the wait timed out}" >&2
		notary_log "$log"
		exit 1
	fi

	echo "==> stapling the ticket"
	xcrun stapler staple "$app"
	xcrun stapler validate "$app"

	# The archive was written before the ticket existed, so it holds an
	# unstapled bundle. Writing it a second time is the point of this order:
	# notarytool needs a container to submit, and the container that ships has
	# to be the stapled one.
	zip_macos_bundle "$app" "$zip"

	# The last word belongs to the system that will judge this on a customer's
	# machine. "source=Notarized Developer ID" is the only assessment that
	# means no dialog; every other one ships a first-launch warning.
	assessment="$(spctl -a -vv -t exec "$app" 2>&1 || true)"
	printf '%s\n' "$assessment" | sed 's/^/    /'
	case "$assessment" in
	*"source=Notarized Developer ID"*)
		echo "==> Gatekeeper accepts the bundle"
		;;
	*)
		echo "error: Gatekeeper did not accept the stapled bundle" >&2
		exit 1
		;;
	esac
}

# One sha256 line per archive actually sitting in build/dist. The release
# workflow concatenates one of these files per runner, so a line naming an
# archive this machine did not build would carry a digest it never computed.
write_checksums() {
	local sha
	if command -v sha256sum >/dev/null 2>&1; then
		sha="sha256sum"
	elif command -v shasum >/dev/null 2>&1; then
		sha="shasum -a 256"
	else
		echo "error: neither sha256sum nor shasum is available" >&2
		exit 1
	fi

	(
		cd "$DIST"
		shopt -s nullglob
		set -- osprey_*.zip osprey_*.tar.gz
		if (($# == 0)); then
			echo "error: no archive was produced" >&2
			exit 1
		fi
		# Sorted by name so two runners' files concatenate into a stable list.
		#
		# The digest is re-emitted rather than the tool's own line being kept:
		# Git Bash's sha256sum on Windows defaults to binary mode and prints
		# "<hex> *name" - one space and a marker - while GNU coreutils on Linux
		# and shasum on macOS print "<hex>  name". Concatenating both shapes
		# produced a checksums.txt whose Windows line no name check could match,
		# and that failed a release after every build leg had already succeeded.
		# Binary mode is right for hashing an archive; only its notation is
		# unportable, so the notation is what gets normalized here.
		printf '%s\n' "$@" | sort | while IFS= read -r archive; do
			digest=$($sha "$archive" | awk '{print $1}')
			if [ ${#digest} -ne 64 ]; then
				echo "error: $sha produced no usable digest for $archive" >&2
				exit 1
			fi
			printf '%s  %s\n' "$digest" "$archive"
		done >checksums.txt
	)
	echo "==> wrote $DIST/checksums.txt"
	sed 's/^/    /' "$DIST/checksums.txt"
}

require_ui
mkdir -p "$DIST"

case "$GOOS_TARGET" in
darwin)
	if ((CLI_ONLY)); then
		OUT="$STAGE/$TREE"
		rm -rf "$OUT"
		mkdir -p "$OUT"
		build_cli "$OUT/osprey"
		write_cli_readme "$OUT/README.txt"
		zip_tree "$DIST/$ASSET_STEM.zip" "$STAGE" "$TREE"
	else
		require_host darwin
		if [[ "$RELEASE" == "1" && "$MACOS_UNSIGNED" == "1" ]]; then
			echo "==> MACOS_UNSIGNED=1: this release bundle is ad-hoc signed and will not be notarized"
		elif [[ "$RELEASE" == "1" ]]; then
			require_macos_signing
		fi
		APP="$BUILD/Osprey.app"
		rm -rf "$APP"
		mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

		# The bundle executable is the desktop binary itself, not a shell
		# wrapper: macOS attributes the dock icon, the app menu and the
		# activation policy to the process it launched, so a wrapper would hand
		# all three to /bin/bash.
		build_desktop "$APP/Contents/MacOS/Osprey"
		# The CLI goes in Resources, never beside the bundle executable: macOS
		# filesystems are case-insensitive by default, so "MacOS/osprey" and
		# "MacOS/Osprey" are one path, and building the second silently
		# destroys the first.
		build_cli "$APP/Contents/Resources/osprey"

		render_icon "$APP"

		cat >"$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Osprey</string>
  <key>CFBundleDisplayName</key><string>Osprey</string>
  <key>CFBundleIdentifier</key><string>com.github.nitzama1.osprey</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleExecutable</key><string>Osprey</string>
  <key>CFBundleIconFile</key><string>osprey</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>
</dict>
</plist>
PLIST

		sign_macos_bundle "$APP"

		echo "==> built $APP ($(du -sh "$APP" | cut -f1))"
		echo "    open $APP"

		echo "==> archiving the bundle"
		zip_macos_bundle "$APP" "$DIST/$ASSET_STEM.zip"

		if [[ -n "$MACOS_NOTARY_APPLE_ID" ]]; then
			notarize_macos_bundle "$APP" "$DIST/$ASSET_STEM.zip"
		else
			# Said plainly, because the archive looks finished either way and
			# the difference only shows up on someone else's machine.
			echo "==> not notarized: MACOS_NOTARY_APPLE_ID is unset"
			echo "    a browser download of this archive is stopped by Gatekeeper"
		fi
	fi
	packaged "$DIST/$ASSET_STEM.zip"
	;;

linux)
	OUT="$STAGE/$TREE"
	rm -rf "$OUT"
	mkdir -p "$OUT/bin"

	build_cli "$OUT/bin/osprey"

	if ((CLI_ONLY)); then
		write_cli_readme "$OUT/README.txt"
	else
		require_host linux
		mkdir -p "$OUT/share/applications" "$OUT/share/icons/hicolor/scalable/apps"
		build_desktop "$OUT/bin/osprey-desktop"
		cp "$ROOT/scripts/icon.svg" "$OUT/share/icons/hicolor/scalable/apps/osprey.svg"

		cat >"$OUT/share/applications/osprey.desktop" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=Osprey
GenericName=Cloud security console
Comment=Privacy-first cloud security scanning that runs on your machine
Exec=osprey-desktop
Icon=osprey
Terminal=false
Categories=Development;Security;Utility;
Keywords=aws;cloud;security;cspm;iam;
StartupWMClass=osprey-desktop
DESKTOP
	fi

	cat >"$OUT/install.sh" <<'INSTALL'
#!/usr/bin/env sh
# Install into ~/.local, which needs no root and is on the XDG search path.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
PREFIX="${PREFIX:-$HOME/.local}"

mkdir -p "$PREFIX/bin"
cp "$HERE/bin/osprey" "$PREFIX/bin/"

# The arm64 archive is the CLI alone - there is no arm64 cgo runner to build a
# window on - so install what this archive holds rather than failing over what
# it does not.
if [ -x "$HERE/bin/osprey-desktop" ]; then
	mkdir -p "$PREFIX/share/applications" "$PREFIX/share/icons/hicolor/scalable/apps"
	cp "$HERE/bin/osprey-desktop" "$PREFIX/bin/"
	cp "$HERE/share/applications/osprey.desktop" "$PREFIX/share/applications/"
	cp "$HERE/share/icons/hicolor/scalable/apps/osprey.svg" "$PREFIX/share/icons/hicolor/scalable/apps/"

	# Refresh the menu database when the desktop provides one; harmless otherwise.
	command -v update-desktop-database >/dev/null 2>&1 &&
		update-desktop-database "$PREFIX/share/applications" || true
fi

echo "installed to $PREFIX"
if [ -x "$HERE/bin/osprey-desktop" ]; then
	echo "the native window needs libwebkit2gtk (Debian/Ubuntu: libwebkit2gtk-4.1-0);"
	echo "without it osprey-desktop falls back to a browser window."
fi
INSTALL
	chmod +x "$OUT/install.sh"

	echo "==> built $OUT ($(du -sh "$OUT" | cut -f1))"
	echo "    sh $OUT/install.sh"

	rm -f "$DIST/$ASSET_STEM.tar.gz"
	# -C plus the bare directory name gives the tarball one top-level directory,
	# so extracting it in a home directory produces one folder instead of
	# scattering bin/ and share/ through it. COPYFILE_DISABLE stops bsdtar on
	# macOS from adding an AppleDouble ._file beside every entry, which unpacks
	# on Linux as visible junk.
	COPYFILE_DISABLE=1 tar -czf "$DIST/$ASSET_STEM.tar.gz" -C "$STAGE" "$TREE"
	packaged "$DIST/$ASSET_STEM.tar.gz"
	;;

windows)
	OUT="$STAGE/$TREE"
	rm -rf "$OUT"
	mkdir -p "$OUT"

	build_cli "$OUT/osprey.exe"

	if ((CLI_ONLY)); then
		write_cli_readme "$OUT/README.txt"
	else
		require_host windows
		# -H=windowsgui detaches the process from a console, so double-clicking
		# the app does not flash a terminal behind the window. Startup failures
		# reach the user through a message box instead
		# (cmd/osprey-desktop/fatal_windows.go).
		build_desktop "$OUT/osprey-desktop.exe" "-H=windowsgui"

		cat >"$OUT/install.ps1" <<'PS1'
# Copies osprey into %LOCALAPPDATA% and adds a Start-menu shortcut.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$target = Join-Path $env:LOCALAPPDATA 'Osprey'
New-Item -ItemType Directory -Force -Path $target | Out-Null
Copy-Item (Join-Path $here '*.exe') $target -Force

$startMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Osprey.lnk'
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($startMenu)
$shortcut.TargetPath = Join-Path $target 'osprey-desktop.exe'
$shortcut.WorkingDirectory = $target
$shortcut.Description = 'Privacy-first cloud security scanning that runs on your machine'
$shortcut.Save()

Write-Host "installed to $target"
Write-Host "the native window uses the WebView2 runtime, preinstalled on Windows 11;"
Write-Host "without it osprey-desktop falls back to a browser window."
PS1

		echo "==> built $OUT"
		echo "    powershell -ExecutionPolicy Bypass -File $OUT\\install.ps1"
	fi

	zip_tree "$DIST/$ASSET_STEM.zip" "$STAGE" "$TREE"
	packaged "$DIST/$ASSET_STEM.zip"
	;;
esac

write_checksums
