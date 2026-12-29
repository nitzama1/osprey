#!/usr/bin/env bash
# Regenerate the SHA-256 pins in internal/scanner/pins.json.
#
# osprey verifies the digest of the executable it runs, not of the archive it
# came from, so a pin cannot be copied out of an upstream checksums.txt: the
# asset has to be downloaded, the member extracted, and *that* hashed. This
# script does exactly what internal/scanner Manager.fetch does, so a pin it
# produces is one the binary will accept.
#
# Usage:
#   scripts/pin-tools.sh trivy 0.74.0      # print the checksums block
#   scripts/pin-tools.sh trivy             # use the version already pinned
#
# Output is JSON on stdout; paste it into pins.json. Nothing is written in
# place, because a bad pin bricks every install and deserves a human read.

set -euo pipefail

tool=${1:-}
if [[ -z $tool ]]; then
	echo "usage: $0 <tool> [version]" >&2
	exit 2
fi

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
pins=$repo_root/internal/scanner/pins.json

version=${2:-$(jq -r --arg t "$tool" '.tools[$t].version // empty' "$pins")}
if [[ -z $version ]]; then
	echo "$0: no version given and none pinned for $tool" >&2
	exit 2
fi

url_template=$(jq -r --arg t "$tool" '.tools[$t].url_template // empty' "$pins")
member_template=$(jq -r --arg t "$tool" '.tools[$t].archive_binary_path // empty' "$pins")
if [[ -z $url_template ]]; then
	echo "$0: $tool has no url_template in $pins (a system-provisioned tool has no digest to pin)" >&2
	exit 2
fi

platforms=$(jq -r --arg t "$tool" '.tools[$t].assets | keys[]' "$pins")
workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT

expand() { # expand <template> <platform>
	local out=$1 platform=$2 os=${2%-*} arch=${2#*-} exe=""
	[[ $os == windows ]] && exe=.exe
	out=${out//\{version\}/$version}
	out=${out//\{os\}/$os}
	out=${out//\{arch\}/$arch}
	out=${out//\{exe\}/$exe}
	echo "$out"
}

printf '  "version": "%s",\n  "checksums": {\n' "$version"
first=1
for platform in $platforms; do
	asset=$(jq -r --arg t "$tool" --arg p "$platform" '.tools[$t].assets[$p]' "$pins")
	asset=$(expand "$asset" "$platform")
	url=$(expand "${url_template//\{asset\}/$asset}" "$platform")
	member=$(expand "$member_template" "$platform")

	echo "fetching $url" >&2
	curl -fsSL --retry 3 -o "$workdir/$asset" "$url"

	case $asset in
	*.tar.gz | *.tgz) sum=$(tar -xzOf "$workdir/$asset" "$member" | shasum -a 256 | cut -d' ' -f1) ;;
	*.tar) sum=$(tar -xOf "$workdir/$asset" "$member" | shasum -a 256 | cut -d' ' -f1) ;;
	*.zip) sum=$(unzip -p "$workdir/$asset" "$member" | shasum -a 256 | cut -d' ' -f1) ;;
	*) sum=$(shasum -a 256 "$workdir/$asset" | cut -d' ' -f1) ;;
	esac
	rm -f "$workdir/$asset"

	[[ $first == 1 ]] || printf ',\n'
	first=0
	printf '    "%s": "%s"' "$platform" "$sum"
done
printf '\n  }\n'
