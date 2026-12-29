#!/usr/bin/env bash
# Publish site/ to the public repository GitHub Pages serves.
#
# Why a second repository: osprey-hq.com and its certificate are attached to
# nitzama1/osprey-site, and moving a custom domain between repositories takes
# the site, and install.sh with it, offline until GitHub issues a new
# certificate. The source of truth stays here in site/.
#
#   scripts/publish-site.sh              # push site/ to the public repo
#   SITE_REPO=owner/name scripts/publish-site.sh
#
# Requires the gh CLI, authenticated. Nothing here reads a credential file: gh
# holds the GitHub token, and this script never handles one.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SITE="$ROOT/site"
SITE_REPO="${SITE_REPO:-nitzama1/osprey-site}"
WORKTREE="${WORKTREE:-$(mktemp -d)}"

if [[ ! -f "$SITE/index.html" ]]; then
	echo "error: $SITE/index.html is missing" >&2
	exit 1
fi
if ! command -v gh >/dev/null 2>&1; then
	echo "error: the gh CLI is required (brew install gh)" >&2
	exit 1
fi

echo "==> target: https://github.com/$SITE_REPO"

if ! gh repo view "$SITE_REPO" >/dev/null 2>&1; then
	echo "==> creating the public site repository"
	gh repo create "$SITE_REPO" --public \
		--description "Landing page for osprey — privacy-first cloud security that runs on your machine" \
		--homepage "https://osprey-hq.com" >/dev/null
fi

echo "==> staging the page"
rm -rf "$WORKTREE"
git clone --quiet "https://github.com/$SITE_REPO.git" "$WORKTREE" 2>/dev/null ||
	git init --quiet "$WORKTREE"

cd "$WORKTREE"
git checkout -q -B main

# Replace wholesale rather than merge: the published tree must be exactly what
# is in site/, or a file deleted here would live on in production forever.
find . -mindepth 1 -maxdepth 1 -not -name '.git' -exec rm -rf {} +
cp -R "$SITE/." .

# .nojekyll stops Pages from running Jekyll over a plain static tree, which
# would otherwise silently drop any file or directory beginning with _.
touch .nojekyll

cat >README.md <<'MD'
# osprey-hq.com

The landing page for [osprey](https://github.com/nitzama1/osprey) — privacy-first
cloud security scanning that runs on your machine.

This repository is generated. Edit the page in the product repository under
`site/` and publish it with `scripts/publish-site.sh`; changes made here are
overwritten on the next publish.
MD

if git diff --quiet && git diff --cached --quiet && [[ -z "$(git status --porcelain)" ]]; then
	echo "==> already up to date"
	exit 0
fi

git add -A
git -c user.name="osprey" -c user.email="osprey@users.noreply.github.com" \
	commit -q -m "site: publish $(date -u +%Y-%m-%dT%H:%M:%SZ)"
git push -q "https://github.com/$SITE_REPO.git" main
echo "==> pushed"

# Pages is enabled once and then keeps serving whatever main holds.
if ! gh api "repos/$SITE_REPO/pages" >/dev/null 2>&1; then
	echo "==> enabling GitHub Pages"
	gh api -X POST "repos/$SITE_REPO/pages" \
		-f 'source[branch]=main' -f 'source[path]=/' >/dev/null
fi

URL="$(gh api "repos/$SITE_REPO/pages" --jq .html_url 2>/dev/null || echo '')"
echo "==> published${URL:+ at $URL}"
echo "    a first build takes a minute or two"
