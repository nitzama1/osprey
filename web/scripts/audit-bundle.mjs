// Build-time enforcement of the privacy promise: the console must load nothing
// from anywhere but the local osprey binary. Prose cannot enforce that, so this
// runs as part of `npm run build` and fails it on any external reference.
//
// Run standalone with: node scripts/audit-bundle.mjs
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const DIST = new URL('../../internal/web/dist/', import.meta.url).pathname;

/**
 * The W3C XML namespace identifiers. React passes these to `createElementNS`,
 * `setAttributeNS` and `namespaceURI` comparisons: they are opaque DOM namespace
 * *keys*, never dereferenced, and no browser fetches them. They cannot be
 * removed without breaking SVG rendering, and rolldown constant-folds any
 * attempt to split the literal, so they are allowlisted by exact value — an
 * unknown host would still fail.
 *
 * This is the complete set of permitted `http`-scheme strings in the bundle.
 * Everything else fails the build.
 */
const ALLOWED_URI = new Set([
  'http://www.w3.org/2000/svg',
  'http://www.w3.org/1998/Math/MathML',
  'http://www.w3.org/1999/xlink',
  'http://www.w3.org/XML/1998/namespace',
  'http://www.w3.org/1999/xhtml',
]);

const CHECKS = [
  {
    what: 'absolute URL',
    re: /https?:\/\/[^\s"'`)\\<>]*/gi,
    allow: (hit) => ALLOWED_URI.has(hit.replace(/\/$/, '')),
  },
  {
    what: 'protocol-relative URL',
    re: /(?<![:\w/.])\/\/(cdn|fonts|unpkg|jsdelivr|ajax|maxcdn)[a-z0-9.-]*\//gi,
  },
  { what: 'CDN reference', re: /\bcdn\b|cdnjs|jsdelivr|unpkg|cloudflare/gi },
  { what: 'Google font/API reference', re: /googleapis|gstatic|fonts\.(google|bunny)/gi },
  { what: 'webfont asset', re: /\.(woff2?|ttf|otf|eot)\b/gi },
  { what: '@font-face or @import', re: /@font-face|@import/gi },
  { what: 'telemetry SDK', re: /\bgtag\b|googletag|google-analytics|segment\.io|\bmixpanel\b|\bposthog\b|\bsentry\b/gi },
  { what: 'source map reference', re: /sourceMappingURL/gi },
];

function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else out.push(p);
  }
  return out;
}

let files;
try {
  files = walk(DIST);
} catch {
  console.error(`privacy audit: ${DIST} does not exist — run the build first.`);
  process.exit(1);
}

const textFiles = files.filter((f) => /\.(html|js|css|mjs|json|svg|map|webmanifest)$/i.test(f));
const binary = files.filter((f) => !textFiles.includes(f));

/**
 * The only binary assets the console is allowed to ship: the app icons a
 * browser needs to install it as a standalone application, and the favicon.
 * They are generated from scripts/icon.svg at build time and served by the
 * osprey binary itself, so they cost the privacy promise nothing — but the
 * allowlist stays exact, because "some images are fine" is how a tracking pixel
 * gets in.
 */
const ALLOWED_BINARY = new Set(['favicon.png', 'icon-192.png', 'icon-512.png']);

const failures = [];
for (const file of textFiles) {
  const src = readFileSync(file, 'utf8');
  for (const check of CHECKS) {
    for (const hit of new Set(src.match(check.re) ?? [])) {
      if (check.allow?.(hit)) continue;
      failures.push(`${relative(DIST, file)}: ${check.what} → ${hit}`);
    }
  }
}

for (const file of binary) {
  if (ALLOWED_BINARY.has(relative(DIST, file))) continue;
  failures.push(`${relative(DIST, file)}: unexpected binary asset in the bundle`);
}

if (failures.length > 0) {
  console.error('privacy audit FAILED — the bundle references something external:');
  for (const f of failures) console.error(`  ${f}`);
  process.exit(1);
}

console.log(
  `privacy audit passed: ${textFiles.length} emitted file(s), zero external references ` +
    `(allowed XML namespace identifiers only).`,
);
