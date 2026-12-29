import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';

/**
 * React's production build embeds `https://react.dev/errors/<n>` in its minified
 * error text. Nothing fetches it — it is a substring of a message — but a
 * privacy-first product should not ship a bundle in which an auditor has to take
 * that on trust. Dropping the scheme leaves the pointer useful to a developer
 * and the bundle free of any fetchable URL.
 *
 * The W3C XML namespace identifiers (`http://www.w3.org/2000/svg` and friends)
 * are deliberately left alone. React passes them to `createElementNS`,
 * `setAttributeNS` and `namespaceURI` comparisons; they are opaque DOM namespace
 * keys that no browser ever dereferences, and changing them breaks SVG
 * rendering. Splitting the literal at the scheme was tried and does not work:
 * rolldown constant-folds `` `http:`+`//…` `` back into one literal after every
 * plugin hook, so the only way to remove them would be to rewrite emitted files
 * behind Vite's back and invalidate the content hashes the server caches on.
 * They are allowlisted by name in scripts/audit-bundle.mjs instead.
 */
function dropExternalErrorUrl(): Plugin {
  return {
    name: 'osprey-drop-external-error-url',
    apply: 'build',
    renderChunk(code) {
      if (!code.includes('https://react.dev/errors/')) return null;
      return {
        code: code.replaceAll('https://react.dev/errors/', 'react.dev/errors/'),
        map: null,
      };
    },
  };
}

// `osprey serve` binds 127.0.0.1 and, if its default port is taken, walks the
// next ten and prints the one it settled on. Dev-only, and never part of a built
// artefact, so the target is overridable instead of hardcoded.
const servePort = process.env.OSPREY_SERVE_PORT ?? '7777';

// Origin-absolute asset URLs. `osprey serve` is always mounted at the origin
// root of 127.0.0.1 — a local binary has no sub-path deployment — and it serves
// the app shell for any extensionless path. With relative './assets/...' a
// hand-typed or stale URL like /scans/1 would resolve the bundle to
// /scans/assets/index-<hash>.js, 404, and render a blank page, because a module
// script refused for its content type fails silently. '/' is depth-independent.
//
// No source maps: they would name local paths. scripts/audit-bundle.mjs fails
// the build if anything external appears.
export default defineConfig({
  plugins: [react(), dropExternalErrorUrl()],
  base: '/',
  build: {
    outDir: '../internal/web/dist',
    emptyOutDir: true,
    sourcemap: false,
    // Keep the emitted tree flat and predictable for go:embed.
    assetsDir: 'assets',
    target: 'es2022',
    reportCompressedSize: true,
  },
  server: {
    proxy: { '/api': `http://127.0.0.1:${servePort}` },
  },
});
