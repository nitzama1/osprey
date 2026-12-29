package web

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// distFS is the built SPA, compiled into the binary. `all:` is required so the
// bundler's hashed asset directories are included even when a name begins with
// an underscore, which the default embed pattern skips.
//
// The directory is the frontend build's output and is replaced wholesale by it
// (the build runs with emptyOutDir). Nothing in Go may depend on a particular
// file inside it other than index.html, which is the app shell every
// client-side route falls back to. A minimal placeholder shell lived here
// until the first build ran, purely so this package compiled; the build has
// since overwritten it.
//
//go:embed all:dist
var distFS embed.FS

// indexPath is the SPA shell, served for the root and for every client-side
// route.
const indexPath = "index.html"

// contentTypes is an explicit extension map rather than mime.TypeByExtension.
// The mime package consults system files (/etc/mime.types and, on Windows, the
// registry), so the Content-Type of osprey's own bundle would depend on the
// machine it runs on — the same binary could serve application/octet-stream for
// its JavaScript on a misconfigured host and break the GUI with no error to
// look at.
var contentTypes = map[string]string{
	".css":         "text/css; charset=utf-8",
	".html":        "text/html; charset=utf-8",
	".ico":         "image/x-icon",
	".js":          "text/javascript; charset=utf-8",
	".json":        "application/json; charset=utf-8",
	".map":         "application/json; charset=utf-8",
	".mjs":         "text/javascript; charset=utf-8",
	".png":         "image/png",
	".svg":         "image/svg+xml",
	".txt":         "text/plain; charset=utf-8",
	".webmanifest": "application/manifest+json; charset=utf-8",
	".webp":        "image/webp",
	".woff":        "font/woff",
	".woff2":       "font/woff2",
}

// staticHandler serves the embedded SPA with history-API fallback.
func (s *Server) staticHandler() http.Handler {
	assets, err := fs.Sub(distFS, "dist")
	if err != nil {
		// Unreachable: the embed directive guarantees dist/ exists, so a
		// failure here means the binary was built from a broken tree.
		panic("web: embedded dist missing: " + err.Error())
	}
	return &spaHandler{assets: assets}
}

type spaHandler struct {
	assets fs.FS
}

func (h *spaHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// An unmatched /api/ path is a client bug, and answering it with the app
	// shell would hand a fetch() 200 OK plus HTML where it expected JSON — the
	// error would surface as a JSON parse failure somewhere unrelated. It gets
	// a real 404 in the API's error shape instead.
	if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api" {
		writeError(w, http.StatusNotFound, "no such endpoint: "+r.URL.Path)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed: "+r.Method)
		return
	}

	name := cleanAssetPath(r.URL.Path)
	// The shell is served by one path regardless of how it was asked for, so
	// an explicit GET /index.html cannot pick up the immutable caching that
	// only hashed assets may have.
	if name == "" || name == indexPath {
		h.serveIndex(w, r)
		return
	}

	body, err := fs.ReadFile(h.assets, name)
	if err != nil {
		// A path carrying a file extension is an asset request, not a route:
		// a client-side route is extensionless. Answering a missing
		// /assets/index-abc123.js with the app shell would hand the browser
		// HTML labelled as JavaScript, which nosniff then refuses, and the
		// page would fail as a blank screen with no clue why. A 404 says what
		// actually happened.
		if ext := path.Ext(name); ext != "" && ext != ".html" {
			writeError(w, http.StatusNotFound, "no such asset: "+r.URL.Path)
			return
		}
		// Extensionless, so it is a client-side route: /scans/3 must survive a
		// reload, and the router that understands it lives in the shell.
		h.serveIndex(w, r)
		return
	}

	header := w.Header()
	header.Set("Content-Type", contentType(name))
	// Bundled assets carry a content hash in their filename, so a stale cache
	// entry can only ever belong to an asset nobody references any more.
	header.Set("Cache-Control", "public, max-age=31536000, immutable")
	writeBody(w, r, body)
}

// serveIndex writes the app shell. It is never cached: an upgraded binary must
// not be able to serve yesterday's shell, which would then request asset hashes
// that no longer exist and fail with a blank page.
func (h *spaHandler) serveIndex(w http.ResponseWriter, r *http.Request) {
	body, err := fs.ReadFile(h.assets, indexPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError,
			"the web UI is missing from this binary: rebuild with the frontend bundle")
		return
	}
	header := w.Header()
	header.Set("Content-Type", contentTypes[".html"])
	header.Set("Cache-Control", "no-store")
	writeBody(w, r, body)
}

// writeBody sends a 200 and the payload, honoring HEAD by omitting the body
// while keeping the headers a GET would have produced.
func writeBody(w http.ResponseWriter, r *http.Request, body []byte) {
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

// cleanAssetPath maps a request path onto an embedded file name, returning ""
// for the root. path.Clean plus the ".." rejection keeps a crafted path from
// escaping the embedded tree; io/fs would refuse such a name anyway, but the
// check makes the intent explicit rather than incidental.
func cleanAssetPath(urlPath string) string {
	name := strings.TrimPrefix(path.Clean("/"+urlPath), "/")
	if name == "." || name == "/" {
		return ""
	}
	if name == ".." || strings.HasPrefix(name, "../") {
		return ""
	}
	return name
}

func contentType(name string) string {
	if ct, ok := contentTypes[strings.ToLower(path.Ext(name))]; ok {
		return ct
	}
	// Unknown extension: refuse to guess. nosniff is already set, so the
	// browser downloads it rather than executing it as something it is not.
	return "application/octet-stream"
}
