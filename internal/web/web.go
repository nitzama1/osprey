// Package web is osprey's local GUI: an HTTP server bound to loopback that
// serves an embedded single-page application and a JSON API over the same local
// database the CLI uses.
//
// The server is part of the privacy contract, not merely a convenience. It
// binds 127.0.0.1 only, ships every asset it needs inside the binary, emits a
// Content-Security-Policy that forbids any external origin, and sends no CORS
// headers at all — so a page on another origin cannot read it, and the page it
// does serve cannot reach off-machine. There is no authentication because there
// is no remote surface to authenticate; what protects the API is the loopback
// bind plus the Host check in requireLoopbackHost, which is what stops a remote
// page from using DNS rebinding to talk to it through the user's browser.
//
// All SQL lives in internal/store. This package never opens a database handle
// of its own: a second SQL surface over tables another package owns would drift
// the first time a column changed.
package web

import (
	"context"
	"errors"
	"net/http"

	"github.com/nitzama1/osprey/internal/awsscan"
	"github.com/nitzama1/osprey/internal/store"
)

// ScanFunc runs one AWS collection-and-analysis pass. It is a field on Server
// rather than a direct call to awsscan.Run so tests can drive the whole job
// lifecycle — 202, progress, persistence, terminal state — without credentials
// or a network.
type ScanFunc func(ctx context.Context, opts awsscan.Options, progress awsscan.Progress) (awsscan.Outcome, error)

// Options configures a Server.
type Options struct {
	// Store is the shared read-write database handle. The caller retains
	// ownership: Server never closes it.
	Store   *store.Store
	Version string
	// Scan defaults to awsscan.Run.
	Scan ScanFunc
	// MaxJobs caps retained scan jobs; zero selects defaultMaxJobs.
	MaxJobs int
}

// Server is the local API and SPA host. It is safe for concurrent use: the
// store owns a connection pool that is itself concurrency-safe, and the job
// manager guards its map with a mutex.
type Server struct {
	store   *store.Store
	version string
	scan    ScanFunc
	jobs    *jobManager
	handler http.Handler
}

// New builds a Server.
func New(opts Options) (*Server, error) {
	if opts.Store == nil {
		return nil, errors.New("web: nil store")
	}

	scan := opts.Scan
	if scan == nil {
		scan = awsscan.Run
	}
	version := opts.Version
	if version == "" {
		version = "dev"
	}

	s := &Server{
		store:   opts.Store,
		version: version,
		scan:    scan,
		jobs:    newJobManager(opts.MaxJobs),
	}
	s.handler = s.routes()
	return s, nil
}

// ServeHTTP makes Server the whole HTTP handler, security wrappers included.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

// routes wires the frozen API surface. Patterns use the Go 1.22 method and
// wildcard syntax, so no router dependency is needed and no third-party code
// sits on the request path.
func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/profiles", s.handleProfiles)
	mux.HandleFunc("GET /api/scans", s.handleListScans)
	mux.HandleFunc("POST /api/scans", s.handleStartScan)
	mux.HandleFunc("GET /api/scans/{id}", s.handleScan)
	mux.HandleFunc("GET /api/scans/{id}/report", s.handleReport)
	mux.HandleFunc("GET /api/scans/{id}/graph", s.handleGraph)
	mux.HandleFunc("GET /api/rules", s.handleRules)
	mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	mux.HandleFunc("PUT /api/settings", s.handlePutSettings)
	mux.HandleFunc("GET /api/tools", s.handleTools)
	mux.HandleFunc("POST /api/tools/{name}/install", s.handleInstallTool)
	mux.HandleFunc("GET /api/license", s.handleLicense)
	mux.HandleFunc("GET /api/ai/accounts", s.handleAIAccounts)
	mux.HandleFunc("POST /api/ai/accounts", s.handleCreateAIAccount)
	mux.HandleFunc("PUT /api/ai/accounts/{id}", s.handleUpdateAIAccount)
	mux.HandleFunc("DELETE /api/ai/accounts/{id}", s.handleDeleteAIAccount)
	mux.HandleFunc("POST /api/ai/accounts/{id}/test", s.handleTestAIAccount)
	mux.HandleFunc("PUT /api/ai/autopilot", s.handleAutopilot)
	mux.HandleFunc("POST /api/ai/chat", s.handleAIChat)
	mux.HandleFunc("GET /api/scans/{id}/reviews", s.handleScanReviews)
	mux.HandleFunc("POST /api/scans/{id}/review", s.handleStartReview)
	mux.HandleFunc("GET /api/jobs", s.handleJobs)
	mux.HandleFunc("GET /api/jobs/{id}", s.handleJob)
	// Everything not claimed above is the SPA. The static handler answers
	// /api/ paths with a JSON 404 rather than the app shell, so a mistyped
	// endpoint fails as an API call instead of returning HTML with status 200.
	mux.Handle("/", s.staticHandler())

	return requireLoopbackHost(securityHeaders(mux))
}
