// Package console runs osprey's local UI: an HTTP server bound to loopback and
// the window that shows it.
//
// The same server backs every front end. `osprey serve` opens it in a browser
// tab, `osprey app` opens it in an application window, and the packaged desktop
// binary opens it in the operating system's native webview — all three are the
// same process serving the same embedded SPA on 127.0.0.1. There is no second
// implementation of the UI and no second API surface, which is the only reason
// a desktop build and a browser tab cannot drift apart.
package console

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/nitzama1/osprey/internal/store"
	"github.com/nitzama1/osprey/internal/web"
)

const (
	// DefaultPort is unregistered and memorable. It is a default, not a
	// requirement: Options.Port moves it, and a busy port is walked past.
	DefaultPort = 7777
	// portAttempts is the requested port plus the next ten. Ten is enough to
	// step over other local dev servers without quietly landing somewhere the
	// user would never think to look.
	portAttempts = 11
	// shutdownGrace bounds the wait for in-flight requests when the window
	// closes. A scan runs in its own goroutine and is not a request, so the
	// only thing being waited on is a response already being written.
	shutdownGrace = 5 * time.Second
	// probeTimeout bounds the check for an already-running console. It is a
	// loopback request against a process on this machine: if it has not
	// answered in this long, it is not going to.
	probeTimeout = 750 * time.Millisecond
)

// Options configures a console session.
type Options struct {
	// Store is the local database the UI reads and scans write to.
	Store *store.Store
	// Version is shown in the UI's footer and health endpoint.
	Version string
	// Port is the first port tried; zero selects DefaultPort.
	Port int
}

func (o Options) port() int {
	if o.Port > 0 {
		return o.Port
	}
	return DefaultPort
}

// Session is a running local console.
type Session struct {
	// URL is where the UI is served. It always names 127.0.0.1 by literal.
	URL string
	// Port is the port actually bound, which differs from the requested one
	// when that was busy.
	Port int

	ln  net.Listener
	srv *http.Server
}

// Start binds the loopback listener and prepares the server. It does not serve
// until Serve is called, so a caller can print the URL — and fail on a port
// conflict — before anything can connect.
func Start(opts Options) (*Session, error) {
	if opts.Store == nil {
		return nil, errors.New("console: no store")
	}
	requested := opts.port()
	if requested < 1 || requested > 65535 {
		return nil, fmt.Errorf("console: invalid port %d: want 1-65535", requested)
	}

	handler, err := web.New(web.Options{Store: opts.Store, Version: opts.Version})
	if err != nil {
		return nil, err
	}
	ln, err := listenLoopback(requested)
	if err != nil {
		return nil, err
	}

	port := ln.Addr().(*net.TCPAddr).Port
	return &Session{
		URL:  "http://127.0.0.1:" + strconv.Itoa(port),
		Port: port,
		ln:   ln,
		srv: &http.Server{
			Handler: handler,
			// The client is a browser on this machine, so a slow header is a
			// bug or a port scanner, never a distant network.
			ReadHeaderTimeout: 10 * time.Second,
		},
	}, nil
}

// Serve blocks until the session is shut down. A closed server is reported as
// success: shutdown is how a session is supposed to end.
func (s *Session) Serve() error {
	if err := s.srv.Serve(s.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("console: serve: %w", err)
	}
	return nil
}

// Shutdown drains in-flight requests and stops the server.
func (s *Session) Shutdown(ctx context.Context) error {
	// The deadline must not derive from a cancelled context, or Shutdown would
	// return instantly and drop a response mid-write.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownGrace)
	defer cancel()
	if err := s.srv.Shutdown(ctx); err != nil {
		return fmt.Errorf("console: shutdown: %w", err)
	}
	return nil
}

// Run serves until ctx is cancelled, then shuts down. It is the whole lifecycle
// for a caller that has no window to wait on.
func (s *Session) Run(ctx context.Context) error {
	served := make(chan error, 1)
	go func() { served <- s.Serve() }()

	select {
	case err := <-served:
		return err
	case <-ctx.Done():
		return s.Shutdown(ctx)
	}
}

// listenLoopback binds 127.0.0.1 on the first free port in the window starting
// at first. The address is a literal, never a hostname and never the wildcard:
// binding 0.0.0.0 would publish the user's cloud inventory to their network.
func listenLoopback(first int) (net.Listener, error) {
	var lastErr error
	for p := first; p < first+portAttempts && p <= 65535; p++ {
		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
		if err == nil {
			return ln, nil
		}
		lastErr = err
	}
	last := min(first+portAttempts-1, 65535)
	return nil, fmt.Errorf("console: no free port in %d-%d: %w (choose another with --port)",
		first, last, lastErr)
}

// Existing reports the URL of a console already serving on this machine, so a
// second launch opens another window instead of a second server fighting for
// the same database. The whole port window is probed, because the running
// instance may itself have been pushed off the default port.
//
// It is an osprey health endpoint or nothing: some other service on 7777 must
// not be mistaken for the console and handed the user's window.
func Existing(ctx context.Context, port int) (string, bool) {
	if port <= 0 {
		port = DefaultPort
	}
	client := &http.Client{Timeout: probeTimeout}
	for p := port; p < port+portAttempts && p <= 65535; p++ {
		url := "http://127.0.0.1:" + strconv.Itoa(p)
		if healthy(ctx, client, url) {
			return url, true
		}
	}
	return "", false
}

func healthy(ctx context.Context, client *http.Client, url string) bool {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+"/api/health", nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	// The health endpoint identifies osprey; a 200 from something else on the
	// port would not carry this header.
	return resp.StatusCode == http.StatusOK &&
		resp.Header.Get("X-Osprey") != ""
}
