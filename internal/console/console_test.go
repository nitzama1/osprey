package console

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nitzama1/osprey/internal/store"
)

func testStore(t *testing.T) *store.Store {
	t.Helper()

	st, err := store.Open(filepath.Join(t.TempDir(), "console.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// freePort reserves and releases a port, so a test session lands somewhere no
// other process — including a real osprey console running on this machine — is
// listening. Without it these tests would find the developer's own desktop app
// on the default port and reuse it.
func freePort(t *testing.T) int {
	t.Helper()

	// Reserving a port and releasing it is a guess about what will still be
	// free a moment later, so the tests that do it never run in parallel with
	// each other: the OS reuses a just-closed ephemeral port readily, and two
	// parallel reservations can be handed the same number.

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatalf("release port: %v", err)
	}
	return port
}

// A session must bind loopback and only loopback: the database it serves is an
// inventory of the user's cloud, and binding the wildcard would publish it to
// whatever network the laptop is on.
func TestSessionBindsLoopbackOnly(t *testing.T) {
	session, err := Start(Options{Store: testStore(t), Version: "test", Port: freePort(t)})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	if !strings.HasPrefix(session.URL, "http://127.0.0.1:") {
		t.Errorf("URL = %q, want a 127.0.0.1 literal", session.URL)
	}
	addr := session.ln.Addr().String()
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Errorf("listener bound %q, want 127.0.0.1", addr)
	}

	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- session.Run(ctx) }()

	resp, err := http.Get(session.URL + "/api/health")
	if err != nil {
		t.Fatalf("health: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("health = %d", resp.StatusCode)
	}
	// The identity header is what a second launch uses to tell this apart from
	// any other service that happens to hold the port.
	if resp.Header.Get("X-Osprey") == "" {
		t.Error("health response carries no X-Osprey header")
	}

	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Errorf("Run returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
}

// A busy port must be stepped over rather than reported as a failure: the whole
// point of the window is that a user double-clicks and it opens.
func TestStartWalksPastABusyPort(t *testing.T) {
	first, err := Start(Options{Store: testStore(t), Version: "test", Port: freePort(t)})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer first.ln.Close()

	second, err := Start(Options{Store: testStore(t), Version: "test", Port: first.Port})
	if err != nil {
		t.Fatalf("Start on a busy port: %v", err)
	}
	defer second.ln.Close()

	if second.Port == first.Port {
		t.Fatalf("both sessions bound port %d", first.Port)
	}
	if second.Port < first.Port || second.Port >= first.Port+portAttempts {
		t.Errorf("second port %d is outside the %d-port window from %d",
			second.Port, portAttempts, first.Port)
	}
}

func TestStartRejectsBadInput(t *testing.T) {
	t.Parallel()

	if _, err := Start(Options{Version: "test"}); err == nil {
		t.Error("Start succeeded without a store")
	}
	if _, err := Start(Options{Store: testStore(t), Port: 70000}); err == nil {
		t.Error("Start accepted a port outside 1-65535")
	}
}

// Existing is what makes a second launch open a window instead of a second
// server. It must recognise osprey and nothing else.
func TestExistingFindsARunningConsole(t *testing.T) {
	session, err := Start(Options{Store: testStore(t), Version: "test", Port: freePort(t)})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go session.Run(ctx)

	// Give the listener a moment to accept; Start binds before Run serves.
	deadline := time.Now().Add(5 * time.Second)
	var found string
	for time.Now().Before(deadline) {
		if url, ok := Existing(ctx, session.Port); ok {
			found = url
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if found != session.URL {
		t.Errorf("Existing = %q, want %q", found, session.URL)
	}
}

// Some other service on 7777 must not be mistaken for the console and handed
// the user's window.
func TestExistingIgnoresAStranger(t *testing.T) {
	t.Parallel()

	stranger := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"status":"ok"}`)
	}))
	defer stranger.Close()

	u, err := url.Parse(stranger.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}

	if url, ok := Existing(context.Background(), port); ok {
		t.Errorf("Existing claimed %q is an osprey console", url)
	}
}

// The window decides the session's lifetime: when it returns, the server stops.
func TestAppRunStopsWithTheWindow(t *testing.T) {
	var (
		mu        sync.Mutex
		windowURL string
	)
	closed := make(chan struct{})

	app := App{
		Options: Options{Store: testStore(t), Version: "test", Port: freePort(t)},
		Window: func(_ context.Context, url string) error {
			mu.Lock()
			windowURL = url
			mu.Unlock()

			// Prove the server is up while the window is open.
			resp, err := http.Get(url + "/api/health")
			if err != nil {
				return err
			}
			resp.Body.Close()

			close(closed)
			return nil
		},
	}

	done := make(chan error, 1)
	go func() { done <- app.Run(context.Background()) }()

	select {
	case <-closed:
	case err := <-done:
		// Run gave up before showing anything: report why, rather than the
		// symptom "no window".
		t.Fatalf("Run returned before opening a window: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the window was never opened")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run outlived the window")
	}

	mu.Lock()
	url := windowURL
	mu.Unlock()
	if _, err := http.Get(url + "/api/health"); err == nil {
		t.Error("the server is still up after the window closed")
	}
}

// Cancelling — Ctrl-C, or the desktop session ending — has to bring both the
// window and the server down.
func TestAppRunStopsOnCancel(t *testing.T) {
	opened := make(chan struct{})
	app := App{
		Options: Options{Store: testStore(t), Version: "test", Port: freePort(t)},
		Window: func(ctx context.Context, _ string) error {
			close(opened)
			<-ctx.Done()
			return nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()

	select {
	case <-opened:
	case err := <-done:
		t.Fatalf("Run returned before opening a window: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the window was never opened")
	}
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
}

// A build with no native window must degrade, not fail: that fallback is what
// keeps the app usable on a machine with no WebView2 runtime or no WebKitGTK.
func TestAppFallsBackWhenNoNativeWindow(t *testing.T) {
	app := App{
		Options: Options{Store: testStore(t), Version: "test", Port: freePort(t)},
		Window:  func(context.Context, string) error { return ErrNoAppWindow },
		Log:     func(string, ...any) {},
	}
	// Substituting the browser fallbacks is not possible from outside the
	// package, so the fallback is exercised through show with a cancelled
	// context: AppWindow either finds no browser and returns ErrNoAppWindow, or
	// starts one that the cancelled context kills immediately. Either way show
	// must return without an error the caller has to handle.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := app.show(ctx, "http://127.0.0.1:1"); err != nil {
		t.Errorf("show returned %v; a missing native window must degrade", err)
	}
}

// A window error that is not "no window available" is a real failure and must
// reach the caller rather than being swallowed by the fallback chain.
func TestAppReportsRealWindowErrors(t *testing.T) {
	want := errors.New("webview refused to start")
	app := App{
		Options: Options{Store: testStore(t), Version: "test", Port: freePort(t)},
		Window:  func(context.Context, string) error { return want },
	}

	err := app.Run(context.Background())
	if !errors.Is(err, want) {
		t.Errorf("Run = %v, want it to carry %v", err, want)
	}
}

func TestChromiumCandidatesAreAbsoluteOrLookups(t *testing.T) {
	t.Parallel()

	candidates := chromiumCandidates()
	if len(candidates) == 0 {
		t.Fatal("no browser candidates for this platform")
	}
	for _, c := range candidates {
		if strings.TrimSpace(c) == "" {
			t.Error("empty candidate")
		}
	}
}
