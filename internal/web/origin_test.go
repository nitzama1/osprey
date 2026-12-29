package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// originGuarded is the guard as it is wired in web.go, over a handler that
// records whether the request reached it. What matters is reaching the
// handler: a rejected request whose side effect already happened would be a
// guard in name only.
func originGuarded(t *testing.T) (http.Handler, *bool) {
	t.Helper()
	reached := false
	return requireLoopbackHost(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	})), &reached
}

func post(t *testing.T, h http.Handler, contentType, origin string) (int, bool) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7777/api/scans", strings.NewReader("{}"))
	req.Host = "127.0.0.1:7777"
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Code == http.StatusOK
}

// The attack the Host check does not touch: a page on another site POSTs here
// with a content type that needs no preflight, so the browser sends the request
// before any CORS decision is made. The response is unreadable to the attacker
// and irrelevant - measured on the shipped binary before this guard existed,
// every one of these returned 202 with a job id, having started a scan of the
// user's AWS account.
func TestACrossSitePostCannotStartAScan(t *testing.T) {
	// The three content types a form or fetch can send without a preflight.
	for _, ct := range []string{
		"text/plain",
		"application/x-www-form-urlencoded",
		"multipart/form-data",
		"application/json",
	} {
		h, reached := originGuarded(t)
		code, _ := post(t, h, ct, "https://evil.test")
		if code != http.StatusForbidden {
			t.Errorf("%s: status = %d, want %d", ct, code, http.StatusForbidden)
		}
		if *reached {
			t.Errorf("%s: the request reached the handler, so the scan started anyway", ct)
		}
	}
}

// A page served by the console itself must keep working, or the guard has
// closed the product rather than the hole. Both spellings the console can be
// reached by count, and so does a port that is not the default.
func TestTheConsolesOwnOriginIsAccepted(t *testing.T) {
	for _, origin := range []string{
		"http://127.0.0.1:7777",
		"http://localhost:7777",
		"http://127.0.0.1:9123",
		"http://[::1]:7777",
	} {
		h, reached := originGuarded(t)
		code, ok := post(t, h, "application/json", origin)
		if !ok || !*reached {
			t.Errorf("origin %s: status = %d, reached = %v, want the request through", origin, code, *reached)
		}
	}
}

// curl, the CLI and an address-bar navigation send no Origin at all. Demanding
// one would break every non-browser client to defend against browsers, which
// are the only clients that send it.
func TestARequestWithNoOriginIsStillAccepted(t *testing.T) {
	h, reached := originGuarded(t)
	code, ok := post(t, h, "application/json", "")
	if !ok || !*reached {
		t.Fatalf("status = %d, reached = %v, want the request through", code, *reached)
	}
}

// "null" is what a sandboxed frame or a file:// page sends. It is a value, not
// an absence, and treating it as one would hand the bypass to anything that can
// get itself framed.
func TestAnOpaqueOrHostilelySchemedOriginIsRefused(t *testing.T) {
	for _, origin := range []string{
		"null",
		"file://",
		"chrome-extension://abcdefghijklmnop",
		"http://127.0.0.1.evil.test",
		"http://evil.test",
		"https://localhost.evil.test",
	} {
		h, reached := originGuarded(t)
		code, _ := post(t, h, "application/json", origin)
		if code != http.StatusForbidden || *reached {
			t.Errorf("origin %q: status = %d, reached = %v, want it refused", origin, code, *reached)
		}
	}
}

// The older half must still hold: a rebound DNS name reaches the listener with
// the attacker's hostname in Host and no Origin at all.
func TestAReboundHostIsStillRefusedWithoutAnOrigin(t *testing.T) {
	h, reached := originGuarded(t)
	req := httptest.NewRequest(http.MethodGet, "http://osprey.evil.test/api/settings", nil)
	req.Host = "osprey.evil.test"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden || *reached {
		t.Fatalf("status = %d, reached = %v, want it refused", rec.Code, *reached)
	}
}
