package web

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

// contentSecurityPolicy permits exactly the origin the binary itself served.
// No external host appears here, and none may be added: the SPA has to work on
// an air-gapped laptop, so a policy that allowed a CDN would only ever hide a
// bundling mistake until the user was offline. 'unsafe-inline' is scoped to
// style-src because the bundler inlines critical CSS; script-src inherits
// default-src 'self' and therefore forbids inline script.
const contentSecurityPolicy = "default-src 'self'; " +
	"img-src 'self' data:; " +
	"style-src 'self' 'unsafe-inline'; " +
	"font-src 'self'; " +
	"connect-src 'self'; " +
	"object-src 'none'; " +
	"base-uri 'none'; " +
	"form-action 'none'; " +
	"frame-ancestors 'none'"

// securityHeaders sets the response headers on every route. There is
// deliberately no Access-Control-Allow-Origin: the API is same-origin only, and
// an absent CORS header is what makes a cross-origin fetch unreadable.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// requireLoopbackHost is the console's whole request guard, and it answers one
// question in two halves: did this request come from the console running on
// this machine? Host answers "was it addressed here", Origin answers "did it
// come from here" - and neither half is sufficient alone, so the name names
// the older half rather than the check.
//
// Host stops DNS rebinding: the listener binds 127.0.0.1, but an attacker's
// page can resolve their own domain to 127.0.0.1 and have the victim's browser
// issue same-origin requests to this server; those arrive carrying the
// attacker's hostname.
//
// Origin stops cross-site request forgery, which the Host check does not touch
// because a forged request from a page on another site carries the real,
// correct Host. No preflight protects a POST whose content type is text/plain,
// a form encoding or multipart, so until this check existed any page the user
// visited could POST /api/scans and start a scan of their AWS account. The
// response was unreadable to the attacker; the scan still ran.
func requireLoopbackHost(next http.Handler) http.Handler {
	return hostIsLocal(originIsLocal(next))
}

func hostIsLocal(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !loopbackHost(r.Host) {
			writeError(w, http.StatusForbidden,
				"request rejected: osprey only answers requests addressed to localhost")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// originIsLocal rejects a request whose browser said it came from somewhere
// else. An absent Origin is allowed: curl, the CLI and a plain address-bar
// navigation send none, and a header a browser always sets on the dangerous
// shapes is a signal to verify when present rather than to demand. "null" is
// not absent - a sandboxed frame or a file:// page sends it - so it is refused
// like any other foreign origin.
func originIsLocal(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" && !loopbackOrigin(origin) {
			writeError(w, http.StatusForbidden,
				"request rejected: osprey only answers requests from the console on this machine")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// loopbackOrigin reports whether an Origin header names a page this machine
// served. Only http and https are accepted: an extension or app scheme is not
// a page the console served, and treating an unparseable value as local would
// make the check optional for anything that fails to parse.
func loopbackOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	return loopbackHost(u.Host)
}

// loopbackHost reports whether a Host header names this machine's loopback
// interface. An empty Host is rejected: HTTP/1.1 requires one, and HTTP/2
// synthesizes it from :authority.
func loopbackHost(hostHeader string) bool {
	if hostHeader == "" {
		return false
	}
	host := hostHeader
	if h, _, err := net.SplitHostPort(hostHeader); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")

	if strings.EqualFold(host, "localhost") {
		return true
	}
	// A trailing dot is a fully-qualified "localhost." and resolves the same.
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
