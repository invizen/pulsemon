package main

import (
	"net/http/httptest"
	"testing"
)

// M4 pins: X-Forwarded-Proto must be read the way X-Forwarded-For is read —
// rightmost token across ALL header lines. r.Header.Get (first line only)
// reads the CLIENT-CONTROLLED value behind an appending proxy (HAProxy,
// Envoy, chained), which (1) downgraded the Secure cookie flag (pinned for
// the session's 30-day life) and (2) broke the CSRF scheme gate — a
// legitimate "http, https" chain 403'd every mutating request, while a
// spoofed first line could masquerade the scheme.

func TestForwardedProtoRightmostAcrossLines(t *testing.T) {
	cases := []struct {
		name  string
		lines []string
		want  string
	}{
		{"absent", nil, ""},
		{"single", []string{"https"}, "https"},
		{"appended-lines", []string{"http", "https"}, "https"},
		{"comma-joined", []string{"http, https"}, "https"},
		{"mixed", []string{"https", "http, https"}, "https"},
		{"trailing-comma", []string{"http,"}, "http"},
		{"client-spoof-first", []string{"https", "http"}, "http"},
		{"blank-rightmost", []string{"http, "}, "http"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "http://example.com/", nil)
			for _, l := range tc.lines {
				r.Header.Add("X-Forwarded-Proto", l)
			}
			if got := forwardedProto(r); got != tc.want {
				t.Errorf("forwardedProto(%v) = %q, want %q", tc.lines, got, tc.want)
			}
		})
	}
}

func TestCookieSecureAppendProxy(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	srv.auth.trustedProxies = parseTrustedProxies("192.0.2.0/24")

	// Client line first, trusted proxy's appended line last (HAProxy).
	r := httptest.NewRequest("GET", "http://example.com/", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Add("X-Forwarded-Proto", "http")  // client-controlled
	r.Header.Add("X-Forwarded-Proto", "https") // proxy-appended
	if !srv.cookieSecure(r) {
		t.Error("cookieSecure must honor the trusted proxy's appended line (pre-fix: first line 'http' -> non-Secure cookie)")
	}

	// Untrusted peer: the header is ignored entirely (fail closed).
	r2 := httptest.NewRequest("GET", "http://example.com/", nil)
	r2.RemoteAddr = "203.0.113.9:1234"
	r2.Header.Add("X-Forwarded-Proto", "https")
	if srv.cookieSecure(r2) {
		t.Error("cookieSecure must ignore X-Forwarded-Proto from an untrusted peer")
	}
}

func TestRequestSchemeChainedProxy(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	srv.auth.trustedProxies = parseTrustedProxies("192.0.2.0/24")

	// Chained proxy emits "http, https" on one line (client hop, then the
	// TLS hop). Pre-fix, Get+EqualFold compared the whole "http, https"
	// against "https" -> "http" -> every mutating request 403'd.
	r := httptest.NewRequest("GET", "http://example.com/", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("X-Forwarded-Proto", "http, https")
	if got := srv.requestScheme(r); got != "https" {
		t.Errorf("requestScheme = %q, want https (chained proxy 'http, https')", got)
	}

	// Untrusted peer spoofs https over plaintext: must stay "http".
	r2 := httptest.NewRequest("GET", "http://example.com/", nil)
	r2.RemoteAddr = "203.0.113.9:1234"
	r2.Header.Set("X-Forwarded-Proto", "https")
	if got := srv.requestScheme(r2); got != "http" {
		t.Errorf("requestScheme = %q for untrusted peer, want http (fail closed)", got)
	}
}
