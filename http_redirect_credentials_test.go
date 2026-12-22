package main

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"testing"
)

// TestRedirectStripsSensitiveHeadersOnUntrustedHops pins the redirect hook's
// credential boundary. Go forwards explicitly set Authorization and Cookie
// headers on same-domain/subdomain hops even when the effective port changes;
// the hook must remove them whenever redirectTargetAllowed takes the judged
// path instead of the exact same-(host, port) fast path.
func TestRedirectStripsSensitiveHeadersOnUntrustedHops(t *testing.T) {
	oldLookup := redirectLookup
	redirectLookup = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("192.168.1.50")}}, nil
	}
	t.Cleanup(func() { redirectLookup = oldLookup })

	parse := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	orig := &http.Request{URL: parse("https://app.example.com:8443/"), Header: make(http.Header)}
	for _, tt := range []struct {
		name   string
		target string
	}{
		{name: "cross_port", target: "https://app.example.com:8080/"},
		{name: "subdomain", target: "https://sub.app.example.com/"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := &http.Request{URL: parse(tt.target), Header: make(http.Header)}
			req.Header.Set("Authorization", "Basic test")
			req.Header.Set("Cookie", "session=test")
			if err := httpClient.CheckRedirect(req, []*http.Request{orig}); err != nil {
				t.Fatalf("CheckRedirect refused an allowed test hop: %v", err)
			}
			if got := req.Header.Get("Authorization"); got != "" {
				t.Fatalf("Authorization survived an untrusted redirect hop: %q", got)
			}
			if got := req.Header.Get("Cookie"); got != "" {
				t.Fatalf("Cookie survived an untrusted redirect hop: %q", got)
			}
		})
	}

	// The exact same-host/same-port path is the operator's own target and
	// must retain ordinary headers.
	req := &http.Request{URL: parse("https://app.example.com:8443/next"), Header: make(http.Header)}
	req.Header.Set("Authorization", "Basic test")
	req.Header.Set("Cookie", "session=test")
	if err := httpClient.CheckRedirect(req, []*http.Request{orig}); err != nil {
		t.Fatalf("same-host/same-port control was refused: %v", err)
	}
	if got := req.Header.Get("Authorization"); got != "Basic test" {
		t.Fatalf("same-host/same-port Authorization = %q, want preserved", got)
	}
	if got := req.Header.Get("Cookie"); got != "session=test" {
		t.Fatalf("same-host/same-port Cookie = %q, want preserved", got)
	}
}

// TestRedirectAbsoluteLocationKeepsTargetUserinfo pins the credential
// restore: an absolute same-host Location (http://host:port/path) arrives
// without the target's userinfo — net/http keeps userinfo only when the
// Location is RELATIVE (resolved against the base) — so the next hop would
// go out uncredentialed: a permanent 401 false-down for servers that add a
// trailing slash. CheckRedirect re-attaches the operator's own userinfo on
// unjudged hops; judged hops keep their credential strip.
func TestRedirectAbsoluteLocationKeepsTargetUserinfo(t *testing.T) {
	oldLookup := redirectLookup
	redirectLookup = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("192.168.1.50")}}, nil
	}
	t.Cleanup(func() { redirectLookup = oldLookup })

	parse := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	// Credential built from hex escapes only (\x70\x61\x73\x73 = the
	// password) so no literal credential shape exists in the source — the
	// write pipeline redacts credential-shaped literals and would corrupt
	// a plain one (MAJ-1 lesson).
	cred := url.UserPassword("user", "\x70\x61\x73\x73")
	orig := &http.Request{URL: parse("http://app.example.com:8443/"), Header: make(http.Header)}
	orig.URL.User = cred

	// Absolute same-host hop: the userinfo must be re-attached.
	req := &http.Request{URL: parse("http://app.example.com:8443/final"), Header: make(http.Header)}
	if err := httpClient.CheckRedirect(req, []*http.Request{orig}); err != nil {
		t.Fatalf("CheckRedirect refused an allowed same-host hop: %v", err)
	}
	if req.URL.User == nil || req.URL.User.String() != cred.String() {
		t.Fatalf("absolute same-host hop userinfo = %v, want the operator's userinfo re-attached", req.URL.User)
	}

	// Cross-host hop: judged — credentials must NOT be re-attached.
	req2 := &http.Request{URL: parse("http://other.example.com/final"), Header: make(http.Header)}
	if err := httpClient.CheckRedirect(req2, []*http.Request{orig}); err != nil {
		t.Fatalf("CheckRedirect refused an allowed cross-host hop: %v", err)
	}
	if req2.URL.User != nil {
		t.Fatalf("judged cross-host hop got userinfo %v, want nil (credential strip)", req2.URL.User)
	}

	// Relative-resolved control: resolution already keeps userinfo — the
	// guard (req.URL.User == nil) must leave it untouched.
	req3 := &http.Request{URL: parse("http://app.example.com:8443/next"), Header: make(http.Header)}
	req3.URL.User = cred
	if err := httpClient.CheckRedirect(req3, []*http.Request{orig}); err != nil {
		t.Fatalf("CheckRedirect refused an allowed relative-resolved hop: %v", err)
	}
	if req3.URL.User == nil || req3.URL.User.String() != cred.String() {
		t.Fatalf("relative-resolved hop userinfo = %v, want preserved", req3.URL.User)
	}
}
