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
