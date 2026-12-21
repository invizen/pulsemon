package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func TestCertHostKeyNormalizesDefaultPort(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{"https://Example.COM", "https://example.com:443"},
		{"https://example.com:443", "https://example.com:443"},
		{"http://example.com", "http://example.com:80"},
		{"http://example.com:80", "http://example.com:80"},
		{"https://example.com:8443", "https://example.com:8443"},
		{"https://[::1]", "https://[::1]:443"},
	}
	for _, tc := range tests {
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", tc.raw, err)
		}
		if got := certHostKey(u); got != tc.want {
			t.Errorf("certHostKey(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestProbeHTTPDrainExactCapReusesConn(t *testing.T) {
	body := bytes.Repeat([]byte("x"), drainBodyCap)
	if len(body) != drainBodyCap {
		t.Fatal("fixture must be exactly drainBodyCap bytes")
	}
	var newConns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		if fl != nil {
			fl.Flush() // force a chunked response (ContentLength = -1)
		}
		_, _ = w.Write(body)
		if fl != nil {
			fl.Flush()
		}
		// Keep EOF pending after the exact-cap bytes. A cap-only drain stops
		// before this read; cap+1 observes EOF and permits connection reuse.
		time.Sleep(100 * time.Millisecond)
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	t.Cleanup(func() {
		rt := httpClient.Transport.(uaRoundTripper)
		rt.base.(*http.Transport).CloseIdleConnections()
		rt.fresh.(*http.Transport).CloseIdleConnections()
	})

	ct := newCertTracker()
	for i := 0; i < 2; i++ {
		if res := probeHTTP(context.Background(), srv.URL, 5*time.Second, ct); res.Lost {
			t.Fatalf("probe %d lost: %v", i+1, res.Err)
		}
	}
	if got := newConns.Load(); got != 1 {
		t.Fatalf("server saw %d new connections over two exact-cap probes, want 1 (the second must reuse the drained connection)", got)
	}
}

func TestCanaryTargetRejectsMappedIPv6(t *testing.T) {
	f := newCanaryFixture(t, false)
	for _, mapped := range []string{"::ffff:192.0.2.1", "::ffff:c000:201"} {
		if err := f.db.SetSetting(canaryTargetSetting, mapped); err != nil {
			t.Fatal(err)
		}
		if got := f.pw.canaryTarget(context.Background()); got == nil || got.String() != "192.168.1.1" {
			t.Errorf("canaryTarget with %q = %v, want derived gateway 192.168.1.1", mapped, got)
		}
	}
	if err := f.db.SetSetting(canaryTargetSetting, "10.9.8.7"); err != nil {
		t.Fatal(err)
	}
	if got := f.pw.canaryTarget(context.Background()); got == nil || got.String() != "10.9.8.7" {
		t.Fatalf("valid IPv4 canary target = %v, want 10.9.8.7", got)
	}
}

func TestParseVerPrereleaseStrict(t *testing.T) {
	bad := []string{
		"v1.2.3-",
		"v1.2.3-alpha..1",
		"v1.2.3-.alpha",
		"v1.2.3--1",
		"v1.2.3-+1",
		"v1.2.3-alpha.+build",
		"v1.2.3-alpha_beta",
	}
	for _, s := range bad {
		if v := parseVer(s); v.ok {
			t.Errorf("parseVer(%q) accepted as %+v", s, v)
		}
	}
	for _, s := range []string{"v1.2.3-beta", "v1.2.3-alpha-beta", "v1.2.3-rc.1", "v1.2.3+build5", "v1.2.3-rc1+build5"} {
		if v := parseVer(s); !v.ok {
			t.Errorf("parseVer(%q) rejected a valid control", s)
		}
	}
}

func TestComparePreReleaseStrict(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"-1", "2", 1}, // signed identifiers are alphanumeric, not numeric
		{"+1", "2", 1},
		{"99999999999999999999", "100000000000000000000", -1}, // no int64 overflow fallback
		{"2", "10", -1},
		{"alpha", "beta", -1},
		{"rc.1", "rc.2", -1},
		{"alpha", "alpha.1", -1},
		{"1", "1", 0},
	}
	for _, tc := range tests {
		if got := comparePreRelease(tc.a, tc.b); got != tc.want {
			t.Errorf("comparePreRelease(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}
