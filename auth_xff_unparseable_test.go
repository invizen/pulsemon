package main

import (
	"net/http/httptest"
	"testing"
)

// TestClientIPXFFUnparseableHop pins the M7 fix: the right-to-left XFF walk
// strips a per-hop port before parsing and BREAKS at a hop that still won't
// parse. Pre-fix, net.ParseIP(nil) on a hop like "203.0.113.5:54321"
// (Azure App Gateway / IIS ARR), "[2001:db8::1]:1234", or "unknown" made
// the loop continue LEFTWARD into the client-supplied prefix — an attacker
// behind a port-emitting proxy could rotate a spoofed IP there to dodge
// the per-IP login throttle.
// History: docs/DECISIONS.md → xff-unparseable-hop.
func TestClientIPXFFUnparseableHop(t *testing.T) {
	t.Setenv("PULSEMON_TRUSTED_PROXIES", "127.0.0.1, 10.9.8.0/24")
	a := NewAuthState(nil)

	cases := []struct {
		name string
		xff  string
		want string
	}{
		// The port-carrying hops the finding names: pre-fix ParseIP
		// returned nil and the walk continued leftward (falling through
		// to the peer), so the real client was never attributed.
		{"ipv4WithPort", "203.0.113.5:54321", "203.0.113.5"},
		{"ipv6WithPort", "[2001:db8::1]:1234", "2001:db8::1"},
		// Unparseable hop: the walk stops and fails closed to the peer —
		// the spoofed value left of the hop must never be returned.
		{"unparseableFailsClosedToPeer", "198.51.100.7,unknown", "127.0.0.1"},
		{"bogusPortFailsClosedToPeer", "198.51.100.7,not-an-ip:99", "127.0.0.1"},
		// Positive controls: the plain walk is unchanged by the fix.
		{"plainIPv4Hop", "203.0.113.7", "203.0.113.7"},
		{"plainIPv6Hop", "2001:db8::1", "2001:db8::1"},
		{"trustedHopInChain", "203.0.113.7,10.9.8.5", "203.0.113.7"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := xffReq("127.0.0.1:999", c.xff)
			if got := a.ClientIP(r); got != c.want {
				t.Fatalf("ClientIP(XFF=%q) = %q, want %q", c.xff, got, c.want)
			}
		})
	}

	// Multi-line XFF (HAProxy-style append: the client controls the
	// FIRST line): the join+strip interaction must attribute the
	// port-carrying hop, not fall through to the peer.
	t.Run("multilineXFFPortHop", func(t *testing.T) {
		r := httptest.NewRequest("POST", "/api/auth/login", nil)
		r.RemoteAddr = "127.0.0.1:999"
		r.Header.Set("X-Forwarded-For", "10.9.8.5")
		r.Header.Add("X-Forwarded-For", "203.0.113.5:54321")
		if got := a.ClientIP(r); got != "203.0.113.5" {
			t.Fatalf("ClientIP(multi-line XFF) = %q, want 203.0.113.5", got)
		}
	})

	// Untrusted peer: the header stays IGNORED (the fix must not loosen
	// the untrusted path) — a spoofed+unparseable chain still resolves
	// to the peer.
	t.Run("untrustedPeerStaysIgnored", func(t *testing.T) {
		xffMisconfigWarned.Store(false)
		_ = captureLog(t)
		b := NewAuthState(nil) // no trusted proxies
		if got := b.ClientIP(xffReq("203.0.113.5:1234", "198.51.100.7,unknown")); got != "203.0.113.5" {
			t.Fatalf("ClientIP(untrusted peer) = %q, want peer 203.0.113.5 (XFF must stay ignored)", got)
		}
	})
}
