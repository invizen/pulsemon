package main

import (
	"net/http/httptest"
	"testing"
)

// m2 pins: host/IP parser hygiene.

func TestSplitHostPortLenientTrailingText(t *testing.T) {
	for _, c := range []struct {
		in, host, port string
		has            bool
	}{
		{"[::1]", "::1", "", false},
		{"[::1]:9299", "::1", "9299", true},
		{"[::1].evil.com", "[::1].evil.com", "", false},
		{"[localhost]evil.com", "[localhost]evil.com", "", false},
	} {
		h, p, has := splitHostPortLenient(c.in)
		if h != c.host || p != c.port || has != c.has {
			t.Errorf("splitHostPortLenient(%q) = (%q,%q,%v); want (%q,%q,%v)", c.in, h, p, has, c.host, c.port, c.has)
		}
	}
}

// The practical consequence: a malformed bracket host must not read as an
// IP literal / localhost (setupHostSafe) nor match an allowlist entry.
func TestMalformedBracketHostNotTreatedAsLiteral(t *testing.T) {
	for _, h := range []string{"[::1].evil.com", "[localhost]evil.com", "[::1].evil.com:9299"} {
		if setupHostSafe(h) {
			t.Errorf("setupHostSafe(%q) = true; the clipped 'literal' must not open the surface", h)
		}
	}
	s := &Server{allowedHosts: []string{"::1", "localhost"}}
	for _, h := range []string{"[::1].evil.com", "[localhost]evil.com"} {
		if s.hostAllowed(h) {
			t.Errorf("hostAllowed(%q) matched a clipped entry", h)
		}
	}
	if !setupHostSafe("[::1]:9299") || !s.hostAllowed("[::1]:9299") {
		t.Error("well-formed bracketed literal regressed")
	}
}

// ClientIP/trustedPeer/throttleKey share one parser: zoned peers and
// bracketed portless hops are accepted everywhere.
func TestClientIPZonedAndBracketedHops(t *testing.T) {
	t.Setenv("PULSEMON_TRUSTED_PROXIES", "fe80::/10, 127.0.0.1")
	a := NewAuthState(nil)

	if !a.trustedPeer("fe80::1%eth0") {
		t.Error("trustedPeer must accept a zoned IPv6 peer inside a trusted CIDR")
	}
	if a.trustedPeer("2001:db8::9%eth0") {
		t.Error("zoned peer outside the CIDRs must stay untrusted")
	}
	// zoned trusted peer: the XFF client is honored
	r := xffReq("[fe80::1%eth0]:999", "203.0.113.7")
	if got := a.ClientIP(r); got != "203.0.113.7" {
		t.Errorf("zoned trusted peer: ClientIP = %q, want the XFF client", got)
	}
	// bracketed portless hop
	r = xffReq("127.0.0.1:999", "[2001:db8::1]")
	if got := a.ClientIP(r); got != "2001:db8::1" {
		t.Errorf("bracketed portless hop: ClientIP = %q, want 2001:db8::1", got)
	}
	// zoned hop in XFF is accepted, zone dropped
	r = xffReq("127.0.0.1:999", "fe80::5%eth0")
	if got := a.ClientIP(r); got != "fe80::5" {
		t.Errorf("zoned hop: ClientIP = %q, want fe80::5", got)
	}
	// unparseable still fails closed to the peer
	r = httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("X-Forwarded-For", "198.51.100.7,[nope]")
	if got := a.ClientIP(r); got != "127.0.0.1" {
		t.Errorf("unparseable hop: ClientIP = %q, want the peer", got)
	}
	// throttleKey: same parser, bracket-tolerant
	if k := throttleKey("[2001:db8::1]"); k != "2001:db8::" {
		t.Errorf("throttleKey(bracketed) = %q, want the /64", k)
	}
	if throttleKey("fe80::1%eth0") != throttleKey("fe80::2%wlan0") {
		t.Error("zoned addresses of one /64 must share a bucket")
	}
}
