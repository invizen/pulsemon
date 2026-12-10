package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// M13 (2026-12-10 review): a cross-host redirect hop pins EVERY vetted IP,
// not just addrs[0]; the dial hooks fall through them in order.

type pinRecordingDialer struct {
	mu    sync.Mutex
	tried []string
	// fail reports whether an address should refuse; ok conns land on a
	// local listener.
	fail   func(host string) bool
	target string
}

func (d *pinRecordingDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(addr)
	d.mu.Lock()
	d.tried = append(d.tried, host)
	d.mu.Unlock()
	if d.fail(host) {
		return nil, errors.New("connect: network is unreachable")
	}
	return (&net.Dialer{}).DialContext(ctx, network, d.target)
}

func (d *pinRecordingDialer) triedList() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.tried...)
}

// TestRedirectTargetAllowedReturnsEveryCheckedIP: dual-stack answer keeps
// both addresses in resolver order; one blocked address among them still
// refuses the whole hop (the all-addresses vetting is unchanged).
func TestRedirectTargetAllowedReturnsEveryCheckedIP(t *testing.T) {
	orig := redirectLookup
	t.Cleanup(func() { redirectLookup = orig })
	redirectLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case "dual.example":
			return []net.IPAddr{{IP: net.ParseIP("2001:db8::7")}, {IP: net.ParseIP("203.0.113.9")}}, nil
		case "poisoned.example":
			return []net.IPAddr{{IP: net.ParseIP("203.0.113.9")}, {IP: net.ParseIP("127.0.0.1")}}, nil
		}
		return nil, errors.New("nxdomain")
	}
	ips, err := redirectTargetAllowed(context.Background(), "dual.example", "orig.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 2 || !ips[0].Equal(net.ParseIP("2001:db8::7")) || !ips[1].Equal(net.ParseIP("203.0.113.9")) {
		t.Fatalf("want both vetted IPs in resolver order, got %v", ips)
	}
	if _, err := redirectTargetAllowed(context.Background(), "poisoned.example", "orig.example"); err == nil {
		t.Fatal("a loopback address among the answers must still refuse the hop")
	}
}

// TestPinnedRedirectDialFallsThroughToSecondIP: the IPv6-first answer on an
// IPv4-only host. The old pin kept only addrs[0], so the hop failed 100% of
// the time without ever trying the already-vetted IPv4 address.
func TestPinnedRedirectDialFallsThroughToSecondIP(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	d := &pinRecordingDialer{fail: func(h string) bool { return h == "2001:db8::7" }, target: ln.Addr().String()}
	orig := probeDialer
	probeDialer = d
	t.Cleanup(func() { probeDialer = orig })

	pins := &redirectPins{m: map[string][]net.IP{
		"dual.example": {net.ParseIP("2001:db8::7"), net.ParseIP("203.0.113.9")},
	}}
	ctx := context.WithValue(context.Background(), pinsKey{}, pins)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	for name, dial := range map[string]func(context.Context, string, string) (net.Conn, error){
		"probeDial": probeDial,
	} {
		d.mu.Lock()
		d.tried = nil
		d.mu.Unlock()
		conn, err := dial(ctx, "tcp", "dual.example:80")
		if err != nil {
			t.Fatalf("%s: dial failed although the second vetted IP is reachable: %v (tried %v)", name, err, d.triedList())
		}
		conn.Close()
		got := d.triedList()
		if len(got) != 2 || got[0] != "2001:db8::7" || got[1] != "203.0.113.9" {
			t.Fatalf("%s: dial order = %v, want [2001:db8::7 203.0.113.9]", name, got)
		}
	}

	// All pinned IPs failing returns the error (and never dials anything
	// outside the pinned set).
	d.fail = func(string) bool { return true }
	d.mu.Lock()
	d.tried = nil
	d.mu.Unlock()
	if _, err := probeDial(ctx, "tcp", "dual.example:80"); err == nil {
		t.Fatal("every pinned IP refused: want an error")
	}
	for _, h := range d.triedList() {
		if h != "2001:db8::7" && h != "203.0.113.9" {
			t.Fatalf("dialed %q outside the vetted pin set", h)
		}
	}

	// An unpinned host still dials the hostname through the resolver path.
	d.fail = func(string) bool { return false }
	d.mu.Lock()
	d.tried = nil
	d.mu.Unlock()
	conn, err := probeDial(ctx, "tcp", "plain.example:80")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if got := d.triedList(); len(got) != 1 || got[0] != "plain.example" {
		t.Fatalf("unpinned dial = %v, want the hostname untouched", got)
	}
}
