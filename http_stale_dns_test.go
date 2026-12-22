package main

import (
	"context"
	"errors"
	"net"
	"strconv"
	"testing"
	"time"
)

// TestDialProbeAddrStaleDNSFallback pins the HTTP stale-DNS fallback:
// ICMP/TCP probes survive a dead resolver through defaultDNS's last good
// address; HTTP sensors used to dial the system resolver on every new
// connection and would false-down hostname sensors on the next
// idle-connection recycle. dialProbeAddr now serves the same fallback
// (single IPv4, the TCP shape); IP literals bypass it; no cache entry +
// resolver down = no fallback (the dial fails as before).
// History: docs/DECISIONS.md → http-stale-dns-fallback
func TestDialProbeAddrStaleDNSFallback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	defer ln.Close()
	addr := "down.example:" + strconv.Itoa(port)

	oldResolve := defaultDNS.resolve
	defaultDNS.resolve = func(context.Context, string, time.Duration) (*net.IPAddr, error) {
		return nil, errors.New("injected: resolver down")
	}
	t.Cleanup(func() { defaultDNS.resolve = oldResolve })

	// 1. Resolver down + young stale entry: the dial lands on the cached IP.
	defaultDNS.mu.Lock()
	defaultDNS.cache["down.example"] = dnsCacheEntry{
		ip:      net.ParseIP("127.0.0.1"),
		expires: time.Now().Add(-time.Minute), // expired but within staleMax
	}
	defaultDNS.mu.Unlock()
	t.Cleanup(func() {
		defaultDNS.mu.Lock()
		delete(defaultDNS.cache, "down.example")
		defaultDNS.mu.Unlock()
	})

	_, conn, err := dialProbeAddr(context.Background(), addr)
	if err != nil {
		t.Fatalf("stale-DNS fallback dial failed: %v", err)
	}
	conn.Close()

	// 2. Control: no cache entry + resolver down: no fallback, dial fails.
	defaultDNS.mu.Lock()
	delete(defaultDNS.cache, "down.example")
	defaultDNS.mu.Unlock()
	if _, _, err := dialProbeAddr(context.Background(), addr); err == nil {
		t.Fatal("dial with resolver down and no cache entry succeeded, want failure (no fallback)")
	}

	// 3. IP literal control: the resolver is never consulted.
	if _, conn, err := dialProbeAddr(context.Background(), "127.0.0.1:"+strconv.Itoa(port)); err != nil {
		t.Fatalf("IP literal dial failed with resolver down: %v", err)
	} else {
		conn.Close()
	}
}
