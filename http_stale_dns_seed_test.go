package main

// Regression pin for M-2 (http-stale-dns-cache-seed): a successful HTTP dial
// by hostname must seed the stale-DNS cache (so a host monitored ONLY by HTTP
// has a fallback address), hasEntry must report exactly the entries
// resolveICMP would serve, and a cached entry must cap the first dial at half
// the probe budget so a hanging resolver leaves room for the fallback.

import (
	"context"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

// capturingDialer connects to the loopback listener like loopbackDialer but
// records the context deadline the dial was handed, so a pin can assert the
// half-budget cap.
type capturingDialer struct {
	mu sync.Mutex
	dl time.Time
}

func (d *capturingDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if dl, ok := ctx.Deadline(); ok {
		d.mu.Lock()
		d.dl = dl
		d.mu.Unlock()
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
}

func (d *capturingDialer) deadline() time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.dl
}

func (d *capturingDialer) reset() {
	d.mu.Lock()
	d.dl = time.Time{}
	d.mu.Unlock()
}

func staleDnsSeedListener(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
}

func TestDialHostnameSeedsStaleCache(t *testing.T) {
	port := staleDnsSeedListener(t)
	host := "seedhost-pulsemon-test.invalid"

	defaultDNS.mu.Lock()
	delete(defaultDNS.cache, host)
	defaultDNS.mu.Unlock()
	t.Cleanup(func() {
		defaultDNS.mu.Lock()
		delete(defaultDNS.cache, host)
		defaultDNS.mu.Unlock()
	})

	oldDialer := probeDialer
	probeDialer = loopbackDialer{}
	t.Cleanup(func() { probeDialer = oldDialer })

	if _, _, err := dialProbeAddr(context.Background(), host+":"+port); err != nil {
		t.Fatalf("hostname dial failed: %v", err)
	}

	defaultDNS.mu.RLock()
	e, ok := defaultDNS.cache[host]
	defaultDNS.mu.RUnlock()
	if !ok {
		t.Fatal("stale-DNS cache not seeded after a successful hostname dial (HTTP-only host would have no fallback)")
	}
	if !e.ip.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("seeded IP %v, want 127.0.0.1", e.ip)
	}
}

func TestDNSResolverHasEntry(t *testing.T) {
	d := newDNSResolver()
	host := "hasentry-pulsemon-test.invalid"

	if d.hasEntry(host) {
		t.Fatal("absent entry reported present")
	}
	set := func(expires time.Duration) {
		d.mu.Lock()
		d.cache[host] = dnsCacheEntry{ip: net.ParseIP("10.0.0.1"), expires: time.Now().Add(expires)}
		d.mu.Unlock()
	}
	set(time.Minute) // fresh
	if !d.hasEntry(host) {
		t.Fatal("fresh entry not reported present")
	}
	set(-time.Second) // expired but within staleMax
	if !d.hasEntry(host) {
		t.Fatal("expired-within-staleMax entry not reported present (the fallback would serve it)")
	}
	set(-d.staleMax - time.Minute) // expired past the staleness window
	if d.hasEntry(host) {
		t.Fatal("expired-past-staleMax entry reported present; reserve would be wasted")
	}
}

func TestDialHostnameHalfBudgetWhenCached(t *testing.T) {
	port := staleDnsSeedListener(t)
	const budget = 10 * time.Second
	ctx := context.WithValue(context.Background(), probeTimeoutKey{}, budget)

	oldDialer := probeDialer
	cap := &capturingDialer{}
	probeDialer = cap
	t.Cleanup(func() { probeDialer = oldDialer })

	// Capped arm: a usable cached entry exists, so the first dial is capped
	// at budget/2 and the fallback keeps the rest.
	cachedHost := "cachedhost-pulsemon-test.invalid"
	defaultDNS.mu.Lock()
	defaultDNS.cache[cachedHost] = dnsCacheEntry{ip: net.ParseIP("127.0.0.1"), expires: time.Now().Add(-time.Second)}
	defaultDNS.mu.Unlock()
	t.Cleanup(func() {
		defaultDNS.mu.Lock()
		delete(defaultDNS.cache, cachedHost)
		defaultDNS.mu.Unlock()
	})

	cap.reset()
	start := time.Now()
	if _, _, err := dialProbeAddr(ctx, cachedHost+":"+port); err != nil {
		t.Fatalf("capped-arm dial failed: %v", err)
	}
	if got := cap.deadline().Sub(start); got < budget/2-time.Second || got > budget/2+time.Second {
		t.Fatalf("cached-arm dial deadline %v from start, want ~%v (budget/2)", got, budget/2)
	}

	// Uncapped control: no cached entry, so the first dial gets the full
	// budget (dial-first order is unchanged).
	plainHost := "plainhost-pulsemon-test.invalid"
	defaultDNS.mu.Lock()
	delete(defaultDNS.cache, plainHost)
	defaultDNS.mu.Unlock()

	cap.reset()
	start = time.Now()
	if _, _, err := dialProbeAddr(ctx, plainHost+":"+port); err != nil {
		t.Fatalf("uncapped-arm dial failed: %v", err)
	}
	if got := cap.deadline().Sub(start); got < budget-time.Second || got > budget+time.Second {
		t.Fatalf("uncapped-arm dial deadline %v from start, want ~%v (full budget)", got, budget)
	}
}
