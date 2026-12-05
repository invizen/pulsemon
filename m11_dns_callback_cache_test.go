package main

// m11 pins: a slow-but-healthy resolver (>500ms) must not have its
// successful background result discarded at the stale-refresh sub-budget
// boundary. Pre-fix, d.cache was written only by resolveICMP AFTER a
// caller's wait succeeded; when the resolver outlived the 500ms budget
// every caller timed out and the shared call's answer was thrown away —
// repeating the stall on every probe for the whole dnsStaleMaxAge window.
// The write now lives inside the singleflight callback (storeCache), so
// the coalesced answer lands even when all waiters left.

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// pollCachedFresh waits up to 2s for the cache to hold a fresh entry for
// target with the given IP. The shared call completes in the background;
// polling keeps the pin timing-tolerant without masking a missing write
// (the old shape never caches, so the poll always expires).
func pollCachedFresh(t *testing.T, d *dnsResolver, target string, want net.IP) bool {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		d.mu.Lock()
		e, ok := d.cache[target]
		d.mu.Unlock()
		if ok && e.ip.Equal(want) && time.Now().Before(e.expires) {
			return true
		}
		time.Sleep(25 * time.Millisecond)
	}
	return false
}

// TestSlowResolverResultCachedAfterCallerTimeout is THE m11 defect pin:
// the resolver takes 700ms — past the 500ms stale-refresh sub-budget — so
// the caller times out and serves the stale IP. The shared call still
// completes at ~700ms; its result MUST be cached by then (the callback
// write), so the next probe resolves from cache instead of repeating the
// sub-budget stall. Pre-fix shape: the cache keeps the stale entry and
// this pin fails after the 2s poll.
func TestSlowResolverResultCachedAfterCallerTimeout(t *testing.T) {
	const target = "m11-slow-resolver-pulsemon-test.invalid"
	staleIP := net.ParseIP("10.11.0.1").To4()
	freshIP := net.ParseIP("10.11.0.25").To4()
	var calls int32
	d := stubResolver(t, func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		atomic.AddInt32(&calls, 1)
		select {
		case <-time.After(700 * time.Millisecond):
			return &net.IPAddr{IP: freshIP}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	seedDNSCache(d, target, staleIP, time.Second) // expired 1s ago, inside the window

	start := time.Now()
	got, err := d.resolveICMP(context.Background(), target)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("stale fallback failed: %v", err)
	}
	if !got.Equal(staleIP) {
		t.Fatalf("caller got %v, want the stale %v served after the sub-budget", got, staleIP)
	}
	if elapsed > 700*time.Millisecond {
		t.Fatalf("caller blocked %v — the sub-budget must cap the wait (~500ms)", elapsed)
	}
	if !pollCachedFresh(t, d, target, freshIP) {
		t.Fatal("the slow resolver's successful background result was never cached: every probe repeats the 500ms stall for the whole dnsStaleMaxAge window (the m11 defect)")
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("resolver calls = %d, want 1", n)
	}
}

// TestConcurrentSlowCallersCoalesceAndCache pins the coalesced case: N
// callers whose sub-budgets all expire leave the shared call running; the
// resolver is called ONCE and its answer is still cached (one map write
// serves all N). Pre-fix: the coalesced result was discarded with every
// waiter's timeout.
func TestConcurrentSlowCallersCoalesceAndCache(t *testing.T) {
	const target = "m11-coalesce-pulsemon-test.invalid"
	staleIP := net.ParseIP("10.11.1.1").To4()
	freshIP := net.ParseIP("10.11.1.25").To4()
	var calls int32
	d := stubResolver(t, func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		atomic.AddInt32(&calls, 1)
		select {
		case <-time.After(300 * time.Millisecond):
			return &net.IPAddr{IP: freshIP}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	seedDNSCache(d, target, staleIP, time.Second)

	const n = 3
	gots := make([]net.IP, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// 40ms parent → sub-budget 20ms: every caller leaves long
			// before the resolver's 300ms answer.
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
			defer cancel()
			gots[i], errs[i] = d.resolveICMP(ctx, target)
		}(i)
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("caller %d: %v; want the stale IP served after the sub-budget", i, errs[i])
		}
		if !gots[i].Equal(staleIP) {
			t.Fatalf("caller %d: got %v, want the stale %v", i, gots[i], staleIP)
		}
	}
	if !pollCachedFresh(t, d, target, freshIP) {
		t.Fatal("the coalesced call's result was never cached (the m11 defect)")
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("resolver calls = %d, want 1 (singleflight must coalesce the %d callers)", got, n)
	}
}

// TestCallbackCacheRefusesIPv6Only is the invariant control: the IPv4-only
// caching rule survives the move into the callback — an IPv6-only answer
// surfaces as an error and is NOT cached (it would pin the loss for the
// TTL). Red only if the To4 guard in storeCache is dropped.
func TestCallbackCacheRefusesIPv6Only(t *testing.T) {
	const target = "m11-v6only-pulsemon-test.invalid"
	d := stubResolver(t, func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		return &net.IPAddr{IP: net.ParseIP("2001:db8::1")}, nil
	})
	got, err := d.resolveICMP(context.Background(), target)
	if err == nil {
		t.Fatalf("IPv6-only answer returned %v without error; the IPv4-only engine must report the loss", got)
	}
	d.mu.Lock()
	e, ok := d.cache[target]
	d.mu.Unlock()
	if ok && e.ip != nil {
		t.Fatalf("IPv6-only answer was cached (%v); the IPv4-only invariant must hold inside the callback too", e.ip)
	}
}

// TestFastResolverStillServedFromWait is the happy-path control: a resolver
// faster than the sub-budget is still waited for and returned directly, and
// the cache lands fresh (the callback write must not change the common
// case).
func TestFastResolverStillServedFromWait(t *testing.T) {
	const target = "m11-fast-resolver-pulsemon-test.invalid"
	freshIP := net.ParseIP("10.11.2.25").To4()
	d := stubResolver(t, func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		time.Sleep(50 * time.Millisecond)
		return &net.IPAddr{IP: freshIP}, nil
	})
	got, err := d.resolveICMP(context.Background(), target)
	if err != nil {
		t.Fatalf("fast resolution failed: %v", err)
	}
	if !got.Equal(freshIP) {
		t.Fatalf("got %v, want the fresh %v", got, freshIP)
	}
	if !pollCachedFresh(t, d, target, freshIP) {
		t.Fatal("the fast resolution was not cached")
	}
}
