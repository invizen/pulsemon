package main

// Bounded-staleness DNS tests: a homelab resolver
// (Pi-hole/AdGuard) is itself a monitored sensor. When it dies, every
// hostname sensor's re-resolution fails at once — without the stale-IP
// fallback each probe would become a loss, so one root cause would read as "N hosts down" and trip the
// storm path. The contract serves the last good IP while re-resolution fails
// (bounded by dnsStaleMaxAge), collapses concurrent lookups through
// singleflight, and surfaces a DNS loss on the probe row (probes.dns_error)
// instead of recording it as packet loss.
//
// Tests drive a per-test dnsResolver instance (stub resolve func + seeded
// cache), so they are deterministic: no real network, no /etc/hosts
// dependence, no shared resolver state.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pulsemon/internal/store"
)

// stubResolver returns a fresh dnsResolver whose resolve func is fn. A test
// drives this instance (resolveICMP/lookup/cache) instead of a shared global,
// so DNS tests can run in parallel.
func stubResolver(t *testing.T, fn func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error)) *dnsResolver {
	t.Helper()
	d := newDNSResolver()
	d.resolve = fn
	return d
}

// clearDNSCache drops one target from the resolver's cache.
func clearDNSCache(d *dnsResolver, target string) {
	d.mu.Lock()
	delete(d.cache, target)
	d.mu.Unlock()
}

// seedDNSCache writes a cache entry whose expiry is `age` in the PAST
// (age > 0 = already expired; age < 0 = still fresh). Seeding directly lets
// a test start from an expired-without-a-failure state, which is exactly the
// resolver-death moment.
func seedDNSCache(d *dnsResolver, target string, ip net.IP, age time.Duration) {
	d.mu.Lock()
	d.cache[target] = dnsCacheEntry{ip: ip, expires: time.Now().Add(-age)}
	d.mu.Unlock()
}

// failResolver returns a dnsResolver whose every resolution fails (a dead
// resolver).
func failResolver(t *testing.T) *dnsResolver {
	t.Helper()
	return stubResolver(t, func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		return nil, errors.New("resolver down (test)")
	})
}

// TestResolveICMPTargetServesStaleOnResolutionFailure: the resolver-death
// scenario — an entry is cached, it expires, the resolver dies; the stale IP
// is served (no loss) while re-resolution fails.
func TestResolveICMPTargetServesStaleOnResolutionFailure(t *testing.T) {
	const target = "stale-serve-pulsemon-test.invalid"
	good := net.ParseIP("10.9.9.9").To4()
	d := failResolver(t)
	seedDNSCache(d, target, good, time.Second) // expired 1s ago

	got, err := d.resolveICMP(context.Background(), target)
	if err != nil {
		t.Fatalf("stale resolution returned an error (the resolver-death loss): %v", err)
	}
	if !got.Equal(good) {
		t.Fatalf("stale IP = %v, want the last good %v", got, good)
	}
}

// TestResolveICMPTargetStaleBound: past dnsStaleMaxAge the stale IP is no
// longer trusted and the DNS error surfaces again (bounded staleness, not
// eternal).
func TestResolveICMPTargetStaleBound(t *testing.T) {
	const target = "stale-bound-pulsemon-test.invalid"
	d := failResolver(t)
	seedDNSCache(d, target, net.ParseIP("10.9.9.9").To4(), dnsStaleMaxAge+time.Minute)

	if _, err := d.resolveICMP(context.Background(), target); err == nil {
		t.Fatal("an IP older than the staleness window was served; the DNS error must surface")
	}
}

// TestResolveICMPTargetRecoversAfterResolverReturns: when the resolver
// comes back, a fresh resolution replaces the stale entry — no permanent
// pin to the old IP.
func TestResolveICMPTargetRecoversAfterResolverReturns(t *testing.T) {
	const target = "recover-pulsemon-test.invalid"
	old := net.ParseIP("10.9.9.9").To4()
	fresh := net.ParseIP("10.9.9.25").To4()
	d := newDNSResolver()
	seedDNSCache(d, target, old, time.Second) // expired

	// Resolver is down → stale IP served.
	d.resolve = func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		return nil, errors.New("resolver down (test)")
	}
	if got, err := d.resolveICMP(context.Background(), target); err != nil || !got.Equal(old) {
		t.Fatalf("stale phase: got %v, %v; want the stale %v", got, err, old)
	}

	// Resolver recovers → a fresh resolution is cached and returned.
	d.resolve = func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		return &net.IPAddr{IP: fresh}, nil
	}
	got, err := d.resolveICMP(context.Background(), target)
	if err != nil {
		t.Fatalf("post-recovery resolution failed: %v", err)
	}
	if !got.Equal(fresh) {
		t.Fatalf("post-recovery IP = %v, want the fresh %v", got, fresh)
	}
	d.mu.Lock()
	e := d.cache[target]
	d.mu.Unlock()
	if !e.ip.Equal(fresh) || !time.Now().Before(e.expires) {
		t.Fatalf("the recovered resolution did not refresh the cache entry (ip=%v expires=%v)", e.ip, e.expires)
	}
}

// TestDNSLookupSingleflight: concurrent lookups of the same name collapse
// into ONE underlying resolution (many sensors expiring together must not
// fire N lookups at a dying resolver). Counted at the resolver boundary, so
// it is independent of the resolver's own internal behavior.
func TestDNSLookupSingleflight(t *testing.T) {
	const target = "singleflight-host-pulsemon-test.invalid"
	var calls int32
	d := stubResolver(t, func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		atomic.AddInt32(&calls, 1)
		time.Sleep(150 * time.Millisecond) // force real overlap
		return nil, errors.New("dns down (test)")
	})

	const n = 6
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = d.resolveICMP(context.Background(), target)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err == nil {
			t.Fatalf("caller %d: expected a resolution failure", i)
		}
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("resolver calls = %d, want 1 (singleflight must collapse concurrent same-name lookups)", got)
	}
}

// TestDNSLookupCtxBounded: a caller whose own ctx is done stops WAITING
// immediately instead of blocking for the shared lookup's full deadline —
// a 1s-timeout sensor must not stall 5s on a hung resolver, and shutdown /
// remove must not wait out an in-flight lookup. The shared call keeps running
// to completion for the other callers.
func TestDNSLookupCtxBounded(t *testing.T) {
	const target = "ctx-bound-pulsemon-test.invalid"
	// The shared resolver call blocks well past the second caller's ctx
	// deadline.
	d := stubResolver(t, func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		select {
		case <-time.After(1500 * time.Millisecond):
			return &net.IPAddr{IP: net.ParseIP("10.0.0.1")}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})

	// First caller triggers the shared lookup (runs to completion in the
	// background for the other callers).
	first := make(chan struct{})
	go func() {
		defer close(first)
		_, _ = d.lookup(context.Background(), target)
	}()
	// Give the shared lookup a moment to be in-flight.
	time.Sleep(100 * time.Millisecond)

	// Second caller with a short ctx: must return on ctx.Done(), not block
	// for the resolver's 1.5s.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := d.lookup(ctx, target)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second caller err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("second caller blocked %v waiting on the shared lookup; it must return on its own ctx", elapsed)
	}
	<-first // let the background lookup finish before t.Cleanup restores the resolver
}

// TestResolveICMPTargetSweepKeepsStaleWindow: the opportunistic sweep
// (triggered by a successful write once the map is over 128 entries) must
// not destroy an entry that is still inside its staleness window — that
// entry is a live fallback for a failing re-resolution — while it DOES drop
// an entry expired past the window.
func TestResolveICMPTargetSweepKeepsStaleWindow(t *testing.T) {
	const keep = "sweep-keep-pulsemon-test.invalid"
	const drop = "sweep-drop-pulsemon-test.invalid"
	d := newDNSResolver()
	seedDNSCache(d, keep, net.ParseIP("10.1.1.1").To4(), time.Minute)              // expired, inside the window
	seedDNSCache(d, drop, net.ParseIP("10.1.2.2").To4(), dnsStaleMaxAge+time.Hour) // expired past the window
	d.mu.Lock()
	now := time.Now()
	for i := 0; i < 130; i++ {
		d.cache[fmt.Sprintf("sweep-fill-%03d", i)] = dnsCacheEntry{ip: net.ParseIP("10.2.0.1").To4(), expires: now.Add(time.Minute)}
	}
	d.mu.Unlock()

	// Trigger the sweep with a successful resolution.
	d.resolve = func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		return &net.IPAddr{IP: net.ParseIP("127.0.0.1")}, nil
	}
	if _, err := d.resolveICMP(context.Background(), "localhost"); err != nil {
		t.Fatalf("trigger resolution failed: %v", err)
	}
	d.mu.Lock()
	keepAlive := d.cache[keep].ip != nil
	dropGone := d.cache[drop].ip != nil
	d.mu.Unlock()
	if !keepAlive {
		t.Fatal("the sweep dropped an entry that is still inside its staleness window")
	}
	if dropGone {
		t.Fatal("the sweep kept an entry past its staleness window")
	}
}

// TestResolveICMPTargetSweepRateLimited: the opportunistic sweep is
// rate-limited to once per dnsSweepInterval. A fresh resolver sweeps on the
// first successful write past 128 entries (nextSweep is zero), then arms the
// interval; a second successful resolution WITHIN the interval must NOT
// re-scan the cache, so an entry that just aged past the staleness window
// survives until the next interval.
func TestResolveICMPTargetSweepRateLimited(t *testing.T) {
	const late = "sweep-rate-late-pulsemon-test.invalid"
	d := newDNSResolver()
	d.mu.Lock()
	now := time.Now()
	for i := 0; i < 130; i++ {
		d.cache[fmt.Sprintf("rl-fill-%03d", i)] = dnsCacheEntry{ip: net.ParseIP("10.2.0.1").To4(), expires: now.Add(time.Minute)}
	}
	d.mu.Unlock()
	d.resolve = func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		return &net.IPAddr{IP: net.ParseIP("127.0.0.1")}, nil
	}
	// First resolution: nextSweep is zero, so the sweep runs and arms it.
	if _, err := d.resolveICMP(context.Background(), "localhost"); err != nil {
		t.Fatalf("first resolution failed: %v", err)
	}
	d.mu.Lock()
	armed := d.nextSweep.After(time.Now())
	d.mu.Unlock()
	if !armed {
		t.Fatal("the first sweep did not arm nextSweep")
	}
	// Age an entry past the staleness window, then resolve again within the
	// interval: the sweep must be skipped, so the past-window entry survives.
	d.mu.Lock()
	d.cache[late] = dnsCacheEntry{ip: net.ParseIP("10.1.9.9").To4(), expires: time.Now().Add(-(dnsStaleMaxAge + time.Hour))}
	d.mu.Unlock()
	if _, err := d.resolveICMP(context.Background(), "localhost-2"); err != nil {
		t.Fatalf("second resolution failed: %v", err)
	}
	d.mu.Lock()
	survived := d.cache[late].ip != nil
	d.mu.Unlock()
	if !survived {
		t.Fatal("the sweep ran within the rate-limit interval; it must be skipped until nextSweep elapses")
	}
}

// TestPingHostDNSFailureMarked: a probe lost at name resolution is marked
// DNS (surfaced on the probe row), not recorded as a plain packet loss.
func TestPingHostDNSFailureMarked(t *testing.T) {
	const target = "no-such-host-pulsemon-test.invalid"
	d := failResolver(t)

	res := pingHost(context.Background(), target, time.Second, d)
	if !res.Lost {
		t.Fatal("expected a lost probe")
	}
	if !res.DNS {
		t.Fatal("a name-resolution loss is not marked DNS")
	}
	if res.Error == nil {
		t.Fatal("the DNS error was not carried")
	}
}

// TestDoProbeRecordsDNSLossOnRow: a DNS loss is written to the probe row
// WITH its dns_error; a plain packet loss writes NULL. The row is what the
// operator (and the UI) see — a dead resolver must read as "DNS failure",
// not "N hosts down".
func TestDoProbeRecordsDNSLossOnRow(t *testing.T) {
	db, err := store.NewStore(t.TempDir() + "/dnsrow.db")
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('dnsr','dnsr','no-such-host-pulsemon-test.invalid','icmp',15,1000,25,1,3,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	pw := NewProbeWorker(db)
	// Live state: doProbe's pre-write liveness re-check requires the sensor
	// to be in pw.sensors (a warm probe implies a live sensor).
	pw.mu.Lock()
	pw.sensors["dnsr"] = &ProbeState{id: "dnsr"}
	pw.sensors["pktr"] = &ProbeState{id: "pktr"}
	pw.mu.Unlock()

	orig := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		return probeOutcome{lost: true, dnsErr: "DNS resolution of \"no-such-host-pulsemon-test.invalid\" timed out after 5s (test)"}
	}
	defer func() { pw.probe = orig }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pw.doProbe(ctx, sensorConfig{id: "dnsr", sk: sensorSK(t, db, "dnsr"), name: "dnsr", target: "no-such-host-pulsemon-test.invalid", probeType: "icmp", intervalS: 15, timeoutMS: 1000, lossWarn: 25, downAfter: 1})

	var dnsErr any
	if err := db.QueryRow("SELECT dns_error FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'dnsr')").Scan(&dnsErr); err != nil {
		t.Fatalf("read dns_error: %v", err)
	}
	if s, ok := dnsErr.(string); !ok || s == "" {
		t.Fatalf("dns loss row has no dns_error (got %v); it must be surfaced separately from packet loss", dnsErr)
	}

	// A plain packet loss writes NULL.
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('pktr','pktr','127.0.0.1','icmp',15,1000,25,1,3,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		return probeOutcome{lost: true, ip: "127.0.0.1"}
	}
	pw.doProbe(ctx, sensorConfig{id: "pktr", sk: sensorSK(t, db, "pktr"), name: "pktr", target: "127.0.0.1", probeType: "icmp", intervalS: 15, timeoutMS: 1000, lossWarn: 25, downAfter: 1})
	if err := db.QueryRow("SELECT dns_error FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'pktr')").Scan(&dnsErr); err != nil {
		t.Fatalf("read dns_error: %v", err)
	}
	if dnsErr != nil {
		t.Fatalf("packet-loss row has dns_error %v; it must be NULL", dnsErr)
	}
}
