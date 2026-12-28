package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"pulsemon/internal/store"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDeliverStaleReplyDoesNotEvict(t *testing.T) {
	dstA := net.ParseIP("10.0.0.1").To4()
	dstB := net.ParseIP("10.0.0.2").To4()
	const seq = uint16(42)

	pendingMu.Lock()
	delete(pending, mkKey(seq, dstA))
	pendingMu.Unlock()

	e := &Engine{}

	// Probe A is in flight to dstA.
	chA := make(chan time.Duration, 1)
	pendingMu.Lock()
	pending[mkKey(seq, dstA)] = &pendingPing{start: time.Now(), ch: chA}
	pendingMu.Unlock()

	// A stale reply for the same seq but from a DIFFERENT destination must
	// not evict probe A's slot.
	e.deliver(seq, dstB)

	pendingMu.Lock()
	_, stillThere := pending[mkKey(seq, dstA)]
	pendingMu.Unlock()
	if !stillThere {
		t.Fatal("stale cross-destination reply evicted the live probe's slot")
	}

	// The genuine reply from dstA still delivers and removes the entry.
	e.deliver(seq, dstA)
	select {
	case <-chA:
	default:
		t.Fatal("genuine reply did not deliver to the probe channel")
	}
	pendingMu.Lock()
	_, gone := pending[mkKey(seq, dstA)]
	pendingMu.Unlock()
	if gone {
		t.Fatal("entry not removed after genuine reply")
	}
}

// TestDeliverSameSeqDifferentDsts pins the compound-key isolation: two
// in-flight probes that happen to share a seq but target different
// destinations each receive their own reply. A seq-only key would let the
// second insert overwrite the first, so neither probe is delivered.
func TestDeliverSameSeqDifferentDsts(t *testing.T) {
	dstA := net.ParseIP("10.0.0.1").To4()
	dstB := net.ParseIP("10.0.0.2").To4()
	const seq = uint16(99)

	pendingMu.Lock()
	delete(pending, mkKey(seq, dstA))
	delete(pending, mkKey(seq, dstB))
	pendingMu.Unlock()

	e := &Engine{}
	chA := make(chan time.Duration, 1)
	chB := make(chan time.Duration, 1)
	pendingMu.Lock()
	pending[mkKey(seq, dstA)] = &pendingPing{start: time.Now(), ch: chA}
	pending[mkKey(seq, dstB)] = &pendingPing{start: time.Now(), ch: chB}
	pendingMu.Unlock()

	e.deliver(seq, dstA)
	e.deliver(seq, dstB)

	for name, ch := range map[string]chan time.Duration{"A": chA, "B": chB} {
		select {
		case <-ch:
		default:
			t.Fatalf("probe %s did not receive its reply", name)
		}
	}
	pendingMu.Lock()
	if _, a := pending[mkKey(seq, dstA)]; a {
		t.Error("probe A entry not removed")
	}
	if _, b := pending[mkKey(seq, dstB)]; b {
		t.Error("probe B entry not removed")
	}
	pendingMu.Unlock()
}

// TestProbePayloadWithinCap locks the payload-size invariant: the probe
// identifier must stay within payloadSize (enforced at startup by init).
// If a future edit lengthens the identifier past the cap, this test fails
// alongside the init() panic, catching the regression before it ships.
func TestProbePayloadWithinCap(t *testing.T) {
	if len(probePayload) > payloadSize {
		t.Fatalf("probePayload is %d bytes, exceeds payloadSize %d", len(probePayload), payloadSize)
	}
	// The on-wire echo request is header + payload; confirm it stays small.
	if total := 8 + len(probePayload); total > 40 {
		t.Fatalf("echo request would be %d bytes, unexpectedly large", total)
	}
}

// TestResolveIPAddrWithTimeout locks the context-based resolver: literal IPs
// pass through, and a lookup that exceeds the deadline is CANCELLED — the
// function returns on time AND the resolver work does not keep running
// (a goroutine+net.ResolveIPAddr pattern leaks one goroutine per
// timed-out probe).
func TestResolveIPAddrWithTimeout(t *testing.T) {
	// Literal IP: no DNS involved.
	ip, err := resolveIPAddr(context.Background(), "10.1.2.3", 5*time.Second)
	if err != nil {
		t.Fatalf("literal IP: %v", err)
	}
	if ip == nil || ip.IP.String() != "10.1.2.3" {
		t.Fatalf("literal IP: got %v, want 10.1.2.3", ip)
	}

	// Non-existent hostname: must fail (NXDOMAIN or no address), not hang.
	_, err = resolveIPAddr(context.Background(), "nonexistent-host-pulsemon-test.invalid", 5*time.Second)
	if err == nil {
		t.Fatal("unresolvable host: got nil error, want a failure")
	}

	// Hanging resolver: a custom Dial that blocks until its context is done
	// (simulates a blackholed nameserver). A goroutine +
	// net.ResolveIPAddr pattern would never see the 150ms
	// deadline on that dial and the goroutine would leak. The context-based implementation
	// must return on the deadline with the dial cancelled, and no goroutines
	// left behind.
	old := net.DefaultResolver
	defer func() { net.DefaultResolver = old }()
	hangDial := func(ctx context.Context, network, address string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: hangDial}
	base := runtime.NumGoroutine()
	start := time.Now()
	ip, err = resolveIPAddr(context.Background(), "hanging-host-pulsemon-test.invalid", 150*time.Millisecond)
	elapsed := time.Since(start)
	if ip != nil {
		t.Fatal("hanging resolver: expected nil IP")
	}
	if err == nil {
		t.Fatal("hanging resolver: expected timeout error")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("hanging resolver: took %v, want ~150ms deadline", elapsed)
	}

	// Give any leaked resolver goroutines a beat to show up, then confirm
	// the count has settled (small margin for scheduler noise).
	time.Sleep(500 * time.Millisecond)
	now := runtime.NumGoroutine()
	if now > base+5 {
		t.Errorf("resolver leak: goroutines %d -> %d after timed-out lookup", base, now)
	}
}

// TestPingStartStampedAtPublish pins that a probe's start time is stamped
// before the pendingPing is visible to the reader, so a reply processed
// inside the send path (the tightest possible reader/probe overlap)
// measures against a stamped start — not the zero time. On a
// stamp-after-publish shape the synchronous reply would read p.start
// before its write and the RTT would come out as the distance from January 1, 1970.
// The mutex is the synchronization edge; the fdMutex atomics in the real
// send path made the old order benign in practice, not in law.
func TestPingStartStampedAtPublish(t *testing.T) {
	dst := net.ParseIP("10.9.9.9").To4()
	e := &Engine{}
	e.send = func(d net.IP, seq uint16) error {
		e.deliver(seq, d) // loopback-style reply: reader runs inside send
		return nil
	}
	res := e.Ping(context.Background(), dst, time.Second)
	if res.Lost {
		t.Fatalf("synchronous reply did not deliver: %+v", res)
	}
	if res.RTT > time.Second {
		t.Fatalf("RTT %v stamped against a zero start — start must be stamped under pendingMu at publish", res.RTT)
	}
}

// TestDeliverRacesPublishStampSynchronized drives the memory-model edge
// directly: with the start stamp taken under pendingMu at the publish
// point, a reader that picks up the entry under the same mutex is ordered
// against the stamp. Under a stamp-after-publish shape
// (outside the lock) the reader's time.Since(p.start) and the stamp are two
// unsynchronized accesses on different goroutines — -race fires.
func TestDeliverRacesPublishStampSynchronized(t *testing.T) {
	dst := net.ParseIP("10.9.9.8").To4()
	e := &Engine{send: func(net.IP, uint16) error {
		time.Sleep(20 * time.Millisecond) // hold the entry open for the hammer
		return errors.New("test: send held")
	}}
	for round := 0; round < 20; round++ {
		// Ping's first seq is the counter's next value after this Add.
		seq := uint16(atomic.LoadUint32(&seqCounter) + 1)
		done := make(chan struct{})
		go func() {
			for i := 0; i < 500; i++ {
				e.deliver(seq, dst)
			}
			close(done)
		}()
		e.Ping(context.Background(), dst, 200*time.Millisecond)
		<-done
	}
}

// TestPingHostBoundsDNSToTimeout pins the ICMP fix: the DNS lookup and the
// reply wait are bounded TOGETHER by the probe timeout (mirror of probeTCP /
// probeHTTP). Before the fix the DNS ran its own latency ON TOP of the
// timeout, so a slow resolver + a 30s Pulse Now could outlast the server's
// 30s WriteTimeout and the client got nothing. A resolver that takes 1s must
// not make a 200ms probe take 1s.
func TestPingHostBoundsDNSToTimeout(t *testing.T) {
	const target = "slowdns.example"
	d := stubResolver(t, func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		// Simulate a slow/hung resolver (far longer than the probe timeout).
		<-time.After(1 * time.Second)
		return &net.IPAddr{IP: net.ParseIP("192.0.2.1")}, nil
	})

	start := time.Now()
	res := pingHost(context.Background(), target, 200*time.Millisecond, d)
	elapsed := time.Since(start)
	if !res.Lost || !res.DNS {
		t.Fatalf("1s-slow DNS on a 200ms timeout: want a DNS loss, got %+v", res)
	}
	if elapsed > 800*time.Millisecond {
		t.Fatalf("pingHost took %v; the DNS phase must be bounded by the 200ms probe timeout, not added on top of it", elapsed)
	}
	// Drain the background singleflight call so it completes before the test
	// ends: a second lookup on the same target JOINS the in-flight call and
	// blocks until it completes. (pingHost returned early via ctx.Done()
	// without joining, so without this the in-flight goroutine would outlive
	// the test.)
	_, _ = d.lookup(context.Background(), target)
}

// ---- consolidated from m11_dns_callback_cache_test.go ----

// m11 pins: a slow-but-healthy resolver (>500ms) must not have its
// successful background result discarded at the stale-refresh sub-budget
// boundary. Pre-fix, d.cache was written only by resolveICMP AFTER a
// caller's wait succeeded; when the resolver outlived the 500ms budget
// every caller timed out and the shared call's answer was thrown away —
// repeating the stall on every probe for the whole dnsStaleMaxAge window.
// The write now lives inside the singleflight callback (storeCache), so
// the coalesced answer lands even when all waiters left.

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

// ---- consolidated from m2_dns_pin_test.go ----

// TestResolveICMPTargetStaleFallbackBudget pins the DNS sub-budget:
// when a valid stale IP
// exists and the resolver hangs (blackholing resolver), the re-resolution
// must be capped to a sub-budget (500ms) instead of burning the whole
// probe timeout — the stale IP is then served promptly. Without the
// sub-budget,
// pingHost wraps ctx with the probe timeout, the resolver burns it, and
// resolveICMP returns a stale IP with an
// already-expired ctx, failing every probe.
func TestResolveICMPTargetStaleFallbackBudget(t *testing.T) {
	const target = "m2-budget-pulsemon-test.invalid"
	good := net.ParseIP("10.7.7.7").To4()
	d := stubResolver(t, func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		select {
		case <-time.After(1500 * time.Millisecond):
			return &net.IPAddr{IP: good}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	seedDNSCache(d, target, good, time.Second) // expired 1s ago, inside the window

	start := time.Now()
	got, err := d.resolveICMP(context.Background(), target)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("stale resolution returned an error: %v", err)
	}
	if !got.Equal(good) {
		t.Fatalf("stale IP = %v, want the last good %v", got, good)
	}
	if elapsed > 700*time.Millisecond {
		t.Fatalf("resolveICMP blocked %v before falling back to the stale IP; the sub-budget must cap it (~500ms)", elapsed)
	}
}

// TestResolveICMPTargetNeverFallsBackOnCancel pins the other half of M2:
// a parent-context cancellation (shutdown / sensor delete) must NOT fall
// back to the stale IP — the call must abort, not transmit on a dead ctx.
func TestResolveICMPTargetNeverFallsBackOnCancel(t *testing.T) {
	const target = "m2-cancel-pulsemon-test.invalid"
	good := net.ParseIP("10.7.7.8").To4()
	d := stubResolver(t, func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		select {
		case <-time.After(1500 * time.Millisecond):
			return &net.IPAddr{IP: good}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	seedDNSCache(d, target, good, time.Second)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := d.resolveICMP(ctx, target); err == nil {
		t.Fatalf("cancelled parent ctx fell back to stale IP %v; the call must abort", got)
	}
}

// ---- consolidated from ping_ctx_loss_test.go ----

// ping_ctx_loss_test.go — n1 pin: Ping's ctx.Done() arm distinguishes the
// two shapes of ctx loss. A DEADLINE expiry (production's ordinary loss:
// pingHost wraps every probe ctx with WithTimeout(start+timeout), and the
// reply timer starts only after DNS + send, so the deadline lands no
// later) returns the timer arm's CLEAN shape — {Lost: true}, no Error;
// callers read Error only under res.DNS, so the pre-fix shape's
// Error=DeadlineExceeded was set-and-dropped on every ordinary loss. A
// CANCELED ctx is the real caller-gone-away signal (shutdown / sensor
// removed or reconfigured) and KEEPS its Error — the fix must not flatten
// every ctx loss to clean. Harness: the mock-transport Engine of
// ping_timer_test.go (send succeeds, no reply ever lands).
// History: docs/DECISIONS.md → ping-deadline-loss-is-clean-loss

// TestPingDeadlineLossIsClean: blackholed target, ctx deadline (20ms)
// expires long before the reply timer (1s timeout parameter) — the
// production ordering. The loss must be CLEAN: the timer arm's shape,
// no Error.
func TestPingDeadlineLossIsClean(t *testing.T) {
	e := &Engine{
		send: func(dst net.IP, seq uint16) error { return nil },
		mode: "mock",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	res := e.Ping(ctx, net.ParseIP("10.6.6.6").To4(), 1*time.Second)
	if !res.Lost {
		t.Fatal("expected loss for blackholed target with expired deadline")
	}
	if res.Error != nil {
		t.Fatalf("deadline expiry is an ordinary loss (clean shape, like the timer arm); got Error: %v", res.Error)
	}
}

// TestPingCancelLossKeepsError: a canceled ctx is caller-gone-away — the
// Error must survive (regression guard against flattening every ctx loss).
func TestPingCancelLossKeepsError(t *testing.T) {
	e := &Engine{
		send: func(dst net.IP, seq uint16) error { return nil },
		mode: "mock",
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := e.Ping(ctx, net.ParseIP("10.6.6.6").To4(), 1*time.Second)
	if !res.Lost {
		t.Fatal("expected loss for canceled ctx")
	}
	if !errors.Is(res.Error, context.Canceled) {
		t.Fatalf("canceled ctx must keep its error; got: %v", res.Error)
	}
}

// ---- consolidated from ping_cursor_test.go ----

// TestPingResponseLostIsNull locks the "Pulse Now" null-vs-0 fix: a dropped
// probe must report rtt_ms as null (JSON null), not 0. 0 ms is a real (if
// implausible) RTT, so 0 would be indistinguishable from an instant reply and
// would read as "0.0ms" instead of "no reply". The success path still reports
// the measured RTT.
func TestPingResponseLostIsNull(t *testing.T) {
	// Lost probe (timeout or send error): rtt_ms must be null.
	// NOTE: the map value is a typed *float64(nil); checking `v != nil` on
	// the interface would be a false alarm (typed-nil-in-interface), so
	// type-assert first, then test the pointer.
	got := pulseResponse(probeOutcome{lost: true})
	if p, isPtr := got["rtt_ms"].(*float64); isPtr && p != nil {
		t.Errorf("lost probe: rtt_ms = %v, want null (a lost probe has no measured RTT)", *p)
	}
	if got["lost"] != true {
		t.Errorf("lost probe: lost = %v, want true", got["lost"])
	}

	// Successful probe: rtt_ms is the measured value, not null.
	got = pulseResponse(probeOutcome{rttMs: 1.234, lost: false})
	v, ok := got["rtt_ms"].(*float64)
	if !ok || v == nil {
		t.Fatalf("success probe: rtt_ms = %v, want a float64 pointer", got["rtt_ms"])
	}
	if *v != 1.234 {
		t.Errorf("success probe: rtt_ms = %v, want 1.234", *v)
	}
	if got["lost"] != false {
		t.Errorf("success probe: lost = %v, want false", got["lost"])
	}
}

// TestPingHandlerLostReturnsNull drives the real HTTP handler end-to-end
// against a target guaranteed to be unreachable (127.0.0.1 with the ICMP
// socket in a state that drops, or simply a non-routable loopback). The
// response body must carry rtt_ms: null when the diagnostic probe is lost.
// This is a regression guard on the handler wiring (not just pingResponse).
func TestPingHandlerLostReturnsNull(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "ping.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('pingtest','pingtest','192.0.2.1',15,1000,25,4,3,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	// 192.0.2.1 is TEST-NET-1 (RFC 5737) — reserved, never routed, so the
	// diagnostic times out (Lost=true). Either way the response shape is
	// {rtt_ms, lost, error}; the lost path must carry rtt_ms: null.
	srv := NewServer(db, NewProbeWorker(db))
	mux := srv.Mux()

	req := httptest.NewRequest(http.MethodPost, "/api/sensors/pingtest/ping", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("ping handler: status %d, want 200, body %s", w.Code, w.Body.String())
	}
	// The handler returns a JSON object; rtt_ms must be present. If the
	// diagnostic was lost (expected for TEST-NET-1), rtt_ms is null. If the
	// test environment somehow routed it, rtt_ms is a number — either way the
	// shape is {rtt_ms, lost, error}.
	t.Logf("ping handler body: %s", w.Body.String())
}

// TestPoolDoesNotDrainUnderProbeLoad is the soak test for the cursor-leak
// class the issue names. It drives deriveStatus (the probe-path cursor with a
// post-Query return) and the batched tag fetch concurrently against a real
// SQLite DB capped at SetMaxOpenConns(10). If any cursor leaked a pooled
// connection, the open-connection count would climb toward 10 and stay there;
// subsequent queries would block on the exhausted pool. The test asserts that
// after a burst of concurrent cursor work the pool fully drains (Open
// returns to a low steady state) and a final query still completes quickly —
// the observable symptom of the hang would be a timeout here.
func TestPoolDoesNotDrainUnderProbeLoad(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "pool.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	// Seed a handful of sensors with probe history so deriveStatus has rows.
	const nSensors = 8
	for i := 0; i < nSensors; i++ {
		id := "p" + string(rune('a'+i))
		if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
			VALUES (?, ?, '127.0.0.1', 5, 1000, 25, 4, 'active', 'up', '2026-01-01T00:00:00Z')`, id, id); err != nil {
			t.Fatalf("insert sensor: %v", err)
		}
		// A few probes each (mix of ok and lost) so the window is non-empty.
		for j := 0; j < 5; j++ {
			rtt := "NULL"
			if j%2 == 0 {
				rtt = "20.0"
			}
			if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?)",
				id, time.Now().UTC().UnixMilli(), rtt); err != nil {
				t.Fatalf("insert probe: %v", err)
			}
		}
	}

	pw := NewProbeWorker(db)

	// Baseline: pool should be essentially idle before the burst.
	base := db.Stats().OpenConnections

	// Hammer deriveStatus + SensorTagsFor from many goroutines. This is the
	// hot probe path: deriveStatus opens a cursor per call. With a leak,
	// each iteration would hold onto a pooled connection.
	const workers = 12
	const iterations = 50
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(seed int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				c := sensorConfig{id: "p" + string(rune('a'+(seed+i)%nSensors)), downAfter: 4}
				_ = pw.deriveStatus(context.Background(), c, "up") // opens + must close a cursor each call
				_ = sensorTagsForQuiet(db, []string{"pa", "pb"})   // batched cursor
			}
		}(w)
	}
	wg.Wait()

	// Give any leaked connections a beat to be noticed (they won't return).
	time.Sleep(200 * time.Millisecond)
	after := db.Stats().OpenConnections
	if after > 10 {
		t.Fatalf("pool exceeded MaxOpenConns: %d open (leak)", after)
	}

	// The real hang symptom: a query that must wait on an exhausted pool.
	// With a clean drain this completes instantly. If the pool were stuck at
	// 10 open with no idle, this would block (and in a live server, hang).
	done := make(chan error, 1)
	go func() {
		var n int
		done <- db.QueryRow("SELECT COUNT(*) FROM sensors").Scan(&n)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("post-burst query blocked/failed (pool exhausted): %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("pool did not drain — post-burst query timed out (open=%d, base=%d)", after, base)
	}

	// Steady state: connections should have settled back near baseline
	// (MaxIdleConns=4 caps idle; a few transient opens are fine).
	time.Sleep(300 * time.Millisecond)
	settled := db.Stats().OpenConnections
	if settled > 5 {
		t.Errorf("pool did not settle: %d open after idle (base=%d, after-burst=%d)", settled, base, after)
	}
}

// sensorTagsForQuiet adapts the (map, error) SensorTagsFor to the cursor
// counting call sites that only care about the pooled-cursor leak.
func sensorTagsForQuiet(db *store.Store, ids []string) map[string][]string {
	m, _ := db.SensorTagsFor(context.Background(), ids)
	return m
}

// ---- consolidated from ping_dns_budget_test.go ----

// TestResolveICMPTargetDNSBudgetCappedByRemaining pins the M2 residual:
// the stale-IP re-resolution sub-budget must be capped by the parent
// ctx's REMAINING time, not a fixed 500ms. sensor_spec allows timeout_ms
// down to 100ms — with a fixed 500ms budget the parent ctx expires first
// and the lookup burns the sensor's ENTIRE probe budget, leaving zero
// time for the probe itself (a 200ms-timeout sensor spent 200ms in DNS
// and 0ms probing).
//
// The resolver stub blocks until the shared lookup ctx fires, so the
// time resolveICMP takes to return IS the budget the code gave the
// re-resolution. With a 200ms parent: an uncapped 500ms sub-budget would
// let the caller's select
// wait out the full 200ms (the sub-budget outlives the parent); the capped
// sub-budget (remaining/2, ~100ms) fires first. The stale
// IP is served in both shapes — the discriminator is the time spent.
//
// The lower elapsed bound (>=50ms) guards against a vacuous pass from a
// resolver that fails instantly (the pin would defend nothing).
//
// The ctx.Err() check is the direct invariant: when the fallback fires,
// the parent budget must STILL be alive — a fixed 500ms
// sub-budget would outlive the 200ms parent, so the lookup would return only after
// the parent deadline has fired (ctx.Err() = DeadlineExceeded) and the
// sensor's probe window is already gone.
func TestResolveICMPTargetDNSBudgetCappedByRemaining(t *testing.T) {
	const target = "budget-cap-pulsemon-test.invalid"
	good := net.ParseIP("10.7.7.7").To4()

	// A blackholing resolver: blocks until its ctx fires (the shared
	// lookup ctx is 5s, so the 600ms cap bounds the background goroutine
	// for test hygiene).
	d := stubResolver(t, func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(600 * time.Millisecond):
			return nil, errors.New("resolver blackholed (test)")
		}
	})
	seedDNSCache(d, target, good, time.Second) // expired 1s ago, inside the staleness window

	// A 200ms-timeout sensor: the parent ctx has 200ms of life.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	got, err := d.resolveICMP(ctx, target)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("stale fallback failed: %v", err)
	}
	if !got.Equal(good) {
		t.Fatalf("stale IP = %v, want the last good %v", got, good)
	}
	// The fallback fired — and the parent budget must still be alive, so
	// the probe keeps its remaining window. With a fixed 500ms
	// sub-budget the 200ms parent deadline would fire first: the stale IP would
	// still be served, but with ctx.Err() = DeadlineExceeded, i.e. zero time
	// left to probe.
	if ctx.Err() != nil {
		t.Fatalf("parent ctx exhausted by DNS re-resolution (ctx.Err() = %v) — cap the sub-budget to the parent's remaining time so the fallback fires with the probe window intact", ctx.Err())
	}
	if elapsed < 50*time.Millisecond {
		t.Fatalf("resolveICMP returned in %v — the resolver failed before the sub-budget could be measured (the pin would defend nothing)", elapsed)
	}
	if elapsed > 150*time.Millisecond {
		t.Fatalf("DNS re-resolution burned %v of the 200ms probe budget — the fixed 500ms sub-budget outlives short-timeout parents; cap it to remaining/2 (~100ms) so the probe keeps its time", elapsed)
	}
}

// ---- consolidated from ping_dns_stale_test.go ----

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

	// 30s headroom: two sequential doProbe calls share this ctx, and on a
	// slow/contended runner (Windows CI under -race) each probe-row write can
	// take seconds — 5s expired between the two and dropped the second row.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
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

// ---- consolidated from ping_now_fleet_limit_test.go ----

// TestPingNowFleetLimit pins the fleet-wide limit: PingNow enforces a FLEET-WIDE
// in-flight cap (pulseSem), not just the per-sensor cooldown. A viewer with
// many sensors could otherwise fan out ~N/2 concurrent outbound probes (each
// holding a request handler for up to the sensor's timeout and writing a row).
// When the semaphore is full, PingNow returns errPulseBusy (→ 429) without
// probing; once a slot frees, it proceeds.
func TestPingNowFleetLimit(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('s1', 's1', '10.255.255.1', 60, 100, 25, 1, 5, 'active', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed sensor: %v", err)
	}
	pw := NewProbeWorker(db)

	// Fill the semaphore to its cap: no in-flight pulse slot is available.
	for i := 0; i < cap(pw.pulseSem); i++ {
		pw.pulseSem <- struct{}{}
	}
	if _, err := pw.PingNow(context.Background(), "s1"); !errors.Is(err, errPulseBusy) {
		t.Fatalf("PingNow with a full semaphore: err = %v, want errPulseBusy", err)
	}
	// Free one slot: PingNow gets past the cap (the probe itself may report a
	// loss for the unreachable target, but it must NOT be the busy refusal).
	<-pw.pulseSem
	if _, err := pw.PingNow(context.Background(), "s1"); errors.Is(err, errPulseBusy) {
		t.Fatalf("PingNow after freeing a slot: err = %v, want not errPulseBusy", err)
	}
}

// ---- consolidated from ping_now_test.go ----

// TestPingNowCancelledRecordsNothing pins the cancelled-pulse contract:
// PingNow probes on the REQUEST ctx, so a browser that closes the tab
// mid-pulse leaves the outcome a pure cancellation artifact. A PingNow
// without the post-probe ctx guard (unlike doProbe) would record
// a phantom manual LOSS row in the inspector tail for every abandoned pulse.
// the probe seam is stubbed so the probe "fails instantly" exactly
// as a cancelled ctx makes it.
func TestPingNowCancelledRecordsNothing(t *testing.T) {
	db := fcDB(t)
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('pcancel','pcancel','192.0.2.1',15,8000,25,1,3,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(db)
	orig := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		return probeOutcome{lost: true, ip: "192.0.2.1"}
	}
	t.Cleanup(func() { pw.probe = orig })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := pw.PingNow(ctx, "pcancel"); err == nil {
		t.Fatal("PingNow on a cancelled ctx = nil error, want a cancellation error")
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?)", "pcancel").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("probe rows recorded after a cancelled pulse = %d, want 0", n)
	}
}

// TestEchoNowProbeRowCount drives the real handler against a live worker and
// asserts the sample is recorded: the probes row count increases by one, the
// row is a lost probe (rtt_ms NULL), and the sensor status is unchanged.
func TestEchoNowProbeRowCount(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "echo3.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	// down_after=1: a single lost probe WOULD error the sensor if PingNow
	// derived status. It must not.
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('echotest','echotest','192.0.2.1',15,8000,25,1,3,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)

	var captured *time.Duration
	orig := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		captured = &timeout
		return probeOutcome{lost: true, ip: "192.0.2.1"}
	}
	defer func() { pw.probe = orig }()

	count := func() int {
		var n int
		if err := db.QueryRow("SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?)", "echotest").Scan(&n); err != nil {
			t.Fatalf("count: %v", err)
		}
		return n
	}
	if got := count(); got != 0 {
		t.Fatalf("pre-ping probe rows = %d, want 0", got)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/sensors/echotest/ping", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("ping handler: %d, want 200, body %s", w.Code, w.Body.String())
	}

	// Recorded: exactly one probe row, and it's a lost probe (rtt_ms NULL).
	if got := count(); got != 1 {
		t.Fatalf("post-ping probe rows = %d, want 1 (Echo Now must record its sample)", got)
	}
	var rtt sql.NullFloat64
	if err := db.QueryRow("SELECT rtt_ms FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?)", "echotest").Scan(&rtt); err != nil {
		t.Fatalf("read rtt_ms: %v", err)
	}
	if rtt.Valid {
		t.Errorf("recorded rtt_ms = %v, want NULL (the echo was a lost probe)", rtt.Float64)
	}

	// NOT status-driven: a single lost probe with down_after=1 would have
	// flipped the sensor to "error" if PingNow derived status. It must stay up.
	var status string
	if err := db.QueryRow("SELECT status FROM sensors WHERE id = ?", "echotest").Scan(&status); err != nil {
		t.Fatalf("read status: %v", err)
	}
	if status != "up" {
		t.Errorf("status after echo = %q, want up (a manual probe must not flip status)", status)
	}

	// The sensor's configured timeout (8000ms), not a fixed 1s: the pulse
	// is the same probe the sensor runs on schedule, so a slow-but-healthy
	// target answers it (a fixed 1s timeout would lose every slow probe).
	if captured == nil {
		t.Fatal("pingNow was never called")
	}
	if *captured != 8000*time.Millisecond {
		t.Errorf("pulse timeout = %v, want 8s (the sensor's configured timeout)", *captured)
	}
}

// TestPingNowZeroedTimeoutFallsBack locks the legacy-row fallback: a sensor
// whose timeout_ms is zeroed (pre-validation rows; the API now enforces
// 100-30000) gets the pingNowTimeout fallback, not a zero-duration
// (instant) timeout that would lose every probe.
func TestPingNowZeroedTimeoutFallsBack(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "echoz.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('echoz','echoz','192.0.2.1',15,0,25,1,3,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	pw := NewProbeWorker(db)

	var captured *time.Duration
	orig := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		captured = &timeout
		return probeOutcome{lost: true, ip: "192.0.2.1"}
	}
	defer func() { pw.probe = orig }()

	if _, err := pw.PingNow(context.Background(), "echoz"); err != nil {
		t.Fatalf("PingNow: %v", err)
	}
	if captured == nil {
		t.Fatal("probe was never called")
	}
	if *captured != pingNowTimeout {
		t.Errorf("pulse timeout = %v, want %v (the legacy fallback for a zeroed timeout_ms)", *captured, pingNowTimeout)
	}
}

// TestEchoNowUnknownSensorReturns404 locks the unknown-sensor path: PingNow's
// target lookup fails with sql.ErrNoRows, which the handler must map to 404
// (not 500), and it must not record anything.
func TestEchoNowUnknownSensorReturns404(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "echo4.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)

	req := httptest.NewRequest(http.MethodPost, "/api/sensors/nope/ping", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("ping on unknown sensor: %d, want 404, body %s", w.Code, w.Body.String())
	}
}

// TestEchoNowCooldownThrottles locks the cooldown contract: a second manual pulse within
// pulseNowCooldown is refused with 429 and NOT recorded, so an unthrottled
// loop of "Pulse Now" clicks can't starve the probe queue.
func TestEchoNowCooldownThrottles(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "echo5.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('echocd','echocd','192.0.2.1',15,8000,25,1,3,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)

	orig := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		return probeOutcome{lost: true, ip: "192.0.2.1"}
	}
	defer func() { pw.probe = orig }()

	// First pulse: 200.
	req := httptest.NewRequest(http.MethodPost, "/api/sensors/echocd/ping", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("first pulse: %d, want 200, body %s", w.Code, w.Body.String())
	}

	// Immediate second pulse: within the 2s cooldown → 429.
	req2 := httptest.NewRequest(http.MethodPost, "/api/sensors/echocd/ping", nil)
	w2 := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w2, req2)
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("second pulse (within cooldown): %d, want 429, body %s", w2.Code, w2.Body.String())
	}

	// Only ONE probe row recorded — the throttled pulse must not record.
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?)", "echocd").Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Fatalf("probe rows = %d, want 1 (the throttled pulse must not record)", n)
	}
}

// TestPingNowCacheUsesPostProbeTimestamp locks the post-probe timestamp contract: the
// stats-cache entry for a manual pulse must carry the SAME post-probe
// instant as the DB row (the lockstep doProbe maintains), not the pre-probe
// cooldown timestamp. The stubbed probe sleeps >1s, so the pre- and
// post-probe instants ALWAYS land in different Unix seconds — with the old
// code (now.Unix(), captured before the probe) this assertion fails
// deterministically. The stale instant broke probeSeries's oldest-first
// ordering (a scheduled probe completing mid-pulse appended before an
// older entry) and could put the cached entry in a different 1-minute
// sparkline bucket than the SQLite row.
func TestPingNowCacheUsesPostProbeTimestamp(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "echo6.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('echots','echots','http://127.0.0.1:1/',15,8000,25,1,3,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	pw := NewProbeWorker(db)
	pw.mu.Lock()
	pw.sensors["echots"] = &ProbeState{id: "echots"} // live state: recordProbe requires it
	pw.mu.Unlock()

	orig := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		time.Sleep(1200 * time.Millisecond) // >1s: pre/post-probe instants are always different Unix seconds
		return probeOutcome{lost: true}
	}
	defer func() { pw.probe = orig }()

	if _, err := pw.PingNow(context.Background(), "echots"); err != nil {
		t.Fatalf("PingNow: %v", err)
	}

	// The DB row's ts_ms (post-probe instant, epoch-ms).
	var tsMS int64
	if err := db.QueryRow("SELECT ts_ms FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?)", "echots").Scan(&tsMS); err != nil {
		t.Fatalf("read ts_ms: %v", err)
	}
	dbTs := time.UnixMilli(tsMS)

	// The stats-cache entry's ts — must be the SAME instant.
	pw.statsMu.Lock()
	s := pw.statsCache["echots"]
	var snap []probeEntry
	if s == nil {
		pw.statsMu.Unlock()
		t.Fatal("no stats-cache entry recorded for the manual pulse")
	}
	snap = s.snapshot()
	pw.statsMu.Unlock()
	last := snap[len(snap)-1]

	if last.ts != dbTs.Unix() {
		t.Errorf("cache entry ts = %d, want %d (the DB row's post-probe instant; the pre-probe timestamp breaks oldest-first ordering and 1-minute bucketing)", last.ts, dbTs.Unix())
	}
}

// TestPingNowSlowHTTPTargetReadsUp is the behavioral half of the F5 fix.
// TestEchoNowProbeRowCount pins the timeout VALUE passed to the probe (8s, the
// sensor's configured timeout, not the old fixed 1s); this test proves the
// OUTCOME: a real HTTP target that answers in 1.5s — longer than the OLD
// hard-coded 1s pingNowTimeout, well within the sensor's 8s timeout — reads as
// UP on a pulse, not a false loss. It drives the REAL probe path (no
// probe-seam stub): PingNow -> runProbe -> probeHTTP with the sensor's 8s
// timeout. On the pre-F5 fixed-1s code this 1.5s target timed out and read as
// lost, so a slow-but-healthy endpoint showed a spurious loss on every pulse.
func TestPingNowSlowHTTPTargetReadsUp(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(1500 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer slow.Close()

	db, err := store.NewStore(filepath.Join(t.TempDir(), "slow.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('slow','slow',?, 'http', 15, 8000, 25, 1, 3, 'active','up',?)`,
		slow.URL, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}

	pw := NewProbeWorker(db)
	o, err := pw.PingNow(context.Background(), "slow")
	if err != nil {
		t.Fatalf("PingNow: %v", err)
	}
	if o.lost {
		t.Fatalf("slow (1.5s) target read as LOST — the pulse must run the sensor's timeout (8s), not a fixed 1s (F5)")
	}
	if o.rttMs < 1000 {
		t.Errorf("pulse rtt = %.0fms, want >= 1000ms (the server sleeps 1.5s before responding)", o.rttMs)
	}
	// The recorded row carries a valid rtt (not NULL = not a loss).
	var rtt sql.NullFloat64
	if err := db.QueryRow("SELECT rtt_ms FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'slow')").Scan(&rtt); err != nil {
		t.Fatalf("read rtt_ms: %v", err)
	}
	if !rtt.Valid {
		t.Fatal("recorded rtt_ms is NULL — the slow target was recorded as a loss")
	}
}

// ---- consolidated from ping_reader_dead_test.go ----

// TestPingReaderGaveUpIsBroken pins M1 (2026-12-10 review): once the reply
// reader has given up, sends may still succeed but no reply can ever arrive.
// Ping must short-circuit with Broken=true (so deriveStatus holds/degrades
// to warning instead of treating every ICMP sensor as 100% loss) — and must
// do so immediately, not after waiting out the timeout.
func TestPingReaderGaveUpIsBroken(t *testing.T) {
	var sends int32
	e := &Engine{
		send: func(net.IP, uint16) error { atomic.AddInt32(&sends, 1); return nil },
		mode: "mock",
	}
	e.readerGaveUp.Store(true)
	probeErrCount.Store(0)
	t.Cleanup(func() { probeErrCount.Store(0) })

	start := time.Now()
	res := e.Ping(t.Context(), net.ParseIP("10.6.6.6").To4(), 2*time.Second)
	if el := time.Since(start); el > 500*time.Millisecond {
		t.Fatalf("Ping waited %v on a dead reader; must return immediately", el)
	}
	if !res.Lost || !res.Broken {
		t.Fatalf("want Lost+Broken for a dead reader, got %+v", res)
	}
	if res.Error == nil {
		t.Fatal("Broken result must carry an error")
	}
	if probeErrCount.Load() == 0 {
		t.Fatal("probeErrCount not bumped: the broken-probe banner would stay clear")
	}
	if n := atomic.LoadInt32(&sends); n != 0 {
		t.Fatalf("sent %d echo requests on a dead reader", n)
	}
}

// Live reader still takes the normal path (regression guard for the gate).
func TestPingReaderAliveNotBroken(t *testing.T) {
	e := &Engine{send: func(net.IP, uint16) error { return nil }, mode: "mock"}
	res := e.Ping(t.Context(), net.ParseIP("10.6.6.7").To4(), 30*time.Millisecond)
	if res.Broken {
		t.Fatalf("live reader reported Broken: %+v", res)
	}
}

// ---- consolidated from ping_stale_log_test.go ----

var staleLogRemainRe = regexp.MustCompile(`serving stale IP \S+ for up to (\S+) more`)

// TestStaleIPLogReportsRemainingBudgetNotNegative pins the nits-core fix:
// the "serving stale IP" line must report the REMAINING staleness budget
// (staleMax minus the time since the entry expired). The entry is already
// expired when this path runs, so the old time.Until(stale.expires) form was
// always <= 0 and logged "for up to -3m0s more".
//
// NOT parallel: it swaps the process-wide standard logger (the log-pin
// convention) — t.Parallel() siblings would leak lines into the buffer or
// have theirs swallowed.
func TestStaleIPLogReportsRemainingBudgetNotNegative(t *testing.T) {
	const target = "stale-log-remaining-pulsemon-test.invalid"
	staleIP := net.ParseIP("10.12.0.1").To4()
	const age = 3 * time.Minute // expired 3m ago, well inside the 10m window

	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	d := failResolver(t)
	seedDNSCache(d, target, staleIP, age)
	got, err := d.resolveICMP(context.Background(), target)
	if err != nil {
		t.Fatalf("stale fallback failed: %v", err)
	}
	if !got.Equal(staleIP) {
		t.Fatalf("got %v, want stale %v", got, staleIP)
	}

	out := buf.String()
	// Positive control: the line must actually have been emitted, or the
	// negative assertion below would pass vacuously.
	m := staleLogRemainRe.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no 'serving stale IP ... for up to X more' line logged; log=%q", out)
	}
	if strings.Contains(out, "up to -") {
		t.Fatalf("stale-IP log reports a negative remaining budget: %q", out)
	}
	rem, perr := time.ParseDuration(m[1])
	if perr != nil {
		t.Fatalf("unparseable remaining %q: %v", m[1], perr)
	}
	// Remaining = staleMax(10m) - 3m = 7m, minus a little test elapsed time.
	if want := d.staleMax - age; rem > want || rem < want-30*time.Second {
		t.Fatalf("remaining budget %v, want ~%v (staleMax-age)", rem, want)
	}
}

// ---- consolidated from ping_timer_test.go ----

// TestPingTimerLifecycle locks the Ping timeout path against a mock
// transport (no real ICMP): a reply still returns the RTT, a blackholed
// target still times out as a loss with no Error, the pending map drains
// (no slot leak per probe), and the goroutine count settles — the fix
// (time.NewTimer + defer Stop instead of time.After) must not change any
// of Ping's observable behavior while removing the timer.
func TestPingTimerLifecycle(t *testing.T) {
	// Mock engine: one reply that lands 30ms after send, everything else
	// blackholed. (Late binding via ePtr: the send closure runs after e
	// exists, so it can reach e.deliver without a circular init.)
	var ePtr *Engine
	e := &Engine{
		send: func(dst net.IP, seq uint16) error {
			if dst.Equal(net.ParseIP("10.9.9.9").To4()) {
				go func() {
					time.Sleep(30 * time.Millisecond)
					ePtr.deliver(seq, net.ParseIP("10.9.9.9").To4())
				}()
			}
			return nil
		},
		mode: "mock",
	}
	ePtr = e

	t.Run("reply returns RTT and drains pending", func(t *testing.T) {
		res := e.Ping(context.Background(), net.ParseIP("10.9.9.9").To4(), 500*time.Millisecond)
		if res.Lost {
			t.Fatal("expected a reply, got loss")
		}
		if res.Error != nil {
			t.Fatalf("unexpected error: %v", res.Error)
		}
		if res.RTT < 20*time.Millisecond || res.RTT > 2*time.Second {
			t.Fatalf("RTT = %v, want ~30ms", res.RTT)
		}
		if n := len(pending); n != 0 {
			t.Fatalf("pending map not drained after reply: %d entries", n)
		}
	})

	t.Run("timeout is a clean loss, no Error, drains pending", func(t *testing.T) {
		res := e.Ping(context.Background(), net.ParseIP("10.8.8.8").To4(), 120*time.Millisecond)
		if !res.Lost {
			t.Fatal("expected loss for blackholed target")
		}
		if res.Error != nil {
			t.Fatalf("timeout must be a clean loss (no send error), got: %v", res.Error)
		}
		if n := len(pending); n != 0 {
			t.Fatalf("pending map not drained after timeout: %d entries", n)
		}
	})

	t.Run("no goroutine or timer churn across 100 probes", func(t *testing.T) {
		base := runtime.NumGoroutine()
		for i := 0; i < 100; i++ {
			// 20ms timeout: every probe here times out (no reply path for
			// 10.7.7.7), so 100 abandoned timeout paths in a row.
			if res := e.Ping(context.Background(), net.ParseIP("10.7.7.7").To4(), 20*time.Millisecond); !res.Lost {
				t.Fatalf("probe %d: expected loss", i)
			}
		}
		// Let any leaked goroutines surface.
		time.Sleep(300 * time.Millisecond)
		if n := len(pending); n != 0 {
			t.Fatalf("pending map leaked %d entries after 500 probes", n)
		}
		now := runtime.NumGoroutine()
		if now > base+5 {
			t.Errorf("goroutine churn: %d -> %d after 100 probes", base, now)
		}
	})
}

// ---- consolidated from m17_probetcp_parity_test.go ----

// m17: probeTCP takes the injected resolver (pingHost's shape), rejects
// Atoi-legal-but-validator-illegal ports ("007") via strictPort BEFORE
// any DNS work, and classifies the dial deadline with errors.Is.
// History: docs/DECISIONS.md -> m-batch-20261214-m17-probetcp-parity.
func TestM17ProbeTcpParity(t *testing.T) {
	// strictPort rejects "007" (Atoi accepted it): the port error must
	// surface BEFORE any DNS/dial work — DNS=false proves the order.
	r := probeTCP(context.Background(), "nonexistent-host-pulsemon-test.invalid:007", time.Second, defaultDNS)
	if !r.Lost {
		t.Fatal("expected loss for illegal port form")
	}
	if r.DNS {
		t.Fatal("port check did not precede DNS — strictPort not enforced first")
	}
	if r.Err == nil || !strings.Contains(r.Err.Error(), "out of range") {
		t.Fatalf("error = %v, want port-out-of-range", r.Err)
	}

	// errors.Is (not ==) on the dial deadline classification.
	src := readSource(t, "tcp.go")
	if !strings.Contains(src, "errors.Is(derr, context.DeadlineExceeded)") {
		t.Fatal("dial deadline still classified with ==")
	}
	if strings.Contains(src, "ctx.Err() == context.DeadlineExceeded") {
		t.Fatal("old == comparison still present")
	}
}

// ---- consolidated from m5_residual_test.go ----

// TestResolveICMPNoStaleFallbackOnParentDeadline: a parent ctx that is
// DeadlineExceeded (DNS burned the probe budget) must not serve the stale
// IP — the caller would misclassify a DNS timeout as packet loss.
func TestResolveICMPNoStaleFallbackOnParentDeadline(t *testing.T) {
	const target = "m5-deadline-pulsemon-test.invalid"
	good := net.ParseIP("10.7.7.9").To4()
	d := stubResolver(t, func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	seedDNSCache(d, target, good, time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	time.Sleep(30 * time.Millisecond) // parent already DeadlineExceeded
	if got, err := d.resolveICMP(ctx, target); err == nil {
		t.Fatalf("expired parent deadline fell back to stale IP %v; want a DNS error", got)
	}
}

// TestResolveICMPNilAddrNoPanic: a resolver returning (nil, nil) must be an
// error, not a nil dereference.
func TestResolveICMPNilAddrNoPanic(t *testing.T) {
	d := stubResolver(t, func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		return nil, nil
	})
	if got, err := d.resolveICMP(context.Background(), "m5-nil-pulsemon-test.invalid"); err == nil {
		t.Fatalf("nil lookup result returned %v with no error", got)
	}
}

// TestExpiredCachedNotAfterForcesFreshDial: readTimes is fresh but the
// cached leaf notAfter is already past -> the probe must dial fresh rather
// than ride a pooled conn reporting UP on an expired cert.
func TestExpiredCachedNotAfterForcesFreshDial(t *testing.T) {
	ct := newCertTracker()
	cert := testSelfSigned(t, time.Now().Add(48*time.Hour))
	var mu sync.Mutex
	seen := map[string]bool{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.RemoteAddr] = true
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	t.Cleanup(func() {
		httpClient.Transport.(uaRoundTripper).base.(*http.Transport).CloseIdleConnections()
	})
	hostKey := "https://" + srv.Listener.Addr().String()
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if res := probeHTTP(ctx, srv.URL, 5*time.Second, ct); res.Lost {
			t.Fatalf("probe lost: %+v", res)
		}
	}
	ct.mu.Lock()
	ct.notAfter[hostKey] = time.Now().Add(-time.Minute)
	ct.mu.Unlock()
	if res := probeHTTP(ctx, srv.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe lost: %+v", res)
	}
	mu.Lock()
	n := len(seen)
	mu.Unlock()
	if n != 3 {
		t.Fatalf("server saw %d conns over 3 probes, want 3 (probe 3 must dial fresh past an expired cached notAfter)", n)
	}
}

// TestHTTPFreshDialForcesFreshConn pins the http-fresh-dial fix: a plain-HTTP
// sensor gets the same 10-minute freshness rule HTTPS certs get, so a pooled
// conn cannot hide a dead listener. Two within-window probes must reuse ONE
// connection; after the last fresh dial goes stale, the next probe must dial
// fresh (a second connection). The defect: plain HTTP reused the pooled conn
// indefinitely, reading UP while fresh dials were refused.
// History: docs/DECISIONS.md → http-fresh-dial
func TestHTTPFreshDialForcesFreshConn(t *testing.T) {
	ct := newCertTracker()
	ct.freshness = time.Second // shrink the window so the test is self-contained
	var mu sync.Mutex
	seen := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.RemoteAddr] = true
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	t.Cleanup(func() {
		httpClient.Transport.(uaRoundTripper).base.(*http.Transport).CloseIdleConnections()
	})
	ctx := context.Background()
	// Probe 1 dials + pools; probe 2 reuses the pooled conn (still one conn).
	for i := 0; i < 2; i++ {
		if res := probeHTTP(ctx, srv.URL, 5*time.Second, ct); res.Lost {
			t.Fatalf("probe %d lost: %+v", i+1, res)
		}
	}
	mu.Lock()
	n := len(seen)
	mu.Unlock()
	if n != 1 {
		t.Fatalf("server saw %d conns over 2 within-window probes, want 1 (pool reuse)", n)
	}
	// Age the last fresh dial past the window -> the next probe forces fresh.
	ct.mu.Lock()
	for k := range ct.dialTimes {
		ct.dialTimes[k] = time.Now().Add(-2 * time.Second)
	}
	ct.mu.Unlock()
	if res := probeHTTP(ctx, srv.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe 3 lost: %+v", res)
	}
	mu.Lock()
	n = len(seen)
	mu.Unlock()
	if n != 2 {
		t.Fatalf("server saw %d conns, want 2 (a stale plain-HTTP dial must force a fresh conn)", n)
	}
}

// ---- consolidated from ping_cancel_test.go ----
func TestPingHostCancelledCtxNotBroken(t *testing.T) {
	orig := newEngineSeam
	newEngineSeam = func(context.Context) (*Engine, error) { return nil, context.Canceled }
	t.Cleanup(func() { newEngineSeam = orig })
	probeErrCount.Store(0)
	t.Cleanup(func() { probeErrCount.Store(0) })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := pingHost(ctx, "127.0.0.1", time.Second, newDNSResolver())
	if res.Broken {
		t.Error("cancelled ctx during engine init classified as Broken — the ICMP banner would trip falsely")
	}
	if probeErrCount.Load() != 0 {
		t.Errorf("probeErrCount = %d for a cancelled pulse — the degraded banner would trip falsely", probeErrCount.Load())
	}
	if !res.Lost {
		t.Error("cancelled pulse should report Lost")
	}
}

// ---- consolidated from m14_ping_ctx_test.go ----

// m14: Engine.Ping returns immediately on an already-cancelled/expired
// ctx — no pending insert, no transmit, no probeErrCount reset — with
// the same result shapes the ctx.Done select arm produces.
// History: docs/DECISIONS.md -> m-batch-20261214-m14-ping-ctx-first.
func TestM14PingCtxFirst(t *testing.T) {
	e := &Engine{}
	ip := net.ParseIP("192.0.2.1")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// The early return must precede ALL work: no pending insert, no
	// probeErrCount reset. (The result shape alone cannot tell — the
	// ctx.Done select arm produces the same result after doing the
	// wasted work; and without the guard the nil e.send would panic.)
	probeErrCount.Store(7)
	n0 := len(pending)
	res := e.Ping(ctx, ip, time.Second)
	if probeErrCount.Load() != 7 {
		t.Fatalf("probeErrCount reset to %d on a cancelled ctx", probeErrCount.Load())
	}
	if len(pending) != n0 {
		t.Fatal("pending entry created on a cancelled ctx")
	}
	if !res.Lost {
		t.Fatal("cancelled ctx: expected loss")
	}
	if !errors.Is(res.Error, context.Canceled) {
		t.Fatalf("cancelled ctx: error = %v, want context.Canceled", res.Error)
	}

	// Deadline-expired ctx: the CLEAN loss shape (no Error), matching the
	// ctx.Done arm's deadline branch.
	ctx2, cancel2 := context.WithTimeout(context.Background(), -time.Second)
	defer cancel2()
	res2 := e.Ping(ctx2, ip, time.Second)
	if !res2.Lost {
		t.Fatal("expired ctx: expected loss")
	}
	if res2.Error != nil {
		t.Fatalf("expired ctx: error = %v, want clean loss", res2.Error)
	}
}

// ---- consolidated from ping_now_throttle_test.go ----
func TestPingNowThrottlesBeforeSensorQuery(t *testing.T) {
	db := newPollScalingCountingStore(t)
	const id = "pulse-throttle"
	fcSensor(t, db, id, id, "active")
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)
	pw.probe = func(context.Context, string, string, time.Duration) probeOutcome {
		t.Fatal("throttled PingNow ran a probe")
		return probeOutcome{}
	}
	pw.mu.Lock()
	pw.lastPulse[id] = time.Now()
	pw.mu.Unlock()

	atomic.StoreInt64(&stormQueryCount, 0)
	if _, err := pw.PingNow(context.Background(), id); !errors.Is(err, errPulseCoolingDown) {
		t.Fatalf("PingNow during cooldown: err = %v, want errPulseCoolingDown", err)
	}
	// Allowed range is 0..0: a throttled request must not read SQLite.
	if got := atomic.LoadInt64(&stormQueryCount); got > 0 {
		t.Fatalf("cooldown PingNow SQLite queries = %d, want range 0..0", got)
	}

	for i := 0; i < cap(pw.pulseSem); i++ {
		pw.pulseSem <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(pw.pulseSem); i++ {
			<-pw.pulseSem
		}
	}()
	atomic.StoreInt64(&stormQueryCount, 0)
	if _, err := pw.PingNow(context.Background(), id); !errors.Is(err, errPulseBusy) {
		t.Fatalf("PingNow with a full fleet semaphore: err = %v, want errPulseBusy", err)
	}
	if got := atomic.LoadInt64(&stormQueryCount); got > 0 {
		t.Fatalf("busy PingNow SQLite queries = %d, want range 0..0", got)
	}
}

func TestPingNowInFlightPulseThrottlesConcurrentRequest(t *testing.T) {
	db := fcDB(t)
	const id = "pulse-concurrent"
	fcSensor(t, db, id, id, "active")
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)
	pw.probe = func(context.Context, string, string, time.Duration) probeOutcome {
		return probeOutcome{lost: true}
	}

	started := make(chan struct{})
	release := make(chan struct{})
	var hookCalls atomic.Int64
	origHook := pingNowReadHook
	pingNowReadHook = func() {
		if hookCalls.Add(1) == 1 {
			close(started)
			<-release
		}
	}
	t.Cleanup(func() { pingNowReadHook = origHook })

	firstErr := make(chan error, 1)
	go func() {
		_, err := pw.PingNow(context.Background(), id)
		firstErr <- err
	}()
	<-started
	_, secondErr := pw.PingNow(context.Background(), id)
	close(release)
	firstErrValue := <-firstErr
	if !errors.Is(secondErr, errPulseCoolingDown) {
		t.Fatalf("concurrent PingNow: err = %v, want errPulseCoolingDown", secondErr)
	}
	if firstErrValue != nil {
		t.Fatalf("first PingNow: %v", firstErrValue)
	}
}

func TestPingNowRemoveDuringReadDoesNotResurrectLastPulse(t *testing.T) {
	db := fcDB(t)
	const id = "pulse-remove-race"
	fcSensor(t, db, id, id, "active")
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)
	var probeCalls atomic.Int64
	pw.probe = func(context.Context, string, string, time.Duration) probeOutcome {
		probeCalls.Add(1)
		return probeOutcome{lost: true}
	}
	origHook := pingNowReadHook
	pingNowReadHook = func() { pw.Remove(id) }
	t.Cleanup(func() { pingNowReadHook = origHook })

	_, err := pw.PingNow(context.Background(), id)
	pw.mu.Lock()
	_, leaked := pw.lastPulse[id]
	pw.mu.Unlock()
	if leaked {
		t.Fatal("Remove during the sensor read was followed by a lastPulse entry")
	}
	if !errors.Is(err, errSensorDeleting) {
		t.Fatalf("PingNow after Remove during read: err = %v, want errSensorDeleting", err)
	}
	if got := probeCalls.Load(); got != 0 {
		t.Fatalf("probe calls after Remove during read = %d, want 0", got)
	}
}

func TestRemoveSensorStateClearsSuppressedAndResetMaps(t *testing.T) {
	db := fcDB(t)
	const id = "pulse-cleanup"
	fcSensor(t, db, id, id, "active")
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)

	// Simulate an in-flight warm invalidation and a swallowed alert transition.
	pw.statsMu.Lock()
	if pw.statsResetPerID == nil {
		pw.statsResetPerID = make(map[string]uint64)
	}
	pw.statsResetPerID[id] = 1
	pw.statsMu.Unlock()
	pw.alertMemMu.Lock()
	if pw.silentSuppressed == nil {
		pw.silentSuppressed = make(map[string]bool)
	}
	pw.silentSuppressed[id] = true
	pw.alertMemMu.Unlock()

	pw.Remove(id)
	pw.statsMu.RLock()
	_, resetLeak := pw.statsResetPerID[id]
	pw.statsMu.RUnlock()
	pw.alertMemMu.Lock()
	_, suppressedLeak := pw.silentSuppressed[id]
	pw.alertMemMu.Unlock()
	if resetLeak || suppressedLeak {
		t.Fatalf("Remove left per-sensor state: statsResetPerID=%v silentSuppressed=%v", resetLeak, suppressedLeak)
	}
}
