package main

// M13 regression pins (Gemini review v1.2.8): multi-IP dial fallback
// never reached the secondary IPs. webhookDialer has Timeout: 0, and
// dialChecked/dialCheckedCleartext passed the FULL parent context to
// every IP in the loop: on a dual-stack host with a blackholed ips[0]
// (broken IPv6 route), the first IP consumed the entire 10s/15s
// deadline and the healthy ips[1] was dialed with an already-expired
// context — DialContext checks ctx.Err() first, so no SYN ever left for
// the address that would have worked. All 3 alert retries failed.
//
// Fix shape (mirrors stdlib net.partialDeadline): slice the remaining
// deadline across the remaining addresses, capped at 3s per attempt
// EXCEPT the last address (which keeps the uncapped remainder so the
// full budget stays usable on the final chance). The pinning contract
// is untouched: every IP is still blocklist-CHECKED before any dial,
// and only checked IPs are ever dialed.
//
// Deterministic: the blackholed IP's fake dial waits on the attempt
// context's Done channel (the slice expiry IS the clock — no wall-clock
// races), and the healthy IP's fake returns a pipe conn instantly.

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type m13Attempt struct {
	host string
	rem  time.Duration // remaining deadline on the attempt ctx at dial time
}

// m13FakeDialer is a per-IP tcpDialer fake: hosts in black wait for the
// attempt context to expire (the blackhole), hosts in conns get the
// conn, everything else fails fast — so a test can observe WHICH ips
// were dialed and with WHAT deadline without any real network.
type m13FakeDialer struct {
	mu       sync.Mutex
	attempts []m13Attempt
	black    map[string]bool
	conns    map[string]net.Conn
}

func (f *m13FakeDialer) DialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(addr)
	rem := time.Duration(1 << 62) // no deadline: unbounded sentinel
	if dl, ok := ctx.Deadline(); ok {
		rem = time.Until(dl)
	}
	f.mu.Lock()
	f.attempts = append(f.attempts, m13Attempt{host: host, rem: rem})
	f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err // a real dialer refuses an expired ctx before any SYN
	}
	if f.black[host] {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if c, ok := f.conns[host]; ok {
		return c, nil
	}
	return nil, fmt.Errorf("m13: unexpected dial to %s", host)
}

func (f *m13FakeDialer) attemptList() []m13Attempt {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]m13Attempt, len(f.attempts))
	copy(out, f.attempts)
	return out
}

func m13Pipe(t *testing.T) net.Conn {
	t.Helper()
	c, p := net.Pipe()
	t.Cleanup(func() { c.Close(); p.Close() })
	return c
}

// TestM13DialFallsBackPastBlackholedIP is the load-bearing pin: with a
// blackholed ips[0] and a healthy ips[1], the dial must FALL BACK to
// ips[1] and return its conn. On the old shape the full parent deadline
// went to ips[0], the blackhole ate all of it, and ips[1] was dialed
// with an expired context (the fake refuses it exactly like a real
// dialer) — the call failed with DeadlineExceeded without ever trying
// the address that worked. Both dial sites are pinned (the card cites
// dialChecked AND dialCheckedCleartext; they shared the defect).
func TestM13DialFallsBackPastBlackholedIP(t *testing.T) {
	withFakeResolver(t, map[string][]net.IP{
		"dual.example": {net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2")},
	})
	orig := webhookDialer
	t.Cleanup(func() { webhookDialer = orig })

	run := func(name string, fn func(ctx context.Context) (net.Conn, error)) {
		t.Run(name, func(t *testing.T) {
			healthy := m13Pipe(t)
			d := &m13FakeDialer{
				black: map[string]bool{"10.0.0.1": true},
				conns: map[string]net.Conn{"10.0.0.2": healthy},
			}
			webhookDialer = d
			// Fresh 1s budget per call: the blackholed first IP gets a
			// 500ms slice, the healthy second IP the remainder.
			ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
			defer cancel()
			conn, err := fn(ctx)
			if err != nil {
				t.Fatalf("%s with blackholed ips[0]: %v, want fallback to the healthy ips[1]", name, err)
			}
			if conn != healthy {
				t.Fatal("fallback returned the wrong conn")
			}
			attempts := d.attemptList()
			if len(attempts) != 2 || attempts[0].host != "10.0.0.1" || attempts[1].host != "10.0.0.2" {
				t.Fatalf("attempts = %+v, want [10.0.0.1 10.0.0.2] in order", attempts)
			}
		})
	}
	run("dialChecked", func(ctx context.Context) (net.Conn, error) {
		return dialChecked(ctx, "tcp", "dual.example:443")
	})
	run("dialCheckedCleartext", func(ctx context.Context) (net.Conn, error) {
		return dialCheckedCleartext(ctx, "tcp", "dual.example:80")
	})
}

// TestM13PerAttemptDeadlineCapped pins the slicing shape itself: the
// first of two IPs gets min(remaining/2, 3s) — here 10s/2 = 5s capped
// to ~3s — and the LAST ip keeps the uncapped remainder (~7s) so the
// full budget stays usable on the final chance. On the old shape the
// first attempt ran with the FULL parent deadline (no slicing at all).
func TestM13PerAttemptDeadlineCapped(t *testing.T) {
	withFakeResolver(t, map[string][]net.IP{
		"dual.example": {net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2")},
	})
	healthy := m13Pipe(t)
	d := &m13FakeDialer{conns: map[string]net.Conn{"10.0.0.2": healthy}}
	// 10.0.0.1 has no conn → fails fast after recording its attempt
	// slice; no waiting, the cap assertion is pure arithmetic.
	orig := webhookDialer
	webhookDialer = d
	t.Cleanup(func() { webhookDialer = orig })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := dialChecked(ctx, "tcp", "dual.example:443")
	if err != nil || conn != healthy {
		t.Fatalf("dialChecked = (%v, %v), want the fallback conn", conn, err)
	}
	attempts := d.attemptList()
	if len(attempts) != 2 {
		t.Fatalf("attempts = %+v, want 2", attempts)
	}
	if attempts[0].rem > 3500*time.Millisecond || attempts[0].rem < 2500*time.Millisecond {
		t.Errorf("first attempt deadline = %v, want the ~3s per-attempt cap (old shape: the FULL parent deadline, no slicing)", attempts[0].rem)
	}
	if attempts[1].rem <= 3500*time.Millisecond {
		t.Errorf("last attempt deadline = %v, want the uncapped remainder (> 3.5s of the 10s budget)", attempts[1].rem)
	}
}

// TestM13BlockedIPNeverDialed is the pinning guard: the M13 fallback
// must not weaken the DNS-rebinding defense — a blocked record aborts
// BEFORE any dial, so the fake dialer sees zero attempts. (Passes on
// both shapes by design; it exists so a future "fix" that dials first
// cannot slip through.)
func TestM13BlockedIPNeverDialed(t *testing.T) {
	withFakeResolver(t, map[string][]net.IP{
		"rebind.example": {net.ParseIP("127.0.0.1"), net.ParseIP("10.0.0.2")},
	})
	d := &m13FakeDialer{conns: map[string]net.Conn{"10.0.0.2": m13Pipe(t)}}
	orig := webhookDialer
	webhookDialer = d
	t.Cleanup(func() { webhookDialer = orig })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := dialChecked(ctx, "tcp", "rebind.example:443")
	if err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("dialChecked with a blocked record = %v, want the blocklist refusal", err)
	}
	if attempts := d.attemptList(); len(attempts) != 0 {
		t.Fatalf("dialer dialed %+v despite a blocked record — check-before-dial pinning must survive the M13 fallback", attempts)
	}
}
