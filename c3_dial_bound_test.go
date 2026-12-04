package main

// C3: every probe TCP dial is bounded. net/http strips the request
// deadline from the dial context (probe-verified on Go 1.27.4: the dial
// ctx carries no deadline and request cancellation does not fire its Done
// while the dial is in flight), so the bound must ride as a context VALUE
// plus an explicit dialer ceiling. These pins fail behaviorally when any
// layer regresses: the value plumbing, the min(timeout, ceiling) rule,
// the dialer's own Timeout, or the end-to-end guarantee that a blackholed
// dial dies with the probe.

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// c3RecordingDialer is a seam dialer that records the deadline (if any)
// the dial context carries, then fails the dial immediately — the bound is
// observable without waiting for it.
type c3RecordingDialer struct {
	mu    sync.Mutex
	calls int
	dls   []time.Time // deadlines seen on dial contexts
}

func (d *c3RecordingDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.calls++
	if dl, ok := ctx.Deadline(); ok {
		d.dls = append(d.dls, dl)
	}
	d.mu.Unlock()
	return nil, errors.New("c3: synthetic dial failure")
}

func (d *c3RecordingDialer) lastDeadline() (dl time.Time, ok bool, calls int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.dls) == 0 {
		return time.Time{}, false, d.calls
	}
	return d.dls[len(d.dls)-1], true, d.calls
}

func (d *c3RecordingDialer) reset() {
	d.mu.Lock()
	d.calls = 0
	d.dls = nil
	d.mu.Unlock()
}

// withC3Dialer swaps the probe dialer seam for the duration of a test.
func withC3Dialer(t *testing.T) *c3RecordingDialer {
	t.Helper()
	d := &c3RecordingDialer{}
	old := probeDialer
	probeDialer = d
	t.Cleanup(func() { probeDialer = old })
	return d
}

// TestC3DialBoundCarriesProbeTimeout pins dialWithProbeTimeout's bound
// rule at BOTH dial sites (probeDial and probeDialTLS): the dial context
// must carry min(probeTimeout, probeDialBound) as a deadline — the probe
// timeout when it is below the ceiling, the ceiling otherwise, including
// when no value or a non-positive value is present.
func TestC3DialBoundCarriesProbeTimeout(t *testing.T) {
	d := withC3Dialer(t)
	cases := []struct {
		name     string
		value    time.Duration // probeTimeoutKey value (0 = absent from ctx)
		expected time.Duration
	}{
		{"probe timeout below ceiling", 2 * time.Second, 2 * time.Second},
		{"probe timeout above ceiling clamps", 45 * time.Second, probeDialBound},
		{"no value falls back to ceiling", 0, probeDialBound},
		{"non-positive value falls back to ceiling", -time.Second, probeDialBound},
	}
	sites := []struct {
		name string
		call func(context.Context) error
	}{
		{"probeDial", func(ctx context.Context) error { _, err := probeDial(ctx, "tcp", "192.0.2.1:80"); return err }},
		{"probeDialTLS", func(ctx context.Context) error { _, err := probeDialTLS(ctx, "tcp", "192.0.2.1:80"); return err }},
	}
	for _, tc := range cases {
		for _, site := range sites {
			t.Run(tc.name+"/"+site.name, func(t *testing.T) {
				d.reset()
				ctx := context.Background()
				if tc.value != 0 {
					ctx = context.WithValue(ctx, probeTimeoutKey{}, tc.value)
				}
				start := time.Now()
				if err := site.call(ctx); err == nil {
					t.Fatal("synthetic dial should fail")
				}
				dl, ok, calls := d.lastDeadline()
				if calls == 0 {
					t.Fatal("dial seam was not called")
				}
				if !ok {
					t.Fatal("dial context carried NO deadline — the bound did not reach the dialer (C3 regression)")
				}
				got := dl.Sub(start)
				// The deadline is drawn at dial time: allow scheduling
				// lag upward, and a half-second downward so a ceiling
				// mix-up (30s vs 2s) can never slip through.
				if got < tc.expected-500*time.Millisecond || got > tc.expected+2*time.Second {
					t.Fatalf("dial bound = %v, want %v", got.Round(100*time.Millisecond), tc.expected)
				}
			})
		}
	}
}

// TestC3ProbeHTTPBoundsDialToProbeTimeout pins the end-to-end plumbing:
// probeHTTP must set the probe-timeout VALUE so the dial hooks can bound
// the dial — the transport strips the deadline, so without the value the
// dial would run to the 30s ceiling instead of the probe's 2s.
func TestC3ProbeHTTPBoundsDialToProbeTimeout(t *testing.T) {
	d := withC3Dialer(t)
	start := time.Now()
	res := probeHTTP(context.Background(), "http://192.0.2.1:9/", 2*time.Second, newCertTracker())
	if !res.Lost {
		t.Fatalf("probe against a failing dial seam should be a loss: %+v", res)
	}
	dl, ok, calls := d.lastDeadline()
	if calls == 0 {
		t.Fatal("dial seam was not called — probeHTTP never dialed")
	}
	if !ok {
		t.Fatal("dial context carried NO deadline — probeHTTP did not plumb the probe timeout to the dial (C3 regression)")
	}
	if got := dl.Sub(start); got < 1500*time.Millisecond || got > 4*time.Second {
		t.Fatalf("dial bound = %v, want ~2s (the probe's own timeout, not the 30s ceiling)", got.Round(100*time.Millisecond))
	}
}

// c3BlackholeDialer blocks on the dial context's Done channel — the shape
// of a blackholed target, whose SYN never completes — with a safety cap so
// a regression cannot hang the suite. capped=true means it returned via
// the cap (the dial ctx carried no deadline), not via the ctx.
type c3BlackholeDialer struct {
	mu       sync.Mutex
	returned bool
	elapsed  time.Duration
	capped   bool
}

func (d *c3BlackholeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	start := time.Now()
	select {
	case <-ctx.Done():
		d.mu.Lock()
		d.returned, d.elapsed, d.capped = true, time.Since(start), false
		d.mu.Unlock()
		return nil, ctx.Err()
	case <-time.After(10 * time.Second):
		d.mu.Lock()
		d.returned, d.elapsed, d.capped = true, time.Since(start), true
		d.mu.Unlock()
		return nil, errors.New("c3: blackhole dial ran to the safety cap — the dial context carried no deadline")
	}
}

func (d *c3BlackholeDialer) snapshot() (returned bool, elapsed time.Duration, capped bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.returned, d.elapsed, d.capped
}

// TestC3BlackholedDialDiesWithTheProbe is the defect shape itself: with
// the OLD unbounded dialer the stuck dial outlived the probe (the OS
// SYN-retry timeout, ~127s; redirect_rebinding_test.go hit a ~2-min hang).
// The bound must kill the dial at the probe's own timeout. Deterministic:
// the dialer returns via its ctx deadline, and the test polls for the
// return rather than sleeping a fixed window.
func TestC3BlackholedDialDiesWithTheProbe(t *testing.T) {
	d := &c3BlackholeDialer{}
	old := probeDialer
	probeDialer = d
	t.Cleanup(func() { probeDialer = old })

	const probeTimeout = 1 * time.Second
	start := time.Now()
	res := probeHTTP(context.Background(), "http://192.0.2.1:9/", probeTimeout, newCertTracker())
	probeElapsed := time.Since(start)
	if !res.Lost {
		t.Fatalf("blackholed probe should be a loss: %+v", res)
	}
	if probeElapsed > 3*time.Second {
		t.Fatalf("probe took %v — the probe itself must return at its timeout", probeElapsed.Round(100*time.Millisecond))
	}
	// The dial must die WITH the probe's bound, not outlive it.
	deadline := time.Now().Add(3 * time.Second)
	for {
		returned, elapsed, capped := d.snapshot()
		if returned {
			if capped {
				t.Fatalf("dial ran to the 10s safety cap — the dial context carried no deadline: an unbounded dial outlives the probe (C3 regression; ran %v)", elapsed.Round(100*time.Millisecond))
			}
			if elapsed > 3*time.Second {
				t.Fatalf("dial returned after %v — outlived the probe's 1s bound (C3 regression)", elapsed.Round(100*time.Millisecond))
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("dial had not returned within 3s of the probe's 1s bound — an unbounded dial outlives the probe (C3 regression)")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestC3ProductionDialerHasUpperBound pins the production dialer's own
// ceiling: no test swaps probeDialer without restoring it (none call
// t.Parallel), so the global holds its production value here. A reverted
// &net.Dialer{} has Timeout 0 — red on this assertion.
func TestC3ProductionDialerHasUpperBound(t *testing.T) {
	d, ok := probeDialer.(*net.Dialer)
	if !ok {
		t.Fatalf("probeDialer is %T, not *net.Dialer — a test leaked its seam; the production dialer must carry an upper bound", probeDialer)
	}
	if d.Timeout <= 0 {
		t.Error("production probeDialer has no Timeout — a blackholed target blocks the dial for the OS SYN-retry timeout (~127s on Linux); C3 regression")
	}
	if d.Timeout > probeDialBound {
		t.Errorf("production probeDialer Timeout = %v, above the %v ceiling", d.Timeout, probeDialBound)
	}
	if d.KeepAlive <= 0 {
		t.Error("production probeDialer has no KeepAlive — pooled conns to a dead peer are never reaped")
	}
}

// TestC3HealthyProbeStillSucceeds is the positive control: the bounded
// dialer and the value plumbing must not disturb a healthy probe (the
// production dialer dials the loopback test server fine).
func TestC3HealthyProbeStillSucceeds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	res := probeHTTP(context.Background(), srv.URL, 5*time.Second, newCertTracker())
	if res.Lost {
		t.Fatalf("healthy probe lost after the dial-bound change: %+v", res)
	}
	if res.Status == nil || *res.Status != 200 {
		t.Fatalf("healthy probe status = %v, want 200", res.Status)
	}
}
