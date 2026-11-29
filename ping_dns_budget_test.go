package main

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// TestResolveICMPTargetDNSBudgetCappedByRemaining pins the M2 residual:
// the stale-IP re-resolution sub-budget must be capped by the parent
// ctx's REMAINING time, not a fixed 500ms. sensor_spec allows timeout_ms
// down to 100ms — with a fixed 500ms budget the parent ctx expires first
// and the lookup burns the sensor's ENTIRE probe budget, leaving zero
// time for the probe itself (a 200ms-timeout sensor spent 200ms in DNS
// and 0ms probing).
//
// The resolver stub blocks until the shared lookup ctx fires, so the
// time resolveICMPTarget takes to return IS the budget the code gave the
// re-resolution. With a 200ms parent: pre-fix the caller's select waits
// out the full 200ms (the 500ms sub-budget outlives the parent);
// post-fix the sub-budget is capped to remaining/2 (~100ms). The stale
// IP is served in both shapes — the discriminator is the time spent.
//
// The lower elapsed bound (>=50ms) guards against a vacuous pass from a
// resolver that fails instantly (the pin would then defend nothing).
//
// History: docs/DECISIONS.md → dns-subbudget-remaining-cap
func TestResolveICMPTargetDNSBudgetCappedByRemaining(t *testing.T) {
	const target = "budget-cap-pulsemon-test.invalid"
	good := net.ParseIP("10.7.7.7").To4()
	seedDNSCache(t, target, good, time.Second) // expired 1s ago, inside the staleness window

	// A blackholing resolver: blocks until its ctx fires (the shared
	// lookup ctx is 5s, so the 600ms cap bounds the background goroutine
	// for test hygiene).
	stubResolver(t, func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(600 * time.Millisecond):
			return nil, errors.New("resolver blackholed (test)")
		}
	})

	// A 200ms-timeout sensor: the parent ctx has 200ms of life.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	got, err := resolveICMPTarget(ctx, target)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("stale fallback failed: %v", err)
	}
	if !got.Equal(good) {
		t.Fatalf("stale IP = %v, want the last good %v", got, good)
	}
	if elapsed < 50*time.Millisecond {
		t.Fatalf("resolveICMPTarget returned in %v — the resolver failed before the sub-budget could be measured (the pin would defend nothing)", elapsed)
	}
	if elapsed > 150*time.Millisecond {
		t.Fatalf("DNS re-resolution burned %v of the 200ms probe budget — the fixed 500ms sub-budget outlives short-timeout parents; cap it to remaining/2 (~100ms) so the probe keeps its time", elapsed)
	}
}
