package main

import (
	"context"
	"net"
	"testing"
	"time"
)

// TestResolveICMPTargetStaleFallbackBudget pins the DNS sub-budget:
// when a valid stale IP
// exists and the resolver hangs (blackholing resolver), the re-resolution
// must be capped to a sub-budget (500ms) instead of burning the whole
// probe timeout — the stale IP is then served promptly. Without the
// sub-budget,
// pingHost wraps ctx with the probe timeout, the resolver burns it, and
// resolveICMPTarget returns a stale IP with an
// already-expired ctx, failing every probe.
func TestResolveICMPTargetStaleFallbackBudget(t *testing.T) {
	const target = "m2-budget-pulsemon-test.invalid"
	good := net.ParseIP("10.7.7.7").To4()
	seedDNSCache(t, target, good, time.Second) // expired 1s ago, inside the window
	stubResolver(t, func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		select {
		case <-time.After(1500 * time.Millisecond):
			return &net.IPAddr{IP: good}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})

	start := time.Now()
	got, err := resolveICMPTarget(context.Background(), target)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("stale resolution returned an error: %v", err)
	}
	if !got.Equal(good) {
		t.Fatalf("stale IP = %v, want the last good %v", got, good)
	}
	if elapsed > 700*time.Millisecond {
		t.Fatalf("resolveICMPTarget blocked %v before falling back to the stale IP; the sub-budget must cap it (~500ms)", elapsed)
	}
}

// TestResolveICMPTargetNeverFallsBackOnCancel pins the other half of M2:
// a parent-context cancellation (shutdown / sensor delete) must NOT fall
// back to the stale IP — the call must abort, not transmit on a dead ctx.
func TestResolveICMPTargetNeverFallsBackOnCancel(t *testing.T) {
	const target = "m2-cancel-pulsemon-test.invalid"
	good := net.ParseIP("10.7.7.8").To4()
	seedDNSCache(t, target, good, time.Second)
	stubResolver(t, func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		select {
		case <-time.After(1500 * time.Millisecond):
			return &net.IPAddr{IP: good}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := resolveICMPTarget(ctx, target); err == nil {
		t.Fatalf("cancelled parent ctx fell back to stale IP %v; the call must abort", got)
	}
}
