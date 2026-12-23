package main

// TestCanaryProbeRetryReDerivesTarget pins the external-review fix:
// canaryProbe re-checks the off switch and re-derives the target
// UNCONDITIONALLY on retry. Pre-fix the re-derivation was guarded
// (`if t != nil`) and the in-loop nil check was dead code: a mid-retry
// disable or route loss kept pinging the stale gateway and returned the
// unreachable verdict instead of canary-unavailable.
// History: docs/DECISIONS.md -> canary-retry-rerive-target

import (
	"context"
	"net"
	"testing"
)

func TestCanaryProbeRetryReDerivesTarget(t *testing.T) {
	if EngineDead() {
		t.Fatal("shared ICMP engine latched dead — pin would not exercise canaryProbe")
	}
	ctx := context.Background()

	// Arm A: mid-retry DISABLE -> unavailable after ONE ping.
	f := newCanaryFixture(t, false)
	if err := f.db.SetSetting(canaryTargetSetting, "10.9.8.7"); err != nil {
		t.Fatal(err)
	}
	f.pw.canaryPing = func(ctx context.Context, ip net.IP) bool {
		if f.pings.Add(1) == 1 {
			f.db.SetSetting(canaryTargetSetting, "off")
		}
		return false
	}
	if got := f.pw.canaryProbe(ctx); !got || f.pings.Load() != 1 {
		t.Errorf("mid-retry disable: canaryProbe=%v pings=%d, want (true, 1)", got, f.pings.Load())
	}

	// Arm B: mid-retry ROUTE LOSS -> unavailable after ONE ping.
	f2 := newCanaryFixture(t, false)
	lost := false
	f2.pw.canaryGw = func() (net.IP, error) {
		if lost {
			return nil, nil
		}
		return net.ParseIP("192.168.1.1"), nil
	}
	f2.pw.canaryPing = func(ctx context.Context, ip net.IP) bool {
		if f2.pings.Add(1) == 1 {
			lost = true
		}
		return false
	}
	if got := f2.pw.canaryProbe(ctx); !got || f2.pings.Load() != 1 {
		t.Errorf("mid-retry route loss: canaryProbe=%v pings=%d, want (true, 1)", got, f2.pings.Load())
	}

	// Control C: no flip, all pings fail -> unreachable after all retries.
	f3 := newCanaryFixture(t, false)
	if err := f3.db.SetSetting(canaryTargetSetting, "10.9.8.7"); err != nil {
		t.Fatal(err)
	}
	f3.pw.canaryPing = func(ctx context.Context, ip net.IP) bool {
		f3.pings.Add(1)
		return false
	}
	if got := f3.pw.canaryProbe(ctx); got || f3.pings.Load() != 3 {
		t.Errorf("unreachable control: canaryProbe=%v pings=%d, want (false, 3)", got, f3.pings.Load())
	}

	// Control D: second ping answers -> reachable (normal verdict intact).
	f4 := newCanaryFixture(t, false)
	if err := f4.db.SetSetting(canaryTargetSetting, "10.9.8.7"); err != nil {
		t.Fatal(err)
	}
	f4.pw.canaryPing = func(ctx context.Context, ip net.IP) bool {
		return f4.pings.Add(1) == 2
	}
	if got := f4.pw.canaryProbe(ctx); !got || f4.pings.Load() != 2 {
		t.Errorf("success-on-retry control: canaryProbe=%v pings=%d, want (true, 2)", got, f4.pings.Load())
	}
}
