// ping_cancel_test.go — M10 pin: a cancelled caller ctx during engine
// init is not a broken engine.
package main

import (
	"context"
	"testing"
	"time"
)

// TestPingHostCancelledCtxNotBroken: the engine open fails because the
// caller's ctx is cancelled (a short-timeout pulse racing the boot
// retry). The result must be a clean Lost — no Broken flag, no
// probeErrCount bump — so the degraded-ICMP banner does not trip for a
// pulse that was merely cancelled.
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
