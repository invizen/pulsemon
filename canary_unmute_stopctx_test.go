package main

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// canaryExit's unmute retry must exit on stopCtx ALONE: shutdownAlerts
// cancels retrySleepCtx first, but a caller that only StopAlerts would
// otherwise wait out the keepalive (and DrainAlerts only logs a timeout
// warning, so the pin bounds the retry JOB's drain directly).
//
// The keepalive goroutine's own exit path (ping succeeds -> canaryExit)
// races a direct call, so gwUp stays FALSE: the keepalive loops in
// ping-failure and the pin's canaryExit owns the only retry job.
// History: docs/DECISIONS.md -> canary-unmute-stopctx-bound

func TestCanaryUnmuteRetryStopsOnStopCtxOnly(t *testing.T) {
	f := newCanaryFixture(t, false) // keepalive override: 20ms; gwUp false
	f.primeReached(t)
	fcSensor(t, f.db, "c1", "sensor-one", "active")
	ctx := context.Background()
	if f.pw.canaryClassify(ctx) {
		t.Fatal("engage: unreachable gateway must classify unreachable")
	}

	// The clear never succeeds: pre-fix the loop would retry at the
	// 20ms keepalive forever once only stopCtx is cancelled.
	entered := make(chan struct{}, 1)
	canaryClearSilentSeam = func(pw *ProbeWorker) error {
		select {
		case entered <- struct{}{}:
		default:
		}
		return fmt.Errorf("injected: store write failed")
	}
	t.Cleanup(func() { canaryClearSilentSeam = nil })
	// If the pin reds (pre-fix), release the job at test end — the
	// fixture's stopCancel alone does not bound the pre-fix select.
	t.Cleanup(f.pw.retrySleepCancel)

	go f.pw.canaryExit(ctx) // fire the exit; the retry job rides alertWG
	<-entered               // the loop reached its first failed attempt

	f.pw.StopAlerts() // stopCtx only — retrySleepCtx stays live
	start := time.Now()
	f.pw.DrainAlerts(5 * time.Second)
	if d := time.Since(start); d > time.Second {
		t.Fatalf("unmute retry job still running after stopCtx alone (drain took %v)", d)
	}
}
