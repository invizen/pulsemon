package main

import (
	"sync/atomic"
	"testing"
	"time"
)

// m7 (2026-12-10 review): after stopCtx cancels, alertGateConsumer must drain
// its queued jobs BEFORE taking alertMu — otherwise the always-ready stop arm
// is picked at random, locks alertMu, sees queued jobs and spins. Pinned
// deterministically: hold alertMu, and require the queued jobs to run anyway
// (the old shape parks on alertMu with the queue undrained half the time per
// trial; 24 trials make a false pass ~6e-8).
func TestAlertGateConsumerDrainsBeforeLockingOnStop(t *testing.T) {
	for trial := 0; trial < 24; trial++ {
		pw := NewProbeWorker(nil)
		ch := make(chan func(), 8)
		var ran atomic.Int32
		for i := 0; i < 3; i++ {
			ch <- func() { ran.Add(1) }
		}
		pw.StopAlerts() // stopCtx cancelled: the stop arm is permanently ready

		pw.alertMu.Lock()
		exited := make(chan struct{})
		go func() {
			pw.alertGateConsumer("m7", ch, time.Hour)
			close(exited)
		}()
		deadline := time.Now().Add(2 * time.Second)
		for ran.Load() < 3 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		got := ran.Load()
		pw.alertMu.Unlock()
		if got != 3 {
			t.Fatalf("trial %d: only %d/3 queued jobs ran while alertMu was held — the consumer locks alertMu before draining (spin shape)", trial, got)
		}
		select {
		case <-exited:
		case <-time.After(2 * time.Second):
			t.Fatalf("trial %d: consumer did not exit after the drain", trial)
		}
	}
}
