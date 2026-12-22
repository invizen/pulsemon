// probe_write_fail_alert_test.go — pins for the one-shot write-fail alert:
// a failure persisting past the healthz threshold pages once per episode,
// a blip does not, and recovery re-arms. Without this, a full disk is only
// visible to whatever polls healthz — the alert channel stays silent.
// History: docs/DECISIONS.md → probe-write-fail-alert
package main

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

func TestProbeWriteFailAlertOneShotPerEpisode(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	pw := srv.probeWorker
	tsrv, _ := statusServer(t, 200)
	pw.alertCfg.Store(&alertSettings{
		scope:      "all",
		filter:     map[string]bool{},
		realertMin: 30,
		dests:      []dest{{p: providerList[0], url: tsrv.URL}},
	})
	fcSensor(t, db, "pwa", "pwa", "active")
	pw.sensors["pwa"] = &ProbeState{id: "pwa"}
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		return probeOutcome{lost: true}
	}
	c := sensorConfig{id: "pwa", sk: sensorSK(t, db, "pwa"), name: "pwa", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 1}

	var fired atomic.Int64
	probeWriteFailAlertSeam = func() { fired.Add(1) }
	probeInsertSeam = func() error { return fmt.Errorf("injected: store write failed") }
	t.Cleanup(func() {
		probeWriteFailAlertSeam = nil
		probeInsertSeam = nil
	})

	// 1. Fresh failure (blip): marker set, age ~0 < threshold => no page.
	// Bounded drain FIRST: launchAlert is async, so asserting without it
	// would race the seam (a sabotage that fires here must fail
	// deterministically, not by scheduling luck).
	pw.doProbe(context.Background(), c)
	pw.DrainAlerts(2 * time.Second)
	if fired.Load() != 0 {
		t.Fatalf("blip fired the alert (%d), want 0 (threshold suppression)", fired.Load())
	}
	if pw.probeWriteFailSince.Load() == 0 {
		t.Fatal("marker = 0 after failed INSERT, want the failure timestamp")
	}

	// 2. Failure persists past the threshold: exactly one page.
	pw.probeWriteFailSince.Store(time.Now().Unix() - probeWriteFailThresholdSec - 1)
	pw.doProbe(context.Background(), c)
	pw.DrainAlerts(5 * time.Second)
	if got := fired.Load(); got != 1 {
		t.Fatalf("sustained failure fired %d alerts, want 1", got)
	}

	// 3. Further failures in the same episode: the latch holds.
	pw.doProbe(context.Background(), c)
	pw.DrainAlerts(5 * time.Second)
	if got := fired.Load(); got != 1 {
		t.Fatalf("episode re-fired (%d), want the latch to hold at 1", got)
	}

	// 4. Recovery re-arms: blip silent, sustained failure fires again.
	probeInsertSeam = nil
	pw.doProbe(context.Background(), c) // success: marker cleared, latch reset
	if pw.probeWriteFailSince.Load() != 0 || pw.probeWriteFailAlerted.Load() {
		t.Fatal("recovery did not clear the marker/latch")
	}
	probeInsertSeam = func() error { return fmt.Errorf("injected: store write failed") }
	pw.doProbe(context.Background(), c) // blip again: still silent
	pw.DrainAlerts(5 * time.Second)
	if got := fired.Load(); got != 1 {
		t.Fatalf("post-recovery blip fired (%d), want still 1", got)
	}
	pw.probeWriteFailSince.Store(time.Now().Unix() - probeWriteFailThresholdSec - 1)
	pw.doProbe(context.Background(), c)
	pw.DrainAlerts(5 * time.Second)
	if got := fired.Load(); got != 2 {
		t.Fatalf("post-recovery sustained failure fired %d total, want 2", got)
	}
}
