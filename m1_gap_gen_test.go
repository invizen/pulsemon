package main

// M1 pin: syncSensors' read→apply-gap deletion guard must fire for sensors
// that were NEVER edited and NEVER paused — the shape most production
// sensors are in. Pre-fix, pw.gens was populated only by bumpGen from
// Restart/SetPaused, so a boot-active sensor had no gen entry: a DELETE
// landing in the gap left BOTH pw.gens[c.id] and genAtRead[c.id] absent,
// the `else if _, hadGen := genAtRead[c.id]` guard missed entirely, and the
// reconcile spawned a fresh zombie loop for the deleting sensor (probes,
// alerts, statsCache repopulation, FK errors). The fix registers
// gens[c.id] the moment syncSensors first creates the ProbeState, making
// "gen present at read time, absent under the lock" the deletion signal for
// every sensor. The pre-existing TestSyncSensorsSkipsSensorRemovedInGap
// masks the defect by manually calling pw.bumpGen in setup — this pin uses
// the natural boot shape instead.

import (
	"context"
	"testing"
)

func TestSyncSensorsNeverEditedGapDeleteNoZombie(t *testing.T) {
	db, pw, _ := seedSensorWithHistory(t, "m1never", "m1never")
	// Positive control: a second active sensor that is NOT deleted in the
	// gap — it must keep its loop, proving the M1 gen registration does not
	// swallow normal sensors (the guard's other half).
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('m1ctrl', 'm1ctrl', '10.0.0.9', 5, 1000, 25, 1, 5, 'active', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert control sensor: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Pass 1: both sensors spawn live loops. Neither is ever edited or
	// paused — the never-edited shape M1 describes (no Restart, no
	// SetPaused, so pre-fix neither has a pw.gens entry).
	pw.syncSensors(ctx)

	pw.mu.Lock()
	_, loop1 := pw.loops["m1never"]
	_, loop2 := pw.loops["m1ctrl"]
	pw.mu.Unlock()
	if !loop1 || !loop2 {
		t.Fatalf("setup: both sensors should have live loops after pass 1 (m1never=%v m1ctrl=%v)", loop1, loop2)
	}

	// Pass 2's DELETE lands in the read→apply gap: Remove() (the DELETE
	// handler's in-memory step) drops the sensor whose row was already read
	// as active. The hook runs with no lock held, exactly in the gap.
	old := syncSensorsGapHook
	syncSensorsGapHook = func(p *ProbeWorker) { p.Remove("m1never") }
	t.Cleanup(func() { syncSensorsGapHook = old })

	pw.syncSensors(ctx)

	pw.mu.Lock()
	_, zombieLoop := pw.loops["m1never"]
	_, zombieState := pw.sensors["m1never"]
	_, zombieGen := pw.gens["m1never"]
	_, ctrlLoop := pw.loops["m1ctrl"]
	pw.mu.Unlock()
	if zombieLoop {
		t.Error("a never-edited sensor deleted in the read→apply gap got a zombie loop (M1: it would probe, alert, and repopulate statsCache for a deleting sensor)")
	}
	if zombieState {
		t.Error("a gap-deleted never-edited sensor must NOT get a fresh ProbeState")
	}
	if zombieGen {
		t.Error("a gap-deleted sensor's gen must stay dropped (Remove owns the cleanup)")
	}
	if !ctrlLoop {
		t.Error("positive control: the surviving sensor must keep its loop (the M1 gen registration must not swallow normal sensors)")
	}
}
