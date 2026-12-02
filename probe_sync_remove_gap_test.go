package main

import (
	"context"
	"testing"
)

// TestSyncSensorsSkipsSensorRemovedInGap pins M1: a DELETE that lands in
// syncSensors' read→apply gap (row read as active, then Remove() drops the
// gen + state) must NOT respawn a zombie loop for the deleting sensor.
// Pre-fix, the generation guard read `if g, ok := pw.gens[c.id]; ok &&
// g != genAtRead[c.id]`: a gap-deleted id has no gen (ok=false), bypassed
// the guard, and spawned a fresh sensorLoop that probed, alerted, and
// repopulated statsCache for a sensor the system is deleting (FK errors
// once the row goes away).
func TestSyncSensorsSkipsSensorRemovedInGap(t *testing.T) {
	_, pw, _ := seedSensorWithHistory(t, "gapdel", "gapdel")

	// A normal pass first: the sensor gets a live loop.
	pw.syncSensors(context.Background())
	// Gen entries only exist after a bumpGen (Restart/SetPaused) — create
	// one so the gap-deletion is detectable through the fingerprint (the
	// exact pre-state of a long-running sensor).
	pw.mu.Lock()
	pw.bumpGen("gapdel")
	_, hasLoop := pw.loops["gapdel"]
	_, hasGen := pw.gens["gapdel"]
	pw.mu.Unlock()
	if !hasLoop || !hasGen {
		t.Fatalf("setup: sensor should have a loop and a gen before the gap pass (loop=%v gen=%v)", hasLoop, hasGen)
	}

	// The DELETE lands in the gap: the row was read as active, then
	// Remove() runs (the DELETE handler's mark-'deleting' + Remove
	// ordering, api_sensors.go).
	old := syncSensorsGapHook
	syncSensorsGapHook = func(p *ProbeWorker) { p.Remove("gapdel") }
	t.Cleanup(func() { syncSensorsGapHook = old })

	pw.syncSensors(context.Background())

	pw.mu.Lock()
	_, loop := pw.loops["gapdel"]
	_, state := pw.sensors["gapdel"]
	_, gen := pw.gens["gapdel"]
	pw.mu.Unlock()
	if loop {
		t.Error("a gap-deleted sensor must NOT get a zombie loop (it would probe, alert, and write probes for a deleting sensor)")
	}
	if state {
		t.Error("a gap-deleted sensor must NOT get a fresh ProbeState")
	}
	if gen {
		t.Error("a gap-deleted sensor's gen must stay dropped (Remove owns the cleanup)")
	}
}

// TestSyncSensorsSpawnsSensorCreatedInGap pins the other half of the guard:
// a sensor that did NOT exist at read time (no gen in genAtRead) and has no
// gen under the lock is a fresh install, not a gap-deletion — it must still
// spawn. (The M1 skip must not swallow new sensors.)
func TestSyncSensorsSpawnsSensorCreatedInGap(t *testing.T) {
	db, pw, _ := seedSensorWithHistory(t, "gapnew", "gapnew")

	// No loop yet (first pass not run).
	old := syncSensorsGapHook
	syncSensorsGapHook = func(p *ProbeWorker) {
		// A brand-new sensor row lands in the gap (created after the
		// read). OR IGNORE: the hook fires on every pass.
		if _, err := db.Exec(`INSERT OR IGNORE INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES ('gapnew2', 'gapnew2', '10.0.0.2', 5, 1000, 25, 1, 5, 'active', 'up', '2026-01-01T00:00:00Z')`); err != nil {
			t.Errorf("insert gap sensor: %v", err)
		}
	}
	t.Cleanup(func() { syncSensorsGapHook = old })

	// One pass: the read happened BEFORE the hook inserted gapnew2, so this
	// pass does not see it. The NEXT pass must spawn it (no gen at read, no
	// gen now => fresh, not a gap-deletion).
	pw.syncSensors(context.Background())
	pw.syncSensors(context.Background())

	pw.mu.Lock()
	_, loop := pw.loops["gapnew2"]
	pw.mu.Unlock()
	if !loop {
		t.Error("a sensor created in the gap must spawn on the next pass (the M1 skip must not swallow fresh installs)")
	}
}
