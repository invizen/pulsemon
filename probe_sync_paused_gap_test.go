package main

import (
	"context"
	"testing"
)

// M9 (2026-12-10 review): syncSensors' read→apply gap-delete guard must hold
// for sensors that were created paused (POST creates every sensor paused)
// and for sensors a pass sees for the first time; wasPaused must not leak.

func hasLoop(pw *ProbeWorker, id string) bool {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	_, ok := pw.loops[id]
	return ok
}

func hasWasPaused(pw *ProbeWorker, id string) bool {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	return pw.wasPaused[id]
}

// TestSyncSensorsPausedCreateResumeGapDeleteNoZombie: create paused -> a pass
// registers it -> resume (DB active + SetPaused) -> DELETE lands in the next
// pass's read→apply gap. Pre-fix the paused branch never registered a gen and
// SetPaused skipped the bump (no live state), so genAtRead lacked the id and
// the hadGen guard was bypassed: a zombie loop for the deleted sensor.
func TestSyncSensorsPausedCreateResumeGapDeleteNoZombie(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "pz", "pz", "paused")
	pw := NewProbeWorker(db)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pw.syncSensors(ctx) // sees the paused row: birth registration + wasPaused
	pw.mu.Lock()
	_, hasGen := pw.gens["pz"]
	pw.mu.Unlock()
	if !hasGen {
		t.Error("a paused sensor must get its gens entry at birth (M9)")
	}

	// Resume: DB first, then the in-memory SetPaused (the API order).
	if _, err := db.Exec(`UPDATE sensors SET state='active' WHERE id='pz'`); err != nil {
		t.Fatal(err)
	}
	pw.SetPaused("pz", false)

	old := syncSensorsGapHook
	syncSensorsGapHook = func(p *ProbeWorker) {
		if _, err := db.Exec(`UPDATE sensors SET state='deleting' WHERE id='pz'`); err != nil {
			t.Error(err)
		}
		p.Remove("pz")
	}
	t.Cleanup(func() { syncSensorsGapHook = old })
	pw.syncSensors(ctx)

	if hasLoop(pw, "pz") {
		t.Fatal("zombie loop spawned for a sensor deleted in the read→apply gap after create-paused + resume")
	}
	if hasWasPaused(pw, "pz") {
		t.Fatal("wasPaused leaked for the deleted sensor")
	}
}

// TestSyncSensorsFirstSeenGapDeleteNoZombie: the pass sees the (active) row
// for the FIRST time — genAtRead has no entry — and SetPaused + Remove both
// land in the gap, leaving neither a gens entry nor a gen at read. Only the
// Remove tombstone (recentlyRemoved) can betray the gap.
func TestSyncSensorsFirstSeenGapDeleteNoZombie(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "fs", "fs", "active")
	pw := NewProbeWorker(db)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	old := syncSensorsGapHook
	syncSensorsGapHook = func(p *ProbeWorker) {
		p.SetPaused("fs", false) // bumps a gen that Remove then deletes
		if _, err := db.Exec(`UPDATE sensors SET state='deleting' WHERE id='fs'`); err != nil {
			t.Error(err)
		}
		p.Remove("fs")
	}
	t.Cleanup(func() { syncSensorsGapHook = old })
	pw.syncSensors(ctx)

	if hasLoop(pw, "fs") {
		t.Fatal("zombie loop for a first-seen sensor removed in the gap")
	}
}

// TestSyncSensorsPausedRowRemovedInGapNoWasPausedLeak: a paused row read,
// then Remove in the gap — the paused branch used to set wasPaused AFTER
// Remove cleaned it, and nothing ever swept it (the vanished pass iterates
// loops only).
func TestSyncSensorsPausedRowRemovedInGapNoWasPausedLeak(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "pw", "pw", "paused")
	pw := NewProbeWorker(db)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	old := syncSensorsGapHook
	syncSensorsGapHook = func(p *ProbeWorker) {
		if _, err := db.Exec(`DELETE FROM sensors WHERE id='pw'`); err != nil {
			t.Error(err)
		}
		p.Remove("pw")
	}
	t.Cleanup(func() { syncSensorsGapHook = old })
	pw.syncSensors(ctx)
	syncSensorsGapHook = old
	pw.syncSensors(ctx) // a later complete pass must leave nothing behind either

	if hasWasPaused(pw, "pw") {
		t.Fatal("wasPaused[pw] leaked for a sensor deleted while paused")
	}
	pw.mu.Lock()
	_, gen := pw.gens["pw"]
	pw.mu.Unlock()
	if gen {
		t.Fatal("gens[pw] leaked for a deleted paused sensor")
	}
}

// TestSyncSensorsSweepsStaleWasPaused: a marker whose row is gone (deleted
// out from under the worker) is swept by the next COMPLETE pass — and a
// PARTIAL read must not sweep (the sensor may merely have failed to scan).
func TestSyncSensorsSweepsStaleWasPaused(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "keep", "keep", "paused")
	pw := NewProbeWorker(db)
	pw.mu.Lock()
	pw.wasPaused["ghost"] = true
	pw.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pw.syncSensors(ctx)
	if hasWasPaused(pw, "ghost") {
		t.Fatal("stale wasPaused marker survived a complete sync pass")
	}
	if !hasWasPaused(pw, "keep") {
		t.Fatal("the sweep must keep markers of rows the pass saw")
	}
	// recordProbe's ghost-series guard works again for the swept id.
	pw.recordProbe("ghost", probeEntry{ts: 1, tsMS: 1000})
	pw.statsMu.Lock()
	_, series := pw.statsCache["ghost"]
	pw.statsMu.Unlock()
	if series {
		t.Fatal("recordProbe created a ghost series for a swept id")
	}
}

// TestSyncSensorsRestoredSensorRespawns: a failed DELETE restores the row
// (restoreState) after Remove; the NEXT pass must respawn the loop — the
// tombstone only blocks passes that started before the Remove.
func TestSyncSensorsRestoredSensorRespawns(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "rs", "rs", "active")
	pw := NewProbeWorker(db)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pw.syncSensors(ctx)
	if !hasLoop(pw, "rs") {
		t.Fatal("setup: loop expected")
	}
	pw.Remove("rs") // DELETE handler step; the row delete then fails and restoreState revives the row
	pw.syncSensors(ctx)
	if !hasLoop(pw, "rs") {
		t.Fatal("a restored sensor must respawn on the next pass (tombstone must not block later passes)")
	}
}
