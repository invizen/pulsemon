package main

// M2 pin: recordProbe's liveness guard must NOT drop manual "Pulse Now"
// results for PAUSED sensors. syncSensors empties pw.sensors for every
// paused sensor (new sensors start paused too) while wasPaused marks them,
// and PingNow explicitly supports paused sensors — it writes the manual row
// to SQLite (the guarded INSERT accepts state='paused'), so dropping the
// cache entry in recordProbe broke the DB/cache lockstep: the pulse showed
// in /history but never in statsCache / GET /api/sensors / the 60-probe
// inspector until process restart. The pre-existing
// TestPingNowCacheUsesPostProbeTimestamp masked the defect by manually
// inserting into pw.sensors — this pin goes through the real sync pass.

import (
	"context"
	"testing"
	"time"
)

func TestPingNowPausedSensorPulseReachesCache(t *testing.T) {
	db, pw, _ := seedSensorWithHistory(t, "m2paused", "m2paused")
	id := "m2paused"
	// The sensor is paused — the shape POST creates and PATCH resumes to.
	if _, err := db.Exec(`UPDATE sensors SET state = 'paused' WHERE id = ?`, id); err != nil {
		t.Fatalf("pause sensor: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// A real sync pass: the paused branch drops the state from pw.sensors
	// and marks wasPaused — the exact pre-state of every paused sensor.
	pw.syncSensors(ctx)

	pw.mu.Lock()
	_, live := pw.sensors[id]
	marked := pw.wasPaused[id]
	pw.mu.Unlock()
	if live || !marked {
		t.Fatalf("setup: the sync pass should have dropped the paused sensor from pw.sensors and marked wasPaused (live=%v marked=%v)", live, marked)
	}

	// Stubbed probe: a fast reply, so the pulse is deterministic.
	orig := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		return probeOutcome{rttMs: 1.23, ip: "10.0.0.1"}
	}
	t.Cleanup(func() { pw.probe = orig })

	if _, err := pw.PingNow(context.Background(), id); err != nil {
		t.Fatalf("PingNow on a paused sensor: %v", err)
	}

	// The DB row was written (the guarded INSERT accepts state='paused').
	var dbRows int
	var dbTS int64
	if err := db.QueryRow(`SELECT COUNT(*), MAX(ts_ms) FROM probes WHERE sk = (SELECT sk FROM sensors WHERE id = ?) AND manual = 1`, id).Scan(&dbRows, &dbTS); err != nil {
		t.Fatalf("query manual probe rows: %v", err)
	}
	if dbRows != 1 {
		t.Fatalf("manual probe rows in DB = %d, want 1 (PingNow wrote the row)", dbRows)
	}

	// M2: the cache must hold the SAME row — DB/cache lockstep.
	pw.statsMu.Lock()
	s := pw.statsCache[id]
	var snap []probeEntry
	if s != nil {
		snap = s.snapshot()
	}
	pw.statsMu.Unlock()
	if len(snap) == 0 {
		t.Fatal("M2: PingNow on a paused sensor wrote the DB row but recordProbe dropped the stats-cache entry (the liveness guard keyed on pw.sensors, which syncSensors empties for paused sensors) — /history shows the pulse, the dashboard/inspector never does until restart")
	}
	last := snap[len(snap)-1]
	if !last.manual {
		t.Errorf("cache entry manual = false, want true (a Pulse Now row must stay manual)")
	}
	if want := time.UnixMilli(dbTS).Unix(); last.ts != want {
		t.Errorf("cache entry ts = %d, want %d (the DB row's instant — lockstep)", last.ts, want)
	}

	// Positive control: a sensor that WAS paused, then got Remove()d (the
	// DELETE handler's in-memory step) must still be REJECTED — removeSensorState
	// deletes the wasPaused entry, so "absent from both maps" keeps the
	// ghost-series guard intact. The widened acceptance must not become
	// "accept anything".
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('m2gone', 'm2gone', '10.0.0.8', 5, 1000, 25, 1, 5, 'paused', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert control sensor: %v", err)
	}
	pw.syncSensors(ctx) // marks m2gone wasPaused (and drops it from pw.sensors)
	pw.Remove("m2gone") // the DELETE handler's in-memory step: clears BOTH maps
	pw.recordProbe("m2gone", probeEntry{ts: time.Now().Unix(), rtt: 1.0})
	pw.statsMu.Lock()
	_, ghost := pw.statsCache["m2gone"]
	pw.statsMu.Unlock()
	if ghost {
		t.Error("positive control: recordProbe created a statsCache entry for a removed (formerly paused) sensor — the widened M2 guard must still reject ids absent from BOTH pw.sensors and pw.wasPaused (ghost-series leak)")
	}
}
