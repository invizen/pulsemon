package main

import (
	"context"
	"path/filepath"
	"pulsemon/internal/store"
	"testing"
	"time"
)

// seedLiveProbeSensor builds a DB + worker with one active HTTP sensor and a
// live ProbeState, returning the config doProbe needs. The sensor row has a
// real sk (the probes FK key) and no probe history.
func seedLiveProbeSensor(t *testing.T, id string) (*store.Store, *ProbeWorker, sensorConfig) {
	t.Helper()
	db, err := store.NewStore(filepath.Join(t.TempDir(), id+"-minor.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, 'http://127.0.0.1:1/', 15, 8000, 25, 1, 3, 'active', 'up', '2026-01-01T00:00:00Z')`, id, id); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	var sk int64
	if err := db.QueryRow(`SELECT sk FROM sensors WHERE id = ?`, id).Scan(&sk); err != nil {
		t.Fatalf("scan sk: %v", err)
	}
	pw := NewProbeWorker(db)
	pw.mu.Lock()
	pw.sensors[id] = &ProbeState{id: id, lastStatus: "up"}
	pw.mu.Unlock()
	cfg := sensorConfig{id: id, sk: sk, probeType: "http", target: "http://127.0.0.1:1/", timeoutMS: 8000}
	return db, pw, cfg
}

// blockProbe stubs the worker's probe seam so the test can drive the
// in-flight window: the probe signals inFlight, then waits on release.
func blockProbe(t *testing.T, pw *ProbeWorker) (inFlight, release chan struct{}) {
	t.Helper()
	inFlight = make(chan struct{})
	release = make(chan struct{})
	orig := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		close(inFlight)
		<-release
		return probeOutcome{lost: false, rttMs: 1.0, ip: "127.0.0.1"}
	}
	t.Cleanup(func() { pw.probe = orig })
	return inFlight, release
}

// TestDoProbeDiscardsAfterHistoryClear pins the clear half of the in-flight
// recording race: a probe measured BEFORE a history clear must not insert a
// pre-clear sample into the wiped table or re-create the fresh series. The
// generation captured at probe start is the comparison point; ResetStatsFor
// bumps it mid-flight.
func TestDoProbeDiscardsAfterHistoryClear(t *testing.T) {
	_, pw, cfg := seedLiveProbeSensor(t, "clear-sensor")
	inFlight, release := blockProbe(t, pw)

	done := make(chan struct{})
	go func() { pw.doProbe(context.Background(), cfg); close(done) }()
	<-inFlight
	pw.ResetStatsFor(cfg.id) // gen bump + series wipe while the probe is in flight
	close(release)
	<-done

	var n int
	if err := pw.db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk = ?`, cfg.sk).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("probes rows after clear: %d, want 0 (the pre-clear sample must be discarded)", n)
	}
	pw.statsMu.Lock()
	_, leaked := pw.statsCache[cfg.id]
	pw.statsMu.Unlock()
	if leaked {
		t.Error("statsCache entry re-created after the clear; want none")
	}
}

// TestDoProbeDiscardsAfterDelete pins the delete half: a probe that completes
// after the sensor's row + state are gone must neither insert a row nor
// re-create the deleted sensor's stats entry (the ~57 KB ghost the vanished
// pass never sweeps — it iterates pw.loops).
func TestDoProbeDiscardsAfterDelete(t *testing.T) {
	db, pw, cfg := seedLiveProbeSensor(t, "del-sensor")
	inFlight, release := blockProbe(t, pw)

	done := make(chan struct{})
	go func() { pw.doProbe(context.Background(), cfg); close(done) }()
	<-inFlight
	// The DELETE handler's order: row gone first, then in-memory state.
	if _, err := db.Exec(`DELETE FROM sensors WHERE id = ?`, cfg.id); err != nil {
		t.Fatal(err)
	}
	pw.Remove(cfg.id)
	close(release)
	<-done

	pw.statsMu.Lock()
	_, leaked := pw.statsCache[cfg.id]
	pw.statsMu.Unlock()
	if leaked {
		t.Error("statsCache entry re-created for a deleted sensor; want none")
	}
	var n int
	if err := pw.db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk = ?`, cfg.sk).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("probe rows for a deleted sensor: %d, want 0", n)
	}
}

// TestRecordProbeRefusesDeletedSensor pins recordProbe's liveness guard
// directly — the second line of defense for an in-flight probe that beats
// Remove to the write. A live sensor must still record (no over-refusal).
func TestRecordProbeRefusesDeletedSensor(t *testing.T) {
	_, pw, cfg := seedLiveProbeSensor(t, "ref-sensor")
	pw.Remove(cfg.id)
	pw.recordProbe(cfg.id, probeEntry{ts: time.Now().Unix(), rtt: 1})

	pw.statsMu.Lock()
	_, leaked := pw.statsCache[cfg.id]
	pw.statsMu.Unlock()
	if leaked {
		t.Error("recordProbe created a series for a deleted sensor; want none")
	}

	live := "ref-live"
	pw.mu.Lock()
	pw.sensors[live] = &ProbeState{id: live, lastStatus: "up"}
	pw.mu.Unlock()
	pw.recordProbe(live, probeEntry{ts: time.Now().Unix(), rtt: 1})
	pw.statsMu.Lock()
	_, ok := pw.statsCache[live]
	pw.statsMu.Unlock()
	if !ok {
		t.Error("recordProbe refused a LIVE sensor; the guard over-refuses")
	}
}

// TestSetPausedResumeSignalsSync pins the resume fast path: a resume that
// finds no live state (the sync pass dropped the loop during a >5s pause)
// must request an immediate sync pass instead of waiting out the next 5s
// tick. A pause with no state must NOT signal (there is nothing to
// respawn).
func TestSetPausedResumeSignalsSync(t *testing.T) {
	_, pw, cfg := seedLiveProbeSensor(t, "resume-sensor")
	// Simulate the sync pass dropping a long-paused sensor's state.
	pw.mu.Lock()
	delete(pw.sensors, cfg.id)
	delete(pw.loops, cfg.id)
	pw.mu.Unlock()

	select {
	case <-pw.syncReq:
		t.Fatal("unexpected pending syncReq before the resume")
	default:
	}

	pw.SetPaused(cfg.id, false)
	select {
	case <-pw.syncReq:
	default:
		t.Fatal("resume with no live state did not signal syncReq; the respawn would wait out the 5s tick")
	}

	pw.SetPaused(cfg.id, true)
	select {
	case <-pw.syncReq:
		t.Fatal("pause with no live state must not signal syncReq")
	default:
	}
}
