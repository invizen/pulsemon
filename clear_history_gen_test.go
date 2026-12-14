// clear_history_gen_test.go — M6 pins: the clear-history handlers must
// reset the in-memory stats state BEFORE the batched deletes (the gen
// bump invalidates in-flight probes, so none can write a status/event
// into the tables mid-wipe) AND after the commit (the cache backstop
// that wipes entries recreated between the pre-reset and the wipe).
package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"pulsemon/internal/store"
)

// TestClearHistoryBumpsGenBeforeDelete pins the single-sensor handler:
// gen already bumped when the first delete runs, cache still present at
// that moment (the post-commit reset owns the wipe), and empty at the end.
func TestClearHistoryBumpsGenBeforeDelete(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('m6-s1', 'm6-s1', '127.0.0.1', 'icmp', 60, 1000, 25, 2, 3, 'active', 'up', ?)`, store.Now()); err != nil {
		t.Fatal(err)
	}
	pw := srv.probeWorker
	pw.mu.Lock()
	ps := &ProbeState{id: "m6-s1"}
	pw.sensors["m6-s1"] = ps
	genBefore := ps.gen
	pw.mu.Unlock()
	pw.recordProbe("m6-s1", probeEntry{ts: 1, tsMS: 1000, rtt: 1})

	orig := deleteRowsBatched
	var genAtDelete = ^uint64(0)
	defer func() { deleteRowsBatched = orig }()
	deleteRowsBatched = func(ctx context.Context, d *store.Store, table, where string, args []any) (int64, error) {
		pw.mu.Lock()
		genAtDelete = pw.sensors["m6-s1"].gen
		pw.mu.Unlock()
		// Simulate an in-flight recordProbe that passed its gen check
		// before the pre-reset bump: it recreates the cache entry after
		// the wipe started. The post-commit reset must remove it.
		pw.recordProbe("m6-s1", probeEntry{ts: 2, tsMS: 2000, rtt: 2})
		return orig(ctx, d, table, where, args)
	}

	req := httptest.NewRequest(http.MethodDelete, "/api/sensors/m6-s1/history", nil)
	req.SetPathValue("id", "m6-s1")
	rr := httptest.NewRecorder()
	srv.handleSensorClearHistory(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("clear history: %d, want 200", rr.Code)
	}
	if genAtDelete != genBefore+1 {
		t.Errorf("gen at delete = %d, want %d — the reset must run BEFORE the deletes", genAtDelete, genBefore+1)
	}
	if pw.GetStats("m6-s1") != nil {
		t.Error("statsCache entry survived the clear — the post-commit reset is missing")
	}
}

// TestClearAllBumpsAllGensBeforeDelete pins the fleet handler: every
// sensor's gen is bumped before the first delete runs.
func TestClearAllBumpsAllGensBeforeDelete(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	for _, id := range []string{"m6-a", "m6-b"} {
		if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES (?, ?, '127.0.0.1', 'icmp', 60, 1000, 25, 2, 3, 'active', 'up', ?)`, id, id, store.Now()); err != nil {
			t.Fatal(err)
		}
	}
	pw := srv.probeWorker
	pw.mu.Lock()
	pw.sensors["m6-a"] = &ProbeState{id: "m6-a"}
	pw.sensors["m6-b"] = &ProbeState{id: "m6-b"}
	pw.mu.Unlock()
	pw.recordProbe("m6-a", probeEntry{ts: 1, tsMS: 1000, rtt: 1})
	pw.recordProbe("m6-b", probeEntry{ts: 1, tsMS: 1000, rtt: 1})

	orig := deleteRowsBatched
	gensAtDelete := map[string]uint64{}
	defer func() { deleteRowsBatched = orig }()
	deleteRowsBatched = func(ctx context.Context, d *store.Store, table, where string, args []any) (int64, error) {
		pw.mu.Lock()
		for id, s := range pw.sensors {
			gensAtDelete[id] = s.gen
		}
		pw.mu.Unlock()
		return orig(ctx, d, table, where, args)
	}

	req := httptest.NewRequest(http.MethodDelete, "/api/history", nil)
	rr := httptest.NewRecorder()
	srv.handleClearAllHistory(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("clear all: %d, want 200", rr.Code)
	}
	for _, id := range []string{"m6-a", "m6-b"} {
		if gensAtDelete[id] != 1 {
			t.Errorf("%s: gen at delete = %d, want 1 — ResetStatsAll must run BEFORE the deletes", id, gensAtDelete[id])
		}
	}
	if pw.GetStats("m6-a") != nil || pw.GetStats("m6-b") != nil {
		t.Error("statsCache entries survived clear-all — the post-commit reset is missing")
	}
}
