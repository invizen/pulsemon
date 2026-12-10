package main

import (
	"context"
	"testing"
	"time"
)

// TestMaybeRealertSkipsSendWhenStampNotPersisted pins M4 (2026-12-10 review):
// the re-alert is gated on the alert_state stamp actually persisting. With
// the write failing, the old code sent anyway — a duplicate on the next tick
// (stale last_ts) and a flood under a sustained DB failure.
func TestMaybeRealertSkipsSendWhenStampNotPersisted(t *testing.T) {
	withPlainTransport(t, func() {
		pw, db, getBodies, cleanup := newStormTestWorker(t)
		defer cleanup()
		insertStormSensor(t, db, "m4a")
		c := sensorConfig{id: "m4a", name: "m4a", target: "127.0.0.1"}
		old := time.Now().UTC().Add(-3 * time.Hour)

		seed := func() {
			pw.alertMemMu.Lock()
			if pw.alertMem == nil {
				pw.alertMem = make(map[string]alertMemEntry)
			}
			pw.alertMem["m4a"] = alertMemEntry{status: "error", ts: old}
			pw.alertMemMu.Unlock()
		}

		// Positive control: persistence works -> exactly one re-alert.
		seed()
		pw.maybeRealert(context.Background(), c, "error", 0)
		waitBodies(t, getBodies, 1)

		// Persistence broken (alert_state gone => the upsert errors).
		if _, err := db.Exec(`DROP TABLE alert_state`); err != nil {
			t.Fatal(err)
		}
		seed()
		for i := 0; i < 3; i++ { // three ticks of a sustained DB failure
			pw.maybeRealert(context.Background(), c, "error", 0)
		}
		pw.alertWG.Wait()
		if n := len(getBodies()); n != 1 {
			t.Fatalf("deliveries = %d after failed stamps, want 1 (no send when the stamp did not persist)", n)
		}
	})
}

// TestSetAlertStateReportsPersistence: the bool contract — true iff written.
func TestSetAlertStateReportsPersistence(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "s-ok", "ok", "active")
	pw := NewProbeWorker(db)
	if !pw.setAlertState(context.Background(), "s-ok", "error", time.Now().UTC()) {
		t.Fatal("live sensor write must report true")
	}
	if pw.setAlertState(context.Background(), "s-gone", "error", time.Now().UTC()) {
		t.Fatal("deleted/unknown sensor (rowsAffected 0) must report false")
	}
	if _, err := db.Exec(`DROP TABLE alert_state`); err != nil {
		t.Fatal(err)
	}
	if pw.setAlertState(context.Background(), "s-ok", "up", time.Now().UTC()) {
		t.Fatal("failed write must report false")
	}
}

// waitBodies polls until at least n deliveries arrived (or fails).
func waitBodies(t *testing.T, get func() []string, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for len(get()) < n {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d deliveries, have %d", n, len(get()))
		}
		time.Sleep(10 * time.Millisecond)
	}
}
