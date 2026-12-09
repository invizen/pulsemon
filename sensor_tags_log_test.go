package main

// SensorTagsFor must not swallow its chunk QUERY error (the mid-stream
// error is logged, the query error must be too): on failure the caller
// would receive a map with no entries, so every affected sensor kept
// routing alerts as if it had NO tags. Query failures and corrupt rows
// log like the rest of the scan sites.
//
// The failure policy lives at the callers: the store RETURNS the query
// error (no log inside), and each caller decides. syncSensors must NOT
// spawn with nil tags — a spawn freezes the config copy alertGates
// routes on, and a later pass never re-applies a re-read to a loop that
// already exists (see DECISIONS.md → tag-read-failure-skip-reconcile) —
// so it skips the whole reconcile pass on a failed tag read and the 5s
// ticker retries. These tests drive that seam end-to-end: drop
// sensor_tags, run a sync, assert the sync pass logs the failure AND
// spawns nothing; restore the table, sync again, assert the loop comes
// back and the routing contract holds.

import (
	"bytes"
	"context"
	"log"
	"strings"
	"testing"

	"pulsemon/internal/store"
)

func TestSensorTagsForLogsQueryFailure(t *testing.T) {
	db := newTestDB(t)
	// A sensor must exist for syncSensors to build a non-empty id list —
	// with zero configs the batched tag query (and its failure log) is
	// never reached.
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('logtag-s1', 'logtag-s1', '127.0.0.1', 'icmp', 60, 1000, 25, 2, 3, 'active', 'up', ?)`, store.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE sensor_tags`); err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prev) })

	// Store-level: the error is now RETURNED, not swallowed.
	if m, err := db.SensorTagsFor(context.Background(), []string{"s1", "s2"}); err == nil || len(m) != 0 {
		t.Fatalf("SensorTagsFor on dropped table: map=%v err=%v, want empty map + non-nil error", m, err)
	}

	// Caller-level: the background sync logs the failure and SKIPS the
	// reconcile — nothing spawns with the nil-tag copy that would silently
	// lose alerts under alert_scope="tags" for the loop's whole life.
	pw := NewProbeWorker(db)
	pw.syncSensors(context.Background())
	if s := logBuf.String(); !strings.Contains(s, "sensor tag batch query failed") {
		t.Fatalf("query failure was swallowed, log = %q", s)
	}
	// Map reads under pw.mu: on the pre-fix shape a spawn leaves a live
	// probe goroutine touching worker state, and -race would flag an
	// unsynchronized read here.
	pw.mu.Lock()
	loops, states := len(pw.loops), len(pw.sensors)
	pw.mu.Unlock()
	if loops != 0 {
		t.Fatalf("sync spawned %d loop(s) after a failed tag read — the spawn freezes tags=nil into the config copy alertGates routes on (silent alert loss under scope=tags)", loops)
	}
	if states != 0 {
		t.Fatalf("sync left %d ProbeState entries after a failed tag read, want 0", states)
	}
}

// TestSensorTagRecoveryRespawnsWithTagRouting pins the recovery side:
// once the tag table is back, the next sync respawns the loop, and the
// routing contract holds — a config whose tags are in the filter alerts,
// while the nil-tag shape (what the pre-fix code froze into a loop on a
// failed read) never alerts under alert_scope="tags".
func TestSensorTagRecoveryRespawnsWithTagRouting(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('tagrec-1', 'tagrec-1', '127.0.0.1', 'icmp', 60, 1000, 25, 2, 3, 'active', 'up', ?)`, store.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO sensor_tags (sensor_id, tag) VALUES ('tagrec-1', 'prod')`); err != nil {
		t.Fatal(err)
	}
	// Capture the schema so the failure can be reverted exactly.
	var schema string
	if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name='sensor_tags'`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE sensor_tags`); err != nil {
		t.Fatal(err)
	}

	pw := NewProbeWorker(db)
	// Failure pass: nothing spawns.
	pw.syncSensors(context.Background())
	pw.mu.Lock()
	loops := len(pw.loops)
	pw.mu.Unlock()
	if loops != 0 {
		t.Fatalf("failure pass spawned %d loop(s), want 0", loops)
	}

	// Restore: the next pass must respawn the loop.
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO sensor_tags (sensor_id, tag) VALUES ('tagrec-1', 'prod')`); err != nil {
		t.Fatal(err)
	}
	pw.syncSensors(context.Background())
	pw.mu.Lock()
	cancel, ok := pw.loops["tagrec-1"]
	pw.mu.Unlock()
	if !ok {
		t.Fatal("recovery pass did not respawn the loop for tagrec-1 — the sensor would stay dark until the next edit/restart")
	}
	cancel() // stop the probe goroutine: the routing arms below are pure unit checks

	// Routing contract: the harm shape the fix prevents.
	pw.alertCfg.Store(&alertSettings{
		maintenance: false,
		scope:       "tags",
		filter:      map[string]bool{"prod": true},
		realertMin:  30,
	})
	if !pw.alertGates(sensorConfig{id: "tagrec-1", tags: []string{"prod"}}) {
		t.Error("alertGates(tagged) = false under scope=tags + filter{prod}, want true")
	}
	if pw.alertGates(sensorConfig{id: "tagrec-1"}) {
		t.Error("alertGates(nil tags) = true under scope=tags, want false — the silent-loss shape a nil-tag spawn would freeze in")
	}
}
