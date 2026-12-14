// alerts_retry_guard_test.go — M15 pins: a stale in-flight sendRealert
// completing with deliveryRetryable must not backdate a NEWER stamp
// (ResetAlertStates / a fresh error transition) — the retry is
// conditional on the stamp it was scheduled for, and bails entirely
// while alerts are silenced (maintenance).
package main

import (
	"context"
	"testing"
	"time"

	"pulsemon/internal/store"
)

func TestStaleRealertRetryCannotBackdateNewerStamp(t *testing.T) {
	db := newTestDB(t)
	if err := db.SetSetting("realert_min", "30"); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(db)
	fcSensor(t, db, "s1", "s1", "active")
	t0 := time.Now().UTC().Add(-40 * time.Minute)
	pw.setAlertState(context.Background(), "s1", "error", t0)

	// A newer stamp lands during the ~57s retry window (maintenance
	// reset / a fresh error transition).
	t1 := time.Now().UTC()
	if _, err := db.Exec(`UPDATE alert_state SET last_ts = ? WHERE sensor_id = 's1'`, store.FormatTS(t1)); err != nil {
		t.Fatal(err)
	}
	pw.alertMemMu.Lock()
	if cur, ok := pw.alertMem["s1"]; ok {
		cur.ts = t1
		pw.alertMem["s1"] = cur
	}
	pw.alertMemMu.Unlock()

	// The stale in-flight retry completes with its ORIGINAL stamp.
	pw.scheduleAlertRetry("s1", "error", t0)

	var ts string
	if err := db.QueryRow(`SELECT last_ts FROM alert_state WHERE sensor_id = 's1'`).Scan(&ts); err != nil {
		t.Fatal(err)
	}
	last, err := parseTSForRealert(ts)
	if err != nil {
		t.Fatal(err)
	}
	if !last.Equal(t1) {
		t.Fatalf("stale retry backdated a newer stamp: last_ts = %v, want %v", last, t1)
	}
	pw.alertMemMu.Lock()
	mem := pw.alertMem["s1"]
	pw.alertMemMu.Unlock()
	if !mem.ts.Equal(t1) {
		t.Fatalf("alertMem backdated: ts = %v, want %v", mem.ts, t1)
	}
}

func TestRealertRetryBailsWhileAlertsSilenced(t *testing.T) {
	db := newTestDB(t)
	if err := db.SetSetting("realert_min", "30"); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(db)
	fcSensor(t, db, "s2", "s2", "active")
	t0 := time.Now().UTC().Add(-40 * time.Minute)
	pw.setAlertState(context.Background(), "s2", "error", t0)

	// Maintenance silences alerts — the same state ResetAlertStates
	// rides; a stale retry must bail, not backdate.
	pw.alertCfg.Store(&alertSettings{
		maintenance: true,
		scope:       "all",
		filter:      map[string]bool{},
		realertMin:  30,
	})
	pw.scheduleAlertRetry("s2", "error", t0)

	var ts string
	if err := db.QueryRow(`SELECT last_ts FROM alert_state WHERE sensor_id = 's2'`).Scan(&ts); err != nil {
		t.Fatal(err)
	}
	last, err := parseTSForRealert(ts)
	if err != nil {
		t.Fatal(err)
	}
	if !last.Equal(t0) {
		t.Fatalf("retry backdated while silenced: last_ts = %v, want %v (unchanged)", last, t0)
	}
}
