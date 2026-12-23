package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"pulsemon/internal/store"
)

// TestSilentReplayRetryKeepsMarksWhileSilent isolates the replay-side gate:
// a stale silent snapshot must not drain marks into a gate that rejects every
// send. The scheduler-side reload check is covered separately below.
func TestSilentReplayRetryKeepsMarksWhileSilent(t *testing.T) {
	db := fcDB(t)
	pw := NewProbeWorker(db)
	defer pw.StopAlerts()
	fcSensor(t, db, "sr-silent", "silent-replay", "active")
	if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'sr-silent'`); err != nil {
		t.Fatal(err)
	}
	pw.markSilentSuppressed("sr-silent")
	if err := db.SetSetting("silent_active", "1"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	if !pw.alertSettings().silent {
		t.Fatal("fixture: silent snapshot must be active")
	}
	pw.replaySilentSuppressed(context.Background())
	if !pw.hasSilentSuppressed() {
		t.Fatal("silent replay drained marks while the silent gate still rejects delivery")
	}
}

// TestSchedReconcileSilentRetriesMarksAfterReadFailure proves that an
// agreement tick does not strand marks after a transient sensor read error.
// The first pass must attempt replay (and fail closed); the repaired pass must
// drain the recovered sensor's mark without needing a provider.
func TestSchedReconcileSilentRetriesMarksAfterReadFailure(t *testing.T) {
	db := newMaintTestDB(t, nil)
	pw := NewProbeWorker(db)
	defer pw.StopAlerts()
	srv := NewServer(db, pw)
	fcSensor(t, db, "sr-retry", "retry-replay", "active")
	pw.markSilentSuppressed("sr-retry")
	if err := db.SetSetting("silent_active", ""); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	reloads := 0
	pw.reloadObs = func() { reloads++ }
	if _, err := db.Exec(`DROP TABLE sensors`); err != nil {
		t.Fatal(err)
	}
	srv.schedReconcileSilent(context.Background(), nil, map[string]string{silentActiveSetting: ""})
	if reloads != 1 {
		t.Fatalf("agreement tick with owed marks reloaded %d times, want 1 (replay retry attempted)", reloads)
	}
	if !pw.hasSilentSuppressed() {
		t.Fatal("failed sensor read drained the replay marks")
	}
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	fcSensor(t, db, "sr-retry", "retry-replay", "active")
	srv.schedReconcileSilent(context.Background(), nil, map[string]string{silentActiveSetting: ""})
	if pw.hasSilentSuppressed() {
		t.Fatal("successful retry did not drain the recovered sensor's mark")
	}
}

// TestSchedReconcileSilentNilWorker pins the nil-receiver panic: a server
// without a probe worker must leave the derived setting alone, not dereference
// the worker after writing it.
func TestSchedReconcileSilentNilWorker(t *testing.T) {
	db := newMaintTestDB(t, nil)
	srv := &Server{db: db}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("nil probeWorker panicked: %v", r)
		}
	}()
	srv.schedReconcileSilent(context.Background(), nil, map[string]string{silentActiveSetting: "1"})
}

// TestSchedReconcileSilentDefersReplayOnReloadFailure isolates the scheduler's
// post-reload guard. Dropping the settings table makes reloadAlertSettings
// keep its last good silent snapshot; the reconcile must defer rather than
// announce a successful exit or call replay into that stale gate.
func TestSchedReconcileSilentDefersReplayOnReloadFailure(t *testing.T) {
	db := newMaintTestDB(t, nil)
	pw := NewProbeWorker(db)
	defer pw.StopAlerts()
	srv := NewServer(db, pw)
	fcSensor(t, db, "sr-reload", "reload-replay", "active")
	pw.markSilentSuppressed("sr-reload")
	if err := db.SetSetting("silent_active", "1"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	reloads := 0
	pw.reloadObs = func() {
		reloads++
		if reloads == 1 {
			if _, err := db.Exec(`DROP TABLE settings`); err != nil {
				t.Errorf("drop settings for reload failure: %v", err)
			}
		}
	}
	var logs bytes.Buffer
	oldLog := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(oldLog)
	srv.schedReconcileSilent(context.Background(), nil, map[string]string{silentActiveSetting: "1"})
	pw.reloadObs = nil
	if !strings.Contains(logs.String(), "reconcile deferred") || strings.Contains(logs.String(), "alerts resumed") {
		t.Fatalf("failed reload did not defer cleanly; logs:\n%s", logs.String())
	}
	if !pw.hasSilentSuppressed() {
		t.Fatal("failed reload drained replay marks")
	}
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	srv.schedReconcileSilent(context.Background(), nil, map[string]string{silentActiveSetting: ""})
	if pw.hasSilentSuppressed() {
		t.Fatal("clean retry did not replay the recovered sensor's mark")
	}
}

// TestSilentReplayQueryCountConstant pins the batched fire-time reads. Paused
// sensors make the old per-sensor alertRetryMayFire path issue two point
// queries per mark but never reach alert writes; the fixed path uses constant
// batch reads and skips them from SensorStatesFor.
func TestSilentReplayQueryCountConstant(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "silent-count.db")
	realDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer realDB.Close()
	sqlDB := sql.OpenDB(countingConnector{d: realDB.Driver(), dsn: dsn})
	defer sqlDB.Close()
	db := store.NewStoreForTest(sqlDB, sqlDB)
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(db)
	defer pw.StopAlerts()
	const n = 40
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("srq%d", i)
		fcSensor(t, db, id, id, "paused")
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = ?`, id); err != nil {
			t.Fatal(err)
		}
		pw.markSilentSuppressed(id)
	}
	if err := db.SetSetting("silent_active", ""); err != nil {
		t.Fatal(err)
	}
	// The tag batch is scope-gated (external review): run under "tags" so
	// all five batch reads are exercised and the floor stays meaningful.
	if err := db.SetSetting("alert_scope", "tags"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	atomic.StoreInt64(&stormQueryCount, 0)
	pw.replaySilentSuppressed(context.Background())
	got := atomic.LoadInt64(&stormQueryCount)
	if got < 5 || got > 20 {
		t.Fatalf("silent replay queries = %d, want a constant 5-20 (batched), not O(marks)", got)
	}
	src := readSource(t, "alerts_state.go")
	for _, needle := range []string{"SensorStatesFor(ctx, ids)", "SensorTagsFor(ctx, ids)"} {
		if !strings.Contains(src, needle) {
			t.Fatalf("replay must use caller-context batch read %q", needle)
		}
	}
	if strings.Contains(src, `alertRetryMayFire(id, "error")`) {
		t.Fatal("replay still calls the per-sensor alertRetryMayFire path")
	}
}
