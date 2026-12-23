package main

// Regression pin for external-review batch 3, MIN-3
// (docs/DECISIONS.md -> silent-reconcile-defer-when-muted): when DND has
// ended but maintenance / canary path-down still mutes delivery, the
// agreement tick defers the owed replay instead of looping
// write+reload+"alerts resumed" every tick.

import (
	"context"
	"testing"
)

func TestSchedReconcileSilentDefersReplayWhenAlertsMuted(t *testing.T) {
	db := newMaintTestDB(t, nil)
	pw := NewProbeWorker(db)
	defer pw.StopAlerts()
	srv := NewServer(db, pw)
	fcSensor(t, db, "sr-mute", "mute-replay", "active")

	// DND ended (silent_active="") + maintenance ON -> alertsEnabled false.
	if err := db.SetSetting("silent_active", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("maintenance_mode", "1"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	if pw.alertsEnabled() {
		t.Fatal("fixture: alerts must be muted (maintenance on)")
	}
	pw.markSilentSuppressed("sr-mute")
	if !pw.hasSilentSuppressed() {
		t.Fatal("fixture: mark must be owed")
	}

	reloads := 0
	pw.reloadObs = func() { reloads++ }
	// Agreement tick: cur==want=="" (no active window), marks owed, muted.
	srv.schedReconcileSilent(context.Background(), nil, map[string]string{silentActiveSetting: ""})

	if reloads != 0 {
		t.Fatalf("muted agreement tick with owed marks reloaded %d times, want 0 (defer, do not loop write+reload)", reloads)
	}
	if !pw.hasSilentSuppressed() {
		t.Fatal("muted agreement tick drained the replay marks; they must be retained for a deliverable tick")
	}
}
