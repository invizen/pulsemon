package main

// Pins for review m14#5 (residual): the two alert-path reads in
// alerts_state.go carry the caller's ctx, so a shutdown / request cancel
// aborts them instead of waiting on the DB.

import (
	"context"
	"testing"
	"time"

	"pulsemon/internal/store"
)

// A cancelled ctx must make the events read fail (-> false). The fixture
// is a genuine error -> warning -> up tail, so without ctx threading the
// read succeeds and the answer is true.
func TestFinalRecoveryFromWarningHonoursCancelledCtx(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	fcSensor(t, db, "s1", "s1", "active")
	mustExecN2(t, db, `INSERT INTO events (sensor_id, ts, from_status, to_status) VALUES ('s1', ?, 'error', 'warning')`, store.FormatTS(time.Now().Add(-2*time.Hour)))
	mustExecN2(t, db, `INSERT INTO events (sensor_id, ts, from_status, to_status) VALUES ('s1', ?, 'warning', 'up')`, store.FormatTS(time.Now().Add(-time.Hour)))
	if !pw.finalRecoveryFromWarning(context.Background(), "s1", "warning", "up") {
		t.Fatal("control: live ctx must detect the final recovery")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if pw.finalRecoveryFromWarning(ctx, "s1", "warning", "up") {
		t.Fatal("cancelled ctx: the events read must be aborted (m14#5)")
	}
}

// The alertStateSelect default must pass ctx to the driver, and
// maybeRealert must hand its own ctx to the seam.
func TestAlertStateSelectHonoursCtx(t *testing.T) {
	db := newTestDB(t)
	fcSensor(t, db, "s1", "s1", "active")
	if _, _, err := alertStateSelect(context.Background(), db, "s1"); err == nil || err.Error() == "" {
		t.Fatalf("control: missing row should be sql.ErrNoRows, got %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := alertStateSelect(ctx, db, "s1")
	if err != context.Canceled {
		t.Fatalf("cancelled ctx: err = %v, want context.Canceled (m14#5)", err)
	}

	pw := NewProbeWorker(db)
	type key struct{}
	var got context.Context
	orig := alertStateSelect
	t.Cleanup(func() { alertStateSelect = orig })
	alertStateSelect = func(c context.Context, d *store.Store, id string) (string, string, error) {
		got = c
		return orig(c, d, id)
	}
	want := context.WithValue(context.Background(), key{}, 1)
	pw.maybeRealert(want, sensorConfig{id: "s1", name: "s1"}, "error", 0)
	if got == nil || got.Value(key{}) != 1 {
		t.Fatal("maybeRealert must pass its ctx to the alertStateSelect seam")
	}
}
