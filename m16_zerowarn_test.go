package main

import (
	"context"
	"testing"
	"time"
)

// m16: a hand-zeroed loss_warn (DB surgery — the API enforces 1-100)
// never reads "up", on the single-probe and fast-recovery paths too
// (the deriveStatus doc contract; the old code guarded only one arm).
// History: docs/DECISIONS.md -> m-batch-20261214-m16-zerowarn-never-up.
func TestM16ZeroWarnNeverUp(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "a", "a", "active")
	pw := NewProbeWorker(db)
	pw.mu.Lock()
	pw.sensors["a"] = &ProbeState{id: "a"}
	pw.mu.Unlock()
	// One healthy probe, no cached entries -> the DB path with len(recent)==1.
	fcProbe(t, db, "a", time.Now().Add(-5*time.Second), 5.0)

	c := sensorConfig{id: "a", sk: sensorSK(t, db, "a"), downAfter: 2, lossWarn: 0}
	if got := pw.deriveStatus(context.Background(), c, "error"); got == "up" {
		t.Fatal("zeroed loss_warn read up on the single-probe path")
	}
	// Same contract via lastStatus (the other unguarded arm).
	if got := pw.deriveStatus(context.Background(), c, "warning"); got == "up" {
		t.Fatal("zeroed loss_warn read up on the recovery path")
	}
}
