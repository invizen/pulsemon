package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"pulsemon/internal/store"
)

// TestDoProbeBrokenIsNotASample pins that a probe the engine never
// attempted (o.broken) writes no probe row and no stats entry: a broken
// engine must not pollute the loss history, or one genuine loss after the
// engine recovers trips down_after. The status path still runs —
// deriveStatus handles probeBroken without reading history, so the sensor
// reads warning while broken. A genuine loss still records.
// History: docs/DECISIONS.md → broken-probe-not-a-sample
func TestDoProbeBrokenIsNotASample(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "broken.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	fcSensor(t, db, "a", "a", "active")
	pw := NewProbeWorker(db)
	pw.sensors["a"] = &ProbeState{id: "a", lastStatus: "up"}
	old := pw.probe
	defer func() { pw.probe = old }()
	c := sensorConfig{id: "a", sk: sensorSK(t, db, "a"), name: "a", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 2}

	// Engine dead: no row, no series entry, but the status still reads
	// warning via probeBroken.
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		return probeOutcome{broken: true}
	}
	pw.doProbe(context.Background(), c)

	var rows int
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk = ?`, c.sk).Scan(&rows); err != nil {
		t.Fatalf("probe row count: %v", err)
	}
	if rows != 0 {
		t.Fatalf("broken probe inserted %d probe rows; want 0 (never attempted)", rows)
	}
	if pw.statsCache["a"] != nil {
		t.Fatalf("broken probe created a stats series; want none")
	}
	var st string
	if err := db.QueryRow(`SELECT status FROM sensors WHERE id = 'a'`).Scan(&st); err != nil {
		t.Fatal(err)
	}
	if st != "warning" {
		t.Fatalf("status = %q, want warning (probeBroken path must still run)", st)
	}

	// Control: a genuine loss still records exactly one row.
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		return probeOutcome{lost: true}
	}
	pw.doProbe(context.Background(), c)
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk = ?`, c.sk).Scan(&rows); err != nil {
		t.Fatalf("probe row count: %v", err)
	}
	if rows != 1 {
		t.Fatalf("genuine loss inserted %d probe rows; want 1", rows)
	}
}
