package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"pulsemon/internal/store"
)

// TestPauseDropsInflightProbe pins that pausing a sensor invalidates a
// probe already in flight: the pause bumps ps.gen, so the probe's
// post-probe checks drop the stale result instead of writing status and
// alerting for a sensor the operator just paused. Without the bump the
// in-flight probe passes stateUnchanged and lands its row.
// History: docs/DECISIONS.md → pause-drops-inflight-probe
func TestPauseDropsInflightProbe(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "pause.db"))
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

	// Hold the probe in flight, pause mid-flight, then release it.
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		close(started)
		<-release
		return probeOutcome{lost: true}
	}
	go func() {
		pw.doProbe(context.Background(), c)
		close(done)
	}()
	<-started
	pw.SetPaused("a", true)
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("doProbe did not finish after pause")
	}

	var rows int
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk = ?`, c.sk).Scan(&rows); err != nil {
		t.Fatalf("probe row count: %v", err)
	}
	if rows != 0 {
		t.Fatalf("paused sensor recorded %d probe rows from an in-flight probe; want 0", rows)
	}
	var st string
	if err := db.QueryRow(`SELECT status FROM sensors WHERE id = 'a'`).Scan(&st); err != nil {
		t.Fatal(err)
	}
	if st != "up" {
		t.Fatalf("status = %q, want up (in-flight result must be dropped on pause)", st)
	}
	if got := pw.sensors["a"].lastStatus; got != "up" {
		t.Fatalf("lastStatus = %q, want up", got)
	}

	// Control: the same loss, unpaused, records exactly one row.
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		return probeOutcome{lost: true}
	}
	pw.doProbe(context.Background(), c)
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk = ?`, c.sk).Scan(&rows); err != nil {
		t.Fatalf("probe row count: %v", err)
	}
	if rows != 1 {
		t.Fatalf("unpaused loss inserted %d probe rows; want 1", rows)
	}
}
