package main

import (
	"context"
	"testing"
	"time"
)

// m5: doProbe's post-probe write paths must only touch the state the probe
// captured — same pointer, same gen, still present, loop not cancelled. The
// races are driven deterministically through the pw.probe stub: the stub
// performs the Remove/respawn WHILE the probe is "in flight", which is the
// window between doProbe's capture and its write block.
// History: docs/DECISIONS.md → m5-doProbe-post-probe-guards.

// A Restart + syncSensors respawn during the probe makes a FRESH ProbeState
// at gen 0. An in-flight probe that also captured gen 0 is indistinguishable
// by gen alone — pointer identity is what catches it. Pre-fix, the stale
// probe overwrote the fresh state's lastHTTPStatus and lastStatus.
func TestDoProbeRespawnedStateNotOverwritten(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "a", "a", "active") // DB status 'up'
	pw := NewProbeWorker(db)
	pw.sensors["a"] = &ProbeState{id: "a"} // gen 0, never cleared
	sk := sensorSK(t, db, "a")

	old := pw.probe
	defer func() { pw.probe = old }()
	code := 999
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		// Respawn mid-probe: fresh pointer, gen 0 — matches the captured
		// gen 0, so only the pointer check can catch it.
		pw.mu.Lock()
		pw.sensors["a"] = &ProbeState{id: "a"}
		pw.mu.Unlock()
		return probeOutcome{rttMs: 1, httpCode: &code}
	}

	c := sensorConfig{id: "a", sk: sk, name: "a", target: "10.0.0.1", probeType: "http", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 2}
	pw.doProbe(context.Background(), c)

	fresh := pw.sensors["a"]
	if fresh == nil {
		t.Fatal("state vanished — respawn pin lost its subject")
	}
	if fresh.lastHTTPStatus != nil {
		t.Errorf("respawned state carries lastHTTPStatus = %d from the pre-respawn probe; the stale write must be dropped", *fresh.lastHTTPStatus)
	}
	if fresh.lastStatus != "" {
		t.Errorf("respawned state resurrected lastStatus = %q from the pre-respawn probe", fresh.lastStatus)
	}
}

// A sensor removed while its probe is in flight must leave NO trace: no
// probes row, no events row, no alertMem seed, no resurrected state. The
// pre-INSERT liveness guard is the first line and the write-block check the
// second — the contract must hold whichever catches it.
func TestDoProbeDeletedSensorLeavesNoTrace(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "a", "a", "active")
	pw := NewProbeWorker(db)
	pw.sensors["a"] = &ProbeState{id: "a"}
	sk := sensorSK(t, db, "a")
	// The real DELETE handler removes the DB row; do the same so nothing
	// downstream can FK-resurrect anything.
	if _, err := db.Exec(`DELETE FROM sensors WHERE id='a'`); err != nil {
		t.Fatal(err)
	}

	old := pw.probe
	defer func() { pw.probe = old }()
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		pw.Remove("a") // removed mid-probe: state gone before the write block
		return probeOutcome{rttMs: 1}
	}

	c := sensorConfig{id: "a", sk: sk, name: "a", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 2}
	pw.doProbe(context.Background(), c)

	var probes, events int
	db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk=?`, sk).Scan(&probes)
	db.QueryRow(`SELECT COUNT(*) FROM events WHERE sensor_id='a'`).Scan(&events)
	if probes != 0 || events != 0 {
		t.Errorf("deleted sensor left traces: probes=%d events=%d, want 0/0", probes, events)
	}
	pw.alertMemMu.Lock()
	_, seeded := pw.alertMem["a"]
	pw.alertMemMu.Unlock()
	if seeded {
		t.Error("deleted sensor seeded alertMem")
	}
	if _, alive := pw.sensors["a"]; alive {
		t.Error("state resurrected for deleted sensor")
	}
}

// stateUnchanged is the gate every post-probe write path runs through: it
// must catch a history clear (gen bump), a respawn (fresh pointer at the
// same gen), a delete, and a cancelled loop — and never fire on untouched
// state.
func TestStateUnchanged(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "a", "a", "active")
	pw := NewProbeWorker(db)
	orig := &ProbeState{id: "a"}
	pw.sensors["a"] = orig
	ctx := context.Background()

	if !pw.stateUnchanged(ctx, "a", orig, orig.gen) {
		t.Error("untouched state reported changed")
	}
	pw.ResetStatsFor("a") // history clear: gen bump + field wipe
	if pw.stateUnchanged(ctx, "a", orig, 0) {
		t.Error("history clear (gen bump) not detected")
	}
	fresh := &ProbeState{id: "a"} // respawn: fresh pointer, gen back to 0
	pw.sensors["a"] = fresh
	if pw.stateUnchanged(ctx, "a", orig, 0) {
		t.Error("respawn (fresh pointer, same gen 0) not detected")
	}
	if !pw.stateUnchanged(ctx, "a", fresh, fresh.gen) {
		t.Error("fresh state with its own gen reported changed")
	}
	pw.Remove("a")
	if pw.stateUnchanged(ctx, "a", fresh, fresh.gen) {
		t.Error("removed state reported unchanged")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	ps := &ProbeState{id: "a"}
	pw.sensors["a"] = ps
	if pw.stateUnchanged(cctx, "a", ps, ps.gen) {
		t.Error("cancelled loop not detected")
	}
}
