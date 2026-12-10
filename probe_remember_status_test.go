package main

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// M10 (2026-12-10 review): doProbe's check-then-write of lastStatus is one
// critical section, and the pre-INSERT guard carries the full identity.

// TestRememberStatusIfUnchanged: writes only while the captured state is
// still the live one; every kind of drift refuses AND leaves the live
// state's lastStatus untouched (the stale pre-clear value must not return).
func TestRememberStatusIfUnchanged(t *testing.T) {
	pw := NewProbeWorker(nil)
	orig := &ProbeState{id: "a"}
	pw.sensors["a"] = orig
	ctx := context.Background()

	if !pw.rememberStatusIfUnchanged(ctx, "a", orig, orig.gen, "error") || orig.lastStatus != "error" {
		t.Fatal("unchanged state: must write and report true")
	}

	// History clear: gen bump + lastStatus wiped. The in-flight probe's
	// stale write must NOT resurrect "error".
	pw.mu.Lock()
	orig.gen++
	orig.lastStatus = ""
	pw.mu.Unlock()
	if pw.rememberStatusIfUnchanged(ctx, "a", orig, orig.gen-1, "error") {
		t.Fatal("gen drift (history clear): must refuse")
	}
	if orig.lastStatus != "" {
		t.Fatalf("stale write resurrected lastStatus = %q after a clear", orig.lastStatus)
	}

	// Respawn: fresh pointer at the same gen number.
	fresh := &ProbeState{id: "a", gen: orig.gen}
	pw.mu.Lock()
	pw.sensors["a"] = fresh
	pw.mu.Unlock()
	if pw.rememberStatusIfUnchanged(ctx, "a", orig, orig.gen, "error") || fresh.lastStatus != "" {
		t.Fatal("respawned state (pointer drift): must refuse and leave the fresh state alone")
	}

	// Cancelled loop ctx.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if pw.rememberStatusIfUnchanged(cctx, "a", fresh, fresh.gen, "error") {
		t.Fatal("cancelled ctx: must refuse")
	}
	// Removed sensor.
	pw.mu.Lock()
	delete(pw.sensors, "a")
	pw.mu.Unlock()
	if pw.rememberStatusIfUnchanged(ctx, "a", fresh, fresh.gen, "error") {
		t.Fatal("removed sensor: must refuse")
	}
	if _, ok := pw.sensors["a"]; ok {
		t.Fatal("refused write must not re-create the sensor's state")
	}
}

// TestDoProbeRespawnMidProbeWritesNoRow: a Restart respawn while the probe
// is in flight makes a fresh ProbeState at the same gen. The pre-INSERT guard
// used to compare gen only, so the stale probe still inserted its row (and
// fed the fresh series). It must now drop the whole result.
func TestDoProbeRespawnMidProbeWritesNoRow(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "a", "a", "active")
	pw := NewProbeWorker(db)
	pw.sensors["a"] = &ProbeState{id: "a"}
	sk := sensorSK(t, db, "a")
	old := pw.probe
	defer func() { pw.probe = old }()
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		pw.mu.Lock()
		pw.sensors["a"] = &ProbeState{id: "a"} // respawn: fresh pointer, gen 0
		pw.mu.Unlock()
		return probeOutcome{rttMs: 1}
	}
	c := sensorConfig{id: "a", sk: sk, name: "a", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 2}
	pw.doProbe(context.Background(), c)
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk = ?`, sk).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("stale pre-respawn probe inserted %d row(s); the pre-INSERT guard must carry the pointer identity", n)
	}
}

// TestDoProbeNoSplitStatusWrite pins the structure: doProbe never calls a
// bare lastStatus writer after a separate stateUnchanged check.
func TestDoProbeNoSplitStatusWrite(t *testing.T) {
	src, err := os.ReadFile("probe.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "pw.rememberStatus(") {
		t.Fatal("probe.go calls the split rememberStatus; use rememberStatusIfUnchanged (check + write in one pw.mu section)")
	}
}
