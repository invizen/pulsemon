// setpaused_test.go — M7 pins: (1) a create-then-resume inside the 5s
// sync window still gets the capped first tick, (2) a bulk resume drops
// live loops so syncSensors respawns them through the cap path instead
// of kicking N loops phase-locked.
package main

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

// TestCreateThenResumeFirstTickCapped: the sensor row is created paused
// and resumed BEFORE any sync pass has seen it (pw.sensors has no entry).
// Pre-fix the resume went unmarked, the spawn saw resumed=false, and the
// first tick waited out the FULL staggered phase (>5s for this hourly
// sensor) — dark for up to an hour. Post-fix the resume marks wasPaused
// and the first tick lands inside the respawn cap window.
func TestCreateThenResumeFirstTickCapped(t *testing.T) {
	db := newTestDB(t)
	id := ""
	for i := 0; ; i++ {
		candidate := fmt.Sprintf("m7-create-%d", i)
		if staggerPhase(candidate, time.Hour) > 5*time.Second {
			id = candidate
			break
		}
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 'icmp', 3600, 200, 25, 2, 3, 'paused', 'up', ?)`,
		id, id, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(db)
	var stamps int32
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		atomic.AddInt32(&stamps, 1)
		return probeOutcome{lost: true}
	}

	// Resume BEFORE any sync pass — the <5s create-then-resume window.
	pw.SetPaused(id, false)
	pw.mu.Lock()
	marked := pw.wasPaused[id]
	pw.mu.Unlock()
	if !marked {
		t.Fatal("resume with no live state did not mark wasPaused — the spawn would wait the full staggerPhase")
	}
	// The API writes the row active before resuming; mirror that, then
	// drive the immediate sync pass the resume requested.
	if _, err := db.Exec(`UPDATE sensors SET state = 'active' WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pw.syncSensors(ctx)

	deadline := time.Now().Add(2500 * time.Millisecond)
	for atomic.LoadInt32(&stamps) == 0 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if atomic.LoadInt32(&stamps) == 0 {
		t.Fatal("no probe within 2.5s — the create-then-resume first tick was NOT capped")
	}
}

// TestBulkResumeDropsLoopsForCappedRespawn: a maintenance-OFF resume of
// N sensors with live loops must drop them (cancel+delete) so the next
// sync pass respawns across the batch-scaled cap. Kicking N live loops
// instead wakes them in the same millisecond and phase-locks the fleet.
func TestBulkResumeDropsLoopsForCappedRespawn(t *testing.T) {
	db := newTestDB(t)
	ids := []string{"m7-bulk-a", "m7-bulk-b", "m7-bulk-c"}
	for _, id := range ids {
		if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES (?, ?, '127.0.0.1', 'icmp', 60, 200, 25, 2, 3, 'active', 'up', ?)`,
			id, id, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
	pw := NewProbeWorker(db)
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		return probeOutcome{lost: true}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pw.syncSensors(ctx) // 3 live loops

	pw.mu.Lock()
	if len(pw.loops) != len(ids) {
		pw.mu.Unlock()
		t.Fatalf("seeded loops = %d, want %d", len(pw.loops), len(ids))
	}
	pw.mu.Unlock()

	pw.SetPausedMany(ids, false)

	pw.mu.Lock()
	loopsAfter := len(pw.loops)
	pw.mu.Unlock()
	if loopsAfter != 0 {
		t.Fatalf("loops after bulk resume = %d, want 0 — live loops were kicked instead of dropped (phase-lock herd)", loopsAfter)
	}

	pw.syncSensors(ctx) // the immediate pass the drop requested

	pw.mu.Lock()
	respawned := len(pw.loops)
	pw.mu.Unlock()
	if respawned != len(ids) {
		t.Fatalf("respawned loops = %d, want %d", respawned, len(ids))
	}
}

// TestBulkResumeDropsStateForFreshRespawn (C4): SetPausedMany's resume must
// delete the pw.sensors entry alongside the loop, mirroring Restart and the
// sync-paused drop. A lingering ProbeState keeps its buffered kick, which
// SetPaused fills and the respawned loop consumes on its first select —
// probing immediately and re-creating the phase-lock the loop-drop exists to
// prevent. Dropping the state forces a fresh ProbeState (empty kick) so the
// respawn-cap stagger holds. TestBulkResumeDropsLoopsForCappedRespawn only
// counts loops, so it stays green while the state lingers — this pin is the
// discriminator.
// History: docs/DECISIONS.md -> c4-bulkresume-state-lingering
func TestBulkResumeDropsStateForFreshRespawn(t *testing.T) {
	db := newTestDB(t)
	ids := []string{"c4-bulk-a", "c4-bulk-b", "c4-bulk-c"}
	for _, id := range ids {
		if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES (?, ?, '127.0.0.1', 'icmp', 60, 200, 25, 2, 3, 'active', 'up', ?)`,
			id, id, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
	pw := NewProbeWorker(db)
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		return probeOutcome{lost: true}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pw.syncSensors(ctx) // live loops + states

	pw.mu.Lock()
	if len(pw.sensors) != len(ids) {
		pw.mu.Unlock()
		t.Fatalf("seeded states = %d, want %d", len(pw.sensors), len(ids))
	}
	pw.mu.Unlock()

	pw.SetPausedMany(ids, false)

	pw.mu.Lock()
	statesAfter := 0
	for _, id := range ids {
		if _, ok := pw.sensors[id]; ok {
			statesAfter++
		}
	}
	pw.mu.Unlock()
	if statesAfter != 0 {
		t.Fatalf("states after bulk resume = %d, want 0 — the state lingered and its stale kick would phase-lock the respawn", statesAfter)
	}

	pw.syncSensors(ctx) // the immediate pass the drop requested
	pw.mu.Lock()
	respawned := len(pw.loops)
	pw.mu.Unlock()
	if respawned != len(ids) {
		t.Fatalf("respawned loops = %d, want %d", respawned, len(ids))
	}
}
