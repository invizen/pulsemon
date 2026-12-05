package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

// m8 pins: a warm read that ends early must not publish a truncated series.
// Phase 2 (last-60 backfill) keeps the complete Phase-1 series when its read
// fails; Phase 1 (24h chunk) re-queues its sensors for the backfill instead
// of publishing partial rows as complete. The seams inject the mid-scan
// failure deterministically — a real rows.Err() needs an I/O fault mid-scan
// (warmListedSeam is the precedent for deterministic windows). The finding's
// claim 2 (cancel before publish) was verified ALREADY GUARDED at HEAD
// (ctx.Err() right after statsMu.Lock() + per re-check chunk) and is
// regression-pinned below.
// History: docs/DECISIONS.md → m8-warm-truncated-publish

func TestWarmBackfillRowsErrKeepsPhase1(t *testing.T) {
	db := newTestDB(t)
	now := time.Now().Unix()
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('m8slow', 'm8slow', '127.0.0.1', 30, 1000, 10, 3, 5, 'active', 'up', ?)`, time.Unix(now-7200, 0).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	// 30 rows inside 24h (the complete Phase-1 window) + 10 rows an hour
	// past the cutoff that only the Phase-2 last-60 query sees → the sensor
	// is slow (n24=30 < 60) and the backfill's 40 rows are a superset.
	for i := 0; i < 40; i++ {
		tsMS := (now - int64(i)*60) * 1000
		if i >= 30 {
			tsMS = (now - 90000 - int64(i-30)*60) * 1000
		}
		if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip)
			VALUES ((SELECT sk FROM sensors WHERE id = 'm8slow'), ?, 5.0, '127.0.0.1')`, tsMS); err != nil {
			t.Fatal(err)
		}
	}

	run := func(seamErr bool) int {
		t.Helper()
		if seamErr {
			warmBackfillRowsErrSeam = func(id string) error { return errors.New("simulated mid-scan failure") }
		}
		defer func() { warmBackfillRowsErrSeam = nil }()
		pw := &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries), sensors: make(map[string]*ProbeState)}
		pw.warmStats(context.Background())
		ps := pw.statsCache["m8slow"]
		if ps == nil {
			return -1
		}
		return len(ps.snapshot())
	}
	// Defect shape: a failed tail read must NOT overwrite the Phase-1 series.
	if got := run(true); got != 30 {
		t.Fatalf("backfill rows.Err(): published %d entries, want 30 (the complete Phase-1 series must survive a failed tail read)", got)
	}
	// Positive control: with no injected failure the backfill replaces the
	// series with its 40-row superset — proves the seam drives the branch.
	if got := run(false); got != 40 {
		t.Fatalf("control: published %d entries, want 40 (seam nil must let the backfill replace Phase 1)", got)
	}
}

func TestWarmChunkRowsErrRequeuesSensor(t *testing.T) {
	db := newTestDB(t)
	now := time.Now().Unix()
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('m8chunk', 'm8chunk', '127.0.0.1', 30, 1000, 10, 3, 5, 'active', 'up', ?)`, time.Unix(now-7200, 0).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	// 70 rows inside 24h at 50s spacing: a COMPLETE Phase-1 series
	// (n24=70 ≥ 60 → not slow). The 50s spacing keeps all 70 inside the
	// series' 1h raw window (rawWindowSecs), so no row folds into a minute
	// bucket and the snapshot count equals the DB row count.
	for i := 0; i < 70; i++ {
		tsMS := (now - int64(i)*50) * 1000
		if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip)
			VALUES ((SELECT sk FROM sensors WHERE id = 'm8chunk'), ?, 5.0, '127.0.0.1')`, tsMS); err != nil {
			t.Fatal(err)
		}
	}

	run := func(seamErr bool) int {
		t.Helper()
		if seamErr {
			warmChunkRowsErrSeam = func() error { return errors.New("simulated mid-scan failure") }
		}
		defer func() { warmChunkRowsErrSeam = nil }()
		pw := &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries), sensors: make(map[string]*ProbeState)}
		pw.warmStats(context.Background())
		ps := pw.statsCache["m8chunk"]
		if ps == nil {
			return -1
		}
		return len(ps.snapshot())
	}
	// Defect shape: a failed chunk read drops the partial Phase-1 series;
	// the slow split re-queues the sensor and the last-60 backfill publishes
	// the complete 60-row tail instead of the truncated window.
	if got := run(true); got != 60 {
		t.Fatalf("chunk rows.Err(): published %d entries, want 60 (partial Phase-1 must be re-queued, not published as complete)", got)
	}
	// Positive control: no injected failure keeps the complete 70-row
	// Phase-1 series as-is.
	if got := run(false); got != 70 {
		t.Fatalf("control: published %d entries, want 70 (complete Phase-1 kept)", got)
	}
}

func TestWarmStatsCancelledPublishesNothing(t *testing.T) {
	db := newTestDB(t)
	now := time.Now().Unix()
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('m8cancel', 'm8cancel', '127.0.0.1', 30, 1000, 10, 3, 5, 'active', 'up', ?)`, time.Unix(now-7200, 0).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		tsMS := (now - int64(i)*60) * 1000
		if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip)
			VALUES ((SELECT sk FROM sensors WHERE id = 'm8cancel'), ?, 5.0, '127.0.0.1')`, tsMS); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	pw := &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries), sensors: make(map[string]*ProbeState)}
	pw.warmStats(ctx)
	if len(pw.statsCache) != 0 {
		t.Fatalf("cancelled warm published %d series, want 0 (a half-warmed cache must never be served)", len(pw.statsCache))
	}
	// Positive control: a live ctx warms the sensor.
	pw2 := &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries), sensors: make(map[string]*ProbeState)}
	pw2.warmStats(context.Background())
	if len(pw2.statsCache) != 1 {
		t.Fatalf("live warm published %d series, want 1", len(pw2.statsCache))
	}
}
