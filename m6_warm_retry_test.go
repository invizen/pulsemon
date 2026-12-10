package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

func m6Setup(t *testing.T) *ProbeWorker {
	t.Helper()
	db := newTestDB(t)
	now := time.Now().Unix()
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('m6fast', 'm6fast', '127.0.0.1', 5, 1000, 10, 3, 5, 'active', 'up', ?)`, time.Unix(now-7200, 0).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 70; i++ {
		tsMS := (now - int64(i)*50) * 1000
		if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip)
			VALUES ((SELECT sk FROM sensors WHERE id = 'm6fast'), ?, 5.0, '127.0.0.1')`, tsMS); err != nil {
			t.Fatal(err)
		}
	}
	return &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries), sensors: make(map[string]*ProbeState)}
}

// A transient Phase-1 chunk failure is retried with the same 24h query:
// the complete series is published, never the LIMIT-60 tail, never partial.
func TestWarmChunkFailureRetriedWith24hQuery(t *testing.T) {
	pw := m6Setup(t)
	calls := 0
	warmChunkRowsErrSeam = func() error {
		calls++
		if calls == 1 {
			return errors.New("transient mid-scan failure")
		}
		return nil
	}
	defer func() { warmChunkRowsErrSeam = nil }()
	pw.warmStats(context.Background())
	ps := pw.statsCache["m6fast"]
	if ps == nil {
		t.Fatal("no series published")
	}
	if got := len(ps.snapshot()); got != 70 {
		t.Fatalf("published %d entries, want 70 (retry must restore the full 24h window, not the 60-row fallback)", got)
	}
	if ps.isPartial(time.Now().Unix()) {
		t.Fatal("series marked partial after a successful retry")
	}
	if calls != 2 {
		t.Fatalf("chunk attempts = %d, want 2", calls)
	}
}

// When the retry fails too, the LIMIT-60 fallback is published but MARKED
// partial (and a healthy chunk is not).
func TestWarmChunkDoubleFailureMarksPartial(t *testing.T) {
	pw := m6Setup(t)
	warmChunkRowsErrSeam = func() error { return errors.New("persistent failure") }
	defer func() { warmChunkRowsErrSeam = nil }()
	pw.warmStats(context.Background())
	ps := pw.statsCache["m6fast"]
	if ps == nil {
		t.Fatal("no series published")
	}
	if got := len(ps.snapshot()); got != 60 {
		t.Fatalf("published %d entries, want the 60-row fallback", got)
	}
	if !ps.isPartial(time.Now().Unix()) {
		t.Fatal("LIMIT-60 fallback for a failed fast-sensor chunk was published as complete")
	}
	if ps.isPartial(time.Now().Unix() + retentionSeconds + 1) {
		t.Fatal("partial mark must lapse once a full 24h window has elapsed")
	}
}

// Positive control: no failure -> complete and not partial.
func TestWarmNoFailureNotPartial(t *testing.T) {
	pw := m6Setup(t)
	pw.warmStats(context.Background())
	ps := pw.statsCache["m6fast"]
	if ps == nil || len(ps.snapshot()) != 70 || ps.isPartial(time.Now().Unix()) {
		t.Fatalf("control failed: %+v", ps)
	}
}
