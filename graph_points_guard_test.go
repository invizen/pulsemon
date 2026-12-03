package main

import (
	"testing"
	"time"
)

// TestGraphPointsGuardsNonPositiveBucket pins the bucket-size guard: graphPoints
// must not divide by zero on bucketSecs <= 0 (the bucket math does
// ts/0) — degenerate args answer "no data" (no points), like an empty
// series. The live handler only passes 60/3600 and 900/86400, so this
// is a guard for future callers, not a live bug.
func TestGraphPointsGuardsNonPositiveBucket(t *testing.T) {
	pw := NewProbeWorker(nil)
	pw.mu.Lock()
	pw.sensors["g"] = &ProbeState{id: "g"} // live state: recordProbe requires it
	pw.mu.Unlock()
	now := time.Now().Unix()
	for i := 0; i < 10; i++ {
		pw.recordProbe("g", probeEntry{ts: now - int64(10-i)*60, rtt: 2.0})
	}
	pw.statsMu.RLock()
	ser := pw.statsCache["g"]
	pw.statsMu.RUnlock()
	if ser == nil {
		t.Fatal("no series for 'g' after recordProbe")
	}

	// Degenerate bucket sizes: no points, no panic (the old shape panics
	// with integer divide by zero on the first addEntry).
	for _, b := range []int{0, -60} {
		pts := ser.graphPoints(b, 3600, now)
		if len(pts) != 0 {
			t.Fatalf("bucketSecs=%d: want no points, got %d", b, len(pts))
		}
	}

	// Positive control: the guard must not swallow valid buckets —
	// 10 entries, one per minute, 60s buckets = 10 points.
	pts := ser.graphPoints(60, 3600, now)
	if len(pts) != 10 {
		t.Fatalf("bucketSecs=60: want 10 points, got %d", len(pts))
	}
}
