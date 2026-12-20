package main

import (
	"context"
	"testing"
	"time"
)

func requireWarmResetSeriesControl(t *testing.T, pw *ProbeWorker, id string) {
	t.Helper()
	pw.warmStats(context.Background())
	pw.statsMu.RLock()
	s := pw.statsCache[id]
	n := 0
	if s != nil {
		n = s.len()
	}
	pw.statsMu.RUnlock()
	if n == 0 {
		t.Fatalf("fixture: plain warm loaded no series for %s", id)
	}
}

// TestWarmStatsSingleClearPreservesOtherSensors pins the reset-generation
// split: clearing one sensor during warm-up must not invalidate every warm
// publish, and per-ID reset state must not survive the warm-up or grow during
// later runtime clears.
func TestWarmStatsSingleClearPreservesOtherSensors(t *testing.T) {
	db := fcDB(t)
	for _, id := range []string{"reset-a", "reset-b"} {
		fcSensor(t, db, id, id, "active")
		fcProbe(t, db, id, time.Now().UTC().Add(-time.Minute), 1.0)
	}
	requireWarmResetSeriesControl(t, NewProbeWorker(db), "reset-b")

	pw := NewProbeWorker(db)
	old := warmPrePublishSeam
	warmPrePublishSeam = func(p *ProbeWorker) {
		p.ResetStatsFor("reset-a")
	}
	t.Cleanup(func() { warmPrePublishSeam = old })

	pw.warmStats(context.Background())

	pw.statsMu.RLock()
	_, clearedPublished := pw.statsCache["reset-a"]
	other := pw.statsCache["reset-b"]
	perID := pw.statsResetPerID
	pw.statsMu.RUnlock()
	if clearedPublished {
		t.Fatal("cleared sensor was republished from the pre-clear history")
	}
	if other == nil || other.len() == 0 {
		t.Fatal("clearing one sensor blanked another sensor's warmed 24h series")
	}
	if perID != nil {
		t.Fatal("per-ID reset state survived warmStats")
	}

	// Runtime clears have no warm publish to invalidate, so they must not
	// allocate a process-lifetime tombstone map.
	pw.ResetStatsFor("reset-b")
	pw.statsMu.RLock()
	perID = pw.statsResetPerID
	pw.statsMu.RUnlock()
	if perID != nil {
		t.Fatal("runtime history clear allocated per-ID reset state")
	}
}

func TestWarmStatsFleetClearStillSkipsEverySensor(t *testing.T) {
	db := fcDB(t)
	for _, id := range []string{"reset-all-a", "reset-all-b"} {
		fcSensor(t, db, id, id, "active")
		fcProbe(t, db, id, time.Now().UTC().Add(-time.Minute), 1.0)
	}
	requireWarmResetSeriesControl(t, NewProbeWorker(db), "reset-all-b")

	pw := NewProbeWorker(db)
	old := warmPrePublishSeam
	warmPrePublishSeam = func(p *ProbeWorker) {
		p.ResetStatsAll()
	}
	t.Cleanup(func() { warmPrePublishSeam = old })

	pw.warmStats(context.Background())

	pw.statsMu.RLock()
	defer pw.statsMu.RUnlock()
	for _, id := range []string{"reset-all-a", "reset-all-b"} {
		if _, ok := pw.statsCache[id]; ok {
			t.Fatalf("fleet clear was followed by a stale publish for %s", id)
		}
	}
	if pw.statsResetPerID != nil {
		t.Fatal("fleet clear left per-ID reset state behind")
	}
}
