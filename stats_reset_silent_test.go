package main

import "testing"

// A history reset wipes probes/events/alert_state — the DND replay marks
// must not outlive the sensor's history (removeSensorState drops the same
// set): a stale silentRecovered mark makes replaySilentSuppressed fire a
// bogus "recovered" card for a wiped sensor at DND exit.
// History: docs/DECISIONS.md -> stats-reset-clears-silent-marks

func TestResetStatsClearsSilentMarks(t *testing.T) {
	db := fcDB(t)
	pw := NewProbeWorker(db)

	seed := func(id string) {
		pw.alertMemMu.Lock()
		if pw.alertMem == nil {
			pw.alertMem = map[string]alertMemEntry{}
		}
		if pw.silentSuppressed == nil {
			pw.silentSuppressed = map[string]bool{}
		}
		if pw.silentRecovered == nil {
			pw.silentRecovered = map[string]bool{}
		}
		if pw.canaryUntoldMarks == nil {
			pw.canaryUntoldMarks = map[string]bool{}
		}
		pw.alertMem[id] = alertMemEntry{}
		pw.silentSuppressed[id] = true
		pw.silentRecovered[id] = true
		pw.canaryUntoldMarks[id] = true
		pw.alertMemMu.Unlock()
	}
	allClear := func(t *testing.T, id string) {
		t.Helper()
		pw.alertMemMu.Lock()
		defer pw.alertMemMu.Unlock()
		if _, ok := pw.alertMem[id]; ok {
			t.Errorf("alertMem[%q] survived the reset", id)
		}
		if pw.silentSuppressed[id] {
			t.Errorf("silentSuppressed[%q] survived the reset", id)
		}
		if pw.silentRecovered[id] {
			t.Errorf("silentRecovered[%q] survived the reset", id)
		}
		if pw.canaryUntoldMarks[id] {
			t.Errorf("canaryUntoldMarks[%q] survived the reset", id)
		}
	}

	t.Run("ResetStatsFor", func(t *testing.T) {
		seed("s1")
		seed("s2") // the per-ID reset must not touch other sensors
		pw.ResetStatsFor("s1")
		allClear(t, "s1")
		pw.alertMemMu.Lock()
		if !pw.silentRecovered["s2"] {
			t.Error("ResetStatsFor dropped a mark belonging to another sensor")
		}
		pw.alertMemMu.Unlock()
	})

	t.Run("ResetStatsAll", func(t *testing.T) {
		seed("s1")
		seed("s2")
		pw.ResetStatsAll()
		allClear(t, "s1")
		allClear(t, "s2")
	})
}
