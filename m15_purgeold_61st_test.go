package main

import (
	"context"
	"testing"
	"time"
)

// m15: hasProbesOlderThan skips sensors whose probes all fit the retained
// tail (COUNT guard) and probes MIN only above the tail — a paused/slow
// sensor keeps its tail forever and must NOT trigger the hourly write-lock
// DELETE. (The review's OFFSET-60 mechanism checked the NEWEST purgeable
// row and would skip real work — TestPurgeOldNoEarlyDeletion pins that.)
// History: docs/DECISIONS.md -> m-batch-20261214-m15-purgeold-tailguard.
func TestM15PurgeOld61st(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "s", "s", "active")
	sk := sensorSK(t, db, "s")
	cutoff := time.Now().Add(-24 * time.Hour).UnixMilli()

	purgeable := func() bool {
		b, err := hasProbesOlderThan(context.Background(), db, sk, cutoff)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	// 60 old probes: the tail (seriesTailProbes) covers them all.
	for i := 0; i < 60; i++ {
		fcProbe(t, db, "s", time.Now().UTC().Add(-48*time.Hour-time.Duration(i)*time.Minute), 1.0)
	}
	if purgeable() {
		t.Fatal("60 old probes reported purgeable — MIN-based probe (0-row DELETE trap)")
	}

	// The 61st old probe is the first purgeable row.
	fcProbe(t, db, "s", time.Now().UTC().Add(-49*time.Hour), 1.0)
	if !purgeable() {
		t.Fatal("61 old probes not reported purgeable")
	}
}
