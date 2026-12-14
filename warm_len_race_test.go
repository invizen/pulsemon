package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pulsemon/internal/store"
)

// TestWarmMergeLenReadUnderLock pins the v1.4.0 re-review C1: the
// warm-merge publish read the merged length AFTER releasing the
// per-series lock (old.mu.Unlock() before built += old.len()). A
// recordProbe that fetched the pointer before warm took statsMu parks
// on old.mu; the instant warm releases it, the append lands while the
// unlocked len() read is in flight — a data race on raw/rawStart (and
// the published count includes a probe that arrived after the merge).
//
// The interleave is deterministic: warmMergeUnlockedSeam fires after
// the unlock and holds warmStats until the parked recordProbe's append
// completes. The fixed shape reads len() UNDER the lock, before that
// unlock, so the published count cannot include the live append.
//
// Arithmetic (the discriminator): the DB contributes 1 probe
// (m3SeedSensor id, 1); the carry-over adds the live series' entry
// (ts=now >= warm lastTs=now-60s) → merged len 2; the racing
// recordProbe adds a third. Pre-fix logs "loaded 3 probes"; post-fix
// logs "loaded 2 probes".
func TestWarmMergeLenReadUnderLock(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "warm-len.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	const id = "warmlen"
	m3SeedSensor(t, db, id, 1)

	pw := &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries), sensors: make(map[string]*ProbeState)}
	pw.sensors[id] = &ProbeState{} // recordProbe's liveness guard
	now := time.Now().Unix()
	old := &probeSeries{}
	old.append(probeEntry{ts: now, rtt: 4.2, manual: true}) // live entry, no ms clock
	pw.statsCache[id] = old

	fetched := make(chan struct{})
	proceed := make(chan struct{})
	done := make(chan struct{})
	recordProbeFetchedSeam = func() {
		close(fetched)
		<-proceed
	}
	t.Cleanup(func() { recordProbeFetchedSeam = nil })

	// The racing recordProbe: fetches the pointer (old), releases
	// statsMu, then parks in the seam — the same window the m3 pin
	// exploits, held until AFTER the warm merge releases old.mu.
	go func() {
		pw.recordProbe(id, probeEntry{ts: now + 5, rtt: 1.0})
		close(done)
	}()
	<-fetched

	// Fires after warm releases old.mu: release the parked recordProbe
	// and wait for its append, so the resumed warmStats runs against the
	// post-append series — exactly the old shape's unlocked-read window.
	warmMergeUnlockedSeam = func() {
		close(proceed)
		<-done
	}
	t.Cleanup(func() { warmMergeUnlockedSeam = nil })

	buf := captureLog(t)
	pw.warmStats(context.Background())

	if s := buf.String(); !strings.Contains(s, "loaded 2 probes for 1 sensors") {
		t.Errorf("warm published count includes the live append: log = %q (want 'loaded 2 probes for 1 sensors' — the merged length must be read under the series lock)", s)
	}
}
