package main

// M3 pins: the warmStats publish merge. Three defects, three deterministic
// pins (each with a positive control so it cannot pass for the wrong
// reason):
//
//  1. lost write — the old publish SWAPPED pw.statsCache[sid] to a fresh
//     series; a recordProbe that had fetched the old pointer (statsMu
//     released, series lock not yet taken) appended to the ORPHAN and the
//     probe was silently lost. The fix merges into `old` in place.
//  2. same-second duplication — probeEntry.ts is second-granularity; the
//     old `e.ts >= lastTs()` carry re-appended a live probe whose DB row
//     the warm read already captured, skewing total24/lost24. The fix
//     carries ms-stamped entries on a strict tsMS comparison.
//  3. startup-delete leak — a DELETE landing between warmStats' sensor-list
//     query and its publish re-inserted the deleted sensor's series, which
//     the vanished pass (iterating pw.loops) never reclaims. The fix
//     re-checks existence at publish time under statsMu.

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"pulsemon/internal/store"
)

func m3SeedSensor(t *testing.T, db *store.Store, id string, rows int) {
	t.Helper()
	now := time.Now().UTC()
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 30, 1000, 25, 4, 3, 'active', 'up', ?)`,
		id, id, now.Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor %s: %v", id, err)
	}
	for i := 0; i < rows; i++ {
		ts := now.Add(-time.Duration((rows-i)*60) * time.Second)
		if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, 1.0, '127.0.0.1')`,
			id, ts.UnixMilli()); err != nil {
			t.Fatalf("insert probe %d for %s: %v", i, id, err)
		}
	}
}

// Defect 1: the racing recordProbe's append must land in the series READERS
// see (the published pointer), never an orphan. The seam holds recordProbe
// in its exact race window (pointer fetched, series lock not taken) while
// warmStats publishes on the main goroutine — deterministic, no sleeps.
func TestWarmStatsPublishKeepsPointerIdentity(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "m3-ptr.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	const id = "m3ptr"
	m3SeedSensor(t, db, id, 3)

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

	// The racing recordProbe: fetches the pointer (old), releases statsMu,
	// then parks in the seam — the exact window the swap publish exploited.
	go func() {
		pw.recordProbe(id, probeEntry{ts: now + 5, rtt: 1.0})
		close(done)
	}()
	<-fetched

	pw.warmStats(context.Background()) // publish while recordProbe is parked

	close(proceed) // recordProbe now appends to the pointer it fetched
	<-done

	if got := pw.statsCache[id]; got != old {
		t.Fatal("M3 defect 1: warmStats swapped the *probeSeries pointer — a recordProbe that fetched the old pointer appends to an ORPHAN and the probe is silently lost (publish must merge in place)")
	}
	var found bool
	for _, e := range old.snapshot() {
		if e.ts == now+5 {
			found = true
		}
	}
	if !found {
		t.Fatal("M3 defect 1: the probe appended during the publish window is missing from the published series (lost write)")
	}
	// Positive control: the warm DB rows survived the in-place merge too.
	if n := len(old.snapshot()); n != 5 {
		t.Errorf("M3 positive control: published series has %d entries, want 5 (3 DB rows + live entry + racing probe)", n)
	}
}

// Defect 2: a live entry whose tsMS equals the warmed snapshot's newest row
// is the SAME probe — it must not be appended a second time. A strictly
// newer live entry (positive control) still carries.
func TestWarmStatsNoSameSecondDuplication(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "m3-dup.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	const id = "m3dup"
	now := time.Now().UTC()
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 30, 1000, 25, 4, 3, 'active', 'up', ?)`,
		id, id, now.Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	// Newest DB row at T ms; the live cache holds that SAME probe (ms-identical,
	// e.g. its INSERT committed just before the warm chunk read) plus one
	// strictly newer probe at T+500ms.
	T := now.Add(-60 * time.Second).UnixMilli()
	for _, ms := range []int64{T - 120000, T - 60000, T} {
		if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, 1.0, '127.0.0.1')`, id, ms); err != nil {
			t.Fatalf("insert probe: %v", err)
		}
	}
	pw := &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries)}
	live := &probeSeries{}
	live.append(probeEntry{ts: T / 1000, tsMS: T, rtt: 2.0})
	live.append(probeEntry{ts: (T + 500) / 1000, tsMS: T + 500, rtt: 3.0})
	pw.statsCache[id] = live

	pw.warmStats(context.Background())

	series := pw.statsCache[id]
	if series == nil {
		t.Fatal("no warmed series")
	}
	snap := series.snapshot()
	var dupCount, newerCount int
	for _, e := range snap {
		if e.tsMS == T {
			dupCount++
		}
		if e.tsMS == T+500 {
			newerCount++
		}
	}
	if dupCount != 1 {
		t.Errorf("M3 defect 2: %d entries carry tsMS %d — the ms-identical live probe was re-appended (same-second duplication skews total24/lost24); want exactly 1 (the DB row)", dupCount, T)
	}
	if newerCount != 1 {
		t.Errorf("M3 positive control: strictly-newer live entry (tsMS %d) missing — count %d, want 1", T+500, newerCount)
	}
	if len(snap) != 4 {
		t.Errorf("M3: published series has %d entries, want 4 (3 DB rows + 1 strictly-newer live)", len(snap))
	}
}

// Defect 3: a DELETE that claims state='deleting' and runs Remove() between
// warmStats' sensor-list query and its publish must NOT be re-published —
// the vanished pass iterates pw.loops and never reclaims a ghost series.
func TestWarmStatsSkipsSensorDeletedInWarmWindow(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "m3-del.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	m3SeedSensor(t, db, "m3del", 60)
	m3SeedSensor(t, db, "m3keep", 3)

	pw := &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries)}
	// The DELETE handler's in-memory shape: claim, then Remove. Lands in
	// the list→publish window via the seam (after the list query, before
	// the warm read).
	warmListedSeam = func(pw *ProbeWorker) {
		if _, err := pw.db.Exec(`UPDATE sensors SET state = 'deleting' WHERE id = 'm3del'`); err != nil {
			t.Errorf("claim m3del: %v", err)
		}
		pw.Remove("m3del")
	}
	t.Cleanup(func() { warmListedSeam = nil })

	pw.warmStats(context.Background())

	pw.statsMu.RLock()
	_, ghost := pw.statsCache["m3del"]
	keep := pw.statsCache["m3keep"]
	pw.statsMu.RUnlock()
	if ghost {
		t.Fatal("M3 defect 3: warmStats re-published the series of a sensor deleted during the warm window — the vanished pass never reclaims it (~60-85 KB leaked per startup-race delete)")
	}
	if keep == nil {
		t.Fatal("M3 positive control: the surviving sensor was not published")
	} else if len(keep.snapshot()) != 3 {
		t.Errorf("M3 positive control: m3keep has %d entries, want 3", len(keep.snapshot()))
	}
}

// The seam variables are process-global: this runs last (file order) and
// asserts each pin's t.Cleanup restored them — a leaked seam would distort
// every later recordProbe/warmStats call in the suite.
func TestM3SeamsAreRestored(t *testing.T) {
	if recordProbeFetchedSeam != nil || warmListedSeam != nil {
		t.Error("M3: a seam leaked from another test")
	}
}
