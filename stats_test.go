package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"pulsemon/internal/store"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFix_M10a_DeriveStatusReadsMemoryWhenWarm(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "a", "a", "active")
	pw := NewProbeWorker(db)
	// Live state: recordProbe refuses to create a series for an id that is
	// not in pw.sensors (the deleted-sensor guard); a warm cache implies a
	// live sensor.
	pw.mu.Lock()
	pw.sensors["a"] = &ProbeState{id: "a"}
	pw.mu.Unlock()
	// DB says healthy history; memory (the authority once warm) says 8 straight losses.
	now := time.Now()
	for i := 0; i < 8; i++ {
		fcProbe(t, db, "a", now.Add(time.Duration(i-20)*time.Second), 5.0)
	}
	for i := 0; i < 8; i++ {
		pw.recordProbe("a", probeEntry{ts: now.Unix() + int64(i), rtt: float32(math.NaN())})
	}
	c := sensorConfig{id: "a", downAfter: 2, lossWarn: 25}
	if got := pw.deriveStatus(context.Background(), c, "up"); got != "error" {
		t.Fatalf("derived %q; warm cache (8 losses) should win over the DB", got)
	}
}

func TestFix_M10a_DeriveStatusFallsBackToDBWhenCacheCold(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "a", "a", "active")
	pw := NewProbeWorker(db)
	pw.mu.Lock()
	pw.sensors["a"] = &ProbeState{id: "a"} // live state: recordProbe requires it
	pw.mu.Unlock()
	now := time.Now()
	for i := 0; i < 4; i++ {
		fcProbe(t, db, "a", now.Add(time.Duration(i-10)*time.Second), nil)
	}
	pw.recordProbe("a", probeEntry{ts: now.Unix(), rtt: float32(math.NaN())}) // 1 cached entry < limit => DB path
	c := sensorConfig{id: "a", sk: sensorSK(t, db, "a"), downAfter: 2, lossWarn: 25}
	if got := pw.deriveStatus(context.Background(), c, "up"); got != "error" {
		t.Fatalf("derived %q via cold cache fallback, want error", got)
	}
}

func TestFix_M10a_DoProbeStopsReadingStatusPerTick(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "a", "a", "active")
	pw := NewProbeWorker(db)
	pw.sensors["a"] = &ProbeState{id: "a"}
	old := pw.probe
	defer func() { pw.probe = old }()
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		return probeOutcome{rttMs: 1}
	}
	c := sensorConfig{id: "a", sk: sensorSK(t, db, "a"), name: "a", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 2}
	pw.doProbe(context.Background(), c) // first tick reads status from DB once
	if pw.sensors["a"].lastStatus != "up" {
		t.Fatalf("lastStatus = %q after first probe", pw.sensors["a"].lastStatus)
	}
	// Corrupt the DB status behind its back: with memory authoritative, the next tick must NOT notice
	// (proves no per-tick SELECT status) and must not emit a transition.
	db.Exec(`UPDATE sensors SET status='error' WHERE id='a'`)
	pw.doProbe(context.Background(), c)
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM events WHERE sensor_id='a'`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d events; a steady 'up' sensor must not transition", n)
	}
}

func TestFix_M10a_StatusStaysConsistentWhenUpdateFails(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "a", "a", "active")
	pw := NewProbeWorker(db)
	pw.sensors["a"] = &ProbeState{id: "a"}
	old := pw.probe
	defer func() { pw.probe = old }()
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		return probeOutcome{lost: true}
	}
	// make the UPDATE fail: trigger raises on status change
	if _, err := db.Exec(`CREATE TRIGGER nostatus BEFORE UPDATE OF status ON sensors BEGIN SELECT RAISE(ABORT,'nope'); END`); err != nil {
		t.Fatal(err)
	}
	c := sensorConfig{id: "a", sk: sensorSK(t, db, "a"), name: "a", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 2}
	for i := 0; i < 3; i++ {
		pw.doProbe(context.Background(), c)
	}
	if got := pw.sensors["a"].lastStatus; got == "error" {
		t.Fatal("memory says error but the DB UPDATE failed; lastStatus must only advance after persistence so the transition is retried")
	}
	db.Exec(`DROP TRIGGER nostatus`)
	pw.doProbe(context.Background(), c)
	var st string
	db.QueryRow(`SELECT status FROM sensors WHERE id='a'`).Scan(&st)
	if st != "error" {
		t.Fatalf("after the DB recovered the transition was not retried: status=%q", st)
	}
	// Drain the alert goroutines BEFORE the DB closes (t.Cleanup): the
	// up->warning->error transitions above launched alert deliveries, and an
	// in-flight delivery holds a pool connection open past db.Close(), which
	// leaves the SQLite -wal/-shm files behind and fails the TempDir cleanup
	// (this test aborts-then-drains: it wants in-flight deliveries stopped,
	// not landed — main's order is the reverse, see shutdownAlerts).
	pw.DrainAlerts(5 * time.Second)
}

func TestFix_M10a_StatsForDoesNotCopyAndMatches(t *testing.T) {
	pw := NewProbeWorker(nil)
	pw.mu.Lock()
	pw.sensors["a"] = &ProbeState{id: "a"} // live state: recordProbe requires it
	pw.mu.Unlock()
	now := time.Now().Unix()
	for i := 0; i < 500; i++ {
		pw.recordProbe("a", probeEntry{ts: now - int64(500-i), rtt: float32(i%7 + 1)})
	}
	pw.statsMu.RLock()
	sa := pw.statsCache["a"]
	want := computeSensorStats(sa.snapshot(), now, sa.total24, sa.lost24)
	pw.statsMu.RUnlock()
	got := pw.statsFor("a", now)
	if got.Total != want.Total || got.Uptime24h != want.Uptime24h || *got.RTTAvg != *want.RTTAvg {
		t.Fatalf("statsFor diverged from snapshot-based stats: %+v vs %+v", got, want)
	}
	allocs := testing.AllocsPerRun(20, func() { _ = pw.statsFor("a", now) })
	t24, l24 := sa.total24, sa.lost24
	base := testing.AllocsPerRun(20, func() { _ = computeSensorStats(sa.snapshot(), now, t24, l24) })
	if allocs >= base {
		t.Errorf("statsFor allocs %.0f not lower than snapshot path %.0f", allocs, base)
	}
}

func TestFix_M10a_DSNEnablesSynchronousNormal(t *testing.T) {
	db := fcDB(t)
	var v int
	if err := db.QueryRow(`PRAGMA synchronous`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	if v != 1 { // 1 = NORMAL
		t.Fatalf("synchronous = %d, want 1 (NORMAL) with WAL", v)
	}
	var jm string
	db.QueryRow(`PRAGMA journal_mode`).Scan(&jm)
	if jm != "wal" {
		t.Fatalf("journal_mode = %q", jm)
	}
}

// ---- consolidated from graph_points_guard_test.go ----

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

// ---- consolidated from graph_test.go ----

// TestGraphTimeWindowRegression locks the epoch-based window fix for the
// inspector's 1h/24h graphs. Before the fix the filter was
// `ts >= datetime('now', ?)` — a STRING comparison of the stored RFC3339
// timestamp ('2026-10-04T20:47:28.5Z') against datetime's space-separated
// output ('2026-10-04 18:47:28'). For probes on the same calendar day the
// comparison reaches position 10 where 'T' (0x54) > ' ' (0x20), so EVERY
// same-day probe sorts after the cutoff — the "1h" graph silently returned
// the entire same-day history, ignoring the hour entirely.
//
// The test inserts probes at known offsets and asserts the API totals equal
// the count computed with real epoch arithmetic in Go (deterministic, no
// magic constants). A correct implementation always matches; the broken
// string filter over-counts the 1h window whenever the out-of-window probe
// shares the same calendar day as now (most of the day).
func TestGraphTimeWindowRegression(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "graph.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	id := "graph-sensor"
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 15, 1000, 25, 4, 3, 'active', 'up', ?)`,
		id, id, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}

	// Two probes at distinct ages, both comfortably within 24h.
	offsets := []time.Duration{
		20 * time.Minute,  // inside the 1h window
		100 * time.Minute, // outside the 1h window, inside 24h
	}
	now := time.Now().UTC()
	within1h, within24h := 0, 0
	for i, off := range offsets {
		ts := now.Add(-off)
		if now.Sub(ts) <= time.Hour {
			within1h++
		}
		if now.Sub(ts) <= 24*time.Hour {
			within24h++
		}
		if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?, '127.0.0.1')",
			id, ts.UnixMilli(), float64(10+i)); err != nil {
			t.Fatalf("insert probe: %v", err)
		}
	}
	if within1h != 1 || within24h != 2 {
		t.Fatalf("test setup: expected within1h=1 within24h=2, got %d/%d", within1h, within24h)
	}

	// Warm the stats cache: the graph is served from the in-memory series,
	// so the probe history must be loaded before the request.
	pw := NewProbeWorker(db)
	pw.warmStats(context.Background())
	srv := NewServer(db, pw)
	mux := srv.Mux()

	graphTotal := func(rng string) (int, float64) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/sensors/"+id+"/graph?range="+rng, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("graph %s: status %d, body %s", rng, w.Code, w.Body.String())
		}
		var g map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &g); err != nil {
			t.Fatalf("graph %s parse: %v", rng, err)
		}
		total, _ := toInt(g["total"])
		uptime, _ := g["uptime_pct"].(float64)
		return total, uptime
	}

	total1h, up1h := graphTotal("1h")
	if total1h != within1h {
		t.Errorf("graph 1h total = %d, want %d (broken string-comparison filter over-counts same-day rows)", total1h, within1h)
	}
	if up1h != 100 {
		t.Errorf("graph 1h uptime = %v, want 100 (no losses)", up1h)
	}

	total24, _ := graphTotal("24h")
	if total24 != within24h {
		t.Errorf("graph 24h total = %d, want %d (both probes are within 24h — guards against over-filtering)", total24, within24h)
	}
}

// TestGraphExcludesManualRows locks the graph contract: "Pulse Now"
// rows (manual = 1) are diagnostic clicks, not
// scheduled samples — they must not appear in the graph's bucket totals,
// loss counts, or uptime, so a lost pulse on a healthy sensor draws no loss
// bucket. The card's in-memory aggregates (computeSensorStats) skip manual
// rows; the graph is the DB-side twin and must agree.
func TestGraphExcludesManualRows(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "graph-manual.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	id := "graph-manual"
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 15, 1000, 25, 4, 3, 'active', 'up', ?)`,
		id, id, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}

	now := time.Now().UTC()
	// Two SCHEDULED probes inside the 1h window: one good, one lost.
	for _, row := range []struct {
		age time.Duration
		rtt any
	}{
		{10 * time.Minute, 10.0},
		{20 * time.Minute, nil}, // scheduled loss
	} {
		if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip, manual) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?, '127.0.0.1', 0)",
			id, now.Add(-row.age).UnixMilli(), row.rtt); err != nil {
			t.Fatalf("insert scheduled probe: %v", err)
		}
	}
	// One LOST manual pulse 5 minutes ago — inside the 1h window, and the
	// the scenario: a diagnostic click on an otherwise healthy sensor.
	if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip, manual) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?, '127.0.0.1', 1)",
		id, now.Add(-5*time.Minute).UnixMilli(), nil); err != nil {
		t.Fatalf("insert manual pulse: %v", err)
	}

	// Warm the stats cache: the graph is served from the
	// in-memory series, so the probe history must be loaded first.
	pw := NewProbeWorker(db)
	pw.warmStats(context.Background())
	srv := NewServer(db, pw)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/sensors/"+id+"/graph?range=1h", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("graph 1h: status %d, body %s", w.Code, w.Body.String())
	}
	var g map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &g); err != nil {
		t.Fatalf("graph 1h parse: %v", err)
	}
	total, _ := toInt(g["total"])
	if total != 2 {
		t.Errorf("graph total = %d, want 2 (manual pulse must be excluded; without the filter it is 3)", total)
	}
	lostTotal, _ := toInt(g["lost_total"])
	if lostTotal != 1 {
		t.Errorf("graph lost_total = %d, want 1 (the scheduled loss; the manual loss is excluded)", lostTotal)
	}
	uptime, _ := g["uptime_pct"].(float64)
	if uptime != 50 {
		t.Errorf("graph uptime = %v, want 50 (1 of 2 scheduled probes lost)", uptime)
	}
}

func toInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	}
	return 0, false
}

// TestWorkerGraphMethodParity: ProbeWorker.Graph returns exactly what
// graphPoints computes under the same anchor, nil for an unknown sensor,
// and is the only lock-taking door into the series for handlers.
func TestWorkerGraphMethodParity(t *testing.T) {
	pw := NewProbeWorker(nil)
	pw.mu.Lock()
	pw.sensors["g"] = &ProbeState{id: "g"} // live state: recordProbe requires it
	pw.mu.Unlock()
	now := time.Now().Unix()
	for i := 0; i < 10; i++ {
		pw.recordProbe("g", probeEntry{ts: now - int64(10-i)*60, rtt: 2.0})
	}
	for _, tc := range []struct{ bucket, rng int }{{60, 3600}, {900, 86400}} {
		pw.statsMu.RLock()
		ser := pw.statsCache["g"]
		want := ser.graphPoints(tc.bucket, tc.rng, now)
		pw.statsMu.RUnlock()
		got := pw.Graph("g", tc.bucket, tc.rng)
		if len(got) != len(want) {
			t.Fatalf("bucket=%d: Graph returned %d points, graphPoints %d", tc.bucket, len(got), len(want))
		}
		for i := range want {
			fv := func(p *float64) float64 {
				if p == nil {
					return -1
				}
				return *p
			}
			if got[i].T != want[i].T || got[i].Total != want[i].Total ||
				got[i].Lost != want[i].Lost || got[i].LossPct != want[i].LossPct ||
				fv(got[i].Avg) != fv(want[i].Avg) || fv(got[i].Max) != fv(want[i].Max) {
				t.Fatalf("bucket=%d point %d: Graph %+v != graphPoints %+v", tc.bucket, i, got[i], want[i])
			}
		}
	}
	if pw.Graph("missing", 60, 3600) != nil {
		t.Fatal("Graph(unknown sensor) must be nil (handler maps nil -> empty graph)")
	}
}

// ---- consolidated from graph_totals_test.go ----

func TestFix_g6_GraphTotalsMatchBuckets(t *testing.T) {
	// Setup DB
	d := newTestDB(t)
	pw := NewProbeWorker(d)
	// Go through the real mux so the {id} path value is populated.
	mux := NewServer(d, pw).Mux()

	sensorID := "test-sensor"
	_, err := d.Exec("INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		sensorID, "Test Sensor", "127.0.0.1", "icmp", 60, 1000, 10, 30, 2.0, "active", "up", time.Now())
	if err != nil {
		t.Fatalf("exec: %v", err)
	}

	// Insert probes
	now := time.Now()
	// 10 probes, 2 lost
	for i := 0; i < 10; i++ {
		rtt := 50.0
		isLost := false
		if i%5 == 0 { // i = 0 and 5 -> exactly 2 lost
			rtt = 0
			isLost = true
		}
		// ts_ms is INTEGER epoch-ms (migration 14): the legacy seeding
		// concern (FormatTS vs RFC3339Nano lexicographic order) no
		// longer applies to integer comparison.
		ts := now.Add(time.Duration(-i) * time.Minute).UnixMilli()
		var rttVal any
		if isLost {
			rttVal = nil
		} else {
			rttVal = rtt
		}
		_, err := d.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?)", sensorID, ts, rttVal)
		if err != nil {
			t.Fatalf("exec: %v", err)
		}
	}

	// Warm the stats cache: the graph is served from the
	// in-memory series, so the probe history must be loaded before the request.
	pw.warmStats(context.Background())

	// Test 1h range
	req := httptest.NewRequest(http.MethodGet, "/api/sensors/"+sensorID+"/graph?range=1h", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("got status %d, want %d", w.Code, http.StatusOK)
	}

	var resp struct {
		Total     int          `json:"total"`
		LostTotal int          `json:"lost_total"`
		Points    []GraphPoint `json:"points"`
	}
	err = json.Unmarshal(w.Body.Bytes(), &resp)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if resp.Total != 10 {
		t.Errorf("Total: got %d, want 10", resp.Total)
	}
	if resp.LostTotal != 2 {
		t.Errorf("LostTotal: got %d, want 2", resp.LostTotal)
	}

	// Sum totals from points
	sumTotal := 0
	sumLost := 0
	for _, p := range resp.Points {
		sumTotal += p.Total
		sumLost += p.Lost
	}
	if sumTotal != 10 {
		t.Errorf("Sum of bucket totals must match grand total: got %d, want 10", sumTotal)
	}
	if sumLost != 2 {
		t.Errorf("Sum of bucket lost must match grand lost_total: got %d, want 2", sumLost)
	}
}

// ---- consolidated from m14_optfslice_wire_test.go ----

// M14 wire pins for optFSlice (Recent/Hour JSON encoding).
//
// Three contracts, each with its own failure mode:
//  1. BYTE IDENTITY: optFSlice must render exactly what encoding/json's own
//     []*float64 path rendered pre-optF — numbers via the stdlib floatEncoder
//     branch ('f' unless abs != 0 && (abs < 1e-6 || abs >= 1e21) → 'e'),
//     NaN/Inf → null, -2 sentinel → -2. Compared against the stdlib output
//     for the same values, so a formatting drift on EITHER side goes red.
//  2. STRUCT SHAPE: the whole SensorStats wire carries "recent":[...] and
//     "hour":[...] with exact expected bytes (nil → null, empty → []).
//  3. ALLOC BUDGET: per-element marshalling produces the SAME bytes — only
//     the alloc count differs (~91/op pre-patch). If optFSlice.MarshalJSON
//     is ever dropped or the fields reverted to []optF, pins 1-2 still pass;
//     this pin catches the perf regression itself.
//
// History: docs/DECISIONS.md → m14-optfslice-wire

// allocBudgetM14 caps allocations for one full SensorStats marshal
// (30 Recent + 60 Hour). Measured post-patch on the gate box; the pre-patch
// per-element shape measured 91 allocs/op — the cap sits far below that so a
// revert to reflection-per-element marshalling fails loudly.
const allocBudgetM14 = 40

func m14FullStats() SensorStats {
	st := SensorStats{
		RTTLast: m14Ptr(12.5),
		Recent:  make(optFSlice, 0, 30),
		Hour:    make(optFSlice, 60),
	}
	for i := 0; i < 30; i++ {
		v := optF(0.5 + float64(i)*1.25)
		if i == 7 {
			v = optF(math.NaN())
		}
		st.Recent = append(st.Recent, v)
	}
	for i := 0; i < 60; i++ {
		if i%13 == 0 {
			st.Hour[i] = -2
		} else {
			st.Hour[i] = optF(float64(i) * 2.5)
		}
	}
	return st
}

func m14Ptr(f float64) *float64 { return &f }

func TestM14OptFSliceWireBytes(t *testing.T) {
	// Both format branches + the sentinel + both null shapes.
	vals := []float64{12.34, math.NaN(), -2, 100, 1e-7, 1e21, 0, -5e-7, 123456.789, math.Inf(1), math.Inf(-1)}
	slice := make(optFSlice, len(vals))
	ref := make([]*float64, len(vals))
	for i, v := range vals {
		slice[i] = optF(v)
		if math.IsNaN(v) || math.IsInf(v, 0) {
			ref[i] = nil // pre-optF wire: a lost probe was a nil pointer → null
		} else {
			ref[i] = &vals[i]
		}
	}
	got, err := json.Marshal(slice)
	if err != nil {
		t.Fatalf("marshal optFSlice: %v", err)
	}
	want, err := json.Marshal(ref)
	if err != nil {
		t.Fatalf("marshal []*float64 reference: %v", err)
	}
	if string(got) != string(want) {
		t.Errorf("optFSlice wire drifted from the []*float64 reference:\n got: %s\nwant: %s", got, want)
	}
	// Positive controls: the comparison above could pass for the wrong
	// reason if BOTH sides rendered the same wrong thing — assert the
	// stdlib floatEncoder branch actually produced 'e'-format output and
	// the null/sentinel shapes are present.
	for _, sub := range []string{"1e-7", "1e+21", "null", "-2", "12.34", "123456.789"} {
		if !strings.Contains(string(got), sub) {
			t.Errorf("optFSlice wire missing %q — format-selection or sentinel branch broke: %s", sub, got)
		}
	}
	// Negative control: strconv pads negative exponents to two digits
	// ("1e-07"); the stdlib floatEncoder trims to "1e-7". Padded output
	// means the exponent-cleanup copy was dropped.
	if strings.Contains(string(got), "1e-07") {
		t.Errorf("optFSlice wire has a padded exponent (1e-07) — the stdlib exponent cleanup is missing: %s", got)
	}
}

func TestM14SensorStatsRecentHourWireBytes(t *testing.T) {
	st := SensorStats{
		Recent: optFSlice{optF(12.34), optF(math.NaN()), -2},
		Hour:   optFSlice{},
	}
	out, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal SensorStats: %v", err)
	}
	s := string(out)
	for _, want := range []string{`"recent":[12.34,null,-2]`, `"hour":[]`} {
		if !strings.Contains(s, want) {
			t.Errorf("SensorStats wire missing %s — got: %s", want, s)
		}
	}
	// nil field → null (what encoding/json did for a nil []optF pre-patch).
	var nilSt SensorStats
	out2, err := json.Marshal(nilSt)
	if err != nil {
		t.Fatalf("marshal zero SensorStats: %v", err)
	}
	if !strings.Contains(string(out2), `"recent":null`) || !strings.Contains(string(out2), `"hour":null`) {
		t.Errorf("nil Recent/Hour must render null — got: %s", out2)
	}
}

func TestM14SensorStatsMarshalAllocBudget(t *testing.T) {
	st := m14FullStats()
	allocs := testing.AllocsPerRun(100, func() {
		out, err := json.Marshal(&st)
		if err != nil || len(out) == 0 {
			t.Fatalf("marshal: %v (len %d)", err, len(out))
		}
	})
	if allocs > allocBudgetM14 {
		t.Errorf("SensorStats marshal took %.0f allocs/op (budget %d) — the per-element "+
			"reflection marshalling (~91/op pre-patch) is back; optFSlice.MarshalJSON must "+
			"encode Recent+Hour in one buffer", allocs, allocBudgetM14)
	}
}

// ---- consolidated from m3_warm_publish_test.go ----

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

// ---- consolidated from m6_warm_retry_test.go ----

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

// ---- consolidated from m7_nonfinite_rtt_test.go ----

// m7 pins: a non-finite REAL in probes (±Inf, or a value above MaxFloat32
// whose float32 cast overflows to +Inf) must read as lost everywhere the
// series/JSON pipeline touches it. Probe-verified on the gate box
// (modernc 1.29.1): the driver stores ±Inf as `real` and NaN as NULL, SQL
// 1e400 stores as ±Inf, float32(1e300) overflows to +Inf, and
// json.Marshal(*float64 +Inf) fails with "unsupported value: +Inf" — so one
// corrupt row used to break the whole fleet response.
// History: docs/DECISIONS.md → m7-nonfinite-real-rtt

func TestIsLostCatchesNonFinite(t *testing.T) {
	for _, v := range []float32{float32(math.NaN()), float32(math.Inf(1)), float32(math.Inf(-1))} {
		if !isLost(v) {
			t.Errorf("isLost(%v) = false, want true (non-finite RTT must read as lost)", v)
		}
	}
	// Positive control: finite in-range values are NOT lost.
	for _, v := range []float32{0, 12.34, math.MaxFloat32} {
		if isLost(v) {
			t.Errorf("isLost(%v) = true, want false", v)
		}
	}
}

func TestRttFinite(t *testing.T) {
	for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), math.MaxFloat64, 1e300, 3.5e38} {
		if rttFinite(v) {
			t.Errorf("rttFinite(%v) = true, want false (non-finite or above MaxFloat32)", v)
		}
	}
	// Positive control: zero, a typical RTT, and the exact MaxFloat32 bound.
	for _, v := range []float64{0, 12.5, math.MaxFloat32} {
		if !rttFinite(v) {
			t.Errorf("rttFinite(%v) = false, want true", v)
		}
	}
}

func TestWarmStatsSanitizesCorruptRTT(t *testing.T) {
	db := newTestDB(t)
	now := time.Now().Unix()
	seed := func(id string, rows int, corrupt map[int]float64) {
		if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES (?, ?, '127.0.0.1', 30, 1000, 10, 3, 5, 'active', 'up', ?)`, id, id, time.Unix(now-7200, 0).UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < rows; i++ {
			rtt := 5.0
			if c, ok := corrupt[i]; ok {
				rtt = c
			}
			if i == rows-1 {
				rtt = 12.5 // newest row: the finite control
			}
			tsMS := (now - int64(rows-i)*60) * 1000
			if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip)
				VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?, '127.0.0.1')`, id, tsMS, rtt); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Fast sensor: exactly seriesTailProbes rows, so the Phase-1 series is
	// kept as-is; slow sensor: fewer rows, so the Phase-2 backfill re-casts.
	seed("m7fast", 60, map[int]float64{0: math.Inf(1), 30: math.Inf(-1), 58: 1e300})
	seed("m7slow", 4, map[int]float64{0: math.Inf(1), 1: 1e300})

	pw := &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries), sensors: make(map[string]*ProbeState)}
	pw.warmStats(context.Background())

	check := func(id string, wantNaN int) {
		t.Helper()
		ps := pw.statsCache[id]
		if ps == nil {
			t.Fatalf("%s: no series after warm", id)
		}
		snap := ps.snapshot()
		nan := 0
		for _, e := range snap {
			f := float64(e.rtt)
			switch {
			case math.IsNaN(f):
				nan++
			case math.IsInf(f, 0):
				t.Fatalf("%s: series carries ±Inf — a corrupt REAL was not sanitized", id)
			}
		}
		if nan != wantNaN {
			t.Fatalf("%s: NaN count %d, want %d (corrupt REALs must stay the lost sentinel)", id, nan, wantNaN)
		}
		// The user-visible contract: this sensor's stats must JSON-encode.
		st := computeSensorStats(snap, now, len(snap), nan)
		if _, err := json.Marshal(st); err != nil {
			t.Fatalf("%s: marshaling stats failed: %v", id, err)
		}
		if st.RTTLast == nil || *st.RTTLast != 12.5 {
			t.Errorf("%s: RTTLast = %v, want 12.5 (newest finite control)", id, st.RTTLast)
		}
	}
	check("m7fast", 3)
	check("m7slow", 2)
}

func TestSensorHistoryNonFiniteReadsAsLost(t *testing.T) {
	db := newTestDB(t)
	now := time.Now().Unix()
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('m7hist', 'm7hist', '127.0.0.1', 30, 1000, 10, 3, 5, 'active', 'up', ?)`, time.Unix(now-7200, 0).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct {
		tsMS int64
		rtt  float64
	}{
		{(now - 180) * 1000, math.Inf(1)},
		{(now - 120) * 1000, 1e300},
		{(now - 60) * 1000, 12.5},
	} {
		if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip)
			VALUES ((SELECT sk FROM sensors WHERE id = 'm7hist'), ?, ?, '127.0.0.1')`, r.tsMS, r.rtt); err != nil {
			t.Fatal(err)
		}
	}
	srv := NewServer(db, NewProbeWorker(db))
	req := httptest.NewRequest(http.MethodGet, "/api/sensors/m7hist/history?n=10", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("history: %d, want 200", w.Code)
	}
	var out struct {
		Count  int `json:"count"`
		Probes []struct {
			TS   string   `json:"ts"`
			RTT  *float64 `json:"rtt_ms"`
			Lost bool     `json:"lost"`
		} `json:"probes"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v (body: %.200s)", err, w.Body.String())
	}
	if out.Count != 3 || len(out.Probes) != 3 {
		t.Fatalf("count/probes = %d/%d, want 3/3", out.Count, len(out.Probes))
	}
	// Newest first: the finite control survives; ±Inf/overflow read as lost.
	if out.Probes[0].RTT == nil || *out.Probes[0].RTT != 12.5 {
		t.Errorf("newest probe rtt_ms = %v, want 12.5", out.Probes[0].RTT)
	}
	for i := 1; i < 3; i++ {
		if out.Probes[i].RTT != nil || !out.Probes[i].Lost {
			t.Errorf("probe %d: rtt_ms=%v lost=%v, want nil/true (corrupt REAL reads as lost)", i, out.Probes[i].RTT, out.Probes[i].Lost)
		}
	}
}

// ---- consolidated from m8_warm_truncated_test.go ----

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

// ---- consolidated from pulse_status_test.go ----

// TestPulseNowNeverAffectsStatus pins the pulse/status isolation:
// a "Pulse Now" row is RECORDED (sparkline honesty) but tagged manual=1
// and excluded from status derivation, so a manual pulse can never count
// toward loss % or the consecutive-loss/down_after test. Before the tag,
// the manual row was indistinguishable from a scheduled loss, so ONE lost
// manual pulse + one lost scheduled probe tripped a down_after=2 sensor
// to "error" (an alert) — while the docs promised the opposite.
func TestPulseNowNeverAffectsStatus(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "pulse-status.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	const id = "p1"
	// down_after=2 is the scenario: two consecutive losses
	// (as the status logic sees them) mean "error" + alert.
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 'icmp', 60, 2000, 25, 2, 3, 'active', 'up', ?)`,
		id, id, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}

	// Stub the transport: every pulse is LOST.
	pw := NewProbeWorker(db)
	origTarget := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		return probeOutcome{lost: true, ip: "127.0.0.1"}
	}
	defer func() { pw.probe = origTarget }()

	// (1) The reported sequence: a lost manual pulse, then one lost
	// SCHEDULED probe.
	o, err := pw.PingNow(context.Background(), id)
	if err != nil || !o.lost {
		t.Fatalf("PingNow = (lost=%v, err=%v), want a lost pulse", o.lost, err)
	}
	var manual int
	if err := db.QueryRow(`SELECT manual FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?)`, id).Scan(&manual); err != nil || manual != 1 {
		t.Fatalf("pulse row manual = %d (err=%v), want 1 — the row must be tagged so derivation can exclude it", manual, err)
	}
	base := time.Now().UTC().Add(2 * time.Second)
	if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms, manual) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, NULL, 0)`,
		id, base.UnixMilli()); err != nil {
		t.Fatalf("insert scheduled loss: %v", err)
	}

	cfg := sensorConfig{id: id, sk: sensorSK(t, db, id), name: id, target: "127.0.0.1", probeType: "icmp",
		intervalS: 60, timeoutMS: 2000, lossWarn: 25, downAfter: 2}

	// (2) The manual loss must NOT join the consecutive-loss test: one
	// scheduled loss is below down_after=2, so no "error". (100% loss in a
	// 1-probe window reads "warning" via loss_warn — dashboard-only, never
	// an alert. The assertion is "not error", which is the alert trigger.)
	if st := pw.deriveStatus(context.Background(), cfg, "up"); st == "error" {
		t.Fatalf("deriveStatus = %q after 1 lost manual pulse + 1 lost scheduled probe — the manual pulse must not count toward down_after (would fire an alert)", st)
	}

	// (3) Control: two SCHEDULED losses still trip it — the consecutive-
	// loss logic itself is intact.
	if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms, manual) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, NULL, 0)`,
		id, base.Add(time.Second).UnixMilli()); err != nil {
		t.Fatalf("insert second scheduled loss: %v", err)
	}
	if st := pw.deriveStatus(context.Background(), cfg, "up"); st != "error" {
		t.Fatalf("deriveStatus = %q after 2 consecutive scheduled losses, want error (consecutive-loss logic regression)", st)
	}

	// (4) History honesty: the manual row is STILL in the table (sparkline
	// / graph / inspector read it unfiltered) — 3 rows total.
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?)`, id).Scan(&n); err != nil || n != 3 {
		t.Fatalf("probe history rows = %d (err=%v), want 3 — manual rows stay in history", n, err)
	}

	// (5) recentFromDB returns only scheduled rows.
	var sk int64
	if err := db.QueryRow(`SELECT sk FROM sensors WHERE id = ?`, id).Scan(&sk); err != nil {
		t.Fatalf("read sk: %v", err)
	}
	recent, err := pw.recentFromDB(context.Background(), sk, 8)
	if err != nil {
		t.Fatalf("recentFromDB: %v", err)
	}
	if len(recent) != 2 {
		t.Fatalf("recentFromDB = %d rows, want 2 (manual row must be filtered)", len(recent))
	}

	// (6) recentFromCache skips manual entries and NEVER returns a partial
	// window (a diluted tail falls back to the DB instead).
	pw2 := NewProbeWorker(db)
	pw2.mu.Lock()
	pw2.sensors["c1"] = &ProbeState{id: "c1"} // live state: recordProbe requires it
	pw2.sensors["c2"] = &ProbeState{id: "c2"}
	pw2.mu.Unlock()
	rtt := float32(5)
	// "c1": 8 scheduled UP + a NEWER manual LOST → the window is the 8
	// scheduled rows (all non-nil), the manual loss excluded.
	for i := 0; i < 8; i++ {
		pw2.recordProbe("c1", probeEntry{ts: int64(1000 + i), rtt: rtt})
	}
	pw2.recordProbe("c1", probeEntry{ts: 1008, rtt: float32(math.NaN()), manual: true}) // lost → rtt NaN
	c1, ok := pw2.recentFromCache("c1", 8)
	if !ok || len(c1) != 8 {
		t.Fatalf("recentFromCache(c1) = (%d rows, ok=%v), want 8 rows — the manual tail must be skipped, not count", len(c1), ok)
	}
	for i, r := range c1 {
		if isLost(r) {
			t.Fatalf("recentFromCache(c1)[%d] = lost — the manual LOST leaked into the status window", i)
		}
	}
	// "c2": 1 manual LOST + 1 scheduled LOST, limit 2 → only ONE scheduled
	// row exists, so the cache must refuse (DB fallback), not compute on a
	// partial window.
	pw2.recordProbe("c2", probeEntry{ts: 2000, rtt: rtt})
	pw2.recordProbe("c2", probeEntry{ts: 2001, rtt: float32(math.NaN()), manual: true})
	if _, ok := pw2.recentFromCache("c2", 2); ok {
		t.Fatal("recentFromCache(c2) = ok with only 1 scheduled entry — a partial window must fall back to the DB")
	}
}

// ---- consolidated from stats_decay_test.go ----

// F19 regression pins: the incremental 24h counters (probeSeries.total24/
// lost24) are maintained in append() anchored at the NEWEST probe's ts, but
// statsFor reads them for a nowUnix that can be HOURS after that newest
// probe — a paused sensor, an hourly sensor between ticks, a process that
// just warmed from the DB. computeSensorStats documents that the counters
// "must count the entries with ts >= nowUnix-86400"; passing the
// newest-anchored values through would let a sensor paused for 30h
// report the 24h uptime from 30h ago while graphPoints("24h") (anchored
// at time.Now()) shows a different window entirely. The contract decays the
// counters to nowUnix at read time (local copies, read-only under RLock).
//
// These pins compare statsFor's Uptime24h against the window the contract
// promises: entries with ts >= nowUnix-86400, manual rows excluded.

// decayWorker builds a ProbeWorker whose cache already holds the given
// series, so statsFor reads it exactly like production does.
func decayWorker(t *testing.T, id string, s *probeSeries) *ProbeWorker {
	t.Helper()
	return &ProbeWorker{
		sensors:    make(map[string]*ProbeState),
		loops:      make(map[string]context.CancelFunc),
		db:         nil,
		statsCache: map[string]*probeSeries{id: s},
	}
}

// TestStatsForDecays24hUptimeToNow: a 5s-interval sensor with a full 24h of
// history (17,280 entries spanning exactly [newest-24h, newest-5s] — raw
// 1h tier + 1,380 minute buckets) whose OLDEST 6h are all losses. The
// newest-anchored counters say 75.0% uptime no matter what; the
// now-anchored window says:
//
//   - now = newest (steady state): 75.0% — all 24h in the window
//   - now = newest + 20h: the oldest 4h left the window; only the 100%-up
//     tail remains → 100.0%
//   - now = newest + 30h: EVERY probe is >24h old → no 24h data at all →
//     0 (no uptime), matching an empty graphPoints("24h")
//
// An un-decayed read would return 75.0% on all three (the stale anchor). The final
// check pins the read-only contract: a decayed read must not mutate the
// series (an in-place "optimization" would corrupt the steady-state read
// that follows — and race with appends under RLock).
func TestStatsForDecays24hUptimeToNow(t *testing.T) {
	const n = 17280              // 24h at 5s
	const lossCutoff = 18 * 3600 // entries older than 18h are losses
	var s probeSeries
	for i := 0; i < n; i++ {
		ts := testNowUnix - int64(n-i)*5
		rtt := float32(10)
		if testNowUnix-ts > lossCutoff {
			rtt = float32(math.NaN())
		}
		s.append(probeEntry{ts: ts, rtt: rtt})
	}
	// Sanity: the newest-anchored counters agree with the loss pattern
	// (4,320 losses in the oldest 6h, all 17,280 inside the newest-anchored
	// 24h window — the boundary is inclusive).
	if s.total24 != n || s.lost24 != 4320 {
		t.Fatalf("fixture counters = %d/%d, want %d/4320", s.total24, s.lost24, n)
	}
	pw := decayWorker(t, "paused", &s)

	cases := []struct {
		name string
		now  int64
		want float64
	}{
		{"steady state", testNowUnix, 75.0},
		{"paused 20h", testNowUnix + 20*3600, 100.0},
		{"paused 30h", testNowUnix + 30*3600, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := pw.statsFor("paused", tc.now)
			if st == nil {
				t.Fatal("statsFor: nil, want stats (the series is non-empty)")
			}
			if st.Uptime24h != tc.want {
				t.Fatalf("Uptime24h = %v, want %v (window [now-24h, now], not [newest-24h, newest])", st.Uptime24h, tc.want)
			}
		})
	}

	// Read-only contract: the decayed reads above ran far in the future;
	// the series must still read steady-state exactly as before.
	st := pw.statsFor("paused", testNowUnix)
	if st == nil || st.Uptime24h != 75.0 {
		t.Fatalf("steady-state read after decayed reads: %+v, want Uptime24h 75.0 (decayed reads must not mutate the series)", st)
	}
}

// TestStatsForDecaysSlowSensorDrift: an hourly sensor (60-entry last-60
// tail, no buckets) read 30 minutes after its newest probe. The
// newest-anchored window counts 25 entries (ages 0..24h, inclusive) with
// one loss at exactly age 24h → 96.0%; the now-anchored window
// [now-24h, now] with now = newest+30m excludes that age-24h entry →
// 24 entries, no losses → 100.0%. Without the now-anchor: 96.0% (stale by
// one interval).
func TestStatsForDecaysSlowSensorDrift(t *testing.T) {
	var s probeSeries
	for i := 0; i < 60; i++ {
		ts := testNowUnix - int64(59-i)*3600
		rtt := float32(10)
		if 59-i == 24 { // the entry at exactly age 24h: a loss
			rtt = float32(math.NaN())
		}
		s.append(probeEntry{ts: ts, rtt: rtt})
	}
	if s.total24 != 25 || s.lost24 != 1 {
		t.Fatalf("fixture counters = %d/%d, want 25/1", s.total24, s.lost24)
	}
	pw := decayWorker(t, "hourly", &s)

	st := pw.statsFor("hourly", testNowUnix+1800)
	if st == nil {
		t.Fatal("statsFor: nil, want stats")
	}
	if st.Uptime24h != 100.0 {
		t.Fatalf("Uptime24h = %v, want 100.0 (the age-24h loss left the now-anchored window 30m later)", st.Uptime24h)
	}
}

// TestStatsForDecaySkipsManualRows: manual (Pulse Now) rows live in the raw
// tier but were never counted, so the decay walk must skip them —
// subtracting one would under-count the window. (Manual rows can only be in
// the series at all while inside the raw retention window — max(1h, last
// 60) — because folds drop them; so the fixture puts them in the newest
// hour and pushes `now` past newest+23h to drag the decay band down over
// them.) A 24h 5s sensor: all up except a 10% loss pattern in the newest
// 30 minutes (36 of 360), plus 54 manual rows in the newest 57 minutes.
// At now = newest + 23.5h the now-anchored window is exactly the newest
// 30 minutes: 360 entries, 36 losses → 90.0%. The 54 manual rows sit in
// the decay band; if the walk subtracted them, the denominator would
// shrink to 306 → 88.24%. (Without decay, it would read 99.79%.)
func TestStatsForDecaySkipsManualRows(t *testing.T) {
	const n = 17280
	type entry = probeEntry
	es := make([]entry, 0, n+64)
	for i := 0; i < n; i++ {
		ts := testNowUnix - int64(n-i)*5
		rtt := float32(10)
		if i >= n-360 && (i-(n-360))%10 == 7 { // newest 30m: 10% losses
			rtt = float32(math.NaN())
		}
		es = append(es, entry{ts: ts, rtt: rtt})
	}
	// 54 manual rows, ts = newest-1830-j*30 → [newest-3420, newest-1830]:
	// inside the 1h raw retention (they survive in the series) and strictly
	// below the decay cutoff newest-1800 (they sit in the band).
	for j := 0; j < 54; j++ {
		es = append(es, entry{ts: testNowUnix - 1830 - int64(j)*30, rtt: 55, manual: true})
	}
	sort.Slice(es, func(a, b int) bool { return es[a].ts < es[b].ts })

	var s probeSeries
	for _, e := range es {
		s.append(e)
	}
	if s.total24 != n || s.lost24 != 36 {
		t.Fatalf("fixture counters = %d/%d, want %d/36", s.total24, s.lost24, n)
	}
	pw := decayWorker(t, "manual", &s)

	st := pw.statsFor("manual", testNowUnix+23*3600+1800)
	if st == nil {
		t.Fatal("statsFor: nil, want stats")
	}
	if st.Uptime24h != 90.0 {
		t.Fatalf("Uptime24h = %v, want 90.0 (manual rows in the decay band must be skipped)", st.Uptime24h)
	}
}

// ---- consolidated from stats_float_noise_test.go ----

// These pins lock the poll-response float contract: RTTs are float32 in
// the series and widened to
// float64 for JSON. A bare widening carries float32 quantization noise
// (12.34 becomes 12.34000015258789) — digits the measurement cannot
// support, ~90 of them per sensor per 5s poll, compressing poorly under
// gzip. Every response-exit site must round to 1µs (0.001 ms) so the
// wire carries clean values. Decisioning math (loss counts, status
// derivation) reads the RAW series, never these fields.

// TestRTTToPtrRoundsWideningNoise pins the helper at the exact values:
// the widened noise is gone, the 1µs resolution survives,
// and lost (NaN) still maps to nil.
func TestRTTToPtrRoundsWideningNoise(t *testing.T) {
	if got := rttToPtr(float32(12.34)); got == nil || *got != 12.34 {
		t.Fatalf("rttToPtr(float32(12.34)) = %v, want 12.34 — the float32 widening noise (12.34000015258789) must not reach the wire", ptrStr(got))
	}
	if got := rttToPtr(float32(15.67)); got == nil || *got != 15.67 {
		t.Fatalf("rttToPtr(float32(15.67)) = %v, want 15.67", ptrStr(got))
	}
	// 1µs resolution survives: 12.3446 ms rounds to 12.345, not 12.34.
	if got := rttToPtr(float32(12.3446)); got == nil || *got != 12.345 {
		t.Fatalf("rttToPtr(float32(12.3446)) = %v, want 12.345 (1µs resolution must survive the rounding)", ptrStr(got))
	}
	if got := rttToPtr(float32(math.NaN())); got != nil {
		t.Fatalf("rttToPtr(NaN) = %v, want nil (lost)", *got)
	}
}

func ptrStr(p *float64) string {
	if p == nil {
		return "nil"
	}
	return strconv.FormatFloat(*p, 'g', -1, 64)
}

// TestComputeSensorStatsRTTWireValuesAreClean is the poll-path pin: every
// RTT field of a computed SensorStats — RTTLast, RTTMin/Max/Avg, the 30
// Recent values, HourRTTAvg, and all 60 hour buckets — carries 1µs-clean
// values, and the MARSHALED JSON contains no widening-noise digits.
func TestComputeSensorStatsRTTWireValuesAreClean(t *testing.T) {
	now := int64(1767225600)    // fixed instant; all entries fall inside the hour
	const lo, hi = 12.34, 15.67 // both inexact in float32 — the noise case
	entries := make([]probeEntry, 0, 60)
	for i := 59; i >= 0; i-- {
		// Newest entry (i=0) is `lo`; alternate lo/hi.
		v := lo
		if (59-i)%2 == 1 {
			v = hi
		}
		entries = append(entries, probeEntry{ts: now - int64(i)*60, rtt: float32(v)})
	}
	st := computeSensorStats(entries, now, 60, 0)
	if st == nil {
		t.Fatal("computeSensorStats returned nil for 60 entries")
	}

	check := func(name string, got *float64, allowed ...float64) {
		t.Helper()
		if got == nil {
			t.Fatalf("%s = nil, want one of %v", name, allowed)
		}
		for _, a := range allowed {
			if *got == a {
				return
			}
		}
		t.Errorf("%s = %v, want a 1µs-clean value in %v (the float32 widening noise reached the wire)", name, *got, allowed)
	}
	check("RTTLast", st.RTTLast, lo, hi)
	check("RTTMin", st.RTTMin, lo, hi)
	check("RTTMax", st.RTTMax, lo, hi)
	// avg of the alternation: (lo+hi)/2 in float64 over the raw widened
	// values, rounded to 1µs.
	if st.RTTAvg == nil || *st.RTTAvg != 14.005 {
		t.Fatalf("RTTAvg = %v, want 14.005 (rounded mean of the widened lo/hi values)", ptrFloat(st.RTTAvg))
	}
	if st.HourRTTAvg == nil || *st.HourRTTAvg != 14.005 {
		t.Fatalf("HourRTTAvg = %v, want 14.005", ptrFloat(st.HourRTTAvg))
	}
	for i, r := range st.Recent {
		if isOptNaN(r) {
			t.Fatalf("Recent[%d] = null, want a value (no lost probes seeded)", i)
		}
		if float64(r) != lo && float64(r) != hi {
			t.Fatalf("Recent[%d] = %v, want a 1µs-clean value (got widening noise)", i, r)
		}
	}
	for i, h := range st.Hour {
		if isOptNaN(h) {
			continue // a bucket with no reply is legitimately null
		}
		if float64(h) != lo && float64(h) != hi {
			t.Fatalf("Hour[%d] = %v, want a 1µs-clean value (got widening noise)", i, h)
		}
	}

	// The wire itself: marshal and hunt for the noise digits.
	body, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(body)
	for _, noise := range []string{"12.3400001", "15.669999", "0000152", "9999694"} {
		if strings.Contains(s, noise) {
			t.Errorf("poll JSON carries float32 widening noise (%q found) — the response is inflated with digits the measurement cannot support", noise)
		}
	}
	if !strings.Contains(s, "12.34") || !strings.Contains(s, "15.67") {
		t.Errorf("poll JSON missing the clean values: %s", s)
	}
}

// TestComputeSensorStatsRoundingKeepsDecisioningIntact pins the safety
// half: the rounding touches only the display fields. Loss counting and
// the totals come from the RAW series and must be exact.
func TestComputeSensorStatsRoundingKeepsDecisioningIntact(t *testing.T) {
	now := int64(1767225600)
	entries := []probeEntry{
		{ts: now - 120, rtt: float32(12.34444)},
		{ts: now - 60, rtt: float32(math.NaN())}, // lost
		{ts: now, rtt: float32(0.1)},
	}
	st := computeSensorStats(entries, now, 3, 1)
	if st == nil {
		t.Fatal("nil stats")
	}
	if st.Total != 3 || st.LostCount != 1 {
		t.Fatalf("Total/LostCount = %d/%d, want 3/1 (rounding must not touch the decisioning counts)", st.Total, st.LostCount)
	}
	// 1/3 loss — the percentage is a count ratio, not an RTT: it is NOT
	// rounded (its digits are informative), and must stay full-precision.
	// (Tolerance: 1/3*100 and 100/3 can differ by a ulp in rounding order.)
	if got, want := st.LossPct, 100.0/3.0; got < want-1e-9 || got > want+1e-9 {
		t.Fatalf("LossPct = %v, want the ~1/3 ratio (percentages are count math, not float32 noise)", got)
	}
	if st.LossPct == 33.333 {
		t.Fatal("LossPct was rounded to 1µs (33.333) — only RTT values are rounded, never count ratios")
	}
	// The 0.1 ms reply: inexact in float32 (0.10000000149011612), clean on
	// the wire.
	if st.RTTLast == nil || *st.RTTLast != 0.1 {
		t.Fatalf("RTTLast = %v, want 0.1", ptrFloat(st.RTTLast))
	}
}

func ptrFloat(p *float64) string {
	if p == nil {
		return "nil"
	}
	return strconv.FormatFloat(*p, 'g', -1, 64)
}

// TestOptFJSONByteIdentical pins the wire contract of optF: it must marshal
// to the EXACT same bytes the old []*float64 fields produced — a value as a
// number, the lost (NaN) sentinel as null, and the -2 no-data sentinel as
// -2. The fleet poll's JSON shape is a frontend contract; this locks it
// byte-for-byte so the per-probe allocation fix cannot change the wire.
func TestOptFJSONByteIdentical(t *testing.T) {
	cases := []struct {
		name string
		got  string
		want string
	}{
		{"value", string(mustMarshal(t, optF(12.34))), "12.34"},
		{"lost", string(mustMarshal(t, optF(math.NaN()))), "null"},
		{"nodata", string(mustMarshal(t, optF(-2))), "-2"},
		{"int-valued", string(mustMarshal(t, optF(100))), "100"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("optF %s marshals to %s, want %s (wire bytes changed)", c.name, c.got, c.want)
		}
	}

	// Whole-struct shape: a value, a lost probe, and a no-data bucket must
	// marshal as [number, null, -2, ...] in recent and hour.
	st := SensorStats{
		Recent: []optF{optF(12.34), optF(math.NaN()), optF(5.5)},
		Hour:   []optF{optF(-2), optF(math.NaN()), optF(10)},
	}
	body, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(body)
	if !strings.Contains(s, `"recent":[12.34,null,5.5]`) {
		t.Errorf("recent JSON = %s, want [12.34,null,5.5] (optF wire shape must match the old []*float64 bytes)", s)
	}
	if !strings.Contains(s, `"hour":[-2,null,10]`) {
		t.Errorf("hour JSON = %s, want [-2,null,10] (optF wire shape must match the old []*float64 bytes)", s)
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %v: %v", v, err)
	}
	return b
}

// ---- consolidated from stats_series_lock_pin_test.go ----

// --- M8: statsMu only guards the map; per-series RWMutex serializes only the same series ---

func TestStatsMuNotHeldForDistinctSeriesReads(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	pw.mu.Lock()
	pw.sensors["a"] = &ProbeState{id: "a"} // live state: recordProbe requires it
	pw.sensors["b"] = &ProbeState{id: "b"}
	pw.mu.Unlock()
	now := time.Now().Unix()
	for i := 0; i < 20; i++ {
		pw.recordProbe("a", probeEntry{ts: now - int64(i), rtt: 50})
		pw.recordProbe("b", probeEntry{ts: now - int64(i), rtt: 60})
	}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			pw.recordProbe("a", probeEntry{ts: now - int64(i+100), rtt: 50})
		}
		errs <- nil
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			st := pw.statsFor("b", now)
			if st == nil {
				errs <- fmt.Errorf("statsFor returned nil for seeded sensor")
				return
			}
		}
		errs <- nil
	}()
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Errorf("concurrent statsFor/recordProbe: %v", e)
		}
	}
}

// ---- consolidated from stats_series_tiers_test.go ----

// TestSeriesMemoryBounded locks the memory bound: a fast-interval
// sensor's series holds max(1h, last-60) RAW entries plus per-minute buckets,
// NOT a full 24h of raw probes (17,280 entries @ 5s ≈ 276 KB, up to ~2× with
// slice slack). The raw tier must cap at the 1h window and the older 23h must
// fold into ≤1440 minute buckets, with every entry accounted for in exactly
// one tier (no loss, no double-count).
func TestSeriesMemoryBounded(t *testing.T) {
	var s probeSeries
	const n = 17280 // 24h @ 5s
	for i := 0; i < n; i++ {
		s.append(probeEntry{ts: testNowUnix - int64(n-1-i)*5, rtt: float32(10 + i%40)})
	}
	// Raw tier: bounded at the 1h window (721 entries @ 5s, the boundary
	// second is inclusive), not the full 24h.
	if got := s.len(); got > 721 {
		t.Errorf("raw len = %d, want <= 721 (1h @ 5s, inclusive); the raw tier must not hold a full 24h of probes", got)
	}
	// The older 23h folds into per-minute buckets (≤ 1440 for a 24h window).
	if got := len(s.buckets) - s.bucketStart; got > 1440 {
		t.Errorf("live buckets = %d, want <= 1440 (24h of minutes)", got)
	}
	// All 17,280 entries are within 24h, so the counters cover them all.
	if s.total24 != n {
		t.Errorf("total24 = %d, want %d (a full 24h of 5s probes is all within the window)", s.total24, n)
	}
	// Every entry is in exactly one tier: raw (within 24h) + bucket totals.
	rawCount := 0
	for i := s.raw24Start; i < len(s.raw); i++ {
		rawCount++
	}
	bucketCount := 0
	for i := s.bucketStart; i < len(s.buckets); i++ {
		bucketCount += int(s.buckets[i].total)
	}
	if rawCount+bucketCount != n {
		t.Errorf("raw(%d) + buckets(%d) = %d, want %d (every entry in exactly one tier)", rawCount, bucketCount, rawCount+bucketCount, n)
	}
}

// TestGraph24hFromMemoryMatchesSQL locks the graph path: the
// in-memory 24h graph (minute buckets folded into 15-min buckets, plus the raw
// hour) must reproduce the SQL aggregate bucket-for-bucket — the same totals,
// the same per-bucket total/lost/avg/max — so the per-request SQL aggregate can
// be retired without changing what the inspector draws.
func TestGraph24hFromMemoryMatchesSQL(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('g','g','127.0.0.1','icmp',5,1000,25,4,3,'active','up',?)`, store.FormatTS(time.Now())); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	const n = 16560 // 23h @ 5s — the 24h window's start sits an hour inside
	// the data, so wall-clock drift between insert / warm / request can't
	// exclude the oldest bucket (which would desync the in-memory and SQL
	// totals at the boundary).
	for i := 0; i < n; i++ {
		ts := now.Add(-time.Duration(n-1-i) * 5 * time.Second)
		var val any
		if i%40 == 0 {
			val = nil // ~2.5% losses
		} else {
			val = 10 + float64(i%40)
		}
		if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = 'g'), ?, ?)", ts.UnixMilli(), val); err != nil {
			t.Fatal(err)
		}
	}
	pw := NewProbeWorker(db)
	pw.warmStats(context.Background())
	srv := NewServer(db, pw)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/sensors/g/graph?range=24h", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("graph 24h: status %d, body %s", w.Code, w.Body.String())
	}
	var resp struct {
		Total  int          `json:"total"`
		Points []GraphPoint `json:"points"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("graph 24h parse: %v", err)
	}

	// SQL reference: the 15-min aggregate the old path returned.
	rows, err := db.Query(`SELECT (ts_ms / 900000) * 900 AS bucket, COUNT(*),
		COALESCE(SUM(rtt_ms IS NULL), 0), AVG(rtt_ms), MAX(rtt_ms)
		FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'g') AND manual = 0
			AND ts_ms >= (strftime('%s', 'now') - 86400) * 1000
		GROUP BY bucket ORDER BY bucket`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	type ref struct {
		total, lost int
		avg, max    *float64
	}
	refs := map[int64]ref{}
	refTotal := 0
	for rows.Next() {
		var b int64
		var total, lost int
		var avg, max *float64
		if err := rows.Scan(&b, &total, &lost, &avg, &max); err != nil {
			t.Fatal(err)
		}
		refs[b] = ref{total, lost, avg, max}
		refTotal += total
	}
	if resp.Total != refTotal {
		t.Errorf("in-memory total = %d, want %d (SQL) — the fold must lose no probes", resp.Total, refTotal)
	}
	if len(resp.Points) != len(refs) {
		t.Errorf("in-memory buckets = %d, want %d (SQL)", len(resp.Points), len(refs))
	}
	for _, p := range resp.Points {
		r, ok := refs[p.T]
		if !ok {
			t.Errorf("in-memory bucket %d not in SQL reference", p.T)
			continue
		}
		if p.Total != r.total || p.Lost != r.lost {
			t.Errorf("bucket %d: total/lost = %d/%d, want %d/%d", p.T, p.Total, p.Lost, r.total, r.lost)
		}
		if r.avg != nil && p.Avg != nil && absF(*p.Avg-*r.avg) > 0.01 {
			t.Errorf("bucket %d: avg = %v, want %v", p.T, *p.Avg, *r.avg)
		}
		if r.max != nil && p.Max != nil && absF(*p.Max-*r.max) > 0.01 {
			t.Errorf("bucket %d: max = %v, want %v", p.T, *p.Max, *r.max)
		}
	}
}

// ---- consolidated from status_recentfromcache_race_test.go ----

// TestRecentFromCacheConcurrentWithRecordProbe pins the cache-read lock
// contract:
// recentFromCache must read the series under the per-series lock
// (s.mu.RLock), because recordProbe releases pw.statsMu BEFORE taking
// s.mu — a read holding only statsMu.RLock has no happens-before edge
// with a concurrent append on the same sensor and races s.raw/s.rawStart.
//
// The hammer runs recordProbe (writer) and recentFromCache (reader)
// concurrently on the SAME sensor id. Without s.mu, the reader's
// s.raw[i] access is unsynchronized with the writer's append — the
// -race detector flags it. With it, both hold s.mu for the
// series access — clean.
//
// The series is pre-seeded so the reader's window loop iterates real
// data from round one (an empty series returns before touching raw).
func TestRecentFromCacheConcurrentWithRecordProbe(t *testing.T) {
	pw := NewProbeWorker(nil)
	const id = "race-sensor"
	const iters = 2000
	const seed = 60

	pw.mu.Lock()
	pw.sensors[id] = &ProbeState{id: id} // live state: recordProbe requires it
	pw.mu.Unlock()
	for i := 0; i < seed; i++ {
		pw.recordProbe(id, probeEntry{ts: int64(i), rtt: 1.0})
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < iters; i++ {
			pw.recordProbe(id, probeEntry{ts: int64(i + seed), rtt: float32(i%7 + 1)})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < iters; i++ {
			pw.recentFromCache(id, 20)
		}
	}()
	wg.Wait()
}

// ---- consolidated from warmstats_live_tail_test.go ----

// warmStats must not clobber a LIVE write: recordProbe (probe loop or
// API PingNow) can append to the cache while the warm chunk query is
// still in flight, and a publish that replaced the whole series with
// the snapshot built from the DB read would silently drop the newer
// entry. The publish carries any tail newer than the warmed snapshot
// forward (append keeps the 24h counters coherent).

func TestWarmStatsKeepsLiveTail(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "warm-tail.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	const id = "warmtail"
	now := time.Now().UTC()
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 30, 1000, 25, 4, 3, 'active', 'up', ?)`,
		id, id, now.Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	// DB rows: three scheduled probes, newest 60s ago.
	for i := 0; i < 3; i++ {
		ts := now.Add(-time.Duration(180-i*60) * time.Second)
		if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, 1.0, '127.0.0.1')`,
			id, ts.UnixMilli()); err != nil {
			t.Fatalf("insert probe %d: %v", i, err)
		}
	}

	// Model the race: a live PingNow entry landed in the cache AFTER the
	// warm DB read but BEFORE the publish loop.
	pw := &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries)}
	live := &probeSeries{}
	liveTs := now.Unix()
	live.append(probeEntry{ts: liveTs, rtt: 4.2, manual: true})
	pw.statsCache[id] = live

	pw.warmStats(context.Background())

	series := pw.statsCache[id]
	if series == nil {
		t.Fatal("no warmed series")
	}
	var found bool
	for _, e := range series.snapshot() {
		if e.ts == liveTs {
			found = true
			if !e.manual || e.rtt != 4.2 {
				t.Fatalf("live tail entry altered: %+v", e)
			}
		}
	}
	if !found {
		t.Fatal("warmStats dropped the live cache entry written during the warm read")
	}
}

// ---- consolidated from warmstats_manual_test.go ----

// warmStats must select (sensor_id, ts, rtt_ms) AND manual: building
// probeEntry WITHOUT the manual flag would let every Pulse-Now row
// warmed from the DB enter the cache as a SCHEDULED probe. Consequences
// after each restart: a lost manual pulse as the newest entry feeds
// deriveStatus's consecutive-loss tests (false error transition — the
// exact failure the manual=0 exclusion prevents), and manual rows
// re-contaminate total24/lost24 for up to 24h. Both UNION branches
// select manual; these tests pin the flag AND the counter exclusion on
// the warm path.

func TestWarmStatsCarriesManualFlag(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "warm-manual.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	const id = "warmman"
	now := time.Now().UTC()
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 30, 1000, 25, 4, 3, 'active', 'up', ?)`,
		id, id, now.Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	// 4 scheduled probes (3 up, 1 lost).
	for i := 0; i < 4; i++ {
		ts := now.Add(-time.Duration(90-i*30) * time.Second).UnixMilli()
		var val any = 10.0
		if i == 2 {
			val = nil
		}
		if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?, '127.0.0.1')", id, ts, val); err != nil {
			t.Fatalf("insert scheduled probe %d: %v", i, err)
		}
	}
	// One MANUAL lost probe, the newest row overall.
	manTs := now.Add(-5 * time.Second)
	if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip, manual) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, NULL, '127.0.0.1', 1)",
		id, manTs.UnixMilli()); err != nil {
		t.Fatalf("insert manual probe: %v", err)
	}

	pw := &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries)}
	pw.warmStats(context.Background())
	series, ok := pw.statsCache[id]
	if !ok {
		t.Fatalf("warmStats did not load sensor %q", id)
	}
	snap := series.snapshot()
	manUnix := manTs.UTC().Unix()
	var found bool
	for _, e := range snap {
		if e.ts == manUnix {
			found = true
			if !e.manual {
				t.Fatalf("warmed Pulse-Now row entered the series as a scheduled probe (manual=false) — warmStats must select the manual column")
			}
		}
	}
	if !found {
		t.Fatalf("manual row not in warmed series at all (ts %d)", manUnix)
	}
	// Counters: only the 4 scheduled rows count; the manual loss is excluded.
	if series.total24 != 4 {
		t.Errorf("total24 = %d, want 4 (manual row must not enter the 24h counters)", series.total24)
	}
	if series.lost24 != 1 {
		t.Errorf("lost24 = %d, want 1 (the manual loss must not be counted)", series.lost24)
	}
}

// ---- consolidated from warmstats_paused_test.go ----

// TestWarmStatsLoadsPausedSensors pins the fix for "paused sensors lose their
// history after a restart": warmStats must load history for PAUSED sensors at
// startup too, not just active ones. recordProbe starts a resumed sensor from
// whatever is already in the cache and nothing else ever re-loads a sensor's
// history, so without it a paused-then-resumed sensor (the maintenance →
// update --restart → resume sequence) would come back with a blank 24h graph,
// uptime counting only post-resume probes, and an empty 60-probe inspector —
// while /history (a direct DB read) still showed the data. The raw tier is
// capped per sensor (max(1h, last 60)), so warming paused sensors is
// memory-safe.
func TestWarmStatsLoadsPausedSensors(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "warmstats-paused.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	now := time.Now().UTC()
	seed := func(id, state string) {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES (?, ?, '127.0.0.1', 30, 1000, 25, 4, 3, ?, 'up', ?)`,
			id, id, state, now.Format(time.RFC3339Nano)); err != nil {
			t.Fatalf("insert sensor %s: %v", id, err)
		}
		// 10 recent probes (all within the last 24h) — enough to populate the
		// series and drive the slow-sensor (n24 < 60) phase-2 backfill.
		for i := 0; i < 10; i++ {
			ts := now.Add(-time.Duration(9-i) * 30 * time.Second).UnixMilli()
			if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?, '127.0.0.1')",
				id, ts, 12.0); err != nil {
				t.Fatalf("insert probe %d for %s: %v", i, id, err)
			}
		}
	}
	seed("paused-sensor", "paused")
	seed("active-sensor", "active") // control: guards a query edit that drops the active path

	// A fresh worker (a restart) warms its cache from the DB.
	pw := &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries)}
	pw.warmStats(context.Background())

	// The core pin: the PAUSED sensor must be warmed. An active-only WHERE
	// clause would leave it absent from statsCache and this fails.
	series, ok := pw.statsCache["paused-sensor"]
	if !ok {
		t.Fatalf("warmStats did not load the PAUSED sensor into statsCache — paused sensors must be warmed at startup so a resume after a restart keeps its history")
	}
	if snap := series.snapshot(); len(snap) != 10 {
		t.Fatalf("paused sensor series len = %d, want 10 (its recent probes) — a resume after a restart must not start from an empty series", len(snap))
	}

	// Control: the active sensor is still warmed (the query edit must not have
	// dropped the active path).
	if _, ok := pw.statsCache["active-sensor"]; !ok {
		t.Fatalf("warmStats did not load the ACTIVE sensor — the query edit dropped the active path")
	}
}

// ---- consolidated from warmstats_stale_tail_test.go ----

// TestWarmStatsKeepsLiveTail pins the CARRY branch
// of the warm-stats publish merge (live entries newer than the warmed
// snapshot are appended). This is the complementary branch: live entries
// OLDER than the warmed snapshot's newest entry are NOT carried — the DB
// read is authoritative for the past (it covers the full retention window),
// so a stale live entry is at best a duplicate and at worst would push the
// series backwards. The merge must keep exactly: DB rows + live tail
// strictly newer than the DB's newest row.

func TestWarmStatsDropsStaleLiveEntries(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "warm-stale.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	const id = "warmstale"
	now := time.Now().UTC()
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 30, 1000, 25, 4, 3, 'active', 'up', ?)`,
		id, id, now.Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	// DB rows: three scheduled probes at 180s / 120s / 60s ago (newest 60s).
	for i, age := range []int{180, 120, 60} {
		ts := now.Add(-time.Duration(age) * time.Second)
		if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, 1.0, '127.0.0.1')`,
			id, ts.UnixMilli()); err != nil {
			t.Fatalf("insert probe %d: %v", i, err)
		}
	}

	// Model the race: the live cache holds two entries OLDER than the
	// warm snapshot's newest row (240s and 90s ago) and one NEWER (30s).
	pw := &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries)}
	live := &probeSeries{}
	live.append(probeEntry{ts: now.Add(-240 * time.Second).Unix(), rtt: 9.9, manual: true})
	live.append(probeEntry{ts: now.Add(-90 * time.Second).Unix(), rtt: 8.8, manual: true})
	live.append(probeEntry{ts: now.Add(-30 * time.Second).Unix(), rtt: 4.2, manual: true})
	pw.statsCache[id] = live

	pw.warmStats(context.Background())

	series := pw.statsCache[id]
	if series == nil {
		t.Fatal("no warmed series")
	}
	snap := series.snapshot()
	count := func(rtt float32) int {
		n := 0
		for _, e := range snap {
			if e.rtt == rtt {
				n++
			}
		}
		return n
	}
	if n := count(9.9); n != 0 {
		t.Errorf("stale live entry (240s ago) was carried into the warmed series (count %d), want 0", n)
	}
	if n := count(8.8); n != 0 {
		t.Errorf("stale live entry (90s ago) was carried into the warmed series (count %d), want 0", n)
	}
	if n := count(4.2); n != 1 {
		t.Errorf("newer live tail entry (30s ago) count = %d, want 1", n)
	}
	// The three DB rows must all be present exactly once.
	for _, want := range []float32{1.0} {
		if n := count(want); n != 3 {
			t.Errorf("DB row count = %d, want 3", n)
		}
	}
	if len(snap) != 4 {
		t.Errorf("series length = %d, want 4 (3 DB rows + 1 carried tail): %+v", len(snap), snap)
	}
}

// ---- consolidated from warmstats_union_test.go ----

// TestWarmStatsUNIONDedupAndOrder locks the warmStats fetch invariant: each
// sensor's series must load WITHOUT duplicating rows and in ts order, and a
// sensor whose 60-probe window straddles the 24h boundary must still get its
// full last-60 tail.
//
// The current warm query (stats.go) is two phases:
//
//	Phase 1: the full 24h retention window for every sensor (a plain index
//	range scan — no window function, no dedupe). Gives correct 24h counters
//	for every sensor.
//	Phase 2: for the few SLOW sensors (fewer than 60 probes in 24h, so their
//	60-probe inspector window spans past the 24h cutoff), a per-sensor
//	LIMIT 60 backfill of the last 60 probes. The last-60 is a superset of the
//	24h rows, so it REPLACES the phase-1 series (no dedupe).
//
// A ROW_NUMBER() query over every sensor's full history plus a
// deduping UNION (a temp B-tree over the whole 24h set) is the shape this
// test keeps out of the hot path. Part (2) below keeps
// a record of WHY the dedupe is load-bearing (a UNION ALL emits the
// overlapping recent rows twice) so the invariant isn't re-broken if the two
// windows are ever recombined.
//
// Seed: one sensor with probes split across the 24h boundary, ANCHORED TO THE
// WALL CLOCK (not testNowUnix) so the REAL warmStats() — which cuts its 24h
// window at time.Now() — actually sees the split:
//   - 30 recent probes  (within the last 24h)
//   - 40 old probes     (older than 24h)
//
// The real warmStats() then loads (phase 2, since 30 < 60): the last 60 per
// sensor = 30 recent + 30 newest-old = 60 unique rows.
// Part (1) drives the REAL warmStats() and asserts the series is deduped +
// ascending (catches any edit that duplicates or reorders the tail). Part (2)
// runs the old UNION vs UNION ALL query to show the 0-dup vs 60-dup difference
// directly.
func TestWarmStatsUNIONDedupAndOrder(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "warmstats-union.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	const id = "rich"
	const nRecent, nOld = 30, 40
	const keep = 60 // warmStats keeps the last 60 probes per sensor
	now := time.Now().UTC()
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 30, 1000, 25, 4, 3, 'active', 'up', ?)`,
		id, id, now.Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	// 30 recent probes: 30s apart, newest ~now-30s (all within the last 24h).
	// A few deterministic losses (nil rtt_ms) to exercise the NULL path.
	for i := 0; i < nRecent; i++ {
		ts := now.Add(-time.Duration(nRecent-1-i) * 30 * time.Second).UnixMilli()
		var val any
		if i%10 != 7 {
			val = 10 + float64(i%5)
		}
		if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?, '127.0.0.1')",
			id, ts, val); err != nil {
			t.Fatalf("insert recent probe %d: %v", i, err)
		}
	}
	// 40 old probes: 24h+ apart, oldest ~now-40*25h, newest ~now-25h (all
	// older than the 24h cutoff).
	for i := 0; i < nOld; i++ {
		ts := now.Add(-time.Duration(25*60+(nOld-1-i)*1440) * time.Minute).UnixMilli()
		if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?, '127.0.0.1')",
			id, ts, 20.0); err != nil {
			t.Fatalf("insert old probe %d: %v", i, err)
		}
	}

	// (1) The REAL warmStats(): the series must be deduplicated + ts-ascending.
	// warmStats only touches db + statsCache (+ statsMu), so a minimal worker
	// suffices. The sensor is slow (30 < 60 in 24h), so phase 2 backfills its
	// last 60; a duplicated tail would show up as duplicate ts in the series.
	pw := &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries)}
	pw.warmStats(context.Background())
	series, ok := pw.statsCache[id]
	if !ok {
		t.Fatalf("warmStats did not load sensor %q into statsCache", id)
	}
	snap := series.snapshot()
	if len(snap) != keep {
		t.Fatalf("warmStats series len = %d, want %d (last-60 window); a UNION->UNION ALL edit would grow this past %d with duplicates",
			len(snap), keep, keep)
	}
	seen := make(map[int64]bool, len(snap))
	for i, e := range snap {
		if seen[e.ts] {
			t.Fatalf("warmStats series has duplicate ts %d at index %d — the two UNION branches overlapped and were not deduped (UNION ALL regression)", e.ts, i)
		}
		seen[e.ts] = true
		if i > 0 && e.ts < snap[i-1].ts {
			t.Fatalf("warmStats series not ts-ascending at index %d (%d < %d) — ORDER BY over the UNION is not sorting",
				i, e.ts, snap[i-1].ts)
		}
	}

	// (2) The full-history query (ROW_NUMBER + UNION), run as
	//     UNION (deduping) vs UNION ALL: the overlap between the two branches
	//     dedups to 0 under UNION and to 60 dups under UNION ALL. This records
	//     why the dedupe is load-bearing — the evidence that naively
	//     recombining the two windows would inject duplicates.
	ids := []string{id}
	ph := make([]string, len(ids))
	for i := range ph {
		ph[i] = "?"
	}
	joined := strings.Join(ph, ",")
	// Anchor the 24h cutoff to the same wall clock so branch B is populated.
	cutoff := time.Now().UTC().Add(-24 * time.Hour)
	args := []any{id, id, cutoff.UnixMilli()}
	run := func(union string) (rows, dups int, ascending bool) {
		ascending = true
		q := `SELECT sk, ts_ms, rtt_ms FROM (
			SELECT sk, ts_ms, rtt_ms,
			       ROW_NUMBER() OVER (PARTITION BY sk ORDER BY ts_ms DESC) AS rn
			FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id IN (` + joined + `))
		) WHERE rn <= 60
		` + union + `
		SELECT sk, ts_ms, rtt_ms FROM probes
		WHERE sk IN (SELECT sk FROM sensors WHERE id IN (` + joined + `)) AND ts_ms >= ?
		ORDER BY sk, ts_ms`
		r, err := db.Query(q, args...)
		if err != nil {
			t.Fatalf("query (%s): %v", union, err)
		}
		defer r.Close()
		saw := make(map[int64]bool)
		var prev int64
		first := true
		for r.Next() {
			var sid int64
			var tsMS int64
			var rtt *float64
			if err := r.Scan(&sid, &tsMS, &rtt); err != nil {
				t.Fatalf("scan: %v", err)
			}
			u := tsMS / 1000
			rows++
			if saw[u] {
				dups++
			}
			saw[u] = true
			if !first && u < prev {
				ascending = false
			}
			prev, first = u, false
		}
		return
	}

	uRows, uDups, uAsc := run("UNION")
	if uRows != keep || uDups != 0 || !uAsc {
		t.Fatalf("UNION (current): rows=%d dups=%d ascending=%v, want rows=%d dups=0 ascending=true",
			uRows, uDups, uAsc, keep)
	}
	aRows, aDups, aAsc := run("UNION ALL")
	// UNION ALL = branch A (60) + branch B (30 recent) = 90 rows, of which the
	// 30 recent appear twice -> 30 dups.
	if aRows != keep+nRecent || aDups != nRecent {
		t.Fatalf("UNION ALL: rows=%d dups=%d, want rows=%d dups=%d — this is the duplication the review's 'fix' would introduce",
			aRows, aDups, keep+nRecent, nRecent)
	}
	if !aAsc {
		// UNION ALL is still ascending (ORDER BY applies to the whole result);
		// the regression is the DUPLICATES, not the order. Assert it so a future
		// change that also breaks ordering is caught here.
		t.Fatalf("UNION ALL unexpectedly not ascending — ordering was claimed to be the problem; it is not, duplicates are")
	}
	t.Logf("current UNION: rows=%d dups=0 ascending=true | proposed UNION ALL: rows=%d dups=%d ascending=true (dedup is load-bearing)",
		uRows, aRows, aDups)
}

// TestWarmStatsCursorDrains pins the "ids.Close() can fail or leak" claim:
// warmStats opens the sensor-id cursor once and a probe-history cursor per
// chunk, each with a TOP-LEVEL defer (probe.go:366, 424) — not a bare close
// below a loop. After a multi-chunk run the pool fully drains and settles.
func TestWarmStatsCursorDrains(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "warmstats-drain.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	// 600 active sensors -> 600 id rows, so fetchChunk runs in 2 chunks
	// (store.InQueryChunk=500), exercising the per-chunk cursor-close path.
	for i := 0; i < 600; i++ {
		id := fmt.Sprintf("s%03d", i)
		if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES (?, ?, '127.0.0.1', 30, 1000, 25, 4, 3, 'active', 'up', ?)`,
			id, id, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatalf("insert sensor %d: %v", i, err)
		}
		for j := 0; j < 3; j++ {
			ts := time.Unix(testNowUnix-int64(j)*30, 0).UnixMilli()
			_, _ = db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?, '127.0.0.1')",
				id, ts, 10.0)
		}
	}

	base := db.Stats().OpenConnections
	pw := &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries)}
	pw.warmStats(context.Background())
	if len(pw.statsCache) != 600 {
		t.Fatalf("statsCache has %d sensors, want 600 (all active)", len(pw.statsCache))
	}
	// A query after the run must complete promptly (no leaked connection
	// holding the pool hostage).
	done := make(chan error, 1)
	go func() {
		// Scan, not .Err(): Row.Err does NOT close the row, leaking the
		// pooled connection past db.Close() (Windows then cannot delete the
		// TempDir; on Linux the leak is silent).
		var n int
		done <- db.QueryRow("SELECT COUNT(*) FROM sensors").Scan(&n)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("post-warmStats query: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("pool did not drain after warmStats (cursor leak); base=%d", base)
	}
	// Steady state: connections settle back near baseline.
	time.Sleep(200 * time.Millisecond)
	if settled := db.Stats().OpenConnections; settled > 5 {
		t.Errorf("pool did not settle: %d open after warmStats (base=%d)", settled, base)
	}
}

// ---- consolidated from m15_purgeold_61st_test.go ----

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

// ---- consolidated from m14_warm_reset_test.go ----

// TestM14WarmPublishSkipsClearedSensor pins part 1: a history clear
// (ResetStatsFor/All) landing while warmStats reads must OWN the cache —
// publishing the pre-clear series would resurrect wiped history
// (GetStats/deriveStatus then read rows SQLite no longer has).
// History: docs/DECISIONS.md -> m14-warm-reset-guard.
func TestM14WarmPublishSkipsClearedSensor(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "m14r", "m14r", "active")
	for i := 0; i < 3; i++ {
		fcProbe(t, db, "m14r", time.Now().UTC().Add(-time.Duration(i)*time.Minute), 1.0)
	}
	pw := NewProbeWorker(db)
	ctx := context.Background()

	// Control: a plain warm publishes the history.
	pw.warmStats(ctx)
	pw.statsMu.RLock()
	_, ok := pw.statsCache["m14r"]
	pw.statsMu.RUnlock()
	if !ok {
		t.Fatal("control: plain warm did not publish the sensor's series")
	}

	// A clear landing after the warm READ (the seam fires pre-publish):
	// the DB rows go + the cache entry is wiped — the publish must skip.
	old := warmPrePublishSeam
	warmPrePublishSeam = func(p *ProbeWorker) {
		if _, err := db.Exec(`DELETE FROM probes WHERE sk = (SELECT sk FROM sensors WHERE id = 'm14r')`); err != nil {
			t.Error(err)
		}
		p.ResetStatsFor("m14r")
	}
	t.Cleanup(func() { warmPrePublishSeam = old })
	pw.warmStats(ctx)

	pw.statsMu.RLock()
	_, ok = pw.statsCache["m14r"]
	pw.statsMu.RUnlock()
	if ok {
		t.Fatal("warm republished a pre-clear series after the history clear (resurrected wiped history)")
	}
}

// TestM14CarryOverKeepsSameMsTwins pins part 2: the carry-over loop's
// thresholds must snapshot ONCE — re-evaluating lastTsMS per iteration
// dropped the second of two same-ms live probes (the first append moved
// the threshold past its twin; Windows timer ticks and PingNow+tick
// collisions make same-ms probes common).
// History: docs/DECISIONS.md -> m14-carryover-snapshot.
func TestM14CarryOverKeepsSameMsTwins(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "m14c", "m14c", "active")
	T := time.Now().UTC().Add(-time.Hour).UnixMilli()
	if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = 'm14c'), ?, 1.0, '127.0.0.1')`, T); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(db)
	// Two live probes landed during the warm read — same ms, both newer
	// than the DB row the warm read captured.
	live := &probeSeries{}
	live.append(probeEntry{ts: T/1000 + 1, tsMS: T + 1, rtt: 5})
	live.append(probeEntry{ts: T/1000 + 1, tsMS: T + 1, rtt: 6})
	pw.statsMu.Lock()
	pw.statsCache["m14c"] = live
	pw.statsMu.Unlock()

	pw.warmStats(context.Background())

	pw.statsMu.RLock()
	s := pw.statsCache["m14c"]
	var n int
	if s != nil {
		s.mu.RLock()
		n = s.len()
		s.mu.RUnlock()
	}
	pw.statsMu.RUnlock()
	if n != 3 {
		t.Fatalf("merged series holds %d entries, want 3 (DB row + both same-ms live twins — the dynamic threshold dropped the twin)", n)
	}
}

// ---- consolidated from stats_cancel_test.go ----
type cancelOnArmedDoneContext struct {
	context.Context
	mu    sync.Mutex
	armed bool
	once  sync.Once
	done  chan struct{}
}

func newCancelOnArmedDoneContext() *cancelOnArmedDoneContext {
	return &cancelOnArmedDoneContext{Context: context.Background(), done: make(chan struct{})}
}

func (c *cancelOnArmedDoneContext) arm() {
	c.mu.Lock()
	c.armed = true
	c.mu.Unlock()
}

func (c *cancelOnArmedDoneContext) Done() <-chan struct{} {
	c.mu.Lock()
	armed := c.armed
	c.mu.Unlock()
	if !armed {
		return nil
	}
	c.once.Do(func() { close(c.done) })
	return c.done
}

func (c *cancelOnArmedDoneContext) Err() error {
	select {
	case <-c.done:
		return context.Canceled
	default:
		return nil
	}
}

func TestWarmStatsCancelledDuringPublishQueryPublishesNothing(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "m9cancel", "m9cancel", "active")
	fcProbe(t, db, "m9cancel", time.Now().Add(-time.Minute), 5.0)

	ctx := newCancelOnArmedDoneContext()
	oldSeam := warmPrePublishSeam
	warmPrePublishSeam = func(*ProbeWorker) { ctx.arm() }
	t.Cleanup(func() { warmPrePublishSeam = oldSeam })

	pw := &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries), sensors: make(map[string]*ProbeState)}
	pw.warmStats(ctx)
	if len(pw.statsCache) != 0 {
		t.Fatalf("cancellation during publish QueryContext published %d series, want 0", len(pw.statsCache))
	}

	pw = &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries), sensors: make(map[string]*ProbeState)}
	pw.warmStats(context.Background())
	if len(pw.statsCache) != 1 {
		t.Fatalf("live-context control published %d series, want 1", len(pw.statsCache))
	}
}

// ---- consolidated from stats_reset_isolation_test.go ----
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

// ---- consolidated from warm_len_race_test.go ----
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
