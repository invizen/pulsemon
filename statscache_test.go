package main

import (
	"context"
	"math"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"pulsemon/internal/store"
)

// testNowUnix is a fixed reference time (epoch seconds) so the differential
// test compares the DB aggregation and the in-memory path against the SAME
// "now" instead of racing the wall clock. Divisible by 60 keeps the sparkline
// bucket math on clean minute boundaries.
const testNowUnix int64 = 1750000380

// closeEnough is the float tolerance for comparing an in-memory aggregate to
// its SQL counterpart (they should be bit-identical, but float summation order
// can differ by a rounding ulp, so give it a hair of slack).
func closeEnough(a, b float64) bool { return absF(a-b) < 1e-6 }

func absF(v float64) float64 {
	if v < 0 {
		return -v
	}
	return v
}

// seedStatsSensor inserts a sensor with a rich, deterministic probe history:
// a 120-probe "recent" block spanning the last 1h (30s apart, known RTT
// pattern, 12 losses) plus a 10-probe "old" block ~12h back (all successful).
// This exercises every stats field: the 60-probe window (last 60 recent), the
// 1h window (all 120 recent), the 24h window (all 130), and the sparkline.
func seedStatsSensor(t *testing.T, db *store.Store, id string) {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 30, 1000, 25, 4, 3, 'active', 'up', ?)`,
		id, id, now); err != nil {
		t.Fatalf("insert sensor %s: %v", id, err)
	}
	// Recent block: 120 probes, newest at testNowUnix, 30s apart.
	for i := 0; i < 120; i++ {
		ts := time.Unix(testNowUnix-int64(119-i)*30, 0).UnixMilli()
		var val any
		if i%10 != 7 { // 12 losses at i=7,17,...,117
			val = 10 + float64(i%5) // RTT 10..14ms, deterministic
		}
		if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?, '127.0.0.1')", id, ts, val); err != nil {
			t.Fatalf("insert recent probe %s#%d: %v", id, i, err)
		}
	}
	// Old block: 10 probes ~12h back, 10min apart, all successful RTT 100.
	for i := 0; i < 10; i++ {
		ts := time.Unix(testNowUnix-43200-int64(i)*600, 0).UnixMilli()
		if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?, '127.0.0.1')", id, ts, 100.0); err != nil {
			t.Fatalf("insert old probe %s#%d: %v", id, i, err)
		}
	}
}

// readSeries mirrors the in-memory warm-up: the sensor's probe history as an
// oldest-first []probeEntry, loaded from the DB (last 60 per sensor UNION the
// 24h window — the exact set the live series holds).
func readSeries(t *testing.T, db *store.Store, id string) []probeEntry {
	t.Helper()
	rows, err := db.Query(`SELECT sk, ts_ms, rtt_ms FROM (
		SELECT sk, ts_ms, rtt_ms,
		       ROW_NUMBER() OVER (PARTITION BY sk ORDER BY ts_ms DESC) AS rn
		FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?)
	) WHERE rn <= 60
	UNION
	SELECT sk, ts_ms, rtt_ms FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?) AND ts_ms >= ?
	ORDER BY sk, ts_ms`,
		id, id, time.Unix(testNowUnix-retentionSeconds, 0).UnixMilli())
	if err != nil {
		t.Fatalf("readSeries query: %v", err)
	}
	defer rows.Close()
	var out []probeEntry
	for rows.Next() {
		var sid int64
		var tsMS int64
		var rtt *float64
		if err := rows.Scan(&sid, &tsMS, &rtt); err != nil {
			t.Fatalf("readSeries scan: %v", err)
		}
		e := probeEntry{ts: tsMS / 1000, rtt: float32(math.NaN())}
		if rtt != nil {
			e.rtt = float32(*rtt)
		}
		out = append(out, e)
	}
	return out
}

// sqlStats is the REFERENCE aggregation: the four pre-v0.1.18 queries
// (60-probe window, 1h loss/avg, 24h uptime, 1h sparkline) run against the DB,
// with the time windows anchored to testNowUnix (epoch-based, the same window
// semantics the in-memory path uses). This is the independent computation the
// in-memory path must reproduce field-for-field.
func sqlStats(t *testing.T, db *store.Store, id string) *SensorStats {
	t.Helper()
	var st SensorStats

	// (1) 60-probe window: total, lost, recent(30, newest first), rtt stats.
	const q1 = `SELECT rtt_ms, COUNT(*) OVER (), SUM(CASE WHEN rtt_ms IS NULL THEN 1 ELSE 0 END) OVER (),
		ROW_NUMBER() OVER (ORDER BY ts_ms DESC)
		FROM (SELECT rtt_ms, ts_ms FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?) ORDER BY ts_ms DESC LIMIT 60)`
	var min, max, sum float64
	have := false
	r1, err := db.Query(q1, id)
	if err != nil {
		t.Fatalf("q1: %v", err)
	}
	defer r1.Close()
	for r1.Next() {
		var rtt *float64
		var rn int64
		if err := r1.Scan(&rtt, &st.Total, &st.LostCount, &rn); err != nil {
			t.Fatalf("q1 scan: %v", err)
		}
		if rn <= 30 {
			if rtt != nil {
				// Round like the API does (rttToOpt): the reference must
				// compare against the rounded wire values.
				st.Recent = append(st.Recent, optF(roundRTT(*rtt)))
			} else {
				st.Recent = append(st.Recent, optF(math.NaN()))
			}
		}
		if rtt != nil {
			v := *rtt
			if !have {
				min, max, have = v, v, true
			} else {
				if v < min {
					min = v
				}
				if v > max {
					max = v
				}
			}
			sum += v
			if st.RTTLast == nil {
				l := roundRTT(v)
				st.RTTLast = &l
			}
		}
	}
	if st.Total > 0 {
		st.LossPct = float64(st.LostCount) / float64(st.Total) * 100
	}
	if have {
		// Round at the exit, like computeSensorStats: raw values feed
		// min/max/sum, the response gets 1µs-rounded values.
		mn, mx, avg := roundRTT(min), roundRTT(max), roundRTT(sum/float64(st.Total-st.LostCount))
		st.RTTMin, st.RTTMax, st.RTTAvg = &mn, &mx, &avg
	}

	// (2) Past-hour loss % + avg RTT (epoch cutoff = testNowUnix - 3600).
	// manual = 0: the in-memory path excludes "Pulse Now" rows from every
	// loss/uptime aggregate — the
	// 60-probe window above (q1) deliberately does not, because it reads
	// the raw history.
	var h1, l1 int
	var h1avg *float64
	hcutoff := time.Unix(testNowUnix-3600, 0).UnixMilli()
	if err := db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(rtt_ms IS NULL), 0), AVG(rtt_ms)
		FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?) AND manual = 0 AND ts_ms >= ?`, id, hcutoff).Scan(&h1, &l1, &h1avg); err != nil {
		t.Fatalf("q2: %v", err)
	}
	if h1 > 0 {
		st.HourLossPct = float64(l1) / float64(h1) * 100
		if h1avg != nil {
			a := roundRTT(*h1avg)
			st.HourRTTAvg = &a
		}
	}

	// (3) 24h uptime (epoch cutoff = testNowUnix - 86400), scheduled rows
	// only (manual exclusion — see q2).
	var d24, l24 int
	dcutoff := time.Unix(testNowUnix-retentionSeconds, 0).UnixMilli()
	if err := db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(rtt_ms IS NULL), 0)
		FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?) AND manual = 0 AND ts_ms >= ?`, id, dcutoff).Scan(&d24, &l24); err != nil {
		t.Fatalf("q3: %v", err)
	}
	if d24 > 0 {
		st.Uptime24h = float64(d24-l24) / float64(d24) * 100
	}

	// (3b) Status window: last statusWindow SCHEDULED probes (manual = 0,
	// mirroring deriveStatus), loss count + %.
	st.StatusWindowSize = statusWindow
	var swTotal, swLost int
	if err := db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(rtt_ms IS NULL), 0)
		FROM (SELECT rtt_ms FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?) AND manual = 0 ORDER BY ts_ms DESC LIMIT ?)`,
		id, statusWindow).Scan(&swTotal, &swLost); err != nil {
		t.Fatalf("q3b: %v", err)
	}
	st.StatusLostCount = swLost
	if swTotal > 0 {
		st.StatusLossPct = float64(swLost) / float64(swTotal) * 100
	}

	// (4) Past-1-hour sparkline: 60 one-minute buckets, min RTT per bucket.
	st.Hour = make([]optF, 60)
	for i := range st.Hour {
		st.Hour[i] = -2
	}
	r4, err := db.Query(`SELECT (ts_ms / 60000) * 60 AS bucket, MIN(rtt_ms)
		FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?) AND manual = 0 AND ts_ms >= ? GROUP BY bucket`, id, hcutoff)
	if err != nil {
		t.Fatalf("q4: %v", err)
	}
	defer r4.Close()
	nowMin := testNowUnix / 60 * 60
	for r4.Next() {
		var bucket int64
		var minRTT *float64
		if err := r4.Scan(&bucket, &minRTT); err != nil {
			t.Fatalf("q4 scan: %v", err)
		}
		pos := 59 - int((nowMin-bucket)/60)
		if pos < 0 || pos > 59 {
			continue
		}
		if minRTT != nil {
			st.Hour[pos] = optF(roundRTT(*minRTT))
		} else {
			// Probes existed in the bucket, all lost: production maps
			// that to null, overriding the -2 sentinel above.
			st.Hour[pos] = optF(math.NaN())
		}
	}

	if st.Total == 0 {
		return nil
	}
	return &st
}

// compareStats asserts two SensorStats are field-for-field equal (within the
// float tolerance). The -2 sentinel and nil are distinct in the sparkline and
// are compared as such.
func compareStats(t *testing.T, label string, got, want *SensorStats) {
	t.Helper()
	if (got == nil) != (want == nil) {
		t.Fatalf("%s: nil mismatch (got %v, want %v)", label, got != nil, want != nil)
	}
	if got == nil {
		return
	}
	if got.Total != want.Total {
		t.Errorf("%s: Total = %d, want %d", label, got.Total, want.Total)
	}
	if got.LostCount != want.LostCount {
		t.Errorf("%s: LostCount = %d, want %d", label, got.LostCount, want.LostCount)
	}
	if !closeEnough(got.LossPct, want.LossPct) {
		t.Errorf("%s: LossPct = %v, want %v", label, got.LossPct, want.LossPct)
	}
	ptrEq := func(name string, a, b *float64) {
		if (a == nil) != (b == nil) {
			t.Errorf("%s: %s nil mismatch", label, name)
			return
		}
		if a != nil && !closeEnough(*a, *b) {
			t.Errorf("%s: %s = %v, want %v", label, name, *a, *b)
		}
	}
	ptrEq("RTTLast", got.RTTLast, want.RTTLast)
	ptrEq("RTTMin", got.RTTMin, want.RTTMin)
	ptrEq("RTTAvg", got.RTTAvg, want.RTTAvg)
	ptrEq("RTTMax", got.RTTMax, want.RTTMax)
	ptrEq("HourRTTAvg", got.HourRTTAvg, want.HourRTTAvg)
	if !closeEnough(got.HourLossPct, want.HourLossPct) {
		t.Errorf("%s: HourLossPct = %v, want %v", label, got.HourLossPct, want.HourLossPct)
	}
	if !closeEnough(got.Uptime24h, want.Uptime24h) {
		t.Errorf("%s: Uptime24h = %v, want %v", label, got.Uptime24h, want.Uptime24h)
	}
	if got.StatusWindowSize != want.StatusWindowSize {
		t.Errorf("%s: StatusWindowSize = %d, want %d", label, got.StatusWindowSize, want.StatusWindowSize)
	}
	if got.StatusLostCount != want.StatusLostCount {
		t.Errorf("%s: StatusLostCount = %d, want %d", label, got.StatusLostCount, want.StatusLostCount)
	}
	if !closeEnough(got.StatusLossPct, want.StatusLossPct) {
		t.Errorf("%s: StatusLossPct = %v, want %v", label, got.StatusLossPct, want.StatusLossPct)
	}
	// Recent: newest-first, first 30.
	if len(got.Recent) != len(want.Recent) {
		t.Errorf("%s: Recent len = %d, want %d", label, len(got.Recent), len(want.Recent))
	}
	for i := range want.Recent {
		if isOptNaN(got.Recent[i]) != isOptNaN(want.Recent[i]) {
			t.Errorf("%s: Recent[%d] null mismatch", label, i)
			continue
		}
		if !isOptNaN(got.Recent[i]) && !closeEnough(float64(got.Recent[i]), float64(want.Recent[i])) {
			t.Errorf("%s: Recent[%d] = %v, want %v", label, i, got.Recent[i], want.Recent[i])
		}
	}
	// Hour sparkline: 60 buckets; -2 sentinel and null are distinct.
	if len(got.Hour) != len(want.Hour) {
		t.Fatalf("%s: Hour len = %d, want %d", label, len(got.Hour), len(want.Hour))
	}
	for i := range want.Hour {
		gv, gw := got.Hour[i], want.Hour[i]
		if isOptNaN(gv) != isOptNaN(gw) {
			t.Errorf("%s: Hour[%d] null mismatch", label, i)
			continue
		}
		if isOptNaN(gv) {
			continue
		}
		if !closeEnough(float64(gv), float64(gw)) {
			t.Errorf("%s: Hour[%d] = %v, want %v", label, i, gv, gw)
		}
	}
}

// TestComputeSensorStatsMatchesSQL is the differential test at the heart of
// v0.1.18: on identical probe data, the in-memory computeSensorStats must
// reproduce the four-query DB aggregation field-for-field. If the cache ever
// diverges from the DB, this fails.
func TestComputeSensorStatsMatchesSQL(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "stats.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	seedStatsSensor(t, db, "rich")

	// sparse: a young sensor — 5 probes in the last ~90s (mostly no-data
	// sparkline minutes; exercises the -2 sentinel path).
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('sparse', 'sparse', '127.0.0.1', 30, 1000, 25, 4, 3, 'active', 'up', ?)`, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sparse sensor: %v", err)
	}
	for i := 0; i < 5; i++ {
		ts := time.Unix(testNowUnix-int64(90-15*i), 0).UnixMilli()
		var val any
		if i%2 == 0 {
			val = float64(20 + i)
		}
		if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?, '127.0.0.1')", "sparse", ts, val); err != nil {
			t.Fatalf("insert sparse: %v", err)
		}
	}

	// all-lost-hour: 12 lost probes in the last hour, plus 20 successful ones
	// ~10h back. HourRTTAvg must be nil (all-hour lost, not NaN) and 24h
	// uptime must reflect the 20 good probes, not the 1h window.
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('all-lost-hour', 'all-lost-hour', '127.0.0.1', 30, 1000, 25, 4, 3, 'active', 'up', ?)`, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert all-lost sensor: %v", err)
	}
	for i := 0; i < 12; i++ {
		ts := time.Unix(testNowUnix-int64(1800-120*i), 0).UnixMilli()
		if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, NULL, '127.0.0.1')", "all-lost-hour", ts); err != nil {
			t.Fatalf("insert all-lost recent: %v", err)
		}
	}
	for i := 0; i < 20; i++ {
		ts := time.Unix(testNowUnix-36000-int64(i)*180, 0).UnixMilli()
		if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?, '127.0.0.1')", "all-lost-hour", ts, 55.0); err != nil {
			t.Fatalf("insert all-lost old: %v", err)
		}
	}

	for _, id := range []string{"rich", "sparse", "all-lost-hour"} {
		t.Run(id, func(t *testing.T) {
			want := sqlStats(t, db, id)
			entries := readSeries(t, db, id)
			// Brute-force 24h recount anchored at testNowUnix — the same
			// window the SQL reference uses (production passes the series'
			// incremental counters instead; the round-trip test covers that
			// path with the newest row at testNowUnix). Manual rows are
			// excluded: the counters (and the SQL reference) skip them
			total24, lost24 := 0, 0
			for _, e := range entries {
				if !e.manual && e.ts >= testNowUnix-86400 {
					total24++
					if isLost(e.rtt) {
						lost24++
					}
				}
			}
			got := computeSensorStats(entries, testNowUnix, total24, lost24)
			compareStats(t, id, got, want)
		})
	}
}

// TestGetStatsRoundTrip feeds the cache via recordProbe (the live write path)
// and checks GetStats returns what the DB aggregation says — proving the
// append-then-read path (not just the warm-up read) is correct.
func TestGetStatsRoundTrip(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "rt.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	seedStatsSensor(t, db, "rt")

	pw := &ProbeWorker{
		sensors:    make(map[string]*ProbeState),
		loops:      make(map[string]context.CancelFunc),
		db:         db,
		statsCache: make(map[string]*probeSeries),
	}
	// Live state: recordProbe refuses to create a series for an id that is
	// not in pw.sensors (the deleted-sensor guard).
	pw.sensors["rt"] = &ProbeState{id: "rt"}
	for _, e := range readSeries(t, db, "rt") {
		pw.recordProbe("rt", e)
	}
	// statsFor (not GetStats) so the time windows anchor to the test's fixed
	// testNowUnix, matching the DB reference — GetStats would anchor to the
	// wall clock (2026) while the synthetic data is at testNowUnix (2025).
	got := pw.statsFor("rt", testNowUnix)
	want := sqlStats(t, db, "rt")
	compareStats(t, "roundtrip", got, want)
}

// TestManualPulseExcludedFromAggregates locks the manual-pulse
// contract: a LOST "Pulse Now" row stays in the 60-probe inspector
// window (it reads the raw history) but is excluded from every loss/uptime
// aggregate — 1h loss/avg, status window, 24h counters, sparkline — so a
// diagnostic click can never make a healthy sensor show packet loss.
func TestManualPulseExcludedFromAggregates(t *testing.T) {
	pw := &ProbeWorker{
		sensors:    make(map[string]*ProbeState),
		loops:      make(map[string]context.CancelFunc),
		statsCache: make(map[string]*probeSeries),
	}
	pw.sensors["m1"] = &ProbeState{id: "m1"} // live state: recordProbe requires it
	// 30 good scheduled probes ending 90s before the anchor, 5s apart.
	for i := 0; i < 30; i++ {
		pw.recordProbe("m1", probeEntry{ts: testNowUnix - 90 - int64(29-i)*5, rtt: 10})
	}
	// One LOST manual pulse at the anchor: the newest entry, and the ONLY
	// entry in its minute (the last scheduled probe is 90s older).
	pw.recordProbe("m1", probeEntry{ts: testNowUnix, rtt: float32(math.NaN()), manual: true})

	got := pw.statsFor("m1", testNowUnix)
	if got == nil {
		t.Fatal("statsFor: nil, want stats")
	}
	// 60-probe inspector window: the manual row IS in the raw history.
	if got.Total != 31 {
		t.Errorf("Total = %d, want 31 (manual row stays in the inspector window)", got.Total)
	}
	if got.LostCount != 1 {
		t.Errorf("LostCount = %d, want 1 (the inspector window reads raw history)", got.LostCount)
	}
	// 1h loss/avg: the manual loss is excluded.
	if got.HourLossPct != 0 {
		t.Errorf("HourLossPct = %v, want 0 (a manual loss must not count toward the 1h aggregate)", got.HourLossPct)
	}
	// 24h uptime: the incremental counters skip manual rows.
	if got.Uptime24h != 100 {
		t.Errorf("Uptime24h = %v, want 100 (manual rows are never in the 24h counters)", got.Uptime24h)
	}
	// Status window: mirrors deriveStatus (scheduled probes only), skipped in
	// BOTH numerator and denominator.
	if got.StatusLostCount != 0 || got.StatusLossPct != 0 {
		t.Errorf("status window = %d lost / %v%%, want 0/0 (the badge derives from scheduled probes only)", got.StatusLostCount, got.StatusLossPct)
	}
	// Sparkline: the pulse's minute holds only the manual loss → "no data"
	// (-2 sentinel), NOT "all lost" (null).
	nowMin := testNowUnix / 60 * 60
	pos := 59 - int((nowMin-(testNowUnix/60*60))/60)
	if isOptNaN(got.Hour[pos]) {
		t.Error("sparkline current minute = null (all-lost) — the manual loss leaked into the sparkline; want the -2 no-data sentinel")
	} else if float64(got.Hour[pos]) != -2 {
		t.Errorf("sparkline current minute = %v, want the -2 no-data sentinel", got.Hour[pos])
	}
}

// TestStatusWindowMirrorsDeriveStatusWithManualPulse locks the
// status-window contract: the status window is the last statusWindow SCHEDULED probes
// (skipping manual), mirroring recentFromCache / deriveStatus EXACTLY — not
// "the last statusWindow raw entries with manual skipped", which shrinks the
// window below statusWindow after a Pulse Now and reads a different number
// than the badge. Scenario: a LOST manual pulse is the newest entry, and the
// 7th-newest scheduled probe is a loss.
//
//   - fixed (8 scheduled):  S1..S8, one loss  -> 1/8  = 12.5%
//   - raw-skip (8 raw):    manual+S1..S7, skip manual -> 1/7 = 14.3%
//
// A regressed implementation fails this test (14.3% != 12.5%).
func TestStatusWindowMirrorsDeriveStatusWithManualPulse(t *testing.T) {
	pw := &ProbeWorker{
		sensors:    make(map[string]*ProbeState),
		loops:      make(map[string]context.CancelFunc),
		statsCache: make(map[string]*probeSeries),
	}
	pw.sensors["sw"] = &ProbeState{id: "sw"} // live state: recordProbe requires it
	// 10 scheduled probes, 5s apart, newest at now-60. i=0 is the newest
	// scheduled (S1); i=6 is S7 — the loss.
	for i := 0; i < 10; i++ {
		rtt := float32(10)
		if i == 6 {
			rtt = float32(math.NaN()) // S7 = a loss
		}
		pw.recordProbe("sw", probeEntry{ts: testNowUnix - 60 - int64(i)*5, rtt: rtt})
	}
	// A LOST manual pulse at the anchor: the newest entry overall.
	pw.recordProbe("sw", probeEntry{ts: testNowUnix, rtt: float32(math.NaN()), manual: true})

	got := pw.statsFor("sw", testNowUnix)
	if got == nil {
		t.Fatal("statsFor: nil, want stats")
	}
	// The status window is the 8 newest SCHEDULED probes (S1..S8); S7 is the
	// loss -> 1/8 = 12.5%. A raw-window read would take the last 8 RAW
	// entries (manual + S1..S7), skip the manual, and land on 1/7 = 14.3%.
	if got.StatusLostCount != 1 {
		t.Errorf("StatusLostCount = %d, want 1", got.StatusLostCount)
	}
	if got.StatusLossPct != 100.0/8 {
		t.Errorf("StatusLossPct = %v, want %v (1/8, the 8-scheduled window the badge uses; 14.3%% is the shrunken 1/7 raw window)", got.StatusLossPct, 100.0/8)
	}
}

// TestSeriesEviction locks the retention rule: the series holds exactly the
// union of the last 60 probes and the 24h window.
func TestSeriesEviction(t *testing.T) {
	// Fast sensor, 1s apart: 100 entries all within 24h, so the 24h window
	// (100) dominates the last-60 (60) — all 100 kept.
	var fast probeSeries
	for i := 0; i < 100; i++ {
		fast.append(probeEntry{ts: testNowUnix - int64(100-i), rtt: 10})
	}
	if got := fast.len(); got != 100 {
		t.Errorf("fast: len = %d, want 100 (all within 24h)", got)
	}

	// Slow sensor, 1h apart: 61 entries spanning 61h. The last-60 window
	// dominates; the oldest (>24h, beyond the last 60) is evicted -> 60 kept.
	var slow probeSeries
	for i := 0; i < 61; i++ {
		slow.append(probeEntry{ts: testNowUnix - int64(61-1-i)*3600, rtt: 10})
	}
	if got := slow.len(); got != 60 {
		t.Errorf("slow: len = %d, want 60 (last-60 window dominates)", got)
	}
	// The oldest surviving entry is exactly 59h old (the newest 60 probes).
	if got := slow.raw[slow.rawStart].ts; got != testNowUnix-int64(59)*3600 {
		t.Errorf("slow: oldest kept ts = %d, want %d", got, testNowUnix-59*3600)
	}
}

// TestClearHistoryInvalidatesCache confirms ResetStatsFor empties one sensor's
// series (the clear-history endpoint relies on this) without touching others.
func TestClearHistoryInvalidatesCache(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "clr.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	seedStatsSensor(t, db, "a")
	seedStatsSensor(t, db, "b")

	pw := &ProbeWorker{
		sensors:    make(map[string]*ProbeState),
		loops:      make(map[string]context.CancelFunc),
		db:         db,
		statsCache: make(map[string]*probeSeries),
	}
	// Live state: recordProbe refuses to create a series for an id that is
	// not in pw.sensors (the deleted-sensor guard).
	pw.sensors["a"] = &ProbeState{id: "a"}
	pw.sensors["b"] = &ProbeState{id: "b"}
	for _, e := range readSeries(t, db, "a") {
		pw.recordProbe("a", e)
	}
	for _, e := range readSeries(t, db, "b") {
		pw.recordProbe("b", e)
	}
	if pw.GetStats("a") == nil || pw.GetStats("b") == nil {
		t.Fatal("both sensors should have stats before clear")
	}
	pw.ResetStatsFor("a")
	if pw.GetStats("a") != nil {
		t.Error("ResetStatsFor(a): stats still present, want nil")
	}
	if pw.GetStats("b") == nil {
		t.Error("ResetStatsFor(a): sensor b's stats were wiped too")
	}
}

// TestRecordProbeConcurrent locks the stats-cache concurrency contract: many
// writers calling recordProbe for the SAME sensor interleaved with readers
// calling statsFor/snapshot must stay race-free. recordProbe holds
// statsMu.Lock() across read-create-append, and statsFor takes the snapshot
// under RLock(), so an append can never overlap a snapshot — even though
// probeSeries carries no lock of its own. Run with -race: a regression that
// let append and snapshot run concurrently (or that dropped the lock around
// append) fails here.
func TestRecordProbeConcurrent(t *testing.T) {
	pw := &ProbeWorker{
		sensors:    make(map[string]*ProbeState),
		loops:      make(map[string]context.CancelFunc),
		db:         nil,
		statsCache: make(map[string]*probeSeries),
	}
	pw.sensors["hot"] = &ProbeState{id: "hot"} // live state: recordProbe requires it
	const writers, readsPerWriter = 16, 500
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < readsPerWriter; i++ {
				ts := testNowUnix + int64(w*readsPerWriter+i)
				rtt := float32(math.NaN())
				if i%4 != 3 {
					rtt = float32(5 + i%20)
				}
				pw.recordProbe("hot", probeEntry{ts: ts, rtt: rtt})
				if i%8 == 0 {
					// Reader path interleaved with the writers, same series.
					_ = pw.statsFor("hot", testNowUnix+100000)
				}
			}
		}(w)
	}
	wg.Wait()
	got := pw.statsFor("hot", testNowUnix+100000)
	if got == nil {
		t.Fatal("statsFor after concurrent writes: nil, want stats")
	}
	// Total is the 60-probe window count (computeSensorStats caps it); 8000
	// entries were written, so the window must be full. A data race on the
	// shared series surfaces under -race, not as a count off-by — this check
	// just guards against the series ending up empty/truncated.
	if got.Total != 60 {
		t.Errorf("Total = %d, want 60 (full window after %d writes)", got.Total, writers*readsPerWriter)
	}
}

// TestSeriesCountersTrackRecount locks the incremental 24h counters
// (total24/lost24) against a brute-force recount at EVERY append: a 1h-interval
// sensor (so the last-60 tail holds entries OLDER than 24h — they must stay in
// the series but drop out of the counters), a 1/3 loss pattern, and 6000
// appends (enough to force the compaction path, rawStart >= 4096, several
// times). Any drift in append's bookkeeping — a double-decrement on evict, a
// missed aging-out, a compaction index bug — surfaces as a divergence at some
// step. The recount covers BOTH tiers: the raw entries inside the 24h window
// plus the live minute buckets (a folded raw entry moves from one tier to the
// other without leaving the window, so it must be counted in exactly one).
func TestSeriesCountersTrackRecount(t *testing.T) {
	var s probeSeries
	const total = 6000
	for i := 0; i < total; i++ {
		// 1h-interval sensor: entry i is (total-1-i) hours old.
		ts := testNowUnix - int64(total-1-i)*3600
		var rtt = float32(math.NaN())
		if i%3 != 2 {
			rtt = float32(10 + i%50)
		}
		s.append(probeEntry{ts: ts, rtt: rtt})
		// Brute-force recount: live entries inside the 24h window, anchored
		// at the NEWEST entry (the same anchor append's cutoff uses).
		newest := s.raw[len(s.raw)-1].ts
		cutoff := newest - retentionSeconds
		wantT, wantL := 0, 0
		for _, e := range s.raw[s.rawStart:] {
			if !e.manual && e.ts >= cutoff {
				wantT++
				if isLost(e.rtt) {
					wantL++
				}
			}
		}
		for i := s.bucketStart; i < len(s.buckets); i++ {
			if s.buckets[i].minute >= cutoff {
				wantT += int(s.buckets[i].total)
				wantL += int(s.buckets[i].lost)
			}
		}
		if s.total24 != wantT || s.lost24 != wantL {
			t.Fatalf("after append %d: counters total24/lost24 = %d/%d, recount %d/%d", i, s.total24, s.lost24, wantT, wantL)
		}
	}
	// End state: the 1h-interval series holds exactly the last-60 tail
	// (60h span); only the newest 24 are inside the 24h window.
	if s.len() != 60 {
		t.Fatalf("len = %d, want 60 (last-60 tail)", s.len())
	}
	if s.total24 != 25 {
		// Hourly cadence: ages 0,1,...,24h are all >= newest-24h (the
		// boundary is inclusive) — 25 entries, not 24.
		t.Fatalf("total24 = %d, want 25 (entries older than 24h are kept by the 60-probe rule but must not count)", s.total24)
	}
}

// ---- consolidated from n1_cache_keys_test.go ----

// Review n1: DNS names are case-insensitive, but dnsResolver and certTracker
// keyed their caches on the RAW target — "Router.Local" and "router.local"
// duplicated singleflight calls, DNS cache entries and cert-tracker state.
// The fix normalizes both key spaces (redirectPins already lowercased).
// History: docs/DECISIONS.md -> n-batch-20261214-n1-cache-keys

func TestN1DNSCacheKeyCaseInsensitive(t *testing.T) {
	d := newDNSResolver()
	var calls int32
	var mu sync.Mutex
	seen := map[string]bool{}
	d.resolve = func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		mu.Lock()
		calls++
		seen[strings.ToLower(host)] = true
		mu.Unlock()
		return &net.IPAddr{IP: net.ParseIP("10.0.0.1")}, nil
	}
	for _, target := range []string{"Router.LOCAL", "router.local", "ROUTER.local"} {
		ip, err := d.resolveICMP(context.Background(), target)
		if err != nil {
			t.Fatal(err)
		}
		if !ip.Equal(net.ParseIP("10.0.0.1")) {
			t.Fatalf("resolveICMP(%q): got %v", target, ip)
		}
	}
	// One resolution for all three spellings: the first lookup populates,
	// the other two are cache hits (singleflight + cache share the key).
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Errorf("resolve called %d times for 3 case-variants, want 1 (cache keys must be case-normalized)", calls)
	}
	if len(seen) != 1 {
		t.Errorf("resolver saw %d distinct lowercased hosts, want 1", len(seen))
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if len(d.cache) != 1 {
		t.Errorf("cache holds %d entries for one name, want 1", len(d.cache))
	}
}

func TestN1CertTrackerKeyLowercased(t *testing.T) {
	src := readSource(t, "http.go")
	// Both hostKey construction sites (fresh-handshake read + cert write)
	// must wrap the scheme://host key in strings.ToLower.
	if n := strings.Count(src, "strings.ToLower(req.URL.Scheme + \"://\" + req.URL.Host)"); n != 2 {
		t.Errorf("http.go has %d lowercased hostKey sites, want 2 (read + write) — a raw key re-splits the cert cache by host case (n1)", n)
	}
	if strings.Contains(src, "hostKey := req.URL.Scheme + \"://\" + req.URL.Host\n") {
		t.Error("http.go still builds a hostKey without strings.ToLower (n1)")
	}
}
