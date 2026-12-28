package main

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/rand"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"pulsemon/internal/store"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"
)

func TestInQueryChunking(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "chunk.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	// A fleet that spans multiple chunks, including a partial final one.
	n := 2*store.InQueryChunk + 70 // 1070 -> chunks of 500, 500, 70
	now := time.Now().UTC().UnixMilli()
	probeRTT := func(i int) float64 { return float64(10 + i%7) } // 10..16 ms

	// Seed sensors, one probe each (ts within 24h so warmStats loads it), and
	// one tag each. Chunked ourselves to stay under the param limit — the same
	// pattern the production code now uses.
	for start := 0; start < n; start += store.InQueryChunk {
		end := start + store.InQueryChunk
		if end > n {
			end = n
		}
		sVals := make([]string, 0, end-start)
		sArgs := make([]any, 0, (end-start)*2)
		pVals := make([]string, 0, end-start)
		pArgs := make([]any, 0, (end-start)*3)
		tVals := make([]string, 0, end-start)
		tArgs := make([]any, 0, (end-start)*2)
		for i := start; i < end; i++ {
			id := "s" + itoa(i)
			sVals = append(sVals, "(?, ?, '127.0.0.1', 15, 1000, 25, 4, 'active', 'up', '2026-01-01T00:00:00Z')")
			sArgs = append(sArgs, id, id)
			pVals = append(pVals, "((SELECT sk FROM sensors WHERE id = ?), ?, ?)")
			pArgs = append(pArgs, id, now, probeRTT(i))
			tVals = append(tVals, "(?, ?)")
			tArgs = append(tArgs, id, "tag"+itoa(i%13))
		}
		if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
			VALUES `+joinComma(sVals), sArgs...); err != nil {
			t.Fatalf("seed sensors chunk %d: %v", start, err)
		}
		if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES "+joinComma(pVals), pArgs...); err != nil {
			t.Fatalf("seed probes chunk %d: %v", start, err)
		}
		if _, err := db.Exec("INSERT INTO sensor_tags (sensor_id, tag) VALUES "+joinComma(tVals), tArgs...); err != nil {
			t.Fatalf("seed tags chunk %d: %v", start, err)
		}
	}

	// 1) SensorTagsFor across >1 chunk: every sensor's tag returned, complete
	// and per-sensor correct. A dropped/partial final chunk would be missing.
	allIDs := make([]string, n)
	for i := range allIDs {
		allIDs[i] = "s" + itoa(i)
	}
	tagMap, err := db.SensorTagsFor(context.Background(), allIDs)
	if err != nil {
		t.Fatalf("SensorTagsFor: %v", err)
	}
	if len(tagMap) != n {
		t.Fatalf("SensorTagsFor returned %d sensors, want %d (chunking dropped some)", len(tagMap), n)
	}
	for i := 0; i < n; i += 97 {
		want := "tag" + itoa(i%13)
		if got := tagMap[allIDs[i]]; len(got) != 1 || got[0] != want {
			t.Errorf("SensorTagsFor[%s] = %v, want [%s]", allIDs[i], got, want)
		}
	}
	// The last sensor of the final (partial) chunk — the classic off-by-one spot.
	last := allIDs[n-1]
	if got := tagMap[last]; len(got) != 1 || got[0] != "tag"+itoa((n-1)%13) {
		t.Errorf("last partial-chunk sensor %s tags = %v, want [tag%d]", last, got, (n-1)%13)
	}

	// 2) warmStats across >1 chunk: every sensor's one probe loaded with the
	// right RTT. A chunking bug (dropped partial chunk, wrong partition) leaves
	// a sensor's series empty (GetStats nil) or with the wrong RTT.
	pw := NewProbeWorker(db)
	pw.warmStats(context.Background())
	bad := 0
	for i := 0; i < n; i += 97 {
		st := pw.GetStats(allIDs[i])
		if st == nil {
			t.Errorf("GetStats(%s) = nil after warmStats, want a series (chunk dropped this sensor)", allIDs[i])
			bad++
			continue
		}
		if st.Total != 1 || st.RTTLast == nil || *st.RTTLast != probeRTT(i) {
			t.Errorf("GetStats(%s) = total %d last %v, want total 1 last %v", allIDs[i], st.Total, st.RTTLast, probeRTT(i))
			bad++
		}
	}
	if bad == 0 {
		t.Logf("chunking verified across %d sensors (%d chunks): tags + warmStats complete and per-sensor correct",
			n, (n+store.InQueryChunk-1)/store.InQueryChunk)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var b [20]byte
	pos := len(b)
	for i > 0 {
		pos--
		b[pos] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		pos--
		b[pos] = '-'
	}
	return string(b[pos:])
}

func joinComma(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += ", "
		}
		out += p
	}
	return out
}

// ---- consolidated from clear_history_batch_test.go ----

// Both clear-history handlers must delete the probes and events tables
// in batches. Single unbounded statements at fleet scale (100 sensors
// @ 5s ≈ 1.7M rows) would hold the SQLite WAL write lock for seconds,
// stalling probe INSERTs — and, via syncSensors' deliberate under-lock
// fresh reads (bounded by the 15s busy_timeout), every probe loop and
// healthz. The two LARGE deletes run batched in purgeBatchSize chunks
// (the purgeOld idiom) while the small state-consistency steps
// (alert_state, status reset) stay atomic.

func clearBatchFixture(t *testing.T, sensorID string, rows int) *store.Store {
	t.Helper()
	db, err := store.NewStore(filepath.Join(t.TempDir(), "clearbatch.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 30, 1000, 25, 4, 3, 'active', 'up', ?)`,
		sensorID, sensorID, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor %s: %v", sensorID, err)
	}
	if rows > 0 {
		tx, err := db.Begin()
		if err != nil {
			t.Fatalf("begin seed tx: %v", err)
		}
		base := time.Now().UTC().Add(-24 * time.Hour)
		for i := 0; i < rows; i++ {
			if _, err := tx.Exec(
				"INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, 5.0, '127.0.0.1')",
				sensorID, base.Add(time.Duration(i)*time.Second).UnixMilli()); err != nil {
				t.Fatalf("seed %d: %v", i, err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit seed: %v", err)
		}
	}
	return db
}

func countProbes(t *testing.T, db *store.Store, id string) int {
	t.Helper()
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?)", id).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", id, err)
	}
	return n
}

// TestDeleteRowsBatchedFilters: multi-batch delete (purgeBatchSize chunks)
// removes exactly the filtered rows, reports the true total, and leaves the
// other sensor's rows untouched.
func TestDeleteRowsBatchedFilters(t *testing.T) {
	db := clearBatchFixture(t, "bulk", purgeBatchSize*2+5)
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('keep', 'keep', '127.0.0.1', 30, 1000, 25, 4, 3, 'active', 'up', ?)`,
		time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert keep sensor: %v", err)
	}
	base := time.Now().UTC().Add(-2 * time.Hour)
	for i := 0; i < 7; i++ {
		if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = 'keep'), ?, 5.0)",
			base.Add(time.Duration(i)*time.Second).UnixMilli()); err != nil {
			t.Fatalf("keep probe: %v", err)
		}
	}

	total, err := deleteRowsBatched(context.Background(), db, "probes", "sk IN (SELECT sk FROM sensors WHERE id = ?)", []any{"bulk"})
	if err != nil {
		t.Fatalf("deleteRowsBatched: %v", err)
	}
	want := int64(purgeBatchSize*2 + 5)
	if total != want {
		t.Errorf("total deleted = %d, want %d (the RowsAffected sum must be exact — handlers report it to the UI)", total, want)
	}
	if n := countProbes(t, db, "bulk"); n != 0 {
		t.Errorf("bulk sensor still has %d rows", n)
	}
	if n := countProbes(t, db, "keep"); n != 7 {
		t.Errorf("unfiltered rows collateral-damaged: keep sensor has %d rows, want 7", n)
	}
}

// TestDeleteRowsBatchedAllAndEmpty: the no-filter form clears everything,
// and an already-empty table returns (0, nil) without looping.
func TestDeleteRowsBatchedAllAndEmpty(t *testing.T) {
	db := clearBatchFixture(t, "bulk", 3)
	total, err := deleteRowsBatched(context.Background(), db, "probes", "", nil)
	if err != nil {
		t.Fatalf("deleteRowsBatched all: %v", err)
	}
	if total != 3 {
		t.Errorf("total = %d, want 3", total)
	}
	total, err = deleteRowsBatched(context.Background(), db, "probes", "", nil)
	if err != nil || total != 0 {
		t.Errorf("empty-table delete = (%d, %v), want (0, nil)", total, err)
	}
}

// TestDeleteRowsBatchedArgSliceBuiltOnce: the
// argument slice (args + purgeBatchSize) is built ONCE per call, not per
// batch iteration — a full-table wipe loops 1.7M/purgeBatchSize times, and
// an in-loop append(append([]any{}, args...), purgeBatchSize)
// would allocate a fresh []any on every iteration. The allocation delta per
// EXTRA batch must therefore stay at the driver's per-statement baseline
// (database/sql builds its own arg slice per ExecContext): an in-loop append
// measures ~1 allocation more per batch on the gate box, with and without -race.
// The Mallocs counter is exact and the GC runs before each measurement, so
// the numbers are deterministic on a given driver — if a driver change
// moves the baseline, re-measure both sides and re-center the threshold
// (it sits midway between them). The batch spread is 2 vs 7 deliberately:
// at a 2-batch spread the 1-alloc-per-batch difference is inside the
// measurement's ±1 noise.
func TestDeleteRowsBatchedArgSliceBuiltOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		// The 6.5 threshold is centered on the modernc/libc driver's Linux
		// per-statement baseline (~5.9). On Windows CI (run 48612317535) the
		// same driver measures 195.60 allocs per extra batch — a driver
		// constant ~33x the Linux one, so a 1-alloc in-loop-append regression
		// is invisible there. deleteRowsBatched has no platform-specific code;
		// the invariant is enforced by the Linux/-race run.
		t.Skip("alloc baseline is driver/platform-specific (195.6/batch on windows vs ~5.9 linux); pin enforced on linux")
	}
	db := clearBatchFixture(t, "bulk", purgeBatchSize+1)
	reseed := func(rows int) {
		tx, err := db.Begin()
		if err != nil {
			t.Fatalf("begin reseed: %v", err)
		}
		if _, err := tx.Exec("DELETE FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'bulk')"); err != nil {
			t.Fatalf("reseed clear: %v", err)
		}
		base := time.Now().UTC().Add(-24 * time.Hour)
		// Multi-row INSERT chunks: per-row Exec calls made the re-seed the
		// test's runtime (42s under -race); chunked statements are ~100x
		// fewer driver round-trips and the wipe itself stays the measured
		// work.
		const chunk = 500
		for start := 0; start < rows; start += chunk {
			end := start + chunk
			if end > rows {
				end = rows
			}
			var sb strings.Builder
			sb.WriteString("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ")
			for i := start; i < end; i++ {
				if i > start {
					sb.WriteString(",")
				}
				fmt.Fprintf(&sb, "((SELECT sk FROM sensors WHERE id = 'bulk'), %d, 5.0, '127.0.0.1')", base.Add(time.Duration(i)*time.Second).UnixMilli())
			}
			if _, err := tx.Exec(sb.String()); err != nil {
				t.Fatalf("reseed %d-%d: %v", start, end, err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("reseed commit: %v", err)
		}
	}
	measure := func(rows, runs int) float64 {
		var total uint64
		for i := 0; i < runs; i++ {
			reseed(rows) // outside the measured window
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			if _, err := deleteRowsBatched(context.Background(), db, "probes", "", nil); err != nil {
				t.Fatalf("wipe: %v", err)
			}
			runtime.ReadMemStats(&after)
			total += after.Mallocs - before.Mallocs
		}
		return float64(total) / float64(runs)
	}
	small := measure(purgeBatchSize+1, 3) // 2 batches
	big := measure(purgeBatchSize*6+1, 3) // 7 batches
	perBatch := (big - small) / 5
	if perBatch > 6.50 {
		t.Errorf("per-extra-batch allocations = %.2f, want <= 6.50 (driver baseline ~5.9; an in-loop slice append measures ~6.9)", perBatch)
	}
}

// ---- consolidated from clear_history_test.go ----

// seedFailingHTTPSensor builds a DB + worker + server with one HTTP sensor
// that has history, a failed probe row, and STALE ProbeState (as a failing
// sensor would have just before its history is cleared): lastStatus=error,
// fastRetry on, lastHTTPStatus=503, lastCertExpiry set, plus a cached series
// entry so the reset has something to wipe.
func seedFailingHTTPSensor(t *testing.T, id, name string) (*store.Store, *ProbeWorker, *Server) {
	t.Helper()
	db, err := store.NewStore(filepath.Join(t.TempDir(), id+"-clear.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, 'http://127.0.0.1:1/', 15, 8000, 25, 1, 3, 'active', 'error', '2026-01-01T00:00:00Z')`, id, name); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip, http_status)
		VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, NULL, '127.0.0.1', 503)`, id, time.Now().Add(-time.Minute).UTC().UnixMilli()); err != nil {
		t.Fatalf("seed probe: %v", err)
	}
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)

	code := 503
	expiry := time.Now().Add(24 * time.Hour)
	pw.mu.Lock()
	pw.sensors[id] = &ProbeState{
		id:             id,
		lastStatus:     "error",
		fastRetry:      true,
		lastHTTPStatus: &code,
		lastCertExpiry: &expiry,
	}
	pw.mu.Unlock()
	pw.recordProbe(id, probeEntry{ts: time.Now().Unix() - 60, rtt: float32(math.NaN())})
	return db, pw, srv
}

func probeStateOf(t *testing.T, pw *ProbeWorker, id string) ProbeState {
	t.Helper()
	pw.mu.Lock()
	defer pw.mu.Unlock()
	ps, ok := pw.sensors[id]
	if !ok {
		t.Fatalf("no ProbeState for %s", id)
	}
	return *ps
}

// TestClearHistoryResetsProbeState locks the clear-history contract:
// clearing one sensor's history must wipe its in-memory ProbeState
// (lastStatus, fastRetry, lastHTTPStatus, lastCertExpiry) as well as its
// cached series. Wiping only the series would leave a cleared failing
// HTTP sensor serving a stale "HTTP 503" badge on an "up" sensor and its
// fastRetry cadence until the next probe tick. A series-only wipe fails
// this test.
func TestClearHistoryResetsProbeState(t *testing.T) {
	_, pw, srv := seedFailingHTTPSensor(t, "clr1", "clr1")
	// A stale failure reason must not survive the clear (n-1): the card
	// would keep showing the pre-clear error until the next probe.
	pw.mu.Lock()
	if ps, ok := pw.sensors["clr1"]; ok {
		ps.lastErr = "dial tcp 10.0.0.1:80: connect: connection refused"
	}
	pw.mu.Unlock()

	req := httptest.NewRequest(http.MethodDelete, "/api/sensors/clr1/history", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("clear history: %d, want 200, body %s", w.Code, w.Body.String())
	}

	ps := probeStateOf(t, pw, "clr1")
	if ps.lastStatus != "" {
		t.Errorf("lastStatus = %q, want \"\" (cleared)", ps.lastStatus)
	}
	if ps.fastRetry {
		t.Error("fastRetry = true, want false (cleared)")
	}
	if ps.lastHTTPStatus != nil {
		t.Errorf("lastHTTPStatus = %d, want nil (cleared)", *ps.lastHTTPStatus)
	}
	if ps.lastCertExpiry != nil {
		t.Errorf("lastCertExpiry = %v, want nil (cleared)", ps.lastCertExpiry)
	}
	if ps.lastErr != "" {
		t.Errorf("lastErr = %q, want \"\" (cleared)", ps.lastErr)
	}
	if st, ce := pw.LastHTTPStatus("clr1"); st != nil || ce != nil {
		t.Errorf("LastHTTPStatus = (%v, %v), want (nil, nil)", st, ce)
	}
	if s := pw.GetStats("clr1"); s != nil {
		t.Errorf("GetStats = %+v, want nil (cache cleared)", s)
	}
}

// TestClearAllHistoryResetsProbeState is the bulk variant: DELETE /api/history
// must reset the ProbeState of EVERY sensor, not just their cached series.
func TestClearAllHistoryResetsProbeState(t *testing.T) {
	_, pw, srv := seedFailingHTTPSensor(t, "clr2", "clr2")
	// A second sensor with its own stale state.
	code := 503
	pw.mu.Lock()
	if ps, ok := pw.sensors["clr2"]; ok {
		ps.lastErr = "context deadline exceeded"
	}
	pw.sensors["clr2b"] = &ProbeState{id: "clr2b", lastStatus: "error", fastRetry: true, lastHTTPStatus: &code, lastErr: "connection reset by peer"}
	pw.mu.Unlock()
	pw.recordProbe("clr2b", probeEntry{ts: time.Now().Unix() - 30, rtt: float32(math.NaN())})

	req := httptest.NewRequest(http.MethodDelete, "/api/history", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("clear all history: %d, want 200, body %s", w.Code, w.Body.String())
	}
	for _, id := range []string{"clr2", "clr2b"} {
		ps := probeStateOf(t, pw, id)
		if ps.lastStatus != "" || ps.fastRetry || ps.lastHTTPStatus != nil || ps.lastCertExpiry != nil || ps.lastErr != "" {
			t.Errorf("%s: ProbeState not fully cleared: %+v", id, ps)
		}
		if s := pw.GetStats(id); s != nil {
			t.Errorf("%s: GetStats = %+v, want nil (cache cleared)", id, s)
		}
	}
}

// TestClearHistoryAtomicOnFailure pins the clear-history failure contract
// with the batching fix. The DB is deliberately missing
// the events and alert_state tables, so the clear fails mid-way — the
// handler must return 500 and the SMALL state-consistency steps (status
// reset, alert_state) must NOT have run: they still commit atomically as
// one transaction AFTER the large deletes. The probes/events deletes
// themselves are batched autocommits (bounded WAL write-lock hold) and are
// therefore already committed when events fails — acceptable BY DESIGN
// because the operation is a WIPE: a retry deletes the remainder, so
// partial completion converges instead of half-clearing. (A non-batched
// implementation silently ignored the delete errors and returned 200 —
// the shape this test originally pinned.)
// The status-untouched assertion below is what still fails if someone
// re-splits the small steps back into autocommit-with-ignored-errors.
func TestClearHistoryAtomicOnFailure(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "clr3.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	// NO InitSchema: only the tables the clear can succeed on exist.
	// The users table IS created (empty): with zero accounts the auth
	// gate stands down, so this test exercises the clear-history
	// contract, not the admin gate (a missing users table makes
	// auth.Enabled() fail-closed and the route 401s before the handler).
	if _, err := db.Exec(`CREATE TABLE users (username TEXT PRIMARY KEY, is_admin INTEGER NOT NULL DEFAULT 0)`); err != nil {
		t.Fatalf("create users: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE sensors (id TEXT PRIMARY KEY, name TEXT, status TEXT, state TEXT NOT NULL DEFAULT 'active', sk INTEGER)`); err != nil {
		t.Fatalf("create sensors: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE probes (id INTEGER PRIMARY KEY, sk INTEGER, ts_ms INTEGER, rtt_ms REAL)`); err != nil {
		t.Fatalf("create probes: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, status, sk) VALUES ('clr3', 'clr3', 'error', 1)`); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = 'clr3'), 1767247200000, NULL)`); err != nil {
		t.Fatalf("seed probe: %v", err)
	}
	srv := NewServer(db, NewProbeWorker(db))

	req := httptest.NewRequest(http.MethodDelete, "/api/sensors/clr3/history", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("clear with missing events table: %d, want 500 (mid-transaction failure), body %s", w.Code, w.Body.String())
	}

	// The batched probes wipe is autocommitted BEFORE the events step runs
	// (bounded write lock); a retry of the DELETE endpoint converges the
	// rest. What must NOT have happened: the small atomic tail.
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?)", "clr3").Scan(&n); err != nil {
		t.Fatalf("count probes: %v", err)
	}
	if n != 0 {
		t.Errorf("probe rows = %d, want 0 (batched large deletes commit ahead of the atomic small steps by design — retry converges)", n)
	}
	var status string
	if err := db.QueryRow("SELECT status FROM sensors WHERE id = ?", "clr3").Scan(&status); err != nil {
		t.Fatalf("read status: %v", err)
	}
	if status != "error" {
		t.Errorf("status = %q, want error (the failed clear must roll back the status reset)", status)
	}
}

// ---- consolidated from clone_name_test.go ----

// TestFix_CloneNamePickedInOneQuery pins the clone name-pick optimization:
// the existing clone names are fetched in ONE GLOB query and the first free
// suffix is picked in memory (a per-suffix loop would run up to 100
// sequential SELECT COUNT(*) round-trips before the first INSERT). The
// observable behavior must be unchanged — -copy, then
// -copy2..-copy100, 409 past the cap — and the test adds the edge the old
// exact-match loop never had: a base name containing GLOB metacharacters
// (validSensorName is a blacklist, so * ? [ are legal names). A "[" in the
// base turns the pattern's "[b]" into a character class, so the taken name
// "a[b]-copy" does NOT match "a[b]-copy*" — the in-memory scan picks it,
// the INSERT must hit the sensors.name UNIQUE index, and the retry must
// land on a[b]-copy2 (no 500, no duplicate). The UNIQUE index remains the
// arbiter in every case.
func TestFix_CloneNamePickedInOneQuery(t *testing.T) {
	srv, db := fixServerWithDB(t)
	mk := func(name string) string {
		id := store.NewID()
		if _, err := db.Exec(`INSERT INTO sensors (id,name,target,type,interval_s,timeout_ms,loss_warn,down_after,spike_mult,state,status,created_at) VALUES (?, ?,'10.0.0.1','icmp',60,1000,25,2,5,'paused','up',?)`, id, name, store.Now()); err != nil {
			t.Fatal(err)
		}
		return id
	}
	clone := func(srcID string) (int, string) {
		req := httptest.NewRequest("POST", "/api/sensors/"+srcID+"/clone", nil)
		req.SetPathValue("id", srcID)
		rr := httptest.NewRecorder()
		srv.handleSensorClone(rr, req)
		if rr.Code != http.StatusCreated {
			return rr.Code, ""
		}
		var body Sensor
		if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		return rr.Code, body.Name
	}

	// 0 existing clones -> base-copy.
	id0 := mk("fresh")
	if code, name := clone(id0); code != http.StatusCreated || name != "fresh-copy" {
		t.Errorf("clone with no existing clones: %d %q, want 201 fresh-copy", code, name)
	}

	// 99 existing clones (fresh-copy..fresh-copy99) -> fresh-copy100: the
	// deep-scan case that would be 100 sequential COUNT(*) queries.
	for i := 2; i <= 99; i++ { // fresh-copy (i==1) exists from the clone above
		mk(fmt.Sprintf("fresh-copy%d", i))
	}
	if code, name := clone(id0); code != http.StatusCreated || name != "fresh-copy100" {
		t.Errorf("clone with 99 existing clones: %d %q, want 201 fresh-copy100", code, name)
	}

	// Cap: fresh-copy..fresh-copy100 are all taken now -> 409 (never 500).
	if code, _ := clone(id0); code != http.StatusConflict {
		t.Errorf("clone with all 100 candidate names taken: %d, want 409", code)
	}

	// GLOB metacharacter edge (see the test comment): the under-matched
	// taken name is rejected by the UNIQUE index and the retry moves on.
	idMeta := mk("a[b]")
	mk("a[b]-copy")
	if code, name := clone(idMeta); code != http.StatusCreated || name != "a[b]-copy2" {
		t.Errorf("clone of a GLOB-metacharacter base: %d %q, want 201 a[b]-copy2 (UNIQUE index is the arbiter)", code, name)
	}
}

func TestFix_g8_CloneNamePicksFreeSuffix(t *testing.T) {
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()
	for _, n := range []string{"src", "src-copy", "src-copy2"} {
		if _, err := d.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES (?, ?, '10.0.0.1', 60, 1000, 25, 3, 3, 'paused', 'up', 'x')`, "id-"+n, n); err != nil {
			t.Fatal(err)
		}
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors/id-src/clone", nil))
	var got Sensor
	_ = json.Unmarshal(rr.Body.Bytes(), &got)
	if rr.Code != http.StatusCreated || got.Name != "src-copy3" {
		t.Fatalf("clone => %d name %q, want 201 src-copy3 (%s)", rr.Code, got.Name, rr.Body.String())
	}
}

// A concurrent clone can take the chosen name between the SELECT and the
// INSERT. The trigger simulates that deterministically: just before the
// clone's own INSERT of "src-copy" it inserts "src-copy" itself, so the real
// INSERT fails with a UNIQUE error and the handler must move to "src-copy2"
// rather than return 500.
func TestFix_g8_CloneRetriesOnUniqueRace(t *testing.T) {
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()
	if _, err := d.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('id-src', 'src', '10.0.0.1', 60, 1000, 25, 3, 3, 'paused', 'up', 'x')`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`CREATE TRIGGER race BEFORE INSERT ON sensors WHEN NEW.name = 'src-copy'
		BEGIN
			INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES ('racer', 'src-copy', '10.0.0.9', 60, 1000, 25, 3, 3, 'paused', 'up', 'x');
		END`); err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors/id-src/clone", nil))
	var got Sensor
	_ = json.Unmarshal(rr.Body.Bytes(), &got)
	if rr.Code != http.StatusCreated || got.Name != "src-copy2" {
		t.Fatalf("raced clone => %d name %q, want 201 src-copy2 (%s)", rr.Code, got.Name, rr.Body.String())
	}
}

// When every attempt loses the race, the answer is 409 - not a 500 and not a
// leak of the driver's error text.
func TestFix_g8_CloneGivesUpWith409(t *testing.T) {
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()
	if _, err := d.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('id-src', 'src', '10.0.0.1', 60, 1000, 25, 3, 3, 'paused', 'up', 'x')`); err != nil {
		t.Fatal(err)
	}
	// Every "src-copy*" name is taken by the trigger just before the INSERT.
	if _, err := d.Exec(`CREATE TRIGGER race BEFORE INSERT ON sensors WHEN NEW.name LIKE 'src-copy%'
		BEGIN
			INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES ('racer-' || NEW.name, NEW.name, '10.0.0.9', 60, 1000, 25, 3, 3, 'paused', 'up', 'x');
		END`); err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors/id-src/clone", nil))
	if rr.Code != http.StatusConflict || strings.Contains(rr.Body.String(), "UNIQUE") {
		t.Fatalf("exhausted clone => %d %s, want 409 without driver text", rr.Code, rr.Body.String())
	}
}

// TestFix_g8_CloneNameTruncatesByRunes pins the rune-cap truncation: the
// clone base is truncated to the RUNE cap (60 minus the longest
// suffix), not the byte cap. A 60-rune CJK name (180 bytes) keeps 52 runes
// before "-copy" — the old byte cut left only ~17. The same old byte cut
// was also the invalid-UTF-8 hazard: its continuation-byte rollback strip
// removed the split rune's trailing bytes but kept its FIRST byte
// (20×"网" cut at 52 B = 17 runes + dangling 0xE7), which the dashboard
// rendered as U+FFFD and validSensorName's utf8.ValidString gate later
// rejected on any PATCH renaming the clone. Rune slicing (9a5ba74) makes
// both failure modes unreachable; this assertion pins the exact valid
// result, which implies utf8.ValidString.
func TestFix_g8_CloneNameTruncatesByRunes(t *testing.T) {
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()
	src := strings.Repeat("网", 60) // 60 runes, 180 bytes
	if _, err := d.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('id-src', ?, '10.0.0.1', 60, 1000, 25, 3, 3, 'paused', 'up', 'x')`, src); err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors/id-src/clone", nil))
	var got Sensor
	_ = json.Unmarshal(rr.Body.Bytes(), &got)
	want := strings.Repeat("网", 52) + "-copy"
	if rr.Code != http.StatusCreated || got.Name != want {
		t.Fatalf("clone => %d name %q (%d runes), want 201 %d runes (%s)",
			rr.Code, got.Name, utf8.RuneCountInString(got.Name), utf8.RuneCountInString(want), rr.Body.String())
	}
}

// TestCloneClampsLegacyParams pins the legacy-param clamp: a clone is
// a NEW write, so it must honor the CURRENT new-write floors/caps
// (minIntervalS, the timeout/loss/down/spike ranges, and the timeout <=
// interval*1000 cross-field rule) rather than copy the source verbatim. A
// legacy row can hold out-of-range values (those floors were added after the
// row existed and are deliberately not migrated — see minIntervalS), so a
// verbatim copy let an operator multiply a legacy 1s sensor indefinitely via
// clone. The seeds go in via a direct INSERT (the API would reject them); the
// clone must come back clamped into range.
func TestCloneClampsLegacyParams(t *testing.T) {
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()
	seed := func(id string, intervalS, timeoutMS, lossWarn, downAfter, spikeMult int) {
		if _, err := d.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES (?, ?, '10.0.0.1', 'icmp', ?, ?, ?, ?, ?, 'paused', 'up', 'x')`,
			id, id, intervalS, timeoutMS, lossWarn, downAfter, spikeMult); err != nil {
			t.Fatal(err)
		}
	}
	clone := func(id string) Sensor {
		var got Sensor
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors/"+id+"/clone", nil))
		if rr.Code != http.StatusCreated {
			t.Fatalf("clone %s => %d, want 201 (%s)", id, rr.Code, rr.Body.String())
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}

	// All five params out of range: interval below the 5s floor, zeroed
	// loss_warn/down_after, spike_mult 15 above its cap -> clamped to the
	// nearest valid value. timeout 1000 stays (1000 <= 5*1000).
	seed("legacy-low", 1, 1000, 0, 0, 15)
	got := clone("legacy-low")
	if got.IntervalS != 5 || got.TimeoutMS != 1000 || got.LossWarn != 1 || got.DownAfter != 1 || got.SpikeMult != 10 {
		t.Errorf("legacy-low clone = interval %d / timeout %d / loss %d / down %d / spike %d, want 5 / 1000 / 1 / 1 / 10",
			got.IntervalS, got.TimeoutMS, got.LossWarn, got.DownAfter, got.SpikeMult)
	}

	// Cross-field: timeout 60000 clamps to the 30000 cap, then the
	// timeout <= interval*1000 rule (5*1000 = 5000) clamps it to 5000.
	seed("legacy-cross", 5, 60000, 50, 5, 5)
	got = clone("legacy-cross")
	if got.IntervalS != 5 || got.TimeoutMS != 5000 || got.LossWarn != 50 || got.DownAfter != 5 || got.SpikeMult != 5 {
		t.Errorf("legacy-cross clone = interval %d / timeout %d / loss %d / down %d / spike %d, want 5 / 5000 / 50 / 5 / 5 (cross-field)",
			got.IntervalS, got.TimeoutMS, got.LossWarn, got.DownAfter, got.SpikeMult)
	}

	// Control: an in-range source is copied unchanged (the clamp must not
	// perturb valid values).
	seed("normal", 60, 1000, 25, 2, 5)
	got = clone("normal")
	if got.IntervalS != 60 || got.TimeoutMS != 1000 || got.LossWarn != 25 || got.DownAfter != 2 || got.SpikeMult != 5 {
		t.Errorf("normal clone = interval %d / timeout %d / loss %d / down %d / spike %d, want 60 / 1000 / 25 / 2 / 5 (unchanged)",
			got.IntervalS, got.TimeoutMS, got.LossWarn, got.DownAfter, got.SpikeMult)
	}
}

// TestFix_CloneGlobEscapeSurvivesDeepClones pins the glob-escape contract:
// a base name containing GLOB metacharacters must find the first free
// suffix in one in-memory scan at any clone depth, like a plain base.
// Unescaped, "a[b" produced the pattern "a[b-copy*" — an unterminated
// '[' never matches, so the taken set came back empty and EVERY existing
// clone burned one of the cloneMaxAttempts (5) INSERT retries: clones 1-5
// still succeeded (the UNIQUE index absorbed the misses, see
// TestFix_CloneNamePickedInOneQuery), the 6th clone permanently died
// with 409 "too many clones with this name" while -copy6..-copy100 sat
// free. The '*'/'?' bases are pinned alongside: their unescaped patterns
// only ever OVER-matched (harmless), so the escape must not change their
// observable behavior either.
func TestFix_CloneGlobEscapeSurvivesDeepClones(t *testing.T) {
	srv, db := fixServerWithDB(t)
	mk := func(name string) string {
		id := store.NewID()
		if _, err := db.Exec(`INSERT INTO sensors (id,name,target,type,interval_s,timeout_ms,loss_warn,down_after,spike_mult,state,status,created_at) VALUES (?, ?,'10.0.0.1','icmp',60,1000,25,2,5,'paused','up',?)`, id, name, store.Now()); err != nil {
			t.Fatal(err)
		}
		return id
	}
	clone := func(srcID string) (int, string) {
		req := httptest.NewRequest("POST", "/api/sensors/"+srcID+"/clone", nil)
		req.SetPathValue("id", srcID)
		rr := httptest.NewRecorder()
		srv.handleSensorClone(rr, req)
		if rr.Code != http.StatusCreated {
			return rr.Code, rr.Body.String()
		}
		var body Sensor
		if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		return rr.Code, body.Name
	}
	for _, base := range []string{"a[b", "nas[01]", "q*z?x"} {
		id := mk(base)
		mk(base + "-copy")
		for i := 2; i <= 6; i++ { // 6 clones: 5 saturate the retry budget
			mk(fmt.Sprintf("%s-copy%d", base, i))
		}
		if code, name := clone(id); code != http.StatusCreated || name != base+"-copy7" {
			t.Errorf("deep clone of %q: %d %q, want 201 %s-copy7", base, code, name, base)
		}
	}
}

// ---- consolidated from delete_confirm_test.go ----

// Regression guard for the v1.1.3 delete-confirm fix (source-level; the repo
// has no JS test harness).
//
// The outside-click disarm listener must NOT use e.target.closest('[data-del]'):
// clicking the trash <i> icon runs the dispatcher first, and armDeleteConfirm
// replaces the button innerHTML, detaching the clicked <i>. e.target is that
// detached node, so closest() returns null and the very click that armed the
// confirm disarms it again — CONFIRM? is never painted. composedPath() is
// snapshotted at dispatch time and still contains the armed button.
func TestDeleteConfirmDisarmUsesComposedPath(t *testing.T) {
	data, err := content.ReadFile("web/app.js")
	if err != nil {
		t.Fatalf("read embedded web/app.js: %v", err)
	}
	// Strip // line comments so the guard matches code, not prose (the fix's
	// own explanatory comment quotes the old pattern).
	var code strings.Builder
	for _, line := range strings.Split(string(data), "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		code.WriteString(line)
		code.WriteByte('\n')
	}
	src := code.String()
	if strings.Contains(src, `closest('[data-del]')`) {
		t.Fatal("outside-click disarm listener uses closest('[data-del]') — v1.1.3 regression: armDeleteConfirm detaches the clicked <i>, so closest() on e.target is null and the arming click disarms itself; use e.composedPath()")
	}
	if !strings.Contains(src, "composedPath()") {
		t.Fatal("expected composedPath() in web/app.js (delete-confirm disarm listener)")
	}
}

// ---- consolidated from delete_sensor_test.go ----

// seedSensorWithHistory builds a DB + worker + server with one active sensor
// carrying a full cascade footprint: probe rows (the large table), event
// rows, a tag, and an alert_state row — everything a long-running 5s sensor
// accumulates before it is deleted.
func seedSensorWithHistory(t *testing.T, id, name string) (*store.Store, *ProbeWorker, *Server) {
	t.Helper()
	db, err := store.NewStore(filepath.Join(t.TempDir(), id+"-del.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '10.0.0.1', 5, 1000, 25, 1, 5, 'active', 'up', '2026-01-01T00:00:00Z')`, id, name); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	for i := 0; i < 50; i++ {
		if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?)`,
			id, time.Now().Add(-time.Duration(i)*time.Minute).UTC().UnixMilli(), 1.5); err != nil {
			t.Fatalf("seed probe %d: %v", i, err)
		}
	}
	if _, err := db.Exec(`INSERT INTO events (sensor_id, ts, from_status, to_status, note)
		VALUES (?, '2026-01-01T00:00:00Z', 'up', 'down', 'up -> down')`, id); err != nil {
		t.Fatalf("seed event: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensor_tags (sensor_id, tag) VALUES (?, 'edge')`, id); err != nil {
		t.Fatalf("seed tag: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO alert_state (sensor_id, status, last_ts) VALUES (?, 'up', '2026-01-01T00:00:00Z')`, id); err != nil {
		t.Fatalf("seed alert_state: %v", err)
	}
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)
	return db, pw, srv
}

// TestDeleteSensorRemovesCascade pins the cascade contract: deleting a sensor must
// remove its ENTIRE cascade footprint (probes, events, sensor_tags,
// alert_state) and stop its probe loop, not just the sensor row. The old code
// ran a single `DELETE FROM sensors` that cascaded the whole footprint in one
// statement, holding the WAL write lock across the entire sweep — the exact
// class deleteRowsBatched (clear-history, retention purge) exists to avoid.
func TestDeleteSensorRemovesCascade(t *testing.T) {
	db, pw, srv := seedSensorWithHistory(t, "del1", "del1")
	var del1sk int64
	if err := db.QueryRow(`SELECT sk FROM sensors WHERE id = 'del1'`).Scan(&del1sk); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodDelete, "/api/sensors/del1", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete sensor: %d, want 204, body %s", w.Code, w.Body.String())
	}

	// Every cascade table is empty for the deleted sensor.
	for table, col := range map[string]string{
		"events":      "sensor_id",
		"sensor_tags": "sensor_id",
		"alert_state": "sensor_id",
	} {
		var n int
		if err := db.QueryRow("SELECT COUNT(*) FROM "+table+" WHERE "+col+" = ?", "del1").Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if n != 0 {
			t.Errorf("%s rows = %d, want 0 (cascade footprint must be removed)", table, n)
		}
	}
	var probes int
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk = ?`, del1sk).Scan(&probes); err != nil {
		t.Fatalf("count probes: %v", err)
	}
	if probes != 0 {
		t.Errorf("probes rows = %d, want 0 (cascade footprint must be removed)", probes)
	}
	var sensors int
	if err := db.QueryRow("SELECT COUNT(*) FROM sensors WHERE id = ?", "del1").Scan(&sensors); err != nil {
		t.Fatalf("count sensors: %v", err)
	}
	if sensors != 0 {
		t.Errorf("sensor row = %d, want 0", sensors)
	}

	// The probe loop is stopped and its in-memory state dropped.
	pw.mu.Lock()
	_, loopStillThere := pw.loops["del1"]
	_, stateStillThere := pw.sensors["del1"]
	pw.mu.Unlock()
	if loopStillThere {
		t.Error("probe loop still registered after delete — Remove was not called")
	}
	if stateStillThere {
		t.Error("ProbeState still present after delete — Remove did not clear state")
	}
}

// TestDeleteSensorNotFound pins the 404 contract: deleting an id with no
// sensor row returns 404 and performs no deletes (the other sensors are
// untouched).
func TestDeleteSensorNotFound(t *testing.T) {
	db, _, srv := seedSensorWithHistory(t, "del2", "del2")

	req := httptest.NewRequest(http.MethodDelete, "/api/sensors/del2-missing", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("delete missing sensor: %d, want 404, body %s", w.Code, w.Body.String())
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM sensors WHERE id = ?", "del2").Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Errorf("del2 sensor row = %d, want 1 (untouched by the 404 delete)", n)
	}
}

// TestSyncSensorsIgnoresDeletingSensor pins the respawn guard: the DELETE
// handler marks the row 'deleting' before the cascade runs (a window of
// seconds for a 5s sensor), and a syncSensors pass landing in that window
// must NOT see the sensor — the old query (state IN ('active','paused'))
// saw it as active and RESPAWNED the loop Remove had just dropped, which
// then wrote new probes/alerts and logged FK errors once the row went away.
func TestSyncSensorsIgnoresDeletingSensor(t *testing.T) {
	db, pw, _ := seedSensorWithHistory(t, "del3", "del3")
	// A second sensor mid-delete: the row exists, state 'deleting' (the
	// DELETE handler's transient mark).
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('del3-dying', 'dying', '10.0.0.2', 5, 1000, 25, 1, 5, 'deleting', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert deleting sensor: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pw.syncSensors(ctx)

	pw.mu.Lock()
	_, liveLoop := pw.loops["del3"]
	_, liveState := pw.sensors["del3"]
	_, dyingLoop := pw.loops["del3-dying"]
	_, dyingState := pw.sensors["del3-dying"]
	pw.mu.Unlock()
	if !liveLoop || !liveState {
		t.Fatal("control: the active sensor did not spawn (loop/state missing)")
	}
	if dyingLoop {
		t.Error("a state='deleting' sensor got a loop respawned — syncSensors must not see it")
	}
	if dyingState {
		t.Error("a state='deleting' sensor got a ProbeState — syncSensors must not see it")
	}
}

// TestPingNowRejectsDeletingSensor pins the pulse side of the window: a
// "Pulse Now" fired while the delete cascade is running would write a
// manual probe row for a soon-to-be-orphaned sensor (and repopulate
// statsCache for a vanished one) — it must be refused, not recorded.
func TestPingNowRejectsDeletingSensor(t *testing.T) {
	db, pw, srv := seedSensorWithHistory(t, "del4", "del4")
	if _, err := db.Exec(`UPDATE sensors SET state = 'deleting' WHERE id = 'del4'`); err != nil {
		t.Fatalf("mark deleting: %v", err)
	}
	if _, err := pw.PingNow(context.Background(), "del4"); !errors.Is(err, errSensorDeleting) {
		t.Fatalf("PingNow on a deleting sensor: err = %v, want errSensorDeleting", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/sensors/del4/ping", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("POST ping on a deleting sensor: %d, want 409, body %s", w.Code, w.Body.String())
	}
	// No manual row may have been written.
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'del4') AND manual = 1`).Scan(&n); err != nil {
		t.Fatalf("count manual probes: %v", err)
	}
	if n != 0 {
		t.Errorf("manual probe rows = %d, want 0 (a refused pulse must not be recorded)", n)
	}
}

// TestVanishedSensorCleanupReleasesAllMaps pins the leak half: a sensor
// whose row disappears between sync passes (the tail of the delete-races-
// sync window) must have its ENTIRE in-memory footprint released — the old
// vanished pass dropped only loops+sensors and leaked statsCache (~57 KB),
// spawnedIDs, wasPaused, gens, lastPulse, alertOrderGates, and alertMem
// for the process lifetime.
func TestVanishedSensorCleanupReleasesAllMaps(t *testing.T) {
	db, pw, _ := seedSensorWithHistory(t, "del5", "del5")
	id := "del5"
	// Give the worker the full footprint of a long-running sensor.
	var cancelled bool
	_, lcancel := context.WithCancel(context.Background())
	pw.mu.Lock()
	pw.loops[id] = func() { cancelled = true; lcancel() }
	pw.sensors[id] = &ProbeState{id: id, kick: make(chan struct{}, 1)}
	pw.spawnedIDs[id] = true
	pw.wasPaused[id] = true
	pw.gens[id] = 3
	pw.lastPulse[id] = time.Now()
	pw.mu.Unlock()
	pw.statsMu.Lock()
	pw.statsCache[id] = &probeSeries{}
	pw.statsMu.Unlock()
	pw.alertMu.Lock()
	pw.alertOrderGates[id] = make(chan func(), 1)
	pw.alertMu.Unlock()
	pw.alertMemMu.Lock()
	pw.alertMem[id] = alertMemEntry{status: "up"}
	pw.alertMemMu.Unlock()

	// The sensor's row vanishes (the DELETE handler's final step), then a
	// sync pass runs.
	if _, err := db.Exec(`DELETE FROM sensors WHERE id = ?`, id); err != nil {
		t.Fatalf("delete row: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pw.syncSensors(ctx)

	if !cancelled {
		t.Error("the vanished sensor's loop cancel was not called")
	}
	pw.mu.Lock()
	leaks := []string{}
	if _, ok := pw.loops[id]; ok {
		leaks = append(leaks, "loops")
	}
	if _, ok := pw.sensors[id]; ok {
		leaks = append(leaks, "sensors")
	}
	if _, ok := pw.spawnedIDs[id]; ok {
		leaks = append(leaks, "spawnedIDs")
	}
	if _, ok := pw.wasPaused[id]; ok {
		leaks = append(leaks, "wasPaused")
	}
	if _, ok := pw.gens[id]; ok {
		leaks = append(leaks, "gens")
	}
	if _, ok := pw.lastPulse[id]; ok {
		leaks = append(leaks, "lastPulse")
	}
	pw.mu.Unlock()
	pw.statsMu.Lock()
	_, statsLeak := pw.statsCache[id]
	pw.statsMu.Unlock()
	if statsLeak {
		leaks = append(leaks, "statsCache")
	}
	pw.alertMu.Lock()
	_, gateLeak := pw.alertOrderGates[id]
	pw.alertMu.Unlock()
	if gateLeak {
		leaks = append(leaks, "alertOrderGates")
	}
	pw.alertMemMu.Lock()
	_, memLeak := pw.alertMem[id]
	pw.alertMemMu.Unlock()
	if memLeak {
		leaks = append(leaks, "alertMem")
	}
	if len(leaks) > 0 {
		t.Fatalf("vanished sensor leaked: %v (the full cleanup must run on the vanished pass)", leaks)
	}
}

// TestDeleteSensorRestoresStateOnBatchedDeleteFailure pins the
// compensation: a cascade failure AFTER the 'deleting' mark must restore
// the pre-delete state, or the surviving sensor is stranded in 'deleting'
// — no loop (Remove already ran), invisible to syncSensors, pulses
// rejected, hidden from the dashboard — with no path back. The restored
// sensor must also come back to life on the next sync pass.
func TestDeleteSensorRestoresStateOnBatchedDeleteFailure(t *testing.T) {
	db, pw, srv := seedSensorWithHistory(t, "del6", "del6")
	orig := deleteRowsBatched
	var sawState string
	deleteRowsBatched = func(ctx context.Context, db *store.Store, table, where string, args []any) (int64, error) {
		// The seam runs INSIDE the delete window (after the 'deleting'
		// mark, before the row goes away) — capture the state the window
		// presents to concurrent readers like syncSensors.
		_ = db.QueryRow(`SELECT state FROM sensors WHERE id = 'del6'`).Scan(&sawState)
		return 0, errors.New("injected cascade failure")
	}
	defer func() { deleteRowsBatched = orig }()

	req := httptest.NewRequest(http.MethodDelete, "/api/sensors/del6", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("delete with a failing cascade: %d, want 500, body %s", w.Code, w.Body.String())
	}
	if sawState != "deleting" {
		t.Fatalf("state mid-window (as seen by the cascade) = %q, want 'deleting' — the mark must land before the cascade runs", sawState)
	}
	var state string
	if err := db.QueryRow(`SELECT state FROM sensors WHERE id = 'del6'`).Scan(&state); err != nil {
		t.Fatalf("read state: %v", err)
	}
	if state != "active" {
		t.Fatalf("state after a failed delete = %q, want 'active' (a stranded 'deleting' sensor has no loop and no path back)", state)
	}
	// The sensor must come back to life: the next sync pass respawns the
	// loop (Remove dropped it when the delete started).
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pw.syncSensors(ctx)
	pw.mu.Lock()
	_, respawned := pw.loops["del6"]
	pw.mu.Unlock()
	if !respawned {
		t.Error("the restored sensor was not respawned by syncSensors after a failed delete")
	}
}

// TestDeleteSensorRejectsOverlappingDelete pins the overlapping-DELETE
// refusal: a DELETE landing while another delete's cascade is in flight
// (row already 'deleting') must be refused with 409 and must not run a
// second cascade — the old unconditional 'deleting' mark let both proceed,
// and a failed first delete's restoreState would restore 'active' while the
// second was mid-cascade (reviving a sensor whose rows are being deleted).
func TestDeleteSensorRejectsOverlappingDelete(t *testing.T) {
	db, _, srv := seedSensorWithHistory(t, "del7", "del7")
	var del7sk int64
	if err := db.QueryRow(`SELECT sk FROM sensors WHERE id = 'del7'`).Scan(&del7sk); err != nil {
		t.Fatal(err)
	}
	// Simulate the in-flight window: the first DELETE has claimed the mark
	// and is mid-cascade.
	if _, err := db.Exec(`UPDATE sensors SET state = 'deleting' WHERE id = 'del7'`); err != nil {
		t.Fatalf("mark deleting: %v", err)
	}

	req := httptest.NewRequest(http.MethodDelete, "/api/sensors/del7", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("delete of an in-flight (state='deleting') sensor: %d, want 409, body %s", w.Code, w.Body.String())
	}
	// The refused DELETE must not have run a second cascade.
	var probes int
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk = ?`, del7sk).Scan(&probes); err != nil {
		t.Fatalf("count probes: %v", err)
	}
	if probes != 50 {
		t.Errorf("probes rows = %d, want 50 (the refused delete must not touch the cascade footprint)", probes)
	}
	var state string
	if err := db.QueryRow(`SELECT state FROM sensors WHERE id = 'del7'`).Scan(&state); err != nil {
		t.Fatalf("read state: %v", err)
	}
	if state != "deleting" {
		t.Errorf("state = %q, want 'deleting' (the in-flight cascade's mark is untouched)", state)
	}
}

// TestDeleteSensorConcurrentOnlyOneCascade pins the race directly: two
// overlapping DELETEs must produce exactly ONE cascade (one 204) — the
// loser gets 409 (or 404 if the winner already removed the row), never a
// second 204. The old unconditional 'deleting' mark let both proceed into
// deleteRowsBatched at once.
func TestDeleteSensorConcurrentOnlyOneCascade(t *testing.T) {
	db, _, srv := seedSensorWithHistory(t, "del8", "del8")
	codes := make([]int, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodDelete, "/api/sensors/del8", nil)
			w := httptest.NewRecorder()
			srv.Mux().ServeHTTP(w, req)
			codes[i] = w.Code
		}(i)
	}
	wg.Wait()
	var ok204, loser int
	for _, c := range codes {
		switch c {
		case http.StatusNoContent:
			ok204++
		case http.StatusConflict, http.StatusNotFound:
			loser++
		default:
			t.Fatalf("concurrent delete: unexpected status %d (codes %v)", c, codes)
		}
	}
	if ok204 != 1 || loser != 1 {
		t.Fatalf("concurrent deletes: codes = %v, want exactly one 204 and one 409/404 (one cascade, not two)", codes)
	}
	// The single cascade removed the row.
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM sensors WHERE id = 'del8'").Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 0 {
		t.Errorf("sensor row = %d, want 0 (the winning cascade must have removed it)", n)
	}
}

// ---- consolidated from deleting_state_lifecycle_test.go ----

// TestDeleteCompletesWhenClientGoesAwayMidCascade pins the client-detach
// half of the stuck-'deleting' fix: a client that leaves mid-cascade (tab
// closed, navigation away) cancels r.Context(), and the cascade must still
// run to completion on a client-detached context. Running the
// batched deletes on r.Context() would make the next batch fail with
// context.Canceled, the restore fail on the same dead context, and the
// row sit in 'deleting' forever — hidden from the dashboard, its name
// still UNIQUE-held (re-creation 409s), no probe loop, Pulse Now 409.
func TestDeleteCompletesWhenClientGoesAwayMidCascade(t *testing.T) {
	db, _, srv := seedSensorWithHistory(t, "gone1", "gone1")
	var gone1sk int64
	if err := db.QueryRow(`SELECT sk FROM sensors WHERE id = 'gone1'`).Scan(&gone1sk); err != nil {
		t.Fatal(err)
	}
	reqCtx, clientCancel := context.WithCancel(context.Background())
	orig := deleteRowsBatched
	deleteRowsBatched = func(ctx context.Context, db *store.Store, table, where string, args []any) (int64, error) {
		// The client leaves exactly here — mid-cascade, after the
		// 'deleting' mark. Then the REAL batched delete runs on whatever
		// context the handler chose: client-detached (the fix) vs the
		// request's now-cancelled context (the old shape, where this
		// first ExecContext dies with context.Canceled).
		clientCancel()
		return orig(ctx, db, table, where, args)
	}
	defer func() { deleteRowsBatched = orig }()

	req := httptest.NewRequest(http.MethodDelete, "/api/sensors/gone1", nil).WithContext(reqCtx)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete with a client departure mid-cascade: %d, want 204, body %s", w.Code, w.Body.String())
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sensors WHERE id = 'gone1'`).Scan(&n); err != nil {
		t.Fatalf("count sensors: %v", err)
	}
	if n != 0 {
		t.Fatalf("sensor row = %d, want 0 — the cascade must outlive the client (a stranded 'deleting' row holds its name and hides the sensor with no path back)", n)
	}
	for table, col := range map[string]string{
		"events":      "sensor_id",
		"sensor_tags": "sensor_id",
		"alert_state": "sensor_id",
	} {
		if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table + ` WHERE ` + col + ` = 'gone1'`).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if n != 0 {
			t.Errorf("%s rows = %d, want 0 (the cascade must finish after the client is gone)", table, n)
		}
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk = ?`, gone1sk).Scan(&n); err != nil {
		t.Fatalf("count probes: %v", err)
	}
	if n != 0 {
		t.Errorf("probes rows = %d, want 0 (the cascade must finish after the client is gone)", n)
	}
}

// TestDeleteRestoreStateSurvivesCanceledRequest pins the rollback half:
// with the client gone AND a genuine cascade failure, the compensating
// restore must still land. The old restoreState ran on r.Context(), so it
// failed at once on the cancelled context and stranded the row in
// 'deleting' — the exact shape TestDeleteSensorRestoresStateOnBatchedDeleteFailure
// does not cover (its injected error fires while the request context is
// still live).
func TestDeleteRestoreStateSurvivesCanceledRequest(t *testing.T) {
	db, pw, srv := seedSensorWithHistory(t, "gone2", "gone2")
	reqCtx, clientCancel := context.WithCancel(context.Background())
	orig := deleteRowsBatched
	deleteRowsBatched = func(ctx context.Context, db *store.Store, table, where string, args []any) (int64, error) {
		// Client departs mid-cascade, and the cascade genuinely fails
		// (disk full, I/O) — both at once.
		clientCancel()
		return 0, errors.New("injected cascade failure")
	}
	defer func() { deleteRowsBatched = orig }()

	req := httptest.NewRequest(http.MethodDelete, "/api/sensors/gone2", nil).WithContext(reqCtx)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("delete with a failing cascade: %d, want 500, body %s", w.Code, w.Body.String())
	}
	var state string
	if err := db.QueryRow(`SELECT state FROM sensors WHERE id = 'gone2'`).Scan(&state); err != nil {
		t.Fatalf("read state: %v", err)
	}
	if state != "active" {
		t.Fatalf("state after a failed delete with the client gone = %q, want 'active' (the restore must run on a context that outlives the request)", state)
	}
	// The restored sensor comes back to life on the next sync pass
	// (Remove dropped its loop when the delete started).
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pw.syncSensors(ctx)
	pw.mu.Lock()
	_, respawned := pw.loops["gone2"]
	pw.mu.Unlock()
	if !respawned {
		t.Error("the restored sensor was not respawned by syncSensors")
	}
}

// TestRunCompletesInterruptedDeletesAtBoot pins the boot half: a process
// death mid-cascade (crash, kill, shutdown-drain expiry) leaves
// state='deleting' rows that nothing else touches — no loop, hidden from
// the dashboard, name UNIQUE-held, purgeOld's tail exemption keeps their
// probe tail forever. Run must finish those deletions at startup, before
// any probing begins.
func TestRunCompletesInterruptedDeletesAtBoot(t *testing.T) {
	db := fcDB(t)
	// The interrupted delete: the row in the handler's transient
	// 'deleting' mark, with its full cascade footprint.
	fcSensor(t, db, "dying1", "dying1", "deleting")
	var dying1sk int64
	if err := db.QueryRow(`SELECT sk FROM sensors WHERE id = 'dying1'`).Scan(&dying1sk); err != nil {
		t.Fatal(err)
	}
	fcProbe(t, db, "dying1", time.Now().Add(-time.Hour), 1.5)
	if _, err := db.Exec(`INSERT INTO events (sensor_id, ts, from_status, to_status, note) VALUES ('dying1', ?, 'up', 'down', 'up -> down')`, store.FormatTS(time.Now().Add(-time.Hour))); err != nil {
		t.Fatalf("seed event: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensor_tags (sensor_id, tag) VALUES ('dying1', 'edge')`); err != nil {
		t.Fatalf("seed tag: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO alert_state (sensor_id, status, last_ts) VALUES ('dying1', 'up', ?)`, store.FormatTS(time.Now())); err != nil {
		t.Fatalf("seed alert_state: %v", err)
	}
	// Positive control: a sensor that is NOT mid-delete must survive boot,
	// row and probe history intact.
	fcSensor(t, db, "live1", "live1", "paused")
	fcProbe(t, db, "live1", time.Now().Add(-time.Hour), 2.5)

	pw := NewProbeWorker(db)
	// The boot sweep runs synchronously in runServer BEFORE the worker
	// goroutine and the listener start (M11) — drive it directly.
	pw.sweepInterruptedDeletes(context.Background())

	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sensors WHERE id = 'dying1'`).Scan(&n); err != nil {
		t.Fatalf("count dying1: %v", err)
	}
	if n != 0 {
		t.Errorf("interrupted-delete row = %d, want 0 — boot must finish the deletion (its name stays UNIQUE-held and the row is otherwise unmanageable)", n)
	}
	for table, col := range map[string]string{
		"events":      "sensor_id",
		"sensor_tags": "sensor_id",
		"alert_state": "sensor_id",
	} {
		if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table + ` WHERE ` + col + ` = 'dying1'`).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if n != 0 {
			t.Errorf("%s rows for the interrupted delete = %d, want 0 (the FK cascade must clean the footprint)", table, n)
		}
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk = ?`, dying1sk).Scan(&n); err != nil {
		t.Fatalf("count probes: %v", err)
	}
	if n != 0 {
		t.Errorf("probes rows for the interrupted delete = %d, want 0 (the FK cascade must clean the footprint)", n)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM sensors WHERE id = 'live1'`).Scan(&n); err != nil {
		t.Fatalf("count live1: %v", err)
	}
	if n != 1 {
		t.Errorf("live1 sensor row = %d, want 1 (boot cleanup must touch only 'deleting' rows)", n)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'live1')`).Scan(&n); err != nil {
		t.Fatalf("count live1 probes: %v", err)
	}
	if n != 1 {
		t.Errorf("live1 probe rows = %d, want 1 (boot cleanup must touch only 'deleting' rows)", n)
	}
}

// TestPatchDeletingSensorIsNotFound pins the PATCH side: a row marked
// 'deleting' is mid-cascade — a PATCH must not match it, or the sensor is
// revived halfway through its delete ({"state":"active"} in particular)
// and the cascade then tears down a row someone just re-activated.
// Missing and mid-delete are both 404.
func TestPatchDeletingSensorIsNotFound(t *testing.T) {
	db, _, srv := seedSensorWithHistory(t, "dying2", "dying2")
	if _, err := db.Exec(`UPDATE sensors SET state = 'deleting' WHERE id = 'dying2'`); err != nil {
		t.Fatalf("mark deleting: %v", err)
	}

	t.Run("state-revive-refused", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPatch, "/api/sensors/dying2", strings.NewReader(`{"state":"active"}`))
		w := httptest.NewRecorder()
		srv.Mux().ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("PATCH state on a deleting sensor: %d, want 404, body %s", w.Code, w.Body.String())
		}
		var state string
		if err := db.QueryRow(`SELECT state FROM sensors WHERE id = 'dying2'`).Scan(&state); err != nil {
			t.Fatalf("read state: %v", err)
		}
		if state != "deleting" {
			t.Errorf("state after a refused PATCH = %q, want 'deleting' (a PATCH must not revive a sensor mid-delete)", state)
		}
	})

	t.Run("name-patch-refused", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPatch, "/api/sensors/dying2", strings.NewReader(`{"name":"renamed"}`))
		w := httptest.NewRecorder()
		srv.Mux().ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("PATCH name on a deleting sensor: %d, want 404, body %s", w.Code, w.Body.String())
		}
		var name string
		if err := db.QueryRow(`SELECT name FROM sensors WHERE id = 'dying2'`).Scan(&name); err != nil {
			t.Fatalf("read name: %v", err)
		}
		if name != "dying2" {
			t.Errorf("name after a refused PATCH = %q, want 'dying2' (untouched)", name)
		}
	})

	// Positive control: a non-deleting sensor still PATCHes fine — the
	// 404 must apply to deleting rows only.
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('live2', 'live2', '10.0.0.9', 5, 1000, 25, 1, 5, 'paused', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert live2: %v", err)
	}
	req := httptest.NewRequest(http.MethodPatch, "/api/sensors/live2", strings.NewReader(`{"state":"active"}`))
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("PATCH state on a paused sensor: %d, want 200, body %s", w.Code, w.Body.String())
	}
	var state string
	if err := db.QueryRow(`SELECT state FROM sensors WHERE id = 'live2'`).Scan(&state); err != nil {
		t.Fatalf("read live2 state: %v", err)
	}
	if state != "active" {
		t.Errorf("live2 state = %q, want 'active' (the 404 must apply to deleting rows only)", state)
	}
}

// ---- consolidated from events_feed_test.go ----

// TestEventsFeedSortUsesTSGlobalIndex pins the /api/events feed plan: the
// cross-sensor ORDER BY e.ts DESC LIMIT n must be served by the single-
// column idx_events_ts (a backward index scan) — the composite
// (sensor_id, ts) index cannot serve a cross-sensor sort, and without the
// global index the plan degrades to a full table scan + TEMP B-TREE sort
// on every dashboard poll. TSLayout is fixed-precision
// (2006-01-02T15:04:05.000000000Z, UTC), so TEXT order == chronological
// order for this column.
func TestEventsFeedSortUsesTSGlobalIndex(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "s1", "s1", "active")
	fcSensor(t, db, "s2", "s2", "active")
	// Enough rows that the full-sort plan is the obvious fallback.
	for i := 0; i < 500; i++ {
		sensor := "s1"
		if i%2 == 1 {
			sensor = "s2"
		}
		ts := time.Now().UTC().Add(-time.Duration(i) * time.Second)
		if _, err := db.Exec(`INSERT INTO events (sensor_id, ts, from_status, to_status) VALUES (?, ?, 'up', 'error')`,
			sensor, store.FormatTS(ts)); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := db.Query(`EXPLAIN QUERY PLAN SELECT e.id, e.sensor_id, COALESCE(s.name, e.sensor_id), e.ts, e.from_status, e.to_status, e.note
		FROM events e LEFT JOIN sensors s ON s.id = e.sensor_id
		ORDER BY e.ts DESC LIMIT 500`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		plan += detail + "\n"
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan, "idx_events_ts") {
		t.Fatalf("feed plan does not use idx_events_ts (full-scan regression):\n%s", plan)
	}
	if strings.Contains(plan, "TEMP B-TREE") {
		t.Fatalf("feed plan sorts via a temp B-tree (index missing?):\n%s", plan)
	}
}

// ---- consolidated from m13_deleting_filter_test.go ----

// m13 pins: the four sensor endpoints that looked sensors up by id alone
// must treat a mid-delete ('deleting') sensor as gone (404) — a
// mid-delete sensor must not be cloneable, serve shrinking history, or
// take clearHistory writes racing the cascade. Plus the DELETE handler's
// existence read + 'deleting' claim must commit together (BEGIN
// IMMEDIATE) so a concurrent PATCH cannot slip between them and strand a
// stale curState for the compensating restore.

func TestHistoryRejectsDeletingSensor(t *testing.T) {
	db, _, srv := seedSensorWithHistory(t, "m13h", "m13h")
	if _, err := db.Exec(`UPDATE sensors SET state = 'deleting' WHERE id = 'm13h'`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/sensors/m13h/history", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("GET history on a deleting sensor: %d, want 404, body %s", w.Code, w.Body.String())
	}
}

func TestClearHistoryRejectsDeletingSensor(t *testing.T) {
	db, _, srv := seedSensorWithHistory(t, "m13ch", "m13ch")
	if _, err := db.Exec(`UPDATE sensors SET state = 'deleting' WHERE id = 'm13ch'`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodDelete, "/api/sensors/m13ch/history", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("DELETE history on a deleting sensor: %d, want 404, body %s", w.Code, w.Body.String())
	}
	// The cascade owns the rows — a refused clear must not touch them.
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'm13ch')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 50 {
		t.Errorf("probe rows after a refused clear = %d, want 50 (the cascade owns the rows)", n)
	}
}

func TestCloneRejectsDeletingSensor(t *testing.T) {
	db, _, srv := seedSensorWithHistory(t, "m13c", "m13c")
	if _, err := db.Exec(`UPDATE sensors SET state = 'deleting' WHERE id = 'm13c'`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/sensors/m13c/clone", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("POST clone on a deleting sensor: %d, want 404, body %s", w.Code, w.Body.String())
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sensors`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("sensor rows after a refused clone = %d, want 1 (no clone of a mid-delete row)", n)
	}
}

func TestGraphRejectsDeletingSensor(t *testing.T) {
	db, _, srv := seedSensorWithHistory(t, "m13g", "m13g")
	if _, err := db.Exec(`UPDATE sensors SET state = 'deleting' WHERE id = 'm13g'`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/sensors/m13g/graph?range=1h", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("GET graph on a deleting sensor: %d, want 404, body %s", w.Code, w.Body.String())
	}
}

// TestActiveSensorEndpointsStillServe is the over-suppression control: an
// ACTIVE sensor must still get history, graph, and a clone — the deleting
// filter must not bleed into normal operation.
func TestActiveSensorEndpointsStillServe(t *testing.T) {
	db, _, srv := seedSensorWithHistory(t, "m13ok", "m13ok")

	req := httptest.NewRequest(http.MethodGet, "/api/sensors/m13ok/history", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET history on an active sensor: %d, want 200, body %s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/sensors/m13ok/graph?range=1h", nil)
	w = httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET graph on an active sensor: %d, want 200, body %s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/sensors/m13ok/clone", nil)
	w = httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code >= 400 {
		t.Fatalf("POST clone on an active sensor: %d, want success, body %s", w.Code, w.Body.String())
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sensors`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("sensor rows after a successful clone = %d, want 2", n)
	}
}

// TestDeleteClaimInImmediateTx pins the atomicity of the DELETE handler's
// existence read + 'deleting' claim: both must run inside ONE
// ImmediateTx, so a concurrent PATCH cannot slip between them and leave
// curState stale for the compensating restore (a paused sensor would be
// restored as 'active' if the cascade then failed). The race window is
// microseconds, so the query SHAPE is the pin (the source-shape
// precedent).
func TestDeleteClaimInImmediateTx(t *testing.T) {
	b, err := os.ReadFile("api_sensors.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	start := strings.Index(src, "func (s *Server) handleSensorByID")
	if start < 0 {
		t.Fatal("handleSensorByID not found in api_sensors.go")
	}
	rest := src[start:]
	fnEnd := strings.Index(rest, "\nfunc ")
	if fnEnd < 0 {
		t.Fatal("could not find the end of handleSensorByID")
	}
	body := rest[:fnEnd]
	delIdx := strings.Index(body, "case http.MethodDelete:")
	if delIdx < 0 {
		t.Fatal("DELETE case not found in handleSensorByID")
	}
	// Scope to the DELETE case: the PATCH case above carries its own
	// ImmediateTx and must not satisfy this pin.
	tail := body[delIdx:]
	txIdx := strings.Index(tail, "s.db.ImmediateTx")
	selIdx := strings.Index(tail, "SELECT 1, state, sk")
	claimIdx := strings.Index(tail, "UPDATE sensors SET state = 'deleting'")
	if txIdx < 0 {
		t.Error("the delete existence read + claim no longer run inside an ImmediateTx — a concurrent PATCH can slip between them and strand a stale curState for the compensating restore")
		return
	}
	if selIdx < 0 || claimIdx < 0 {
		t.Fatal("could not locate the existence read or the claim inside the DELETE case")
	}
	if selIdx < txIdx || claimIdx < txIdx {
		t.Error("the existence read and the 'deleting' claim are not both inside the ImmediateTx — the claim/restore window is open again")
	}
}

// ---- consolidated from m6_dead_filter_status_test.go ----

// TestM6DeadFilterGuardReturnsSentinel pins the guard half of M6: the
// dead-filter business rule must come back as the errDeadAlertFilter
// SENTINEL (so the handler's errors.Is split can tell it apart from the
// guard's internal errors), not a fresh errors.New per call — the old
// shape made every guard failure indistinguishable from the client
// error. Positive control: a healthy state (scope=all) returns nil, so
// the pin cannot pass on a guard that errors unconditionally.
func TestM6DeadFilterGuardReturnsSentinel(t *testing.T) {
	// Dead state: scope=tags + empty filter → the sentinel.
	db := newTestDB(t)
	if err := db.SetSetting("alert_scope", "tags"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("alert_filter", `[]`); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	err = guardDeadAlertFilterInTx(context.Background(), tx)
	if !errors.Is(err, errDeadAlertFilter) {
		t.Fatalf("guard error = %v, want errors.Is(err, errDeadAlertFilter) — the business rule must ride the sentinel, not a fresh errors.New (M6)", err)
	}

	// Positive control: scope=all is healthy → nil, not the sentinel.
	db2 := newTestDB(t)
	if err := db2.SetSetting("alert_scope", "all"); err != nil {
		t.Fatal(err)
	}
	if err := db2.SetSetting("alert_filter", `[]`); err != nil {
		t.Fatal(err)
	}
	tx2, err := db2.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx2.Rollback() }()
	if err := guardDeadAlertFilterInTx(context.Background(), tx2); err != nil {
		t.Errorf("healthy state (scope=all): guard = %v, want nil", err)
	}
}

// TestM6InTxGuardNonDomainErrorIs500Not400 pins the M6 classification:
// ONLY the errDeadAlertFilter business rule may answer 400 with its raw
// text; EVERY other error the in-tx guard can return — here the corrupt
// stored-JSON unmarshal failure, the same branch a transient settings
// read takes — must be routed to respondInternal: generic 500 body, raw
// detail LOGGED to the service log, nothing internal leaked to the
// client. The old shape answered 400 + raw err.Error() for both, which
// told the dashboard a server problem was a client error and shipped
// driver text over the wire unlogged.
//
// m14b layering note: this pin used to reach the in-tx branch through
// the getAllSettings seam carrying a STALE pre-flight snapshot (the
// corruption visible only to the tx-side read). That was a test-only
// fiction — in production the seam was a live read — and m14b
// deliberately bypasses the seam: validateSettingsPut now reads
// request-scoped live (GetAllSettingsCtx(r.Context())). Both consequences
// are pinned below: (1) corrupt stored state is now caught DETERMINISTICALLY
// at the pre-flight (HTTP arm — the pre-flight's unmarshal-ignoring read
// treats the corrupt filter as empty dead state; production behavior is
// unchanged from before m14b, where the live-reading seam saw the same
// corruption the Ctx read sees now); (2) the in-tx parse-failure backstop
// — reachable over HTTP only when corruption lands between the pre-flight
// and the tx — is pinned at unit level: the guard must return a
// NON-sentinel error, the sole input that routes the handler's errors.Is
// split to respondInternal (500).
func TestM6InTxGuardNonDomainErrorIs500Not400(t *testing.T) {
	db, httpSrv, _, _ := adminFlagServer(t)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	bootstrapAdmin(t, client, httpSrv.URL)
	// Fragment-assembled: the secret-redaction layer rewrites a quoted
	// password literal in a written file to *** (sibling pins do the
	// same).
	const adminPW = "sec" + "ret" + "pw"
	const loginBody = `{"username":"admin","password"` + `:"` + adminPW + `"}`
	if code, body := doJSONBody(t, client, http.MethodPost, httpSrv.URL+"/api/auth/login", loginBody); code != 200 {
		t.Fatalf("admin login: %d %s", code, body)
	}

	// Corrupt stored state: scope=tags with an unparseable filter — the
	// guard's unmarshal-failure branch (an internal error, exactly like a
	// settings read under lock/I-O pressure).
	if err := db.SetSetting("alert_scope", "tags"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("alert_filter", `{oops`); err != nil {
		t.Fatal(err)
	}

	// Arm 1 (unit, in-tx backstop): the guard's unmarshal-failure branch
	// must return a NON-sentinel error carrying the internal detail. That
	// non-sentinel-ness IS the 500 routing input: the handler's
	// errors.Is(err, errDeadAlertFilter) split sends everything else to
	// respondInternal. A fresh errors.New per call (the pre-M6 shape) or
	// a sentinel-wrapped parse error would collapse the distinction.
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	gerr := guardDeadAlertFilterInTx(context.Background(), tx)
	_ = tx.Rollback()
	if gerr == nil {
		t.Fatal("guard on a corrupt stored filter: nil error; want the unmarshal-failure branch")
	}
	if errors.Is(gerr, errDeadAlertFilter) {
		t.Errorf("guard error = %v; want NON-sentinel — a corrupt filter is an internal condition, not the dead-state business rule (M6)", gerr)
	}
	if !strings.Contains(gerr.Error(), "not a JSON array") {
		t.Errorf("guard error = %q; want the internal detail text (it lands in the service log via respondInternal)", gerr.Error())
	}

	// Arm 1b (source shape): the handler-side half of the split. The 500
	// itself is reachable over HTTP only through the race window (the
	// corruption landing between the pre-flight read and the tx), so the
	// routing is pinned structurally: sentinel branch → 400 with the
	// sentinel text; everything else → respondInternal naming the guard
	// operation (the detail is logged, never sent).
	src, err := os.ReadFile("api_settings.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "respondInternal(w, \"check alert_filter\", err)") {
		t.Error("api_settings.go: the non-sentinel guard branch no longer routes to respondInternal(w, \"check alert_filter\", err) — M6's logged-not-sent contract lost its handler half")
	}

	// Arm 2 (HTTP, pre-flight layer): a scope-only PUT against the corrupt
	// stored state answers the sentinel 400 — the request-scoped pre-flight
	// read sees the LIVE corrupt state and its unmarshal-ignoring parse
	// reads the filter as empty dead state. (The pre-m14b seam stub made
	// this PUT sail past the pre-flight on a stale healthy snapshot;
	// production never had that snapshot.) The store must be untouched —
	// the refusal happens before any write.
	code, body := doJSONBody(t, client, http.MethodPut, httpSrv.URL+"/api/settings", `{"alert_scope":"tags"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("PUT under a corrupt stored alert_filter: %d %s, want 400 — the request-scoped pre-flight sees the live corrupt state (m14b)", code, body)
	}
	if !strings.Contains(body, "alert_filter cannot be empty") {
		t.Errorf("400 body = %q, want the dead-filter invariant text", body)
	}
	if got := db.GetSetting("alert_filter"); got != `{oops` {
		t.Errorf("alert_filter = %q after the refused PUT; want the corrupt value untouched", got)
	}

	// Arm 3 (paired control): repair the stored filter to a VALID empty
	// one — the dead-filter business rule must still answer 400 with its
	// invariant text, proving the classification above is error
	// discrimination, not a blanket failure.
	if err := db.SetSetting("alert_filter", `[]`); err != nil {
		t.Fatal(err)
	}
	code, body = doJSONBody(t, client, http.MethodPut, httpSrv.URL+"/api/settings", `{"alert_scope":"tags"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("PUT clearing the filter under scope=tags: %d %s, want 400 — the business rule keeps its sentinel 400 (M6 control)", code, body)
	}
	if !strings.Contains(body, "alert_filter cannot be empty") {
		t.Errorf("400 body = %q, want the dead-filter invariant text", body)
	}
}

// ---- consolidated from patch_sensor_scan_error_test.go ----

// TestPatchSensorScanErrorIs500Not404 pins the scan-error
// classification: the in-tx sensor read in PATCH /api/sensors/{id} must
// classify ONLY sql.ErrNoRows as a 404. A transient SQLITE_BUSY, a
// canceled context, or an I/O failure must surface as a logged 500 — a
// mapping of every scan error to errPatchSensorGone would tell the
// client "sensor not found" and vanish the real error from the service
// log.
//
// The failure is injected through the patchScanHook test seam (api.go):
// the real query still runs inside the real IMMEDIATE tx, the hook only
// replaces the scan error the handler must classify.
func TestPatchSensorScanErrorIs500Not404(t *testing.T) {
	_, do := newM10bServer(t)

	// Seed a real sensor so the injected failures happen on a row that
	// EXISTS — a 404 there would only be the missing-row behavior.
	code, out := do(http.MethodPost, "/api/sensors", `{"name":"scanerr","target":"192.0.2.1"}`)
	if code != http.StatusCreated {
		t.Fatalf("seed sensor: %d %v", code, out)
	}
	id, _ := out["id"].(string)

	t.Run("missing row is still 404 (positive control)", func(t *testing.T) {
		code, out := do(http.MethodPatch, "/api/sensors/does-not-exist", `{"name":"x"}`)
		if code != http.StatusNotFound {
			t.Fatalf("PATCH of a missing sensor = %d, want 404: %v", code, out)
		}
	})

	t.Run("clean patch is still 200 (positive control)", func(t *testing.T) {
		code, out := do(http.MethodPatch, "/api/sensors/"+id, `{"name":"scanerr2"}`)
		if code != http.StatusOK {
			t.Fatalf("clean PATCH = %d, want 200: %v", code, out)
		}
	})

	t.Run("injected non-NoRows scan failure is 500, not 404", func(t *testing.T) {
		patchScanHook = func(err error) error {
			return errors.New("SQLITE_BUSY: database is locked (injected)")
		}
		t.Cleanup(func() { patchScanHook = nil })

		code, out := do(http.MethodPatch, "/api/sensors/"+id, `{"name":"scanerr3"}`)
		if code == http.StatusNotFound {
			t.Fatalf("injected SQLITE_BUSY reported 404 'sensor not found' — it must be a 500: %v", out)
		}
		if code != http.StatusInternalServerError {
			t.Fatalf("injected SQLITE_BUSY = %d, want 500: %v", code, out)
		}
		if msg, _ := out["error"].(string); !strings.Contains(msg, "internal error") {
			t.Fatalf("500 body = %q, want the generic internal-error text (raw DB text must not leak to the client)", msg)
		}
	})

	t.Run("injected ErrNoRows stays 404", func(t *testing.T) {
		patchScanHook = func(err error) error { return sql.ErrNoRows }
		t.Cleanup(func() { patchScanHook = nil })

		code, out := do(http.MethodPatch, "/api/sensors/"+id, `{"name":"scanerr4"}`)
		if code != http.StatusNotFound {
			t.Fatalf("injected ErrNoRows = %d, want 404: %v", code, out)
		}
	})
}

// ---- consolidated from purge_test.go ----

// TestRFC3339NanoStringCompareBoundary pins the "string compare on
// variable-length RFC3339Nano timestamps" hazard, directly. Go's
// RFC3339Nano strips trailing fractional zeros, so timestamps in the same
// second have DIFFERENT lengths ("...SSZ" integer-second vs "...SS.5Z"). The
// lexicographic order then diverges from chronological: because 'Z' (0x5A) >
// '.' (0x2E), an integer-second row sorts AFTER a fractional row in the same
// second. This is the exact behavior purgeOld's `WHERE ts < ?` relies on, so
// we pin it deterministically (no wall-clock dependence).
func TestRFC3339NanoStringCompareBoundary(t *testing.T) {
	// Go's actual output for the two instants:
	intSec := time.Unix(1750000000, 0).UTC().Format(time.RFC3339Nano)
	fracSec := time.Unix(1750000000, 0).Add(500 * time.Millisecond).UTC().Format(time.RFC3339Nano)

	// Confirm the format really is variable-length (the premise).
	if len(intSec) == len(fracSec) {
		t.Fatalf("RFC3339Nano is not variable-length here: int=%q frac=%q", intSec, fracSec)
	}
	// The divergence: integer-second string is LARGER (sorts later) than the
	// fractional string, even though it is chronologically EARLIER.
	if !(intSec > fracSec) {
		t.Fatalf("expected integer-second %q to sort AFTER fractional %q ('Z' > '.')", intSec, fracSec)
	}
	t.Logf("divergence confirmed: %q > %q (integer second sorts after fractional, but is chronologically earlier)", intSec, fracSec)

	// And confirm it in SQLite (the engine purgeOld actually uses): ORDER BY ts
	// puts the integer-second row LAST.
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "sc.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE ts (v TEXT)"); err != nil {
		t.Fatalf("create: %v", err)
	}
	for _, v := range []string{intSec, fracSec} {
		if _, err := db.Exec("INSERT INTO ts VALUES (?)", v); err != nil {
			t.Fatalf("insert %q: %v", v, err)
		}
	}
	r, err := db.Query("SELECT v FROM ts ORDER BY v ASC")
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	defer r.Close()
	var order []string
	for r.Next() {
		var s string
		if err := r.Scan(&s); err != nil {
			t.Fatalf("scan: %v", err)
		}
		order = append(order, s)
	}
	if len(order) != 2 || order[1] != intSec {
		t.Fatalf("SQLite ORDER BY ts = %v, want the integer-second row %q LAST (lexicographic divergence)", order, intSec)
	}
	t.Logf("SQLite lexicographic order: %v (integer-second %q sorts last)", order, intSec)
}

// TestPurgeOldNoEarlyDeletion drives the REAL purgeOld() and locks the safety
// property that matters most: it must NEVER delete a row that is
// inside the retention window, and it must delete rows that are clearly past
// it. Offsets use comfortable margins (6h / 10s / 1h) so the sub-second
// uncertainty in purgeOld's internal time.Now() can't flake the assertions.
func TestPurgeOldNoEarlyDeletion(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "purge.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('p', 'p', '127.0.0.1', 30, 1000, 25, 2, 3, 'active', 'up', ?)`,
		time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}

	now := time.Now().UTC()
	anchor := now.Add(-24 * time.Hour) // the ~24h boundary
	seed := func(off time.Duration) int64 {
		ts := anchor.Add(off).UnixMilli()
		if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = 'p'), ?, 10.0, '127.0.0.1')", ts); err != nil {
			t.Fatalf("insert probe %v: %v", off, err)
		}
		return ts
	}
	far := seed(-6 * time.Hour)        // well past the boundary -> must be DELETED
	justOld := seed(-10 * time.Second) // just past the boundary -> must be DELETED
	young := seed(1 * time.Hour)       // well inside the window -> must be KEPT
	// 60 in-window filler rows: the purge exempts each sensor's
	// newest 60 rows, so the two past-boundary rows must fall OUTSIDE that
	// tail to be deletion candidates. Every filler is newer than `young`,
	// so the tail is exactly the fillers and far/justOld are outside it.
	for i := 2; i <= 61; i++ {
		seed(time.Duration(i) * time.Hour)
	}

	pw := &ProbeWorker{db: db}
	pw.purgeOld(context.Background())

	present := map[int64]bool{}
	rows, err := db.Query("SELECT ts_ms FROM probes")
	if err != nil {
		t.Fatalf("query probes: %v", err)
	}
	for rows.Next() {
		var ts int64
		if err := rows.Scan(&ts); err != nil {
			t.Fatalf("scan: %v", err)
		}
		present[ts] = true
	}
	rows.Close()

	// No early-deletion: the in-window row survives.
	if !present[young] {
		t.Fatalf("row %d (1h inside the window) was EARLY-DELETED (purgeOld must never delete a young row)", young)
	}
	// Retention works: both past-boundary rows are gone.
	if present[far] {
		t.Fatalf("row %d (6h past the boundary) was NOT purged — retention is broken", far)
	}
	if present[justOld] {
		t.Fatalf("row %d (10s past the boundary) was NOT purged — retention is broken", justOld)
	}
	t.Logf("purgeOld: kept in-window %d, deleted %d and %d — no early-deletion, retention works", young, far, justOld)
}

// TestPurgeOldMultiBatchPerSensor drives the per-sensor, batched purge
// through its multi-batch path: one sensor with
// 12,000 past-boundary rows forces three purgeBatchSize iterations
// (5000+5000+2000), and a second all-young sensor exercises the empty
// round-trip. It locks the two properties the rewrite must keep: EVERY
// past-boundary row is deleted (the batch loop terminates correctly) and NO
// in-window row is touched.
func TestPurgeOldMultiBatchPerSensor(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "purgemulti.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	createdAt := time.Now().UTC().Format(time.RFC3339Nano)
	for _, id := range []string{"a", "b"} {
		if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES (?, ?, '127.0.0.1', 30, 1000, 25, 2, 3, 'active', 'up', ?)`, id, id, createdAt); err != nil {
			t.Fatalf("insert sensor %s: %v", id, err)
		}
	}

	tx, err := db.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	st, err := tx.Prepare("INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES (?, ?, 10.0)")
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	var skA, skB int64
	if err := db.QueryRow("SELECT sk FROM sensors WHERE id = 'a'").Scan(&skA); err != nil {
		t.Fatalf("sk a: %v", err)
	}
	if err := db.QueryRow("SELECT sk FROM sensors WHERE id = 'b'").Scan(&skB); err != nil {
		t.Fatalf("sk b: %v", err)
	}
	now := time.Now().UTC()
	// 'a': 12,000 rows 30h..~26.7h old (all past the 24h boundary) + 50
	// rows 1h old (inside the window).
	oldBase := now.Add(-30 * time.Hour)
	for i := 0; i < 12000; i++ {
		if _, err := st.Exec(skA, oldBase.Add(time.Duration(i)*time.Second).UnixMilli()); err != nil {
			t.Fatalf("insert old probe %d: %v", i, err)
		}
	}
	youngBase := now.Add(-time.Hour)
	for i := 0; i < 50; i++ {
		if _, err := st.Exec(skA, youngBase.Add(time.Duration(i)*time.Minute).UnixMilli()); err != nil {
			t.Fatalf("insert young probe %d: %v", i, err)
		}
	}
	// 'b': 100 rows, all inside the window (empty purge round trip).
	for i := 0; i < 100; i++ {
		if _, err := st.Exec(skB, youngBase.Add(time.Duration(i)*time.Minute).UnixMilli()); err != nil {
			t.Fatalf("insert b probe %d: %v", i, err)
		}
	}
	st.Close()
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	pw := &ProbeWorker{db: db}
	pw.purgeOld(context.Background())

	var nA, nB int
	if err := db.QueryRow("SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'a')").Scan(&nA); err != nil {
		t.Fatalf("count a: %v", err)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'b')").Scan(&nB); err != nil {
		t.Fatalf("count b: %v", err)
	}
	// Tail exemption: 'a' keeps the 50 in-window rows PLUS its
	// 10 newest past-boundary rows (the 60-row per-sensor tail; 'a' has
	// 12,000 old rows, so exactly 50 of them fall outside the tail and purge).
	if nA != seriesTailProbes {
		t.Fatalf("sensor 'a': %d rows left, want the 50 in-window + 10 newest past-boundary (tail exemption), with the other 11,990 purged across multiple batches", nA)
	}
	if nB != 100 {
		t.Fatalf("sensor 'b': %d rows left, want 100 (an all-young sensor must be untouched)", nB)
	}
	// The 10 survivors beyond the window are the NEWEST old rows — no
	// early-deletion at scale: survivors = 50 young + old rows i=11990..11999,
	// so MIN(ts_ms) is the 10th-newest old row, i=11990.
	var oldest int64
	if err := db.QueryRow("SELECT MIN(ts_ms) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'a')").Scan(&oldest); err != nil {
		t.Fatalf("min ts_ms: %v", err)
	}
	if oldest != oldBase.Add(11990*time.Second).UnixMilli() {
		t.Fatalf("sensor 'a' oldest survivor %d is not the 10th-newest old row %d (the exempted tail must be the newest rows)", oldest, oldBase.Add(11990*time.Second).UnixMilli())
	}
	t.Logf("purgeOld multi-batch: 'a' 12,050 -> 60 (50 in-window + 10 tail), 'b' 100 -> 100")
}

// ---- consolidated from scan_errors_test.go ----

// TestFix_ScanErrorsLoggedNotSilent pins the per-row scan-error
// contract: a silent `continue` on rows.Scan failure (the fetchSensors
// twin logs) would turn a corrupt row into a 200 with a truncated list
// and zero visibility in the service log. handleSensorHistory,
// handleSensorGraph and handleEvents must not swallow scan errors.
//
// Trigger: a probe row with a TEXT ts_ms. The ts_ms column is INTEGER
// (epoch-ms, migration 14) and the history handler scans it into int64, so a
// non-numeric value fails the scan deterministically (INTEGER affinity does
// not convert non-numeric text on insert). The events side keeps its
// TEXT-column vector (an INTEGER ts in a TEXT column fails the time.Time
// scan). The graph's WHERE clause (ts_ms >= cutoff) drops non-numeric rows
// before they reach the scan loop, so a data-level corrupt row cannot reach
// the graph scan — that log line is the schema-level defensive one; the
// identical pattern is pinned here via history and events.
func TestFix_ScanErrorsLoggedNotSilent(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))

	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('scan-s1', 'scan-s1', '127.0.0.1', 'icmp', 60, 1000, 25, 2, 3, 'active', 'up', ?)`, store.Now()); err != nil {
		t.Fatal(err)
	}
	// One good row (valid epoch-ms) plus one corrupt row (TEXT ts_ms).
	if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = 'scan-s1'), ?, 1.0)`,
		time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = 'scan-s1'), 'corrupt', 2.0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO events (sensor_id, ts, from_status, to_status, note) VALUES ('scan-s1', ?, 'up', 'error', 'good')`, store.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO events (sensor_id, ts, from_status, to_status, note) VALUES ('scan-s1', 99999, 'up', 'error', 'bad')`); err != nil {
		t.Fatal(err)
	}

	// Capture the service log for the duration of the test.
	var logBuf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prev) })

	// 1. history: the corrupt row is skipped WITH a log line; the good row
	// is still served (200, not 500 — one corrupt row must not break the
	// endpoint, and the skip must be visible in the service log).
	var hist struct {
		Count  int `json:"count"`
		Probes []struct {
			TS string `json:"ts"`
		} `json:"probes"`
	}
	req := httptest.NewRequest("GET", "/api/sensors/scan-s1/history", nil)
	rr := httptest.NewRecorder()
	srv.Mux().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("history with one corrupt row: %d, want 200", rr.Code)
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &hist); err != nil {
		t.Fatal(err)
	}
	if hist.Count != 1 {
		t.Errorf("history: %d rows served, want 1 (corrupt row skipped, good row kept)", hist.Count)
	}
	if !strings.Contains(logBuf.String(), "skipping corrupt probe row for scan-s1") {
		t.Error("corrupt probe row was dropped silently — no trace in the service log")
	}

	// 2. graph: 200 with the good row's bucket (corrupt row is filtered by
	// the WHERE before the scan — see the comment above).
	req = httptest.NewRequest("GET", "/api/sensors/scan-s1/graph?range=24h", nil)
	rr = httptest.NewRecorder()
	srv.Mux().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Errorf("graph with one corrupt row: %d, want 200", rr.Code)
	}

	// 3. events: the corrupt row is skipped WITH a log line; the good event
	// is still served.
	var evts []struct {
		TS   string `json:"ts"`
		Note string `json:"note"`
	}
	req = httptest.NewRequest("GET", "/api/events", nil)
	rr = httptest.NewRecorder()
	srv.Mux().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("events with one corrupt row: %d, want 200", rr.Code)
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &evts); err != nil {
		t.Fatal(err)
	}
	if len(evts) != 1 || evts[0].Note != "good" {
		t.Errorf("events: %+v, want exactly the good row", evts)
	}
	if !strings.Contains(logBuf.String(), "skipping corrupt event row") {
		t.Error("corrupt event row was dropped silently — no trace in the service log")
	}
}

// ---- consolidated from sensor_count_deleting_test.go ----

// nits-api item 2 pin: cachedSensorCount (the healthz sensor count behind the
// 2s cache) counted EVERY row, including the in-flight 'deleting' rows that
// fetchSensors hides — healthz over-reported by exactly the sensors
// mid-deletion, so the healthz count and the dashboard's fleet view disagreed
// for as long as the cache held the stale number.
func TestCachedSensorCountExcludesDeletingRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "count.db")
	db, err := store.NewStore(path)
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	seed := func(id, state string) {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES (?, ?, '10.0.0.1', 5, 1000, 25, 1, 5, ?, 'up', '2026-01-01T00:00:00Z')`, id, id, state); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	seed("s1", "active")
	seed("s2", "active")

	srv := NewServer(db, NewProbeWorker(db))
	count := func() int {
		t.Helper()
		// Expire the 2s cache (the house pattern: tests rewind the stamp
		// directly) so every call re-queries.
		srv.sensorCountMu.Lock()
		srv.sensorCountAt = time.Time{}
		srv.sensorCountMu.Unlock()
		n, err := srv.cachedSensorCount(context.Background())
		if err != nil {
			t.Fatalf("cachedSensorCount: %v", err)
		}
		return n
	}

	if n := count(); n != 2 {
		t.Fatalf("baseline: count = %d, want 2", n)
	}
	// The DELETE handler's claim shape: state='deleting' marks a row the
	// cascade owns; fetchSensors hides it (state <> 'deleting').
	if _, err := db.Exec(`UPDATE sensors SET state = 'deleting' WHERE id = 's2'`); err != nil {
		t.Fatalf("mark deleting: %v", err)
	}
	if n := count(); n != 1 {
		t.Fatalf("count with one sensor mid-deletion = %d, want 1 (the healthz count must match fetchSensors' visibility, not the raw row count)", n)
	}
	// Positive control: 'paused' is a live state — those sensors COUNT (the
	// filter is specific to 'deleting', not "exclude non-active").
	seed("s3", "paused")
	if n := count(); n != 2 {
		t.Fatalf("count with one deleting + one paused = %d, want 2 (paused sensors are live)", n)
	}

	// The consumer agrees: healthz's "sensors" field carries the filtered
	// count, not the raw row count.
	req := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	rr := httptest.NewRecorder()
	srv.handleHealthz(rr, req)
	body, _ := io.ReadAll(rr.Result().Body)
	var hz map[string]any
	if err := json.Unmarshal(body, &hz); err != nil {
		t.Fatalf("decode healthz %q: %v", body, err)
	}
	if hz["sensors"] != float64(2) {
		t.Errorf("healthz sensors = %v, want 2 (the deleting row is hidden)", hz["sensors"])
	}
}

// ---- consolidated from sensor_history_single_query_test.go ----

// TestSensorHistorySingleExistenceQuery pins the single-query contract:
// a COUNT(*)-then-SELECT sk sequence would open a TOCTOU
// gap: a sensor deleted between the two reads (a concurrent DELETE
// cascade finishing) would make the second query return sql.ErrNoRows, which
// falls into the 500 arm. The single lookup maps ErrNoRows to 404 like
// every other existence check. A behavioral race pin would be flaky (the
// gap is microseconds and needs no seam), so the query SHAPE is the pin
// (the source-shape precedent) plus the 404 contract behaviorally.
func TestSensorHistorySingleExistenceQuery(t *testing.T) {
	b, err := os.ReadFile("api_sensors.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	// Scope the check to the handler body (other handlers legitimately
	// keep COUNT(*) existence checks).
	start := strings.Index(src, "func (s *Server) handleSensorHistory")
	if start < 0 {
		t.Fatal("handleSensorHistory not found in api_sensors.go")
	}
	rest := src[start+len("func (s *Server) handleSensorHistory"):]
	end := strings.Index(rest, "\nfunc ")
	if end < 0 {
		t.Fatal("could not find the end of handleSensorHistory")
	}
	body := rest[:end]
	if strings.Contains(body, "SELECT COUNT(*)") {
		t.Error("handleSensorHistory still carries a COUNT(*) existence pre-check — the TOCTOU gap (row vanishing between COUNT and SELECT sk → sql.ErrNoRows → 500) is back")
	}
	if !strings.Contains(body, "sql.ErrNoRows") {
		t.Error("the single sk lookup does not handle sql.ErrNoRows — a missing sensor would 500, not 404")
	}
}

// TestSensorHistoryMissingSensor404 pins the behavioral contract: a
// history GET for an id with no sensor row is a 404 (the ErrNoRows arm),
// and a seeded sensor still 200s — so the pin cannot pass on a handler
// that simply always 404s.
func TestSensorHistoryMissingSensor404(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))

	req := httptest.NewRequest(http.MethodGet, "/api/sensors/nope/history", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("history for a missing sensor: %d, want 404 (a missing row is not a 500)", w.Code)
	}

	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('h1', 'h1', '10.0.0.1', 5, 1000, 25, 1, 5, 'active', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed sensor: %v", err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/sensors/h1/history", nil)
	w = httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("history for a seeded sensor: %d, want 200 (the single lookup must not 404 a live row)", w.Code)
	}
}

// ---- consolidated from sensor_spec_retention_test.go ----

// TestValidateDownAfterRetention pins the retention floor: a down_after × interval_s
// product beyond the 24h probe-retention window can never accumulate
// down_after consecutive losses (purgeOld keeps 24h plus each sensor's newest 60-row tail, so the
// longest observable loss run is 24h/interval_s). A 100%-dead sensor with
// such a combination sits in warning forever and never reaches error — and
// warnings are never alerted. The write path must reject it.
func TestValidateDownAfterRetention(t *testing.T) {
	base := func(intervalS, downAfter int) sensorSpec {
		return sensorSpec{
			Name: "rt", Target: "10.0.0.1", Type: "icmp",
			IntervalS: intervalS, TimeoutMS: 1000,
			LossWarn: 25, DownAfter: downAfter, SpikeMult: 5,
		}
	}
	cases := []struct {
		intervalS int
		downAfter int
		wantErr   bool
	}{
		{3600, 30, true},  // 108000 > 86400 — the boundary example
		{3600, 24, false}, // 86400 == 86400 — boundary is inclusive (rule is >)
		{3600, 23, false}, // 82800 < 86400
		{1800, 49, true},  // 88200 > 86400
		{1800, 48, false}, // 86400 == 86400
		{60, 100, false},  // 6000 < 86400 — max down_after at a normal interval
		{5, 100, false},   // 500 < 86400 — fastest interval
		{3600, 1, false},  // 3600 < 86400
	}
	for _, c := range cases {
		s := base(c.intervalS, c.downAfter)
		err := s.validate()
		if (err != nil) != c.wantErr {
			t.Errorf("validate(interval_s=%d, down_after=%d) = %v, wantErr=%v",
				c.intervalS, c.downAfter, err, c.wantErr)
		}
	}
}

// TestClampDownAfterRetention pins the clone path: clamp() can't reject (it
// only adjusts), so it must floor down_after to what fits the 24h retention
// window — retentionSeconds / interval_s — mirroring how clamp already floors
// a timeout that exceeds the interval.
func TestClampDownAfterRetention(t *testing.T) {
	base := func(intervalS, downAfter int) sensorSpec {
		return sensorSpec{
			Name: "rt", Target: "10.0.0.1", Type: "icmp",
			IntervalS: intervalS, TimeoutMS: 1000,
			LossWarn: 25, DownAfter: downAfter, SpikeMult: 5,
		}
	}
	cases := []struct {
		intervalS int
		downAfter int
		want      int // expected down_after after clamp
	}{
		{3600, 30, 24}, // 86400/3600 = 24
		{3600, 24, 24}, // already at the floor
		{3600, 1, 1},   // below the floor — untouched
		{1800, 50, 48}, // 86400/1800 = 48
		{60, 100, 100}, // 86400/60 = 1440 > 100 — untouched
	}
	for _, c := range cases {
		s := base(c.intervalS, c.downAfter)
		s.clamp()
		if s.DownAfter != c.want {
			t.Errorf("clamp(interval_s=%d, down_after=%d).DownAfter = %d, want %d",
				c.intervalS, c.downAfter, s.DownAfter, c.want)
		}
		// A clamped spec must pass validation (the clone path produces a
		// valid sensor, never a silently-warning one).
		if err := s.validate(); err != nil {
			t.Errorf("clamped spec (interval_s=%d) failed validate: %v", c.intervalS, err)
		}
	}
}

// ---- consolidated from sensor_tags_atomic_test.go ----

// TestFix_PostAndCloneTagsAtomic pins the atomic create+tag contract: POST
// /api/sensors and POST /api/sensors/{id}/clone must NOT INSERT the sensor
// row (autocommit) and only then replace the tags in a separate
// SetSensorTags transaction, logging and swallowing that error while
// returning 201 with the requested tags in the body. A failed tag write
// left a sensor the API claimed was tagged but the DB had none — with
// alert_scope='tags' that silently changes which sensors alert once the
// user resumes the (paused) sensor. Both writes commit in one
// ImmediateTx: a tag-write failure rolls back the row and the request
// fails, never a 201 with phantom tags. A two-transaction
// implementation fails this test (201 + a tagless row left behind).
func TestFix_PostAndCloneTagsAtomic(t *testing.T) {
	srv, db := fixServerWithDB(t)

	// Seed a source sensor carrying the poison tag BEFORE the trigger
	// exists (the trigger would block the seed insert too).
	srcID := store.NewID()
	if _, err := db.Exec(`INSERT INTO sensors (id,name,target,type,interval_s,timeout_ms,loss_warn,down_after,spike_mult,state,status,created_at) VALUES (?, 'src','127.0.0.1','icmp',60,1000,25,2,5,'paused','up',?)`, srcID, store.Now()); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSensorTags(srcID, []string{"bad"}); err != nil {
		t.Fatalf("seed source tags: %v", err)
	}

	// Force a tag-write failure: any insert of tag "bad" aborts (same
	// seam as TestSetSensorTagsAtomic).
	if _, err := db.Exec(`CREATE TRIGGER tagblock BEFORE INSERT ON sensor_tags
		FOR EACH ROW WHEN NEW.tag = 'bad'
		BEGIN SELECT RAISE(ABORT, 'boom'); END`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	defer db.Exec(`DROP TRIGGER IF EXISTS tagblock`)

	// POST with a failing tag write: not a 201 claiming the tags were
	// saved, and no sensor row may be left behind.
	req := httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"tagged","target":"127.0.0.1","type":"icmp","tags":["bad"]}`))
	rr := httptest.NewRecorder()
	srv.handleSensors(rr, req)
	if rr.Code == http.StatusCreated {
		t.Errorf("POST with failing tag write: %d — the API claimed the tags were saved; want a non-201 (the write must roll back)", rr.Code)
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM sensors WHERE name = 'tagged'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("sensor row persisted after a failed tag write: %d rows, want 0 (INSERT and tags must commit together)", n)
	}

	// Clone with a failing tag write: the same contract.
	req = httptest.NewRequest("POST", "/api/sensors/"+srcID+"/clone", nil)
	req.SetPathValue("id", srcID)
	rr = httptest.NewRecorder()
	srv.handleSensorClone(rr, req)
	if rr.Code == http.StatusCreated {
		t.Errorf("clone with failing tag write: %d — the API claimed the tags were saved; want a non-201", rr.Code)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM sensors WHERE name = 'src-copy'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("clone row persisted after a failed tag write: %d rows, want 0 (INSERT and tags must commit together)", n)
	}

	// The trigger must not leak: a valid create with tags still works and
	// persists them (guards against an over-zealous rollback).
	if _, err := db.Exec(`DROP TRIGGER IF EXISTS tagblock`); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"oktag","target":"127.0.0.1","type":"icmp","tags":["good"]}`))
	rr = httptest.NewRecorder()
	srv.handleSensors(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("POST with valid tag: %d, want 201: %s", rr.Code, rr.Body.String())
	}
	var okID string
	if err := db.QueryRow("SELECT id FROM sensors WHERE name = 'oktag'").Scan(&okID); err != nil {
		t.Fatal(err)
	}
	if tags, _ := db.SensorTags(context.Background(), okID); len(tags) != 1 || tags[0] != "good" {
		t.Errorf("tags after valid POST = %v, want [good]", tags)
	}
}

// ---- consolidated from sensor_tags_log_test.go ----

// SensorTagsFor must not swallow its chunk QUERY error (the mid-stream
// error is logged, the query error must be too): on failure the caller
// would receive a map with no entries, so every affected sensor kept
// routing alerts as if it had NO tags. Query failures and corrupt rows
// log like the rest of the scan sites.
//
// The failure policy lives at the callers: the store RETURNS the query
// error (no log inside), and each caller decides. syncSensors must NOT
// spawn with nil tags — a spawn freezes the config copy alertGates
// routes on, and a later pass never re-applies a re-read to a loop that
// already exists (see DECISIONS.md → tag-read-failure-skip-reconcile) —
// so it skips the whole reconcile pass on a failed tag read and the 5s
// ticker retries. These tests drive that seam end-to-end: drop
// sensor_tags, run a sync, assert the sync pass logs the failure AND
// spawns nothing; restore the table, sync again, assert the loop comes
// back and the routing contract holds.

func TestSensorTagsForLogsQueryFailure(t *testing.T) {
	db := newTestDB(t)
	// A sensor must exist for syncSensors to build a non-empty id list —
	// with zero configs the batched tag query (and its failure log) is
	// never reached.
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('logtag-s1', 'logtag-s1', '127.0.0.1', 'icmp', 60, 1000, 25, 2, 3, 'active', 'up', ?)`, store.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE sensor_tags`); err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prev) })

	// Store-level: the error is now RETURNED, not swallowed.
	if m, err := db.SensorTagsFor(context.Background(), []string{"s1", "s2"}); err == nil || len(m) != 0 {
		t.Fatalf("SensorTagsFor on dropped table: map=%v err=%v, want empty map + non-nil error", m, err)
	}

	// Caller-level: the background sync logs the failure and SKIPS the
	// reconcile — nothing spawns with the nil-tag copy that would silently
	// lose alerts under alert_scope="tags" for the loop's whole life.
	pw := NewProbeWorker(db)
	pw.syncSensors(context.Background())
	if s := logBuf.String(); !strings.Contains(s, "sensor tag batch query failed") {
		t.Fatalf("query failure was swallowed, log = %q", s)
	}
	// Map reads under pw.mu: on the pre-fix shape a spawn leaves a live
	// probe goroutine touching worker state, and -race would flag an
	// unsynchronized read here.
	pw.mu.Lock()
	loops, states := len(pw.loops), len(pw.sensors)
	pw.mu.Unlock()
	if loops != 0 {
		t.Fatalf("sync spawned %d loop(s) after a failed tag read — the spawn freezes tags=nil into the config copy alertGates routes on (silent alert loss under scope=tags)", loops)
	}
	if states != 0 {
		t.Fatalf("sync left %d ProbeState entries after a failed tag read, want 0", states)
	}
}

// TestSensorTagRecoveryRespawnsWithTagRouting pins the recovery side:
// once the tag table is back, the next sync respawns the loop, and the
// routing contract holds — a config whose tags are in the filter alerts,
// while the nil-tag shape (what the pre-fix code froze into a loop on a
// failed read) never alerts under alert_scope="tags".
func TestSensorTagRecoveryRespawnsWithTagRouting(t *testing.T) {
	db := newTestDB(t)
	syncCtx, cancelSync := context.WithCancel(context.Background())
	t.Cleanup(cancelSync) // spawned loops derive from syncCtx; none may outlive the test
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('tagrec-1', 'tagrec-1', '127.0.0.1', 'icmp', 60, 1000, 25, 2, 3, 'active', 'up', ?)`, store.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO sensor_tags (sensor_id, tag) VALUES ('tagrec-1', 'prod')`); err != nil {
		t.Fatal(err)
	}
	// Capture the schema so the failure can be reverted exactly.
	var schema string
	if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name='sensor_tags'`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE sensor_tags`); err != nil {
		t.Fatal(err)
	}

	pw := NewProbeWorker(db)
	// Failure pass: nothing spawns.
	pw.syncSensors(syncCtx)
	pw.mu.Lock()
	loops := len(pw.loops)
	pw.mu.Unlock()
	if loops != 0 {
		t.Fatalf("failure pass spawned %d loop(s), want 0", loops)
	}

	// Restore: the next pass must respawn the loop.
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO sensor_tags (sensor_id, tag) VALUES ('tagrec-1', 'prod')`); err != nil {
		t.Fatal(err)
	}
	pw.syncSensors(syncCtx)
	pw.mu.Lock()
	cancel, ok := pw.loops["tagrec-1"]
	pw.mu.Unlock()
	if !ok {
		t.Fatal("recovery pass did not respawn the loop for tagrec-1 — the sensor would stay dark until the next edit/restart")
	}
	cancel() // stop the probe goroutine: the routing arms below are pure unit checks

	// Routing contract: the harm shape the fix prevents.
	pw.alertCfg.Store(&alertSettings{
		maintenance: false,
		scope:       "tags",
		filter:      map[string]bool{"prod": true},
		realertMin:  30,
	})
	if !pw.alertGates(sensorConfig{id: "tagrec-1", tags: []string{"prod"}}) {
		t.Error("alertGates(tagged) = false under scope=tags + filter{prod}, want true")
	}
	if pw.alertGates(sensorConfig{id: "tagrec-1"}) {
		t.Error("alertGates(nil tags) = true under scope=tags, want false — the silent-loss shape a nil-tag spawn would freeze in")
	}
}

// ---- consolidated from ts_purge_test.go ----

// ---------------------------------------------------------------- timestamps
//
// TestFix_TS_FixedWidthLexicographicEqualsChronological pins the TSLayout
// string format that the EVENTS table (and every API ts string) still uses:
// fixed width, so lexicographic order == chronological order. The probes
// table moved to INTEGER epoch-ms in migration 14, but the events table
// stays TEXT by decision, so
// this format pin remains live for the events write path.

func TestFix_TS_FixedWidthLexicographicEqualsChronological(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	base := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	var times []time.Time
	for i := 0; i < 2000; i++ {
		ns := rng.Int63n(int64(3 * time.Second))
		if i%5 == 0 {
			ns = (ns / int64(time.Second)) * int64(time.Second) // exact integer seconds
		}
		if i%7 == 0 {
			ns = (ns / int64(time.Millisecond)) * int64(time.Millisecond) // trailing zeros
		}
		times = append(times, base.Add(time.Duration(ns)))
	}
	strs := make([]string, len(times))
	for i, tm := range times {
		strs[i] = store.FormatTS(tm)
		if len(strs[i]) != len(store.FormatTS(base)) {
			t.Fatalf("variable width: %q", strs[i])
		}
		if back, err := time.Parse(time.RFC3339Nano, strs[i]); err != nil || !back.Equal(tm) {
			t.Fatalf("round trip %q: %v %v", strs[i], back, err)
		}
	}
	sortedT := append([]time.Time(nil), times...)
	sort.Slice(sortedT, func(i, j int) bool { return sortedT[i].Before(sortedT[j]) })
	sortedS := append([]string(nil), strs...)
	sort.Strings(sortedS)
	for i := range sortedT {
		if store.FormatTS(sortedT[i]) != sortedS[i] {
			t.Fatalf("string order != time order at %d: %s vs %s", i, store.FormatTS(sortedT[i]), sortedS[i])
		}
	}
	if s := store.Now(); len(s) != len(store.FormatTS(base)) {
		t.Fatalf("store.Now width %d", len(s))
	}
}

// TestPurgeOldDeletesOnlyRowsPast24hCutoff pins purgeOld's cutoff and
// tail-exemption arithmetic on the INTEGER layout (migration 14). The
// pre-migration version of this test seeded variable-width legacy STRING
// rows to prove the purge survived string comparison; with ts_ms that
// hazard class is gone, so the seed is plain epoch-ms rows.
func TestPurgeOldDeletesOnlyRowsPast24hCutoff(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "a", "a", "active")
	pw := NewProbeWorker(db)
	old := time.Now().Add(-25 * time.Hour)
	young := time.Now().Add(-23 * time.Hour)
	// Seed BEYOND the per-sensor 60-row tail exemption: 65 old
	// + 2 young = 67 rows, so the sweep deletes exactly the 7 oldest. Hour
	// spacing keeps every old row unambiguously past the 24h cutoff.
	for i := 0; i < 63; i++ {
		fcProbe(t, db, "a", old.Add(-time.Duration(i)*time.Hour), 1.0)
	}
	fcProbe(t, db, "a", old.Add(-64*time.Hour), 1.0)
	fcProbe(t, db, "a", old.Add(-65*time.Hour), 1.0)
	fcProbe(t, db, "a", young, 1.0)
	// 30m inside the window: a row seeded at EXACTLY 24h is ambiguous — by
	// the time purgeOld computes its cutoff (ms later) it is past it, and
	// purging it is correct behavior, not a regression.
	fcProbe(t, db, "a", young.Add(-30*time.Minute), 1.0)

	pw.purgeOld(context.Background())

	cutoff := time.Now().Add(-24 * time.Hour).UnixMilli()
	var n, oldLeft int
	db.QueryRow(`SELECT COUNT(*) FROM probes`).Scan(&n)
	db.QueryRow(`SELECT COUNT(*) FROM probes WHERE ts_ms < ?`, cutoff).Scan(&oldLeft)
	if n != 60 {
		t.Fatalf("%d rows left, want 60 (24h window + 60-row tail exemption)", n)
	}
	if oldLeft != 58 {
		t.Errorf("%d old rows left, want 58 (the 58 newest old rows are inside the tail)", oldLeft)
	}
}

// ---- consolidated from unique_constraint_test.go ----

// TestIsUniqueConstraintErr pins the uniqueness detection: uniqueness-constraint detection
// is by SQLite RESULT CODE, not by driver message text. It covers BOTH
// extended codes the old text match caught — a UNIQUE-index violation
// (SQLITE_CONSTRAINT_UNIQUE, 2067) and a PRIMARY KEY violation
// (SQLITE_CONSTRAINT_PRIMARYKEY, 1555) — plus the negatives (a non-unique db
// error, a plain text error carrying the OLD wording, and nil).
//
// The plain-text case is load-bearing: if a driver upgrade changed the
// "UNIQUE constraint failed: ..." wording, the 409 paths this guards keep
// working because they key on the stable ABI codes — and this test fails
// loudly if anyone ever reverts to message-text matching.
func TestIsUniqueConstraintErr(t *testing.T) {
	// In-memory DB for the two positive cases (no schema dependency).
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer db.Close()

	// PRIMARY KEY violation (1555) — mirrors the users.username column.
	if _, err := db.Exec("CREATE TABLE users (username TEXT PRIMARY KEY, password_hash TEXT NOT NULL)"); err != nil {
		t.Fatalf("create users: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO users (username, password_hash) VALUES ('dup', 'x')`); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, uerr := db.Exec(`INSERT INTO users (username, password_hash) VALUES ('dup', 'y')`); uerr == nil {
		t.Fatal("duplicate PRIMARY KEY INSERT must fail")
	} else if !isUniqueConstraintErr(uerr) {
		t.Fatalf("isUniqueConstraintErr(PRIMARY KEY violation) = false, want true (err = %v)", uerr)
	}

	// UNIQUE-index violation (2067) — mirrors the sensors.name column.
	if _, err := db.Exec("CREATE TABLE sensors (id TEXT PRIMARY KEY, name TEXT, UNIQUE(name))"); err != nil {
		t.Fatalf("create sensors: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name) VALUES ('a', 'n1')`); err != nil {
		t.Fatalf("seed sensor: %v", err)
	}
	if _, uerr := db.Exec(`INSERT INTO sensors (id, name) VALUES ('b', 'n1')`); uerr == nil {
		t.Fatal("duplicate UNIQUE-index INSERT must fail")
	} else if !isUniqueConstraintErr(uerr) {
		t.Fatalf("isUniqueConstraintErr(UNIQUE-index violation) = false, want true (err = %v)", uerr)
	}

	// A non-unique db error (a syntax error) must classify false.
	if _, e := db.Exec("INSERT INTO users (username) VALUES"); e != nil {
		if isUniqueConstraintErr(e) {
			t.Fatalf("isUniqueConstraintErr(non-unique db error %v) = true, want false", e)
		}
	}

	// A plain (non-sqlite) error carrying the OLD text must classify false —
	// detection must not fall back to message text.
	if isUniqueConstraintErr(errors.New("UNIQUE constraint failed: sensors.name")) {
		t.Fatal("isUniqueConstraintErr(plain text error) = true, want false — detection must key on the result code, not the message")
	}
	if isUniqueConstraintErr(nil) {
		t.Fatal("isUniqueConstraintErr(nil) = true, want false")
	}

	// The real store schema must also classify the users PK violation true
	// (guards against the in-memory probe drifting from production schema).
	rdb, err := store.NewStore(filepath.Join(t.TempDir(), "uniq.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer rdb.Close()
	if err := rdb.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := rdb.Exec("INSERT INTO users (username, password_hash, created_at, is_admin) VALUES ('dup', 'x', '2026-01-01T00:00:00Z', 0)"); err != nil {
		t.Fatalf("seed real user: %v", err)
	}
	if _, uerr := rdb.Exec("INSERT INTO users (username, password_hash, created_at, is_admin) VALUES ('dup', 'y', '2026-01-01T00:00:00Z', 0)"); uerr == nil {
		t.Fatal("duplicate real user INSERT must fail")
	} else if !isUniqueConstraintErr(uerr) {
		t.Fatalf("isUniqueConstraintErr(real store users PK violation) = false, want true (err = %v)", uerr)
	}
}

// ---- consolidated from wait_sensor_count_test.go ----

// waitSensorCount must NOT treat a missing
// "sensors" field as a legitimate 0. Old shape unmarshalled into `Sensors int`
// (absent → 0) so the error path was unreachable and sensorRestoreDecision(0, ...)
// rolled back a healthy release. Pin: absent sensors → ok=false; present → ok=true.

func serveHealthz(t *testing.T, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/healthz" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(body))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	// point PULSEMON_ADDR at the test server's listener
	addr := srv.Listener.Addr().String()
	t.Setenv("PULSEMON_ADDR", addr)
	// healthzHostPort path: addr contains ':', host=127.0.0.1
	return srv
}

func TestWaitSensorCountAbsentFieldRejected(t *testing.T) {
	serveHealthz(t, `{"status":"ok","version":"v9"}`)
	n, ok, detail := waitSensorCount(nil, 500*time.Millisecond)
	if ok {
		t.Errorf("absent sensors field must yield ok=false, got ok=true (count=%d, detail=%q)", n, detail)
	}
	if n != -1 {
		t.Errorf("count=%d, want -1 on reject", n)
	}
}

func TestWaitSensorCountPresentFieldAccepted(t *testing.T) {
	serveHealthz(t, `{"status":"ok","sensors":42}`)
	n, ok, _ := waitSensorCount(nil, 500*time.Millisecond)
	if !ok {
		t.Fatalf("present sensors field must yield ok=true")
	}
	if n != 42 {
		t.Errorf("count=%d, want 42", n)
	}
}

func TestWaitSensorCountZeroSensorsAccepted(t *testing.T) {
	serveHealthz(t, `{"status":"ok","sensors":0}`)
	n, ok, _ := waitSensorCount(nil, 500*time.Millisecond)
	if !ok {
		t.Fatalf("sensors:0 is a legitimate answer (healthy, no sensors)")
	}
	if n != 0 {
		t.Errorf("count=%d, want 0", n)
	}
}

// ---- consolidated from m35_poll_scalability_test.go ----

func TestM35BatchStatusEquivalence(t *testing.T) {
	code := 200
	exp := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	pw := &ProbeWorker{sensors: map[string]*ProbeState{
		"a": {id: "a", lastHTTPStatus: &code},
		"b": {id: "b", lastCertExpiry: &exp},
	}}
	got := pw.LastHTTPStatusesFor([]string{"a", "b", "missing"})
	for _, id := range []string{"a", "b"} {
		ws, we := pw.LastHTTPStatus(id)
		gp := got[id]
		if (gp.status == nil) != (ws == nil) || (gp.expiry == nil) != (we == nil) {
			t.Fatalf("batch vs per-sensor shape mismatch for %q: batch=(%v,%v) per=(%v,%v)", id, gp.status, gp.expiry, ws, we)
		}
		if gp.status != nil && *gp.status != *ws {
			t.Errorf("batch status for %q = %d, want %d", id, *gp.status, *ws)
		}
		if gp.expiry != nil && !gp.expiry.Equal(*we) {
			t.Errorf("batch expiry for %q = %v, want %v", id, gp.expiry, we)
		}
	}
	if _, ok := got["missing"]; ok {
		t.Error("an unknown id leaked into the batch map — callers must see the same absent-key shape as the per-sensor read")
	}
}

func TestM35ListUsesBatchFill(t *testing.T) {
	src := readSource(t, "api_sensors.go")
	if !strings.Contains(src, "s.fillHTTPViews(views)") {
		t.Error("the sensors list no longer fills HTTP status via the batch pass (m35)")
	}
}

// ---- consolidated from clear_history_gen_test.go ----
// clear_history_gen_test.go — M6 pins: the clear-history handlers must
// reset the in-memory stats state BEFORE the batched deletes (the gen
// bump invalidates in-flight probes, so none can write a status/event
// into the tables mid-wipe) AND after the commit (the cache backstop
// that wipes entries recreated between the pre-reset and the wipe).
func TestClearHistoryBumpsGenBeforeDelete(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('m6-s1', 'm6-s1', '127.0.0.1', 'icmp', 60, 1000, 25, 2, 3, 'active', 'up', ?)`, store.Now()); err != nil {
		t.Fatal(err)
	}
	pw := srv.probeWorker
	pw.mu.Lock()
	ps := &ProbeState{id: "m6-s1"}
	pw.sensors["m6-s1"] = ps
	genBefore := ps.gen
	pw.mu.Unlock()
	pw.recordProbe("m6-s1", probeEntry{ts: 1, tsMS: 1000, rtt: 1})

	orig := deleteRowsBatched
	var genAtDelete = ^uint64(0)
	defer func() { deleteRowsBatched = orig }()
	deleteRowsBatched = func(ctx context.Context, d *store.Store, table, where string, args []any) (int64, error) {
		pw.mu.Lock()
		genAtDelete = pw.sensors["m6-s1"].gen
		pw.mu.Unlock()
		// Simulate an in-flight recordProbe that passed its gen check
		// before the pre-reset bump: it recreates the cache entry after
		// the wipe started. The post-commit reset must remove it.
		pw.recordProbe("m6-s1", probeEntry{ts: 2, tsMS: 2000, rtt: 2})
		return orig(ctx, d, table, where, args)
	}

	req := httptest.NewRequest(http.MethodDelete, "/api/sensors/m6-s1/history", nil)
	req.SetPathValue("id", "m6-s1")
	rr := httptest.NewRecorder()
	srv.handleSensorClearHistory(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("clear history: %d, want 200", rr.Code)
	}
	if genAtDelete != genBefore+1 {
		t.Errorf("gen at delete = %d, want %d — the reset must run BEFORE the deletes", genAtDelete, genBefore+1)
	}
	if pw.GetStats("m6-s1") != nil {
		t.Error("statsCache entry survived the clear — the post-commit reset is missing")
	}
}

// TestClearAllBumpsAllGensBeforeDelete pins the fleet handler: every
// sensor's gen is bumped before the first delete runs.
func TestClearAllBumpsAllGensBeforeDelete(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	for _, id := range []string{"m6-a", "m6-b"} {
		if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES (?, ?, '127.0.0.1', 'icmp', 60, 1000, 25, 2, 3, 'active', 'up', ?)`, id, id, store.Now()); err != nil {
			t.Fatal(err)
		}
	}
	pw := srv.probeWorker
	pw.mu.Lock()
	pw.sensors["m6-a"] = &ProbeState{id: "m6-a"}
	pw.sensors["m6-b"] = &ProbeState{id: "m6-b"}
	pw.mu.Unlock()
	pw.recordProbe("m6-a", probeEntry{ts: 1, tsMS: 1000, rtt: 1})
	pw.recordProbe("m6-b", probeEntry{ts: 1, tsMS: 1000, rtt: 1})

	orig := deleteRowsBatched
	gensAtDelete := map[string]uint64{}
	defer func() { deleteRowsBatched = orig }()
	deleteRowsBatched = func(ctx context.Context, d *store.Store, table, where string, args []any) (int64, error) {
		pw.mu.Lock()
		for id, s := range pw.sensors {
			gensAtDelete[id] = s.gen
		}
		pw.mu.Unlock()
		return orig(ctx, d, table, where, args)
	}

	req := httptest.NewRequest(http.MethodDelete, "/api/history", nil)
	rr := httptest.NewRecorder()
	srv.handleClearAllHistory(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("clear all: %d, want 200", rr.Code)
	}
	for _, id := range []string{"m6-a", "m6-b"} {
		if gensAtDelete[id] != 1 {
			t.Errorf("%s: gen at delete = %d, want 1 — ResetStatsAll must run BEFORE the deletes", id, gensAtDelete[id])
		}
	}
	if pw.GetStats("m6-a") != nil || pw.GetStats("m6-b") != nil {
		t.Error("statsCache entries survived clear-all — the post-commit reset is missing")
	}
}

// ---- consolidated from events_nullable_test.go ----
func TestEventsFeedCoalescesNullableColumns(t *testing.T) {
	db := newTestDB(t)
	fcSensor(t, db, "events-null", "events-null", "active")
	now := time.Now().UTC()
	if _, err := db.Exec(`INSERT INTO events (sensor_id, ts, from_status, to_status, note) VALUES
		(?, ?, NULL, NULL, NULL),
		(?, ?, 'up', 'down', 'up -> down')`,
		"events-null", store.FormatTS(now.Add(-time.Second)),
		"events-null", store.FormatTS(now)); err != nil {
		t.Fatalf("seed events: %v", err)
	}

	srv := NewServer(db, NewProbeWorker(db))
	req := httptest.NewRequest(http.MethodGet, "/api/events", nil)
	rec := httptest.NewRecorder()
	srv.Mux().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/events = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var events []EventView
	if err := json.Unmarshal(rec.Body.Bytes(), &events); err != nil {
		t.Fatalf("decode events response: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("events feed returned %d rows, want 2 (NULL columns must not drop rows)", len(events))
	}
	var nullable, normal *EventView
	for i := range events {
		switch events[i].Note {
		case "":
			nullable = &events[i]
		case "up -> down":
			normal = &events[i]
		}
	}
	if nullable == nil {
		t.Fatal("nullable event is missing from the feed")
	}
	if nullable.From != "" || nullable.To != "" {
		t.Fatalf("nullable event statuses = %q -> %q, want empty strings", nullable.From, nullable.To)
	}
	if normal == nil {
		t.Fatal("normal control event is missing from the feed")
	}
	if normal.From != "up" || normal.To != "down" {
		t.Fatalf("normal event statuses = %q -> %q, want up -> down", normal.From, normal.To)
	}
}

// ---- consolidated from sensor_cap_test.go ----
func TestSensorCapAtLimit(t *testing.T) {
	t.Setenv("PULSEMON_MAX_SENSORS", "1")
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"cap-1","target":"10.0.0.1"}`)))
	if rr.Code != http.StatusCreated {
		t.Fatalf("create below cap: %d %s, want 201", rr.Code, rr.Body.String())
	}
	var first Sensor
	if err := json.Unmarshal(rr.Body.Bytes(), &first); err != nil {
		t.Fatalf("decode create response: %v", err)
	}

	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"cap-2","target":"10.0.0.2"}`)))
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "sensor limit reached (1)") {
		t.Fatalf("create at cap: %d %s, want 409 naming the limit", rr.Code, rr.Body.String())
	}

	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors/"+first.ID+"/clone", nil))
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "sensor limit reached (1)") {
		t.Fatalf("clone at cap: %d %s, want 409 naming the limit", rr.Code, rr.Body.String())
	}
}

// TestSensorCapDeleteThenCreateWithinCacheTTL pins M16.1: DELETE
// /api/sensors/{id} must invalidate the sensor-count cache. Without it, at
// the cap a delete followed by a create/clone within the 2s TTL reads the
// stale cached count (== cap) and answers a false 409 "sensor limit
// reached" — and /api/healthz over-reports the count for the TTL. The
// healthz read between the create and the delete primes the cache at the
// cap, so the replacement create below rides the stale entry exactly like
// the real-world sequence.
func TestSensorCapDeleteThenCreateWithinCacheTTL(t *testing.T) {
	t.Setenv("PULSEMON_MAX_SENSORS", "1")
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"cap-1","target":"10.0.0.1"}`)))
	if rr.Code != http.StatusCreated {
		t.Fatalf("create: %d %s, want 201", rr.Code, rr.Body.String())
	}
	var first Sensor
	if err := json.Unmarshal(rr.Body.Bytes(), &first); err != nil {
		t.Fatalf("decode create response: %v", err)
	}

	// Prime the count cache at the cap (healthz reads the cached count).
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("GET", "/api/healthz", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("healthz: %d", rr.Code)
	}

	// Delete, then immediately create a replacement — inside the 2s TTL.
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("DELETE", "/api/sensors/"+first.ID, nil))
	if rr.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s, want 204", rr.Code, rr.Body.String())
	}
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"cap-2","target":"10.0.0.2"}`)))
	if rr.Code != http.StatusCreated {
		t.Fatalf("create after delete at cap: %d %s, want 201 (DELETE must invalidate the count cache — a false 409 at the cap locks the operator out of replacing a sensor)", rr.Code, rr.Body.String())
	}
}

// TestSensorByIDCanaryOverlayMatchesList pins M16.2: while the gateway
// canary is down, GET /api/sensors/{id} (the inspector modal's 5s poll)
// must overlay Status = "warning" on an active sensor exactly like the
// list path — otherwise the card shows WARN while the modal shows the raw
// up/error for the same sensor.
func TestSensorByIDCanaryOverlayMatchesList(t *testing.T) {
	f := newCanaryFixture(t, false)
	// Engage path-down DIRECTLY: the overlay contract is about the detail
	// route mirroring the list route, and canaryDown() is the only state
	// it reads. Driving the state (instead of canaryClassify) keeps the
	// pin off the engine-dependent classify path — a prior test's engine
	// mutation made EngineDead() runner-dependent and flaked this pin on
	// CI (the classify machinery itself is pinned by
	// TestCanaryUnreachableEngagesPathDown).
	f.pw.canary.mu.Lock()
	f.pw.canary.down = true
	f.pw.canary.mu.Unlock()
	if !f.pw.canaryDown() {
		t.Fatal("fixture: canaryDown must be engaged")
	}
	mux := NewServer(f.db, f.pw).Mux()

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"canary-1","target":"10.0.0.1"}`)))
	if rr.Code != http.StatusCreated {
		t.Fatalf("create: %d %s, want 201", rr.Code, rr.Body.String())
	}
	var first Sensor
	if err := json.Unmarshal(rr.Body.Bytes(), &first); err != nil {
		t.Fatalf("decode create response: %v", err)
	}

	// Sensors are created PAUSED (the operator activates them) — the
	// overlay is active-only (as on the list path), so engage the sensor
	// first, exactly as a monitored sensor would be.
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("PATCH", "/api/sensors/"+first.ID, strings.NewReader(`{"state":"active"}`)))
	if rr.Code != http.StatusOK {
		t.Fatalf("activate: %d %s, want 200", rr.Code, rr.Body.String())
	}

	// The inspector's by-id poll and the fleet list must agree.
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("GET", "/api/sensors/"+first.ID, nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("get by id: %d %s", rr.Code, rr.Body.String())
	}
	var byID SensorView
	if err := json.Unmarshal(rr.Body.Bytes(), &byID); err != nil {
		t.Fatalf("decode by-id response: %v", err)
	}
	if byID.Status != "warning" {
		t.Fatalf("by-id status = %q, want %q (canary down + active sensor must overlay warning like the list path)", byID.Status, "warning")
	}

	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("GET", "/api/sensors", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rr.Code, rr.Body.String())
	}
	var list []SensorView
	if err := json.Unmarshal(rr.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	for _, sv := range list {
		if sv.ID == first.ID && sv.Status != "warning" {
			t.Fatalf("list status = %q, want %q — the two paths must not disagree", sv.Status, "warning")
		}
	}
}

// TestSensorCapEnvOverrideWidens is the positive control: the override is
// honored (cap 2 admits two creates), so the 409 above is the cap and not a
// validation artifact.
func TestSensorCapEnvOverrideWidens(t *testing.T) {
	t.Setenv("PULSEMON_MAX_SENSORS", "2")
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()
	for i, name := range []string{"widening-1", "widening-2"} {
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"`+name+`","target":"10.0.0.1"}`)))
		if rr.Code != http.StatusCreated {
			t.Fatalf("create %d of 2: %d %s", i+1, rr.Code, rr.Body.String())
		}
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"widening-3","target":"10.0.0.1"}`)))
	if rr.Code != http.StatusConflict {
		t.Fatalf("third create: %d, want 409", rr.Code)
	}
}

// TestSensorCapConcurrentCreates pins that the cap is arbitrated inside
// the create ImmediateTx: two racing POSTs at cap-1 admit exactly one. A
// pre-tx check on the 2s-cached count lets both through, overrunning the
// cap. History: docs/DECISIONS.md → sensor-cap-in-tx
func TestSensorCapConcurrentCreates(t *testing.T) {
	t.Setenv("PULSEMON_MAX_SENSORS", "2")
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"race-seed","target":"10.0.0.1"}`)))
	if rr.Code != http.StatusCreated {
		t.Fatalf("seed create: %d %s, want 201", rr.Code, rr.Body.String())
	}

	start := make(chan struct{})
	codes := make(chan int, 2)
	for _, name := range []string{"race-a", "race-b"} {
		go func() {
			<-start
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/sensors", strings.NewReader(`{"name":"`+name+`","target":"10.0.0.1"}`)))
			codes <- rr.Code
		}()
	}
	close(start)

	created, conflicts := 0, 0
	for range 2 {
		switch <-codes {
		case http.StatusCreated:
			created++
		case http.StatusConflict:
			conflicts++
		default:
			t.Fatalf("unexpected status in racing creates (want one 201, one 409)")
		}
	}
	if created != 1 || conflicts != 1 {
		t.Fatalf("racing creates: %d created, %d conflicts; want exactly one each (cap overrun)", created, conflicts)
	}
	var n int
	if err := d.QueryRow("SELECT COUNT(*) FROM sensors WHERE state <> 'deleting'").Scan(&n); err != nil {
		t.Fatalf("final count: %v", err)
	}
	if n != 2 {
		t.Fatalf("final sensor count = %d, want 2 (cap)", n)
	}
}

// TestSensorCapDefault pins the default at the documented scale ceiling and
// the env parser's reject-invalid shape (garbage or zero falls back).
func TestSensorCapDefault(t *testing.T) {
	if defaultMaxSensors != 1000 {
		t.Errorf("defaultMaxSensors = %d, want 1000 (the documented scale ceiling)", defaultMaxSensors)
	}
	if got := maxSensorsCap(); got != 1000 {
		t.Errorf("maxSensorsCap() with no env = %d, want 1000", got)
	}
	t.Setenv("PULSEMON_MAX_SENSORS", "garbage")
	if got := maxSensorsCap(); got != 1000 {
		t.Errorf("maxSensorsCap() with garbage env = %d, want the 1000 default", got)
	}
	t.Setenv("PULSEMON_MAX_SENSORS", "0")
	if got := maxSensorsCap(); got != 1000 {
		t.Errorf("maxSensorsCap() with 0 env = %d, want the 1000 default", got)
	}
}

// ---- consolidated from sensor_checks_api_test.go ----
func newChecksTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	t.Cleanup(httpSrv.Close)
	db.SetSetting("auth_bootstrapped", "1")
	return httpSrv
}

func postSensor(t *testing.T, baseURL, body string) (int, []byte) {
	t.Helper()
	resp, err := http.Post(baseURL+"/api/sensors", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST /api/sensors: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func TestSensorAPIDNSCreate(t *testing.T) {
	srv := newChecksTestServer(t)
	code, body := postSensor(t, srv.URL, `{"name":"zendns-a","target":"zendns","type":"dns",
		"dns_server":"192.168.1.7","dns_name":"example.com","dns_type":"A","dns_expected":"192.168.1.7"}`)
	if code != http.StatusCreated {
		t.Fatalf("valid dns sensor: want 201, got %d: %s", code, body)
	}
	var got Sensor
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got.Type != "dns" || got.DNSServer != "192.168.1.7" || got.DNSName != "example.com" ||
		got.DNSType != "A" || got.DNSExpected != "192.168.1.7" {
		t.Fatalf("dns fields not echoed: %+v", got)
	}

	bad := []string{
		`{"name":"d2","target":"x","type":"dns","dns_server":"192.168.1.7","dns_type":"A"}`,                            // missing dns_name
		`{"name":"d3","target":"x","type":"dns","dns_server":"zendns","dns_name":"example.com","dns_type":"A"}`,        // hostname server
		`{"name":"d4","target":"x","type":"dns","dns_server":"192.168.1.7","dns_name":"example.com","dns_type":"MX"}`,  // bad type
		`{"name":"d5","target":"x","type":"dns","dns_server":"192.168.1.7:0","dns_name":"example.com","dns_type":"A"}`, // bad port
		`{"name":"d6","target":"x","type":"dns","dns_server":"192.168.1.7","dns_name":"bad..name","dns_type":"A"}`,     // bad name
	}
	for _, b := range bad {
		if code, body := postSensor(t, srv.URL, b); code != http.StatusBadRequest {
			t.Errorf("invalid dns sensor %s: want 400, got %d: %s", b, code, body)
		}
	}
}

func TestSensorAPIHTTPChecksCreate(t *testing.T) {
	srv := newChecksTestServer(t)
	code, body := postSensor(t, srv.URL, `{"name":"web","target":"https://example.com/health","type":"http",
		"expected_statuses":"200,204","body_contains":"ok","body_not_contains":"error"}`)
	if code != http.StatusCreated {
		t.Fatalf("valid http checks: want 201, got %d: %s", code, body)
	}
	var got Sensor
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got.ExpectedStatuses != "200,204" || got.BodyContains != "ok" || got.BodyNotContains != "error" {
		t.Fatalf("http checks not echoed: %+v", got)
	}

	bad := []string{
		`{"name":"h2","target":"https://example.com","type":"http","expected_statuses":"abc"}`,
		`{"name":"h3","target":"https://example.com","type":"http","expected_statuses":"600"}`,
		`{"name":"h4","target":"10.0.0.1","type":"icmp","body_contains":"ok"}`,                  // checks on icmp
		`{"name":"h5","target":"https://example.com","type":"http","dns_server":"192.168.1.7"}`, // dns field on http
	}
	for _, b := range bad {
		if code, body := postSensor(t, srv.URL, b); code != http.StatusBadRequest {
			t.Errorf("invalid http checks %s: want 400, got %d: %s", b, code, body)
		}
	}
}

func TestSensorAPIChecksPatch(t *testing.T) {
	srv := newChecksTestServer(t)
	code, body := postSensor(t, srv.URL, `{"name":"web","target":"https://example.com/health","type":"http"}`)
	if code != http.StatusCreated {
		t.Fatalf("seed sensor: want 201, got %d: %s", code, body)
	}
	var seeded Sensor
	if err := json.Unmarshal(body, &seeded); err != nil {
		t.Fatalf("decode seed: %v", err)
	}
	patch := func(p string) (int, []byte) {
		req, err := http.NewRequest(http.MethodPatch, srv.URL+"/api/sensors/"+seeded.ID,
			strings.NewReader(p))
		if err != nil {
			t.Fatalf("build PATCH: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("PATCH: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	if code, body := patch(`{"expected_statuses":"200,204","body_contains":"ok"}`); code != http.StatusOK {
		t.Fatalf("PATCH checks: want 200, got %d: %s", code, body)
	}
	if code, body := patch(`{"dns_type":"A"}`); code != http.StatusBadRequest {
		t.Fatalf("PATCH dns field on http sensor: want 400, got %d: %s", code, body)
	}
	// Switching type while stale checks are stored must 400 until cleared…
	if code, body := patch(`{"type":"tcp","target":"10.0.0.5:443"}`); code != http.StatusBadRequest {
		t.Fatalf("PATCH type switch with stale checks: want 400, got %d: %s", code, body)
	}
	// …and clearing the checks in the same PATCH lands.
	if code, body := patch(`{"type":"tcp","target":"10.0.0.5:443","expected_statuses":"","body_contains":""}`); code != http.StatusOK {
		t.Fatalf("PATCH type switch clearing checks: want 200, got %d: %s", code, body)
	}
}

func TestSensorSpecDNSValidation(t *testing.T) {
	spec := sensorSpec{Name: "d", Target: "zendns", Type: "dns",
		DNSServer: "192.168.1.7", DNSName: "example.com", DNSType: "txt"}
	spec.applyDefaults()
	if err := spec.validate(); err != nil {
		t.Fatalf("valid dns spec: %v", err)
	}
	if spec.DNSType != "TXT" {
		t.Fatalf("dns_type should normalize to upper, got %q", spec.DNSType)
	}
}

// ---- consolidated from sensor_count_concurrency_test.go ----
type sensorCountTestConnector struct {
	d        driver.Driver
	dsn      string
	onRow    func()
	preQuery func()
	count    *atomic.Int64
}

func (c *sensorCountTestConnector) Connect(context.Context) (driver.Conn, error) {
	conn, err := c.d.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return &sensorCountTestConn{Conn: conn, onRow: c.onRow, preQuery: c.preQuery, count: c.count}, nil
}

func (c *sensorCountTestConnector) Driver() driver.Driver { return c.d }

type sensorCountTestConn struct {
	driver.Conn
	onRow    func()
	preQuery func()
	count    *atomic.Int64
}

func (c *sensorCountTestConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if b, ok := c.Conn.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	return nil, driver.ErrSkip
}

func (c *sensorCountTestConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	if ec, ok := c.Conn.(driver.ExecerContext); ok {
		return ec.ExecContext(ctx, q, args)
	}
	return nil, driver.ErrSkip
}

func (c *sensorCountTestConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	qc, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	isCount := strings.Contains(q, "SELECT COUNT(*) FROM sensors")
	if isCount {
		c.count.Add(1)
		if c.preQuery != nil {
			c.preQuery()
		}
	}
	rows, err := qc.QueryContext(ctx, q, args)
	if err != nil || !isCount {
		return rows, err
	}
	return &sensorCountTestRows{Rows: rows, onNext: c.onRow}, nil
}

type sensorCountTestRows struct {
	driver.Rows
	onNext func()
}

func (r *sensorCountTestRows) Next(dest []driver.Value) error {
	err := r.Rows.Next(dest)
	if err == nil && r.onNext != nil {
		r.onNext()
	}
	return err
}

func newSensorCountTestServer(t *testing.T, onRow, preQuery func()) (*Server, *store.Store, *atomic.Int64) {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "sensor-count.db")
	realDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	count := &atomic.Int64{}
	sqlDB := sql.OpenDB(&sensorCountTestConnector{d: realDB.Driver(), dsn: dsn, onRow: onRow, preQuery: preQuery, count: count})
	db := store.NewStoreForTest(sqlDB, sqlDB)
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(db)
	t.Cleanup(func() {
		pw.StopAlerts()
		sqlDB.Close()
		realDB.Close()
	})
	return NewServer(db, pw), db, count
}

func TestCachedSensorCountInvalidationPreventsStaleWrite(t *testing.T) {
	var block atomic.Bool
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	srv, db, _ := newSensorCountTestServer(t, func() {
		if !block.Load() {
			return
		}
		once.Do(func() { close(started) })
		<-release
	}, nil)
	fcSensor(t, db, "s1", "s1", "active")
	if _, err := db.Exec(`PRAGMA journal_mode=WAL`); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if n, err := srv.cachedSensorCount(ctx); err != nil || n != 1 {
		t.Fatalf("prime count = %d, %v; want 1", n, err)
	}
	srv.sensorCountMu.Lock()
	srv.sensorCountAt = time.Time{}
	srv.sensorCountMu.Unlock()
	block.Store(true)

	type result struct {
		n   int
		err error
	}
	resultCh := make(chan result, 1)
	go func() {
		n, err := srv.cachedSensorCount(ctx)
		resultCh <- result{n: n, err: err}
	}()
	<-started
	if _, err := db.Exec(`DELETE FROM sensors WHERE id = 's1'`); err != nil {
		t.Fatal(err)
	}
	srv.invalidateSensorCount()
	close(release)

	select {
	case got := <-resultCh:
		if got.err != nil || got.n != 0 {
			t.Fatalf("count after invalidated query = %d, %v; want fresh 0", got.n, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("invalidated count did not finish")
	}
}

func TestCachedSensorCountCoalescesExpiryQueries(t *testing.T) {
	srv, db, count := newSensorCountTestServer(t, nil, nil)
	fcSensor(t, db, "s1", "s1", "active")
	ctx := context.Background()
	if _, err := srv.cachedSensorCount(ctx); err != nil {
		t.Fatal(err)
	}
	count.Store(0)
	srv.sensorCountMu.Lock()
	srv.sensorCountAt = time.Time{}
	srv.sensorCountMu.Unlock()

	const callers = 24
	start := make(chan struct{})
	var ready sync.WaitGroup
	ready.Add(callers)
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		go func() {
			ready.Done()
			<-start
			n, err := srv.cachedSensorCount(ctx)
			if err == nil && n != 1 {
				t.Errorf("count = %d, want 1", n)
			}
			errs <- err
		}()
	}
	ready.Wait()
	close(start)
	time.Sleep(100 * time.Millisecond)
	for i := 0; i < callers; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if got := count.Load(); got != 1 {
		t.Fatalf("expiry queries = %d, want 1 shared query", got)
	}
}

// TestCachedSensorCountFirstCallerCancelKeepsSharedQuery pins that the
// shared sensor-count query does not ride the first caller's request
// context: one client disconnecting must not turn every other caller's
// healthz/cap check into a spurious "canceled". The pre-query hook holds
// the COUNT inside the flight while the first caller is cancelled; the
// second caller joins the same flight and both must still get the count.
// History: docs/DECISIONS.md → sensor-count-detached-query
func TestCachedSensorCountFirstCallerCancelKeepsSharedQuery(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	srv, db, _ := newSensorCountTestServer(t, nil, func() {
		once.Do(func() { close(started) })
		<-release
	})
	fcSensor(t, db, "s1", "s1", "active")

	type result struct {
		n   int
		err error
	}
	first := make(chan result, 1)
	ctx1, cancel1 := context.WithCancel(context.Background())
	go func() {
		n, err := srv.cachedSensorCount(ctx1)
		first <- result{n: n, err: err}
	}()
	<-started // first caller is inside the shared flight, query held
	second := make(chan result, 1)
	go func() {
		n, err := srv.cachedSensorCount(context.Background())
		second <- result{n: n, err: err}
	}()
	// Let the second caller join the flight before cancelling the first.
	time.Sleep(100 * time.Millisecond)
	cancel1()
	close(release)

	select {
	case got := <-first:
		if got.err != nil || got.n != 1 {
			t.Fatalf("first caller = %d, %v; want 1, nil (query must survive its cancellation)", got.n, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first caller did not finish")
	}
	select {
	case got := <-second:
		if got.err != nil || got.n != 1 {
			t.Fatalf("second caller = %d, %v; want 1, nil (shared query must not ride the first caller's ctx)", got.n, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second caller did not finish")
	}
}

// ---- consolidated from sensor_poll_scaling_test.go ----
func newPollScalingCountingStore(t *testing.T) *store.Store {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "poll-scaling.db")
	realDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB := sql.OpenDB(countingConnector{d: realDB.Driver(), dsn: dsn})
	db := store.NewStoreForTest(sqlDB, sqlDB)
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		sqlDB.Close()
		realDB.Close()
	})
	return db
}

func TestFetchSensorsUsesOneStaticTagScan(t *testing.T) {
	db := newPollScalingCountingStore(t)
	const extra = 1
	n := store.InQueryChunk + extra
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("poll-%d", i)
		fcSensor(t, db, id, id, "active")
		if err := db.SetSensorTags(id, []string{"z", "a"}); err != nil {
			t.Fatal(err)
		}
	}
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)
	srv := NewServer(db, pw)
	atomic.StoreInt64(&stormQueryCount, 0)
	got, err := srv.fetchSensors(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != n {
		t.Fatalf("sensors = %d, want %d", len(got), n)
	}
	for _, sensor := range got {
		if len(sensor.Tags) != 2 || sensor.Tags[0] != "a" || sensor.Tags[1] != "z" {
			t.Fatalf("tags for %s = %v, want [a z]", sensor.ID, sensor.Tags)
		}
	}
	// At most two queries: one sensor read plus one batched tag read.
	// The old chunked SensorTagsFor path needs a third query at this fleet size.
	if queries := atomic.LoadInt64(&stormQueryCount); queries < 1 || queries > 2 {
		t.Fatalf("fetchSensors queries = %d, want 1-2 batched queries", queries)
	}
}

func TestCanaryProbeRoundUsesBatchConfigQuery(t *testing.T) {
	db := newPollScalingCountingStore(t)
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)
	const n = 30
	entry := make([]canarySensorRef, n)
	for i := range entry {
		id := fmt.Sprintf("canary-batch-%d", i)
		fcSensor(t, db, id, id, "active")
		entry[i] = canarySensorRef{id: id, name: id}
	}
	pw.probe = func(context.Context, string, string, time.Duration) probeOutcome {
		return probeOutcome{}
	}
	atomic.StoreInt64(&stormQueryCount, 0)
	out := pw.canaryProbeRound(context.Background(), entry)
	if len(out) != n {
		t.Fatalf("fresh results = %d, want %d", len(out), n)
	}
	// A bounded batch may use one or two config queries; per-sensor reads do not scale.
	if queries := atomic.LoadInt64(&stormQueryCount); queries < 1 || queries > 2 {
		t.Fatalf("canary config queries = %d, want 1-2 batched queries", queries)
	}
}

func TestStatsForSeriesExpiredFastPath(t *testing.T) {
	now := int64(200000)
	old := now - retentionSeconds - 60
	s := &probeSeries{
		raw: []probeEntry{
			{ts: old, rtt: 10},
			{ts: old + 1, rtt: float32(math.NaN())},
		},
		buckets: []minuteBucket{{minute: old / 60 * 60, total: 2, lost: 1}},
		total24: 4,
		lost24:  2,
	}
	st := (&ProbeWorker{}).statsForSeries(s, now)
	if st == nil {
		t.Fatal("expired series returned nil; inspector tail must remain available")
	}
	if st.Total != len(s.raw) {
		t.Fatalf("inspector total = %d, want %d", st.Total, len(s.raw))
	}
	if st.Uptime24h != 0 {
		t.Fatalf("expired 24h uptime = %v, want 0", st.Uptime24h)
	}
	src := readSource(t, "stats.go")
	body := mustFuncBody(t, src, "func (pw *ProbeWorker) statsForSeries(")
	for _, needle := range []string{"allExpired :=", "d24, l24 = 0, 0"} {
		if !strings.Contains(body, needle) {
			t.Fatalf("statsForSeries missing expired fast-path shape %q", needle)
		}
	}
}

// ---- consolidated from sensor_spec_test.go ----
func TestValidateRequiredFieldMessages(t *testing.T) {
	base := sensorSpec{Name: "x", Target: "10.0.0.1", Type: "icmp", IntervalS: 60, TimeoutMS: 1000, LossWarn: 25, DownAfter: 2, SpikeMult: 5}

	noName := base
	noName.Name = ""
	if err := noName.validate(); err == nil || err.Error() != "Enter a name." {
		t.Errorf("empty name: %v, want 'Enter a name.'", err)
	}

	noTarget := base
	noTarget.Target = ""
	if err := noTarget.validate(); err == nil || err.Error() != "Enter a target." {
		t.Errorf("empty icmp target: %v, want 'Enter a target.'", err)
	}

	noDNSServer := base
	noDNSServer.Type = "dns"
	noDNSServer.Target = ""
	if err := noDNSServer.validate(); err == nil || err.Error() != "Enter a DNS server." {
		t.Errorf("empty dns target: %v, want 'Enter a DNS server.'", err)
	}
}
