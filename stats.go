package main

import (
	"context"
	"log"
	"math"
	"pulsemon/internal/store"
	"sort"
	"strings"
	"sync"
	"time"
)

// Stats cache: the in-memory probe series and per-sensor statistics
// that keep the dashboard read path off SQLite (warmStats/recordProbe).

// probeEntry is one probe in the in-memory stats series: its UTC epoch second
// and its RTT in ms (nil = packet lost). The series is what makes the
// dashboard read path (GetStats) an O(1) map lookup instead of 4 SQLite
// queries per sensor — the whole point of v0.1.18.
type probeEntry struct {
	ts int64 // UTC epoch seconds (matches CAST(strftime('%s', ts)))
	// tsMS is the same probe's UTC epoch MILLISECONDS (0 when the producer
	// has no ms clock — tests and pre-existing entries). The warm-publish carry
	// compares ms strictly (>) so a live probe whose DB row the warm read
	// already captured is not appended a SECOND time: ts is
	// second-granularity, and the old `e.ts >= lastTs()` rule re-carried
	// the same-second probe, skewing total24/lost24. Entries grow
	// 16 -> 24 bytes; the pointer-free layout the rtt comment below argues
	// for is unchanged.
	tsMS int64
	// rtt is the reply time in ms; NaN = lost probe (matches SQL
	// rtt_ms IS NULL). A value — not *float64 — so the series is
	// pointer-free: 24-byte entries, no per-reply heap float for the GC to
	// scan (at 100 sensors x 24h x 5s that is ~1.7M entries — a pointer
	// layout would be tens of MB of heap pointers).
	rtt float32
	// manual marks a "Pulse Now" row: it stays in the series (the 60-probe
	// inspector window reads it) but is excluded from status derivation
	// (recentFromCache skips it) AND from every loss/uptime aggregate —
	// the 1h loss/avg, the status window, the 24h counters, the sparkline
	// (append + computeSensorStats skip it) — so a diagnostic click can
	// never make a healthy sensor show packet loss. See the probes.manual
	// column.
	manual bool
}

// isLost reports whether a series RTT is a lost probe: NaN (the house
// sentinel, matching SQL rtt_ms IS NULL) OR ±Inf. Inf arrives from corrupt
// REALs — the modernc driver stores +Inf/-Inf as real (probe-verified) —
// and from values above MaxFloat32 whose float32 cast overflows to +Inf.
// Inf must read as lost here or it propagates into the *float64 API fields
// (RTTLast, RTTMin/Max/Avg, GraphPoint.Avg/Max) and json.Marshal fails the
// whole response: "unsupported value: +Inf".
// History: docs/DECISIONS.md → m7-nonfinite-real-rtt
func isLost(rtt float32) bool {
	f := float64(rtt)
	return math.IsNaN(f) || math.IsInf(f, 0)
}

// rttFinite reports whether a DB REAL is a usable RTT: finite and within
// float32 range (the series' storage type). Non-finite or out-of-range
// values stay the NaN lost sentinel instead of casting to ±Inf.
func rttFinite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && math.Abs(v) <= math.MaxFloat32
}

// rttToPtr converts a series RTT (NaN = lost) to the API shape
// (*float64, nil = lost) without changing the JSON contract. The
// float32→float64 widening carries float32 quantization noise (12.34
// becomes 12.34000015258789): round to 1µs (0.001 ms) so the poll
// response carries no digits the measurement cannot support — each
// sensor sends ~90 of these per 5s poll, per tab.
func rttToPtr(rtt float32) *float64 {
	if isLost(rtt) {
		return nil
	}
	v := roundRTT(float64(rtt))
	return &v
}

// rttToOpt is rttToPtr without the allocation: it returns the optF JSON value
// directly (NaN = lost -> null, else the 1µs-rounded widened float64). Used
// to build Recent/Hour as []optF so a fleet poll allocates no *float64 per
// probe.
func rttToOpt(rtt float32) optF {
	if isLost(rtt) {
		return optF(math.NaN())
	}
	return optF(roundRTT(float64(rtt)))
}

// roundRTT rounds an RTT (ms) to 1µs — the resolution a float32 RTT can
// meaningfully support once widened to the JSON float64. Applied at every
// response-exit site (rttToPtr, RTTLast, RTTMin/Max/Avg, HourRTTAvg, the
// hour buckets) so no noise digits reach the wire.
func roundRTT(v float64) float64 { return math.Round(v*1000) / 1000 }

// minuteBucket is one minute of folded probe history: the per-minute
// {total, lost, sumRTT, maxRTT} aggregate that keeps the in-memory series
// bounded at max(1h, last-60) raw entries and lets the 24h graph
// be served from memory — folded into 15-min buckets — instead of a
// per-request SQL aggregate over the probes table. Only non-manual probes are
// folded in (a diagnostic click must not move the graph or the uptime counters).
type minuteBucket struct {
	minute int64   // minute start, epoch seconds (ts/60*60)
	total  int32   // non-manual probes in the minute
	lost   int32   // non-manual lost probes in the minute
	sumRTT float64 // sum of non-lost RTTs (ms) — feeds the graph AVG
	maxRTT float32 // max non-lost RTT (ms) — feeds the graph MAX
	hasRTT bool    // at least one non-lost probe (maxRTT valid)
}

// probeSeries is an append-only, oldest-first probe log split into two tiers:
//
//   - raw: the entries the per-probe read path needs at full resolution —
//     max(1h, last 60). The 60-probe inspector window, the status window, the
//     1h loss/avg, and the sparkline all read from raw (computeSensorStats).
//   - buckets: per-minute {total, lost, sumRTT, maxRTT} aggregates for the
//     entries older than the raw window (up to 24h). The 24h graph folds these
//     into 15-min buckets; the 24h uptime comes from the incremental counters
//     below, so the graph and the uptime never need a raw scan past 1h.
//
// Appending is amortized O(1): the new entry lands in raw, raw entries that
// age out of the raw window are folded into a minute bucket (each entry is
// folded exactly once), and minute buckets older than 24h are evicted
// (decrementing the 24h counters). This bounds memory at ~max(1h,60) raw
// entries + 1440 minute buckets per sensor — ~63 KB live at a 5s interval (720 raw × 24 B + 1440 buckets × 32 B; up to ~100 KB with append slack) — instead
// of a full 24h of raw probes (17,280 entries ≈ 276 KB, up to ~2× with slice
// slack). Slow-interval sensors (whose last-60 window already spans >1h) fold
// nothing and stay at ~60 raw entries + no buckets, as before.
type probeSeries struct {
	// Per-series RWMutex: statsMu only guards the statsCache map itself,
	// not the series. A full series scan by a dashboard read no longer
	// blocks recordProbe on another sensor (and vice versa).
	mu       sync.RWMutex
	raw      []probeEntry
	rawStart int // index (into raw) of the oldest live raw entry
	// raw24Start is the first live raw index inside the 24h window (ts >=
	// newest - retentionSeconds). The raw tier keeps the last-60 tail even for
	// slow-interval sensors, so it can hold entries OLDER than 24h (kept for
	// the 60-probe inspector window); raw24Start walks forward past them so
	// they stay in the series but drop out of the 24h counters. It is clamped
	// to >= rawStart (folded entries are dead and never re-counted).
	raw24Start int

	buckets     []minuteBucket
	bucketStart int // index (into buckets) of the oldest live bucket

	// Incremental 24h counters: total24/lost24 count the LIVE entries inside
	// the 24h window (raw from raw24Start + buckets) so the per-poll stats
	// read is O(1) for uptime instead of a full-series scan. append maintains
	// them: a new non-manual entry is always inside its own window (+1);
	// advancing raw24Start past a raw entry out of the window (-1); and
	// evicting a minute bucket older than 24h subtracts that bucket's
	// total/lost. Folding a raw entry into a bucket is a no-op for the counters
	// (it stays inside the window). Manual "Pulse Now" rows are never counted
	// (a diagnostic click must not move uptime_24h): append skips them on the
	// way in, folding drops them (no bucket), and both walk paths skip them.
	total24 int
	lost24  int

	// partialUntil (unix seconds; 0 = complete) marks a series warmed from
	// the LIMIT-60 fallback after its Phase-1 24h chunk failed twice:
	// its 24h counters cover only the last 60 probes, not a 24h window.
	// Past this instant the live window is a full 24h and the mark lapses.
	partialUntil int64
}

// isPartial reports whether the 24h counters are still a truncated warm
// fallback at nowUnix. Caller holds ps.mu (read). Internal marker only:
// surfacing it in the SensorStats JSON would touch api_sensors.go/web/,
// which are outside lane B (see DECISIONS).
func (ps *probeSeries) isPartial(nowUnix int64) bool { return ps.partialUntil > nowUnix }

// warmListedSeam is a test seam, called right after warmStats'
// sensor-list query and before the warm read — the widest point of the
// list→publish window a DELETE must land in to hit the startup-delete leak.
// Nil in production; tests set it and MUST restore it (syncSensorsGapHook
// is the precedent).
var warmListedSeam func(pw *ProbeWorker)

// recordProbeFetchedSeam is a test seam, called in recordProbe's
// defect-1 race window — between the statsCache pointer fetch (statsMu
// already released) and the per-series lock. Nil in production; tests set
// it and MUST restore it.
var recordProbeFetchedSeam func()

// warmMergeUnlockedSeam is a test seam, called right after the
// warm-merge publish releases the per-series lock (nil in production;
// tests set it and MUST restore it — recordProbeFetchedSeam is the
// precedent). It pins the lock-scope of the merged-length read: the
// fixed shape reads len() UNDER the lock, so an append synchronized
// through this seam cannot change the published count.
var warmMergeUnlockedSeam func()

// warmChunkRowsErrSeam is a test seam, called at fetchChunk24's Phase-1
// read decision point in place of the rows.Err() result; returning
// non-nil simulates a mid-scan failure (the chunk's partial rows must be
// re-queued for the last-60 backfill, never published as complete). Nil
// in production; tests set it and MUST restore it (warmListedSeam is the
// precedent).
var warmChunkRowsErrSeam func() error

// warmBackfillRowsErrSeam is a test seam, called at backfillLast60's
// Phase-2 read decision point in place of the rows.Err() result; returning
// non-nil simulates a mid-scan failure (the truncated tail must not
// overwrite the complete Phase-1 series). Nil in production; tests set it
// and MUST restore it.
var warmBackfillRowsErrSeam func(id string) error

// warmPrePublishSeam is a test seam, called right before the warm publish
// takes statsMu — after both read phases, the widest point of the
// read→publish window a history clear must land in to hit the
// resurrected-history defect. Nil in production; tests set it and MUST
// restore it (warmListedSeam is the precedent).
var warmPrePublishSeam func(pw *ProbeWorker)

// warmStats loads every active AND paused sensor's 24h probe history into the
// cache so a fresh process (deploy/restart) serves populated cards immediately
// instead of blanking them until each sensor re-accumulates a window. Paused
// sensors are included because a resume after a restart (the maintenance →
// update --restart → resume sequence) must not start from an empty series —
// and the raw tier is capped per sensor (max(1h, last 60)), so the extra
// sensors are memory-safe. Runs once, before probing starts.
func (pw *ProbeWorker) warmStats(ctx context.Context) {
	// Capture the clear-sequence BEFORE any read: a ResetStatsFor/All
	// landing mid-warm owns the cache — the publish below skips it. The
	// per-ID map is non-nil only for this warm pass; the deferred cleanup
	// also covers query-error and shutdown returns.
	// History: docs/DECISIONS.md → warm-reset-generation-split.
	pw.statsMu.Lock()
	resetSeqAtWarm := pw.statsResetSeq
	pw.statsResetPerID = make(map[string]uint64)
	pw.statsMu.Unlock()
	defer func() {
		pw.statsMu.Lock()
		pw.statsResetPerID = nil
		pw.statsMu.Unlock()
	}()
	// ctx: the warm UNION query on a large DB is
	// the first thing Run does; a shutdown landing during it must be able
	// to abort the load instead of serving from a half-warmed process.
	// Paused sensors are warmed too: recordProbe starts a resumed sensor from
	// whatever is already in the cache, and nothing else ever re-loads a
	// sensor's history, so a paused-then-resumed sensor would otherwise come
	// back with a blank 24h graph and an empty 60-probe inspector while
	// /history (a direct DB read) still shows the data.
	// (sk, id) pairs: probes are keyed by the INTEGER sk (migration 14),
	// the stats cache by the TEXT id — skByID bridges the two.
	type warmKey struct {
		sk int64
		id string
	}
	rows, err := pw.db.QueryContext(ctx, "SELECT sk, id FROM sensors WHERE state IN ('active','paused')")
	if err != nil {
		log.Printf("stats warm: failed to list sensors: %v", err)
		return
	}
	var keys []warmKey
	for rows.Next() {
		var k warmKey
		if err := rows.Scan(&k.sk, &k.id); err != nil {
			// s-warmstats-scan-logs: the silent drop hid a corrupt row —
			// the sensor never warms and nothing says why.
			log.Printf("stats warm: sensor list row scan failed: %v", err)
		} else {
			keys = append(keys, k)
		}
	}
	listErr := rows.Err()
	rows.Close() // hold the connection only for the list; backfill uses separate queries
	if listErr != nil {
		log.Printf("stats warm: sensor list ended early: %v", listErr)
	}
	if warmListedSeam != nil {
		warmListedSeam(pw)
	}
	skByID := make(map[int64]string, len(keys))
	for _, k := range keys {
		skByID[k.sk] = k.id
	}

	// The warm-up is two phases, matching exactly what the live series
	// holds (the 24h window + the last-60 inspector tail):
	//
	//   Phase 1: the full 24h window for every sensor — a plain index
	//   range scan on idx_probes_cov (covering: the SELECT list
	//   is the index itself, no table lookups). The bulk of the data, and it
	//   gives correct 24h counters for EVERY sensor.
	//
	//   Phase 2: SLOW sensors only (fewer than 60 probes in 24h, so their
	//   60-probe inspector window spans past the 24h cutoff): a per-sensor
	//   LIMIT 60 backfill of their last 60 probes. The last-60 is a
	//   superset of that sensor's 24h rows, so it REPLACES the phase-1
	//   series. A fast sensor's last 60 are all inside 24h — phase 1
	//   covers it.
	//
	// (A single pre-split query running ROW_NUMBER() over every sensor's
	// full history plus a dedupe UNION would build a temp B-tree over the
	// whole 24h set, ~1.7M rows at 100 sensors / 5s; the split drops
	// both.)
	//
	// manual MUST be selected: warmed Pulse-Now rows that defaulted to
	// manual=false re-entered the aggregates + status derivation as
	// scheduled probes for up to 24h after every restart.
	//
	// Phase 1 runs in store.InQueryChunk batches — one IN-clause per chunk
	// stays far under the driver's 32,766 host-parameter limit —
	// partitioned by sensor id so each sensor's rows land in exactly one
	// chunk and per-sensor order is preserved. The closure defers the
	// cursor close per chunk (top-level defer, not a bare close below the
	// loop) so no pooled connection is held across chunks.
	cutoffMS := time.Now().UTC().Add(-24 * time.Hour).UnixMilli()
	type acc struct {
		series *probeSeries
		n24    int // rows loaded from phase 1 (drives the slow-sensor split)
	}
	byID := make(map[string]*acc, len(keys))

	// Phase 1: the 24h window for all sensors (batched, no window
	// function). Skewed to the INTEGER layout: sk + epoch-ms, exact
	// comparison, covering index idx_probes_cov.
	fetchChunk24 := func(chunk []warmKey) (ok bool) {
		q := make([]string, len(chunk))
		for i := range q {
			q[i] = "?"
		}
		args := make([]any, 0, len(chunk)+1)
		for _, k := range chunk {
			args = append(args, k.sk)
		}
		args = append(args, cutoffMS)
		rows, err := pw.db.QueryContext(ctx,
			`SELECT sk, ts_ms, rtt_ms, manual FROM probes
			WHERE sk IN (`+strings.Join(q, ",")+`) AND ts_ms >= ?
			ORDER BY sk, ts_ms`, args...)
		if err != nil {
			log.Printf("stats warm: 24h chunk fetch failed: %v", err)
			return false
		}
		defer rows.Close()
		for rows.Next() {
			var sk int64
			var tsMS int64
			var rtt *float64
			var mRaw int
			if err := rows.Scan(&sk, &tsMS, &rtt, &mRaw); err != nil {
				// s-warmstats-scan-logs: log the dropped row instead of
				// continuing silently.
				log.Printf("stats warm: 24h row scan failed: %v", err)
				continue
			}
			id := skByID[sk]
			a, ok := byID[id]
			if !ok {
				a = &acc{series: &probeSeries{}}
				byID[id] = a
			}
			// ts_ms (epoch ms) -> the series' epoch-seconds unit.
			e := probeEntry{ts: tsMS / 1000, tsMS: tsMS, rtt: float32(math.NaN()), manual: mRaw == 1}
			// rttFinite: a corrupt REAL (±Inf, above MaxFloat32) stays the
			// NaN sentinel instead of casting to +Inf.
			if rtt != nil && rttFinite(*rtt) {
				e.rtt = float32(*rtt)
			}
			a.series.append(e)
			a.n24++
		}
		readErr := rows.Err()
		if warmChunkRowsErrSeam != nil {
			readErr = warmChunkRowsErrSeam()
		}
		if readErr != nil {
			log.Printf("stats warm: 24h chunk read ended early: %v", readErr)
			// the chunk's Phase-1 series is PARTIAL — drop it so the
			// slow split re-queues these sensors for the last-60 backfill
			// (a complete superset read, or skipped on its own failure).
			// Publishing a truncated window as complete is the defect.
			for _, k := range chunk {
				delete(byID, k.id)
			}
			return false
		}
		return true
	}
	// a failed chunk is retried ONCE with the same 24h query before the
	// sensors fall to the LIMIT-60 backfill, which is a superset only for
	// slow sensors — for a fast sensor it would publish 60 rows as the
	// 24h window. Sensors whose retry also fails are recorded in
	// partialIDs and their backfilled series is marked partial.
	partialIDs := make(map[string]bool)
	fetchChunkRetry := func(chunk []warmKey) {
		if fetchChunk24(chunk) {
			return
		}
		if ctx.Err() != nil {
			return
		}
		log.Printf("stats warm: retrying failed 24h chunk (%d sensors)", len(chunk))
		for _, k := range chunk {
			delete(byID, k.id) // discard any rows the failed attempt left
		}
		if fetchChunk24(chunk) {
			return
		}
		for _, k := range chunk {
			partialIDs[k.id] = true
		}
	}
	for i := 0; i < len(keys); i += store.InQueryChunk {
		if ctx.Err() != nil {
			log.Printf("stats warm: aborted during 24h phase (shutdown)")
			return
		}
		end := i + store.InQueryChunk
		if end > len(keys) {
			end = len(keys)
		}
		fetchChunkRetry(keys[i:end])
	}

	// Phase 2: backfill the last 60 for the slow sensors. A sensor with fewer
	// than 60 probes in 24h (including zero — it may still have older history)
	// has a 60-probe inspector window that spans past the 24h cutoff, so phase
	// 1 alone under-fills it. The per-sensor LIMIT 60 is a superset of the 24h
	// rows, so it replaces the phase-1 series (no dedupe).
	var slow []warmKey
	for _, k := range keys {
		if a, ok := byID[k.id]; !ok || a.n24 < seriesTailProbes {
			slow = append(slow, k)
		}
	}
	backfillLast60 := func(k warmKey) {
		rows, err := pw.db.QueryContext(ctx,
			`SELECT ts_ms, rtt_ms, manual FROM probes
			WHERE sk = ? ORDER BY ts_ms DESC LIMIT ?`, k.sk, seriesTailProbes)
		if err != nil {
			log.Printf("stats warm: last-60 backfill failed for %s: %v", k.id, err)
			return
		}
		defer rows.Close()
		type row struct {
			tsMS int64
			rtt  *float64
			mRaw int
		}
		var got []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.tsMS, &r.rtt, &r.mRaw); err != nil {
				// s-warmstats-scan-logs: log the dropped row instead of
				// continuing silently.
				log.Printf("stats warm: last-60 row scan failed for %s: %v", k.id, err)
				continue
			}
			got = append(got, r)
		}
		readErr := rows.Err()
		if warmBackfillRowsErrSeam != nil {
			readErr = warmBackfillRowsErrSeam(k.id)
		}
		if readErr != nil {
			log.Printf("stats warm: last-60 backfill read ended early for %s: %v", k.id, readErr)
			// keep the Phase-1 series (a complete 24h window) — a
			// truncated tail must not overwrite it; the sensor stays on
			// its Phase-1 data (or out of the cache, same as no history).
			return
		}
		if len(got) == 0 {
			return // no history: leave the sensor out of the cache
		}
		s := &probeSeries{}
		for i := len(got) - 1; i >= 0; i-- { // append oldest-first
			e := probeEntry{ts: got[i].tsMS / 1000, tsMS: got[i].tsMS, rtt: float32(math.NaN()), manual: got[i].mRaw == 1}
			if got[i].rtt != nil && rttFinite(*got[i].rtt) {
				e.rtt = float32(*got[i].rtt)
			}
			s.append(e)
		}
		if partialIDs[k.id] {
			s.partialUntil = time.Now().Unix() + retentionSeconds
			log.Printf("stats warm: %s published PARTIAL (24h chunk failed twice; last-%d fallback)", k.id, seriesTailProbes)
		}
		byID[k.id] = &acc{series: s, n24: 60}
	}
	for _, k := range slow {
		if ctx.Err() != nil {
			log.Printf("stats warm: aborted during last-60 phase (shutdown)")
			return
		}
		backfillLast60(k)
	}
	// startup-delete leak: re-check existence at publish
	// time, INSIDE the statsMu critical section. pw.Run starts concurrently
	// with the HTTP server: a DELETE that claims state='deleting' and runs
	// Remove() between the sensor-list query above and the publish would
	// otherwise re-insert the deleted sensor's ~60-85 KB series, which the
	// vanished pass (iterating pw.loops) never reclaims — the sensor's loop
	// is already gone. The re-check must run under statsMu because
	// removeSensorState's statsCache delete serializes against the publish:
	// a claim that commits BEFORE the query excludes the sid outright; a
	// claim that commits AFTER leaves Remove blocked on statsMu until the
	// publish finishes, and Remove then deletes whatever the publish
	// inserted. Holding statsMu across one chunked IN query per 500 ids
	// stalls recordProbe/PingNow for ~ms at STARTUP only (warm runs once,
	// before probe loops start) — the alternative is the leak.
	// History: docs/DECISIONS.md → m3-warm-publish-inplace-merge
	ids := make([]string, 0, len(keys))
	for _, k := range keys {
		ids = append(ids, k.id)
	}
	alive := make(map[string]bool, len(keys))
	aliveAll := false
	if warmPrePublishSeam != nil {
		warmPrePublishSeam(pw)
	}
	pw.statsMu.Lock()
	if ctx.Err() != nil {
		log.Printf("stats warm: aborted before publish (shutdown)")
		pw.statsMu.Unlock()
		return
	}
	for i := 0; i < len(ids); i += store.InQueryChunk {
		end := i + store.InQueryChunk
		if end > len(ids) {
			end = len(ids)
		}
		q := make([]string, end-i)
		for j := range q {
			q[j] = "?"
		}
		args := make([]any, 0, end-i)
		for _, id := range ids[i:end] {
			args = append(args, id)
		}
		rows, err := pw.db.QueryContext(ctx,
			`SELECT id FROM sensors WHERE id IN (`+strings.Join(q, ",")+`) AND state IN ('active','paused')`, args...)
		if err != nil {
			if ctx.Err() != nil {
				// Cancellation is shutdown, not a query failure: do not enter
				// the fail-open publish path while the process is exiting.
				// History: docs/DECISIONS.md -> m9-warm-publish-query-cancel.
				log.Printf("stats warm: aborted during publish query (shutdown)")
				pw.statsMu.Unlock()
				return
			}
			log.Printf("stats warm: publish existence re-check failed: %v (publishing unfiltered)", err)
			aliveAll = true
			break
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				// s-warmstats-scan-logs: same silent-drop class as the
				// sensor list — log instead of hiding the row.
				log.Printf("stats warm: existence re-check row scan failed: %v", err)
			} else {
				alive[id] = true
			}
		}
		// A mid-scan cursor error must fail OPEN like the query-error
		// path above: silently stopping leaves aliveAll false and
		// discards the warmed 24h series for every remaining live
		// sensor in the chunk.
		// History: docs/DECISIONS.md -> m-batch-20261214-m12-rowerr-failopen.
		rerr := rows.Err()
		rows.Close()
		if rerr != nil && ctx.Err() == nil {
			log.Printf("stats warm: publish existence re-check cursor error: %v (publishing unfiltered)", rerr)
			aliveAll = true
			break
		}
		if ctx.Err() != nil {
			log.Printf("stats warm: aborted during publish re-check (shutdown)")
			pw.statsMu.Unlock()
			return
		}
	}
	built := 0
	for sid, a := range byID {
		if !aliveAll && !alive[sid] {
			continue // deleted since the list query — never publish a ghost series
		}
		// A fleet clear invalidates every publish; a per-ID clear invalidates
		// only that sensor. The sequence counter itself is NOT a fleet flag:
		// ResetStatsFor advances it without changing statsResetAllSeq.
		// History: docs/DECISIONS.md → warm-reset-generation-split.
		if pw.statsResetAllSeq > resetSeqAtWarm || pw.statsResetPerID[sid] > resetSeqAtWarm {
			continue
		}
		// Don't clobber a live write that landed DURING the warm read:
		// recordProbe (probe loop or API PingNow) may have appended a
		// fresher entry while this chunk query was in flight. Carry the
		// newer tail over so the warm snapshot never goes backwards
		// (append keeps counters coherent).
		// carry `old` forward even when the warm snapshot is EMPTY — a
		// sensor with no historical probes must not be wiped by an empty
		// snapshot if a live PingNow landed in statsCache during the warm
		// read. Take the WRITE lock (not RLock) so the carry-over is mutually
		// exclusive with a concurrent recordProbe append to the same series,
		// and use >= (not >) with a live lastTs() so a probe that landed in
		// the same UTC second as the snapshot's newest entry is kept, not
		// dropped (an empty snapshot reports lastTs()==0, so every live entry
		// is carried over in that case).
		// ms-stamped entries carry on a STRICT tsMS comparison —
		// a live probe whose DB row the warm read already captured (same
		// tsMS) must not be appended a second time (the second-granularity
		// >= re-carried it and skewed total24/lost24). tsMS==0 entries (no
		// ms clock) fall back to the second-level rule above.
		// merge INTO `old` under its write lock and keep the
		// *probeSeries pointer — a pointer swap orphaned a recordProbe that
		// had fetched the old pointer between the statsMu fetch and the
		// series lock (it appended to the orphan; the probe was silently
		// lost). assignData copies data fields only, never the embedded
		// RWMutex.
		if old := pw.statsCache[sid]; old != nil {
			old.mu.Lock()
			// Thresholds snapshot ONCE: re-evaluating lastTs/lastTsMS per
			// iteration lets a same-ms live twin drop (the first append
			// moves the threshold past it) and a mixed tsMS==0 entry reset
			// the ms threshold to 0, re-carrying warmed rows.
			snapLastTs := a.series.lastTs()
			snapLastTsMS := a.series.lastTsMS()
			for _, e := range old.snapshot() {
				if e.tsMS == 0 {
					if e.ts >= snapLastTs {
						a.series.append(e)
					}
				} else if e.tsMS > snapLastTsMS {
					a.series.append(e)
				}
			}
			old.assignData(a.series)
			// Read the merged length UNDER the lock: recordProbe may
			// hold this very pointer (fetched before warm took
			// statsMu) and park on old.mu — the instant it is released
			// the append lands, and an unlocked len() read is a data
			// race on raw/rawStart that also counts a live probe into
			// the warm total.
			// History: docs/DECISIONS.md → warm-merge-len-under-lock
			n := old.len()
			old.mu.Unlock()
			if warmMergeUnlockedSeam != nil {
				warmMergeUnlockedSeam()
			}
			built += n
		} else {
			pw.statsCache[sid] = a.series
			built += a.series.len()
		}
	}
	// The warm pass is complete: later runtime clears must not allocate
	// per-ID tombstones. The deferred cleanup covers earlier returns too.
	pw.statsResetPerID = nil
	pw.statsMu.Unlock()
	log.Printf("stats warm: loaded %d probes for %d sensors", built, len(byID))
}

// recordProbe appends a fresh probe result to the cache. Called from doProbe
// right after the DB insert succeeds, so cache and DB stay in lockstep. The
// map is created lazily so a ProbeWorker built by a test without
// NewProbeWorker (which leaves statsCache nil) can't panic.
//
// The per-series write lock is held across the whole clamp+append so the
// series is never observed or mutated in a half-built state. This is what
// keeps recordProbe's append and statsFor's snapshot mutually exclusive on
// the SAME series; distinct series proceed in parallel.
func (pw *ProbeWorker) recordProbe(id string, e probeEntry) {
	// Refuse to create a series for a sensor that no longer EXISTS: an
	// in-flight probe (doProbe/PingNow) can complete after Remove deleted
	// the state, and creating here would pin a ~63-100 KB ghost series the
	// vanished pass never sweeps (it iterates pw.loops). "No longer exists"
	// means absent from BOTH pw.sensors AND pw.wasPaused: syncSensors
	// empties pw.sensors for every PAUSED sensor (and new sensors start
	// paused) while wasPaused marks them — and PingNow explicitly supports
	// paused sensors, so dropping their manual rows here broke the
	// DB/cache lockstep (the row showed in /history but never in statsCache
	// / GET /api/sensors / the 60-probe inspector until restart).
	// removeSensorState deletes the id from both maps (and every other
	// per-sensor map), so "absent from both" is still exactly "removed or
	// never known" — the ghost-series guard for deleted sensors is
	// unchanged. Accepted residual (documented in DECISIONS): a sensor
	// created within ≤5s of its first sync pass is in neither map yet, so
	// a pulse inside that window is still dropped; closing it needs
	// creation-time registration in the API handler (not this lane's
	// files). The check takes pw.mu SEPARATELY — never nested under
	// statsMu (the documented lock order is pw.mu → statsMu); the gap
	// between the two acquisitions is the residual window, nanoseconds
	// versus the DB-INSERT duration it replaces.
	// History: docs/DECISIONS.md → m2-record-probe-paused-pulses
	pw.mu.Lock()
	_, live := pw.sensors[id]
	paused := pw.wasPaused[id]
	pw.mu.Unlock()
	if !live && !paused {
		return
	}
	pw.statsMu.Lock()
	if pw.statsCache == nil {
		pw.statsCache = make(map[string]*probeSeries)
	}
	s, ok := pw.statsCache[id]
	if !ok {
		// Sensor isn't in the cache yet (added after warm-up). Create it.
		s = &probeSeries{}
		pw.statsCache[id] = s
	}
	pw.statsMu.Unlock()
	// test seam: the lost-write race window — the statsCache pointer is
	// fetched (statsMu released above) but the series lock is not yet
	// taken. A pointer-swap publish inside this window orphans the fetched
	// pointer; the in-place merge keeps identity, and the seam lets the pin
	// hold the interleave deterministically.
	if recordProbeFetchedSeam != nil {
		recordProbeFetchedSeam()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Monotonic ts clamp: probeEntry.ts is captured
	// OUTSIDE statsMu (each path stamps the time before calling in), so a
	// manual pulse and a scheduled tick racing can append out of order by
	// milliseconds and break the ts-monotonic invariant the in24Start
	// cutoff walks depend on. Clamping to the newest stored ts costs one
	// comparison per append and restores the invariant; equality is fine
	// for the cutoff walks.
	if n := len(s.raw); n > 0 {
		if e.ts < s.raw[n-1].ts {
			e.ts = s.raw[n-1].ts
		}
		// keep the tail's ms monotonic too — the warm carry-over's
		// strict threshold is the tail's tsMS; a same-second append with an
		// earlier ms would leave the threshold stale-low and let the warm
		// publish re-carry a probe the live series already holds.
		if e.tsMS > 0 && e.tsMS < s.raw[n-1].tsMS {
			e.tsMS = s.raw[n-1].tsMS
		}
	}
	s.append(e)
}

// statsFor computes a sensor's SensorStats from the in-memory series,
// anchored at nowUnix. GetStats calls it with time.Now().Unix(); tests call
// it directly with a fixed now so the time-window fields (1h, 24h, sparkline)
// compare deterministically against the DB reference.
func (pw *ProbeWorker) statsFor(id string, nowUnix int64) *SensorStats {
	// Compute under the per-series read lock: appends take the per-series
	// write lock, so the series cannot mutate mid-read, and
	// computeSensorStats only reads (the *float64 API values it derives are
	// per-read copies). The global statsMu is only held for the map lookup —
	// a full-series scan no longer blocks recordProbe on another sensor.
	pw.statsMu.RLock()
	s, ok := pw.statsCache[id]
	pw.statsMu.RUnlock()
	if !ok {
		return nil
	}
	return pw.statsForSeries(s, nowUnix)
}

// statsForSeries computes one cached series' stats under its per-series
// read lock (the re-anchoring walk + computeSensorStats). statsFor and the
// batched GetStatsFor share it (m-6) — the batch does ONE global-lock
// acquisition for the lookups, then this per series.
func (pw *ProbeWorker) statsForSeries(s *probeSeries, nowUnix int64) *SensorStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.len() == 0 {
		return nil
	}
	// computeSensorStats reads only the raw tier: the 60-probe inspector
	// window, the status window, the 1h loss/avg, and the sparkline all fit
	// inside max(1h, last 60). The 24h uptime comes from the incremental
	// counters, decayed to this read's nowUnix below.
	//
	// The counters are maintained in append() anchored at the NEWEST probe's
	// ts, so a sensor whose last probe is old (paused for hours, slow
	// cadence, long gap since the last tick) carries a count of
	// [newest-24h, newest] — not the [nowUnix-24h, nowUnix] window
	// computeSensorStats documents. Re-anchor at read time, read-only over
	// local copies: subtract the leading live buckets and raw entries older
	// than the now-anchored cutoff. Both tiers are ts-sorted and every live
	// bucket is older than every live raw entry (folds only leave the raw
	// front), so two independent walks are exact. Steady state (nowUnix
	// ≈ newest) leaves an empty band — zero iterations per poll; the next
	// append re-anchors for real. Manual rows are already excluded from the
	// counters, so the raw walk skips them. The series fields stay
	// untouched: this runs under RLock, and only append (write lock)
	// mutates them.
	cutoff := nowUnix - retentionSeconds
	d24, l24 := s.total24, s.lost24
	// The live raw tail is ts-sorted and every live bucket is older than
	// every live raw entry. If the newest raw entry is already beyond the
	// cutoff, both decay walks are empty; skip them for paused sensors.
	allExpired := len(s.raw) > 0 && s.raw[len(s.raw)-1].ts < cutoff
	if allExpired {
		d24, l24 = 0, 0
	} else {
		for i := s.bucketStart; i < len(s.buckets) && s.buckets[i].minute < cutoff; i++ {
			d24 -= int(s.buckets[i].total)
			l24 -= int(s.buckets[i].lost)
		}
		for i := s.raw24Start; i < len(s.raw) && s.raw[i].ts < cutoff; i++ {
			if s.raw[i].manual {
				continue
			}
			d24--
			if isLost(s.raw[i].rtt) {
				l24--
			}
		}
	}
	return computeSensorStats(s.raw[s.rawStart:], nowUnix, d24, l24)
}

// GetStats computes a sensor's SensorStats from the in-memory series,
// anchored to the wall clock. Returns nil when the sensor has no data
// (matches the DB path, which returns nil for a zero-probe window).
// Pure read — no DB.
func (pw *ProbeWorker) GetStats(id string) *SensorStats {
	return pw.statsFor(id, time.Now().Unix())
}

// GetStatsFor computes a batch under ONE statsMu acquisition + ONE
// timestamp (m-6): handleSensors called GetStats per sensor — up to
// 1,000 global-lock cycles + time.Now() calls per 5s poll. The per-series
// scan locks stay per-series (distinct mutexes, same as statsFor).
func (pw *ProbeWorker) GetStatsFor(ids []string) map[string]*SensorStats {
	out := make(map[string]*SensorStats, len(ids))
	if len(ids) == 0 {
		return out
	}
	nowUnix := time.Now().Unix()
	type cached struct {
		id string
		s  *probeSeries
	}
	pairs := make([]cached, 0, len(ids))
	pw.statsMu.RLock()
	for _, id := range ids {
		if s, ok := pw.statsCache[id]; ok {
			pairs = append(pairs, cached{id, s})
		}
	}
	pw.statsMu.RUnlock()
	for _, p := range pairs {
		out[p.id] = pw.statsForSeries(p.s, nowUnix)
	}
	return out
}

// ResetStatsFor empties one sensor's cached series AND its in-memory
// ProbeState (used by the clear-history endpoint so neither the cache nor
// the loop state outlives the DB rows it mirrors). Without the ProbeState
// reset, a cleared failing HTTP sensor keeps serving its stale
// lastHTTPStatus (the card shows "up" with an "HTTP 503" badge), its stale
// failure reason (lastErr), and its fastRetry cadence until the next probe
// tick overwrites them. isPaused is
// deliberately untouched — pause is operator state, not history.
// Lock order: pw.mu (ProbeState) then pw.statsMu (cache); the only other
// path taking both (Remove) uses the same order, so it can't invert.
func (pw *ProbeWorker) ResetStatsFor(id string) {
	pw.mu.Lock()
	if ps, ok := pw.sensors[id]; ok {
		ps.lastStatus = ""
		ps.fastRetry = false
		ps.lastHTTPStatus = nil
		ps.lastCertExpiry = nil
		ps.lastErr = ""
		ps.gen++ // invalidate any in-flight doProbe status write
	}
	pw.mu.Unlock()
	pw.statsMu.Lock()
	// Advance the per-ID generation, but record it only while a warm pass
	// is active. Outside that window there is no publish to invalidate and
	// no reason to allocate a process-lifetime tombstone.
	// History: docs/DECISIONS.md → warm-reset-generation-split.
	pw.statsResetSeq++
	if pw.statsResetPerID != nil {
		pw.statsResetPerID[id] = pw.statsResetSeq
	}
	delete(pw.statsCache, id)
	pw.statsMu.Unlock()
	pw.alertMemMu.Lock()
	delete(pw.alertMem, id) // alert_state rows were wiped with the history
	// The DND replay marks must not outlive the sensor's history either:
	// a stale silentRecovered mark makes replaySilentSuppressed fire a
	// bogus "recovered" card for a wiped sensor at DND exit. Same set
	// removeSensorState drops. History: docs/DECISIONS.md ->
	// stats-reset-clears-silent-marks
	delete(pw.silentSuppressed, id)
	delete(pw.silentRecovered, id)
	delete(pw.canaryUntoldMarks, id)
	pw.alertMemMu.Unlock()
}

// ResetStatsAll empties every sensor's cached series and ProbeState
// (clear-all-history). Same field set and lock order as ResetStatsFor.
func (pw *ProbeWorker) ResetStatsAll() {
	pw.mu.Lock()
	for _, ps := range pw.sensors {
		ps.lastStatus = ""
		ps.fastRetry = false
		ps.lastHTTPStatus = nil
		ps.lastCertExpiry = nil
		ps.lastErr = ""
		ps.gen++ // invalidate any in-flight doProbe status write
	}
	pw.mu.Unlock()
	pw.statsMu.Lock()
	// Fleet clears invalidate every in-flight warm publish through their
	// own generation; per-ID state is no longer needed after this clear.
	// History: docs/DECISIONS.md → warm-reset-generation-split.
	pw.statsResetSeq++
	pw.statsResetAllSeq = pw.statsResetSeq
	pw.statsResetPerID = nil
	pw.statsCache = make(map[string]*probeSeries)
	pw.statsMu.Unlock()
	pw.alertMemMu.Lock()
	pw.alertMem = make(map[string]alertMemEntry)
	// Same replay-mark set as ResetStatsFor (stats-reset-clears-silent-marks).
	pw.silentSuppressed = nil
	pw.silentRecovered = nil
	pw.canaryUntoldMarks = nil
	pw.alertMemMu.Unlock()
}

// computeSensorStats turns a sensor's probe history (oldest-first) into the
// dashboard's SensorStats. This is the single source of truth for the stats
// math — the in-memory read path (GetStats) and the differential test both go
// through it, and it mirrors the field semantics of the original SQL
// queries exactly:
//
//   - the 60-probe window (total/loss/rtt min/avg/max/recent) is the LAST 60
//     probes regardless of age, matching `ORDER BY ts DESC LIMIT 60`;
//   - the past-hour (hour_loss_pct, hour_rtt_avg, sparkline) and 24h uptime
//     fields use time windows relative to nowUnix, matching the SQL
//     `ts >= datetime('now', '-1 hour' / '-1 day')` filters.
//
// Manual "Pulse Now" rows count in the 60-probe inspector window (it reads
// the raw history) but are EXCLUDED from every loss/uptime aggregate —
// the 1h pass, the status window (which mirrors deriveStatus), the 24h
// counters, and the sparkline: a
// diagnostic click must not make a healthy sensor show packet loss.
//
// nowUnix (epoch seconds) is the "current time" the time windows anchor to.
// GetStats passes time.Now().Unix(); the differential test passes a fixed
// value to both the SQL and in-memory paths so they compare deterministically
// (no flake from a minute-boundary crossing mid-test). A NaN rtt is a lost
// probe (matches SQL `rtt_ms IS NULL`).
//
// total24/lost24 are the series' incremental 24h counters (probeSeries);
// production passes the live values, tests pass a recount of the slice —
// either way they must count the entries with ts >= nowUnix-86400.
func computeSensorStats(entries []probeEntry, nowUnix int64, total24, lost24 int) *SensorStats {
	if len(entries) == 0 {
		return nil
	}
	var st SensorStats
	// Preallocate Recent to its 30-probe cap so the window loop below appends
	// without growing (one allocation, not ~6).
	st.Recent = make([]optF, 0, 30)
	var min, max, sum float64
	have := false

	// 60-probe window: the last 60 probes (oldest-first slice), then scanned
	// newest-first to match the original ROW_NUMBER() ordering.
	// The inspector's 60-probe window INCLUDES manual (Pulse Now) rows on
	// purpose: the inspector panel displays the raw history — manual pulses
	// included — and its loss%/lost_count must describe exactly the bars on
	// screen. Every decisioning figure excludes manual rows: the hour tier
	// and the status window below, deriveStatus, and the 24h aggregates.
	window := entries
	if len(window) > 60 {
		window = window[len(window)-60:]
	}
	st.Total = len(window)
	for i := len(window) - 1; i >= 0; i-- {
		rtt := window[i].rtt
		if st.RTTLast == nil && !isLost(rtt) { // first non-lost from the newest
			st.RTTLast = rttToPtr(rtt)
		}
		if len(st.Recent) < 30 {
			st.Recent = append(st.Recent, rttToOpt(rtt))
		}
		if isLost(rtt) {
			st.LostCount++
			continue
		}
		v := float64(rtt)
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
	}
	if st.Total > 0 {
		st.LossPct = float64(st.LostCount) / float64(st.Total) * 100
	}
	if have {
		// Round at the response boundary: min/max are widened float32
		// values and the avg inherits their quantization noise.
		mn, mx, avg := roundRTT(min), roundRTT(max), roundRTT(sum/float64(st.Total-st.LostCount))
		st.RTTMin, st.RTTMax, st.RTTAvg = &mn, &mx, &avg
	}

	// Past-hour loss % + avg RTT. The series is ts-sorted, so binary-search
	// the first entry inside the hour and skip the older tail (before, this scanned all 24h on every poll).
	// m-6: the accumulation rides the sparkline pass below — ONE scan of
	// the 1h window per sensor per poll instead of two.
	h1, l1 := 0, 0
	var h1sum float64
	i1 := sort.Search(len(entries), func(i int) bool { return entries[i].ts >= nowUnix-3600 })

	// Status-window loss: the SAME window deriveStatus uses, so the inspector
	// can show the number the badge actually came from. Fewer than
	// statusWindow probes (a new sensor) just means a shorter window.
	// deriveStatus reads warning at/above this loss%, up below it (steady
	// state on the newest 2, or a single blip); only the fast-recovery
	// shortcut from error bypasses the % entirely.
	//
	// Manual rows are skipped in BOTH numerator and denominator: the badge
	// derives from scheduled probes only (deriveStatus skips manual rows),
	// so a manual loss in an otherwise healthy window must not read as
	// loss%.
	st.StatusWindowSize = statusWindow
	// Walk back collecting statusWindow SCHEDULED probes (skipping manual),
	// mirroring recentFromCache / deriveStatus EXACTLY. Not "last statusWindow
	// raw entries then skip manual" — that shrinks the window below
	// statusWindow after a Pulse Now, so the inspector number would come from
	// a different window than the badge.
	swTotal, swLost := 0, 0
	for i := len(entries) - 1; i >= 0 && swTotal < statusWindow; i-- {
		if entries[i].manual {
			continue
		}
		swTotal++
		if isLost(entries[i].rtt) {
			swLost++
		}
	}
	st.StatusLostCount = swLost
	if swTotal > 0 {
		st.StatusLossPct = float64(swLost) / float64(swTotal) * 100
	}

	// 24h uptime — straight from the incremental counters (maintained in
	// probeSeries.append), no full-series scan.
	d24, l24 := total24, lost24
	if d24 > 0 {
		st.Uptime24h = float64(d24-l24) / float64(d24) * 100
	}

	// Past-1-hour sparkline: 60 fixed one-minute buckets, oldest -> newest.
	// Bucket = min RTT in that minute; null = probes existed, all lost; the -2
	// sentinel marks a minute with no probes (a sensor newer than 1h).
	st.Hour = make([]optF, 60)
	for i := range st.Hour {
		st.Hour[i] = -2 // no-data sentinel
	}
	type bmin struct {
		minRTT float64
		hasRTT bool
		hasAny bool
	}
	var buckets [60]bmin // stack, not a 960B heap alloc per sensor per poll
	nowMin := nowUnix / 60 * 60
	for _, e := range entries[i1:] {
		if e.manual {
			continue
		}
		// m-6: past-hour loss accumulation (the merged first pass).
		h1++
		if isLost(e.rtt) {
			l1++
		} else {
			h1sum += float64(e.rtt)
		}
		if e.ts > nowUnix {
			continue
		}
		// Floor the probe to its minute FIRST (matching SQL's
		// strftime('%s',ts)/60*60), then offset from the now-minute. Skipping
		// the floor would put a probe 30s before a minute boundary into the
		// following minute's bucket.
		bucket := e.ts / 60 * 60
		pos := 59 - int((nowMin-bucket)/60)
		if pos < 0 || pos > 59 {
			continue
		}
		b := &buckets[pos]
		b.hasAny = true
		if !isLost(e.rtt) {
			v := float64(e.rtt)
			if !b.hasRTT || v < b.minRTT {
				b.minRTT = v
				b.hasRTT = true
			}
		}
	}
	if h1 > 0 {
		st.HourLossPct = float64(l1) / float64(h1) * 100
		if h1-l1 > 0 {
			avg := roundRTT(h1sum / float64(h1-l1))
			st.HourRTTAvg = &avg
		}
	}
	for i := range buckets {
		if buckets[i].hasRTT {
			st.Hour[i] = optF(roundRTT(buckets[i].minRTT)) // at least one reply this minute
		} else if buckets[i].hasAny {
			st.Hour[i] = optF(math.NaN()) // probes existed, all lost (null)
		}
	}

	if st.Total == 0 {
		return nil
	}
	return &st
}

// Graph returns sensorID's graph buckets (same contract as
// probeSeries.graphPoints) under the cache lock, so API handlers never
// reach into statsMu/statsCache (the series lock discipline
// lives inside the worker). nil means no series — an unknown sensor, or one
// added after boot that has not been probed yet.
func (pw *ProbeWorker) Graph(sensorID string, bucketSecs, rangeSecs int) []GraphPoint {
	pw.statsMu.RLock()
	ser, ok := pw.statsCache[sensorID]
	pw.statsMu.RUnlock()
	if !ok {
		return nil
	}
	ser.mu.RLock()
	defer ser.mu.RUnlock()
	return ser.graphPoints(bucketSecs, rangeSecs, time.Now().Unix())
}
