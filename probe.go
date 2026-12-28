package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"math"
	"net"
	"net/netip"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"pulsemon/internal/store"
)

type ProbeState struct {
	id       string
	isPaused bool
	// kick wakes the sensor's probe loop early: // SetPaused(false) sends on it so a resume probes on the loop's next
	// wake instead of waiting out the timer it was holding while paused
	// (up to a full interval, e.g. 60s). Buffered-1 so the send never
	// blocks; a nil channel (test-constructed states) simply never fires.
	kick chan struct{}
	// lastStatus is the most recently derived status for this sensor
	// (maintained by doProbe). It drives the fast-recovery rule: a sensor
	// recovering from ERROR flips back to up on a single good probe, even
	// though a flapping (loss/up/loss/up) sensor that was in WARNING does
	// not. deriveStatus reads it; doProbe writes it after each probe.
	lastStatus string
	// fastRetry is true while the sensor's status is ERROR: the probe loop
	// re-checks it on the shortened cadence (errorRetryInterval, 30s) until
	// a probe brings it back to up, then reverts to the configured interval.
	// Maintained by doProbe, read by sensorLoop under pw.mu.
	fastRetry bool
	// lastHTTPStatus is the most recent HTTP status code for an HTTP sensor
	// (nil for ICMP, or when no response has ever arrived). doProbe updates
	// it after each probe; the API reads it via LastHTTPStatus. It is NOT
	// part of the stats cache (SensorStats is type-agnostic and shared by
	// the differential test).
	lastHTTPStatus *int
	// lastCertExpiry is the server cert's NotAfter from the most recent
	// probe (HTTPS only; nil for plain HTTP or no handshake). Informational:
	// the card shows an expiry note when it is near, but it never feeds
	// status. Kept alongside lastHTTPStatus for the same reason.
	lastCertExpiry *time.Time
	// lastErr is the short reason the most recent probe was lost
	// ("connection refused", "timed out", "HTTP 503", …); cleared on
	// success. The card/inspector show it so an ERROR says why instead
	// of beside a stale last-good RTT.
	lastErr string
	// gen is bumped by ResetStatsFor/ResetStatsAll (a history clear).
	// An in-flight doProbe captures gen before its probe (up to 30s) and
	// discards its stale status write if gen changed mid-probe — writing
	// ps.lastStatus / ps.fastRetry / the alert back would resurrect
	// pre-clear state and emit a spurious recovery alert on the next good
	// tick.
	gen uint64
}

func (ps *probeSeries) len() int { return len(ps.raw) - ps.rawStart }

// lastTs is the timestamp of the newest appended entry (0 when empty).
// Entries are appended in arrival order; callers use it only as a
// monotonicity guard (warm-stats merge), not as an ordering guarantee.
func (ps *probeSeries) lastTs() int64 {
	if ps.len() == 0 {
		return 0
	}
	return ps.raw[len(ps.raw)-1].ts
}

// lastTsMS is the epoch-millisecond timestamp of the newest appended entry
// (0 when empty or when the newest entry carries no ms clock). The
// warm-publish carry-over uses it as the STRICT threshold: a live entry
// whose tsMS does not exceed it is the same probe the warm read already
// captured (or older), and re-appending it would duplicate the sample and
// skew total24/lost24. Entries without an ms clock (tsMS==0) fall
// back to lastTs().
func (ps *probeSeries) lastTsMS() int64 {
	if ps.len() == 0 {
		return 0
	}
	return ps.raw[len(ps.raw)-1].tsMS
}

// assignData copies other's DATA fields into ps, preserving ps's identity —
// including its embedded RWMutex (copying the struct wholesale would carry
// other's zero-value mutex over a lock readers may hold, and Go forbids
// copying a mutex even as a field). The caller must hold ps.mu (write);
// other must not be aliased by ps. warmStats uses it to merge a freshly
// built snapshot into the live cache entry WITHOUT swapping the
// *probeSeries pointer (a swap orphaned a recordProbe that had fetched
// the old pointer between the statsMu fetch and the series lock, silently
// losing the probe). The slice fields are shared, not deep-copied: other
// is a warmStats-local series discarded right after the merge, and later
// appends to ps only ever touch the now-unique backing arrays.
func (ps *probeSeries) assignData(other *probeSeries) {
	ps.raw = other.raw
	ps.rawStart = other.rawStart
	ps.raw24Start = other.raw24Start
	ps.buckets = other.buckets
	ps.bucketStart = other.bucketStart
	ps.total24 = other.total24
	ps.lost24 = other.lost24
	ps.partialUntil = other.partialUntil
}

// rawWindowSecs is the time span the raw tier keeps at full resolution: the
// per-probe read path (60-probe inspector, status window, 1h loss/avg,
// sparkline) only ever needs the last hour. The last-60 count rule (below)
// extends the raw tier further back for slow-interval sensors whose 60 probes
// span more than an hour.
const rawWindowSecs = 3600

// seriesTailProbes is the count rule of the raw tier: the last 60 probes are
// kept at full resolution (the inspector window) even when rawWindowSecs
// pushes them further back for slow-interval sensors. purgeOld EXEMPTS exactly
// this per-sensor tail from 24h retention so the DB keeps everything the live
// series can hold: warmStats phase 2 (the same LIMIT 60) can rebuild the tail
// after a restart, and a slow sensor's inspector window survives a deploy
// (invariant: DB rows ⊇ live series contents).
const seriesTailProbes = 60

// append adds a new (newest) entry. It lands in the raw tier; raw entries that
// age out of the raw window — max(1h, last 60) — are folded into per-minute
// buckets (each entry folds exactly once); minute buckets older than the 24h
// retention are evicted, decrementing the 24h counters.
//
// The raw window is the UNION the DB read path returns at per-probe
// resolution:
// - the 60-probe stats window keeps the LAST 60 probes even if a sensor's
// long interval pushes them past an hour (a 1h-interval sensor's 60 probes
// span 60h) — this is what `ORDER BY ts DESC LIMIT 60` reads;
// - the 1h window keeps everything within rawWindowSecs for the loss/avg/
// sparkline fields — what `ts >= now-1h` reads.
//
// An entry is evicted from raw only when it is BOTH beyond the last 60 AND
// older than the 1h cutoff; it then folds into a minute bucket (manual rows
// are dropped — they never enter the buckets or the counters). Memory is thus
// bounded at ~max(1h, 60) raw entries + 1440 minute buckets, not a full 24h of
// raw probes.
func (ps *probeSeries) append(e probeEntry) {
	if ps.rawStart > 0 && (ps.rawStart >= 4096 || ps.rawStart*2 >= len(ps.raw)) {
		// Reclaim front space so future appends reuse the backing array
		// instead of reallocating (the classic "resliced slice grows
		// unbounded" trap). Entries are value types, so no zeroing is needed
		// to free memory — shifting is all it takes.
		n := copy(ps.raw, ps.raw[ps.rawStart:])
		ps.raw = ps.raw[:n]
		if ps.raw24Start > ps.rawStart {
			ps.raw24Start -= ps.rawStart
		} else {
			ps.raw24Start = 0
		}
		ps.rawStart = 0
	}
	ps.raw = append(ps.raw, e)
	// 24h counters: the new entry is always inside its own window.
	if !e.manual {
		ps.total24++
		if isLost(e.rtt) {
			ps.lost24++
		}
	}
	// Fold raw entries that have aged out of the raw window into minute
	// buckets. The boundary is the FIRST index to keep in raw: an entry is
	// kept if it is within the 1h window (index >= timeBoundary) OR in the
	// last 60 (index >= countBoundary), so it is kept iff index >=
	// min(timeBoundary, countBoundary). raw is ts-sorted, so the time
	// boundary is a clean binary search.
	n := len(ps.raw)
	cutoffHour := e.ts - rawWindowSecs
	i := sort.Search(n, func(j int) bool { return ps.raw[j].ts >= cutoffHour })
	if i < ps.rawStart {
		i = ps.rawStart
	}
	c := n - seriesTailProbes
	if c < ps.rawStart {
		c = ps.rawStart
	}
	boundary := i
	if c < boundary {
		boundary = c
	}
	for ps.rawStart < boundary {
		fe := ps.raw[ps.rawStart]
		// Fold only entries still inside the 24h window (index >= raw24Start):
		// an entry already out of the window was decremented when raw24Start
		// passed it, so folding it into a bucket (then evicting the bucket)
		// would double-decrement the counters. Entries out of the window — and
		// manual rows, which never enter the buckets — are simply dropped.
		if !fe.manual && ps.rawStart >= ps.raw24Start {
			ps.foldIntoBucket(fe)
		}
		ps.rawStart++
	}
	// Evict minute buckets older than the 24h window, decrementing counters.
	// A bucket is fully out of the window once its minute start is before the
	// cutoff (at most a one-minute over-eviction, negligible for a 24h
	// window and consistent with the entry-level cutoff).
	cutoff24 := e.ts - retentionSeconds
	for ps.bucketStart < len(ps.buckets) && ps.buckets[ps.bucketStart].minute < cutoff24 {
		ps.total24 -= int(ps.buckets[ps.bucketStart].total)
		ps.lost24 -= int(ps.buckets[ps.bucketStart].lost)
		ps.bucketStart++
	}
	// Reclaim bucket front space (buckets max out at 1440 live).
	if ps.bucketStart > 0 && (ps.bucketStart >= 256 || ps.bucketStart*2 >= len(ps.buckets)) {
		nb := copy(ps.buckets, ps.buckets[ps.bucketStart:])
		ps.buckets = ps.buckets[:nb]
		ps.bucketStart = 0
	}
	// Advance raw24Start past live raw entries that have aged out of the 24h
	// window. The raw tier keeps the last-60 tail (slow-interval sensors), so
	// it can hold entries older than 24h; they stay in the series (the
	// 60-probe inspector window reads them) but must not count toward
	// uptime_24h. Folded entries (index < rawStart) are dead — the clamp keeps
	// them from being re-counted (a fold is a no-op for the counters: the
	// entry either stays in the window via its bucket or leaves via bucket
	// eviction).
	if ps.raw24Start < ps.rawStart {
		ps.raw24Start = ps.rawStart
	}
	for ps.raw24Start < len(ps.raw) && ps.raw[ps.raw24Start].ts < cutoff24 {
		if !ps.raw[ps.raw24Start].manual {
			if isLost(ps.raw[ps.raw24Start].rtt) {
				ps.lost24--
			}
			ps.total24--
		}
		ps.raw24Start++
	}
}

// foldIntoBucket folds one aged-out raw entry into the per-minute buckets.
// Entries fold in ts order (oldest first), so the new minute is always >= the
// newest bucket's minute: equal folds in place, greater appends a new bucket.
func (ps *probeSeries) foldIntoBucket(e probeEntry) {
	minute := e.ts / 60 * 60
	lost := isLost(e.rtt)
	if n := len(ps.buckets); n > ps.bucketStart && ps.buckets[n-1].minute == minute {
		b := &ps.buckets[n-1]
		b.total++
		if lost {
			b.lost++
		} else {
			b.sumRTT += float64(e.rtt)
			if !b.hasRTT || e.rtt > b.maxRTT {
				b.maxRTT = e.rtt
				b.hasRTT = true
			}
		}
		return
	}
	b := minuteBucket{minute: minute, total: 1}
	if lost {
		b.lost = 1
	} else {
		b.sumRTT = float64(e.rtt)
		b.maxRTT = e.rtt
		b.hasRTT = true
	}
	ps.buckets = append(ps.buckets, b)
}

// snapshot copies the live RAW entries (oldest-first) into a fresh slice so a
// reader can compute stats off the shared lock without the series mutating
// mid-read. The minute buckets are not copied: the per-probe read path
// (computeSensorStats) never needs them, and the graph reads them in place
// under the read lock.
func (ps *probeSeries) snapshot() []probeEntry {
	n := ps.len()
	out := make([]probeEntry, n)
	copy(out, ps.raw[ps.rawStart:])
	return out
}

// graphPoints serves the inspector's 1h/24h graphs from the in-memory series
// (raw entries + minute buckets) instead of a per-request SQL aggregate.
// bucketSecs is the bucket size (60 for 1h, 900 for 24h); rangeSecs is the
// window (3600 for 1h, 86400 for 24h); nowUnix anchors the window. Manual rows
// are excluded (diagnostic clicks, not scheduled samples) — matching the SQL
// graph's `manual = 0`. Returns points oldest-first with T = bucket start
// (epoch seconds), the same shape the SQL path returned.
func (ps *probeSeries) graphPoints(bucketSecs, rangeSecs int, nowUnix int64) []GraphPoint {
	// Degenerate bucket guard: bucketSecs <= 0 divides by zero in the
	// bucket math below (and a negative bucket inverts the window), so
	// answer "no data" like an empty series. rangeSecs <= 0 degrades
	// gracefully to an empty window, so it needs no guard.
	if bucketSecs <= 0 {
		return nil
	}
	cutoff := nowUnix - int64(rangeSecs)
	bucketSize := int64(bucketSecs)
	type agg struct {
		total  int
		lost   int
		sumRTT float64
		maxRTT float32
		hasRTT bool
	}
	m := make(map[int64]*agg)
	get := func(b int64) *agg {
		a := m[b]
		if a == nil {
			a = &agg{}
			m[b] = a
		}
		return a
	}
	addEntry := func(ts int64, rtt float32, manual bool) {
		if manual || ts < cutoff {
			return
		}
		a := get(ts / bucketSize * bucketSize)
		a.total++
		if isLost(rtt) {
			a.lost++
		} else {
			a.sumRTT += float64(rtt)
			if !a.hasRTT || rtt > a.maxRTT {
				a.maxRTT = rtt
				a.hasRTT = true
			}
		}
	}
	addBucket := func(mb *minuteBucket) {
		if mb.minute < cutoff {
			return
		}
		a := get(mb.minute / bucketSize * bucketSize)
		a.total += int(mb.total)
		a.lost += int(mb.lost)
		a.sumRTT += mb.sumRTT
		if mb.hasRTT && (!a.hasRTT || mb.maxRTT > a.maxRTT) {
			a.maxRTT = mb.maxRTT
			a.hasRTT = true
		}
	}
	// Minute buckets (older than the raw window, within 24h), then the raw
	// tier (the raw window). A raw entry and a bucket never cover the same
	// probe — a probe is in exactly one tier — so there is no double-count.
	for i := ps.bucketStart; i < len(ps.buckets); i++ {
		addBucket(&ps.buckets[i])
	}
	for i := ps.rawStart; i < len(ps.raw); i++ {
		e := &ps.raw[i]
		addEntry(e.ts, e.rtt, e.manual)
	}
	keys := make([]int64, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	points := make([]GraphPoint, 0, len(keys))
	for _, k := range keys {
		a := m[k]
		p := GraphPoint{T: k, Total: a.total, Lost: a.lost}
		if a.total > 0 {
			p.LossPct = float64(a.lost) / float64(a.total) * 100
		}
		if a.total-a.lost > 0 {
			// roundRTT (stats.go) collapses the float32→float64 widening noise
			// (12.34 → 12.340000152587891) a raw avg/max would emit into /graph
			// JSON — the same 1µs resolution stats.go already applies.
			avg := roundRTT(a.sumRTT / float64(a.total-a.lost))
			p.Avg = &avg
		}
		if a.hasRTT {
			v := roundRTT(float64(a.maxRTT))
			p.Max = &v
		}
		points = append(points, p)
	}
	return points
}

type sensorConfig struct {
	id string
	// sk is the sensor's INTEGER surrogate (sensors.sk): the probes
	// table's FK key since the INTEGER row-layout migration. Carried on
	// the spawn-time config so doProbe and PingNow write probe rows
	// without a per-probe re-read.
	sk     int64
	name   string
	target string
	// probeType is the probe transport: "icmp" (default), "http",
	// "tcp", or "dns". It
	// decides which probe runProbe dispatches to; everything downstream
	// (status derivation, loss/jitter, sparkline, alerts) is type-agnostic.
	probeType string
	// HTTP probe checks (http only) and DNS probe config (dns only).
	// Empty = default behavior (final 2xx; no DNS query config).
	expectedStatuses string
	bodyContains     string
	bodyNotContains  string
	dnsServer        string
	dnsName          string
	dnsType          string
	dnsExpected      string
	tags             []string
	intervalS        int
	timeoutMS        int
	lossWarn         int
	downAfter        int
	// probeBroken is set by doProbe on its per-probe copy of the config when
	// THIS probe could not be attempted because the ICMP engine itself is
	// unusable (see PingResult.Broken). deriveStatus reads it so a dead probe
	// path never reads "up". It is deliberately per-probe, not a process-wide
	// counter: one sensor's per-target send error must not degrade the others.
	probeBroken bool
}

type ProbeWorker struct {
	sensors map[string]*ProbeState
	mu      sync.Mutex
	loops   map[string]context.CancelFunc
	db      *store.Store
	// probe dispatches one probe to the sensor's transport. A field (not a
	// package global) so each worker — and each test that builds one — owns
	// its seam: a test stubs pw.probe on the worker it drives instead of
	// mutating shared package state, which is what lets tests run in
	// parallel. Nil means "use the real transport" (realProbeTarget), so a
	// bare &ProbeWorker{} literal probes for real.
	probe probeFunc

	// probeCfg is the config-bearing transport seam (HTTP checks, DNS
	// config). Nil means "use the real transport"
	// (realProbeTargetConfig). Tests that stub only pw.probe keep the
	// legacy type/target dispatch; runProbeConfig prefers pw.probe so
	// those stubs still drive doProbe/PingNow unchanged.
	probeCfg probeConfigFunc

	// spawnedIDs records every id this worker has ever spawned a loop for,
	// so syncSensors can tell a FIRST spawn (process start, brand-new
	// sensor) from a RESPAWN (loop dropped by the vanished pass after a
	// >5s pause, by maintenance-mode end, or by Restart after a config
	// edit). A respawn's first tick is capped at respawnFirstTickCap
	// instead of the full staggered phase: the operator explicitly
	// resumed/edited the sensor and wants data now, not up to a whole
	// interval later (before the cap, an
	// hourly sensor resumed after a >5s pause, or after ANY maintenance
	// mode ended, waited up to an hour for its first probe, because
	// SetPaused's kick is a no-op once the sync pass has dropped the
	// paused loop). Ids are UUIDs, never reused, so the map only grows
	// with distinct sensors ever monitored (negligible); Remove deletes
	// its entry anyway.
	spawnedIDs map[string]bool

	// lastRespawnCap is the first-tick window (ns) the most recent
	// respawned loop was handed, stored by sensorLoopCap itself.
	// Atomic so tests and diagnostics read it lock-free.
	lastRespawnCap atomic.Int64

	// purgeRunning gates the async hourly retention purge (m-4): a slow
	// purge must not stack a second one, and the flag makes the overlap
	// observable to tests without a lock.
	purgeRunning atomic.Bool

	// probeWriteFailSince is the unix time (s) of the first probe INSERT
	// that could not be stored (0 = healthy). A full or read-only store
	// keeps every row out while healthz's COUNT-based DB check still
	// passes — the fleet freezes at its last status. healthz turns this
	// into a 503 once it has been stuck for two minutes.
	// History: docs/DECISIONS.md → probe-write-fail-visibility
	probeWriteFailSince atomic.Int64

	// probeWriteFailAlerted latches the one-shot write-fail alert: one
	// notification per failure episode, re-armed when rows land again.
	// The threshold shared with healthz (probeWriteFailThresholdSec)
	// keeps a single busy_timeout blip from paging the operator.
	// History: docs/DECISIONS.md → probe-write-fail-alert
	probeWriteFailAlerted atomic.Bool

	// wasPaused records ids the sync passes SAW with state='paused', so
	// their FIRST spawn is also treated as a respawn (first tick capped at
	// respawnFirstTickCap). Without it the cap missed one resume path: a
	// sensor created paused (POST creates rows paused by design) and then
	// resumed has never had a loop, so spawnedIDs is false and the full
	// staggered phase left it dark for up to a whole interval after the
	// operator clicked resume. A resume consumes the marker. Remove deletes
	// the entry.
	wasPaused map[string]bool

	// recentlyRemoved maps a sensor id to the removeSeq value of its last
	// Remove(). A syncSensors pass whose read began BEFORE that
	// Remove (seqAtRead < the entry) holds a stale row for a sensor the
	// DELETE handler has since dropped; the entry makes the reconcile skip
	// it even when no gens entry survives to betray the gap (Remove deletes
	// gens, and a sensor first seen by this very pass never had one). It
	// is a sequence — not a plain set — because a failed DELETE
	// restores the row and the next pass MUST respawn the sensor; only
	// passes that started before the Remove are blocked. Swept on every
	// complete pass once the entry can no longer matter (id unseen, or
	// the pass read after the Remove); capped as a backstop.
	recentlyRemoved map[string]uint64
	removeSeq       uint64

	// gens is a per-sensor generation counter that closes the syncSensors
	// read→apply TOCTOU WITHOUT holding pw.mu across a DB read. Restart and
	// SetPaused bump it (under pw.mu); syncSensors captures a fingerprint of
	// the whole map BEFORE its config read, then under the lock compares each
	// sensor's current generation against the fingerprint: a mismatch means a
	// config change landed in the gap, so that sensor is skipped (the bumping
	// op owns the re-sync — Restart signals syncReq, SetPaused already set
	// isPaused) instead of spawning with a stale config. This replaces the
	// old under-lock freshStates/freshConfig re-reads, which stalled every
	// sensorLoop (pw.mu is touched twice per tick) + healthz up to the 15s
	// busy_timeout. Guarded by mu; a nil map (bare
	// test workers) is safe — bumpGen lazily creates it, range/read over a
	// nil map are no-ops.
	gens map[string]int64

	// syncReq requests an immediate syncSensors pass (buffered 1, so the
	// non-blocking send from Restart never stalls; a second request while a
	// pass is in flight is coalesced into the next select iteration and
	// fires a follow-up pass). Restart pings it so a config edit respawns
	// the loop promptly instead of waiting out the 5s tick. Only the Run goroutine consumes it — syncSensors
	// stays single-goroutine, so no new locking is needed.
	syncReq chan struct{}

	// wg tracks every spawned sensorLoop so Run can't return (and thus the
	// process's db.Close() can't run) while a loop is still mid-probe. Without
	// this, cancelling the context makes Run return the instant it sees
	// ctx.Done() while N sensor loops are still alive — one of them may be
	// inside doProbe, between its INSERT and its status UPDATE. See
	// TestRunAbortsInFlightProbesOnCancel for the regression this guards.
	wg sync.WaitGroup

	// alertWG tracks in-flight alert deliveries (sendAlert/sendRealert,
	// launched fire-and-forget so a slow webhook never blocks the probe
	// tick). They are NOT in wg: a hung endpoint would otherwise stall
	// Run's return up to the 10s client timeout, which main's 10s worker
	// budget would read as a failure. main drains these separately via
	// DrainAlerts after Run returns — without that, an alert fired on the
	// final probe tick dies mid-TLS-negotiation the instant db.Close() runs
	// (sendWebhook's first act is a settings read).
	alertWG sync.WaitGroup

	// stopCtx bounds in-flight webhook POSTs (postJSON). It is cancelled
	// by StopAlerts on shutdown: a POST stuck in a network blip then
	// aborts at the next read instead of stalling DrainAlerts for the
	// client's full 10s timeout. It is deliberately a SEPARATE context
	// from Run's — Run's cancel happens first so no NEW alerts start,
	// while the in-flight ones get their own bounded second chance.
	stopCtx    context.Context
	stopCancel context.CancelFunc

	// runCtx is Run's context, captured at Run entry. The canary
	// keepalive rides it (tracked in wg) so Run's wg.Wait reaps it before
	// shutdownAlerts drains alertWG; nil outside Run (tests), where the
	// keepalive falls back to stopCtx.
	runCtx context.Context

	// retrySleepCtx bounds the IDLE retry sleepers (the 60-90s delayed
	// recovery/error/storm-summary re-offers). shutdownAlerts cancels
	// it BEFORE the pre-drain so the sleepers exit without holding
	// alertWG through the drain — active HTTP/SMTP deliveries ride
	// stopCtx and are untouched.
	// History: docs/DECISIONS.md ->
	// m-batch-20261214-m16-storm-arm-stop.
	retrySleepCtx    context.Context
	retrySleepCancel context.CancelFunc

	// stats cache: the in-memory source of truth for the dashboard's
	// per-sensor stats (v0.1.18). Written by doProbe (one append per probe)
	// and by the startup warm-up; read by GetStats, which the API serves
	// instead of running 4 SQLite queries per sensor per poll.
	statsMu    sync.RWMutex
	statsCache map[string]*probeSeries
	// History clears use two generations under statsMu: statsResetSeq advances
	// for either clear kind, while statsResetAllSeq records only fleet-wide
	// clears. warmStats captures resetSeqAtWarm before reading; per-ID entries
	// invalidate just that sensor, and the all-generation invalidates the fleet.
	// statsResetPerID is non-nil ONLY while warmStats is active, so runtime
	// clears do not accumulate tombstones for the process lifetime.
	// History: docs/DECISIONS.md → warm-reset-generation-split.
	statsResetSeq    uint64
	statsResetAllSeq uint64
	statsResetPerID  map[string]uint64

	// lastPulse records when each sensor last had a manual "Pulse Now",
	// enforcing a per-sensor cooldown so an unthrottled stream of pulses
	// can't starve the probe queue. Guarded by mu; cleaned up in Remove.
	lastPulse map[string]time.Time

	// pulseActive marks an in-flight PingNow with a token. removeSensorState
	// deletes it, so a Remove during the sensor read prevents lastPulse from
	// being recreated. Guarded by mu; entries are removed on return or Remove.
	pulseActive map[string]uint64
	pulseSeq    uint64

	// pulseSem is a fleet-wide in-flight cap for manual pulses: a bounded
	// semaphore (capacity pulseMaxInFlight) that PingNow acquires (non-
	// blocking) before probing. The per-sensor cooldown only bounds one
	// sensor, so this stops a many-sensor fan-out from tying up a large pool
	// of request handlers (each held for up to the sensor's timeout) at once.
	pulseSem chan struct{}

	// alertOrderGates serializes each sensor's alert deliveries in LAUNCH ORDER
	// an "error" alert whose webhook attempt fails
	// and retries must not be delivered AFTER the sensor's later
	// "recovered" alert — a chat whose last word is "error" on a recovered
	// sensor is worse than a late alert. One consumer goroutine per sensor
	// drains a small FIFO; jobs run strictly in queue order. Guarded by
	// alertMu. The channel is NEVER closed: an in-flight sendWebhook may
	// still hold it and send, and a send on a closed channel panics.
	// Instead the consumer exits after its alertGateIdle window with an empty queue:
	// a "range ch" consumer would live forever, leaking one goroutine per
	// deleted sensor. Idle exit recycles both a deleted sensor's consumer
	// (Remove drops the entry; the next idle fire finds an empty queue and
	// goes away) and a quiet live sensor's consumer (the next alert
	// re-creates the gate).
	alertMu         sync.Mutex
	alertOrderGates map[string]chan func()

	// alertGateIdle is how long an idle per-sensor alert consumer waits for
	// its next job before exiting and dropping its map entry. A field (not a
	// package var) so each worker — and each test that builds one — owns its
	// window: a test shrinks pw.alertGateIdle on the worker it drives
	// instead of swapping shared package state. 10 minutes is far beyond any
	// real alert cadence gap for a sensor that is alerting, so a live
	// alerting sensor's consumer is effectively permanent — the idle exit
	// only reclaims consumers whose sensor is quiet (deleted, or healthy).
	alertGateIdle time.Duration

	// alertMem is the in-memory copy of the alert_state rows the re-alert
	// hot path reads (maybeRealert): setAlertState writes through, and
	// Remove / ResetStatsFor / ResetStatsAll invalidate — the DB row stays
	// the durable copy, re-read on any miss (fresh process, evicted id).
	// Its own mutex: never nested with the others.
	alertMemMu sync.Mutex
	alertMem   map[string]alertMemEntry

	// alertCfg is the typed settings snapshot the alert hot path reads
	// lock-free (see alertSettings in alerts.go): the gate (maintenance,
	// routing, re-alert interval) and the resolved delivery destinations.
	// It is stored with a safe default at construction and swapped
	// atomically by reloadAlertSettings — at worker start and after every
	// PUT /api/settings commit. Per-read GetSetting calls would let a DB
	// hiccup between reloads read maintenance as off / scope as all; the
	// snapshot keeps the hot path at zero settings queries.
	alertCfg atomic.Pointer[alertSettings]
	// alertCfgReloadMu serializes the load+store in reloadAlertSettings.
	// Two concurrent PUT /api/settings commits can otherwise load S1, load
	// S2, and store S1 last — permanently installing the STALE snapshot
	// (e.g. reverting a just-enabled maintenance mode or a just-removed
	// webhook) until the next settings PUT. The reader (alertSettings)
	// stays lock-free via the atomic pointer; only the writer is serialized.
	alertCfgReloadMu sync.Mutex

	// reloadObs / pausedObs are test-observation hooks (nil in
	// production, zero cost): they record the ORDER of the alert-snapshot
	// swap versus the in-memory pause flips around a maintenance
	// transition. The order is a behavioral contract — a stale
	// maintenance:true snapshot between resume and reload drops recovery
	// alerts, and a stale maintenance:false between commit and pause
	// fires alerts during maintenance (the maintenance-transition-ordering
	// pins assert the relative order through these hooks).
	reloadObs func()
	pausedObs func(id string, paused bool)

	// Storm budget: a global cap on individual
	// non-recovery alerts per window. When the budget is exhausted (an
	// upstream router dies and 23 sensors error within seconds), the
	// excess alerts are NOT delivered individually — they are queued and
	// emitted as ONE coalesced "storm summary" alert when the window
	// elapses, instead of N parallel bursts that trip provider 429s and
	// the retry schedule into a storm of their own. Recoveries (full and
	// partial) ride a SYMMETRIC, independent budget (their own bucket):
	// a mass recovery after an outage must coalesce the same way
	// an outage storm does — N×providers concurrent deliveries for
	// 500-1,000 sensors would slam provider 429 limits and drop most of
	// the recoveries. Re-alerts (sustained error -> error) ride their OWN
	// bucket too: a sustained outage
	// re-alerts every sensor on its own cadence, and the uncoalesced
	// fan-out outlives the provider concurrency caps and backdates into a
	// retry herd. Guarded by stormMu.
	//
	// storms is indexed by stormDir — one bucket per direction (window
	// budget + queue + id index + armed flag) — so the admit/arm/flush
	// paths index instead of switching on dir. Each bucket's id index
	// lets appendStormEntry replace a re-queued sensor in O(1) instead of
	// a full-queue scan under stormMu. Budgets and windows stay
	// package-level vars read LIVE through stormLimitAddrs, so tests may
	// shrink them before worker creation AND mid-flight.
	// History: docs/DECISIONS.md → storm-indexed-queue-batched-recheck,
	// storm-bucket-refactor
	storms  [stormDirCount]stormBucket
	stormMu sync.Mutex

	// Gateway canary (v1.5.2): path-down state machine + test seams.
	// canaryPing/canaryGw nil = real (shared ICMP engine / platform
	// default-route derivation). The timing overrides are zero in
	// production (the accessors fall back to the package defaults) and
	// small in tests.
	canary                      canaryState
	canaryPing                  canaryPingFunc
	canaryGw                    canaryGatewayFunc
	canaryRetryGapOverride      time.Duration
	canaryKeepEveryOverride     time.Duration
	canaryRoundDeadlineOverride time.Duration

	// silentSuppressed records the error transitions the DND (silent)
	// gate swallowed while delivery was muted (MAJOR-1): probes keep
	// running through a silent window, so a swallowed up→error has no
	// transition to fall back on after the window ends, and realert_min=0
	// has no cadence either — the window-exit edge replays them. Guarded
	// by alertMemMu. In-memory by design: a restart inside a silent
	// window loses the marks (narrow: windows are nightly, and the
	// alert_state rows stay correct regardless).
	silentSuppressed map[string]bool

	// silentRecovered records recoveries that happened inside a silent
	// window for outages that had ALREADY alerted before the window
	// opened (MAJ-5): the operator's last card says "error" for a host
	// that is now healthy, and the window-exit edge owes them one
	// "recovered" card. A recovery whose outage transition was swallowed
	// is NOT recorded — markSilentRecovered no-ops when silentSuppressed
	// is set (nobody was told about that outage). Guarded by alertMemMu,
	// same family as silentSuppressed.
	// History: docs/DECISIONS.md → silent-recovered-replay
	silentRecovered map[string]bool

	// canaryUntoldMarks records sensors whose error transition was swallowed
	// by an engaged path-down (canary blind window): the outage card was
	// never delivered, so the error→up recovery that follows must not fire a
	// lone "recovered" card. canaryExit clears the marks for sensors the
	// digest lists as still-down (users WERE told about those, so their
	// recovery owes a real card). Guarded by alertMemMu, same family as
	// silentSuppressed. History: docs/DECISIONS.md → canary-untold-recovery
	canaryUntoldMarks map[string]bool
}

// retentionSeconds is how long of a probe history the in-memory series keeps.
// It must be >= the longest window the dashboard reads (24h uptime), so the
// cache never goes stale relative to a DB read. Mirrors purgeOld's 24h.
const retentionSeconds int64 = 24 * 3600

func NewProbeWorker(db *store.Store) *ProbeWorker {
	ctx, cancel := context.WithCancel(context.Background())
	retryCtx, retryCancel := context.WithCancel(context.Background())
	pw := &ProbeWorker{
		sensors:         make(map[string]*ProbeState),
		loops:           make(map[string]context.CancelFunc),
		spawnedIDs:      make(map[string]bool),
		wasPaused:       make(map[string]bool),
		gens:            make(map[string]int64),
		db:              db,
		syncReq:         make(chan struct{}, 1),
		statsCache:      make(map[string]*probeSeries),
		lastPulse:       make(map[string]time.Time),
		pulseActive:     make(map[string]uint64),
		pulseSem:        make(chan struct{}, pulseMaxInFlight),
		alertOrderGates: make(map[string]chan func()),
		alertGateIdle:   10 * time.Minute,
		alertMem:        make(map[string]alertMemEntry),
		// Every direction's id index starts live; the buckets are
		// zero-value elsewhere (no window open, empty queue, not armed).
		storms: [stormDirCount]stormBucket{
			{queueIdx: map[string]int{}},
			{queueIdx: map[string]int{}},
			{queueIdx: map[string]int{}},
		},
		stopCtx:    ctx,
		stopCancel: cancel,

		retrySleepCtx:    retryCtx,
		retrySleepCancel: retryCancel,
	}
	// Store a safe default BEFORE the first DB load so the alert hot path
	// never derefs a nil snapshot, then replace it with the real DB state.
	// If the DB is unreadable at this instant, the default stands (alerts
	// enabled, scope all, 30-min re-alert, no providers) and the next
	// PUT /api/settings commit reloads the real state.
	pw.alertCfg.Store(defaultAlertSettings())
	pw.reloadAlertSettings()
	return pw
}

// sweepInterruptedDeletes finishes sensor deletions interrupted by a
// process death: a crash, a kill, or a shutdown drain that expired
// mid-cascade leaves the row state='deleting' — no probe loop, hidden
// from the dashboard, its name still UNIQUE-held, and nothing else
// touches the row. runServer calls it BEFORE the probe worker and the
// HTTP listener start: pw.Run and the server run concurrently, and the
// unbatched FK-cascade DELETE would race a live DELETE /api/sensors/{id}
// (write-lock contention with the handler's batched delete + its
// compensating restore). A delete cancelled mid-cascade at RUN time is
// a different case — the handler runs on a client-detached context and
// its own restore compensates.
// History: docs/DECISIONS.md ->
// m-batch-20261214-m11-sweep-before-listener.
func (pw *ProbeWorker) sweepInterruptedDeletes(ctx context.Context) {
	if res, err := pw.db.ExecContext(ctx, "DELETE FROM sensors WHERE state = 'deleting'"); err != nil {
		log.Printf("ProbeWorker: interrupted-delete cleanup: %v", err)
	} else if n, _ := res.RowsAffected(); n > 0 {
		log.Printf("ProbeWorker: completed %d interrupted sensor deletion(s)", n)
	}
}

// Run reconciles the probe set from the DB every 5s, plus hourly retention.
// It does NOT return until every spawned sensorLoop has also exited — a
// cancelled ctx makes this loop exit, but the per-sensor loops it spawned
// must be waited on first (wg.Wait), so the caller can treat Run's return as
// "no probe is in flight" and safely close the database.
func (pw *ProbeWorker) Run(ctx context.Context) {
	// Capture Run's ctx BEFORE anything can spawn the canary keepalive
	// (canaryBootReconcile below, sensor loops after): the keepalive
	// rides it so wg.Wait reaps it before shutdownAlerts drains.
	pw.runCtx = ctx
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	retention := time.NewTicker(1 * time.Hour)
	defer retention.Stop()

	// Warm the shared ICMP socket now so a socket-level failure is visible
	// in healthz immediately instead of after the first probe tick.
	if _, err := getSharedConn(ctx); err != nil {
		log.Printf("ProbeWorker: ICMP socket init: %v", err)
	}
	// Enforce the 24h retention ONCE at startup: the retention
	// ticker's first fire is 1h after start, so a process that restarts more
	// often than hourly — crash loops, frequent updates — would never purge and
	// the probes/events tables would grow without bound. Running it here (not
	// just on the hourly tick) guarantees a sweep on every boot. It goes BEFORE
	// warmStats so the warm query reads an already-trimmed window instead of a
	// stale backlog; for probes the trim is 24h PLUS each sensor's newest
	// seriesTailProbes tail (purgeOld exemption), so the warm phases load
	// exactly what the live series would have held. It is idempotent and
	// bounded (per-sensor batches), so
	// the one-time startup cost is a few milliseconds on a healthy DB.
	pw.purgeOld(ctx)
	// Populate the stats cache from the DB so the first dashboard poll after a
	// restart serves populated cards (RTT, sparkline, 24h uptime) instead of
	// blanking them for up to an interval while probes re-accumulate. It MUST
	// run before syncSensors spawns the loops: warmStats replaces each
	// sensor's cached series wholesale, so running it after probing started
	// wiped any probe recorded during the warm window.
	pw.warmStats(ctx)
	// Boot reconciliation (spec §6): a canary_silent flag left by a
	// shutdown mid-outage must never orphan the mute — resolve it against
	// the live gateway BEFORE the first sensor errors can spawn loops.
	// History: docs/DECISIONS.md → canary-entry-epoch-guard.
	pw.canaryBootReconcile(ctx)
	// Learn which gateway answered before the first sensor error can
	// classify: a gateway that has never answered this process must not
	// engage path-down on its first failed check. Warm in the background so
	// the ping cannot delay the first sensor sync (Run's shutdown
	// budget is 10s).
	// History: docs/DECISIONS.md → canary-ever-reached-gate
	// Track the warm in Run's wg: canaryWarm queries pw.db (canaryTarget /
	// canaryPingOnce), so an untracked goroutine could outlive Run's
	// wg.Wait() and hit a closed DB when the caller shuts down right after
	// startup. Run's shutdown budget (10s) absorbs the one-shot ping.
	// History: docs/DECISIONS.md → canary-warm-run-wg-tracked
	pw.wg.Add(1)
	go func() {
		defer pw.wg.Done()
		pw.canaryWarm(ctx)
	}()
	pw.syncSensors(ctx) // immediate first pass
	for {
		select {
		case <-ctx.Done():
			// Wait for every in-flight probe to finish before returning, so
			// the caller can close the DB without aborting a write. Each
			// loop's context derives from ctx (cancelled above), so each one
			// exits at its next select; wg.Wait bounds that to the slowest
			// in-flight ping + one DB round-trip.
			pw.wg.Wait()
			return
		case <-ticker.C:
			pw.syncSensors(ctx)
		case <-pw.syncReq:
			// A Restart requested an immediate re-sync (config edit):
			// run the pass now instead of waiting for the 5s tick. If a
			// pass was already in flight when the request arrived, the
			// buffered request fires this case again right after it —
			// the follow-up pass reads the post-commit row, so a stale
			// in-flight pass can never leave the install on old config.
			pw.syncSensors(ctx)
		case <-retention.C:
			// m-4: async — at 500-1,000 sensors purgeOld runs 2N read
			// queries plus up to N batched delete transactions; doing
			// that on Run()'s single loop goroutine delays config-edit
			// Restart and bulk-resume syncReq signals. Non-overlapping
			// via pw.purgeRunning; tracked by pw.wg so the ctx.Done
			// wait covers it.
			pw.purgeOldAsync(ctx)
		}
	}
}

// syncSensorsGapHook is a test seam, called in the read→apply gap (after
// the sensor rows are read, before the under-lock reconcile, with no lock
// held). Production: nil. It exists to pin the gap deterministically — a
// Remove() landing between read and reconcile (a gap-deleted sensor
// must not be respawned as a zombie loop).
var syncSensorsGapHook func(pw *ProbeWorker)

func (pw *ProbeWorker) syncSensors(ctx context.Context) {
	// Capture the per-sensor generation fingerprint BEFORE any DB read.
	// Restart/SetPaused bump pw.gens under pw.mu; a fingerprint taken now lets
	// the under-lock reconcile below detect a config change that landed in the
	// read→apply gap (a stale-read TOCTOU). This pw.mu section does NO DB I/O
	// — copying a small map is O(seen sensors), negligible — so it can never
	// stall the fleet the way an under-lock SQLite read could.
	pw.mu.Lock()
	genAtRead := make(map[string]int64, len(pw.gens))
	for id, g := range pw.gens {
		genAtRead[id] = g
	}
	seqAtRead := pw.removeSeq // Removes after this point are in the gap
	pw.mu.Unlock()

	// paused rows ARE read (and their state selected): the reconcile loop
	// drops their loop + state explicitly (what the vanished pass did
	// implicitly when they were filtered out) and records wasPaused, so the
	// first spawn after a resume is capped like any other respawn.
	rows, err := pw.db.QueryContext(ctx, `SELECT id, sk, name, target, type, interval_s, timeout_ms, loss_warn, down_after, expected_statuses, body_contains, body_not_contains, dns_server, dns_name, dns_type, dns_expected, state
		FROM sensors WHERE state IN ('active', 'paused')`)
	if err != nil {
		log.Printf("ProbeWorker: failed to query sensors: %v", err)
		return
	}
	defer rows.Close() // top-level: closed on every return path, not just the happy one
	type activeCfg struct {
		sensorConfig
		state string
	}
	var configs []activeCfg
	// partial is true when the read could not be completed (a row failed to
	// scan, or the cursor errored mid-iteration). The sensor set is then
	// incomplete, so the "stop loops for vanished sensors" pass below must be
	// skipped: otherwise a healthy sensor whose row merely failed to read this
	// time would have its loop cancelled and its ProbeState deleted.
	partial := false
	for rows.Next() {
		var c activeCfg
		if err := rows.Scan(&c.id, &c.sk, &c.name, &c.target, &c.probeType, &c.intervalS, &c.timeoutMS, &c.lossWarn, &c.downAfter, &c.expectedStatuses, &c.bodyContains, &c.bodyNotContains, &c.dnsServer, &c.dnsName, &c.dnsType, &c.dnsExpected, &c.state); err != nil {
			log.Printf("ProbeWorker: skipping unreadable sensor row: %v", err)
			partial = true
			continue
		}
		configs = append(configs, c)
	}
	if err := rows.Err(); err != nil {
		log.Printf("ProbeWorker: sensor query ended early: %v", err)
		partial = true
	}
	// Close the cursor NOW: an exhausted-but-open Rows
	// still holds its pooled connection until the top-level defer runs at
	// FUNCTION return. Closing on the happy path releases the connection
	// before the lock window (the defer above remains the error-path safety
	// net; Close is idempotent).
	rows.Close()

	// ONE batched tag query after the loop — never a per-sensor query inside
	// rows.Next(): the outer iteration holds a pooled connection, and nested
	// per-row queries starve the pool (deadlock risk under concurrency).
	ids := make([]string, len(configs))
	for i := range configs {
		ids[i] = configs[i].id
	}
	tagMap, err := pw.db.SensorTagsFor(ctx, ids)
	if err != nil {
		// A spawn FREEZES its config (tags included) into the loop for the
		// loop's life — alertGates routes off that copy, and a later pass
		// re-reads tags but never re-applies them to a loop that already
		// exists. Spawning after a failed tag read would strip alerts
		// silently — permanently under alert_scope="tags" — until a restart
		// or an edit, so skip the reconcile entirely: existing loops keep
		// their correct spawn-time tags and the 5s ticker retries.
		// History: docs/DECISIONS.md → tag-read-failure-skip-reconcile
		log.Printf("probe: sensor tag batch query failed for %d sensors; skipping reconcile this pass: %v", len(ids), err)
		return
	}
	for i := range configs {
		configs[i].tags = tagMap[configs[i].id]
	}

	// Reconcile under the lock with NO DB reads: the generation
	// fingerprint above means no under-lock state re-reads. pw.mu is the
	// hot lock every sensorLoop touches twice per tick
	// (plus healthz ActiveCount / LastHTTPStatus), so holding it across a
	// SQLite read would stall the whole fleet up to the 15s busy_timeout. A sensor
	// whose generation changed since genAtRead is skipped — a Restart/SetPaused
	// landed in the gap and owns the re-sync (Restart signals syncReq, which
	// fires a fresh pass with the new config; SetPaused already set isPaused in
	// place). Every other sensor's config + state are current at read time, so
	// the pre-read values are applied as-is — no re-read needed.
	if syncSensorsGapHook != nil {
		syncSensorsGapHook(pw)
	}
	pw.mu.Lock()
	defer pw.mu.Unlock()

	seen := make(map[string]bool, len(configs))
	type pendingSpawn struct {
		ctx     context.Context
		cfg     sensorConfig
		resumed bool
	}
	var spawns []pendingSpawn
	nResumed := 0
	for _, c := range configs {
		seen[c.id] = true
		// a Remove() that landed after this pass began owns the
		// sensor — skip it whatever the gens say (see recentlyRemoved).
		if rs, ok := pw.recentlyRemoved[c.id]; ok && rs > seqAtRead {
			continue
		}
		if g, ok := pw.gens[c.id]; ok {
			if g != genAtRead[c.id] {
				// Stale read: a config change landed in the read→apply gap. Skip —
				// the bumping op owns the re-sync. Any running loop keeps its
				// current in-memory state; the fresh pass re-reads and respawns if
				// needed (a row deleted in the gap is simply absent from the next
				// pass's configs, so the vanished-sensor pass owns it there).
				continue
			}
		} else if _, hadGen := genAtRead[c.id]; hadGen {
			// the gen existed at read time but is gone now — Remove() ran in
			// the read→apply gap (a DELETE marked 'deleting' and dropped the
			// state). Spawning here would resurrect a zombie loop for the
			// deleting sensor: fresh probes/events, alerts, statsCache
			// repopulation, and FK errors once the row goes away. The row is
			// 'deleting' (excluded from every filter) and disappears with the
			// cascade, so the next pass simply won't read it.
			continue
		}
		if c.state == "paused" {
			// Explicit drop (formerly the vanished pass's job for filtered
			// rows): stop the loop and forget the state; wasPaused marks the
			// id so the resume's first spawn is capped, not staggered.
			if cancel, ok := pw.loops[c.id]; ok {
				cancel()
				delete(pw.loops, c.id)
			}
			delete(pw.sensors, c.id)
			if pw.wasPaused == nil { // bare test workers
				pw.wasPaused = make(map[string]bool)
			}
			pw.wasPaused[c.id] = true
			// register the generation for a PAUSED sensor too. A
			// sensor created paused (POST creates every sensor paused)
			// and resumed had no gens entry, so a DELETE landing in the
			// next pass's read→apply gap looked like "never seen" and
			// bypassed the hadGen guard.
			if _, hasGen := pw.gens[c.id]; !hasGen {
				pw.bumpGen(c.id)
			}
			continue
		}
		ps, ok := pw.sensors[c.id]
		if !ok {
			// active row (paused rows continued above), so a newly-seen
			// sensor is not paused; isPaused defaults to false.
			ps = &ProbeState{id: c.id, kick: make(chan struct{}, 1)}
			pw.sensors[c.id] = ps
			// register the generation the moment the state is born —
			// not only on the first Restart/SetPaused bump. Invariant: every
			// id in pw.sensors has a pw.gens entry, and removeSensorState is
			// the only remover of BOTH, so "gen present in genAtRead, absent
			// under the lock" IS the read→apply-gap deletion signal for EVERY
			// sensor. Pre-fix, a sensor loaded active at boot and never
			// edited/paused had no gen at all, so a DELETE landing in the gap
			// bypassed the guard above and resurrected a zombie loop (probes,
			// alerts, statsCache repopulation, FK errors). The map is
			// self-bounding (Remove deletes the entry) — no tombstones.
			// History: docs/DECISIONS.md → m1-sync-gens-at-birth
			if _, hasGen := pw.gens[c.id]; !hasGen {
				pw.bumpGen(c.id)
			}
		}
		if _, ok := pw.loops[c.id]; !ok {
			// First spawn vs RESPAWN (see the spawnedIDs and wasPaused
			// fields): resume after a >5s pause, resume of a
			// created-paused sensor, maintenance-mode end, config-edit
			// Restart — all cap the first tick at respawnFirstTickCap so
			// the sensor is not dark for up to a whole interval.
			if pw.spawnedIDs == nil { // bare test workers
				pw.spawnedIDs = make(map[string]bool)
			}
			resumed := pw.spawnedIDs[c.id] || pw.wasPaused[c.id]
			delete(pw.wasPaused, c.id) // the resume marker is consumed by the spawn
			pw.spawnedIDs[c.id] = true
			lctx, lcancel := context.WithCancel(ctx)
			pw.loops[c.id] = lcancel
			spawns = append(spawns, pendingSpawn{lctx, c.sensorConfig, resumed})
			if resumed {
				nResumed++
			}
		}
	}
	// launch AFTER the loop so the respawn window can scale with the
	// size of this pass's RESPAWN batch (a whole fleet leaving maintenance
	// mode is one batch). Still under pw.mu (deferred unlock), exactly like
	// the in-loop spawn it replaces.
	respawnCap := respawnCapFor(nResumed)
	for _, sp := range spawns {
		pw.wg.Add(1)
		go func() {
			defer pw.wg.Done()
			pw.sensorLoopCap(sp.ctx, sp.cfg, sp.resumed, respawnCap)
		}()
	}

	// Stop loops for sensors that vanished or were deleted (only when we saw
	// the complete set - see partial above). Full cleanup through the same
	// helper Remove uses: a partial drop (loops+sensors only) would leak
	// statsCache (~63-100 KB), spawnedIDs, wasPaused, gens, lastPulse,
	// alertOrderGates, and alertMem for the process lifetime whenever a
	// deletion's final row-DELETE lands between two sync passes.
	if partial {
		return
	}
	for id := range pw.loops {
		if !seen[id] {
			pw.removeSensorState(id)
		}
	}
	// the vanished pass above only iterates pw.loops, but a paused
	// sensor has no loop — its wasPaused marker (set by this very pass)
	// leaked forever when the row vanished (deleted while paused, or in
	// the gap), and defeated recordProbe's ghost-series guard for the id.
	// Same for a gens entry SetPaused created for an id that never
	// reached the sync pass. Sweep both on a COMPLETE read. The gen
	// guard: an id whose gen was CREATED or BUMPED in the read→apply
	// gap belongs to the op that touched it — wiping it here would
	// delete a brand-new sensor's resume marker (its next spawn would
	// then read resumed==false and sit dark for a full interval).
	for id := range pw.wasPaused {
		if !seen[id] && pw.gens[id] == genAtRead[id] {
			pw.removeSensorState(id)
		}
	}
	for id, g := range pw.gens {
		if !seen[id] && g == genAtRead[id] {
			pw.removeSensorState(id)
		}
	}
	// Tombstones only matter to passes that started before the Remove.
	for id, rs := range pw.recentlyRemoved {
		if !seen[id] || rs <= seqAtRead {
			delete(pw.recentlyRemoved, id)
		}
	}
}

// bumpGen increments the sensor's generation counter so an in-flight
// syncSensors pass detects a config change that landed in its read→apply gap.
// Called under pw.mu by Restart and SetPaused. It lazily creates
// the map so bare test workers (&ProbeWorker{} with a nil gens) don't panic;
// syncSensors' fingerprint copy and Remove's delete are safe on a nil map too.
func (pw *ProbeWorker) bumpGen(id string) {
	if pw.gens == nil {
		pw.gens = make(map[string]int64)
	}
	pw.gens[id]++
}

// SetPaused flips the in-memory pause flag immediately (API PATCH fast path).
// A resume (paused=false) also KICKS the sensor's loop: the loop's timer was holding a full interval while the sensor was
// paused, so without the kick the first probe after a resume would be up to
// a whole interval late (60s on a 60s sensor). The kick makes the loop
// re-evaluate and probe on its next wake.
//
// Scope: the kick only reaches a LIVE loop. The sync pass drops paused
// sensors within ~5s (the vanished pass deletes loop + state), so a resume
// after a longer pause finds no entry here and the kick is a no-op — the
// sensor is then RESPAWNED by the next syncSensors pass, and the respawn
// path caps the first tick at respawnFirstTickCap (1s) so the resume delay
// is bounded the same way. This covers the sensor created paused and
// resumed for the first time: syncSensors reads paused rows and marks
// wasPaused, so its first spawn counts as a respawn.
func (pw *ProbeWorker) SetPaused(id string, paused bool) {
	if pw.pausedObs != nil {
		pw.pausedObs(id, paused)
	}
	pw.mu.Lock()
	ps, ok := pw.sensors[id]
	if ok {
		ps.isPaused = paused
		if paused {
			// Drop the result of a probe already in flight: the post-probe
			// checks key on ps.gen, so a pause invalidates the stale
			// result instead of letting it write status and alert for a
			// paused sensor. (pw.gens above only invalidates syncSensors.)
			// History: docs/DECISIONS.md → pause-drops-inflight-probe
			ps.gen++
		}
	}
	// bump UNCONDITIONALLY. A resume of a sensor with no live state
	// (created paused, never active — the common POST + resume flow) used
	// to skip the bump, leaving an in-flight pass that read the freshly
	// active row with no fingerprint to compare against.
	pw.bumpGen(id) // invalidate an in-flight syncSensors pass's stale read
	if !ok && !paused {
		// Resume with no live state: mark the resume so the spawn's
		// `resumed` check (spawnedIDs || wasPaused) sees it — without
		// the mark the first tick waits out the FULL staggered phase
		// (up to an hour) instead of the respawn cap. Set under the
		// same lock the spawn path reads it under.
		if pw.wasPaused == nil { // bare test workers
			pw.wasPaused = make(map[string]bool)
		}
		pw.wasPaused[id] = true
	}
	pw.mu.Unlock()
	if !ok && !paused {
		// Resume with no live state: the sync pass dropped the loop while
		// the sensor was paused (the drop lands on the next pass after a
		// >5s pause). Without a signal the respawn would wait out the next
		// 5s tick; request an immediate pass, the way Restart does after a
		// config edit. Non-blocking: a request already queued is enough.
		select {
		case pw.syncReq <- struct{}{}:
		default:
		}
	}
	if !paused && ok && ps.kick != nil {
		// Non-blocking: the buffer absorbs one pending kick; a second
		// resume while the first is still queued is a no-op (the loop is
		// already woken). The send is outside the lock: the kick channel
		// is only deleted, never closed, so a send racing a state drop is
		// harmless.
		select {
		case ps.kick <- struct{}{}:
		default:
		}
	}
}

// SetPausedMany pauses/resumes a batch of sensors. On RESUME, sensors with
// a LIVE loop are dropped (cancel+delete) so syncSensors respawns them
// through the respawn-cap path (respawnFirstTickCap scales with the batch)
// instead of kicking N loops awake in the same millisecond — the
// phase-lock a per-sensor kick would cause (every loop re-anchors its
// timer to the same instant and stays locked for the fleet's lifetime).
// Pause needs no staggering (loops go idle), so the pause path is the
// per-sensor flag write. History: docs/DECISIONS.md ->
// m-batch-20261214-m7-resume-phase-lock.
func (pw *ProbeWorker) SetPausedMany(ids []string, paused bool) {
	if len(ids) == 0 {
		return
	}
	dropped := false
	pw.mu.Lock()
	if !paused {
		for _, id := range ids {
			if cancel, ok := pw.loops[id]; ok {
				cancel()
				delete(pw.loops, id)
				// Mirror Restart / the sync-paused drop: delete the state
				// alongside the loop. A lingering ProbeState keeps its
				// buffered kick, which SetPaused (below) would fill and the
				// respawned loop would consume on its first select — probing
				// immediately and re-creating the phase-lock the loop-drop
				// exists to prevent. A deleted state forces syncSensors to
				// build a fresh ProbeState (empty kick), so the respawn-cap
				// stagger holds. Scoped to the dropped-loop branch: a sensor
				// with no live loop already had its state deleted by the
				// sync-paused pass, so there is no lingering kick to poison.
				delete(pw.sensors, id)
				dropped = true
			}
		}
	}
	pw.mu.Unlock()
	for _, id := range ids {
		pw.SetPaused(id, paused) // flag write + gen bump; kicks are no-ops on dropped loops
	}
	if dropped {
		// The respawn is the NEXT sync pass — ask for it now.
		select {
		case pw.syncReq <- struct{}{}:
		default:
		}
	}
}

// Restart respawns a sensor's probe loop so config changes take effect
// without a process restart: cancel + delete + an IMMEDIATE syncSensors
// signal — the respawn is the NEXT sync pass, which re-reads the row
// under pw.mu. The DB is the source of truth; deriveStatus re-derives
// state from probe history on the next probe.
//
// Invariants: the respawn must
// stay a child of Run's ctx (a Background-parented loop makes Run's
// wg.Wait() hang forever at shutdown), and the cancel/delete/signal
// discipline is what makes duplicate loops impossible — do not
// "simplify" it into a re-spawn inside this function.
func (pw *ProbeWorker) Restart(id string) {
	pw.mu.Lock()
	if cancel, ok := pw.loops[id]; ok {
		cancel()
		delete(pw.loops, id)
	}
	delete(pw.sensors, id)
	pw.bumpGen(id) // invalidate an in-flight syncSensors pass's stale read
	pw.mu.Unlock()
	// Request an IMMEDIATE sync pass: Run's select runs it on the next
	// iteration and respawns with the post-commit config, so a config
	// edit no longer waits out the 5s tick. Non-blocking: a request
	// already queued is enough — the follow-up pass will see this change.
	select {
	case pw.syncReq <- struct{}{}:
	default:
	}
}

// removeSensorState is the FULL in-memory cleanup for a sensor that no
// longer exists in the DB: it stops the loop and releases every map entry
// that would otherwise pin per-sensor state for the process lifetime —
// including the ~63-100 KB stats series, the alert gate channel, and the
// alert-memory row. Callers must hold pw.mu. Lock order: pw.mu (held) →
// pw.statsMu → pw.alertMu → pw.alertMemMu, the same order Remove uses.
//
// Both Remove (the DELETE handler) and syncSensors's vanished pass MUST go
// through this: a vanished pass that drops only loops+sensors leaks
// spawnedIDs, wasPaused, gens, lastPulse, statsCache,
// alertOrderGates, and alertMem for every sensor whose deletion races a
// sync pass (the DELETE-races-syncSensors window).
func (pw *ProbeWorker) removeSensorState(id string) {
	if cancel, ok := pw.loops[id]; ok {
		cancel()
		delete(pw.loops, id)
	}
	delete(pw.sensors, id)
	delete(pw.spawnedIDs, id) // nil-map delete is a safe no-op
	delete(pw.wasPaused, id)  // nil-map delete is a safe no-op
	delete(pw.gens, id)       // nil-map delete is a safe no-op
	delete(pw.lastPulse, id)
	delete(pw.pulseActive, id)
	// Drop the cached stats series too, or a deleted sensor's 24h history
	// stays pinned in memory for the process lifetime.
	pw.statsMu.Lock()
	delete(pw.statsCache, id)
	delete(pw.statsResetPerID, id)
	pw.statsMu.Unlock()
	// Same for the per-sensor alert gate: drop the
	// map entry so the channel isn't pinned by the map. The consumer is
	// NOT signalled — it reaps itself on its next idle fire (the queue is
	// empty, so it exits within its alertGateIdle window); closing the channel here
	// would panic an in-flight sendWebhook sending on it. See the alertOrderGates field comment.
	pw.alertMu.Lock()
	delete(pw.alertOrderGates, id)
	pw.alertMu.Unlock()
	pw.alertMemMu.Lock()
	delete(pw.alertMem, id)
	delete(pw.silentSuppressed, id)
	delete(pw.silentRecovered, id)
	delete(pw.canaryUntoldMarks, id)
	pw.alertMemMu.Unlock()
}

// Remove drops a deleted sensor's loop and state.
func (pw *ProbeWorker) Remove(id string) {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	pw.removeSensorState(id)
	// tombstone for syncSensors passes whose read predates this Remove
	// (see recentlyRemoved). Only Remove records one — the vanished pass's
	// own removals are for rows it did not see.
	if pw.recentlyRemoved == nil {
		pw.recentlyRemoved = make(map[string]uint64)
	}
	if len(pw.recentlyRemoved) >= recentlyRemovedMax {
		pw.recentlyRemoved = make(map[string]uint64) // backstop: protection lapses only for in-flight passes
	}
	pw.removeSeq++
	pw.recentlyRemoved[id] = pw.removeSeq
}

// recentlyRemovedMax bounds pw.recentlyRemoved between complete sync passes
// (which sweep it). A var for tests.
var recentlyRemovedMax = 4096

// ActiveCount is the number of sensor loops currently tracked (healthz).
func (pw *ProbeWorker) ActiveCount() int {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	return len(pw.loops)
}

func (pw *ProbeWorker) sensorLoop(ctx context.Context, c sensorConfig, resumed bool) {
	pw.sensorLoopCap(ctx, c, resumed, respawnFirstTickCap)
}

// sensorLoopCap is sensorLoop with an explicit respawn first-tick window
// (syncSensors passes respawnCapFor(batch size); see).
func (pw *ProbeWorker) sensorLoopCap(ctx context.Context, c sensorConfig, resumed bool, respawnCap time.Duration) {
	interval := time.Duration(c.intervalS) * time.Second
	if interval <= 0 {
		interval = time.Minute // a zeroed row must not divide by zero or spin
	}

	// Stagger the first tick by a deterministic per-sensor phase so
	// sensors added together don't fire on the same wall-clock second
	// (a write thundering-herd against SQLite) — see staggerPhase.
	//
	// RESPAWN exception (resumed, set by syncSensors via spawnedIDs):
	// cap the first tick at respawnFirstTickCap (see that constant).
	if resumed {
		pw.lastRespawnCap.Store(int64(respawnCap)) // the window this loop ACTUALLY got
	}
	phase := firstTickPhaseCap(c.id, interval, resumed, respawnCap)

	// Timer (not ticker) so the next-tick delay can adapt: a sensor in
	// ERROR re-checks on the fast-retry cadence (capped at the configured
	// interval — never faster than the user's pace) until a probe brings
	// it back to up, then reverts to the configured interval.
	timer := time.NewTimer(phase)
	defer timer.Stop()
	var nextDelay time.Duration

	// ps.kick is immutable for this loop's life — Restart/Remove/the
	// sync pass cancel the loop (ctx) and delete the state together, and a
	// replacement state is only ever paired with a replacement loop — so it
	// is read ONCE here, not under pw.mu on every tick. A nil kick
	// (test-constructed state, or no state yet) is a case that never fires.
	var kick chan struct{}
	pw.mu.Lock()
	if ps, ok := pw.sensors[c.id]; ok {
		kick = ps.kick
	}
	pw.mu.Unlock()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-kick:
			// Resume fast path: SetPaused(false)
			// woke us — fall through and probe on this wake instead of
			// waiting out the timer we were holding while paused.
		}
		pw.mu.Lock()
		ps, ok := pw.sensors[c.id]
		if !ok {
			pw.mu.Unlock()
			return
		}
		paused := ps.isPaused
		pw.mu.Unlock()

		// tickStart bounds the probe's elapsed time: the re-arm below
		// subtracts it, so the inter-probe-START cadence stays at the
		// configured interval. Re-arming with the full interval after a
		// slow probe adds the probe's duration to every gap — a downed
		// sensor with interval 5s + timeout 5s probed every ~10s, not
		// ~5s, and the retention/status windows assume the configured
		// pace.
		tickStart := time.Now()
		if !paused {
			pw.safeProbe(ctx, c)
		}

		// Re-arm the timer ONCE per tick, from the POST-probe state: the
		// timer must not be armed from the pre-probe fastRetry value
		// (arm-before-probe + re-arm-after-probe is double counting and
		// shifts the next tick by timeout_ms). Recovery (fast → !fast)
		// resets to the configured interval; the transition (!fast → fast)
		// gets the error-retry cadence.
		pw.mu.Lock()
		ps, ok = pw.sensors[c.id]
		if !ok {
			pw.mu.Unlock()
			return
		}
		paused = ps.isPaused
		fast := ps.fastRetry
		pw.mu.Unlock()
		nextDelay = nextTickDelay(paused, fast, interval)
		// Subtract the probe's elapsed time (floor 1ms: a probe longer
		// than the interval fires promptly without spinning). Paused
		// ticks keep the full interval — no probe ran to subtract.
		if !paused {
			if rem := nextDelay - time.Since(tickStart); rem > 0 {
				nextDelay = rem
			} else {
				nextDelay = time.Millisecond
			}
		}
		timer.Reset(nextDelay)
	}
}

// nextTickDelay computes the delay until the next tick, from the
// POST-probe state. paused holds the full interval; a sensor in ERROR
// re-checks on the fast-retry cadence (capped at the configured
// interval — never faster than the user's pace); everyone else reverts
// to the configured interval.
func nextTickDelay(paused, fast bool, interval time.Duration) time.Duration {
	if paused {
		return interval
	}
	if fast {
		return min(errorRetryInterval(), interval)
	}
	return interval
}

// fnvHash is a 64-bit FNV-1a over the byte slice — cheap, deterministic, and
// only used to derive a stable stagger phase per sensor id.
func fnvHash(b []byte) uint64 {
	h := fnv.New64a()
	_, _ = h.Write(b)
	return h.Sum64()
}

// staggerPhase is the deterministic first-tick delay for a sensor, in
// [250ms, interval+250ms). The modulo MUST be done in uint64 BEFORE converting
// to a Duration: converting the raw hash first makes ~half of all ids negative
// (>= 2^63), which fires the timer immediately and defeats the stagger.
func staggerPhase(id string, interval time.Duration) time.Duration {
	if interval <= 0 {
		interval = time.Minute
	}
	phase := time.Duration(fnvHash([]byte(id)) % uint64(interval))
	if phase < 250*time.Millisecond {
		phase += 250 * time.Millisecond // never probe in the first instant
	}
	return phase
}

// firstTickPhase is the single decision point for the loop's first-tick
// delay: FIRST spawns (process start, brand-new active sensor) get the full
// staggered phase — that spread IS the steady-state anti-herd (probe times
// are phase + k*interval, so capping first-spawn phases under a minute
// would pack every hourly sensor's hourly probes into the same 60-second
// window). RESPAWNS (resumed) get hashed into the cap window.
func firstTickPhase(id string, interval time.Duration, resumed bool) time.Duration {
	return firstTickPhaseCap(id, interval, resumed, respawnFirstTickCap)
}

// firstTickPhaseCap is firstTickPhase with an explicit respawn window
// (syncSensors scales it with the batch size via respawnCapFor).
func firstTickPhaseCap(id string, interval time.Duration, resumed bool, respawnCap time.Duration) time.Duration {
	if resumed && interval > respawnCap {
		// Hash into the capped window, never clamp to the cap: a hard
		// clamp landed every resumed sensor whose phase exceeded the
		// cap (~98% of 60s sensors) on the EXACT same instant — a bulk
		// maintenance-resume of hundreds of sensors was one
		// synchronized write burst against probeDB. staggerPhase(id,
		// cap) spreads them across [250ms, cap+250ms), deterministic
		// per id, while keeping the same upper bound.
		return staggerPhase(id, respawnCap)
	}
	return staggerPhase(id, interval)
}

// respawnFirstTickCap caps the first-tick window of a RESPAWNED loop (a
// first spawn after the previous loop was dropped — resume after a >5s
// pause, maintenance-mode end, config-edit Restart; see spawnedIDs). A
// full stagger here would leave a resumed sensor dark for up to a whole
// interval (an hour on an hourly sensor). The respawn phase is HASHED
// into [250ms, cap+250ms) (firstTickPhase), so N sensors respawning
// together land across that ~1s window, not on the same instant, while
// the resume/edit delay stays bounded.
const respawnFirstTickCap = time.Second

// respawnPerSensor / respawnMaxCap scale the respawn window with the batch
// a fleet leaving maintenance mode respawned into a fixed 1s window —
// a simultaneous burst of probes, DNS, dials and single-conn SQLite INSERTs.
// Budget ~5ms of window per respawning sensor (so up to 200 sensors keep the
// historic 1s), bounded at 15s so the resume delay stays short.
const (
	respawnPerSensor = 5 * time.Millisecond
	respawnMaxCap    = 15 * time.Second
)

// respawnCapFor returns the first-tick window for a respawn batch of n
// sensors: max(respawnFirstTickCap, n*respawnPerSensor), <= respawnMaxCap.
func respawnCapFor(n int) time.Duration {
	if n <= 0 {
		return respawnFirstTickCap
	}
	if n >= int(respawnMaxCap/respawnPerSensor) {
		return respawnMaxCap
	}
	if c := time.Duration(n) * respawnPerSensor; c > respawnFirstTickCap {
		return c
	}
	return respawnFirstTickCap
}

// safeProbe runs one probe and contains a panic: one bad probe must not take
// the whole monitor (every other sensor) down with it.
func (pw *ProbeWorker) safeProbe(ctx context.Context, c sensorConfig) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("ProbeWorker: probe for sensor %s panicked: %v\n%s", c.id, r, debug.Stack())
		}
	}()
	pw.doProbe(ctx, c)
}

// pingNowTimeout is the FALLBACK timeout for a "Pulse Now" probe on a legacy
// row whose timeout_ms is zeroed (the API validates 100-30000, so only
// pre-validation rows reach it). Real sensors run the pulse with their OWN
// configured timeout: the pulse is the same probe the sensor runs on
// schedule, so slow-but-healthy targets (a cold Nextcloud, a Proxmox login)
// answer it instead of reading as losses.
const pingNowTimeout = time.Second

// dbWriteTimeout bounds PingNow's manual-probe write context. It pairs with
// store.ProbeWriteTimeout, the driver-level busy_timeout of the probe-write
// handle that actually caps a write parked on the lock: a ctx deadline does
// NOT preempt a busy-parked write in modernc.org/sqlite v1.29.1 (empirically
// verified — 300ms ctx on a parked write returns SQLITE_BUSY at 15.05s).
// The ctx bound covers what contexts CAN govern: the queue-wait for the
// single probe-write conn, and a long-running statement's step boundaries.
const dbWriteTimeout = 8 * time.Second

// errPulseCoolingDown is returned by PingNow when a manual pulse arrives
// before the per-sensor cooldown elapses; the handler maps it to 429.
var errPulseCoolingDown = errors.New("pulse too soon")

// errSensorDeleting is returned by PingNow when the sensor row is in the
// transient 'deleting' state the DELETE handler sets before cascading the
// probe/event rows (the window is seconds for a 5s sensor — a pulse fired
// in it would write a row for a soon-to-be-orphaned sensor). Mapped to 409
// by handleSensorPing.
var errSensorDeleting = errors.New("sensor is being deleted")

// errPulseBusy is returned by PingNow when the fleet-wide in-flight pulse cap
// is reached; the handler maps it to 429. The per-sensor cooldown only bounds
// one sensor, so a viewer with many sensors could otherwise fan out a large
// burst of concurrent outbound probes.
var errPulseBusy = errors.New("too many pulses in flight")

// pulseNowCooldown bounds how often a sensor may be manually pulsed. A
// human's click rate is far below this; an unthrottled loop is not.
const pulseNowCooldown = 2 * time.Second

// pulseMaxInFlight caps the total number of manual pulses in flight across ALL
// sensors at once. A manual pulse is a quick diagnostic (one human clicking a
// few sensors), so a small cap is ample; it bounds a many-sensor fan-out so a
// viewer can't tie up a large pool of request handlers (each held for up to
// the sensor's timeout) and stamp the probe table.
const pulseMaxInFlight = 8

// pingNowReadHook is a test-only seam immediately after the PingNow sensor
// read; production leaves it nil.
var pingNowReadHook func()

// PingNow performs one immediate "Pulse Now" probe and RECORDS it: the row
// lands in probes (history + dashboard sparkline) and the in-memory stats
// cache, exactly as a scheduled tick would — but it deliberately does NOT
// derive a status, write a transition event, or fire an alert. A manual
// pulse is a diagnostic: recording it keeps the history honest, while
// keeping status and alerts driven only by the scheduled probe loop.
//
// The "status and alerts are unaffected" half is enforced by the manual=1
// tag: status derivation, loss/uptime aggregates, the sparkline, the 24h
// counters, and the graph endpoint all exclude manual rows.
//
// Works while paused (SPEC §2). Dispatches by sensor type, so an HTTP
// sensor's manual pulse makes an HTTP request.
func (pw *ProbeWorker) PingNow(ctx context.Context, id string) (probeOutcome, error) {
	// Fleet-wide in-flight cap: the per-sensor cooldown below only bounds one
	// sensor, so a viewer with N sensors could otherwise fan out ~N/2
	// concurrent outbound probes. A small shared semaphore caps the total;
	// when it's full the pulse is refused (429) rather than queued — a manual
	// pulse is a quick diagnostic, and "try again" is better than waiting.
	select {
	case pw.pulseSem <- struct{}{}:
		defer func() { <-pw.pulseSem }()
	default:
		return probeOutcome{}, errPulseBusy
	}
	// Check both the cooldown and an in-flight marker before SQLite. The
	// marker also keeps concurrent same-sensor pulses from both passing the
	// cooldown while the first sensor read is in flight.
	now := time.Now()
	pw.mu.Lock()
	if last, ok := pw.lastPulse[id]; ok && now.Sub(last) < pulseNowCooldown {
		pw.mu.Unlock()
		return probeOutcome{}, errPulseCoolingDown
	}
	if _, ok := pw.pulseActive[id]; ok {
		pw.mu.Unlock()
		return probeOutcome{}, errPulseCoolingDown
	}
	if pw.pulseActive == nil {
		pw.pulseActive = make(map[string]uint64)
	}
	pw.pulseSeq++
	pulseToken := pw.pulseSeq
	pw.pulseActive[id] = pulseToken
	pw.mu.Unlock()
	defer func() {
		pw.mu.Lock()
		if pw.pulseActive[id] == pulseToken {
			delete(pw.pulseActive, id)
		}
		pw.mu.Unlock()
	}()

	var cfg sensorConfig
	var state string
	var sk int64
	if err := pw.db.QueryRowContext(ctx, "SELECT target, type, timeout_ms, state, sk, expected_statuses, body_contains, body_not_contains, dns_server, dns_name, dns_type, dns_expected FROM sensors WHERE id = ?", id).Scan(&cfg.target, &cfg.probeType, &cfg.timeoutMS, &state, &sk, &cfg.expectedStatuses, &cfg.bodyContains, &cfg.bodyNotContains, &cfg.dnsServer, &cfg.dnsName, &cfg.dnsType, &cfg.dnsExpected); err != nil {
		return probeOutcome{}, err // sql.ErrNoRows for an unknown sensor
	}
	cfg.id = id
	timeoutMS := cfg.timeoutMS
	if state == "deleting" {
		// The DELETE handler marks the row 'deleting' before cascading the
		// probe/event rows — a window of seconds for a 5s sensor. A pulse
		// fired mid-window would write a manual probe row for a sensor
		// about to be FK-orphaned (and repopulate statsCache for a
		// vanished sensor). Reject it.
		return probeOutcome{}, errSensorDeleting
	}
	if pingNowReadHook != nil {
		pingNowReadHook()
	}
	// Stamp the cooldown only after the sensor read confirms the row is live.
	// Remove and the vanished pass delete pulseActive under mu; a changed or
	// missing token means this pulse no longer belongs to a live sensor.
	pw.mu.Lock()
	if pw.pulseActive[id] != pulseToken {
		pw.mu.Unlock()
		return probeOutcome{}, errSensorDeleting
	}
	pw.lastPulse[id] = time.Now()
	pw.mu.Unlock()

	// The sensor's own configured timeout: // the pulse is the same probe the sensor runs on schedule, so a
	// slow-but-healthy target answers it. A legacy zeroed row falls back
	// to pingNowTimeout.
	timeout := time.Duration(timeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = pingNowTimeout
	}
	o := pw.runProbeConfig(ctx, cfg, timeout)
	// Cancelled-pulse guard: ctx is the REQUEST
	// ctx, so a browser that closes the tab mid-pulse makes runProbe
	// fail instantly — o is then a pure cancellation artifact, not a
	// measurement. doProbe has this same guard after its probe; without
	// it, PingNow recorded a phantom manual loss row in the inspector
	// tail on every abandoned pulse.
	if err := ctx.Err(); err != nil {
		return probeOutcome{}, err
	}

	var rttVal any
	if !o.lost {
		rttVal = o.rttMs
	}
	ts := time.Now().UTC()
	// Write on the capped probe handle (see doProbe's write comment). The
	// fresh Background context, not the request ctx: closing the browser
	// tab mid-pulse must not discard a completed probe's row; the
	// dbWriteTimeout ctx bound caps the queue-wait for the probe-write
	// conn, and the handle's busy_timeout (store.ProbeWriteTimeout) caps a
	// write parked on the lock — ctx deadlines cannot (v1.29.1, empirically
	// verified), so the 15s busy_timeout cannot outrun the drain budget;
	// the bound is at the driver.
	writeCtx, cancelWrite := context.WithTimeout(context.Background(), dbWriteTimeout)
	defer cancelWrite()
	var dnsErrVal any
	if o.dnsErr != "" {
		dnsErrVal = o.dnsErr
	}
	// Same INTEGER layout as doProbe (migration 14): sk + epoch-ms.
	// the INSERT is guarded by the sensor's LIVE state (SELECT ... FROM
	// sensors WHERE id = ? AND state <> 'deleting'). runProbe runs up to the
	// sensor's timeout (~30s) with no cancellation on DELETE, so a DELETE can
	// mark the row 'deleting' and call Remove(id) AFTER the state check at
	// the top of PingNow; an unguarded INSERT would then succeed and
	// recordProbe below would repopulate statsCache[id] for a vanished
	// sensor (syncSensors' vanished pass only iterates pw.loops, so the
	// orphaned entry leaks). The guarded form writes the row only if the
	// sensor still exists and is not deleting.
	res, err := pw.db.ProbeExecContext(writeCtx, "INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip, http_status, dns_error, manual) SELECT ?, ?, ?, ?, ?, ?, 1 FROM sensors WHERE id = ? AND state <> 'deleting'",
		sk, ts.UnixMilli(), rttVal, o.ip, o.httpCode, dnsErrVal, id)
	if err != nil {
		return o, fmt.Errorf("record echo probe: %w", err)
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		// The sensor was deleted mid-pulse (state='deleting'): the row is
		// being cascaded, so record neither the probe nor a statsCache entry
		// for it. The probe itself ran and is reported to the caller; only
		// the recording is skipped.
		return o, nil
	}
	// Keep the in-memory stats cache in lockstep with the DB row (the same
	// lockstep doProbe maintains), so the dashboard reflects the echo. The
	// entry must carry the SAME post-probe instant as the DB row (ts), not
	// the pre-probe cooldown timestamp (now): probeSeries is oldest-first
	// (a scheduled probe completing mid-pulse would otherwise append before
	// an older entry), and the sparkline floors each entry to its minute —
	// a pulse straddling a minute boundary would bucket differently in the
	// warm cache than in the DB.
	rtt := float32(math.NaN())
	if !o.lost {
		rtt = float32(o.rttMs)
	}
	pw.recordProbe(id, probeEntry{ts: ts.Unix(), tsMS: ts.UnixMilli(), rtt: rtt, manual: true})
	return o, nil
}

// LastHTTPStatus returns the most recent HTTP status code and cert expiry for
// a sensor, or (nil, nil) for ICMP sensors / sensors never probed this run.
// The card uses it to render "HTTP 503" and the cert-expiry note without a
// DB read per poll.
func (pw *ProbeWorker) LastHTTPStatus(id string) (*int, *time.Time) {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	if ps, ok := pw.sensors[id]; ok {
		return ps.lastHTTPStatus, ps.lastCertExpiry
	}
	return nil, nil
}

// httpStatusPair is one sensor's last HTTP status + cert expiry.
type httpStatusPair struct {
	status *int
	expiry *time.Time
}

// LastError returns the most recent lost-probe reason for a sensor
// ("" when the last probe succeeded or none has run yet).
func (pw *ProbeWorker) LastError(id string) string {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	if ps, ok := pw.sensors[id]; ok {
		return ps.lastErr
	}
	return ""
}

// LastErrorsFor returns lastErr for the given ids under ONE lock
// acquisition (mirrors LastHTTPStatusesFor).
func (pw *ProbeWorker) LastErrorsFor(ids []string) map[string]string {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	out := make(map[string]string, len(ids))
	for _, id := range ids {
		if ps, ok := pw.sensors[id]; ok && ps.lastErr != "" {
			out[id] = ps.lastErr
		}
	}
	return out
}

// LastHTTPStatusesFor returns the pair for the given ids under ONE lock
// acquisition: the sensors list fills every view per poll, and the old
// per-sensor LastHTTPStatus took pw.mu once per sensor (N lock/unlock
// round-trips per poll).
// History: docs/DECISIONS.md -> m-batch-20261214-m35-pollscalability.
func (pw *ProbeWorker) LastHTTPStatusesFor(ids []string) map[string]httpStatusPair {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	out := make(map[string]httpStatusPair, len(ids))
	for _, id := range ids {
		if ps, ok := pw.sensors[id]; ok {
			out[id] = httpStatusPair{ps.lastHTTPStatus, ps.lastCertExpiry}
		}
	}
	return out
}

// probeOutcome is the transport-agnostic result of one probe: the round-trip
// time (meaningful only when not lost), whether the probe was lost, the
// resolved IP (diagnostic), and, for HTTP sensors, the status code when a
// response arrived (nil when it didn't). Both ICMP and HTTP probes are
// normalized to this so doProbe, PingNow, and status derivation share one
// code path and don't care which transport produced the result.
type probeOutcome struct {
	rttMs      float64
	lost       bool
	ip         string
	httpCode   *int
	certExpiry *time.Time
	// broken: the probe could not be attempted because the ICMP engine is
	// unusable (never set for HTTP probes or per-target ICMP failures).
	broken bool
	// dnsErr: the name-resolution failure for a probe lost BEFORE a target
	// IP could be determined (empty for packet losses and HTTP probes).
	// Recorded on the row (probes.dns_error) so a dead local resolver
	// reads as "DNS failure", not "N hosts down" — the homelab resolver is
	// itself monitored, and its death must not flip every hostname sensor
	// to error at once (one root cause reading as an N-sensor storm).
	dnsErr string
	// reason is the short, user-facing why for a lost probe
	// ("connection refused", "timed out", "HTTP 503", "body check
	// failed"). Empty on success. doProbe keeps it as lastErr.
	reason string
}

// classifyProbeErr reduces a transport error to a short, stable reason
// for the card/inspector. Raw dial errors carry addresses and paths;
// the classification keeps the cause ("connection refused") without
// the noise. Unknown errors pass through, capped so a verbose TLS
// chain cannot flood the card.
//
// The first step strips the request URL out of a *url.Error (redactErr):
// for HTTP probes the transport error is a *url.Error whose text embeds
// the FULL target URL, and a token-in-path health URL would leak its path
// to viewers through last_error (viewerRedact hides the path in "target"
// but not here). The inner error keeps its cause, so every downstream
// classification is unchanged. A DNS failure is named explicitly rather
// than passed through, so a resolver error never rides the raw fall-through.
// History: docs/DECISIONS.md → viewer-lasterror-redaction
func classifyProbeErr(err error) string {
	if err == nil {
		return ""
	}
	err = redactErr(err)
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && !dnsErr.IsTimeout {
		return "DNS lookup failed"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timed out"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "connection refused"
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "connection refused"):
		return "connection refused"
	case strings.Contains(s, "certificate"):
		return "TLS certificate error"
	case strings.Contains(s, "i/o timeout"), strings.Contains(s, "deadline exceeded"):
		return "timed out"
	case strings.Contains(s, "no route to host"):
		return "no route to host"
	case strings.Contains(s, "network is unreachable"):
		return "network unreachable"
	}
	if r := []rune(s); len(r) > 72 {
		return string(r[:72]) + "…"
	}
	return s
}

// probeFunc is the transport seam: it dispatches one probe to the sensor's
// transport and returns the normalized outcome. ProbeWorker.probe holds it
// as a field so a test can stub the whole probe on the worker it drives —
// no socket, no request — without touching shared package state.
type probeFunc func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome

// runProbe dispatches one probe through the worker's probe seam, falling
// back to the real transport when the seam is nil (a bare &ProbeWorker{}
// literal, or production before any stub is installed).
func (pw *ProbeWorker) runProbe(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
	if pw.probe != nil {
		return pw.probe(ctx, probeType, target, timeout)
	}
	return realProbeTarget(ctx, probeType, target, timeout)
}

// probeConfigFunc is the config-bearing transport seam: it dispatches
// one probe with the sensor's full config (HTTP checks, DNS query
// config) and returns the normalized outcome.
type probeConfigFunc func(ctx context.Context, c sensorConfig, timeout time.Duration) probeOutcome

// runProbeConfig dispatches one probe with full config. The legacy
// pw.probe seam wins when set (existing test stubs), then pw.probeCfg,
// then the real transport.
func (pw *ProbeWorker) runProbeConfig(ctx context.Context, c sensorConfig, timeout time.Duration) probeOutcome {
	if pw.probe != nil {
		return pw.probe(ctx, c.probeType, c.target, timeout)
	}
	if pw.probeCfg != nil {
		return pw.probeCfg(ctx, c, timeout)
	}
	return realProbeTargetConfig(ctx, c, timeout)
}

// realProbeTargetConfig is the production config-bearing dispatch: the
// same transports as realProbeTarget, plus HTTP checks and the DNS
// sensor. ctx bounds the probe, as in realProbeTarget.
func realProbeTargetConfig(ctx context.Context, c sensorConfig, timeout time.Duration) probeOutcome {
	if c.probeType == "http" {
		r := probeHTTPChecked(ctx, c.target, timeout, defaultCert, httpChecks{
			ExpectedStatuses: c.expectedStatuses,
			BodyContains:     c.bodyContains,
			BodyNotContains:  c.bodyNotContains,
		})
		o := probeOutcome{lost: r.Lost, ip: r.IP, httpCode: r.Status, certExpiry: r.CertExpiry}
		if r.Err != nil {
			o.reason = classifyProbeErr(r.Err)
		}
		if !r.Lost {
			o.rttMs = r.Elapsed.Seconds() * 1000
		}
		return o
	}
	if c.probeType == "dns" {
		r := probeDNS(ctx, c.dnsServer, c.dnsName, c.dnsType, c.dnsExpected, timeout)
		o := probeOutcome{lost: r.Lost, ip: r.IP}
		if r.Err != nil {
			o.dnsErr = r.Err.Error()
			o.reason = classifyProbeErr(r.Err)
		}
		if !r.Lost {
			o.rttMs = r.Elapsed.Seconds() * 1000
		}
		return o
	}
	// tcp / icmp share the legacy dispatch (no extra config).
	return realProbeTarget(ctx, c.probeType, c.target, timeout)
}

// realProbeTarget is the production probeFunc: it dispatches one probe to
// the sensor's transport. ctx bounds the probe (DNS + transport) so a
// cancelled probe — shutdown, sensor removed, sensor reconfigured — aborts
// at its next read instead of running out its full (up to 30s) timeout.
func realProbeTarget(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
	if probeType == "http" {
		r := probeHTTP(ctx, target, timeout, defaultCert)
		o := probeOutcome{lost: r.Lost, ip: r.IP, httpCode: r.Status, certExpiry: r.CertExpiry}
		if r.Err != nil {
			o.reason = classifyProbeErr(r.Err)
		}
		if !r.Lost {
			o.rttMs = r.Elapsed.Seconds() * 1000
		}
		return o
	}
	if probeType == "tcp" {
		r := probeTCP(ctx, target, timeout, defaultDNS)
		o := probeOutcome{lost: r.Lost, ip: r.IP}
		if r.Err != nil {
			if r.DNS {
				o.dnsErr = r.Err.Error()
				o.reason = "DNS failure"
			} else {
				o.reason = classifyProbeErr(r.Err)
			}
		}
		if !r.Lost {
			o.rttMs = r.Elapsed.Seconds() * 1000
		}
		return o
	}
	// icmp (default)
	res := pingHost(ctx, target, timeout, defaultDNS)
	o := probeOutcome{lost: res.Lost, ip: res.ResolvedIP, broken: res.Broken}
	if res.DNS {
		if res.Error != nil {
			o.dnsErr = res.Error.Error()
		} else {
			o.dnsErr = "dns resolution failed"
		}
		o.reason = "DNS failure"
	} else if res.Error != nil {
		o.reason = classifyProbeErr(res.Error)
	} else if res.Lost {
		o.reason = "no reply"
	}
	if !res.Lost {
		o.rttMs = res.RTT.Seconds() * 1000
	}
	return o
}

// isBusyErr reports whether err is a transient SQLite lock-contention error
// (SQLITE_BUSY / "database is locked"). modernc.org/sqlite surfaces these as
// error strings containing those markers; every other error is not retried.
func isBusyErr(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "database is locked") || strings.Contains(s, "SQLITE_BUSY")
}

// execRetryBusy runs fn once, retrying a single time on a transient
// SQLITE_BUSY after a short ctx-aware backoff. Bounded and conservative: a
// non-busy error, a nil result, or an already-cancelled ctx returns
// immediately, so the only added latency is one extra busy_timeout park under
// sustained contention — the accepted cost of not dropping the probe row.
func execRetryBusy(ctx context.Context, fn func() error) error {
	err := fn()
	if err == nil || !isBusyErr(err) || ctx.Err() != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(100 * time.Millisecond):
	}
	return fn()
}

// probeInsertSeam replaces the probe-row INSERT in doProbe so a pin can
// force a store failure (same discipline as the canary seams:
// testability, not behavior). Production: nil = real write.
var probeInsertSeam func() error

// probeWriteFailThresholdSec is how long the probe INSERT must fail
// before the condition surfaces: healthz flips to 503 at this age, and
// the one-shot write-fail alert fires once the failure persists this
// long. Shared by api.go (healthz) and probe.go (alert latch) so the
// two surfaces never disagree about what "stuck" means.
// History: docs/DECISIONS.md → probe-write-fail-alert
const probeWriteFailThresholdSec = 120

// probeWriteFailAlertSeam replaces the write-fail alert delivery so a pin
// can count firings without a provider. Production: nil = deliverSystemAlert
// with a synthetic sensor identity ("pulsemon" / "probe storage"). The
// per-provider TRANSPORT (deliverOne + cards) is shared with sensor alerts;
// the sensor-status GATES (storm admission, DND/canary mute, per-sensor
// FIFO) are deliberately not — see fireProbeWriteFailAlert. The "since"
// detail lives in healthz + logs.
// History: docs/DECISIONS.md → probe-write-fail-alert,
// probe-write-fail-alert-direct
var probeWriteFailAlertSeam func()

func (pw *ProbeWorker) fireProbeWriteFailAlert() {
	if probeWriteFailAlertSeam != nil {
		probeWriteFailAlertSeam()
		return
	}
	// Synthetic identity: oldState == state (not a transition — the
	// condition IS the alert). Delivery bypasses the sensor-status gates:
	// the decision says a storage failure is a different failure class
	// than sensor flake, so DND/canary/scope must not mute it. A retryable
	// delivery failure re-arms the episode latch instead of permanently
	// consuming the one-shot.
	// History: docs/DECISIONS.md → probe-write-fail-alert-direct.
	out := pw.deliverSystemAlert("pulsemon", "probe storage", "error", "error")
	if out == deliveryRetryable {
		pw.probeWriteFailAlerted.Store(false)
	}
}

func (pw *ProbeWorker) doProbe(ctx context.Context, c sensorConfig) {
	// capture the sensor's generation AND state pointer BEFORE the probe
	// (up to 30s). A history clear (ResetStatsFor/All) bumps gen; a
	// Remove/Restart deletes the state or RESPAWNS it — a fresh ProbeState
	// starts at gen 0, indistinguishable from an old gen 0 by gen alone.
	// Every post-probe write path checks both (plus liveness and ctx)
	// before touching state or alerts.
	pw.mu.Lock()
	var gen uint64
	var origPS *ProbeState
	if ps, ok := pw.sensors[c.id]; ok {
		gen = ps.gen
		origPS = ps
	}
	pw.mu.Unlock()
	// timeout_ms<=0 fallback for a legacy zeroed row:
	// the API's create default is 1000ms and PingNow falls back to the
	// same value (pingNowTimeout). Without this, a zeroed row reads 100%
	// loss on EVERY scheduled tick while Pulse Now on the same sensor
	// works — the two probe paths disagreed on one bad row.
	timeout := time.Duration(c.timeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = pingNowTimeout
	}
	o := pw.runProbeConfig(ctx, c, timeout)
	// If the probe was cancelled in flight (stop, sensor removed or
	// reconfigured), drop the result: writing it would record a probe for a
	// sensor that no longer exists (FK violation) or for a config that was
	// already changed. The loop is exiting (or about to be replaced), so the
	// row is simply skipped.
	if ctx.Err() != nil {
		return
	}
	c.probeBroken = o.broken // per-probe, on this call's own copy of the config

	var rttVal any
	var rttMs float64
	if !o.lost {
		rttVal = o.rttMs
		rttMs = o.rttMs
	}

	now := time.Now().UTC()
	// Write on the capped probe handle: a stalled writer parks this loop
	// for at most store.ProbeWriteTimeout, not the main pool's 15s. The
	// loop ctx is correct alongside it — already cancelled-and-checked
	// above (a cancelled probe drops its result), and it aborts a probe
	// QUEUED for the single probe-write conn (database/sql pool-wait is
	// ctx-aware). It cannot preempt a write already parked on the lock —
	// modernc.org/sqlite v1.29.1 sleeps out busy_timeout in its busy
	// handler, ctx deadline ignored (empirically verified) — which is why
	// the cap lives in the handle's pragma, not in a context.
	var dnsErrVal any
	if o.dnsErr != "" {
		dnsErrVal = o.dnsErr
	}
	// Re-check liveness + generation before recording (against the gen
	// captured at probe start): a history clear (gen bump) or a delete
	// (state gone) can land between probe completion and this write.
	// Recording through it would insert a pre-clear sample into the wiped
	// table + fresh series, or re-create the deleted sensor's stats entry
	// (recordProbe's liveness guard is the second line; without this the
	// DB row would still land).
	// the FULL stateUnchanged identity (pointer, gen, liveness, ctx) —
	// a respawn mid-probe makes a fresh ProbeState whose gen 0 matches the
	// captured gen 0, so the old gen-only check let the stale probe write
	// its row and series entry into the new state.
	if !pw.stateUnchanged(ctx, c.id, origPS, gen) {
		return
	}
	// probes' INTEGER layout (migration 14): sk is the FK key, ts_ms is
	// epoch milliseconds — exact ordering, no string compare. The
	// in-memory entry below keeps epoch SECONDS (the series layer's
	// unchanged unit).
	// Bounded SQLITE_BUSY retry: the probe-write handle's busy handler sleeps
	// out the full busy_timeout, so a contended write parks ~ProbeWriteTimeout
	// then fails. One ctx-aware retry after a short backoff lets the lock drain
	// and saves the sample (Windows runners under -race load hit this; without
	// the retry the row is silently dropped). Non-busy errors and a cancelled
	// ctx return immediately — worst case is one extra busy_timeout park.
	// A broken engine never attempted the target: not a sample. Recording
	// it as a loss pollutes the loss history — one genuine loss after the
	// engine recovers would then trip down_after. deriveStatus handles
	// probeBroken without reading history, so the status path still runs.
	// History: docs/DECISIONS.md → broken-probe-not-a-sample
	if !o.broken {
		if err := execRetryBusy(ctx, func() error {
			if probeInsertSeam != nil {
				return probeInsertSeam()
			}
			_, err := pw.db.ProbeExecContext(ctx, "INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip, http_status, dns_error) VALUES (?, ?, ?, ?, ?, ?)", c.sk, now.UnixMilli(), rttVal, o.ip, o.httpCode, dnsErrVal)
			return err
		}); err != nil {
			// A store that cannot take rows must not read as a healthy fleet:
			// healthz surfaces this once it persists (two minutes). The CAS
			// keeps the FIRST failure's timestamp — the stuck-for duration.
			pw.probeWriteFailSince.CompareAndSwap(0, time.Now().Unix())
			// One alert per episode, and only once the failure persists as
			// long as the healthz threshold: a single busy_timeout blip must
			// not page. Age is checked BEFORE the latch so a too-fresh marker
			// never consumes the one-shot. Recovery re-arms (success arm).
			// Not gated by the canary mute: a storage failure is a different
			// failure class than sensor flake — DND mutes the latter, not the
			// former.
			// History: docs/DECISIONS.md → probe-write-fail-alert
			if time.Now().Unix()-pw.probeWriteFailSince.Load() >= probeWriteFailThresholdSec &&
				pw.probeWriteFailAlerted.CompareAndSwap(false, true) {
				pw.launchAlert(pw.fireProbeWriteFailAlert)
			}
			log.Printf("ProbeWorker: failed to insert probe for %s: %v", c.id, err)
			return
		}
		// Rows are landing again: clear the stuck-since marker and re-arm the
		// episode latch.
		pw.probeWriteFailSince.Store(0)
		pw.probeWriteFailAlerted.Store(false)
		// Keep the in-memory stats cache in lockstep with the DB row so the
		// dashboard read path stays O(1) (no per-poll SQLite queries).
		rtt := float32(math.NaN())
		if !o.lost {
			rtt = float32(rttMs)
		}
		pw.recordProbe(c.id, probeEntry{ts: now.Unix(), tsMS: now.UnixMilli(), rtt: rtt})
	}

	// The previous status feeds deriveStatus's fast-recovery rule (a sensor
	// recovering from ERROR flips to up on one good probe). Memory is
	// authoritative once the sensor has ticked in this process; the DB (which
	// survives restarts) is read only on the first tick or after a history clear.
	oldStatus, err := pw.currentStatus(ctx, c.id)
	if err != nil {
		return
	}

	newStatus := pw.deriveStatus(ctx, c, oldStatus)

	// Keep the fast-retry flag and, for HTTP sensors, the status code + cert
	// expiry in lockstep so sensorLoop picks the next-tick cadence and the card
	// shows "HTTP 503" / "cert expires in 3d" without a DB read per poll.
	//
	// Write only to THIS probe's state: same pointer (a Restart respawn makes
	// a fresh ProbeState whose gen 0 can match an old gen 0), same gen (a
	// history clear bumps it), still present (a Remove deletes it — falling
	// through would continue into rememberStatus, the status tx and the alert
	// path for a sensor that is gone), and the loop not cancelled. A mismatch
	// means the result no longer describes live state — drop it.
	// History: docs/DECISIONS.md → m5-doProbe-post-probe-guards.
	pw.mu.Lock()
	ps, live := pw.sensors[c.id]
	if !live || ps != origPS || ps.gen != gen || ctx.Err() != nil {
		pw.mu.Unlock()
		return
	}
	ps.fastRetry = newStatus == "error"
	if c.probeType == "http" {
		ps.lastHTTPStatus = o.httpCode
		ps.lastCertExpiry = o.certExpiry
	}
	if o.lost {
		ps.lastErr = o.reason
	} else {
		ps.lastErr = ""
	}
	pw.mu.Unlock()

	if newStatus == oldStatus {
		// The state may have moved since the write block (clear, respawn,
		// delete, or shutdown): do not resurrect a pre-clear lastStatus or
		// re-alert for state this probe no longer owns.
		if !pw.rememberStatusIfUnchanged(ctx, c.id, origPS, gen, newStatus) {
			return
		}
		// No transition: a sustained ERROR may be due for a re-alert.
		// Warning is never re-alerted (loss flapping is dashboard noise).
		if newStatus == "error" {
			pw.maybeRealert(ctx, c, newStatus, rttMs)
		}
		return
	}

	// The status write and the event row commit in ONE transaction: if the
	// events INSERT failed after the UPDATE succeeded, the
	// transition was lost forever — rememberStatus had already advanced
	// lastStatus, so the next tick saw oldStatus == newStatus and never wrote
	// the event. A single tx makes the two atomic: a failed INSERT rolls back
	// the UPDATE too, lastStatus is not advanced, and the next tick retries
	// the whole transition.
	note := fmt.Sprintf("%s -> %s", oldStatus, newStatus)
	if newStatus == "up" {
		note = "recovered" // first transition back to up after warning/error
	}
	err = pw.db.ProbeImmediateTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx, "UPDATE sensors SET status = ? WHERE id = ?", newStatus, c.id); err != nil {
			return err
		}
		_, err := conn.ExecContext(ctx, "INSERT INTO events (sensor_id, ts, from_status, to_status, note) VALUES (?, ?, ?, ?, ?)",
			c.id, store.Now(), oldStatus, newStatus, note)
		return err
	})
	if err != nil {
		// lastStatus is NOT advanced, so the next tick sees the same
		// transition and retries the write + event instead of believing it is done.
		log.Printf("ProbeWorker: failed to record status transition for %s: %v", c.id, err)
		return
	}
	// The transition is durable, but the state may have moved under us while
	// the tx ran: advancing lastStatus or alerting would describe a sensor
	// this probe no longer owns. The next tick re-derives from the cleared/
	// respawned state (empty lastStatus → DB fallback), or the sensor is gone
	// and the loop exits.
	// Only once the new status + event are durable — and check + write in ONE
	// critical section.
	if !pw.rememberStatusIfUnchanged(ctx, c.id, origPS, gen, newStatus) {
		return
	}

	pw.setAlertState(ctx, c.id, newStatus, time.Now().UTC())
	// Warning-only flapping is dashboard-only; everything involving error
	// alerts (into error, partial recovery error -> warning, full recovery
	// error -> up). Plus the final recovery when the warning was entered
	// from error (error -> warning -> up): without it the silent
	// warning -> up gate leaves the chat's last word at "partial
	// recovery" on a sensor that is fully up.
	// Gateway canary (v1.5.2): an error transition triggers the gateway
	// check before the card fires. Gateway unreachable WITH EVIDENCE (it
	// answered once this process) engages path-down and this card is
	// swallowed into the blind-window digest; a gateway that never answered
	// declines to engage, and its card fires as a sensor fault. Manual
	// maintenance keeps the canary dormant (manual always wins). An
	// already-down check is skipped: the keepalive owns the ping cadence
	// then.
	// Init from the live state: an error transition arriving while
	// path-down is ALREADY engaged skips the check (canaryCheckOnTransition
	// false) — a false init would fire individual cards into the mute
	// window before the reload lands.
	canaryBlind := pw.canaryDown()
	if pw.canaryCheckOnTransition(newStatus) {
		// The blind verdict is the LATCHED path-down state, never the raw
		// reachability verdict: a never-answered gateway's "unreachable"
		// means sensor fault, not blind. The shutdown arm reads the
		// WORKER's stopCtx, not the per-sensor loop ctx: an edit cancels
		// the loop during the check window, but the error status is
		// already committed and the new loop sees no transition — dropping
		// the card would lose the outage (realert_min=0 never reports it).
		// History: docs/DECISIONS.md → canary-blind-latched-state
		// History: docs/DECISIONS.md → canary-blind-stopctx
		pw.canaryClassify(ctx)
		canaryBlind = pw.canaryDown() || pw.stopCtx.Err() != nil
	}
	// MAJOR-1: the silent (DND) gate mutes delivery while probes keep
	// running — a swallowed error transition has no transition to fall
	// back on after the window ends, and realert_min=0 has no cadence
	// either. Mark it; the window-exit edge replays. Path-down (canary)
	// swallows into its own digest instead, so it is excluded here.
	// Only a transition the gates WOULD have delivered but for the
	// silent window is owed a replay (shouldMarkSilentSuppressed).
	if pw.shouldMarkSilentSuppressed(c, oldStatus, newStatus, canaryBlind) {
		pw.markSilentSuppressed(c.id)
	}
	// MAJ-5: a recovery inside a silent window for an outage that was
	// already alerted before the window owes one "recovered" card at the
	// exit edge — otherwise the chat says "error" for a healthy host
	// indefinitely (the README's promise). markSilentRecovered no-ops
	// when the outage itself was swallowed (nobody was told about it).
	// History: docs/DECISIONS.md → silent-recovered-replay
	if pw.shouldMarkSilentRecovered(ctx, c, oldStatus, newStatus, canaryBlind) {
		pw.markSilentRecovered(c.id)
	}
	// A recovery whose outage was swallowed by an engaged path-down owes no
	// lone "recovered" card — the digest already covered the fleet.
	// canaryUntold maintains the untold mark; !untold gates the card.
	// History: docs/DECISIONS.md → canary-untold-recovery
	untold := pw.canaryUntold(c.id, newStatus, canaryBlind)
	if !canaryBlind && !untold && pw.alertGates(c) && (alertableTransition(oldStatus, newStatus) || pw.finalRecoveryFromWarning(ctx, c.id, oldStatus, newStatus)) {
		pw.launchAlert(func() {
			out := pw.sendAlert(c.id, c.name, c.target, oldStatus, newStatus, rttMs)
			if out == deliveryPermanent {
				// a permanent refusal (535 / 401 / 403 / 404 on every
				// provider) cannot succeed on a delayed re-offer — it
				// would only re-hit the credential.
				log.Printf("alert: %s alert for sensor %s failed permanently on every provider; not retrying", newStatus, logSafe(c.id))
			}
			if !pw.shouldRetryDelivery(out) {
				return // delivered, permanent, or shutting down
			}
			// Every provider failed transiently (or the FIFO dropped the job): give
			// BOTH directions a second chance via a dedicated delayed
			// re-offer. The error direction used to route through
			// scheduleAlertRetry, which no-ops when realert_min==0
			// ("alert once only") and silently lost the outage alert;
			// scheduleErrorRetry retries once, independent of realert_min,
			// symmetric with the recovery direction.
			if newStatus == "error" {
				pw.scheduleErrorRetry(c.id, c.name, c.target, oldStatus, newStatus, rttMs)
			} else {
				pw.scheduleRecoveryRetry(c.id, c.name, c.target, oldStatus, newStatus, rttMs)
			}
		})
	}
}

// currentStatus returns the sensor's last known derived status: the in-memory
// value when the sensor has already been derived in this process, else the
// durable one from the sensors table. A nil db (test harnesses construct
// ProbeWorker without one) short-circuits to an error after the in-memory
// leg — deliverStormSummary explicitly supports pw.db == nil, and a nil
// deref here would panic the alert goroutine.
// History: docs/DECISIONS.md -> m-batch-20261214-m18-storm-batch-status.
func (pw *ProbeWorker) currentStatus(ctx context.Context, id string) (string, error) {
	pw.mu.Lock()
	if ps, ok := pw.sensors[id]; ok && ps.lastStatus != "" {
		s := ps.lastStatus
		pw.mu.Unlock()
		return s, nil
	}
	pw.mu.Unlock()
	if pw.db == nil {
		return "", errStormNoDB
	}
	var s string
	// Bounded SQLITE_BUSY retry — same rationale as the probe-row write: a
	// transient lock must not strand the status read (which feeds fastRetry
	// and the next-tick cadence).
	if err := execRetryBusy(ctx, func() error {
		return pw.db.QueryRowContext(ctx, "SELECT status FROM sensors WHERE id = ?", id).Scan(&s)
	}); err != nil {
		return "", err
	}
	return s, nil
}

// stateUnchanged reports whether the sensor's in-memory state is still the
// one this probe captured: same pointer (a Remove/Restart respawn makes a
// fresh ProbeState whose gen 0 can match an old gen 0), same gen (a history
// clear bumps it), still present, and the loop not cancelled. Every post-
// probe write path checks it before touching state or alerts.
// History: docs/DECISIONS.md → m5-doProbe-post-probe-guards.
func (pw *ProbeWorker) stateUnchanged(ctx context.Context, id string, origPS *ProbeState, gen uint64) bool {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	ps, live := pw.sensors[id]
	return live && ps == origPS && ps.gen == gen && ctx.Err() == nil
}

// rememberStatusIfUnchanged records the durable status in memory iff the
// sensor's state is still the one this probe captured (the stateUnchanged
// identity: same pointer, same gen, live, ctx not cancelled) and reports
// whether it did. The check and the write share ONE pw.mu critical section
// as two sections (stateUnchanged, then an unconditional
// rememberStatus) a history clear (ResetStatsFor/All) or a Restart respawn
// landing in the unlock gap had its cleared lastStatus overwritten with the
// stale pre-clear value — e.g. "error" — and the next good tick fired a
// spurious recovery alert. History: docs/DECISIONS.md →
// m10-remember-status-atomic
func (pw *ProbeWorker) rememberStatusIfUnchanged(ctx context.Context, id string, origPS *ProbeState, gen uint64, status string) bool {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	ps, live := pw.sensors[id]
	if !live || ps != origPS || ps.gen != gen || ctx.Err() != nil {
		return false
	}
	ps.lastStatus = status
	return true
}

// errorRetryIntervalNano is the probe cadence for a sensor while its status
// is ERROR: re-check every 30s until a probe brings it back to up, then
// revert to the sensor's configured interval. It is capped at the
// configured interval, so the fast path is never faster than the user's
// pace and a total outage adds no load beyond the normal probe rate for
// sub-30s sensors (longer-interval sensors re-check at 30s — the only
// increase). Atomic (not a plain var) because a test may shorten it while
// sensorLoop goroutines are running; production only ever reads it after
// init.
var errorRetryIntervalNano = int64(30 * time.Second)

// errorRetryInterval returns the current fast-retry cadence.
func errorRetryInterval() time.Duration {
	return time.Duration(atomic.LoadInt64(&errorRetryIntervalNano))
}

// setErrorRetryInterval updates the fast-retry cadence (test seam).
func setErrorRetryInterval(d time.Duration) { atomic.StoreInt64(&errorRetryIntervalNano, int64(d)) }

// purgeBatchSize caps the rows deleted per statement in purgeOld. Each batch
// is its own short write transaction, so probe INSERTs can take the write
// lock BETWEEN batches instead of waiting behind the entire purge
// (see the plan note in purgeOld).
const purgeBatchSize = 5000

// purgeOldFn is the test seam for purgeOldAsync (the pattern: newEngineSeam):
// pins block it to observe the non-overlap guard without a real DB sweep.
var purgeOldFn = func(pw *ProbeWorker, ctx context.Context) { pw.purgeOld(ctx) }

// purgeOldAsync runs the hourly retention purge on its own goroutine so a
// slow purge (2N reads + N delete transactions at fleet scale) cannot stall
// Run()'s config-sync loop (m-4). The atomic guard keeps purges
// non-overlapping — a tick landing during an in-flight purge is dropped (the
// purge is idempotent and the next tick is at most an hour away). The
// goroutine is tracked by pw.wg, so Run's ctx.Done wait covers it. The
// synchronous startup call in Run stays as-is (warmStats ordering).
func (pw *ProbeWorker) purgeOldAsync(ctx context.Context) {
	if !pw.purgeRunning.CompareAndSwap(false, true) {
		return
	}
	pw.wg.Add(1)
	go func() {
		defer pw.wg.Done()
		defer pw.purgeRunning.Store(false)
		purgeOldFn(pw, ctx)
	}()
}

// purgeOld enforces 24-hour retention on probes/events (SPEC §3) and
// stops between batches when ctx is cancelled.
//
// 24h is the longest TIME window the dashboard reads; probes additionally
// keep each sensor's newest seriesTailProbes rows (the raw-tier tail the
// live series keeps for slow-interval sensors, exempted in the DELETE
// below) so the DB always contains everything warmStats can load and a
// restart never shrinks the 60-probe inspector window.
//
// probes' ts_ms is compared as an INTEGER (epoch ms): exact, no layout
// assumptions. events' ts is still compared as a fixed-width TEXT string
// (the store.FormatTS layout: lexicographic order == chronological
// order; legacy variable-width rows can be off by under a second right
// at the cutoff, which only ever over- or under-retains a single
// boundary row once and ages out within a day - harmless for a 24h
// window).
//
// The delete runs per sensor in bounded batches of purgeBatchSize rows:
// the inner select is an index range scan on idx_probes_cov(sk, ts_ms,
// rtt_ms, manual) — sk leads and ts_ms is the second column (migration
// 14 rebuilt probes on this index), so `WHERE sk = ? AND ts_ms < ?`
// range-seeks the sensor's expired rows directly. A single
// `DELETE FROM probes WHERE ts_ms < ?` per table cannot range-seek it
// (ts_ms is not the leading column; SQLite will not skip-scan without
// ANALYZE stats) and would full-scan the whole table — ~1.7M rows at
// 100 sensors @ 5s — deleting ~72k of them in ONE write transaction,
// with every probe INSERT blocked behind it up to the 15s busy_timeout
// (stalled probes and timing jitter right at the top of the hour).
// Batching holds the write lock for one batch (a few ms) and releases
// it between batches; a sensor whose rows are all inside the window
// costs one cheap empty round trip.
//
// ctx lets shutdown stop the sweep between batches: a context-free loop
// would run minutes of DELETEs uninterruptibly on a large retention
// backlog, past the shutdown drain budget.
// History: docs/DECISIONS.md -> purgeold-doc-index-drift.
func (pw *ProbeWorker) purgeOld(ctx context.Context) {
	// One instant, two cutoffs: probes compare epoch-ms integers,
	// events compare fixed-width TEXT (store.FormatTS).
	cutoffTime := time.Now().Add(-24 * time.Hour)
	cutoffMS := cutoffTime.UnixMilli()
	cutoffTS := store.FormatTS(cutoffTime)
	keys, err := pw.db.SensorKeys(ctx)
	if err != nil {
		log.Printf("retention: failed to list sensors: %v", err)
		return
	}
	// probes: per-sensor (the tail exemption needs the (sk, ts_ms) index).
	total := int64(0)
	for _, k := range keys {
		// skip a sensor with nothing older than the cutoff — the DELETE
		// below (with its correlated NOT IN tail subquery) would otherwise
		// run once per sensor per hour just to affect 0 rows. A read error
		// falls through to the DELETE (fail toward purging).
		if has, err := hasProbesOlderThan(ctx, pw.db, k.Sk, cutoffMS); err == nil && !has {
			continue
		}
		for {
			select {
			case <-ctx.Done():
				if total > 0 {
					log.Printf("retention: purge of probes stopped by shutdown after %d rows", total)
				}
				return
			default:
			}
			// 24h retention EXEMPTS each sensor's newest seriesTailProbes
			// rows (the raw-tier tail the live series keeps) — the
			// subquery reads the tail off idx_probes_cov (sk, ts_ms prefix).
			res, err := pw.db.ExecContext(ctx, `DELETE FROM probes WHERE id IN (
			SELECT id FROM probes WHERE sk = ? AND ts_ms < ?
			AND id NOT IN (SELECT id FROM probes WHERE sk = ? ORDER BY ts_ms DESC LIMIT ?)
			LIMIT ?)`, k.Sk, cutoffMS, k.Sk, seriesTailProbes, purgeBatchSize)
			if err != nil {
				log.Printf("retention: failed to purge probes for sensor %s: %v", k.ID, err)
				break
			}
			n, _ := res.RowsAffected()
			total += n
			if n < purgeBatchSize {
				break
			}
		}
	}
	if total > 0 {
		log.Printf("retention: purged %d rows from probes", total)
	}
	// events has idx_events_ts and no tail exemption, so a single
	// batched delete (no per-sensor loop) avoids N WAL write locks per
	// hour at N sensors even when 0 rows match.
	total = int64(0)
	for {
		select {
		case <-ctx.Done():
			if total > 0 {
				log.Printf("retention: purge of events stopped by shutdown after %d rows", total)
			}
			return
		default:
		}
		res, err := pw.db.ExecContext(ctx, `DELETE FROM events WHERE id IN (
		SELECT id FROM events WHERE ts < ? LIMIT ?)`, cutoffTS, purgeBatchSize)
		if err != nil {
			log.Printf("retention: failed to purge events: %v", err)
			break
		}
		n, _ := res.RowsAffected()
		total += n
		if n < purgeBatchSize {
			break
		}
	}
	if total > 0 {
		log.Printf("retention: purged %d rows from events", total)
	}
}

// hasProbesOlderThan reports whether the sensor has probes OLDER than
// the cutoff OUTSIDE its retained newest-seriesTailProbes tail. MIN(ts_ms)
// alone is not enough: a paused >24h or slow (interval_s > 1440) sensor
// keeps its tail forever, so MIN ages past the cutoff while the purgeable
// set (everything outside the tail) stays empty — every hourly pass would
// acquire the write lock for a 0-row DELETE. The COUNT guard closes that
// (<= tail probes -> nothing purgeable, whatever their age); above the
// tail the MIN is the oldest purgeable row (the tail holds the newest
// rows, so the oldest row sits outside it). Both probes are covered-index
// scans on (sk, ts_ms).
// NOTE: the review's proposed OFFSET-tail+1 probe checks the NEWEST
// purgeable row — a sensor can have a young one with older purgeable rows
// beneath (TestPurgeOldNoEarlyDeletion), so the gate would skip real
// work. History: docs/DECISIONS.md -> m-batch-20261214-m15-purgeold-tailguard.
func hasProbesOlderThan(ctx context.Context, db *store.Store, sk int64, cutoffMS int64) (bool, error) {
	// Bounded existence guard: OFFSET seriesTailProbes returns a row iff
	// the sensor holds MORE rows than the retained tail, so the common
	// "everything fits the tail" answer costs one O(tail) index descent
	// instead of a full per-sensor range COUNT (~17k entries at a 5s
	// interval). Same verdict as the COUNT>tail guard from
	// m-batch-20261214-m15-purgeold-tailguard — the OFFSET shape that
	// decision rejected used the OFFSET row's ts as the delete anchor;
	// here MIN(ts_ms) still anchors the purge decision below.
	var one int
	err := db.QueryRowContext(ctx, `SELECT 1 FROM probes WHERE sk = ? ORDER BY ts_ms DESC LIMIT 1 OFFSET ?`, sk, seriesTailProbes).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil // <= tail rows — nothing purgeable
	}
	if err != nil {
		return false, err
	}
	var minTS sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT MIN(ts_ms) FROM probes WHERE sk = ?`, sk).Scan(&minTS); err != nil {
		return false, err
	}
	return minTS.Valid && minTS.Int64 < cutoffMS, nil
}

// targetRe: one or more RFC 1123 labels, then a TLD, then an optional single
// trailing dot (the absolute-FQDN form "example.com."). The TLD is either
// 2-63 letters or an IDN punycode A-label (xn-- + 1-59 label chars, alnum at
// both ends, total <= 63): "example.xn--p1ai" is a real TLD that an
// alphabetic-only class rejected. The letter-run is bounded at 63 like every
// other label (it was open-ended). A trailing dot is accepted ONLY after a
// full dotted name; "nas." / "." / "a.com.." stay rejected.
// History: docs/DECISIONS.md → target-regex-punycode-trailing-dot
var targetRe = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+([a-zA-Z]{2,63}|[xX][nN]--[a-zA-Z0-9]([a-zA-Z0-9\-]{0,57}[a-zA-Z0-9])?)\.?$`)

// singleLabelRe is one RFC 1123 label with no dot: length 1-63,
// alphanumeric ends, hyphens inside. validSingleLabel additionally
// requires at least one letter.
var singleLabelRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$`)

// letterRe reports whether its argument contains at least one ASCII letter
// (a character CLASS, unlike strings.ContainsAny, whose second argument is
// a set of literal runes — "a-zA-Z" there means a, -, z, A, Z).
var letterRe = regexp.MustCompile(`[a-zA-Z]`)

// validSingleLabel reports whether t is a usable bare hostname: one RFC
// 1123 label containing at least one letter. A purely numeric label is
// rejected: net.ParseIP has already taken real IPv4s, so a bare numeric
// string is a truncated-IP typo, not a hostname. Shared by validTarget
// (ICMP) and validURL (HTTP) so the two validators keep the same stance
// on single labels.
func validSingleLabel(t string) bool {
	return singleLabelRe.MatchString(t) && letterRe.MatchString(t)
}

// validTarget accepts only well-formed probe targets (all SQL is
// parameterized; this is input hygiene). A target is one of:
//
//   - an IPv4 address (range-checked via net.ParseIP, so out-of-range
//     octets like "999.999.999.999" are rejected up front instead of
//     passing validation and then failing DNS every tick), or
//   - a dotted hostname: one or more RFC 1123 labels ending in an
//     alphabetic TLD (targetRe), or
//   - a BARE single-label hostname (validSingleLabel): "nas", "pve",
//     "router". These resolve on most home LANs via the resolver's
//     search domain (resolv.conf "search") — the same names HTTP
//     targets have always used. A label made purely of digits is
//     rejected: net.ParseIP has already taken real IPv4s, so a bare
//     numeric label is a truncated-IP typo, not a hostname.
//
// Save-time validation is FORMAT hygiene, not a resolvability promise:
// a target that doesn't resolve on this box simply probes down with a
// clear DNS error. That is safe because the probe's resolver is
// deadline-bounded (resolveIPAddr) — a hung lookup becomes a
// loss row, never a wedged tick. (The earlier stance rejected
// bare single labels for fear of per-tick DNS hangs; the bounded
// resolver closed that hole, and the rejection was asymmetric with
// validURL, which already let http://nas:8080 through.)
func validTarget(t string) bool {
	if t == "" {
		return false
	}
	// Length bound: names cap at 60 and tags at 30,
	// but target had NO cap — a 1 MiB body-cap string was accepted, then
	// echoed on every poll response and into every alert body. 253 is the
	// RFC 1035 max for a fully-qualified domain name (labels are already
	// ≤63 each; targetRe alone did not bound the TOTAL).
	if len(t) > 253 {
		return false
	}
	// r-target-strict-ipv4: netip.Is4 — net.ParseIP + To4() != nil lets
	// the IPv4-MAPPED IPv6 shape ("::ffff:10.0.0.1") through an IPv4-only
	// validator (To4 unwraps the mapped form); Is4() is false for Is4In6,
	// the strict answer. The mapped literal is still an IPv6 target.
	if addr, err := netip.ParseAddr(t); err == nil {
		return addr.Is4() // accept IPv4; IPv6 targets are not supported
	}
	if targetRe.MatchString(t) {
		return true
	}
	return validSingleLabel(t)
}
