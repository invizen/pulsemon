package main

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"math/rand"
	"pulsemon/internal/store"
	"time"
)

// finalRecoveryFromWarning reports whether a warning -> up transition is
// the tail of an outage: the warning was entered from error (an alerted
// partial recovery), so this tick sends the final "recovered" alert that
// the silent warning -> up gate (alertableTransition) would otherwise
// swallow — the chat's last word would stay "partial recovery" on a
// sensor that is fully up. up -> warning -> up flapping stays silent: its
// previous event was up -> warning. The check reads the durable events
// log (the current warning -> up row is already committed by the caller,
// so the row before it is the previous transition), which keeps the
// distinction across a process restart between the two transitions.
func (pw *ProbeWorker) finalRecoveryFromWarning(ctx context.Context, id, oldStatus, newStatus string) bool {
	if oldStatus != "warning" || newStatus != "up" {
		return false
	}
	var from, to string
	// ORDER BY id, NOT ts: a backward NTP step (or two events sharing a ts)
	// inverts ts ordering and OFFSET 1 picks the wrong row — the rowid is
	// monotonic for an append-only log. History: docs/DECISIONS.md →
	// n2-clockstep-and-ctx-hygiene.
	err := pw.db.QueryRowContext(ctx, `SELECT from_status, to_status FROM events
		WHERE sensor_id = ? ORDER BY id DESC LIMIT 1 OFFSET 1`, id).Scan(&from, &to)
	if err != nil {
		return false // no prior event (fresh sensor, 24h-purged history): no evidence of an alerted outage
	}
	return from == "error" && to == "warning"
}

// alertMemEntry is the in-memory copy of one alert_state row (see the
// ProbeWorker.alertMem field comment).
type alertMemEntry struct {
	status string
	ts     time.Time
}

// alertStateSelect reads a sensor's durable alert_state row. Seam: tests
// count lookups to pin the in-memory cache in front of it.
var alertStateSelect = func(ctx context.Context, db *store.Store, id string) (string, string, error) {
	var status, ts string
	err := db.QueryRowContext(ctx, "SELECT status, last_ts FROM alert_state WHERE sensor_id = ?", id).Scan(&status, &ts)
	return status, ts, err
}

// markSilentSuppressed records an error transition the silent (DND) gate
// swallowed (MAJOR-1). Guarded by alertMemMu, same map family as alertMem.
// Only transitions the gates WOULD have delivered but for the silent
// window are marked — see shouldMarkSilentSuppressed.
func (pw *ProbeWorker) markSilentSuppressed(id string) {
	pw.alertMemMu.Lock()
	defer pw.alertMemMu.Unlock()
	if pw.silentSuppressed == nil {
		pw.silentSuppressed = map[string]bool{}
	}
	pw.silentSuppressed[id] = true
}

// hasSilentSuppressed reports whether a DND-exit replay is still owed —
// EITHER mark family counts (swallowed outages and pre-window recoveries),
// or recovery-only marks would strand past the scheduler's early return.
// The scheduler uses it to avoid stranding marks after a failed replay read.
// History: docs/DECISIONS.md → silent-replay-retry-batch
func (pw *ProbeWorker) hasSilentSuppressed() bool {
	pw.alertMemMu.Lock()
	defer pw.alertMemMu.Unlock()
	return len(pw.silentSuppressed) > 0 || len(pw.silentRecovered) > 0
}

// shouldMarkSilentSuppressed reports whether a swallowed error transition
// owes a DND-exit replay: an alertable transition, not path-down-blind,
// and the silent window the ONLY gate that swallowed it. Out-of-scope
// sensors and maintenance-era errors were never promised a card —
// replaying them would deliver alerts the operator's own gates excluded.
// History: docs/DECISIONS.md -> m4-silent-replay-gating
func (pw *ProbeWorker) shouldMarkSilentSuppressed(c sensorConfig, oldStatus, newStatus string, canaryBlind bool) bool {
	if newStatus != "error" || canaryBlind || !alertableTransition(oldStatus, newStatus) {
		return false
	}
	s := pw.alertSettings()
	if !s.silent || s.maintenance {
		return false
	}
	return pw.shouldAlert(c.id, c.tags)
}

// markSilentRecovered records a recovery inside a silent window for an
// outage that had ALREADY alerted before the window opened (MAJ-5): the
// operator's last card says "error" for a host that is now healthy, and
// the window-exit edge owes them one "recovered" card — the README
// promises the recovered alert still fires. A NO-OP when the outage
// transition itself was swallowed (silentSuppressed set): nobody was told
// about that outage, and a lone "recovered" card is the exact confusion
// m4-silent-replay-gating exists to prevent.
// History: docs/DECISIONS.md → silent-recovered-replay
func (pw *ProbeWorker) markSilentRecovered(id string) {
	pw.alertMemMu.Lock()
	defer pw.alertMemMu.Unlock()
	if pw.silentSuppressed[id] {
		return
	}
	if pw.silentRecovered == nil {
		pw.silentRecovered = map[string]bool{}
	}
	pw.silentRecovered[id] = true
}

// handoffSilentDrops records transitions that a DND-only silence window
// swallowed while they were still queued (storm, delayed retry, or the
// per-sensor FIFO) for replay at the window's exit edge — the same
// contract deliverCanaryDigest applies to still-down sensors. Without
// the handoff a queued outage/recovery that crosses a DND start is
// permanently dropped and the chat stays on stale state. Maintenance and
// canary silences own their own semantics (maintenance: no replay by
// design; canary: the digest handoff covers path-down), so the handoff
// fires only when silent is the SOLE gate.
// History: docs/DECISIONS.md → dnd-queued-transition-handoff
func (pw *ProbeWorker) handoffSilentDrops(ids []string, outage bool) {
	s := pw.alertSettings()
	if !s.silent || s.maintenance || s.canarySilent {
		return
	}
	for _, id := range ids {
		if outage {
			pw.markSilentSuppressed(id)
		} else {
			pw.markSilentRecovered(id)
		}
	}
}

// shouldMarkSilentRecovered reports whether an up transition inside a
// silent window owes a recovery replay: error→up (or the final
// warning→up leg of error→warning→up), not path-down-blind, silent window
// the only gate, in scope. Whether the outage itself was alerted is
// markSilentRecovered's no-op — a swallowed outage owes nothing.
// History: docs/DECISIONS.md → silent-recovered-replay
func (pw *ProbeWorker) shouldMarkSilentRecovered(ctx context.Context, c sensorConfig, oldStatus, newStatus string, canaryBlind bool) bool {
	if newStatus != "up" || canaryBlind {
		return false
	}
	if oldStatus != "error" && !pw.finalRecoveryFromWarning(ctx, c.id, oldStatus, newStatus) {
		return false
	}
	s := pw.alertSettings()
	if !s.silent || s.maintenance {
		return false
	}
	return pw.shouldAlert(c.id, c.tags)
}

// canaryUntold maintains the path-down "untold" mark and reports whether the
// current transition is a recovery whose outage was swallowed by a blind
// window. error while blind → mark it (the outage card was swallowed). error
// while not blind → clear it (a normal outage alerts). any other status →
// return the mark, and clear it once the sensor is up. The doProbe alert gate
// uses !untold to suppress the recovery card for a sensor nobody was told
// went down; canaryExit clears the marks for digest-listed still-down sensors.
// History: docs/DECISIONS.md → canary-untold-recovery
func (pw *ProbeWorker) canaryUntold(id, newStatus string, canaryBlind bool) bool {
	pw.alertMemMu.Lock()
	defer pw.alertMemMu.Unlock()
	switch {
	case newStatus == "error" && canaryBlind:
		if pw.canaryUntoldMarks == nil {
			pw.canaryUntoldMarks = map[string]bool{}
		}
		pw.canaryUntoldMarks[id] = true
		return false
	case newStatus == "error":
		delete(pw.canaryUntoldMarks, id)
		return false
	default:
		marked := pw.canaryUntoldMarks[id]
		if newStatus == "up" {
			delete(pw.canaryUntoldMarks, id)
		}
		return marked
	}
}

// dropCanaryUntold clears a sensor's untold mark (sensor removed, or the
// digest named it still-down). History: docs/DECISIONS.md → canary-untold-recovery
func (pw *ProbeWorker) dropCanaryUntold(id string) {
	pw.alertMemMu.Lock()
	delete(pw.canaryUntoldMarks, id)
	pw.alertMemMu.Unlock()
}

// replaySilentSuppressed replays the error transitions the silent gate
// swallowed when a DND window ends (MAJOR-1): with realert_min=0 there is
// no cadence to fall back on, and the transition already happened, so the
// window-exit edge (schedReconcileSilent) is the only honest place left.
// Sensors still in error are re-offered through the normal sendAlert path
// (stormAdmit inside sendWebhook coalesces overflow into a summary);
// sensors that recovered during the window get nothing UNLESS their outage
// alerted before the window opened (MAJ-5: the silentRecovered family owes
// one "recovered" card — the chat must not say "error" for a healthy host
// indefinitely) — a lone "recovered" card for a SWALLOWED outage is the
// exact confusion this fixes in reverse. Marks drain on replay: a second
// exit edge (window flapping) must not re-offer the same outage.
//
// The reads run FIRST and the marks drain only after they succeed: a
// failed read must not lose the marks (the outage alerts would never
// replay). Each send passes the unified fire-time gate
// (alertRetryMayFire: active, still error, alerts enabled, routing scope)
// and stamps alert_state BEFORE sending — an unstamped replay leaves the
// row at the pre-outage stamp and the next tick's interval check reads
// "elapsed" (a double alert one tick after the replay card). The delivery
// outcome is honored: transient failures get one delayed re-offer (the
// live error path's scheduleErrorRetry), permanent refusals are logged.
// History: docs/DECISIONS.md -> m4-silent-replay-gating
func (pw *ProbeWorker) replaySilentSuppressed(ctx context.Context) {
	if pw.db == nil {
		return
	}
	// A stale silent snapshot must not drain marks into a gate that rejects
	// every send. Keep them for the next scheduler tick instead.
	// History: docs/DECISIONS.md → silent-replay-retry-batch.
	if pw.alertSettings().silent || !pw.alertsEnabled() {
		return
	}
	pw.alertMemMu.Lock()
	seen := map[string]bool{}
	ids := make([]string, 0, len(pw.silentSuppressed)+len(pw.silentRecovered))
	for id := range pw.silentSuppressed {
		ids = append(ids, id)
		seen[id] = true
	}
	for id := range pw.silentRecovered {
		if !seen[id] {
			ids = append(ids, id)
			seen[id] = true
		}
	}
	recoveredMarked := make(map[string]bool, len(pw.silentRecovered))
	for id := range pw.silentRecovered {
		recoveredMarked[id] = true
	}
	pw.alertMemMu.Unlock()
	if len(ids) == 0 {
		return
	}
	statuses, err := pw.db.SensorStatusesFor(ctx, ids)
	if err != nil {
		log.Printf("silent-replay: status read failed: %v", err)
		return // marks stay: a later scheduler tick retries
	}
	names, errN := pw.db.SensorNamesFor(ctx, ids)
	targets, errT := pw.db.SensorTargetsFor(ctx, ids)
	if errN != nil || errT != nil {
		log.Printf("silent-replay: name/target read failed: %v %v", errN, errT)
		return // marks stay
	}
	// Batch the fire-time state and routing reads too. The caller's ctx is
	// essential here: pw.stopCtx belongs to delivery shutdown, not to this
	// scheduler-owned replay. State/status failures stay fail-closed; tags
	// retain the unified gate's fail-open behavior.
	// History: docs/DECISIONS.md → silent-replay-retry-batch.
	states, errS := pw.db.SensorStatesFor(ctx, ids)
	if errS != nil {
		log.Printf("silent-replay: state read failed: %v", errS)
		return // marks stay
	}
	// (external review): only "tags" scope consults tags — skip the batch
	// read otherwise (wasted work + the fail-open error path leaked
	// ID-excluded sensors past the routing filter).
	// History: docs/DECISIONS.md → scope-gated-tag-reads
	scope := pw.alertSettings().scope
	var tags map[string][]string
	var errG error
	if scope == "tags" {
		tags, errG = pw.db.SensorTagsFor(ctx, ids)
		if errG != nil {
			log.Printf("silent-replay: tag read failed (fail open): %v", errG)
			tags = nil
		}
	}
	// MINOR (external review, accepted risk): the marks drain below BEFORE
	// the per-sensor setAlertState stamp, so a TRANSIENT stamp failure
	// (SQLITE_BUSY on the INSERT) drops the mark and the owed realert_min=0
	// alert is never sent. The read-failure path above retains marks; this is
	// the write-failure sibling. The correct fix is a setAlertState twin that
	// distinguishes "deleted" (RowsAffected==0, the INSERT..SELECT matched no
	// sensor row) from a transient write error and re-marks on the latter -
	// but ProbeExecContext has no test seam, so that path cannot be pinned
	// behaviorally. The window is narrow (ProbeWriteTimeout + serialized
	// writes, low sensor count) and affects only realert_min=0 sensors.
	// History: docs/DECISIONS.md → silent-replay-drain-mark-accepted.
	// Required reads succeeded: drain the marks now — only the ids read (a
	// mark added concurrently during the reads survives).
	pw.alertMemMu.Lock()
	for _, id := range ids {
		delete(pw.silentSuppressed, id)
		delete(pw.silentRecovered, id)
	}
	pw.alertMemMu.Unlock()
	n := 0
	for _, id := range ids {
		st, ok := statuses[id]
		if !ok {
			continue // deleted during the window: nothing owed
		}
		// Fire-time gate from the batched snapshots: paused / mid-delete,
		// maintenance-silenced, or out-of-scope sensors get nothing.
		// History: docs/DECISIONS.md → silent-replay-retry-batch.
		state, stateOK := states[id]
		if !stateOK || state != "active" || !pw.alertsEnabled() {
			continue
		}
		// (external review): scope-gated like alertRetryMayFire — only
		// "tags" consults the tag batch.
		// History: docs/DECISIONS.md → scope-gated-tag-reads
		if scope == "tags" {
			if errG == nil && !pw.shouldAlert(id, tags[id]) {
				continue
			}
		} else if !pw.shouldAlert(id, nil) {
			continue
		}
		name, target := names[id], targets[id]
		if st == "error" {
			// Swallowed outage (or a re-error after a recovery mark):
			// oldState "up" — the card reads as a fresh outage alert,
			// which is what the operator never got. The real pre-outage
			// status is not recoverable from the marks, and the direction
			// (error) is what the card renders. Stamp BEFORE sending
			// (m4-realert-persist-before-send): a failed write leaves
			// last_ts stale, so sending anyway double-alerts on the next
			// tick.
			if !pw.setAlertState(ctx, id, "error", time.Now().UTC()) {
				continue // deleted or write failed: no stamp, no send
			}
			pw.launchAlert(func() {
				out := pw.sendAlert(id, name, target, "up", "error", 0)
				if out == deliveryPermanent {
					log.Printf("silent-replay: sensor %s alert failed permanently on every provider; not retrying", logSafe(id))
				}
				if !pw.shouldRetryDelivery(out) {
					return
				}
				pw.scheduleErrorRetry(id, name, target, "up", "error", 0)
			})
			n++
			continue
		}
		if st == "up" && recoveredMarked[id] {
			// MAJ-5: the outage alerted before the window and the sensor
			// recovered inside it — the chat owes one "recovered" card
			// (README's promise). Stamp BEFORE sending — same discipline
			// as the outage replay.
			if !pw.setAlertState(ctx, id, "up", time.Now().UTC()) {
				continue // deleted or write failed: no stamp, no send
			}
			pw.launchAlert(func() {
				out := pw.sendAlert(id, name, target, "error", "up", 0)
				if out == deliveryPermanent {
					log.Printf("silent-replay: sensor %s recovery alert failed permanently on every provider; not retrying", logSafe(id))
				}
				if !pw.shouldRetryDelivery(out) {
					return
				}
				pw.scheduleRecoveryRetry(id, name, target, "error", "up", 0)
			})
			n++
		}
		// Recovered without a mark (the outage was swallowed — nobody was
		// told), or now in warning: nothing owed.
	}
	if n > 0 {
		log.Printf("silent-replay: replayed %d DND-suppressed outage alert(s)", n)
	}
}

// maybeRealert re-notifies while a sensor stays in the same non-up state,
// at most once per re-alert interval (default 30 min). The state read goes
// through the in-memory alert-state copy first: a steady non-up sensor hits
// no SELECT at all, and the DB row remains the durable copy (re-read on
// miss: fresh process, deleted/evicted id). A valid re-read STAMPS the
// in-memory copy, so the miss happens at most once per sensor per process
// — without that stamp, the early-return paths below (alert-once-only,
// interval not elapsed) never write, and a cold cache would re-query
// SQLite on every tick for the whole re-alert interval.
func (pw *ProbeWorker) maybeRealert(ctx context.Context, c sensorConfig, status string, rttMs float64) {
	now := time.Now().UTC()
	var lastStatus string
	var lastT time.Time // in-memory hit: the stamp IS a time.Time — no FormatTS→parse round-trip
	pw.alertMemMu.Lock()
	mem, inMem := pw.alertMem[c.id]
	pw.alertMemMu.Unlock()
	if inMem {
		lastStatus, lastT = mem.status, mem.ts
	} else {
		ls, lt, err := alertStateSelect(ctx, pw.db, c.id)
		if err != nil {
			// Only a genuinely MISSING row (sql.ErrNoRows) seeds: there is
			// no durable state for this sensor, and stamping "now" is the
			// correct first write. Any other error is transient (BUSY,
			// I/O, deadline) — seeding would reset the re-alert clock and
			// suppress an imminent re-alert, so return without touching
			// state; the next tick retries the read.
			if errors.Is(err, sql.ErrNoRows) {
				pw.setAlertState(ctx, c.id, status, now)
			}
			return
		}
		// Parse ONCE: the mem stamp and the interval check below share
		// this single result (the miss path used to pay a second parse
		// of the same text). Unparseable last_ts leaves lastT zero —
		// the interval check treats a zero stamp as "seed fresh state",
		// preserving the old parse-failure behavior.
		var parsedT time.Time
		if t, perr := parseTSForRealert(lt); perr == nil {
			parsedT = t
			// Stamp the in-memory copy so steady ticks hit no SELECT (see
			// the function doc).
			pw.alertMemMu.Lock()
			if pw.alertMem == nil {
				pw.alertMem = make(map[string]alertMemEntry)
			}
			// r-alertmem-ctx-guard: a cancelled ctx means the sensor's
			// loop is going away and Remove(id) has run (or is about
			// to) — writing the stamp back would resurrect a ghost
			// entry for a dead sensor. The check sits under the same
			// lock Remove takes, so it is atomic against that path.
			if ctx.Err() == nil {
				pw.alertMem[c.id] = alertMemEntry{status: ls, ts: t}
			}
			pw.alertMemMu.Unlock()
		}
		lastStatus, lastT = ls, parsedT
	}
	if lastStatus != status {
		pw.setAlertState(ctx, c.id, status, now)
		return
	}
	if pw.realertMin() == 0 {
		// 0 = "alert once only": no periodic re-alerts while the sensor
		// stays in the same non-up state. (Without this guard the
		// interval check below degenerates to "elapsed < 0", i.e. a
		// re-alert fired on EVERY probe tick.) State transitions and
		// recoveries still alert via doProbe.
		return
	}
	t := lastT
	if t.IsZero() { // zero stamp = unparseable/absent last_ts: seed fresh state (the old parse-failure path)
		pw.setAlertState(ctx, c.id, status, now)
		return
	}
	if now.Sub(t) < time.Duration(pw.realertMin())*time.Minute {
		return
	}
	// Gate FIRST, stamp second: an out-of-scope sensor (maintenance,
	// routing) must not write SQLite every realert_min, and a fresh
	// stamp delays its first in-scope re-alert by up to realert_min.
	// The stamp-before-send invariant below (m4-realert-persist-before-
	// send) is preserved for every sensor that actually alerts.
	// A sustained error re-alerts on its own schedule (error -> error is
	// not a transition); only the maintenance + routing gates apply.
	// History: docs/DECISIONS.md -> m-batch-20261214-m22-gate-before-stamp.
	if !pw.alertGates(c) {
		return
	}
	// stamp BEFORE sending and only send when the stamp persisted. A
	// failed write (SQLITE_BUSY, disk full, read-only FS) leaves last_ts
	// stale, so sending anyway re-alerts again on the very next tick
	// (duplicate on a transient error, a per-tick flood on a sustained
	// one — realert_min ignored). Bail and retry next tick instead; also
	// covers a sensor deleted mid-tick (rowsAffected == 0).
	// History: docs/DECISIONS.md → m4-realert-persist-before-send
	if !pw.setAlertState(ctx, c.id, status, now) {
		return
	}
	pw.launchAlert(func() {
		switch out := pw.sendRealert(c.id, c.name, c.target, status, rttMs); {
		case pw.shouldRetryDelivery(out):
			pw.scheduleAlertRetry(c.id, status, now) // transient failure everywhere: try again soon, not in 30 min
		case out == deliveryPermanent:
			// every provider refused permanently (535 bad
			// credentials, 401/403/404, ...). Backdating the stamp
			// would re-send it every ~minute; the stamp already
			// written above keeps it on the realert_min cadence.
			log.Printf("alert: re-alert for sensor %s failed permanently on every provider; not retrying until the next re-alert interval", logSafe(c.id))
		}
	})
}

// setAlertState upserts a sensor's alert state on the capped probe-write
// handle (ProbeExecContext): it is on the probe hot path (doProbe,
// maybeRealert), and a stalled writer must park the sensor loop for at
// most store.ProbeWriteTimeout, not the main pool's 15s busy_timeout — the
// same capping rationale as the probe INSERT.
//
// The INSERT is guarded by SELECTing the sensor id: for a sensor deleted
// concurrently, the SELECT yields no row and nothing is written, so alert
// state can never be resurrected for a deleted sensor (the guard is
// explicit and self-contained; the alert_state FK is also enforced —
// schema ON DELETE CASCADE + DSN foreign_keys(1), see store.NewStore). The
// write error is NOT swallowed: a failed upsert is logged and the in-
// memory copy is deliberately NOT stamped, so the durable row stays
// authoritative and the next tick's maybeRealert re-reads it (cache miss),
// sees the status mismatch, and retries — a transient DB failure
// self-heals; a sustained one leaves a log trail instead of silently
// resetting re-alert timing on the next restart.
//
// The in-memory stamp is gated on RowsAffected > 0: a guard that matched
// no sensor row (concurrent delete) writes nothing, and stamping would
// leave a ghost alertMem entry. For a live sensor the SELECT yields
// exactly one row (identical to a plain upsert), and the statement is
// atomic, so there is no delete/upsert TOCTOU.
//
// Returns true iff the row was durably written (err == nil && rowsAffected
// > 0); maybeRealert gates the re-alert send on it.
func (pw *ProbeWorker) setAlertState(ctx context.Context, id, status string, ts time.Time) bool {
	res, err := pw.db.ProbeExecContext(ctx, `INSERT INTO alert_state (sensor_id, status, last_ts)
		SELECT id, ?, ? FROM sensors WHERE id = ?
		ON CONFLICT(sensor_id) DO UPDATE SET status = excluded.status, last_ts = excluded.last_ts`,
		status, store.FormatTS(ts), id)
	if err != nil {
		log.Printf("alert: failed to persist alert_state for %s: %v", logSafe(id), err) // s-logsafe-consistency
		return false
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		// The guard matched no sensor row (concurrent delete): nothing
		// was written, so no in-memory copy is stamped either.
		return false
	}
	// Write-through so the in-memory copy mirrors the durable row (it is
	// seeded from writes, re-read from the DB only on miss).
	pw.alertMemMu.Lock()
	if pw.alertMem == nil {
		pw.alertMem = make(map[string]alertMemEntry)
	}
	pw.alertMem[id] = alertMemEntry{status: status, ts: ts}
	pw.alertMemMu.Unlock()
	return true
}

// alertRetryAfter is how soon a re-alert is retried after every provider
// failed (instead of waiting out the full re-alert interval). A var for tests.
var alertRetryAfter = time.Minute

// scheduleAlertRetry backdates alert_state.last_ts so the sustained-error
// re-alert path (maybeRealert) fires again in about alertRetryAfter. It is a
// no-op for "alert once only" (realert_min = 0), and only touches the row if it
// is still tracking the same status (a sensor that recovered meanwhile keeps
// its newer state). The in-memory copy is backdated with it (write-through,
// same status guard): maybeRealert reads alertMem first, so a DB-only
// backdate would be invisible and the ~1-minute retry would never fire.
func (pw *ProbeWorker) scheduleAlertRetry(id, status string, expectedTS time.Time) {
	// on shutdown, don't backdate alert_state right before db.Close() —
	// the process is going away, and the write would race the close.
	if pw.stopCtx.Err() != nil {
		return
	}
	// Maintenance silences alerts AND re-stamps every row
	// (ResetAlertStates rides the toggle): a stale in-flight sendRealert
	// completing after that must not backdate the newer stamps — bail on
	// the same gate the send path uses.
	// History: docs/DECISIONS.md ->
	// m-batch-20261214-m15-stale-retry-guard.
	if !pw.alertsEnabled() {
		return
	}
	m := pw.realertMin()
	if m == 0 {
		return
	}
	// jitter the backdate so a mass failure (N sensors drop at once)
	// does not re-alert in lockstep — the zero-jitter herd hammered the
	// providers at one instant. retryJitter adds 0-50% of the base, so
	// each sensor's ~1-minute retry is spread over ~1-1.5 minutes.
	back := time.Duration(m)*time.Minute - retryJitter(alertRetryAfter)
	if back < 0 {
		back = 0
	}
	backdated := time.Now().UTC().Add(-back)
	// ExecContext on stopCtx: the entry check above cannot cover a cancel
	// landing MID-statement — a write racing db.Close() is exactly what the
	// stopCtx ExecContext guards against: it aborts the write mid-statement.
	// The last_ts guard makes the backdate conditional on the stamp this
	// retry was scheduled FOR: a newer stamp (ResetAlertStates, a fresh
	// error transition during the ~57s retry window) wins — without it a
	// stale in-flight sendRealert backdates a brand-new outage or the
	// maintenance reset. History: docs/DECISIONS.md ->
	// m-batch-20261214-m15-stale-retry-guard.
	res, err := pw.db.ExecContext(pw.stopCtx, `UPDATE alert_state SET last_ts = ? WHERE sensor_id = ? AND status = ? AND last_ts = ?`,
		store.FormatTS(backdated), id, status, store.FormatTS(expectedTS))
	if err != nil {
		// a swallowed write error leaves the sensor on the full
		// re-alert interval with nothing in the log to say why (setAlertState
		// logs its own). A shutdown abort (stopCtx cancelling the statement)
		// is the expected shutdown-abort path, not a fault — stay quiet for it.
		if pw.stopCtx.Err() == nil {
			log.Printf("alert: failed to schedule retry for %s: %v", logSafe(id), err) // s-logsafe-consistency
		}
		return
	}
	if n, _ := res.RowsAffected(); n > 0 {
		pw.alertMemMu.Lock()
		if cur, ok := pw.alertMem[id]; ok && cur.status == status && cur.ts.Equal(expectedTS) {
			cur.ts = backdated
			pw.alertMem[id] = cur
		}
		pw.alertMemMu.Unlock()
	}
}

// recoveryRetryDelay is how long to wait before re-offering a recovery
// alert whose first delivery failed. It mirrors
// alertRetryAfter (the error direction re-alerts ~1m later), so both
// directions get their second chance on the same cadence. A var so tests
// can shorten it.
var recoveryRetryDelay = time.Minute

// retryJitter spreads a mass-retry herd: N dropped alerts scheduled at the
// same instant must not re-fire in lockstep a minute later (a second
// thundering herd). Upward-only [base, 1.5×base] — 60..90s at the
// production 1m base. The floor stays at base: the FIFO budget invariant
// (TestInFifoRetryBudgetUnderRecoveryRetryDelay) checks the worst in-band
// job against recoveryRetryDelay, so a sub-base jitter would re-open the
// permanent-drop window it closes.
func retryJitter(base time.Duration) time.Duration {
	if base < 2*time.Millisecond {
		return base
	}
	return base + time.Duration(rand.Int63n(int64(base)/2))
}

// alertRetryMayFire is the UNIFIED fire-time gate for both delayed alert
// retries: the sensor must still be ACTIVE (not paused, not mid-
// delete), still in newStatus (a flap-back means the newer transition
// owns the chat), alerts must still be enabled (maintenance), and the
// sensor's CURRENT tags must still be in routing scope (the scope check, now
// symmetric across both directions — scheduleErrorRetry used to omit it).
// The state+status check is ONE query so a paused or mid-delete sensor
// cannot pass on a matching status alone (the old currentStatus read
// neither state, and its in-memory fast path could not see state at all).
// Fail-closed on a state/status read error (matches the old guard); the
// tags read fails OPEN (a missed recovery is worse than a spurious one —
// the same fail-open call the storm summary makes). History: docs/DECISIONS.md
// → m12-alert-retry-fire-gate
func (pw *ProbeWorker) alertRetryMayFire(id, newStatus string) bool {
	return pw.alertRetryGate(id, newStatus) == retryGateAllow
}

// retryGateVerdict is WHY a delayed retry may not fire: a drop verdict
// (sensor gone, paused, flapped back, out of scope) must NOT hand off
// to the DND replay sets — only a transition swallowed by DND ALONE is
// owed a replay, and a ghost mark from a drop verdict fires a bogus
// card at the DND exit edge. History: docs/DECISIONS.md ->
// retry-gate-dnd-sole-handoff
type retryGateVerdict int

const (
	retryGateAllow retryGateVerdict = iota
	retryGateDrop
	retryGateSilenced
)

// alertRetryGate is the verdict form of alertRetryMayFire: the checks
// run active/status/scope FIRST and alertsEnabled LAST, so "silenced"
// means DND is the SOLE gate that suppressed the retry (the boolean
// false-set is identical — only the reason differs). History:
// docs/DECISIONS.md -> retry-gate-dnd-sole-handoff, m12-alert-retry-fire-gate
func (pw *ProbeWorker) alertRetryGate(id, newStatus string) retryGateVerdict {
	if pw.db == nil {
		return retryGateDrop
	}
	var state, status string
	if err := pw.db.QueryRowContext(pw.stopCtx,
		`SELECT state, status FROM sensors WHERE id = ?`, id).Scan(&state, &status); err != nil {
		return retryGateDrop
	}
	if state != "active" || status != newStatus {
		return retryGateDrop
	}
	// (external review): only "tags" scope consults tags — under
	// "all"/"sensors" the read is wasted work AND its fail-open error
	// path leaked ID-excluded sensors past the routing filter. Evaluate
	// the tag-independent scopes with nil tags; "tags" keeps the
	// documented fail-open (a missed recovery is worse than a spurious one).
	// History: docs/DECISIONS.md → scope-gated-tag-reads
	if pw.alertSettings().scope == "tags" {
		if tags, err := pw.db.SensorTags(pw.stopCtx, id); err == nil && !pw.shouldAlert(id, tags) {
			return retryGateDrop
		}
	} else if !pw.shouldAlert(id, nil) {
		return retryGateDrop
	}
	if !pw.alertsEnabled() {
		return retryGateSilenced
	}
	return retryGateAllow
}

// scheduleRecoveryRetry re-offers a recovery / partial-recovery alert
// (error -> up, error -> warning) whose first delivery failed — dropped on
// a full per-sensor FIFO during provider degradation, or every provider
// down. The error direction self-heals through scheduleAlertRetry + the
// re-alert tick; recovery has NO such path: setAlertState has already
// stamped "up" and maybeRealert only runs on sustained-error ticks, so a
// dropped recovery is permanently lost — the chat's last word for a sensor
// that is UP stays "error" without this.
//
// Contract:
//   - Called from inside a launchAlert goroutine (the caller holds an
//     alertWG count), so this Add is never the counter-0 Add-concurrent-
//     with-Wait case — same discipline as armStormFlushLocked.
//   - The delay is watched on stopCtx, so StopAlerts aborts a pending
//     retry immediately and DrainAlerts never waits out the full delay.
//   - Guarded at FIRE time by alertRetryMayFire (the unified gate): a
//     sensor that flapped back, was paused, is mid-delete, entered
//     maintenance, or left routing scope during the delay must not
//     receive a stale "recovered" line (the per-sensor FIFO orders the
//     queue, not the delayed re-entry).
//   - Exactly one retry. A second failure is logged: the sensor's state
//     rows are correct, only the notification is lost, and an endless
//     retry loop against a dead provider is worse.
func (pw *ProbeWorker) scheduleRecoveryRetry(id, name, target, oldStatus, newStatus string, rttMs float64) {
	// Capture the delay BEFORE spawning: the repo's -race rule forbids
	// reading a package var (tests swap it) inside the goroutine — the
	// retry outlives the test's restore, and the unsynchronized read/write
	// is a data race the detector flags (same discipline as enqueueAlert,
	// which passes its alertGateIdle window as a parameter). The jitter is drawn here
	// too: a mass recovery schedules N retries at one instant, and they
	// must not re-fire in lockstep (see retryJitter).
	delay := retryJitter(recoveryRetryDelay)
	pw.launchAlert(func() {
		select {
		case <-time.After(delay):
		case <-pw.stopCtx.Done():
			return
		case <-pw.retrySleepCtx.Done():
			return
		}
		switch pw.alertRetryGate(id, newStatus) {
		case retryGateDrop:
			return // flapped back, paused, mid-delete, or out of scope
		case retryGateSilenced:
			// DND-only swallow: hand off for the exit-edge replay
			// (dnd-queued-transition-handoff). Drop verdicts must NOT
			// hand off — a ghost mark fires a bogus card at DND exit.
			// History: docs/DECISIONS.md -> retry-gate-dnd-sole-handoff
			pw.handoffSilentDrops([]string{id}, newStatus == "error")
		}
		if out := pw.sendAlert(id, name, target, oldStatus, newStatus, rttMs); out != deliveryOK {
			log.Printf("alert: recovery retry for sensor %s failed again (%s); notification dropped (state rows are correct)", logSafe(id), out) // s-logsafe-consistency
		}
	})
}

// scheduleErrorRetry gives a failed INITIAL up->error transition a
// dedicated jittered one-shot retry, independent of realert_min.
// The recovery direction has scheduleRecoveryRetry; the error
// direction routed through scheduleAlertRetry, which returns
// immediately when realert_min==0 ("alert once only"), silently
// losing the outage alert on any brief egress failure. Symmetric with
// scheduleRecoveryRetry: BOTH run the unified alertRetryMayFire gate at
// fire time (state=active, status==newStatus, alerts enabled, routing
// scope), so a flap-back, a pause, a mid-delete, a maintenance
// window, or a routing change suppresses the stale line.
func (pw *ProbeWorker) scheduleErrorRetry(id, name, target, oldStatus, newStatus string, rttMs float64) {
	delay := retryJitter(recoveryRetryDelay)
	pw.launchAlert(func() {
		select {
		case <-time.After(delay):
		case <-pw.stopCtx.Done():
			return
		case <-pw.retrySleepCtx.Done():
			return
		}
		switch pw.alertRetryGate(id, newStatus) {
		case retryGateDrop:
			return // flapped back, paused, mid-delete, or out of scope
		case retryGateSilenced:
			// DND-only swallow: hand off for the exit-edge replay
			// (dnd-queued-transition-handoff). Drop verdicts must NOT
			// hand off — a ghost mark fires a bogus card at DND exit.
			// History: docs/DECISIONS.md -> retry-gate-dnd-sole-handoff
			pw.handoffSilentDrops([]string{id}, newStatus == "error")
		}
		if out := pw.sendAlert(id, name, target, oldStatus, newStatus, rttMs); out != deliveryOK {
			log.Printf("alert: error retry for sensor %s failed again (%s); notification dropped (state rows are correct)", logSafe(id), out) // s-logsafe-consistency
		}
	})
}

// realertMin returns the re-alert interval in minutes from the SNAPSHOT.
// 0 means alert once only (no re-alerts). Default 30. Lock-free: a DB
// hiccup can no longer read realert_min as "" and reset the interval to the
// 30-min default mid-storm.
func (pw *ProbeWorker) realertMin() int {
	return pw.alertSettings().realertMin
}

// ResetAlertStates stamps every tracked sensor's alert_state to now, so
// sensors already in a bad state do not immediately re-alert right after
// maintenance mode is turned off. The in-memory copies are stamped with the
// same instant (write-through): maintenance pauses sensors, so no probe tick
// refreshes alertMem while paused — a stale pre-maintenance mem.ts would
// survive to the first post-maintenance tick and re-alert immediately. A DB
// error is logged but the memory stamp is KEPT: the in-run behavior (no
// immediate re-alert after maintenance ends) is the point of this function;
// a durable-row miss after a restart only re-exposes the pre-reset timing,
// never a wrong state.
func (pw *ProbeWorker) ResetAlertStates() {
	now := time.Now().UTC()
	if _, err := pw.db.Exec(`UPDATE alert_state SET last_ts = ?`, store.FormatTS(now)); err != nil {
		log.Printf("alert: failed to reset alert_state rows: %v", err)
	}
	pw.alertMemMu.Lock()
	for id, entry := range pw.alertMem {
		entry.ts = now
		pw.alertMem[id] = entry
	}
	pw.alertMemMu.Unlock()
}

// parseTSForRealert reads an alert_state.last_ts back into a time.Time for
// the re-alert interval check. It accepts BOTH formats this column has held:
// the new RFC3339Nano writer output (fractional seconds) and the integer-
// second rows older versions stored. Verified: stdlib time.Parse accepts a
// fractional string under the RFC3339Nano layout and an integer-second string
// under the same layout, so one layout covers both.
func parseTSForRealert(ts string) (time.Time, error) {
	return time.Parse(time.RFC3339Nano, ts)
}
