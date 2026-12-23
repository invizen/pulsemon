// Scheduled windows: recurring windows that drive the EXISTING
// maintenance-mode transitions, plus SCHEDULED SILENT TIME — silent
// windows (purpose "silent") never touch the mode; they set the derived
// silent_active setting that mutes alert DELIVERY while probes, status
// transitions, and event logging keep running. The reconciler is idempotent
// and manual-wins: it enters at a window's start only when the mode is OFF,
// and leaves at the last window's end only when the SCHEDULER owns the
// mode (maintenance_source = "sched:<window id>"). A manual toggle always
// wins — mode ON with a "manual" source is never touched, and a manual
// leave mid-window makes the window end a no-op. Overlaps need no
// bookkeeping: every pass keys off the ACTIVE SET (enter once, leave when
// no window is active). Sensors paused before a window are outside the
// snapshot, so they stay paused after it — the store transitions own that
// contract; the scheduler changes none of it.
package main

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"slices"
	"strconv"
	"strings"
	"time"

	"pulsemon/internal/store"
)

const (
	// maintSchedTick is the reconcile cadence. A window is entered within
	// one tick of its start and left within one tick of its end; the
	// cadence bounds both delays and the cost of a tick (two settings
	// reads + at most one transition transaction).
	maintSchedTick = 30 * time.Second

	// maintSourceSetting records WHO owns the current maintenance mode:
	// "manual" (the operator's Pause/Resume) or "sched:<window id>" (the
	// reconciler). The reconciler leaves a mode only when it owns it; the
	// manual settings path stamps "manual" on enter and clears it on
	// leave (applySettingsTx in api_settings.go). An empty value means
	// "nobody owns it" (mode off).
	maintSourceSetting = "maintenance_source"

	// maintDismissedAtSetting records when the operator last manually left
	// maintenance (unix seconds). The reconciler must not re-enter an
	// occurrence that was already running at the dismissal ("manual always
	// wins" — the scheduler realizes it's already unpaused); a LATER
	// occurrence enters normally. Stamped by the manual leave path in
	// applySettingsTx; cleared when no window is active.
	maintDismissedAtSetting = "maintenance_dismissed_at"

	// silentActiveSetting is the DERIVED "a silent window is active right
	// now" flag ("1" / ""): scheduled silent time keeps probes running and
	// mutes alert delivery via the alert-settings snapshot (silent_active
	// is read by loadAlertSettings). Purely derived state — recomputed
	// from the window table every tick — so a crash mid-window self-heals
	// on the boot pass; nothing else writes it.
	silentActiveSetting = "silent_active"
)

// activeOccurrence returns the start instant of the window occurrence
// covering local time t, if any. A window spans [StartMin, StartMin+DurMin)
// minutes from midnight ON ITS DAY, measured in ELAPSED time: candidate
// start instants are built with time.Date in t.Location() for today and
// yesterday (a span ≤ 1440 min cannot reach further back), and coverage is
// start <= t < start + DurMin minutes elapsed — EXCEPT a DurMin of 1440,
// which spans wall-clock day-to-day (to the same minute the NEXT day):
// elapsed arithmetic on a 25-hour fall-back day leaves the last hour
// uncovered and on a 23-hour spring-forward day leaks an hour into the
// next day, breaking the invariant below. Wall-clock minute arithmetic
// skipped a window whose minutes do not exist on a spring-forward night and
// double-fires or splits one across a fall-back night; elapsed arithmetic
// fires each window exactly once (a non-existent start normalizes forward —
// time.Date's documented behavior — and a midnight-spanning end simply
// lands in the next real hour). Weekly windows only consider their
// configured days; a DurMin of 1440 is active at every instant of a
// configured day — daily: every day; weekly: NOT "always".
//
// This is the single source of truth for "when did this occurrence start":
// windowActiveAt and the dismissal check both derive from it, so the
// wall-clock construction can never drift from the elapsed-time arithmetic
// again. The former occurrenceStart built the start as midnight plus
// StartMin ELAPSED minutes — on a spring-forward day that is an hour off
// time.Date's wall-clock start for any window starting after 02:00, so the
// dismissal check saw a "newer" occurrence and re-entered maintenance over
// the operator's manual resume. AddDate (not Add(-24h)) keeps the calendar
// arithmetic DST-safe.
// History: docs/DECISIONS.md -> m-batch-20261214-m10-dst-elapsed, dst-occurrence-single-source.
func activeOccurrence(w store.MaintWindow, t time.Time) (time.Time, bool) {
	// A corrupt repeat kind is not an implicit daily window.
	// History: docs/DECISIONS.md -> m13-maintwin-schedule-validation.
	switch w.Repeat {
	case "daily", "weekly":
	default:
		return time.Time{}, false
	}
	dur := time.Duration(w.DurMin) * time.Minute
	for _, off := range [2]int{0, -1} {
		day := t.AddDate(0, 0, off)
		if w.Repeat == "weekly" && !slices.Contains(w.Days, int(day.Weekday())) {
			continue
		}
		start := time.Date(day.Year(), day.Month(), day.Day(), w.StartMin/60, w.StartMin%60, 0, 0, t.Location())
		end := start.Add(dur)
		if w.DurMin == 1440 {
			// Full-day: wall-clock midnight-to-midnight (same StartMin the
			// next day), so a fall-back day's extra hour stays covered and a
			// spring-forward day's missing hour does not leak into the next.
			end = time.Date(day.Year(), day.Month(), day.Day()+1, w.StartMin/60, w.StartMin%60, 0, 0, t.Location())
		}
		if !t.Before(start) && t.Before(end) {
			return start, true
		}
	}
	return time.Time{}, false
}

// windowActiveAt reports whether window w covers local time t.
func windowActiveAt(w store.MaintWindow, t time.Time) bool {
	_, ok := activeOccurrence(w, t)
	return ok
}

// StartMaintScheduler runs the reconcile loop on ctx: one immediate pass
// (boot reconciliation — a window already running with the mode off
// enters, a scheduler-owned mode past its windows leaves), then one pass
// per maintSchedTick. Started from runServer ONLY (never NewServer), so
// handler tests never spawn it; tests drive schedReconcile directly with
// a chosen "now".
func (s *Server) StartMaintScheduler(ctx context.Context) {
	s.schedReconcile(ctx, time.Now())
	t := time.NewTicker(maintSchedTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.schedReconcile(ctx, now)
		}
	}
}

// schedReconcile is one pass: compute the active-window set per purpose,
// then move the mode toward it — enter when a window is active and the
// mode is OFF, leave when no window is active and the scheduler owns the
// mode. Every read failure skips the tick (the next one retries). A
// transition is one transaction that stamps/clears maintenance_source
// atomically with the mode flag, so a crash can never strand the mode
// with an unknown owner.
//
// SILENT windows are reconciled FIRST and unconditionally: they never
// touch the maintenance mode (probes keep running), and the maintenance
// path must never see them — a silent window entering would otherwise
// pause the fleet it exists to keep watching.
func (s *Server) schedReconcile(ctx context.Context, now time.Time) {
	wins, err := s.db.ListMaintWindows(ctx)
	if err != nil {
		log.Printf("maint-sched: list windows: %v", err)
		return
	}
	// One ctx-carrying settings read for the whole pass — the Ctx twin of
	// the alert snapshot's read. Five separate context-free point reads
	// could interleave with commits, and at shutdown a read parked on a
	// busy lock would hold the schedDone join up to the 15s busy_timeout.
	settings, err := getAllSettingsCtx(s.db, ctx)
	if err != nil {
		log.Printf("maint-sched: read settings: %v", err)
		return
	}
	var active, silentActive []store.MaintWindow
	for _, w := range wins {
		if !w.Enabled || !windowActiveAt(w, now) {
			continue
		}
		if w.Purpose == store.PurposeSilent {
			silentActive = append(silentActive, w)
		} else {
			active = append(active, w)
		}
	}
	s.schedReconcileSilent(ctx, silentActive, settings)
	mode := settings["maintenance_mode"]
	source := settings[maintSourceSetting]
	if len(active) > 0 {
		if mode == "1" {
			return // manual or scheduler already owns the mode — hands off
		}
		if s.dismissedCoversActive(active, now, settings[maintDismissedAtSetting]) {
			return // the operator manually left mid-window — manual wins (the dismissal marker)
		}
		s.schedEnter(ctx, active[0])
		return
	}
	// No active window: reset the empty-fleet log latch — a LATER
	// empty-fleet window must log its own stand-by line, not inherit
	// this window's silence (the latch only dedupes WITHIN one streak).
	// Also clear a stale dismissal marker (housekeeping — the
	// marker only suppresses entry under an occurrence that was running
	// when the operator left; a future occurrence enters regardless of
	// how stale the marker is).
	// History: docs/DECISIONS.md -> m-batch-20261214-m11-latch-reset.
	s.schedNoSensorsLogged = false
	if settings[maintDismissedAtSetting] != "" {
		if err := s.db.SetSettingCtx(ctx, maintDismissedAtSetting, ""); err != nil {
			log.Printf("maint-sched: clear dismissal: %v", err)
		}
	}
	if mode != "1" {
		return
	}
	if !strings.HasPrefix(source, "sched:") {
		return // manual wins — the operator's mode is never auto-left
	}
	if schedPreLeaveSeam != nil {
		schedPreLeaveSeam()
	}
	s.schedLeave(ctx)
}

// schedReconcileSilent moves the derived silent_active flag toward the
// active silent-window set: "1" while any silent window covers now, ""
// otherwise. The flag is read by the alert-settings snapshot
// (loadAlertSettings), so a transition swaps the snapshot through the
// same reloadAlertSettings seam the maintenance transitions use — the
// gate then mutes delivery lock-free, and a settings-read hiccup can
// never re-arm alerts mid-window (the snapshot keeps its last good
// state). Probes, status transitions, and event logging are untouched:
// silent time mutes DELIVERY only. No ownership concept — the flag is
// purely derived from the window table, so the boot pass self-heals a
// stale value after a crash.
func (s *Server) schedReconcileSilent(ctx context.Context, active []store.MaintWindow, settings map[string]string) {
	if s.probeWorker == nil {
		return // no live snapshot or replay consumer; never dereference it below
	}
	want := ""
	if len(active) > 0 {
		want = "1"
	}
	wantBool := len(active) > 0
	cur := settings[silentActiveSetting]
	// Compare BOTH the DB state and the live snapshot before the early
	// return: a transient reload failure after the write leaves the
	// snapshot wrong while the DB says "done" — the DB-only comparison
	// wedges (every later tick sees cur == want and never retries), and
	// alerts stay muted for the rest of the window. A mismatch retries on
	// next tick (the write is idempotent). The !alertsEnabled clause: when
	// DND has ended but maintenance / canary path-down still mutes delivery,
	// replaySilentSuppressed is a no-op that keeps the marks, so bypassing the
	// return here would loop write+reload+"alerts resumed" every tick while
	// alerts stay muted; defer the owed replay to a tick that can deliver.
	// History: docs/DECISIONS.md → silent-reconcile-defer-when-muted
	if cur == want && s.probeWorker.alertSettings().silent == wantBool &&
		(want != "" || !s.probeWorker.hasSilentSuppressed() || !s.probeWorker.alertsEnabled()) {
		return // no transition, snapshot agrees, and replay is not deliverable now
	}
	if err := s.db.SetSettingCtx(ctx, silentActiveSetting, want); err != nil {
		log.Printf("silent-sched: write state: %v", err)
		return
	}
	s.probeWorker.reloadAlertSettings()
	// A failed reload keeps the last good snapshot. Never replay into that
	// stale gate: the marks must survive until a later tick reloads cleanly.
	// History: docs/DECISIONS.md → silent-replay-retry-batch.
	if s.probeWorker.alertSettings().silent != wantBool {
		log.Printf("silent-sched: settings reload did not reach wanted state; reconcile deferred")
		return
	}
	if want == "1" {
		log.Printf("silent-sched: silent time started (%d window(s)) — alerts muted, probes running", len(active))
	} else {
		// MAJOR-1: replay the DND-suppressed outage alerts — after the
		// reload so the replayed alerts see delivery enabled.
		s.probeWorker.replaySilentSuppressed(ctx)
		log.Printf("silent-sched: silent time ended — alerts resumed at normal cadence")
	}
}

// dismissedCoversActive reports whether the operator's last manual leave
// (maintDismissedAtSetting) covers every active window — i.e. no active
// window's current occurrence began after the dismissal. A manual leave
// mid-window must not be re-entered ("manual always wins"); a LATER
// occurrence (next day, new window) enters normally. The marker comes from
// the pass's single settings read; a missing/garbage marker fails open to
// the old behaviour (entry).
func (s *Server) dismissedCoversActive(active []store.MaintWindow, now time.Time, marker string) bool {
	if marker == "" {
		return false
	}
	d, err := strconv.ParseInt(marker, 10, 64)
	if err != nil {
		return false // garbage marker: fail open to the old behaviour
	}
	dismissed := time.Unix(d, 0)
	for _, w := range active {
		start, _ := activeOccurrence(w, now)
		if start.After(dismissed) {
			return false // a newer occurrence began after the dismissal
		}
	}
	return true
}

// schedEnter runs the store's enter transition on its own transaction and
// stamps the source in the SAME tx: a mode flag without an owner stamp
// would make the window end unreconcilable after a crash (the reconciler
// could not tell whether it was allowed to leave).
func (s *Server) schedEnter(ctx context.Context, w store.MaintWindow) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		log.Printf("maint-sched: begin: %v", err)
		return
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit succeeds
	if err := store.PinSettingsWriteLock(ctx, tx); err != nil {
		log.Printf("maint-sched: pin lock: %v", err)
		return
	}
	ids, err := store.EnterMaintenanceInTx(ctx, tx)
	if err != nil {
		if errors.Is(err, store.ErrNoActiveSensors) {
			// A window fired with nothing to pause. Log once per streak
			// (the condition persists across ticks) and stand by.
			if !s.schedNoSensorsLogged {
				s.schedNoSensorsLogged = true
				log.Printf("maint-sched: window %q active but no sensors to pause — standing by", w.Label)
			}
			return
		}
		log.Printf("maint-sched: enter: %v", err)
		return
	}
	if ids == nil {
		// In-tx re-check: a concurrent enter (manual PUT, another
		// reconciler pass) committed first — its stamp stands.
		return
	}
	if err := store.SetSettingInTx(ctx, tx, maintSourceSetting, "sched:"+w.ID); err != nil {
		log.Printf("maint-sched: stamp source: %v", err)
		return
	}
	if err := tx.Commit(); err != nil {
		log.Printf("maint-sched: commit enter: %v", err)
		return
	}
	s.schedNoSensorsLogged = false
	// The SAME post-commit effects the manual path runs, in the same
	// order (alert snapshot swap → pause flags → alert-state reset).
	s.applyMaintenanceEffects(maintenanceOutcome{ran: true, entering: true, ids: ids})
	log.Printf("maint-sched: window %q started — maintenance mode ON (%d sensors paused)", w.Label, len(ids))
}

// schedPreLeaveSeam runs after schedReconcile's ownership pre-read and
// before schedLeave's write-locked transaction — tests stub it to
// interleave a manual leave+re-enter into the TOCTOU window.
// Production nil.
var schedPreLeaveSeam func()

// schedLeave runs the store's leave transition — resume exactly the
// snapshot set (sensors paused before the window are NOT in it and stay
// paused) — and clears the source stamp in the SAME tx.
func (s *Server) schedLeave(ctx context.Context) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		log.Printf("maint-sched: begin: %v", err)
		return
	}
	defer func() { _ = tx.Rollback() }()
	if err := store.PinSettingsWriteLock(ctx, tx); err != nil {
		log.Printf("maint-sched: pin lock: %v", err)
		return
	}
	// Re-verify ownership IN the write-locked tx: schedReconcile's
	// pre-read above is lock-free, and a manual leave+re-enter between
	// that read and this lock would otherwise be resumed by
	// LeaveMaintenanceInTx — which re-checks only the mode, never the
	// source — killing the operator's fresh manual maintenance.
	var src string
	err = tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE setting_key = ?`, maintSourceSetting).Scan(&src)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		log.Printf("maint-sched: recheck source: %v", err)
		return
	}
	if !strings.HasPrefix(src, "sched:") {
		return // manual took ownership before our write lock — hands off
	}
	ids, changed, err := store.LeaveMaintenanceInTx(ctx, tx)
	if err != nil {
		log.Printf("maint-sched: leave: %v", err)
		return
	}
	if !changed {
		// In-tx re-check: a concurrent leave (manual PUT) committed
		// first — its resume and source-clear stand.
		return
	}
	if err := store.SetSettingInTx(ctx, tx, maintSourceSetting, ""); err != nil {
		log.Printf("maint-sched: clear source: %v", err)
		return
	}
	if err := tx.Commit(); err != nil {
		log.Printf("maint-sched: commit leave: %v", err)
		return
	}
	s.applyMaintenanceEffects(maintenanceOutcome{ran: true, ids: ids})
	log.Printf("maint-sched: window ended — maintenance mode OFF (%d sensors resumed)", len(ids))
}
