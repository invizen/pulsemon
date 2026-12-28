package main

import (
	"context"
	"math"
)

// Status derivation: deriveStatus turns a sensor's recent probe window
// into the up/warning/error badge (see the deriveStatus doc for the contract).

// statusWindow is the probe count used for loss% detection. It must also be
// >= down_after (the API allows down_after down to 1; the window read takes
// the max) so the consecutive-loss test always has enough history. At the
// default 60s interval, 8 probes is ~8 min of history — short enough that a
// recovered sensor's status washes out in minutes, not an hour.
const statusWindow = 8

// Status is derived from the sensor's most recent probes with fixed
// precedence:
//
//	up        — (a) fast recovery: a sensor back from ERROR reads up on its
//	            FIRST good probe (it was already confirmed down, one reply
//	            is sufficient proof of return); (b) a brand-new sensor with
//	            a single recorded success; (c) steady state: the newest two
//	            probes succeeded AND the window loss% (last `statusWindow`
//	            probes) is BELOW loss_warn; (d) a sensor ALREADY up whose
//	            newest two probes succeeded — even with the window loss at/
//	            above loss_warn (stale outage loss does not re-warn a
//	            recovered sensor); (e) a single recent loss (newest probe
//	            lost) amid sub-threshold window stats — a blip, shown by the
//	            LOSS metric and the red sparkline bar.
//	error     — `down_after` consecutive losses from the newest probe
//	warning   — window loss% (last `statusWindow` probes) >= loss_warn
//	            (and not error)
//
// loss_warn is the SOLE warning gate, and the up rule honors it with
// hysteresis: a sensor ENTERS warning on a loss probe at/above the
// threshold and stays in warning on every later tick (including
// 2-straight-good ticks) until the window loss falls back under it. A
// sensor already up, by contrast, drops to warning only on a probe that
// was actually lost — the up -> warning edge requires a real loss, so a
// fast-recovered sensor's stale outage loss (still inside the status
// window) does not flip it back to warning on the next tick.
//
// The window read is max(statusWindow, down_after) rows so that a sensor
// configured with down_after > statusWindow still has enough history for
// the consecutive-loss test; the extra rows feed ONLY that test — loss% is
// always computed over the newest statusWindow probes, the same window the
// inspector displays. A probe-level ICMP error (broken socket) forces
// warning so a dead probe path never reads as "up".
//
// loss_warn is API-enforced to 1-100 (create and PATCH both reject 0), so
// the threshold is always a real value. A hand-zeroed row (DB surgery)
// reads warning by construction — it never reads up.
func (pw *ProbeWorker) deriveStatus(ctx context.Context, c sensorConfig, lastStatus string) string {
	// Broken probe path (the ICMP engine is unusable): this probe never
	// landed, so we cannot know the real state — flag warning, never up. An
	// already-confirmed ERROR stays ERROR: a dead probe path must not fake a
	// "partial recovery" (error -> warning is an alertable transition).
	if c.probeBroken {
		if lastStatus == "error" {
			return "error"
		}
		return "warning"
	}

	// Fetch enough history for the loss% window AND the consecutive-loss
	// test, newest first.
	limit := statusWindow
	if c.downAfter > limit {
		limit = c.downAfter
	}
	// Warm sensors answer from the in-memory series (no SQL); a cold or short
	// series (fresh process, new sensor, test) falls back to the DB.
	recent, ok := pw.recentFromCache(c.id, limit)
	if !ok {
		var err error
		recent, err = pw.recentFromDB(ctx, c.sk, limit)
		if err != nil {
			// Can't read the probe history, so we can't know the real state.
			// Retain the last known status (lastStatus) rather than manufacturing a
			// transition: a monitoring tool must not fake a recovery it can't confirm,
			// AND it must not fabricate a spurious one. (Returning "warning" here was
			// a BUG for a sensor in "error": error -> warning is an alertable
			// "partial recovery", so a transient SQLite hiccup on a downed sensor fired
			// a false recovery webhook and corrupted the DB status.) A brand-new
			// sensor (lastStatus == "") has no known state, so it reads "warning"
			// (unknown) - never "up". Self-clears next tick once the DB is healthy.
			if lastStatus != "" {
				return lastStatus
			}
			return "warning"
		}
	}

	if len(recent) == 0 {
		return "up" // no data yet
	}

	// Window loss% over the STATUS WINDOW (newest statusWindow probes) —
	// the same 8-probe window the inspector displays, so the badge and the
	// inspector number always agree. The read above fetches
	// max(statusWindow, down_after) rows; the extra rows feed only the
	// consecutive-loss test below, never this math.
	sw := recent
	if len(sw) > statusWindow {
		sw = sw[:statusWindow]
	}
	totalLost := 0
	for _, r := range sw {
		if isLost(r) {
			totalLost++
		}
	}
	lossPct := float64(totalLost) / float64(len(sw)) * 100

	// UP (highest precedence): the newest probe succeeded, and the sensor
	// is either recovering from ERROR (fast recovery — one good reply is
	// enough once it was confirmed down), a brand-new sensor with a single
	// recorded success, or steady state (the previous probe also succeeded)
	// with the window loss BELOW loss_warn — or ALREADY UP, where stale
	// window loss never demotes it: the up -> warning edge requires a probe
	// that was actually lost, so a fast-recovered sensor's outage loss
	// (still inside the status window) does not flip it back to warning on
	// the next tick. A sensor in WARNING is not rescued — it stays in
	// warning until the window loss washes back under loss_warn. The
	// c.lossWarn > 0 guard keeps a hand-zeroed row (DB surgery) degrading
	// loudly — it never reads up.
	upRule := false
	// The lossWarn > 0 guard wraps the WHOLE up-rule: a hand-zeroed row
	// (DB surgery — the API enforces 1-100) must degrade loudly, never
	// read "up", on the single-probe and fast-recovery paths too (the
	// doc contract above promises it; the inner case already guarded
	// one arm, the outer one guards both).
	// History: docs/DECISIONS.md -> m-batch-20261214-m16-zerowarn-never-up.
	if !isLost(recent[0]) && c.lossWarn > 0 {
		switch {
		case lastStatus == "error" || len(recent) == 1:
			upRule = true
		// s-status-redundant-guard: the inner lossWarn clause was dead —
		// the outer gate already requires lossWarn > 0 (the contract is
		// pinned by TestM16ZeroWarnNeverUp; the inner clause was
		// historical layering, docs/DECISIONS.md ->
		// m-batch-20261214-m16-zerowarn-never-up).
		case !isLost(recent[1]) && (lossPct < float64(c.lossWarn) || lastStatus == "up"):
			upRule = true
		}
	}
	if upRule {
		return "up"
	}

	// ERROR: down_after consecutive losses from the newest probe. The up
	// check above is conditional, so reaching this branch does not by itself
	// prove recent[0] is a loss; the loop still counts only consecutive
	// failures from recent[0] downward.
	// History: docs/DECISIONS.md → n6-stale-comments
	consec := 0
	for _, r := range recent {
		if isLost(r) {
			consec++
		} else {
			break
		}
	}
	// require at least one consecutive failure — a hand-edited
	// down_after = 0 row must not mark succeeding probes (consec = 0) as
	// "error" via 0 >= 0. Normal down_after >= 1 is unchanged (consec >= 1
	// implies consec > 0).
	if consec > 0 && consec >= c.downAfter {
		return "error"
	}

	// A sensor already confirmed ERROR that is STILL dropping probes stays
	// error even when down_after was raised above the current loss run:
	// error -> warning is an alertable "partial recovery", so falling
	// through to the warning gate here would tell the user the host is
	// partly back while every probe still fails. Once probes succeed
	// (consec == 0) the fast-recovery up-rule above takes over. Scoped to
	// lastStatus == "error": a non-error sensor with the same raised
	// down_after still reads warning.
	// History: docs/DECISIONS.md → error-after-raise-stays-error
	if consec > 0 && lastStatus == "error" {
		return "error"
	}

	// WARNING: loss% over the status window meets loss_warn (the SOLE
	// warning gate). A zeroed loss_warn — impossible via the API — meets
	// this test for any loss, so a corrupted row degrades loudly rather
	// than reading up while dropping packets.
	if lossPct >= float64(c.lossWarn) {
		return "warning"
	}
	// Below the threshold: the window is statistically healthy, so the
	// sensor reads up (a single recent loss among sub-threshold stats
	// is a blip, not degradation).
	return "up"
}

// recentFromCache returns up to limit most-recent RTTs (index 0 = newest,
// NaN = lost) from the in-memory series. ok is false when the series holds
// fewer than limit entries, in which case the DB may know more history.
func (pw *ProbeWorker) recentFromCache(id string, limit int) ([]float32, bool) {
	// Mirror statsFor's two-lock discipline: statsMu guards only the map
	// lookup; the series is read under its own per-series lock.
	// recordProbe releases statsMu BEFORE taking s.mu, so holding statsMu
	// here does not exclude a concurrent append — the series must be read
	// under s.mu like statsFor does.
	pw.statsMu.RLock()
	s, ok := pw.statsCache[id]
	pw.statsMu.RUnlock()
	if !ok {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.len() < limit {
		return nil, false
	}
	out := make([]float32, 0, limit)
	for i := len(s.raw) - 1; i >= s.rawStart && len(out) < limit; i-- {
		// Manual "Pulse Now" rows are excluded from status derivation
		// (probes.manual): they stay in the series for the 60-probe
		// inspector window, but never count toward loss % or the
		// consecutive-loss test (see the PingNow doc; the loss/uptime aggregates skip them too).
		if s.raw[i].manual {
			continue
		}
		out = append(out, s.raw[i].rtt)
	}
	// A FULL window of scheduled probes is required. Manual pulses can
	// dilute the tail (a 2s cooldown allows many), and a partial window
	// would change the loss math — so fall back to the DB, which filters
	// the same way.
	if len(out) < limit {
		return nil, false
	}
	return out, true
}

// recentFromDB is the durable equivalent of recentFromCache. manual = 0
// excludes "Pulse Now" rows from status derivation (see PingNow). sk is
// the sensor's INTEGER probes key (migration 14).
func (pw *ProbeWorker) recentFromDB(ctx context.Context, sk int64, limit int) ([]float32, error) {
	rows, err := pw.db.QueryContext(ctx, "SELECT rtt_ms FROM probes WHERE sk = ? AND manual = 0 ORDER BY ts_ms DESC LIMIT ?", sk, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close() // top-level: closed on every return path (the pool is capped; a leak would hang)
	var recent []float32
	for rows.Next() {
		var rtt *float64
		if err := rows.Scan(&rtt); err != nil {
			return nil, err
		}
		v := float32(math.NaN())
		if rtt != nil {
			v = float32(*rtt)
		}
		recent = append(recent, v)
	}
	return recent, rows.Err()
}
