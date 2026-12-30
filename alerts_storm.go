package main

import (
	"errors"
	"fmt"
	"log"
	"sync"
	"time"
)

// stormEntry is one alert suppressed by the storm budget, pending the
// coalesced summary.
type stormEntry struct {
	id       string
	name     string
	target   string
	oldState string
	state    string
	rttMs    float64
}

// stormBudget / stormWindow bound the global alert rate: at most
// stormBudget individual non-recovery alerts per stormWindow.
// recoveryStormBudget / recoveryStormWindow bound the recovery direction
// symmetrically, and realertStormBudget / realertStormWindow the re-alert
// direction (sustained error -> error) — see the stormMu field comment
// in probe.go. Vars so tests can shrink them.
var (
	stormBudget         = 10
	stormWindow         = 30 * time.Second
	recoveryStormBudget = 10
	recoveryStormWindow = 30 * time.Second
	realertStormBudget  = 10
	realertStormWindow  = 30 * time.Second
)

// isRecoveryState reports whether a transition is a recovery: full (up) or
// partial (error -> warning). Both ride the recovery storm budget.
func isRecoveryState(oldState, state string) bool {
	return state == "up" || (oldState == "error" && state == "warning")
}

// stormDir is the storm direction one alert rides: transitions, recoveries
// and re-alerts each have their OWN budget/queue/flush bucket. The re-alert
// direction is the third (the old bool could only express two). The values
// are iota and double as indices into ProbeWorker.storms; stormDirCount is
// the sentinel bound.
type stormDir int

const (
	stormDirOutage   stormDir = iota // transition INTO a non-up state
	stormDirRecovery                 // transition OUT of error (up / partial)
	stormDirRealert                  // sustained error -> error (re-alert cadence)
	stormDirCount                    // sentinel: number of directions
)

// stormBucket is ONE direction's coalescing state: the window budget
// (windowStart/count), the queue + its id index (appendStormEntry), and the
// armed-flush flag. The ProbeWorker holds storms [stormDirCount] indexed by
// stormDir, so the admit/arm/flush paths index instead of switching on dir.
// History: docs/DECISIONS.md → storm-bucket-refactor
type stormBucket struct {
	windowStart time.Time
	count       int
	queue       []stormEntry
	queueIdx    map[string]int
	flushArmed  bool
	// flushStop is the per-arm stop channel: flushStorm closes it so an
	// armed timer exits at once instead of holding alertWG until its
	// window ends — during the shutdown pre-drain that stalled the drain
	// and logged a false timeout warning. Guarded by stormMu.
	// History: docs/DECISIONS.md -> m-batch-20261214-m16-storm-arm-stop.
	flushStop chan struct{}
}

// stormLimitAddrs points at the package-level budget/window vars so the
// bucket code reads them LIVE: tests shrink them both before worker
// creation (newStormTestWorker inside withRealertStormBudget) and
// mid-flight (the shutdown-flush pin zeroes stormBudget on an existing
// worker), so copying initial values into the buckets at construction
// would break those pins.
var stormLimitAddrs = [stormDirCount]struct {
	budget *int
	window *time.Duration
}{
	{&stormBudget, &stormWindow},
	{&recoveryStormBudget, &recoveryStormWindow},
	{&realertStormBudget, &realertStormWindow},
}

// stormDirFor picks one alert's direction. Re-alerts (oldState == state,
// flagged by the caller — doProbe only fires maybeRealert for sustained
// error) ride their own budget so a mass sustained-outage re-alert
// fan-out coalesces WITHOUT burning transition budget — the reason the
// old code exempted re-alerts from coalescing entirely.
func stormDirFor(reAlert bool, oldState, state string) stormDir {
	if reAlert {
		return stormDirRealert
	}
	if isRecoveryState(oldState, state) {
		return stormDirRecovery
	}
	return stormDirOutage
}

// stormAdmit reports whether this alert may be delivered individually,
// applying the budget of ITS direction (outage / recovery / re-alert). See
// the stormMu field comment for the design.
func (pw *ProbeWorker) stormAdmit(id, name, target, oldState, state string, rttMs float64, reAlert bool) bool {
	pw.stormMu.Lock()
	defer pw.stormMu.Unlock()
	return pw.stormAdmitLocked(stormDirFor(reAlert, oldState, state), stormEntry{
		id: id, name: name, target: target, oldState: oldState, state: state, rttMs: rttMs,
	})
}

// stormAdmitLocked applies ONE direction's budget. Caller holds stormMu.
func (pw *ProbeWorker) stormAdmitLocked(dir stormDir, e stormEntry) bool {
	b := &pw.storms[dir]
	budget := *stormLimitAddrs[dir].budget
	window := *stormLimitAddrs[dir].window
	now := time.Now()
	if now.Sub(b.windowStart) >= window {
		b.windowStart = now
		b.count = 0
	}
	if b.count < budget {
		b.count++
		return true
	}
	// s-storm-idx-lazy-init: queueIdx is only (re)built by flushStorm —
	// a bucket that never flushed (bare worker, fresh process) carries a
	// nil index, and appendStormEntry's WRITE into a nil map panics (the
	// read is safe). Init at the one admission point that writes it.
	if b.queueIdx == nil {
		b.queueIdx = map[string]int{}
	}
	b.queue = appendStormEntry(b.queue, b.queueIdx, e)
	pw.armStormFlushLocked(dir)
	return false
}

// stormQueueMax bounds one direction's coalescing queue. With the
// per-sensor dedupe in appendStormEntry the queue is bounded by the
// distinct-sensor count anyway; the cap is a backstop for fleets far
// beyond design scale. A var for tests.
var stormQueueMax = 2000

// appendStormEntry adds e to the coalescing queue, keeping at most ONE
// entry per sensor: idx (sensor id -> queue index, maintained in lockstep
// by this function) replaces a re-queued sensor's entry in O(1) instead of
// scanning the queue, so the queue stays O(distinct sensors) even for a
// flapping fleet, and flushStorm renders it as-is relying on that
// uniqueness. The cap bounds DISTINCT sensors: an id already queued is a
// replacement and never hits the capacity check.
func appendStormEntry(q []stormEntry, idx map[string]int, e stormEntry) []stormEntry {
	if i, ok := idx[e.id]; ok {
		q[i] = e
		return q
	}
	if len(q) >= stormQueueMax {
		log.Printf("alert: storm queue full (%d sensors); %s omitted from the coalesced summary", len(q), logSafe(e.id))
		return q
	}
	idx[e.id] = len(q)
	return append(q, e)
}

// stormRecheck is the batched fire-time scope data for deliverStormSummary:
// ONE SensorStatesFor + ONE SensorTagsFor + ONE SensorStatusesFor pass over
// the whole queue (chunked at InQueryChunk), so a 2,000-sensor storm costs
// a constant number of queries instead of two per entry. A non-nil
// stateErr/tagsErr/statusErr disables the corresponding check — fail open,
// the policy the per-entry queries had (a missed outage is worse than a
// spurious line).
// History: docs/DECISIONS.md -> m-batch-20261214-m18-storm-batch-status.
type stormRecheck struct {
	states    map[string]string
	stateErr  error
	statuses  map[string]string
	statusErr error
	tags      map[string][]string
	tagsErr   error
}

// stormStatus resolves one queued entry's current status: the in-memory
// lastStatus first (the freshest source for an actively-probed sensor —
// currentStatus's in-memory leg), then the batch SensorStatusesFor map.
// ok=false means unknown (no db, read error, or row gone) — callers keep
// the entry, the old per-entry currentStatus error policy. The per-entry
// SQLite fallback it replaces was 2xN point queries for a paused/deleted
// fleet.
// History: docs/DECISIONS.md -> m-batch-20261214-m18-storm-batch-status.
func (pw *ProbeWorker) stormStatus(id string, rc stormRecheck) (string, bool) {
	pw.mu.Lock()
	if ps, ok := pw.sensors[id]; ok && ps.lastStatus != "" {
		s := ps.lastStatus
		pw.mu.Unlock()
		return s, true
	}
	pw.mu.Unlock()
	if rc.statusErr != nil {
		return "", false
	}
	s, ok := rc.statuses[id]
	return s, ok
}

// errStormNoDB disables both re-check legs when the worker has no database
// (the old per-entry stormEntryAlertable returned true for a nil db).
var errStormNoDB = errors.New("storm re-check: no database")

// stormEntryAlertable is the fire-time scope gate for a queued summary
// line (the storm analog of alertRetryMayFire): a sensor paused or
// mid-delete during the 30s window + retry delay, or taken out of the
// alert routing scope/filter, must not be named in the summary. An ABSENT
// state row is kept (flushStorm's contract: the operator should still see
// the sensor the storm took down); a failed batch read fails open for the
// same reason a missed outage is worse than a spurious line.
func (pw *ProbeWorker) stormEntryAlertable(id string, rc stormRecheck) bool {
	if rc.stateErr == nil {
		if state, ok := rc.states[id]; ok && state != "active" {
			return false
		}
	}
	// (external review): scope-gated like alertRetryMayFire — only "tags"
	// consults the tag batch; under "all"/"sensors" a failed/absent batch
	// must not fail open for ID-excluded sensors.
	// History: docs/DECISIONS.md → scope-gated-tag-reads
	if pw.alertSettings().scope == "tags" {
		if rc.tagsErr == nil && !pw.shouldAlert(id, rc.tags[id]) {
			return false
		}
	} else if !pw.shouldAlert(id, nil) {
		return false
	}
	return true
}

// armStormFlushLocked schedules the one-shot flush of the coalesced queue
// of ONE direction at the end of its current storm window. Caller holds
// stormMu.
func (pw *ProbeWorker) armStormFlushLocked(dir stormDir) {
	b := &pw.storms[dir]
	if b.flushArmed {
		return
	}
	b.flushArmed = true
	// capture the window this flush is armed FOR. If a new window opens
	// before the flush runs, the flush must not reset the NEW window's budget
	// (that doubled the burst: the old flush zeroed the new window's count,
	// permitting a second full budget <1ms later).
	armedAt := b.windowStart
	// Per-arm stop channel: the shutdown flush closes it so the armed
	// timer exits at once instead of holding alertWG until its window
	// ends (which stalled the pre-drain + logged a false timeout
	// warning). History: docs/DECISIONS.md ->
	// m-batch-20261214-m16-storm-arm-stop.
	stopCh := make(chan struct{})
	b.flushStop = stopCh
	due := time.Until(b.windowStart.Add(*stormLimitAddrs[dir].window))
	if due < 0 {
		due = 0
	}
	// Track the flush in alertWG from ARM time: the arming caller is an alert
	// path that already holds a launchAlert count (sendWebhook runs inside
	// launchAlert), so this Add can never be the "Add called concurrently with
	// Wait" case at counter 0. DrainAlerts JOINS a pending flush; the
	// per-arm stopCh lets the shutdown flush release it at once (a flush
	// due within the pre-drain still fires first; one due after it drops —
	// see shutdownAlerts).
	pw.alertWG.Add(1)
	go func() {
		defer pw.alertWG.Done()
		defer alertPanicRecovered("storm-flush")
		select {
		case <-time.After(due):
			pw.flushStorm(dir, armedAt)
		case <-stopCh:
		case <-pw.stopCtx.Done():
		}
	}()
}

// flushStorm delivers the coalesced storm summary of ONE direction (when
// its queue is non-empty) and resets that direction's budget for the next
// window.
func (pw *ProbeWorker) flushStorm(dir stormDir, armedAt time.Time) {
	pw.stormMu.Lock()
	b := &pw.storms[dir]
	q := b.queue
	b.queue = nil
	// The id index must die WITH the queue: a stale entry would
	// "replace" into the nilled slice (panic) and hide the sensor's
	// next transition from the cap accounting.
	b.queueIdx = map[string]int{}
	// reset the window budget ONLY if we are flushing the window that
	// was armed (no new window opened since the arm). A new window that
	// opened after the arm has its own budget that must survive this flush;
	// zeroing it unconditionally permitted a second full budget immediately.
	// The armed flag is cleared unconditionally so the surviving new window
	// can re-arm its own flush on the next overflow.
	if b.windowStart.Equal(armedAt) {
		b.windowStart = time.Time{}
		b.count = 0
	}
	b.flushArmed = false
	// Release any armed timer for this bucket: it exits at once instead
	// of holding alertWG until its window ends (the shutdown pre-drain
	// joins only active work). Harmless when the timer already fired.
	if b.flushStop != nil {
		close(b.flushStop)
		b.flushStop = nil
	}
	pw.stormMu.Unlock()
	if len(q) == 0 {
		return
	}
	// Maintenance mode silences every alert — the summary included. The
	// individual alerts that filled this queue were each gated at launch,
	// but maintenance can begin AFTER an entry was queued (the flush fires
	// up to stormWindow later), so re-check at flush time: a storm summary
	// must never land in a chat the operator has silenced.
	if !pw.alertsEnabled() {
		// DND-only swallow: hand the queued transitions off for the
		// exit-edge replay (dnd-queued-transition-handoff). Re-alerts
		// are excluded: the outage==false handoff would mark every
		// queued sensor RECOVERED and fire a bogus card at DND exit
		// (same rule as sendWebhookDeliver). History:
		// docs/DECISIONS.md -> realert-storm-dnd-no-handoff.
		if dir != stormDirRealert {
			ids := make([]string, 0, len(q))
			for _, e := range q {
				ids = append(ids, e.id)
			}
			pw.handoffSilentDrops(ids, dir == stormDirOutage)
		}
		return
	}
	// The queue holds ONE entry per sensor by construction (appendStormEntry
	// replaces in place through its id index), so entries render as-is —
	// the old latest-wins dedupe here was dead code once the append-side
	// dedupe landed.
	// Drop entries whose sensor has MOVED ON since the transition was queued:
	// a summary line for a sensor that recovered (now "up") would contradict
	// the recovery alert it raced, and one that degraded further (entry
	// "warning", now "error") is stale — the newer transition alerted
	// individually. The same filter serves all directions: a
	// queued recovery (entry "up") whose sensor flapped back to "error" is
	// dropped for the same reason — the newer transition owns its own budget
	// path and is the operator's last word, not this summary. A vanished
	// sensor (deleted mid-storm, read error) is KEPT — the operator should
	// still see it in the storm that took it down. Status: in-memory
	// lastStatus first, then ONE batch SensorStatusesFor pass (no
	// per-entry SQLite round-trip — the old currentStatus fallback was
	// one point query per queued entry).
	var rc stormRecheck
	if pw.db == nil {
		rc.statusErr = errStormNoDB
	} else {
		ids := make([]string, len(q))
		for i, e := range q {
			ids[i] = e.id
		}
		rc.statuses, rc.statusErr = pw.db.SensorStatusesFor(pw.stopCtx, ids)
	}
	still := q[:0]
	for _, e := range q {
		if s, ok := pw.stormStatus(e.id, rc); ok && s != e.state {
			continue
		}
		still = append(still, e)
	}
	if len(still) == 0 {
		return
	}
	pw.launchAlert(func() {
		pw.deliverStormSummary(still, dir, false)
	})
}

// flushStormsForShutdown delivers every non-empty storm queue immediately
// the window deadline may sit beyond the shutdown pre-drain, and a
// flush that drops on stopCtx loses the summary — permanently for the
// recovery direction (alert_state already says "up"; no re-alert tick comes
// for a sensor that is up). flushStorm takes its queue under stormMu, so a
// pending timer flush that races this one finds an empty queue and no-ops
// (no double delivery). The summaries deliver via launchAlert (tracked in
// alertWG), so shutdownAlerts' pre-drain joins them.
func (pw *ProbeWorker) flushStormsForShutdown() {
	type shot struct {
		dir     stormDir
		armedAt time.Time
	}
	pw.stormMu.Lock()
	shots := make([]shot, 0, stormDirCount)
	for d := stormDirOutage; d < stormDirCount; d++ {
		shots = append(shots, shot{d, pw.storms[d].windowStart})
	}
	pw.stormMu.Unlock()
	for _, s := range shots {
		pw.flushStorm(s.dir, s.armedAt)
	}
}

// deliverStormSummary sends the coalesced summary of ONE direction to every
// active provider in parallel (same fan-out contract as sendWebhookDeliver).
// It is a global meta-alert — NOT queued on any sensor's alertGate — so it
// cannot disturb a sensor's per-sensor ordering guarantee.
func (pw *ProbeWorker) deliverStormSummary(entries []stormEntry, dir stormDir, retried bool) {
	// Maintenance can begin between flushStorm's check and this delivery
	// (launchAlert queues the job, it does not run it inline): re-check so
	// a summary never lands in a chat silenced in the gap.
	if !pw.alertsEnabled() {
		// DND-only swallow: hand the entries off for the exit-edge
		// replay (dnd-queued-transition-handoff). Re-alerts are
		// excluded — see flushStorm (realert-storm-dnd-no-handoff).
		if dir != stormDirRealert {
			ids := make([]string, 0, len(entries))
			for _, e := range entries {
				ids = append(ids, e.id)
			}
			pw.handoffSilentDrops(ids, dir == stormDirOutage)
		}
		return
	}
	// Re-check each entry's status immediately before building the summary:
	// flushStorm's filter ran earlier and this delivery is async (launchAlert)
	// — a sensor that moved on in the gap would be listed under a state it no
	// longer holds, contradicting the individual alert the per-sensor gate
	// ordered ahead of this summary (which bypasses that gate). The re-check
	// narrows the race to the instant before the post. BOTH re-check
	// legs are BATCHED: the status leg (in-memory lastStatus first, then
	// one SensorStatusesFor pass — no per-entry point queries) and the
	// paused / mid-delete / routing-scope leg (one SensorStatesFor +
	// one SensorTagsFor pass over the whole queue, chunked at
	// InQueryChunk), so the query count is constant in the queue size
	// instead of two per entry.
	// History: docs/DECISIONS.md -> m-batch-20261214-m18-storm-batch-status.
	rc := stormRecheck{}
	if pw.db == nil {
		rc.stateErr, rc.tagsErr, rc.statusErr = errStormNoDB, errStormNoDB, errStormNoDB
	} else {
		ids := make([]string, len(entries))
		for i, e := range entries {
			ids[i] = e.id
		}
		rc.states, rc.stateErr = pw.db.SensorStatesFor(pw.stopCtx, ids)
		// (external review): the tag batch only runs under "tags" scope.
		// History: docs/DECISIONS.md → scope-gated-tag-reads
		if pw.alertSettings().scope == "tags" {
			rc.tags, rc.tagsErr = pw.db.SensorTagsFor(pw.stopCtx, ids)
		}
		rc.statuses, rc.statusErr = pw.db.SensorStatusesFor(pw.stopCtx, ids)
	}
	still := make([]stormEntry, 0, len(entries))
	for _, e := range entries {
		if s, ok := pw.stormStatus(e.id, rc); ok && s != e.state {
			continue
		}
		// also drop sensors paused / mid-delete / out of routing scope
		// since the entry was queued (the retry path re-enters here after
		// a 60-90s delay).
		if !pw.stormEntryAlertable(e.id, rc) {
			continue
		}
		still = append(still, e)
	}
	if len(still) == 0 {
		return
	}
	entries = still
	dests, ok := pw.resolveDestinations()
	if !ok {
		log.Printf("alert: storm summary (%d sensors) not delivered — provider list unreadable", len(entries))
		return
	}
	// Render per provider, each under ITS content cap: over the cap the
	// post is a non-retryable HTTP 400 and the WHOLE summary is dropped —
	// the operator gets no outage alert at all. The capped formatters
	// replace the overflow with a "… and N more" footer, so every
	// provider receives a body it will accept (see truncateSummaryLines).
	// SMTP has no practical limit: 0 = uncapped.
	kind := "alert"
	switch dir {
	case stormDirRecovery:
		kind = "recovery"
	case stormDirRealert:
		kind = "re-alert"
	}
	subject := fmt.Sprintf("pulsemon: %s storm — %d sensors %s", kind, len(entries), stormSummaryCountNoun(dir))
	var wg sync.WaitGroup
	// Pre-filled Retryable: a provider goroutine that panics never writes
	// its slot (same convention as sendWebhookDeliver).
	outs := make([]deliveryOutcome, len(dests))
	for i := range outs {
		outs[i] = deliveryRetryable
	}
	for i, d := range dests {
		wg.Add(1)
		go func(i int, d dest) {
			defer wg.Done()
			defer alertPanicRecovered("deliver-" + d.p.Kind)
			switch d.p.Kind {
			case "google_chat":
				// Provider bodies are formatted LAZILY, inside each
				// provider's own goroutine: a fleet without google_chat/
				// discord dests must not pay their formatting.
				// History: docs/DECISIONS.md -> n-batch-20261214-n5-alert-nits
				mdChat := stormSummaryMarkdown(entries, googleChatMax, dir, false)
				outs[i] = outcomeOfPost(pw.postJSON(d.url, map[string]any{"text": mdChat}))
			case "discord":
				mdDiscord := stormSummaryMarkdown(entries, discordContentMax, dir, true)
				outs[i] = outcomeOfPost(pw.postJSON(d.url, map[string]any{
					"content":          mdDiscord,
					"allowed_mentions": map[string]any{"parse": []string{}},
				}))
			case "telegram":
				// d.chatID was resolved up front in resolveDestinations
				// (see dest) — never a live re-read here.
				outs[i] = outcomeOfPost(pw.postJSON(d.url, map[string]any{
					"chat_id":    d.chatID,
					"text":       stormSummaryHTML(entries, telegramTextMax, dir),
					"parse_mode": "HTML",
				}))
			case "smtp":
				if d.smtp == nil {
					outs[i] = deliveryPermanent
				} else {
					outs[i] = pw.sendSMTPWithRetry(*d.smtp, d.url, subject, stormSummaryPlain(entries, 0, dir))
				}
			default:
				outs[i] = deliveryPermanent
			}
		}(i, d)
	}
	wg.Wait()
	switch out := combineOutcomes(outs); {
	case out == deliveryOK:
		return
	case !pw.shouldRetryDelivery(out):
		// Permanent (every provider refused for good — a retry would
		// re-hit the credential) or shutting down (a retry goroutine would
		// only hold alertWG): log and drop. State rows are correct; only
		// the notification is lost.
		log.Printf("alert: storm summary (%d sensors) failed on all %d providers (%s); not retrying", len(entries), len(dests), out)
	default:
		// Every provider failed with at least one transient error (a
		// brief WAN outage takes out the targets AND the egress
		// together). Retry the COALESCED SUMMARY as a single batch — NOT
		// N per-entry goroutines that each re-enter sendAlert and
		// stormAdmit (N goroutines, ceil(N/10) cascading waves — ~1.5
		// hours for 500 sensors). At most one retry (retried guard): a
		// second total failure is logged and dropped — the state rows are
		// correct, only the notification is lost, and an endless loop
		// against a dead provider is worse.
		log.Printf("alert: storm summary (%d sensors) failed on all %d providers", len(entries), len(dests))
		if !retried {
			pw.scheduleStormSummaryRetry(entries, dir)
		} else {
			log.Printf("alert: storm summary retry also failed; notification dropped (state rows are correct)")
		}
	}
}

// scheduleStormSummaryRetry re-offers the whole coalesced storm summary
// once, jittered, through the same delivery path. Mirrors
// scheduleRecoveryRetry: one deferred re-offer, guarded at fire time by
// alertsEnabled (a silenced chat must not get a late summary). The
// retried=true downstream guard bounds the whole loop to two attempts.
func (pw *ProbeWorker) scheduleStormSummaryRetry(entries []stormEntry, dir stormDir) {
	delay := retryJitter(recoveryRetryDelay)
	pw.launchAlert(func() {
		select {
		case <-time.After(delay):
		case <-pw.stopCtx.Done():
			return
		case <-pw.retrySleepCtx.Done():
			return
		}
		if !pw.alertsEnabled() {
			// DND-only swallow: hand the entries off for the
			// exit-edge replay (dnd-queued-transition-handoff).
			// Re-alerts are excluded — see flushStorm
			// (realert-storm-dnd-no-handoff).
			if dir != stormDirRealert {
				ids := make([]string, 0, len(entries))
				for _, e := range entries {
					ids = append(ids, e.id)
				}
				pw.handoffSilentDrops(ids, dir == stormDirOutage)
			}
			return
		}
		pw.deliverStormSummary(entries, dir, true)
	})
}
