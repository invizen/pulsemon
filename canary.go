// canary.go — gateway canary + auto path-down (v1.5.2).
//
// pulsemon pings its OWN default gateway whenever a sensor transitions to
// error. Gateway reachable → the error is the sensor's: normal per-sensor
// alerting. Gateway unreachable → pulsemon's own path is down, not the
// sensor's: path-down engages, delivery mutes fleet-wide (canary_silent,
// the silent_active precedent), every active sensor displays warning (the
// handleSensors overlay), and on recovery ONE digest card replaces the
// per-sensor wave — the zenpve outage's 23 "recovered" cards are the bug
// this fixes.
// History: docs/spec-gateway-canary.md, docs/DECISIONS.md → gateway-canary
package main

import (
	"context"
	"fmt"
	"html"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	// canaryRetries quick gateway pings before declaring path-down: one
	// lost ICMP must not reclassify a genuine sensor outage as "pulsemon
	// is blind" (operator decision 2026-12-16).
	canaryRetries = 3
	// canaryPingTimeout bounds one canary ping.
	canaryPingTimeout = 2 * time.Second

	canarySilentSetting = "canary_silent"
	canaryTargetSetting = "canary_target"
	// canaryReachedIPSetting binds the persisted mute to the gateway IP
	// that answered before it went silent. Boot reconcile re-engages the
	// mute only when this equals the current derivable target.
	// History: docs/DECISIONS.md → canary-reached-ip-binding
	canaryReachedIPSetting = "canary_reached_ip"

	// canaryStillDownNames caps the named still-down list on the digest
	// card; the COUNT is always complete.
	canaryStillDownNames = 8
)

// canary timing defaults (overridable per worker for tests).
const (
	canaryRetryGapDefault  = 2 * time.Second
	canaryKeepEveryDefault = 30 * time.Second
	// canaryRoundDeadlineDefault bounds the fresh-evidence probe round on
	// path-down exit. The API caps timeout_ms at 30000 (see the
	// pingNowTimeout comment in probe.go), so 35s covers the slowest
	// possible sensor probe plus margin. Probes run concurrently, so a
	// healthy fleet finishes in ~one timeout; the deadline only catches
	// stragglers whose probe outlived its own timeout.
	canaryRoundDeadlineDefault = 35 * time.Second
)

// errNoDefaultRoute is returned by the platform derivations when no default
// route exists (or none is parseable).
var errNoDefaultRoute = fmt.Errorf("no default route")

// canarySensorRef is one sensor in the path-down entry snapshot: the
// digest's baseline ("N back to normal" vs "still down").
type canarySensorRef struct {
	id   string
	name string
}

// canaryState is the path-down state machine. Embedded by value in
// ProbeWorker; the zero value (not down, no check in flight) is usable, so
// a bare &ProbeWorker{} test worker works without init.
type canaryState struct {
	mu sync.Mutex
	// persistMu serializes the canary_silent persistence transitions
	// (enter's mute write, exit's unmute write) against each other. mu
	// alone cannot: both transitions release mu between the superseded
	// check and the write, so a stale exit's unmute can land after a
	// newer entry's mute. Lock order: persistMu outside mu.
	// History: docs/DECISIONS.md → canary-persist-serialization
	persistMu sync.Mutex
	down      bool
	since     time.Time         // path-down start; zero = booted into the outage
	entry     []canarySensorRef // active sensors at entry (digest baseline)
	checking  bool
	active    *canaryCall // in-flight check; waiters block on call.done, not a value channel
	// epoch bumps on every path-down ENTRY. A canaryExit's async flow
	// carries the epoch it left under and refuses to unmute once the
	// counter has moved: a newer entry owns the mute now.
	epoch uint64
	// reached records, per gateway IP, that THIS gateway answered at
	// least once this process; lastIP is the target of the most recent
	// ping attempt (success or failure). An unreachable verdict proves
	// path-down only for a gateway that has answered: a gateway that
	// never answers ICMP (firewalled router, VPC router), a host with no
	// derivable gateway, or a route change to a different unproven
	// gateway must not wedge path-down on the first sensor error.
	// History: docs/DECISIONS.md → canary-reached-ip-binding
	reached map[string]bool
	lastIP  string
}

// canaryCall is one in-flight single-flight check. Waiters close over the
// pointer and block on done; the leader sets ok and closes done ONCE, so
// EVERY waiter wakes with the verdict. A buffered value channel cannot do
// this: one send satisfies one waiter and callers #3..N block on the
// channel forever — a deadlock exactly during the multi-sensor outage the
// canary exists for.
// History: docs/DECISIONS.md -> c1-canary-singleflight-broadcast
type canaryCall struct {
	done chan struct{}
	ok   bool
}

// Test seams for the path-down state machine (production: nil).
// canaryEntryGapHook fires in canaryClassify at the exact point the old
// code left a gap — after the single-flight lock is released, before
// canaryEnter runs: a pin probes whether path-down is already committed
// there. canarySnapshotSeam runs inside canarySnapshotActive so a
// lock-probe pin can prove the baseline DB read happens OUTSIDE cw.mu.
var (
	canaryEntryGapHook func()
	canarySnapshotSeam func()
	// canaryEntrySnapshotDoneHook fires after the baseline read and before
	// the entry lock is reacquired, for deterministic epoch-race pins.
	canaryEntrySnapshotDoneHook func()
	// canaryClearSilentSeam replaces the canary_silent clear inside
	// canaryExit's unmute retry loop so a pin can fail the first attempts
	// (same discipline as the getAllSettingsCtx seam: testability, not
	// behavior). Production: nil.
	canaryClearSilentSeam func(pw *ProbeWorker) error
	// canaryEnterPersistHook fires inside canaryEnter right before the
	// canary_silent mute write, after the re-check under both locks: a
	// pin cancels the ctx there so SetSettingCtx fails with a live-vs-
	// cancelled boundary and the persistMu unlock on that path is
	// observable. Production: nil.
	// History: docs/DECISIONS.md → canary-enter-cancel-unlock
	canaryEnterPersistHook func()
)

// canaryPingFunc is the test seam for one gateway ping.
type canaryPingFunc func(ctx context.Context, ip net.IP) bool

// canaryGatewayFunc is the test seam for default-route derivation.
type canaryGatewayFunc func() (net.IP, error)

// canaryCheckOnTransition reports whether this sensor transition should run
// the gateway check: an error, the canary not already down (the keepalive
// owns the cadence then), and manual maintenance off (manual always wins —
// the canary stays dormant).
func (pw *ProbeWorker) canaryCheckOnTransition(newStatus string) bool {
	return newStatus == "error" && !pw.canaryDown() && !pw.alertSettings().maintenance
}

func (pw *ProbeWorker) canaryDown() bool {
	cw := &pw.canary
	cw.mu.Lock()
	defer cw.mu.Unlock()
	return cw.down
}

func (pw *ProbeWorker) canaryRetryGap() time.Duration {
	if pw.canaryRetryGapOverride > 0 {
		return pw.canaryRetryGapOverride
	}
	return canaryRetryGapDefault
}

func (pw *ProbeWorker) canaryKeepEvery() time.Duration {
	if pw.canaryKeepEveryOverride > 0 {
		return pw.canaryKeepEveryOverride
	}
	return canaryKeepEveryDefault
}

func (pw *ProbeWorker) canaryRoundDeadline() time.Duration {
	if pw.canaryRoundDeadlineOverride > 0 {
		return pw.canaryRoundDeadlineOverride
	}
	return canaryRoundDeadlineDefault
}

// canaryClassify runs the gateway check on a sensor error transition and
// reports whether the gateway is reachable. Single-flight: sensors erroring
// in the same tick share one check. Unreachable engages path-down on the
// first failure (this call is the trigger); a reachable verdict while
// path-down is active exits it through the digest path.
func (pw *ProbeWorker) canaryClassify(ctx context.Context) bool {
	cw := &pw.canary
	cw.mu.Lock()
	if cw.checking {
		call := cw.active
		cw.mu.Unlock()
		select {
		case <-call.done:
			return call.ok
		case <-ctx.Done():
			return false
		}
	}
	cw.checking = true
	call := &canaryCall{done: make(chan struct{})}
	cw.active = call
	cw.mu.Unlock()

	// The sensor's ctx may cancel independently. The shared probe and any
	// entry side effects belong to the worker, so a cancelled leader cannot
	// turn a reachable gateway into a fleet-wide path-down.
	// History: docs/DECISIONS.md → canary-worker-cancellation.
	probeCtx := pw.runCtx
	if probeCtx == nil {
		probeCtx = pw.stopCtx
	}
	if probeCtx == nil {
		probeCtx = context.Background()
	}
	ok := pw.canaryProbe(probeCtx)

	cw.mu.Lock()
	if probeCtx.Err() != nil {
		// A worker shutdown is not a negative gateway verdict. Clear the
		// single-flight state and wake waiters without committing an entry.
		cw.checking = false
		cw.active = nil
		cw.mu.Unlock()
		call.ok = true
		close(call.done)
		return true
	}
	cw.checking = false
	cw.active = nil
	wasDown := cw.down
	// Only a gateway that has answered at least once this process can
	// prove path-down, and the answer is keyed to THAT gateway's IP:
	// before it, an unreachable verdict is indistinguishable from a
	// gateway that never answers ICMP, a host with no derivable default
	// route, or a route change to a different unproven gateway (see
	// canaryProbe).
	entering := !ok && !wasDown && cw.reached[cw.lastIP]
	var myEpoch uint64
	if entering {
		// The entry transition commits UNDER the single-flight lock, in
		// the same critical section that clears `checking`: clearing the
		// two flags apart let a transition arriving in the gap re-probe
		// and enter again — a second keepalive overwriting since/entry.
		cw.epoch++
		myEpoch = cw.epoch
		cw.down = true
		cw.since = time.Now().UTC()
	}
	cw.mu.Unlock()
	if canaryEntryGapHook != nil {
		canaryEntryGapHook()
	}
	if entering {
		// Mute BEFORE the verdict channel closes: a transition that
		// skips the check because the canary is already down must still
		// see delivery muted, or the pre-reload window fires individual
		// cards into a dead path.
		pw.canaryEnter(probeCtx, myEpoch)
	}
	// ok is set BEFORE close: waiters read it only after <-done, and the
	// close/receive pair is the happens-before edge. Closing wakes all
	// waiters; a single channel send would wake only one.
	call.ok = ok
	close(call.done)
	if !entering && ok && wasDown {
		pw.canaryExit(ctx)
	}
	return ok
}

// canaryProbe pings the gateway up to canaryRetries times. A failed ping
// re-derives the target via canaryTarget (the configured canary_target
// when set, else the default route): a NIC rename (the zenpve outage)
// moves the gateway, and pinging the old IP would read "path down" forever
// after the new path is live. A disabled canary or a nil target is
// canary-unavailable, not unreachable: the sensor error stays a sensor
// fault, exactly like a dead ICMP engine.
// History: docs/DECISIONS.md → canary-ever-reached-gate
func (pw *ProbeWorker) canaryProbe(ctx context.Context) bool {
	if EngineDead() || pw.canaryDisabled(ctx) {
		// The ICMP engine itself is broken, or the operator disabled the
		// canary — neither is a path failure. Sensor errors classify as
		// sensor faults (pre-canary behavior).
		return true
	}
	target := pw.canaryTarget(ctx)
	if target == nil {
		return true // canary unavailable: sensor errors stay sensor errors
	}
	for i := 0; i < canaryRetries; i++ {
		if i > 0 {
			select {
			case <-time.After(pw.canaryRetryGap()):
			case <-ctx.Done():
				return false
			}
			// (external review): re-check the off switch and re-derive
			// UNCONDITIONALLY on retry — the old guarded reassignment kept
			// the stale target when re-derivation returned nil, so the nil
			// check was dead and a mid-retry disable/route loss kept
			// pinging the stale gateway instead of exiting unavailable.
			// History: docs/DECISIONS.md → canary-retry-rerive-target
			if pw.canaryDisabled(ctx) {
				return true
			}
			target = pw.canaryTarget(ctx)
			if target == nil {
				return true // re-derivation lost the gateway: unavailable, not unreachable
			}
		}
		if pw.canaryPingOnce(ctx, target) {
			return true
		}
	}
	return false
}

// canaryPingOnce is one gateway ping. The seam (pw.canaryPing) replaces the
// whole engine leg in tests; production pings through the shared ICMP
// engine. A Broken engine result counts as unreachable only when the engine
// is not already reported dead (EngineDead guards that at canaryProbe).
// Any success marks THAT gateway reached, per IP: it is the only
// evidence that an unreachable verdict later means path-down rather
// than a gateway that never answers ICMP. lastIP tracks the most recent
// attempt (success or failure) so the entry gate is keyed to the current
// target. History: docs/DECISIONS.md → canary-reached-ip-binding
func (pw *ProbeWorker) canaryPingOnce(ctx context.Context, ip net.IP) bool {
	var ok bool
	if pw.canaryPing != nil {
		ok = pw.canaryPing(ctx, ip)
	} else {
		e, err := SharedEngine(ctx)
		if err != nil {
			return false
		}
		c, cancel := context.WithTimeout(ctx, canaryPingTimeout)
		defer cancel()
		res := e.Ping(c, ip, canaryPingTimeout)
		ok = !res.Lost
	}
	cw := &pw.canary
	cw.mu.Lock()
	cw.lastIP = ip.String()
	if ok {
		if cw.reached == nil {
			cw.reached = map[string]bool{}
		}
		cw.reached[cw.lastIP] = true
	}
	cw.mu.Unlock()
	return ok
}

// canaryDisabled reports whether the operator set canary_target to "off":
// the canary is disabled fleet-wide and sensor errors stay sensor faults.
// History: docs/DECISIONS.md → canary-ever-reached-gate
func (pw *ProbeWorker) canaryDisabled(ctx context.Context) bool {
	if pw.db == nil {
		return false
	}
	return canaryDisabledValue(pw.db.GetSettingCtx(ctx, canaryTargetSetting))
}

// canaryDisabledValue is the pure form of canaryDisabled (trimmed,
// case-insensitive "off").
func canaryDisabledValue(v string) bool {
	return strings.EqualFold(strings.TrimSpace(v), "off")
}

// canaryTarget resolves the canary target: the canary_target setting when
// it is a strict IPv4 address (IPv4-mapped IPv6 is rejected), else the
// derived default gateway. "off" disables the canary and yields nil
// (unavailable, never unreachable).
// History: docs/DECISIONS.md → n3-protocol-parsing-edges
// History: docs/DECISIONS.md → canary-ever-reached-gate
func (pw *ProbeWorker) canaryTarget(ctx context.Context) net.IP {
	if pw.db != nil {
		if v := pw.db.GetSettingCtx(ctx, canaryTargetSetting); v != "" {
			if canaryDisabledValue(v) {
				return nil
			}
			if addr, err := netip.ParseAddr(v); err == nil && addr.Is4() {
				ip := addr.As4()
				return net.IP(ip[:])
			}
			log.Printf("canary: canary_target %q is not an IPv4 address — deriving default route", v)
		}
	}
	return pw.deriveGateway(ctx)
}

func (pw *ProbeWorker) deriveGateway(ctx context.Context) net.IP {
	if pw.canaryGw != nil {
		ip, _ := pw.canaryGw()
		return ip
	}
	ip, err := deriveGatewayIP(ctx)
	if err != nil {
		log.Printf("canary: default-route derivation failed: %v", err)
		return nil
	}
	_, inContainer := os.Stat("/.dockerenv")
	warnContainerBridgeGateway(ip, inContainer == nil)
	return ip
}

// canaryBridgeWarnOnce bounds the container-bridge warning to one line
// per process: deriveGateway runs on every failed ping.
var canaryBridgeWarnOnce sync.Once

// isContainerBridgeGateway reports whether ip is in 172.16.0.0/12, the
// Docker default-bridge range: a bridge's host-side address (172.17.0.1
// class) answers while the host kernel is up, so pinging it cannot see
// a host-NIC failure — the zenpve outage class the canary exists for.
// History: docs/DECISIONS.md → canary-docker-bridge-gateway
func isContainerBridgeGateway(ip net.IP) bool {
	addr, err := netip.ParseAddr(ip.String())
	return err == nil && addr.Is4() && netip.PrefixFrom(netip.AddrFrom4([4]byte{172, 16, 0, 0}), 12).Contains(addr.Unmap())
}

// warnContainerBridgeGateway logs (once) when a container's derived
// gateway looks like a Docker bridge address, so the operator knows to
// pin canary_target to the LAN router instead of trusting derivation.
func warnContainerBridgeGateway(ip net.IP, inContainer bool) {
	if !inContainer || !isContainerBridgeGateway(ip) {
		return
	}
	canaryBridgeWarnOnce.Do(func() {
		log.Printf("canary: derived gateway %s looks like a Docker bridge address — it stays reachable when the host NIC fails, so path-down will not engage for host-path outages. Set canary_target (Settings → Gateway canary) to the LAN router address.", ip)
	})
}

// canaryBootReconcile resolves a canary_silent flag left by a shutdown
// mid-outage (spec §6): gateway reachable → clear the mute; unreachable →
// re-engage path-down (fresh baseline, keepalive) so the flag is never
// orphaned. A stale mute with no one to clear it would silence the fleet
// forever. Called from Run before the first sensor errors arrive.
// A disabled canary or a nil target (no canary_target set, derivation
// failed) cannot prove path-down: the stale flag is cleared instead of
// re-engaged, so a host with no derivable gateway does not wedge muted
// for the life of the install.
// History: docs/DECISIONS.md → canary-ever-reached-gate
func (pw *ProbeWorker) canaryBootReconcile(ctx context.Context) {
	if pw.db == nil {
		return
	}
	if pw.db.GetSettingCtx(ctx, canarySilentSetting) != "1" {
		return
	}
	if pw.canaryDown() {
		return // already engaged this process
	}
	if pw.canaryDisabled(ctx) {
		pw.clearCanarySilent(ctx, "canary disabled (canary_target=off)")
		return
	}
	// A dead production ICMP engine cannot prove path-down: treat it
	// like a disabled canary and clear the stale mute rather than
	// wedge path-down on a false boot ping. The canaryPing==nil guard
	// keeps test stubs out of EngineDead.
	// History: docs/DECISIONS.md -> canary-engine-dead-exit
	if pw.canaryPing == nil && EngineDead() {
		pw.clearCanarySilent(ctx, "canary unavailable (engine dead)")
		return
	}
	target := pw.canaryTarget(ctx)
	if target == nil {
		// No gateway derivable: there is no evidence of path-down, so
		// re-engaging would mute the fleet on a guess. Clear the stale
		// flag; sensor errors stay sensor faults until a target exists
		// and has answered.
		pw.clearCanarySilent(ctx, "no gateway derivable")
		return
	}
	// The mute only re-engages if the gateway that answered is still the
	// derivable one: a route change (NIC rename, new subnet) must not
	// carry the mute to an unproven gateway. Legacy installs (no stored
	// IP — the binding key postdates their mute) cannot prove it either.
	if got := pw.db.GetSettingCtx(ctx, canaryReachedIPSetting); got != target.String() {
		pw.clearCanarySilent(ctx, "answered gateway no longer derivable")
		return
	}
	reachable := pw.canaryPingOnce(ctx, target)
	// A sensor entry may have won the race while the boot ping was in
	// flight. Its newer path-down owns the mute and must not be cleared.
	// History: docs/DECISIONS.md → canary-entry-epoch-guard.
	if pw.canaryDown() {
		return
	}
	if reachable {
		pw.clearCanarySilent(ctx, "gateway reachable")
		return
	}
	cw := &pw.canary
	cw.mu.Lock()
	cw.epoch++
	cw.down = true
	cw.since = time.Time{} // booted into the outage: duration unknown
	cw.mu.Unlock()
	// Snapshot OUTSIDE cw.mu — same reason as canaryEnter: the DB read
	// must not stall canaryDown's readers.
	entry := pw.canarySnapshotActive(ctx)
	cw.mu.Lock()
	cw.entry = entry
	cw.mu.Unlock()
	pw.startCanaryKeepalive()
	log.Printf("canary: boot mid-outage — path-down re-engaged; keepalive running")
}

// clearCanarySilent unmutes a stale canary_silent flag and reloads the
// alert snapshot. A write failure leaves the flag in place for the next
// reconcile rather than claiming the mute cleared.
// History: docs/DECISIONS.md → canary-ever-reached-gate
func (pw *ProbeWorker) clearCanarySilent(ctx context.Context, why string) {
	if err := pw.db.SetSetting(canarySilentSetting, "0"); err != nil {
		log.Printf("canary: boot reconcile failed to clear %s (%s): %v", canarySilentSetting, why, err)
		return
	}
	// Best effort: a stale IP is harmless if this clear fails (the next
	// entry overwrites it; boot reads it only while the mute is set).
	if err := pw.db.SetSetting(canaryReachedIPSetting, ""); err != nil {
		log.Printf("canary: failed to clear %s (%s): %v", canaryReachedIPSetting, why, err)
	}
	pw.reloadAlertSettings()
	log.Printf("canary: cleared stale %s at boot (%s)", canarySilentSetting, why)
}

// canaryWarm pings the gateway once at Run startup so reached is
// learned before the first sensor error can classify. One ping, not the
// 3-retry classify probe: a dead gateway must not delay the first sensor
// sync by the full retry budget. A success marks that gateway reached
// through canaryPingOnce; a failure leaves the gate closed until some
// ping lands. History: docs/DECISIONS.md → canary-reached-ip-binding
func (pw *ProbeWorker) canaryWarm(ctx context.Context) {
	if pw.db == nil || pw.canaryDisabled(ctx) {
		return
	}
	if target := pw.canaryTarget(ctx); target != nil {
		pw.canaryPingOnce(ctx, target)
	}
}

// canaryEnter completes the path-down entry canaryClassify committed
// under the single-flight lock (down/since/epoch): snapshot the baseline
// OUTSIDE cw.mu — the DB read must not stall canaryDown's readers (the
// sensor overlay, healthz) — persist the mute, and start the tracked
// keepalive. The down/since writes stay in the caller's critical section
// so no transition can slip between them. The worker ctx bounds both the
// snapshot and the mute write: a cancelled shutdown must not persist a
// poisoned canary_silent flag for the next boot.
// History: docs/DECISIONS.md -> m1-canary-state-machine-races
// History: docs/DECISIONS.md → canary-worker-cancellation.
// History: docs/DECISIONS.md → canary-entry-epoch-guard.
func (pw *ProbeWorker) canaryEnter(ctx context.Context, myEpoch uint64) {
	cw := &pw.canary
	cw.mu.Lock()
	if !cw.down || ctx.Err() != nil || cw.epoch != myEpoch {
		cw.mu.Unlock()
		return // a concurrent exit, shutdown, or newer entry won the race
	}
	cw.mu.Unlock()
	entry := pw.canarySnapshotActive(ctx)
	if canaryEntrySnapshotDoneHook != nil {
		canaryEntrySnapshotDoneHook()
	}
	cw.mu.Lock()
	if !cw.down || ctx.Err() != nil || cw.epoch != myEpoch {
		cw.mu.Unlock()
		return
	}
	cw.entry = entry
	// The answered IP is cw.lastIP under this lock: single-flight means
	// no other ping can run between the entry commit and here (the next
	// classify is a keepalive tick away), so lastIP is the gateway the
	// entry gate just keyed on.
	answeredIP := cw.lastIP
	cw.mu.Unlock()
	// Serialize the mute write with canaryExit's unmute: without the
	// shared lock a stale exit's SetSetting("0") can land AFTER this
	// entry's SetSetting("1") — unmuting alerts into a live path-down.
	// The re-check under both locks closes the window between the entry
	// commit and the write. History: docs/DECISIONS.md →
	// canary-persist-serialization.
	cw.persistMu.Lock()
	cw.mu.Lock()
	if !cw.down || ctx.Err() != nil || cw.epoch != myEpoch {
		cw.mu.Unlock()
		cw.persistMu.Unlock()
		return // superseded before the mute write landed
	}
	cw.mu.Unlock()
	if canaryEnterPersistHook != nil {
		canaryEnterPersistHook()
	}
	if pw.db != nil {
		if err := pw.db.SetSettingCtx(ctx, canarySilentSetting, "1"); err != nil {
			if ctx.Err() != nil {
				// persistMu is held (locked above) and cw.mu was already
				// released: unlock before returning, or a later canaryExit
				// blocks forever on the mute write. The ctx-cancel window
				// is tiny and shutdown-only today; the unlock is for the
				// next caller that reaches this path.
				// History: docs/DECISIONS.md → canary-enter-cancel-unlock
				cw.persistMu.Unlock()
				return
			}
			log.Printf("canary: failed to set %s: %v", canarySilentSetting, err)
		}
		// Bind the mute to the answering gateway: boot reconcile
		// re-engages only while this IP is the derivable target.
		if err := pw.db.SetSettingCtx(ctx, canaryReachedIPSetting, answeredIP); err != nil {
			log.Printf("canary: failed to set %s: %v", canaryReachedIPSetting, err)
		}
	}
	cw.persistMu.Unlock()
	if ctx.Err() != nil {
		return
	}
	pw.reloadAlertSettings()
	log.Printf("canary: gateway unreachable — path-down ON; alert delivery muted, sensors display warning")
	pw.startCanaryKeepalive()
}

// startCanaryKeepalive spawns the keepalive TRACKED in pw.wg, riding Run's
// ctx: main cancels Run's ctx before shutdownAlerts drains, so Run's
// wg.Wait reaps the keepalive before the alert drain. An untracked
// `go pw.canaryKeepalive(pw.stopCtx)` kept ticking through the pre-drain
// window, where a success fired canaryExit -> launchAlert -> alertWG.Add(1)
// concurrently with alertWG.Wait() (WaitGroup misuse panic), and the
// goroutine outlived Run into db.Close. Tests never run Run: runCtx nil
// falls back to stopCtx, which their cleanup cancels.
// History: docs/DECISIONS.md -> m1-canary-state-machine-races
func (pw *ProbeWorker) startCanaryKeepalive() {
	ctx := pw.runCtx
	if ctx == nil {
		ctx = pw.stopCtx
	}
	pw.wg.Add(1)
	go func() {
		defer pw.wg.Done()
		pw.canaryKeepalive(ctx)
	}()
}

// canaryKeepalive pings the gateway every canaryKeepEvery while path-down
// is active; the FIRST success exits (operator: "ping until it replies").
// One ping per tick, no retries: re-entry happens on the next sensor-error
// check, never here — a flapping success must not oscillate the mode.
func (pw *ProbeWorker) canaryKeepalive(ctx context.Context) {
	t := time.NewTicker(pw.canaryKeepEvery())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !pw.canaryDown() {
				return
			}
			// Operator disabled the canary mid-outage, or the shared
			// ICMP engine is dead: either way the canary can neither
			// prove nor disprove the path, so exit the mute instead of
			// wedging path-down on a false ping for the process
			// lifetime. The canaryPing==nil guard keeps test stubs out
			// of EngineDead. History: docs/DECISIONS.md -> canary-engine-dead-exit
			if (pw.canaryPing == nil && EngineDead()) || pw.canaryDisabled(ctx) {
				pw.canaryExit(ctx)
				return
			}
			target := pw.canaryTarget(ctx)
			if target != nil && pw.canaryPingOnce(ctx, target) {
				pw.canaryExit(ctx)
				return
			}
		}
	}
}

// canaryExit leaves path-down and delivers ONE digest card built from
// FRESH EVIDENCE (v1.5.3): the blind window poisons the status window, so
// the card is built by pulsing the entry sensors in a bounded round and
// counting the fresh results — not by reading the stale status column (a
// genuinely-up sensor still reads error off the poisoned column until ONE
// fresh good probe lands — fast recovery flips ERROR→up on a single reply,
// not down_after successes — so the column-based card over-lists it as
// "still down").
//
// The whole exit flow (round → digest → unmute → deliver) runs on the
// alert goroutine under stopCtx: the sensor-error path that triggered the
// exit is not blocked by the round, and the unmute waits for the digest so
// no per-sensor transition wave fires in between. The individual
// transitions of the window are collapsed into it, not re-sent — sensors
// that never recovered stay listed as still-down; the dashboard carries
// their red after the overlay lifts.
//
// The ctx parameter is the caller's (tick or keepalive) context; the async
// flow deliberately uses pw.stopCtx instead, because the caller's ctx can
// be cancelled the moment this returns.
func (pw *ProbeWorker) canaryExit(ctx context.Context) {
	cw := &pw.canary
	cw.mu.Lock()
	if !cw.down {
		cw.mu.Unlock()
		return
	}
	cw.down = false
	since := cw.since
	entry := cw.entry
	cw.entry = nil
	myEpoch := cw.epoch
	cw.mu.Unlock()

	pw.launchAlert(func() {
		// Shutdown: stopCtx is cancelled (StopAlerts) — leave canary_silent
		// at "1" so canaryBootReconcile re-resolves it next boot instead of
		// an unmute racing the drain erasing the flag mid-outage.
		if pw.stopCtx.Err() != nil {
			return
		}
		dg := pw.canaryFreshDigest(pw.stopCtx, since, entry)
		if pw.stopCtx.Err() != nil {
			return // digest aborted mid-round: no unmute on partial evidence
		}
		// Unmute now: the digest is the first delivery of the restored path.
		// A failed clear or a reload that does not take would leave the
		// fleet muted until a restart — healthz reads the in-memory flag
		// and looks normal — so retry at the keepalive cadence until the
		// snapshot shows the mute gone. Bounded by shutdown and by a newer
		// path-down entry owning the mute; a persistently failing store
		// keeps this FIFO job busy, the lesser evil against a wedged mute
		// (same wedge class as the DND scheduler's reconcile fix).
		// History: docs/DECISIONS.md → canary-unmute-retry
		// The check and the write are serialized under persistMu (outside
		// mu): without it a stale exit's SetSetting("0") can land AFTER a
		// newer entry's SetSetting("1") — unmuting alerts into a live
		// path-down. History: docs/DECISIONS.md →
		// canary-persist-serialization
		for pw.db != nil {
			cw.persistMu.Lock()
			cw.mu.Lock()
			superseded := cw.epoch != myEpoch || cw.down
			cw.mu.Unlock()
			if superseded {
				cw.persistMu.Unlock()
				log.Printf("canary: exit superseded by a newer path-down entry; mute left to it")
				return
			}
			var err error
			if canaryClearSilentSeam != nil {
				err = canaryClearSilentSeam(pw)
			} else {
				err = pw.db.SetSetting(canarySilentSetting, "0")
			}
			pw.reloadAlertSettings()
			cw.persistMu.Unlock()
			if err == nil && !pw.alertSettings().canarySilent {
				break
			}
			log.Printf("canary: unmute did not take effect (%v); retrying", err)
			// stopCtx joins retrySleepCtx as a shutdown bound: callers
			// that StopAlerts without shutdownAlerts would otherwise
			// wait out the keepalive. History: docs/DECISIONS.md ->
			// canary-unmute-stopctx-bound
			select {
			case <-time.After(pw.canaryKeepEvery()):
			case <-pw.stopCtx.Done():
				return
			case <-pw.retrySleepCtx.Done():
				return
			}
		}
		// Clear the untold marks for sensors the digest lists as still down:
		// users WERE told about those (the digest names them), so their later
		// recovery owes a real card. Recovered sensors keep their mark (the
		// digest already announced them), so their recovery card stays
		// suppressed. History: docs/DECISIONS.md → canary-untold-recovery
		for _, ref := range dg.stillDown {
			pw.dropCanaryUntold(ref.id)
		}
		pw.deliverCanaryDigest(dg)
		log.Printf("canary: gateway reachable — path-down OFF; digest: %d recovered, %d still down", dg.recovered, len(dg.stillDown))
	})
}

// canarySnapshotRowsErrSeam is a test seam replacing rows.Err() at the
// interrupted-snapshot decision point (warmChunkRowsErrSeam discipline:
// a mid-stream read fault is not otherwise drivable).
var canarySnapshotRowsErrSeam func() error

// canarySnapshotActive is the digest baseline: every sensor the worker
// probes when path-down engages.
func (pw *ProbeWorker) canarySnapshotActive(ctx context.Context) []canarySensorRef {
	if canarySnapshotSeam != nil {
		canarySnapshotSeam()
	}
	if pw.db == nil {
		return nil
	}
	rows, err := pw.db.QueryContext(ctx, `SELECT id, name FROM sensors WHERE state = 'active'`)
	if err != nil {
		log.Printf("canary: active-sensor snapshot failed: %v", err)
		return nil
	}
	defer rows.Close()
	var out []canarySensorRef
	for rows.Next() {
		var r canarySensorRef
		if err := rows.Scan(&r.id, &r.name); err != nil {
			continue
		}
		out = append(out, r)
	}
	err = rows.Err()
	if canarySnapshotRowsErrSeam != nil {
		err = canarySnapshotRowsErrSeam()
	}
	if err != nil {
		// A silent truncation drops sensors from the recovery digest AND
		// from the dg.stillDown clear — still-down sensors go unreported
		// and their eventual recovery cards stay suppressed.
		// History: docs/DECISIONS.md -> canary-snapshot-rows-err
		log.Printf("canary: active-sensor snapshot interrupted: %v", err)
	}
	return out
}

// canaryDigest is the blind-window summary: the entry baseline counted
// against fresh probe evidence (v1.5.3), with derived status only as the
// fallback for sensors the round could not report.
type canaryDigest struct {
	since     time.Time // zero = booted into the outage
	entryN    int
	recovered int
	stillDown []canarySensorRef // complete list; the card caps the names
}

// canaryFreshDigest builds the recovery digest from FRESH EVIDENCE: a
// bounded probe round pulses every entry sensor, a sensor whose fresh probe
// was lost is still-down, one that answered is recovered. The derived status
// column is poisoned by the blind window (a genuinely-up sensor still reads
// error until down_after consecutive successes flush it), so it is only the
// fallback for sensors the round could not report (deleted mid-round, or
// probe cancelled at the deadline) — never for one with a fresh result.
func (pw *ProbeWorker) canaryFreshDigest(ctx context.Context, since time.Time, entry []canarySensorRef) canaryDigest {
	dg := canaryDigest{since: since, entryN: len(entry)}
	if len(entry) == 0 || pw.db == nil {
		return dg
	}
	fresh := pw.canaryProbeRound(ctx, entry)

	ids := make([]string, len(entry))
	for i, e := range entry {
		ids[i] = e.id
	}
	statuses, err := pw.db.SensorStatusesFor(ctx, ids)
	if err != nil {
		// Degraded: no fallback and no deleted-check. Fresh results are
		// still truthful; a sensor without one has nothing reliable to say.
		log.Printf("canary: digest status read failed — building from fresh probes only: %v", err)
		statuses = nil
	}
	for _, e := range entry {
		if lost, reported := fresh[e.id]; reported {
			if lost {
				dg.stillDown = append(dg.stillDown, e)
				continue
			}
			dg.recovered++
			continue
		}
		if statuses == nil {
			continue // degraded + no fresh result: nothing truthful to say
		}
		st, ok := statuses[e.id]
		if !ok {
			continue // deleted mid-window: out of the digest entirely
		}
		if st == "error" {
			dg.stillDown = append(dg.stillDown, e)
			continue
		}
		dg.recovered++
	}
	return dg
}

// canaryRoundConcurrency bounds the digest round's fan-out: one goroutine
// per entry sensor fires the whole fleet at once on a large fleet (socket
// + DB flood); the round deadline bounds the wall time either way.
const canaryRoundConcurrency = 16

// canaryProbeRound pulses each entry sensor once — concurrently, bounded
// by canaryRoundConcurrency, each with its own configured timeout — and
// reports which were lost. Bounded by canaryRoundDeadline: a sensor whose
// probe has not landed by then is absent from the map (the caller falls
// back to derived status). Rows are NOT written — these are digest-evidence
// probes; the next scheduled tick records its own fresh row within one
// interval, and writing here would duplicate the probe-write path
// (guarded INSERT + statsCache lockstep) in the most-adjudicated region
// for no digest benefit.
// History: docs/DECISIONS.md -> m3-digest-gating-and-bounded-round
func (pw *ProbeWorker) canaryProbeRound(ctx context.Context, entry []canarySensorRef) map[string]bool {
	if len(entry) == 0 || pw.db == nil {
		return nil
	}
	roundCtx, cancel := context.WithTimeout(ctx, pw.canaryRoundDeadline())
	defer cancel()
	out := make(map[string]bool, len(entry))
	ids := make([]string, len(entry))
	for i, e := range entry {
		ids[i] = e.id
	}
	configs, err := pw.db.SensorProbeConfigsFor(roundCtx, ids)
	if err != nil {
		log.Printf("canary: digest config batch failed: %v", err)
		return out
	}
	type canaryProbeTarget struct {
		id      string
		cfg     sensorConfig
		timeout time.Duration
	}
	targets := make([]canaryProbeTarget, 0, len(entry))
	for _, e := range entry {
		cfg, ok := configs[e.id]
		if !ok {
			continue // deleted, paused, or unreadable: no fresh result
		}
		timeout := time.Duration(cfg.TimeoutMS) * time.Millisecond
		if timeout <= 0 {
			timeout = pingNowTimeout
		}
		// Full config, not target-only: the digest round must probe with
		// the sensor's real HTTP checks and DNS query config — the legacy
		// target-only dispatch ran DNS sensors as ICMP pings and HTTP
		// sensors without their checks, misreading path-recovery digests.
		// History: docs/DECISIONS.md → canary-probe-checks-full-config.
		targets = append(targets, canaryProbeTarget{id: e.id, cfg: sensorConfig{
			id: e.id, target: cfg.Target, probeType: cfg.Type,
			expectedStatuses: cfg.ExpectedStatuses,
			bodyContains:     cfg.BodyContains,
			bodyNotContains:  cfg.BodyNotContains,
			dnsServer:        cfg.DNSServer,
			dnsName:          cfg.DNSName,
			dnsType:          cfg.DNSType,
			dnsExpected:      cfg.DNSExpected,
		}, timeout: timeout})
	}
	workers := min(len(targets), canaryRoundConcurrency)
	if workers == 0 {
		return out
	}
	jobs := make(chan canaryProbeTarget, len(targets))
	for _, target := range targets {
		jobs <- target
	}
	close(jobs)

	var mu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for target := range jobs {
				if roundCtx.Err() != nil {
					continue
				}
				func() {
					// A panic in one sensor's probe must not take the
					// process down or stop the other workers.
					defer func() {
						if r := recover(); r != nil {
							log.Printf("canary: digest round panic on sensor %s: %v", target.id, r)
						}
					}()
					o := pw.runProbeConfig(roundCtx, target.cfg, target.timeout)
					if roundCtx.Err() != nil {
						return // a cancelled result is an artifact, not a measurement
					}
					mu.Lock()
					out[target.id] = o.lost
					mu.Unlock()
				}()
			}
		}()
	}
	wg.Wait()
	return out
}

// deliverCanaryDigest sends the ONE path-restored card to every active
// provider (same fan-out contract as deliverStormSummary). No retry: the
// dashboard banner is the reliable signal during a path failure, and a
// digest that fires late is worse than one that does not (spec open
// question, leaning no).
func (pw *ProbeWorker) deliverCanaryDigest(dg canaryDigest) {
	// Maintenance or a manual mute can begin between the exit decision
	// and this delivery (launchAlert queues the job, it does not run it
	// inline): re-check so the card never lands in a chat silenced in
	// the gap — same contract as deliverStormSummary.
	if !pw.alertsEnabled() {
		// A DND window that outlasts path-down must not swallow the outage
		// report: errors seen during path-down were canary-blind, so no
		// silent-suppressed mark was taken at transition time. Mark the
		// still-down ids here so the DND-exit edge replays them; the
		// replay re-checks scope and status at fire time. Maintenance is
		// excluded — its exit path handles its own reporting.
		// History: docs/DECISIONS.md → pathdown-digest-dnd-mark
		if s := pw.alertSettings(); s.silent && !s.maintenance {
			for _, e := range dg.stillDown {
				pw.markSilentSuppressed(e.id)
			}
		}
		log.Printf("canary: digest not delivered — alerts silenced in the gap")
		return
	}
	dests, ok := pw.resolveDestinations()
	if !ok {
		log.Printf("canary: digest not delivered — provider list unreadable")
		return
	}
	var wg sync.WaitGroup
	outs := make([]deliveryOutcome, len(dests))
	for i := range outs {
		outs[i] = deliveryRetryable
	}
	subject := fmt.Sprintf("pulsemon: path restored — %d sensors back to normal, %d still down", dg.recovered, len(dg.stillDown))
	for i, d := range dests {
		wg.Add(1)
		go func(i int, d dest) {
			defer wg.Done()
			defer alertPanicRecovered("canary-digest-" + d.p.Kind)
			switch d.p.Kind {
			case "google_chat":
				outs[i] = outcomeOfPost(pw.postJSON(d.url, map[string]any{"text": canaryDigestMarkdown(dg, false)}))
			case "discord":
				outs[i] = outcomeOfPost(pw.postJSON(d.url, map[string]any{
					"content":          canaryDigestMarkdown(dg, true),
					"allowed_mentions": map[string]any{"parse": []string{}},
				}))
			case "telegram":
				outs[i] = outcomeOfPost(pw.postJSON(d.url, map[string]any{
					"chat_id":    d.chatID,
					"text":       canaryDigestHTML(dg),
					"parse_mode": "HTML",
				}))
			case "smtp":
				if d.smtp == nil {
					outs[i] = deliveryPermanent
				} else {
					outs[i] = pw.sendSMTPWithRetry(*d.smtp, d.url, subject, canaryDigestPlain(dg))
				}
			default:
				outs[i] = deliveryPermanent
			}
		}(i, d)
	}
	wg.Wait()
	if out := combineOutcomes(outs); out != deliveryOK {
		log.Printf("canary: digest failed on all %d providers (%s); notification lost (the dashboard banner was the reliable signal)", len(dests), out)
	}
}

// canaryDigestBlurb is the blind-window duration line. A boot into the
// outage has no known start: "since last boot".
func canaryDigestBlurb(dg canaryDigest) string {
	if dg.since.IsZero() {
		return "blind since last boot"
	}
	m := int(time.Since(dg.since).Minutes())
	if m < 1 {
		m = 1
	}
	return fmt.Sprintf("blind %dm — gateway unreachable", m)
}

func joinNames(names []string, sep string) string {
	out := ""
	for i, n := range names {
		if i > 0 {
			out += sep
		}
		out += n
	}
	return out
}

// canaryDigestMarkdown renders the Google Chat / Discord card. Discord
// bolds with ** and takes mention-neutralized names; Google Chat uses *.
// Wording is PROVISIONAL (operator: see it live, tweak later).
func canaryDigestMarkdown(dg canaryDigest, discord bool) string {
	bold := func(s string) string {
		if discord {
			return "**" + s + "**"
		}
		return "*" + s + "*"
	}
	name := func(s string) string {
		if discord {
			return discordEscape(discordMentionSafe(s))
		}
		return mdEscape(s)
	}
	var b []string
	b = append(b, "✅ "+bold("pulsemon: path restored"))
	b = append(b, bold("Blind window")+": "+canaryDigestBlurb(dg))
	b = append(b, bold("Fleet")+fmt.Sprintf(": %d sensors back to normal", dg.recovered))
	if n := len(dg.stillDown); n > 0 {
		names := make([]string, 0, n)
		for i, s := range dg.stillDown {
			if i == canaryStillDownNames {
				names = append(names, fmt.Sprintf("+%d more", n-canaryStillDownNames))
				break
			}
			names = append(names, name(s.name))
		}
		b = append(b, fmt.Sprintf("%s: %s", bold(fmt.Sprintf("Still down (%d)", n)), joinNames(names, ", ")))
	}
	return strings.Join(b, "\n")
}

// canaryDigestHTML renders the Telegram card.
func canaryDigestHTML(dg canaryDigest) string {
	esc := html.EscapeString
	var b []string
	b = append(b, "✅ <b>pulsemon: path restored</b>")
	b = append(b, "<b>Blind window</b>: "+esc(canaryDigestBlurb(dg)))
	b = append(b, fmt.Sprintf("<b>Fleet</b>: %d sensors back to normal", dg.recovered))
	if n := len(dg.stillDown); n > 0 {
		names := make([]string, 0, n)
		for i, s := range dg.stillDown {
			if i == canaryStillDownNames {
				names = append(names, fmt.Sprintf("+%d more", n-canaryStillDownNames))
				break
			}
			names = append(names, esc(s.name))
		}
		b = append(b, fmt.Sprintf("<b>Still down (%d)</b>: %s", n, joinNames(names, ", ")))
	}
	return strings.Join(b, "\n")
}

// canaryDigestPlain renders the SMTP body.
func canaryDigestPlain(dg canaryDigest) string {
	var b []string
	b = append(b, "pulsemon: path restored")
	b = append(b, "Blind window: "+canaryDigestBlurb(dg))
	b = append(b, fmt.Sprintf("Fleet: %d sensors back to normal", dg.recovered))
	if n := len(dg.stillDown); n > 0 {
		names := make([]string, 0, n)
		for i, s := range dg.stillDown {
			if i == canaryStillDownNames {
				names = append(names, fmt.Sprintf("+%d more", n-canaryStillDownNames))
				break
			}
			names = append(names, s.name)
		}
		b = append(b, fmt.Sprintf("Still down (%d): %s", n, joinNames(names, ", ")))
	}
	return strings.Join(b, "\n")
}
