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

	// canaryStillDownNames caps the named still-down list on the digest
	// card; the COUNT is always complete.
	canaryStillDownNames = 8
)

// canary timing defaults (overridable per worker for tests).
const (
	canaryRetryGapDefault    = 2 * time.Second
	canaryKeepEveryDefault   = 30 * time.Second
	canaryDigestGraceDefault = 10 * time.Second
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
	mu       sync.Mutex
	down     bool
	since    time.Time         // path-down start; zero = booted into the outage
	entry    []canarySensorRef // active sensors at entry (digest baseline)
	checking bool
	resultCh chan bool // single-flight verdict for concurrent error transitions
}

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

func (pw *ProbeWorker) canaryDigestGrace() time.Duration {
	if pw.canaryDigestGraceOverride > 0 {
		return pw.canaryDigestGraceOverride
	}
	return canaryDigestGraceDefault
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
		ch := cw.resultCh
		cw.mu.Unlock()
		select {
		case ok := <-ch:
			return ok
		case <-ctx.Done():
			return false
		}
	}
	cw.checking = true
	cw.resultCh = make(chan bool, 1)
	cw.mu.Unlock()

	ok := pw.canaryProbe(ctx)

	cw.mu.Lock()
	cw.checking = false
	ch := cw.resultCh
	cw.resultCh = nil
	wasDown := cw.down
	cw.mu.Unlock()
	ch <- ok

	switch {
	case !ok && !wasDown:
		pw.canaryEnter(ctx)
	case ok && wasDown:
		pw.canaryExit(ctx)
	}
	return ok
}

// canaryProbe pings the gateway up to canaryRetries times. A failed ping
// re-derives the default route first: a NIC rename (the zenpve outage)
// moves the gateway, and pinging the old IP would read "path down" forever
// after the new path is live.
func (pw *ProbeWorker) canaryProbe(ctx context.Context) bool {
	if EngineDead() {
		// The ICMP engine itself is broken — that is not a path failure.
		// Sensor errors classify as sensor faults (pre-canary behavior).
		return true
	}
	target := pw.canaryTarget(ctx)
	for i := 0; i < canaryRetries; i++ {
		if i > 0 {
			select {
			case <-time.After(pw.canaryRetryGap()):
			case <-ctx.Done():
				return false
			}
		}
		if target == nil {
			return false // no gateway derivable: treat as unreachable
		}
		if pw.canaryPingOnce(ctx, target) {
			return true
		}
		if t := pw.deriveGateway(ctx); t != nil {
			target = t
		}
	}
	return false
}

// canaryPingOnce is one gateway ping. The seam (pw.canaryPing) replaces the
// whole engine leg in tests; production pings through the shared ICMP
// engine. A Broken engine result counts as unreachable only when the engine
// is not already reported dead (EngineDead guards that at canaryProbe).
func (pw *ProbeWorker) canaryPingOnce(ctx context.Context, ip net.IP) bool {
	if pw.canaryPing != nil {
		return pw.canaryPing(ctx, ip)
	}
	e, err := SharedEngine(ctx)
	if err != nil {
		return false
	}
	c, cancel := context.WithTimeout(ctx, canaryPingTimeout)
	defer cancel()
	res := e.Ping(c, ip, canaryPingTimeout)
	return !res.Lost
}

// canaryTarget resolves the canary target: the canary_target setting when
// it parses as an IPv4 address, else the derived default gateway.
func (pw *ProbeWorker) canaryTarget(ctx context.Context) net.IP {
	if pw.db != nil {
		if v := pw.db.GetSettingCtx(ctx, canaryTargetSetting); v != "" {
			if ip := net.ParseIP(v); ip != nil && ip.To4() != nil {
				return ip.To4()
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
	ip, err := deriveGatewayIP()
	if err != nil {
		log.Printf("canary: default-route derivation failed: %v", err)
		return nil
	}
	return ip
}

// canaryBootReconcile resolves a canary_silent flag left by a shutdown
// mid-outage (spec §6): gateway reachable → clear the mute; unreachable →
// re-engage path-down (fresh baseline, keepalive) so the flag is never
// orphaned. A stale mute with no one to clear it would silence the fleet
// forever. Called from Run before the first sensor errors arrive.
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
	if pw.canaryPingOnce(ctx, pw.canaryTarget(ctx)) {
		if err := pw.db.SetSetting(canarySilentSetting, "0"); err != nil {
			log.Printf("canary: boot reconcile failed to clear %s: %v", canarySilentSetting, err)
			return
		}
		pw.reloadAlertSettings()
		log.Printf("canary: cleared stale %s at boot (gateway reachable)", canarySilentSetting)
		return
	}
	cw := &pw.canary
	cw.mu.Lock()
	cw.down = true
	cw.since = time.Time{} // booted into the outage: duration unknown
	cw.entry = pw.canarySnapshotActive(ctx)
	cw.mu.Unlock()
	go pw.canaryKeepalive(pw.stopCtx)
	log.Printf("canary: boot mid-outage — path-down re-engaged; keepalive running")
}

// canaryEnter engages path-down: mute delivery fleet-wide through the
// snapshot seam (silent_active precedent), snapshot the active sensors as
// the digest baseline, and start the keepalive loop.
func (pw *ProbeWorker) canaryEnter(ctx context.Context) {
	cw := &pw.canary
	cw.mu.Lock()
	cw.down = true
	cw.since = time.Now().UTC()
	cw.entry = pw.canarySnapshotActive(ctx)
	cw.mu.Unlock()
	if pw.db != nil {
		if err := pw.db.SetSetting(canarySilentSetting, "1"); err != nil {
			log.Printf("canary: failed to set %s: %v", canarySilentSetting, err)
		}
	}
	pw.reloadAlertSettings()
	log.Printf("canary: gateway unreachable — path-down ON; alert delivery muted, sensors display warning")
	go pw.canaryKeepalive(pw.stopCtx)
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
			target := pw.canaryTarget(ctx)
			if target != nil && pw.canaryPingOnce(ctx, target) {
				pw.canaryExit(ctx)
				return
			}
		}
	}
}

// canaryExit leaves path-down: wait the digest grace (recovering sensors
// re-derive on their own probe tick), count the blind window against the
// entry snapshot, unmute, and deliver ONE digest card. The individual
// transitions of the window are collapsed into it, not re-sent — sensors
// that never recovered stay listed as still-down; the dashboard carries
// their red after the overlay lifts.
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
	cw.mu.Unlock()

	select {
	case <-time.After(pw.canaryDigestGrace()):
	case <-ctx.Done():
		return
	}

	dg := pw.canaryBuildDigest(ctx, since, entry)

	// Unmute now: the digest is the first delivery of the restored path.
	if pw.db != nil {
		if err := pw.db.SetSetting(canarySilentSetting, "0"); err != nil {
			log.Printf("canary: failed to clear %s: %v", canarySilentSetting, err)
		}
	}
	pw.reloadAlertSettings()

	pw.launchAlert(func() {
		pw.deliverCanaryDigest(dg)
	})
	log.Printf("canary: gateway reachable — path-down OFF; digest: %d recovered, %d still down", dg.recovered, len(dg.stillDown))
}

// canarySnapshotActive is the digest baseline: every sensor the worker
// probes when path-down engages.
func (pw *ProbeWorker) canarySnapshotActive(ctx context.Context) []canarySensorRef {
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
	return out
}

// canaryDigest is the blind-window summary: the entry baseline counted
// against current derived status.
type canaryDigest struct {
	since     time.Time // zero = booted into the outage
	entryN    int
	recovered int
	stillDown []canarySensorRef // complete list; the card caps the names
}

func (pw *ProbeWorker) canaryBuildDigest(ctx context.Context, since time.Time, entry []canarySensorRef) canaryDigest {
	dg := canaryDigest{since: since, entryN: len(entry)}
	if len(entry) == 0 || pw.db == nil {
		return dg
	}
	ids := make([]string, len(entry))
	for i, e := range entry {
		ids[i] = e.id
	}
	statuses, err := pw.db.SensorStatusesFor(ctx, ids)
	if err != nil {
		log.Printf("canary: digest status read failed: %v", err)
		return dg
	}
	for _, e := range entry {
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

// deliverCanaryDigest sends the ONE path-restored card to every active
// provider (same fan-out contract as deliverStormSummary). No retry: the
// dashboard banner is the reliable signal during a path failure, and a
// digest that fires late is worse than one that does not (spec open
// question, leaning no).
func (pw *ProbeWorker) deliverCanaryDigest(dg canaryDigest) {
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
			return discordMentionSafe(s)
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
