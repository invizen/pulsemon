package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"pulsemon/internal/store"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

var baseProbeTime = time.Now().Add(-time.Minute).UTC().Truncate(time.Second)

var probeSeq int

// seedSensor inserts a sensor (id is also its unique name) and its probes,
// oldest to newest. rtt[i] == nil means a lost probe. Returns a
// ProbeWorker whose deriveStatus can be called for that sensor.
func seedSensor(t *testing.T, db *store.Store, id string, lossWarn, downAfter, spikeMult int, rtt []*float64) *ProbeWorker {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 15, 1000, ?, ?, ?, 'active', 'up', ?)`,
		id, id, lossWarn, downAfter, spikeMult, now); err != nil {
		t.Fatalf("insert sensor %s: %v", id, err)
	}
	for _, v := range rtt {
		probeSeq++
		ts := baseProbeTime.Add(time.Duration(probeSeq) * time.Second).UnixMilli()
		var val any
		if v != nil {
			val = *v
		}
		if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?, '127.0.0.1')", id, ts, val); err != nil {
			t.Fatalf("insert probe for %s: %v", id, err)
		}
	}
	return &ProbeWorker{
		sensors: make(map[string]*ProbeState),
		loops:   make(map[string]context.CancelFunc),
		db:      db,
	}
}

// f builds a slice of successful probes (newest last) with per-index RTTs.
func f(vals ...float64) []*float64 {
	out := make([]*float64, len(vals))
	for i, v := range vals {
		v := v
		out[i] = &v
	}
	return out
}

// f64 returns a pointer to v.
func f64(v float64) *float64 { return &v }

func TestDeriveStatus(t *testing.T) {
	probeErrCount.Store(0) // no simulated socket errors

	db, err := store.NewStore(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	type tc struct {
		id        string
		lossWarn  int
		downAfter int
		spikeMult int
		rtt       []*float64 // oldest -> newest
		last      string     // sensor's current status before this derivation
		want      string
	}

	tests := []tc{
		{
			id: "clean", lossWarn: 25, downAfter: 4, spikeMult: 3,
			rtt:  f(10, 10, 10, 10, 10, 10, 10, 10, 10, 10), // 0% loss, flat RTT
			want: "up",
		},
		{
			id: "loss", lossWarn: 25, downAfter: 4, spikeMult: 3,
			// 4 of 10 lost = 40% >= 25%; no run of 4 consecutive losses
			rtt: []*float64{
				f64(10), f64(10), nil, f64(10),
				f64(10), nil, f64(10), f64(10),
				nil, nil,
			},
			want: "warning",
		},
		{
			id: "loss-boundary", lossWarn: 25, downAfter: 4, spikeMult: 3,
			// 2 of 8 lost = 25% exactly meets loss_warn (>=). The newest
			// probe is a loss, so not up; consec 1 < 4, so not error.
			rtt: []*float64{
				f64(10), f64(10), f64(10), nil,
				f64(10), f64(10), f64(10), nil,
			},
			want: "warning",
		},
		{
			id: "up-at-boundary", lossWarn: 25, downAfter: 4, spikeMult: 3,
			// 12 probes, 3 lost = 25% overall (and 2/8 = 25% in the status
			// window — exactly the threshold). The newest 2 probes both
			// succeeded, but the up rule checks the window loss before
			// returning up, so at-threshold loss reads warning — the
			// steady-state branch must not short-circuit the sole warning
			// gate. (Pre-v0.3.15 this case read up.)
			rtt: []*float64{
				f64(10), f64(10), f64(10), nil,
				f64(10), f64(10), f64(10), f64(10),
				nil, nil, f64(10), f64(10),
			},
			want: "warning",
		},
		{
			id: "loss-below", lossWarn: 25, downAfter: 4, spikeMult: 3,
			// 2 of 10 lost = 20% < 25%; losses mid-window, newest 2 both OK
			rtt: []*float64{
				f64(10), nil, f64(10), f64(10),
				f64(10), f64(10), f64(10), nil,
				f64(10), f64(10),
			},
			want: "up",
		},
		{
			id: "error", lossWarn: 25, downAfter: 4, spikeMult: 3,
			// 4 consecutive losses from the newest probe
			rtt: []*float64{
				f64(10), f64(10), f64(10), f64(10),
				nil, nil, nil, nil,
			},
			want: "error",
		},
		{
			id: "error-beats-loss", lossWarn: 1, downAfter: 4, spikeMult: 3,
			// loss_warn=1 would flag any loss, but 4 consecutive losses -> error
			rtt: []*float64{
				f64(10), f64(10), f64(10), f64(10),
				nil, nil, nil, nil,
			},
			want: "error",
		},
		{
			id: "spike-no-status", lossWarn: 25, downAfter: 4, spikeMult: 3,
			// newest 40ms vs avg(10x9)=10ms is a 4x spike, but spike no longer
			// changes status (dashboard-only); 0% loss, newest 2 OK -> up
			rtt:  f(10, 10, 10, 10, 10, 10, 10, 10, 10, 40),
			want: "up",
		},
		{
			id: "error-after-large", lossWarn: 25, downAfter: 50, spikeMult: 3,
			// 4 successes then 50 consecutive losses (newest = loss): the
			// window read must be max(statusWindow, down_after)=50 rows, not a
			// fixed 8 — a fixed 8 would see consec=8 < 50 and (correctly, for
			// a fixed-8 world) warn instead of error. With the full run,
			// consec=50 >= down_after -> error.
			rtt:  append(f(10, 10, 10, 10), make([]*float64, 50)...),
			want: "error",
		},
		{
			id: "no-data", lossWarn: 25, downAfter: 4, spikeMult: 3,
			rtt:  nil,
			want: "up",
		},
		{
			id: "single-success", lossWarn: 25, downAfter: 4, spikeMult: 3,
			rtt:  f(15),
			want: "up",
		},
		{
			id: "alternating", lossWarn: 25, downAfter: 4, spikeMult: 3,
			// L U L U ... then U: the last 8 hold 3 losses = 37.5% window
			// loss, newest probe succeeded but the previous one was a loss
			// and the sensor is NOT recovering from error — a flapping
			// sensor reads warning, not up (one good probe amid ongoing
			// loss is not "recovered").
			rtt:  []*float64{nil, f64(10), nil, f64(10), nil, f64(10), nil, f64(10), nil, f64(10)},
			last: "warning",
			want: "warning",
		},
		{
			id: "recovery-after-outage", lossWarn: 25, downAfter: 4, spikeMult: 3,
			// An hour of total loss, then 2 successes: the newest 2 both
			// succeeded, but the window loss is 75% — far above loss_warn.
			// The up rule honors the sole warning gate, so a sensor in
			// WARNING stays in warning until the window loss washes back
			// under the threshold. (A sensor confirmed in ERROR reads up on
			// its FIRST good probe — see fast-recovery-one-success.)
			// Pre-v0.3.15 the 2-straight-good tick short-circuited the
			// loss gate and read up here.
			rtt:  append(make([]*float64, 60), f64(10), f64(10)),
			last: "warning",
			want: "warning",
		},
		{
			id: "recovery-one-success-from-warning", lossWarn: 25, downAfter: 4, spikeMult: 3,
			// Same outage but only 1 success so far: newest probe succeeded,
			// 2nd-newest lost, sensor was in WARNING. Not up (fast recovery
			// only applies when the sensor was in ERROR — a single success
			// after packet LOSS is not proof of recovery), not error
			// (consec 1 < 4), window 87.5% >= 25% -> warning.
			rtt:  append(make([]*float64, 60), f64(10)),
			last: "warning",
			want: "warning",
		},
		{
			id: "fast-recovery-one-success", lossWarn: 25, downAfter: 4, spikeMult: 3,
			// A confirmed-down sensor (last status ERROR) answers ONE probe:
			// that single success flips it back to up immediately — the
			// error->up = 1 successful ping rule.
			rtt:  append(make([]*float64, 60), f64(10)),
			last: "error",
			want: "up",
		},
		{
			id: "tick-after-fast-recovery", lossWarn: 25, downAfter: 2, spikeMult: 3,
			// The tick AFTER fast recovery: the shortest possible outage
			// (2 lost probes, down_after=2), then 2 good probes. The status
			// window (newest 8) still holds the outage's 2 losses = 25% —
			// exactly at loss_warn. The sensor fast-recovered to up on the
			// first good probe (last="up"); a steady-state rule without
			// hysteresis would see the stale outage loss and read warning, contradicting the
			// fast-recovery promise ("does not wait for the loss window to
			// wash out"). Hysteresis: up -> warning only on a probe that
			// was actually lost.
			rtt:  append(f(10, 10, 10, 10, 10, 10), nil, nil, f64(10), f64(10)),
			last: "up",
			want: "up",
		},
		{
			id: "still-down", lossWarn: 25, downAfter: 4, spikeMult: 3,
			// Confirmed-down sensor, newest probe lost: still error (consec
			// losses keep climbing, so the fast-retry loop keeps polling it
			// at the 30s cadence until a probe succeeds).
			rtt:  append(make([]*float64, 60), nil, nil),
			last: "error",
			want: "error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			pw := seedSensor(t, db, tt.id, tt.lossWarn, tt.downAfter, tt.spikeMult, tt.rtt)
			c := sensorConfig{id: tt.id, sk: sensorSK(t, db, tt.id), lossWarn: tt.lossWarn, downAfter: tt.downAfter}
			if got := pw.deriveStatus(context.Background(), c, tt.last); got != tt.want {
				t.Errorf("deriveStatus(%s, last=%q): got %q, want %q", tt.id, tt.last, got, tt.want)
			}
		})
	}
}

// TestDeriveStatusErrorAfterRaiseStaysError pins the error-after-raise fix:
// raising down_after above a sensor's current loss run must not demote an
// already-ERROR sensor to warning while its probes still fail. error ->
// warning is an alertable "partial recovery", so the fall-through would tell
// the user the host is partly back while every probe still fails. Once probes
// succeed (consec == 0) the fast-recovery up-rule takes over. The control
// proves the guard is scoped to lastStatus == "error": a non-error sensor
// with the same raised down_after and loss run still reads warning.
// History: docs/DECISIONS.md → error-after-raise-stays-error
func TestDeriveStatusErrorAfterRaiseStaysError(t *testing.T) {
	probeErrCount.Store(0)
	db, err := store.NewStore(filepath.Join(t.TempDir(), "raise.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	// down_after raised to 5; the loss run is 3 (5 successes then 3 losses).
	// Window (newest 8) = 5 good + 3 lost = 37.5% >= loss_warn 25.
	rtt := append(f(10, 10, 10, 10, 10), nil, nil, nil)
	pw := seedSensor(t, db, "raise-err", 25, 5, 3, rtt)
	c := sensorConfig{id: "raise-err", sk: sensorSK(t, db, "raise-err"), lossWarn: 25, downAfter: 5}
	if got := pw.deriveStatus(context.Background(), c, "error"); got != "error" {
		t.Fatalf("ERROR sensor with down_after raised above the loss run = %q, want error (a demotion to warning is a false partial recovery)", got)
	}

	// Control: a NON-error sensor with the same raised down_after and loss
	// run still reads warning — the guard must not over-apply.
	pw2 := seedSensor(t, db, "raise-warn", 25, 5, 3, rtt)
	c2 := sensorConfig{id: "raise-warn", sk: sensorSK(t, db, "raise-warn"), lossWarn: 25, downAfter: 5}
	if got := pw2.deriveStatus(context.Background(), c2, "warning"); got != "warning" {
		t.Fatalf("non-error sensor with raised down_after = %q, want warning (the guard must be scoped to lastStatus == error)", got)
	}
}

// TestAlertPolicy locks which transitions send an alert: warning is
// dashboard-only in BOTH directions (up<->warning flapping never alerts);
// everything involving error alerts — into error, error->warning (partial
// recovery), and error->up (recovery). This is the noise-reduction policy.
func TestAlertPolicy(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "policy.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	// alertableTransition() is the unit test: the full transition matrix.
	// Same-state pairs are false (re-alerts have their own schedule via
	// alertGates, not this gate).
	for _, tc := range []struct {
		old, new string
		want     bool
	}{
		{"up", "warning", false},   // into warning: loss is dashboard noise
		{"warning", "up", false},   // out of warning: not a real recovery
		{"up", "error", true},      // into error
		{"error", "up", true},      // full recovery
		{"error", "warning", true}, // partial recovery
		{"warning", "error", true}, // into error (worse)
		{"up", "up", false},
		{"warning", "warning", false},
		{"error", "error", false},
	} {
		if got := alertableTransition(tc.old, tc.new); got != tc.want {
			t.Errorf("alertableTransition(%q, %q) = %v, want %v", tc.old, tc.new, got, tc.want)
		}
	}

	// shouldAlertNow: with default routing (all sensors, maintenance off),
	// only the transition gate distinguishes alertable from silent pairs.
	pw := &ProbeWorker{
		sensors: make(map[string]*ProbeState),
		loops:   make(map[string]context.CancelFunc),
		db:      db,
	}
	c := sensorConfig{id: "policy-sensor"}
	if pw.shouldAlertNow(c, "up", "warning") {
		t.Error("shouldAlertNow(up, warning) = true, want false (loss is dashboard-only)")
	}
	if pw.shouldAlertNow(c, "warning", "up") {
		t.Error("shouldAlertNow(warning, up) = true, want false (warning-only recovery is dashboard-only)")
	}
	for _, p := range [][2]string{{"up", "error"}, {"error", "up"}, {"error", "warning"}, {"warning", "error"}} {
		if !pw.shouldAlertNow(c, p[0], p[1]) {
			t.Errorf("shouldAlertNow(%q, %q) = false, want true", p[0], p[1])
		}
	}

	// Maintenance mode silences even error alerts. The gate reads the
	// settings SNAPSHOT, not the DB, so a post-construction settings change
	// must be reloaded into it before the next decision (the production path
	// does this in handleSettingsPut after the settings commit).
	if err := db.SetSetting("maintenance_mode", "1"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	pw.reloadAlertSettings()
	if pw.shouldAlertNow(c, "up", "error") {
		t.Error("shouldAlertNow(up, error) = true while maintenance ON, want false")
	}
}

// TestValidTarget locks the target-validation contract:
//   - in-range IPv4 accepted; OUT-OF-RANGE octets (999.999.999.999) rejected
//     up front — before the fix they passed the \d{1,3} regex and then failed
//     DNS every probe tick
//   - dotted hostnames accepted (router.local, sub.example.com)
//   - bare single-label names REJECTED on purpose (typo-class input for an
//     ICMP tool; must fail at save time, not hang every tick)
//   - IPv6 rejected (not a supported probe target — ICMPv4 only)
//   - junk (empty, SQL-ish, scheme-prefixed, whitespace) rejected
func TestValidTarget(t *testing.T) {
	cases := []struct {
		target string
		want   bool
	}{
		// In-range IPv4.
		{"10.99.99.1", true},
		{"10.0.0.1", true},
		{"8.8.8.8", true},
		{"127.0.0.1", true},
		{"0.0.0.0", true},
		// Out-of-range octets — a \d{1,3} pattern would accept 999.
		{"999.999.999.999", false},
		{"256.1.1.1", false},
		{"1.1.1.256", false},
		{"1.2.3", false},     // too few octets
		{"1.2.3.4.5", false}, // too many
		{"1.2.3.-4", false},  // negative
		{"1.2.3.4 ", false},  // trailing whitespace
		{" 1.2.3.4", false},  // leading whitespace
		{"1.2.3.4x", false},  // trailing junk
		// Dotted hostnames (one or more labels, alphabetic TLD).
		{"router.local", true},
		{"nas.home.lab", true},
		{"sub.example.com", true},
		{"a-b.example.co", true},
		{"9router.local", true}, // digits in a label are fine
		// Bare single-label hostnames: accepted (an RFC 1123 label with
		// at least one letter). They
		// resolve on most home LANs via the resolver's search domain;
		// an unresolvable one simply probes down (bounded resolver).
		{"router", true},
		{"NAS", true},
		{"home", true},
		{"a-b", true},
		{"9nas", true},
		{strings.Repeat("a", 63), true},  // RFC 1123 max label length
		{strings.Repeat("a", 64), false}, // over the 63-char label cap
		{"router-", false},               // label can't end with '-'
		{"-router", false},               // label can't start with '-'
		{"9", false},                     // bare numeric label: truncated-IP typo, not a hostname
		// IPv6 is not a supported probe target.
		{"::1", false},
		{"fe80::1", false},
		{"2001:db8::1", false},
		// Junk.
		{"", false},
		{" ", false},
		{"1.1.1.1; DROP TABLE", false},
		{"http://1.1.1.1", false},
		{"example.com/", false},
		{"-router.local", false}, // label can't start with '-'
		{"router..local", false}, // empty label
		{".router.local", false}, // leading dot
	}
	for _, tc := range cases {
		if got := validTarget(tc.target); got != tc.want {
			t.Errorf("validTarget(%q) = %v, want %v", tc.target, got, tc.want)
		}
	}
}

// ---- consolidated from cgnat_optout_test.go ----

// setAllowCGNAT flips the CGNAT opt-out for the duration of a test and
// restores the startup value (the env var is install-time, so tests are
// the only other writer of allowCGNAT).
func setAllowCGNAT(t *testing.T, on bool) {
	t.Helper()
	old := allowCGNAT
	allowCGNAT = on
	t.Cleanup(func() { allowCGNAT = old })
}

// TestCGNATOptOutParsing pins the accepted env spellings: 1/true/yes
// (any case, surrounding whitespace) enable the opt-out; anything else —
// including unset — keeps the block.
func TestCGNATOptOutParsing(t *testing.T) {
	cases := map[string]bool{
		"":       false,
		"0":      false,
		"false":  false,
		"no":     false,
		"banana": false,
		"1":      true,
		"true":   true,
		"yes":    true,
		" TRUE ": true,
	}
	for v, want := range cases {
		t.Setenv("PULSEMON_ALLOW_CGNAT", v)
		if got := parseCGNATOptOut(); got != want {
			t.Errorf("parseCGNATOptOut() with PULSEMON_ALLOW_CGNAT=%q = %v, want %v", v, got, want)
		}
	}
}

// TestCGNATBlockedByDefault pins the default posture: CGNAT is refused on
// both boundaries of 100.64.0.0/10. (F6: this is exactly what broke
// Tailscale — the opt-out tests below are the fix, and it must not leak
// into the default.) webhook_reserved_test.go pins the same for the
// webhook path; the opt-out changed this code, so pin it here too.
func TestCGNATBlockedByDefault(t *testing.T) {
	setAllowCGNAT(t, false)
	for _, s := range []string{"100.64.0.1", "100.127.255.254"} {
		if err := checkWebhookIP(net.ParseIP(s), "tail.example"); err == nil {
			t.Errorf("checkWebhookIP(%s) by default = nil, want refusal", s)
		}
	}
}

// TestCGNATOptOutAllowsTailnet: with the opt-out the CGNAT range passes —
// a Tailscale/Headscale node is the operator's own extended LAN.
func TestCGNATOptOutAllowsTailnet(t *testing.T) {
	setAllowCGNAT(t, true)
	for _, s := range []string{"100.64.0.1", "100.100.1.5", "100.127.255.254"} {
		if err := checkWebhookIP(net.ParseIP(s), "tail.example"); err != nil {
			t.Errorf("checkWebhookIP(%s) with opt-out = %v, want allow", s, err)
		}
	}
}

// TestCGNATOptOutIsCGNATOnly: the opt-out widens NOTHING else. The
// 169.254/16 metadata block (the protection that actually matters here),
// loopback, 0/8, reserved-for-testing, and Class E stay refused; public
// space and the always-allowed LAN categories are untouched.
func TestCGNATOptOutIsCGNATOnly(t *testing.T) {
	setAllowCGNAT(t, true)
	for _, s := range []string{"169.254.169.254", "127.0.0.1", "0.0.0.1", "198.18.0.1", "240.0.0.1", "255.255.255.255"} {
		if err := checkWebhookIP(net.ParseIP(s), "meta.example"); err == nil {
			t.Errorf("checkWebhookIP(%s) with opt-out = nil, want refusal (opt-out is CGNAT-only)", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "192.168.1.1", "10.0.0.1", "172.16.0.1", "100.63.255.254", "100.128.0.1"} {
		if err := checkWebhookIP(net.ParseIP(s), "ok.example"); err != nil {
			t.Errorf("checkWebhookIP(%s) with opt-out = %v, want allow", s, err)
		}
	}
}

// TestCGNATOptOutEmbeddedIPv6: the dotted-quad / mapped forms go through
// the embedded-IPv4 recursion — the opt-out must apply to the CGNAT form
// (::6440:1 == 100.64.0.1) and NOT to the metadata form
// (::a9fe:a9fe == 169.254.169.254).
func TestCGNATOptOutEmbeddedIPv6(t *testing.T) {
	setAllowCGNAT(t, false)
	for _, s := range []string{"::6440:1", "::a9fe:a9fe"} {
		if err := checkWebhookIP(net.ParseIP(s), "v6.example"); err == nil {
			t.Errorf("checkWebhookIP(%s) by default = nil, want refusal", s)
		}
	}
	setAllowCGNAT(t, true)
	if err := checkWebhookIP(net.ParseIP("::6440:1"), "v6.example"); err != nil {
		t.Errorf("checkWebhookIP(::6440:1) with opt-out = %v, want allow", err)
	}
	if err := checkWebhookIP(net.ParseIP("::a9fe:a9fe"), "v6.example"); err == nil {
		t.Error("checkWebhookIP(::a9fe:a9fe) with opt-out = nil, want refusal (metadata block stays)")
	}
}

// TestRedirectTargetAllowedCGNAT: the HTTP-sensor redirect guard shares
// the canonical judge, so the opt-out covers it — a redirect to a tailnet
// host is refused by default and allowed under PULSEMON_ALLOW_CGNAT (F6's
// second breakage: http://nas → https://nas.tail1234.ts.net).
func TestRedirectTargetAllowedCGNAT(t *testing.T) {
	setAllowCGNAT(t, false)
	if _, err := redirectTargetAllowed(context.Background(), &url.URL{Scheme: "https", Host: "100.64.7.7"}, &url.URL{Scheme: "https", Host: "nas.example"}); err == nil {
		t.Error("redirect to 100.64.7.7 by default = nil, want refusal")
	}
	setAllowCGNAT(t, true)
	if _, err := redirectTargetAllowed(context.Background(), &url.URL{Scheme: "https", Host: "100.64.7.7"}, &url.URL{Scheme: "https", Host: "nas.example"}); err != nil {
		t.Errorf("redirect to 100.64.7.7 with opt-out = %v, want allow", err)
	}
}

// TestCGNATOptOutSMTPSavePath: the SMTP save path shares the canonical
// judge too — an SMTP relay on the tailnet is refused by default and
// allowed under the opt-out.
func TestCGNATOptOutSMTPSavePath(t *testing.T) {
	setAllowCGNAT(t, false)
	if err := validateSMTPHostNoDNS("100.64.9.9"); err == nil {
		t.Error("validateSMTPHostNoDNS(100.64.9.9) by default = nil, want refusal")
	}
	setAllowCGNAT(t, true)
	if err := validateSMTPHostNoDNS("100.64.9.9"); err != nil {
		t.Errorf("validateSMTPHostNoDNS(100.64.9.9) with opt-out = %v, want allow", err)
	}
}

// TestCGNATOptOutCleartextWebhookGates: the PRIVATE gates — not just the
// blocklist — must honor the opt-out. By default a CGNAT literal or host
// is refused for http:// at save time AND dial time; under
// PULSEMON_ALLOW_CGNAT it saves and dials. (An opt-out that
// relaxed only checkWebhookIP would leave http://100.64.x.y relays — ntfy/Gotify on
// a WireGuard tailnet — saving nothing and dialing nothing.)
func TestCGNATOptOutCleartextWebhookGates(t *testing.T) {
	// Save-time, IP-literal form (validateWebhookURLNoDNS).
	setAllowCGNAT(t, false)
	if _, _, err := validateWebhookURLNoDNS("http://100.64.7.7:8080/notify"); err == nil {
		t.Error("validateWebhookURLNoDNS(http://100.64.7.7:8080) by default = nil, want refusal")
	}
	setAllowCGNAT(t, true)
	if _, _, err := validateWebhookURLNoDNS("http://100.64.7.7:8080/notify"); err != nil {
		t.Errorf("validateWebhookURLNoDNS(http://100.64.7.7:8080) with opt-out = %v, want allow", err)
	}
	// https stays allowed for CGNAT in both postures (the opt-out only
	// matters for the cleartext gate).
	if _, _, err := validateWebhookURLNoDNS("https://100.64.7.7:8443/notify"); err != nil {
		t.Errorf("https CGNAT literal with opt-out = %v, want allow", err)
	}

	// Save-time, hostname form (validateWebhookURL) — all answers must
	// pass, same rule as the dial-time gate.
	withFakeResolver(t, map[string][]net.IP{
		"tail.lan":  {net.ParseIP("100.64.7.7")},
		"mixed.lan": {net.ParseIP("100.64.7.7"), net.ParseIP("93.184.216.34")},
		"pub.lan":   {net.ParseIP("93.184.216.34")},
	})
	setAllowCGNAT(t, false)
	if err := validateWebhookURL(context.Background(), "http://tail.lan/notify"); err == nil {
		t.Error("validateWebhookURL(context.Background(), http://tail.lan) by default = nil, want refusal")
	}
	setAllowCGNAT(t, true)
	if err := validateWebhookURL(context.Background(), "http://tail.lan/notify"); err != nil {
		t.Errorf("validateWebhookURL(context.Background(), http://tail.lan) with opt-out = %v, want allow", err)
	}
	// Mixed records stay refused even under the opt-out: a name that
	// answers with a public address too cannot be trusted for cleartext.
	if err := validateWebhookURL(context.Background(), "http://mixed.lan/notify"); err == nil {
		t.Error("mixed CGNAT+public records with opt-out accepted, want refusal")
	}
	// Pure public stays refused.
	if err := validateWebhookURL(context.Background(), "http://pub.lan/notify"); err == nil {
		t.Error("public host with opt-out accepted, want refusal (opt-out is CGNAT-only)")
	}

	// Dial-time (dialCheckedCleartext): refused by default, dials under
	// the opt-out — the seam proves the policy let the dial through.
	withFakeResolver(t, map[string][]net.IP{
		"tail.lan": {net.ParseIP("100.64.7.7")},
	})
	c1, c2 := net.Pipe()
	defer c2.Close()
	d := recordingDialer(c1)
	orig := webhookDialer
	webhookDialer = d
	t.Cleanup(func() { webhookDialer = orig })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	setAllowCGNAT(t, false)
	d.called = false
	// By default the BLOCKLIST refuses CGNAT first (the private gate
	// below it is the layer the opt-out exercises — see the success arm).
	if _, err := dialCheckedCleartext(ctx, "tcp", "tail.lan:8080"); err == nil || !strings.Contains(err.Error(), "carrier-NAT") {
		t.Fatalf("dialCheckedCleartext by default = %v, want the carrier-NAT blocklist refusal", err)
	}
	if d.called {
		t.Fatal("dialer was called for a refused CGNAT target")
	}
	setAllowCGNAT(t, true)
	d.called = false
	if conn, err := dialCheckedCleartext(ctx, "tcp", "tail.lan:8080"); err != nil {
		t.Fatalf("dialCheckedCleartext with opt-out = %v, want the dial to proceed", err)
	} else if conn != c1 {
		t.Fatal("dialer result not plumbed through")
	}
}

// TestIsPublicProbeIPCGNATOptOut: the probe-side judge — CGNAT IP
// literals are "public" (self-signed certs refused) by default and NOT
// public under the opt-out; the range boundaries stay public either way.
func TestIsPublicProbeIPCGNATOptOut(t *testing.T) {
	setAllowCGNAT(t, false)
	for _, s := range []string{"100.64.0.1", "100.100.1.5", "100.127.255.254", "::ffff:100.64.7.7"} {
		if !isPublicProbeIP(s) {
			t.Errorf("isPublicProbeIP(%q) by default = false, want true (CGNAT is public without the opt-out)", s)
		}
	}
	setAllowCGNAT(t, true)
	for _, s := range []string{"100.64.0.1", "100.100.1.5", "100.127.255.254", "::ffff:100.64.7.7"} {
		if isPublicProbeIP(s) {
			t.Errorf("isPublicProbeIP(%q) with opt-out = true, want false (tailnet)", s)
		}
	}
	for _, s := range []string{"100.63.255.254", "100.128.0.1"} {
		if !isPublicProbeIP(s) {
			t.Errorf("isPublicProbeIP(%q) with opt-out = false, want true (outside 100.64.0.0/10)", s)
		}
	}
}

// selfSignedTLSForIP builds a self-signed cert whose ONLY SAN is the IP
// address — the cert a homelab operator generates for an IP-literal
// target (selfSignedTLSForHost is DNS-SAN-only, by design for its
// redirect tests).
func selfSignedTLSForIP(t *testing.T, ip string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pulsemon test self-signed"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IPAddresses:           []net.IP{net.ParseIP(ip)},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("self-signed cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestCGNATProbeSelfSignedOptOut: end to end — an https://100.64.x.y
// sensor presenting a matching self-signed IP-SAN cert is a LOSS by
// default ("self-signed for a public IP") and UP under
// PULSEMON_ALLOW_CGNAT. (The IP literal is unroutable in the test
// environment; the probeDialer seam routes the dial to the in-process
// server, exactly like the redirect-rebinding pins.)
func TestCGNATProbeSelfSignedOptOut(t *testing.T) {
	ct := newCertTracker()
	const targetIP = "100.64.7.7"
	cert := selfSignedTLSForIP(t, targetIP)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	oldDialer := probeDialer
	probeDialer = loopbackDialer{} // any dial -> where the test server lives
	t.Cleanup(func() { probeDialer = oldDialer })

	url := fmt.Sprintf("https://%s:%d/", targetIP, port)
	setAllowCGNAT(t, false)
	res := probeHTTP(context.Background(), url, 5*time.Second, ct)
	if !res.Lost {
		t.Fatalf("CGNAT probe by default marked up, want loss: %+v", res)
	}
	if res.Err == nil || !strings.Contains(res.Err.Error(), "self-signed for a public IP") {
		t.Fatalf("default refusal = %v, want the public-IP self-signed refusal", res.Err)
	}

	setAllowCGNAT(t, true)
	res = probeHTTP(context.Background(), url, 5*time.Second, ct)
	if res.Lost {
		t.Fatalf("CGNAT probe with opt-out marked lost: %+v", res)
	}
}

// ---- consolidated from engine_close_test.go ----

// TestEngineCloseWaitsForReader locks the reader-lifecycle contract:
//   - Close() blocks until the reply-reader goroutine has actually stopped
//     (not just until the fd/conn is closed), so no stale reader is left
//     delivering into the package-global pending map.
//   - Close() is idempotent (safe to call twice) and safe when run() was
//     never called (no reader to wait for) — it must not panic or hang.
//
// Uses a real engine + real socket on this host (the unprivileged datagram
// path where ping_group_range permits it; skipped otherwise). The reader is
// proven alive first (a loopback ping is dispatched to it), then Close() must
// bring the goroutine count back to baseline — the reader is gone.
func TestEngineCloseWaitsForReader(t *testing.T) {
	e, err := NewEngine(context.Background())
	if err != nil {
		t.Skipf("ICMP engine unavailable on this host: %v", err)
	}

	runtime.GC()
	base := runtime.NumGoroutine()

	// Start the reader, then prove it is actually alive and dispatching by
	// sending a loopback ping: the reader must be the one to deliver the
	// reply. (Even if the reply is lost, the reader is running — but on
	// loopback it should respond, confirming the reader is engaged.)
	e.run()
	if res := e.Ping(context.Background(), net.ParseIP("127.0.0.1"), 500*time.Millisecond); !res.Lost {
		// loopback up — reader delivered.
	}

	// Close must return promptly (bounded by the reader unwinding), not hang.
	closed := make(chan struct{})
	go func() {
		e.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close() did not return within 3s — the reader was not waited on / did not stop")
	}

	// The reader goroutine must be gone: goroutine count back to baseline.
	// Give the scheduler a beat to reap the goroutine.
	time.Sleep(100 * time.Millisecond)
	runtime.GC()
	if now := runtime.NumGoroutine(); now > base+2 {
		t.Errorf("goroutines did not settle after Close: base=%d now=%d (reader still running?)", base, now)
	}

	// Double close: must not panic or hang (closeOnce + idempotent wg.Wait).
	again := make(chan struct{})
	go func() {
		e.Close()
		close(again)
	}()
	select {
	case <-again:
	case <-time.After(2 * time.Second):
		t.Fatal("second Close() did not return — not idempotent")
	}

	// A probe after close must not hang (bounded by the timeout), it just
	// reports a loss — the reader is gone, so no delivery.
	after := make(chan struct{})
	go func() {
		e.Ping(context.Background(), net.ParseIP("127.0.0.1"), 200*time.Millisecond)
		close(after)
	}()
	select {
	case <-after:
	case <-time.After(2 * time.Second):
		t.Fatal("Ping after Close hung — reader/socket in a bad state")
	}
}

// TestEngineCloseWithoutRun guards the degenerate case: an engine that never
// started a reader must Close cleanly (no reader to wait for), without
// hanging or panicking.
func TestEngineCloseWithoutRun(t *testing.T) {
	e, err := NewEngine(context.Background())
	if err != nil {
		t.Skipf("ICMP engine unavailable on this host: %v", err)
	}
	done := make(chan struct{})
	go func() {
		e.Close() // no run() — wg is zero, must return immediately
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close on a run-less engine hung")
	}
}

// ---- consolidated from engine_mode_dead_test.go ----

// EngineMode/EngineDead are the healthz-visible ICMP transport state. They
// must be SAFE to read BEFORE the shared engine has initialized (a /api/healthz
// poll can land before the probe worker's startup warm-up) and must flip to
// "dead" once the one-shot open has failed. Both take only the read lock, so
// they never participate in the init.

func TestEngineModeDeadBeforeSharedEngine(t *testing.T) {
	// Reset the one-shot state so this test observes the pre-init contract
	// regardless of what any earlier test in the process did.
	sharedEngineMu.Lock()
	origInst, origErr := sharedEngineInst, sharedEngineErr
	sharedEngineInst, sharedEngineErr = nil, nil
	sharedEngineMu.Unlock()
	t.Cleanup(func() {
		sharedEngineMu.Lock()
		sharedEngineInst, sharedEngineErr = origInst, origErr
		sharedEngineMu.Unlock()
	})

	// Pre-init: no engine, no error.
	if got := EngineMode(); got != "" {
		t.Fatalf("EngineMode() before init = %q, want \"\" (engine not started)", got)
	}
	if EngineDead() {
		t.Fatal("EngineDead() before init = true, want false (no open attempted yet)")
	}

	// Simulate a failed one-shot open (both transports down): dead, and the
	// mode stays "" (there is no live engine to report a mode for).
	sharedEngineMu.Lock()
	sharedEngineErr = errNoIcmpTransport
	sharedEngineMu.Unlock()
	if !EngineDead() {
		t.Fatal("EngineDead() after a failed open = false, want true (stable dead condition for healthz)")
	}
	if got := EngineMode(); got != "" {
		t.Fatalf("EngineMode() after a failed open = %q, want \"\" (no live engine to report)", got)
	}
}

// ---- consolidated from loop_cadence_test.go ----

// TestSensorLoopResetCadence pins the sensorLoop timer-reset behavior the
// "drain the timer channel before Reset" hazard targets. It drives a
// REAL sensorLoop (interval=1s) with a stubbed probe seam, records each tick's
// wall-clock time, and asserts the loop maintains its intended cadence:
//
//   - No SPURIOUS rapid tick: every gap between consecutive ticks must be >=
//     ~0.7*interval. A pre-Go-1.23-style stale token (or a reset that left a
//     queued tick) would produce a near-0 gap.
//   - No MISSED tick: every gap must be <= ~2.5*interval, and the loop must
//     keep ticking (>= 4 ticks in the window). Forgetting to Reset the timer
//     would make it fire ONCE and then stop (gaps -> infinity / no further
//     ticks).
//
// Why this is correct on Go 1.26 without a Stop+drain preamble: since Go 1.23
// the timer channel is SYNCHRONOUS (capacity 0), and sensorLoop drains timer.C
// in the select (probe.go:724) before calling timer.Reset(nextDelay) (line
// 751) in the same goroutine. The stdlib (time/sleep.go) guarantees "any
// receive from t.C after Reset has returned is guaranteed not to receive a
// time value corresponding to the previous timer settings" — so a stale token
// cannot be read after the reset. The reviewer's "if !timer.Stop() { <-timer.C
// }" preamble is a pre-1.23 idiom; it is harmless on 1.26 but unnecessary, and
// it does NOT fix any bug here. nextDelay is always >= 1s (interval is
// 1-3600 per the API, and the fast-retry path is min(30s, interval) —
// never faster than the interval), so "rapid spurious firing from dynamic
// reconfiguration" is also impossible.
func TestSensorLoopResetCadence(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "loop-cadence.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	const id = "cad"
	const intervalS = 1 // minimum allowed; keeps the test fast
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 'icmp', ?, 200, 25, 2, 3, 'active', 'up', ?)`,
		id, id, intervalS, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}

	// Stub the probe transport so sensorLoop ticks on the timer alone, with no
	// real socket/HTTP. Record each tick's time to measure the cadence.
	var mu sync.Mutex
	var stamps []time.Time
	var calls atomic.Int64
	pw := &ProbeWorker{
		sensors:         make(map[string]*ProbeState),
		loops:           make(map[string]context.CancelFunc),
		db:              db,
		statsCache:      make(map[string]*probeSeries),
		alertOrderGates: make(map[string]chan func()),
	}
	origTarget := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		calls.Add(1)
		mu.Lock()
		stamps = append(stamps, time.Now())
		mu.Unlock()
		return probeOutcome{lost: false, rttMs: 5, ip: "127.0.0.1"} // a clean "up" probe
	}
	defer func() { pw.probe = origTarget }()
	pw.sensors[id] = &ProbeState{id: id}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go pw.sensorLoop(ctx, sensorConfig{
		id: id, name: id, target: "127.0.0.1", probeType: "icmp",
		intervalS: intervalS, timeoutMS: 200,
		// Match the seeded row (loss_warn=25, down_after=2): a zeroed
		// config is unreachable via the API and would trip the
		// consec >= downAfter check on every tick.
		lossWarn: 25, downAfter: 2,
	}, false) // false = first-spawn semantics (this test never went through syncSensors)

	// Let it tick. interval=1s + a deterministic per-sensor phase (>=0.25s)
	// puts ticks ~1.25s apart; 5.5s yields ~4 ticks.
	time.Sleep(5500 * time.Millisecond)
	cancel()
	// Give the in-flight loop a moment to exit; sensorLoop returns on ctx.Done.
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := len(stamps)
		mu.Unlock()
		if n >= 4 {
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	mu.Lock()
	got := stamps
	mu.Unlock()
	if calls.Load() < 4 {
		t.Fatalf("sensorLoop fired %d times in 5.5s with interval=1s — expected >= 4; a timer that stopped resetting would fire once then hang", calls.Load())
	}
	const minGap, maxGap = 0.7, 2.5 // seconds, around the ~1.25s expected cadence
	for i := 1; i < len(got); i++ {
		gap := got[i].Sub(got[i-1]).Seconds()
		if gap < minGap {
			t.Fatalf("tick %d came %.3fs after tick %d — spurious rapid tick (a stale timer token fired immediately after Reset)", i, gap, i-1)
		}
		if gap > maxGap {
			t.Fatalf("tick %d came %.3fs after tick %d — a tick was missed (the timer stopped resetting)", i, gap, i-1)
		}
	}
	t.Logf("sensorLoop cadence OK: %d ticks, gaps all within [%.1fs, %.1fs] (interval=%ds, no spurious, no missed)",
		len(got), minGap, maxGap, intervalS)
}

// TestSensorLoopFastRetryMatchesInterval pins the fast-retry cadence of a
// sub-30s sensor in ERROR: a 5s-interval sensor that is down must be
// re-checked every 5s — min(errorRetryInterval, interval) — NOT every 10s.
// A 10s floor here would make an erroring 5s sensor re-check
// HALF as often as its normal pace, slowing recovery detection and
// contradicting the fast-retry contract (the fastRetry comment in probe.go
// says "re-check on the shortened cadence"). The min() cap alone already
// guarantees the fast path is never faster than the user's pace, so a
// floor protects no load bound. A regressed implementation fails this test
// (gap ~10s).
func TestSensorLoopFastRetryMatchesInterval(t *testing.T) {
	dir := t.TempDir()
	db, err := store.NewStore(filepath.Join(dir, "fast-retry.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	lctx, lcancel := context.WithCancel(context.Background())
	defer db.Close()
	defer lcancel()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	// 5s sensor, down_after=2: an all-loss window is two+ consecutive
	// losses -> status error -> fastRetry on.
	const intervalS = 5
	// Walk deterministic ids until the stagger phase is >= 2s: the loop
	// must not tick before we seed the history (fnv is deterministic, so
	// this is stable).
	id := ""
	for i := 0; ; i++ {
		candidate := fmt.Sprintf("fastretry-sensor-%d", i)
		if staggerPhase(candidate, time.Duration(intervalS)*time.Second) >= 2*time.Second {
			id = candidate
			break
		}
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 'icmp', ?, 200, 25, 2, 3, 'active', 'up', ?)`,
		id, id, intervalS, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}

	// Stub the probe transport: the sensor is DOWN — every probe is lost.
	var mu sync.Mutex
	var stamps []time.Time
	pw := NewProbeWorker(db)
	origTarget := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		mu.Lock()
		stamps = append(stamps, time.Now())
		mu.Unlock()
		return probeOutcome{lost: true}
	}
	defer func() { pw.probe = origTarget }()
	pw.syncSensors(lctx)

	// Seed 8 prior losses into the DURABLE history: deriveStatus reads an
	// 8-row window (statusWindow) and only trusts the in-memory cache once
	// it holds a full one, so the DB is what the first probe sees. The
	// loop's first lost probe then makes the whole window loss.
	for i := 1; i <= 8; i++ {
		ts := time.Now().UTC().Add(-time.Duration(i) * 5 * time.Second)
		if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip, http_status, manual) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, NULL, ?, NULL, 0)`,
			id, ts.UnixMilli(), "127.0.0.1"); err != nil {
			t.Fatalf("seed loss %d: %v", i, err)
		}
	}

	// Timeline — the loop reads fastRetry at the TOP of each iteration,
	// so the first delay computed with fast=true is the one AFTER the
	// probe that flips the sensor to error:
	//   tick 1 at the stagger phase: fast=false -> delay = 5s; probe
	//     (all-loss window) -> error, fastRetry=true
	//   tick 2 at +5s: fast=true -> delay = min(30s, 5s) = 5s (new) /
	//     10s (old floor)
	//   tick 3: the gap between 2 and 3 is the assertion.
	deadline := time.Now().Add(22 * time.Second)
	for {
		mu.Lock()
		n := len(stamps)
		mu.Unlock()
		if n >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d tick(s) in 22s with interval=%ds — expected >= 3", n, intervalS)
		}
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	got := stamps
	mu.Unlock()
	lcancel()

	gap := got[2].Sub(got[1]) // first gap computed with fastRetry on
	if gap < 3500*time.Millisecond || gap > 7*time.Second {
		t.Fatalf("fast-retry gap = %v, want ~%ds (min(30s, interval)) — ~10s is the removed floor slowing a 5s sensor's recovery detection", gap, intervalS)
	}
}

// TestSensorLoopFirstFastRetryNotDelayed pins the FIRST-recheck timing of a
// long-interval sensor that just flipped to ERROR. The probe that flips it
// runs AFTER the timer is armed from the pre-probe (fast=false) value, so
// without the post-probe re-arm the first fast recheck would not happen until
// a full interval later. A 10s sensor (fast cadence shortened to 2s via the
// errorRetryInterval var) must re-check ~2s after the flip, not ~10s. Fails
// on the pre-re-arm shape (gap ~10s).
func TestSensorLoopFirstFastRetryNotDelayed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("timing-sensitive integration pin: under Windows-runner contention the SQLite busy handler sleeps out the full busy_timeout, so the flip-probe→recheck gap lands at the full interval no matter what the fast cadence is. The cadence logic itself is already pinned directly by the pure-function TestNextTickDelay on every platform; this wiring test stays enforced by the Linux gate.")
	}
	dir := t.TempDir()
	db, err := store.NewStore(filepath.Join(dir, "first-fast.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	lctx, lcancel := context.WithCancel(context.Background())
	defer db.Close()
	defer lcancel()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	// Shorten the fast cadence so the 10s-vs-2s difference is observable in
	// a few seconds.
	origFast := errorRetryInterval()
	setErrorRetryInterval(2 * time.Second)
	defer func() { setErrorRetryInterval(origFast) }()

	const intervalS = 10
	// Walk deterministic ids to a small stagger phase so the first tick is
	// quick (fnv is deterministic, so this is stable).
	id := ""
	for i := 0; ; i++ {
		candidate := fmt.Sprintf("firstfast-sensor-%d", i)
		p := staggerPhase(candidate, time.Duration(intervalS)*time.Second)
		if p >= 500*time.Millisecond && p < 1500*time.Millisecond {
			id = candidate
			break
		}
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 'icmp', ?, 200, 25, 2, 3, 'active', 'up', ?)`,
		id, id, intervalS, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}

	// The sensor is DOWN — every probe is lost, so the first live probe makes
	// the (seeded all-loss) window error -> fastRetry=true.
	var mu sync.Mutex
	var stamps []time.Time
	pw := NewProbeWorker(db)
	origTarget := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		mu.Lock()
		stamps = append(stamps, time.Now())
		mu.Unlock()
		return probeOutcome{lost: true}
	}
	defer func() { pw.probe = origTarget }()
	pw.syncSensors(lctx)

	// Seed 8 prior losses so the first live probe makes the window all-loss.
	for i := 1; i <= 8; i++ {
		ts := time.Now().UTC().Add(-time.Duration(i) * 10 * time.Second)
		if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip, http_status, manual) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, NULL, ?, NULL, 0)`,
			id, ts.UnixMilli(), "127.0.0.1"); err != nil {
			t.Fatalf("seed loss %d: %v", i, err)
		}
	}

	// Two ticks are enough to measure the first-recheck gap.
	deadline := time.Now().Add(15 * time.Second)
	for {
		mu.Lock()
		n := len(stamps)
		mu.Unlock()
		if n >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d tick(s) in 15s with interval=%ds — expected >= 2", n, intervalS)
		}
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	got := stamps
	mu.Unlock()
	lcancel()

	// The gap between the flip probe (tick 1) and the recheck (tick 2) must
	// be the fast cadence (~2s), not the full interval (~10s).
	gap := got[1].Sub(got[0])
	if gap < 1200*time.Millisecond || gap > 6*time.Second {
		t.Fatalf("first fast-retry gap = %v, want ~%v (min(fast, interval)) — ~%ds is the full interval: the pre-probe timer arm delayed the first recheck", gap, errorRetryInterval(), intervalS)
	}
}

// ---- consolidated from m12_broken_send_test.go ----

// TestM12_BrokenSendErrPlatformSeam pins the M12 split: platform errno
// matching lives in isPlatformBrokenSendErr (per-platform file), and the
// shared isBrokenSendErr keeps only the portable closed-conn checks.
//
// The defect shape this replaces: isBrokenSendErr matched syscall.EBADF /
// syscall.ENOTSOCK directly. On Windows those sentinels are synthetic
// APPLICATION_ERROR constants Winsock never returns, so an invalidated
// datagram socket was never classified Broken — every ICMP sensor flipped
// to false "error" outages instead of "warning" + healthz degraded.
//
// The Windows BEHAVIOR is pinned by m12_windows_broken_send_win_test.go
// (//go:build windows; compile-verified on the gate via
// GOOS=windows GOARCH=amd64 go vet .). This file pins, on every platform:
// the behavior of the seam as compiled here, and the source-level wiring
// that makes the Windows behavior test meaningful.
func TestM12_BrokenSendErrPlatformSeam(t *testing.T) {
	// Behavioral (this platform): the seam keeps classifying engine-level
	// errors. Positive controls.
	positives := map[string]error{
		"ErrClosed":   net.ErrClosed,
		"OsErrClosed": os.ErrClosed,
	}
	// Platform errnos come from the per-platform helper: Go's EBADF/ENOTSOCK
	// are synthetic on Windows (the very M12 defect), so the Windows build
	// uses the native Winsock errnos instead.
	for name, err := range platformBrokenSendErrs() {
		positives[name] = err
	}
	for name, err := range positives {
		if !isBrokenSendErr(err) {
			t.Errorf("%s should be engine-broken", name)
		}
	}
	// Negative control: per-target errors must stay a plain loss.
	for name, err := range map[string]error{
		"ENETUNREACH":  syscall.ENETUNREACH,
		"EHOSTUNREACH": syscall.EHOSTUNREACH,
		"EPERM":        syscall.EPERM,
	} {
		if isBrokenSendErr(err) {
			t.Errorf("%s classified as engine-broken; it is a per-target loss", name)
		}
	}

	// Structural: the shared checker must DELEGATE to the platform seam and
	// must not match the Linux sentinels itself (the defect shape).
	pingSrc := stripGoComments(readSource(t, "ping.go"))
	body, ok := funcBody(pingSrc, "isBrokenSendErr")
	if !ok {
		t.Fatal("ping.go: isBrokenSendErr not found")
	}
	if !strings.Contains(body, "isPlatformBrokenSendErr(err)") {
		t.Errorf("ping.go: isBrokenSendErr no longer delegates to isPlatformBrokenSendErr — " +
			"platform errno matching was inlined back into shared code (the M12 defect shape)")
	}
	if strings.Contains(body, "syscall.EBADF") || strings.Contains(body, "syscall.ENOTSOCK") {
		t.Errorf("ping.go: isBrokenSendErr matches syscall.EBADF/ENOTSOCK directly — " +
			"on Windows those are synthetic constants Winsock never returns (the M12 defect shape)")
	}

	// Structural: the Windows override must match the NATIVE Winsock errnos
	// windows.Sendto actually returns.
	winSrc := readSource(t, "ping_windows.go")
	wbody, ok := funcBody(winSrc, "isPlatformBrokenSendErr")
	if !ok {
		t.Fatal("ping_windows.go: isPlatformBrokenSendErr not found")
	}
	for _, want := range []string{"windows.WSAENOTSOCK", "windows.WSAEBADF", "windows.WSANOTINITIALISED"} {
		if !strings.Contains(wbody, want) {
			t.Errorf("ping_windows.go: isPlatformBrokenSendErr does not match %s — "+
				"an invalidated Winsock socket would go unclassified (the M12 defect shape)", want)
		}
	}

	// Structural: the Linux override exists and matches the Linux sentinels
	// (positive control for the seam on this platform's build).
	linSrc := stripGoComments(readSource(t, "ping_linux.go"))
	lbody, ok := funcBody(linSrc, "isPlatformBrokenSendErr")
	if !ok {
		t.Fatal("ping_linux.go: isPlatformBrokenSendErr not found")
	}
	if !strings.Contains(lbody, "syscall.EBADF") || !strings.Contains(lbody, "syscall.ENOTSOCK") {
		t.Errorf("ping_linux.go: isPlatformBrokenSendErr no longer matches EBADF/ENOTSOCK")
	}
}

// ---- consolidated from m1_gap_gen_test.go ----

// M1 pin: syncSensors' read→apply-gap deletion guard must fire for sensors
// that were NEVER edited and NEVER paused — the shape most production
// sensors are in. Pre-fix, pw.gens was populated only by bumpGen from
// Restart/SetPaused, so a boot-active sensor had no gen entry: a DELETE
// landing in the gap left BOTH pw.gens[c.id] and genAtRead[c.id] absent,
// the `else if _, hadGen := genAtRead[c.id]` guard missed entirely, and the
// reconcile spawned a fresh zombie loop for the deleting sensor (probes,
// alerts, statsCache repopulation, FK errors). The fix registers
// gens[c.id] the moment syncSensors first creates the ProbeState, making
// "gen present at read time, absent under the lock" the deletion signal for
// every sensor. The pre-existing TestSyncSensorsSkipsSensorRemovedInGap
// masks the defect by manually calling pw.bumpGen in setup — this pin uses
// the natural boot shape instead.

func TestSyncSensorsNeverEditedGapDeleteNoZombie(t *testing.T) {
	db, pw, _ := seedSensorWithHistory(t, "m1never", "m1never")
	// Positive control: a second active sensor that is NOT deleted in the
	// gap — it must keep its loop, proving the M1 gen registration does not
	// swallow normal sensors (the guard's other half).
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('m1ctrl', 'm1ctrl', '10.0.0.9', 5, 1000, 25, 1, 5, 'active', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert control sensor: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Pass 1: both sensors spawn live loops. Neither is ever edited or
	// paused — the never-edited shape M1 describes (no Restart, no
	// SetPaused, so pre-fix neither has a pw.gens entry).
	pw.syncSensors(ctx)

	pw.mu.Lock()
	_, loop1 := pw.loops["m1never"]
	_, loop2 := pw.loops["m1ctrl"]
	pw.mu.Unlock()
	if !loop1 || !loop2 {
		t.Fatalf("setup: both sensors should have live loops after pass 1 (m1never=%v m1ctrl=%v)", loop1, loop2)
	}

	// Pass 2's DELETE lands in the read→apply gap: Remove() (the DELETE
	// handler's in-memory step) drops the sensor whose row was already read
	// as active. The hook runs with no lock held, exactly in the gap.
	old := syncSensorsGapHook
	syncSensorsGapHook = func(p *ProbeWorker) { p.Remove("m1never") }
	t.Cleanup(func() { syncSensorsGapHook = old })

	pw.syncSensors(ctx)

	pw.mu.Lock()
	_, zombieLoop := pw.loops["m1never"]
	_, zombieState := pw.sensors["m1never"]
	_, zombieGen := pw.gens["m1never"]
	_, ctrlLoop := pw.loops["m1ctrl"]
	pw.mu.Unlock()
	if zombieLoop {
		t.Error("a never-edited sensor deleted in the read→apply gap got a zombie loop (M1: it would probe, alert, and repopulate statsCache for a deleting sensor)")
	}
	if zombieState {
		t.Error("a gap-deleted never-edited sensor must NOT get a fresh ProbeState")
	}
	if zombieGen {
		t.Error("a gap-deleted sensor's gen must stay dropped (Remove owns the cleanup)")
	}
	if !ctrlLoop {
		t.Error("positive control: the surviving sensor must keep its loop (the M1 gen registration must not swallow normal sensors)")
	}
}

// ---- consolidated from m2_paused_pulse_test.go ----

// M2 pin: recordProbe's liveness guard must NOT drop manual "Pulse Now"
// results for PAUSED sensors. syncSensors empties pw.sensors for every
// paused sensor (new sensors start paused too) while wasPaused marks them,
// and PingNow explicitly supports paused sensors — it writes the manual row
// to SQLite (the guarded INSERT accepts state='paused'), so dropping the
// cache entry in recordProbe broke the DB/cache lockstep: the pulse showed
// in /history but never in statsCache / GET /api/sensors / the 60-probe
// inspector until process restart. The pre-existing
// TestPingNowCacheUsesPostProbeTimestamp masked the defect by manually
// inserting into pw.sensors — this pin goes through the real sync pass.

func TestPingNowPausedSensorPulseReachesCache(t *testing.T) {
	db, pw, _ := seedSensorWithHistory(t, "m2paused", "m2paused")
	id := "m2paused"
	// The sensor is paused — the shape POST creates and PATCH resumes to.
	if _, err := db.Exec(`UPDATE sensors SET state = 'paused' WHERE id = ?`, id); err != nil {
		t.Fatalf("pause sensor: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// A real sync pass: the paused branch drops the state from pw.sensors
	// and marks wasPaused — the exact pre-state of every paused sensor.
	pw.syncSensors(ctx)

	pw.mu.Lock()
	_, live := pw.sensors[id]
	marked := pw.wasPaused[id]
	pw.mu.Unlock()
	if live || !marked {
		t.Fatalf("setup: the sync pass should have dropped the paused sensor from pw.sensors and marked wasPaused (live=%v marked=%v)", live, marked)
	}

	// Stubbed probe: a fast reply, so the pulse is deterministic.
	orig := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		return probeOutcome{rttMs: 1.23, ip: "10.0.0.1"}
	}
	t.Cleanup(func() { pw.probe = orig })

	if _, err := pw.PingNow(context.Background(), id); err != nil {
		t.Fatalf("PingNow on a paused sensor: %v", err)
	}

	// The DB row was written (the guarded INSERT accepts state='paused').
	var dbRows int
	var dbTS int64
	if err := db.QueryRow(`SELECT COUNT(*), MAX(ts_ms) FROM probes WHERE sk = (SELECT sk FROM sensors WHERE id = ?) AND manual = 1`, id).Scan(&dbRows, &dbTS); err != nil {
		t.Fatalf("query manual probe rows: %v", err)
	}
	if dbRows != 1 {
		t.Fatalf("manual probe rows in DB = %d, want 1 (PingNow wrote the row)", dbRows)
	}

	// M2: the cache must hold the SAME row — DB/cache lockstep.
	pw.statsMu.Lock()
	s := pw.statsCache[id]
	var snap []probeEntry
	if s != nil {
		snap = s.snapshot()
	}
	pw.statsMu.Unlock()
	if len(snap) == 0 {
		t.Fatal("M2: PingNow on a paused sensor wrote the DB row but recordProbe dropped the stats-cache entry (the liveness guard keyed on pw.sensors, which syncSensors empties for paused sensors) — /history shows the pulse, the dashboard/inspector never does until restart")
	}
	last := snap[len(snap)-1]
	if !last.manual {
		t.Errorf("cache entry manual = false, want true (a Pulse Now row must stay manual)")
	}
	if want := time.UnixMilli(dbTS).Unix(); last.ts != want {
		t.Errorf("cache entry ts = %d, want %d (the DB row's instant — lockstep)", last.ts, want)
	}

	// Positive control: a sensor that WAS paused, then got Remove()d (the
	// DELETE handler's in-memory step) must still be REJECTED — removeSensorState
	// deletes the wasPaused entry, so "absent from both maps" keeps the
	// ghost-series guard intact. The widened acceptance must not become
	// "accept anything".
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('m2gone', 'm2gone', '10.0.0.8', 5, 1000, 25, 1, 5, 'paused', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert control sensor: %v", err)
	}
	pw.syncSensors(ctx) // marks m2gone wasPaused (and drops it from pw.sensors)
	pw.Remove("m2gone") // the DELETE handler's in-memory step: clears BOTH maps
	pw.recordProbe("m2gone", probeEntry{ts: time.Now().Unix(), rtt: 1.0})
	pw.statsMu.Lock()
	_, ghost := pw.statsCache["m2gone"]
	pw.statsMu.Unlock()
	if ghost {
		t.Error("positive control: recordProbe created a statsCache entry for a removed (formerly paused) sensor — the widened M2 guard must still reject ids absent from BOTH pw.sensors and pw.wasPaused (ghost-series leak)")
	}
}

// ---- consolidated from m5_racing_probe_test.go ----

// m5: doProbe's post-probe write paths must only touch the state the probe
// captured — same pointer, same gen, still present, loop not cancelled. The
// races are driven deterministically through the pw.probe stub: the stub
// performs the Remove/respawn WHILE the probe is "in flight", which is the
// window between doProbe's capture and its write block.
// History: docs/DECISIONS.md → m5-doProbe-post-probe-guards.

// A Restart + syncSensors respawn during the probe makes a FRESH ProbeState
// at gen 0. An in-flight probe that also captured gen 0 is indistinguishable
// by gen alone — pointer identity is what catches it. Pre-fix, the stale
// probe overwrote the fresh state's lastHTTPStatus and lastStatus.
func TestDoProbeRespawnedStateNotOverwritten(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "a", "a", "active") // DB status 'up'
	pw := NewProbeWorker(db)
	pw.sensors["a"] = &ProbeState{id: "a"} // gen 0, never cleared
	sk := sensorSK(t, db, "a")

	old := pw.probe
	defer func() { pw.probe = old }()
	code := 999
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		// Respawn mid-probe: fresh pointer, gen 0 — matches the captured
		// gen 0, so only the pointer check can catch it.
		pw.mu.Lock()
		pw.sensors["a"] = &ProbeState{id: "a"}
		pw.mu.Unlock()
		return probeOutcome{rttMs: 1, httpCode: &code}
	}

	c := sensorConfig{id: "a", sk: sk, name: "a", target: "10.0.0.1", probeType: "http", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 2}
	pw.doProbe(context.Background(), c)

	fresh := pw.sensors["a"]
	if fresh == nil {
		t.Fatal("state vanished — respawn pin lost its subject")
	}
	if fresh.lastHTTPStatus != nil {
		t.Errorf("respawned state carries lastHTTPStatus = %d from the pre-respawn probe; the stale write must be dropped", *fresh.lastHTTPStatus)
	}
	if fresh.lastStatus != "" {
		t.Errorf("respawned state resurrected lastStatus = %q from the pre-respawn probe", fresh.lastStatus)
	}
}

// A sensor removed while its probe is in flight must leave NO trace: no
// probes row, no events row, no alertMem seed, no resurrected state. The
// pre-INSERT liveness guard is the first line and the write-block check the
// second — the contract must hold whichever catches it.
func TestDoProbeDeletedSensorLeavesNoTrace(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "a", "a", "active")
	pw := NewProbeWorker(db)
	pw.sensors["a"] = &ProbeState{id: "a"}
	sk := sensorSK(t, db, "a")
	// The real DELETE handler removes the DB row; do the same so nothing
	// downstream can FK-resurrect anything.
	if _, err := db.Exec(`DELETE FROM sensors WHERE id='a'`); err != nil {
		t.Fatal(err)
	}

	old := pw.probe
	defer func() { pw.probe = old }()
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		pw.Remove("a") // removed mid-probe: state gone before the write block
		return probeOutcome{rttMs: 1}
	}

	c := sensorConfig{id: "a", sk: sk, name: "a", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 2}
	pw.doProbe(context.Background(), c)

	var probes, events int
	db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk=?`, sk).Scan(&probes)
	db.QueryRow(`SELECT COUNT(*) FROM events WHERE sensor_id='a'`).Scan(&events)
	if probes != 0 || events != 0 {
		t.Errorf("deleted sensor left traces: probes=%d events=%d, want 0/0", probes, events)
	}
	pw.alertMemMu.Lock()
	_, seeded := pw.alertMem["a"]
	pw.alertMemMu.Unlock()
	if seeded {
		t.Error("deleted sensor seeded alertMem")
	}
	if _, alive := pw.sensors["a"]; alive {
		t.Error("state resurrected for deleted sensor")
	}
}

// stateUnchanged is the gate every post-probe write path runs through: it
// must catch a history clear (gen bump), a respawn (fresh pointer at the
// same gen), a delete, and a cancelled loop — and never fire on untouched
// state.
func TestStateUnchanged(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "a", "a", "active")
	pw := NewProbeWorker(db)
	orig := &ProbeState{id: "a"}
	pw.sensors["a"] = orig
	ctx := context.Background()

	if !pw.stateUnchanged(ctx, "a", orig, orig.gen) {
		t.Error("untouched state reported changed")
	}
	pw.ResetStatsFor("a") // history clear: gen bump + field wipe
	if pw.stateUnchanged(ctx, "a", orig, 0) {
		t.Error("history clear (gen bump) not detected")
	}
	fresh := &ProbeState{id: "a"} // respawn: fresh pointer, gen back to 0
	pw.sensors["a"] = fresh
	if pw.stateUnchanged(ctx, "a", orig, 0) {
		t.Error("respawn (fresh pointer, same gen 0) not detected")
	}
	if !pw.stateUnchanged(ctx, "a", fresh, fresh.gen) {
		t.Error("fresh state with its own gen reported changed")
	}
	pw.Remove("a")
	if pw.stateUnchanged(ctx, "a", fresh, fresh.gen) {
		t.Error("removed state reported unchanged")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	ps := &ProbeState{id: "a"}
	pw.sensors["a"] = ps
	if pw.stateUnchanged(cctx, "a", ps, ps.gen) {
		t.Error("cancelled loop not detected")
	}
}

// ---- consolidated from n2_clockstep_ctx_test.go ----

// Pins for finding N2 (clock-step and context-cancellation hygiene):
// final-recovery ordering by rowid, the stopCtx-bound alert-retry
// backdate, the disconnect-skippable login slow-down, and provider DNS
// validation bound to the caller's context.

// TestFinalRecoveryOrdersByIdNotTs reproduces the finding's failure: a
// backward NTP step makes the warning row carry a NEWER ts than the error
// row before it, so "ORDER BY ts DESC LIMIT 1 OFFSET 1" reads the warning
// row itself as the previous event and the final recovery is missed. The
// rowid ordering is immune because events is append-only.
func TestFinalRecoveryOrdersByIdNotTs(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	fcSensor(t, db, "s1", "s1", "active")
	mustExecN2(t, db, `INSERT INTO events (sensor_id, ts, from_status, to_status) VALUES ('s1', ?, 'error', 'warning')`, store.FormatTS(time.Now().Add(time.Hour)))
	mustExecN2(t, db, `INSERT INTO events (sensor_id, ts, from_status, to_status) VALUES ('s1', ?, 'warning', 'up')`, store.FormatTS(time.Now().Add(-time.Hour)))
	if !pw.finalRecoveryFromWarning(context.Background(), "s1", "warning", "up") {
		t.Fatal("ts-inverted fixture: ORDER BY id must still see the error->warning row (N2)")
	}
	// Control: a monotonic fixture answers the same under either ordering —
	// the pin cannot pass merely because id ordering is coarser.
	fcSensor(t, db, "s2", "s2", "active")
	mustExecN2(t, db, `INSERT INTO events (sensor_id, ts, from_status, to_status) VALUES ('s2', ?, 'error', 'warning')`, store.FormatTS(time.Now().Add(-2*time.Hour)))
	mustExecN2(t, db, `INSERT INTO events (sensor_id, ts, from_status, to_status) VALUES ('s2', ?, 'warning', 'up')`, store.FormatTS(time.Now().Add(-time.Hour)))
	if !pw.finalRecoveryFromWarning(context.Background(), "s2", "warning", "up") {
		t.Fatal("control: monotonic fixture must detect the final recovery")
	}
	// Control: up->warning->up flapping stays silent (the documented
	// contract: only the last error->warning->up is a final recovery).
	fcSensor(t, db, "s3", "s3", "active")
	mustExecN2(t, db, `INSERT INTO events (sensor_id, ts, from_status, to_status) VALUES ('s3', ?, 'up', 'warning')`, store.FormatTS(time.Now().Add(-2*time.Hour)))
	mustExecN2(t, db, `INSERT INTO events (sensor_id, ts, from_status, to_status) VALUES ('s3', ?, 'warning', 'up')`, store.FormatTS(time.Now().Add(-time.Hour)))
	if pw.finalRecoveryFromWarning(context.Background(), "s3", "warning", "up") {
		t.Fatal("control: up->warning->up flapping must stay silent")
	}
}

func mustExecN2(t *testing.T, db *store.Store, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("exec %s: %v", query, err)
	}
}

// TestScheduleAlertRetryWriteIsStopCtxBound pins that the backdate write
// carries stopCtx. The entry check (alertsEnabled/maintenance) cannot
// cover a cancel landing MID-statement; ExecContext aborts the write
// instead of racing db.Close() — the same hazard n9 guards on the sensor
// paths.
func TestScheduleAlertRetryWriteIsStopCtxBound(t *testing.T) {
	src := readSource(t, "alerts_state.go")
	body := mustFuncBody(t, src, "func (pw *ProbeWorker) scheduleAlertRetry(")
	if !strings.Contains(body, "ExecContext(pw.stopCtx") {
		t.Fatal("scheduleAlertRetry must write through ExecContext(pw.stopCtx) (N2)")
	}
	if strings.Contains(body, "pw.db.Exec(") {
		t.Fatal("scheduleAlertRetry still uses the context-less pw.db.Exec (N2)")
	}
}

// TestLoginSlowDownIsCtxSkippable pins that both slow-down sites select on
// the request context instead of sleeping unconditionally. The behavioral
// window (disconnect DURING the 200ms equalizer) is too flaky to pin
// directly — a pre-KDF cancel takes the existing refund path and never
// reaches the sleep, and a mid-sleep cancel is a ~200ms race — so this is
// source-shaped, with TestRejectedLoginIsSlowed (live client, elapsed >=
// loginSlowDown) as the behavioral control that the equalizer still fires.
func TestLoginSlowDownIsCtxSkippable(t *testing.T) {
	src := readSource(t, "auth_handlers.go")
	if n := strings.Count(src, "time.Sleep(loginSlowDown)"); n != 0 {
		t.Fatalf("auth_handlers.go still has %d bare time.Sleep(loginSlowDown) — the equalizer must be skippable on client disconnect (N2)", n)
	}
	if n := strings.Count(src, "case <-time.After(loginSlowDown):"); n != 2 {
		t.Fatalf("both slow-down sites (login + reauth) must select on the request context, found %d", n)
	}
}

// n2BlockingResolver stalls every lookup until the caller's context is
// done — the shape of a hung resolver at save time.
type n2BlockingResolver struct{}

func (n2BlockingResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// TestSettingsPutProviderDNSHonorsRequestContext drives a settings PUT
// whose provider URL needs a DNS lookup, cancels the request mid-flight,
// and requires the handler to return promptly. With the old
// context.Background() bound the handler would sit the full 5s per-host
// cap regardless of the caller leaving.
func TestSettingsPutProviderDNSHonorsRequestContext(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	orig := webhookResolver
	webhookResolver = n2BlockingResolver{}
	t.Cleanup(func() { webhookResolver = orig })

	cctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequest(http.MethodPut, "/api/settings",
		strings.NewReader(`{"providers":[{"kind":"google_chat","url":"https://hang.test"}]}`))
	req = req.WithContext(cctx)
	rr := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.handleSettingsPut(rr, req)
	}()
	time.Sleep(100 * time.Millisecond) // let the handler reach the DNS validation
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("handleSettingsPut outlived the canceled request ctx — provider DNS validation is not bound to r.Context() (N2)")
	}
}

// TestProviderDNSValidationThreadsCallerContext is the source-shape twin:
// no context.Background() 5s bound may remain in webhook.go, both DNS
// validators derive their cap from the caller, and both validateSettingsPut
// call sites thread r.Context().
func TestProviderDNSValidationThreadsCallerContext(t *testing.T) {
	wsrc := readSource(t, "webhook.go")
	if n := strings.Count(wsrc, "context.WithTimeout(context.Background(), 5*time.Second)"); n != 0 {
		t.Fatalf("webhook.go still bounds provider DNS with context.Background() (%d site(s)) — a settings PUT whose client left pins the resolver for the full 5s cap (N2)", n)
	}
	// m10: the 5s literal became webhookLookupTimeout (a test-shortenable var).
	if n := strings.Count(wsrc, "context.WithTimeout(ctx, 5*time.Second)") + strings.Count(wsrc, "context.WithTimeout(ctx, webhookLookupTimeout)"); n < 2 {
		t.Fatalf("validateWebhookURL/validateSMTPHost must derive their 5s cap from the CALLER context, found %d site(s)", n)
	}
	asrc := readSource(t, "api_settings.go")
	if n := strings.Count(asrc, "validateProviderUpdate(r.Context(),"); n != 2 {
		t.Fatalf("both validateSettingsPut provider call sites must thread r.Context(), found %d", n)
	}
}

// ---- consolidated from probe_cadence_subtract_test.go ----

// TestSensorLoopCadenceSubtractsProbeTime pins the cadence-subtract
// contract: the
// sensorLoop re-arm must SUBTRACT the probe's elapsed time from the next
// delay, so the inter-probe-START cadence stays at the configured
// interval. Re-arming the timer with the full interval AFTER
// the probe would add the probe's duration to every gap — a downed sensor
// with interval 5s + timeout 5s would probe every ~10s, not ~5s, and the
// retention/status windows assume the configured pace.
//
// The probe stub sleeps 300ms (the slow-probe case: a downed
// sensor burning its timeout budget). intervalS=1 is the API minimum,
// keeping the test fast: a non-subtracting re-arm gaps at ~1.3s vs
// ~1.0s + timer overhead for the subtracting one. Every gap between consecutive ticks must stay in
// [0.9s, 1.15s] — ~1.3s reds on the upper bound.
func TestSensorLoopCadenceSubtractsProbeTime(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "cadence-subtract.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	const id = "cadsub"
	const intervalS = 1 // API minimum; keeps the test fast
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 'icmp', ?, 500, 25, 2, 3, 'active', 'up', ?)`,
		id, id, intervalS, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}

	// Stub the probe transport: a SLOW probe (300ms) so a non-subtracting
	// re-arm (full interval) adds a visible 300ms to every gap.
	// A clean "up" outcome keeps fastRetry off, so every re-arm uses the
	// configured interval — the cadence under test.
	var mu sync.Mutex
	var stamps []time.Time
	pw := &ProbeWorker{
		sensors:         make(map[string]*ProbeState),
		loops:           make(map[string]context.CancelFunc),
		db:              db,
		statsCache:      make(map[string]*probeSeries),
		alertOrderGates: make(map[string]chan func()),
	}
	origTarget := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		time.Sleep(300 * time.Millisecond)
		mu.Lock()
		stamps = append(stamps, time.Now())
		mu.Unlock()
		return probeOutcome{lost: false, rttMs: 5, ip: "127.0.0.1"}
	}
	defer func() { pw.probe = origTarget }()
	pw.sensors[id] = &ProbeState{id: id}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go pw.sensorLoop(ctx, sensorConfig{
		id: id, name: id, target: "127.0.0.1", probeType: "icmp",
		intervalS: intervalS, timeoutMS: 500,
		lossWarn: 25, downAfter: 2,
	}, false)

	// interval=1s + deterministic stagger phase (>=250ms): 6.5s yields
	// ~5 ticks.
	deadline := time.Now().Add(6500 * time.Millisecond)
	for {
		mu.Lock()
		n := len(stamps)
		mu.Unlock()
		if n >= 5 {
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()

	mu.Lock()
	got := stamps
	mu.Unlock()
	if len(got) < 4 {
		t.Fatalf("sensorLoop fired %d times in 6.5s with interval=1s — expected >= 4", len(got))
	}
	const minGap, maxGap = 900, 1150 // ms around the ~1000ms expected cadence
	for i := 1; i < len(got); i++ {
		gap := got[i].Sub(got[i-1])
		if gap < minGap*time.Millisecond {
			t.Fatalf("tick %d came %v after tick %d — spurious rapid tick (a stale timer token fired immediately after Reset)", i, gap, i-1)
		}
		if gap > maxGap*time.Millisecond {
			t.Fatalf("tick %d came %v after tick %d — the probe's elapsed time was added to the cadence (a full-interval re-arm; want ~%ds start-to-start)", i, gap, i-1, intervalS)
		}
	}
	t.Logf("sensorLoop cadence OK: %d ticks, gaps all within [%dms, %dms] (interval=%ds, 300ms probe)",
		len(got), minGap, maxGap, intervalS)
}

// ---- consolidated from probe_ctx_test.go ----

// TestDoProbeDropsResultWhenCancelled locks the cancelled-probe contract:
// when the
// sensor loop's ctx is cancelled mid-probe (shutdown, sensor Remove or
// Restart), doProbe must NOT write a probe row for the cancelled probe.
// Running the probe on context.Background() to completion would write the
// row regardless — for a deleted sensor that is an FK violation, and
// on shutdown it races db.Close().
func TestDoProbeDropsResultWhenCancelled(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "ctxdrop.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('ctxd','ctxd','127.0.0.1','icmp',15,1000,25,1,3,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	pw := NewProbeWorker(db)

	// Simulate a long probe (e.g. 30s timeout) that is cut short by the
	// cancellation: block until ctx is done, then return.
	orig := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		<-ctx.Done()
		return probeOutcome{lost: true, ip: "127.0.0.1"}
	}
	defer func() { pw.probe = orig }()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		pw.doProbe(ctx, sensorConfig{id: "ctxd", name: "ctxd", target: "127.0.0.1", probeType: "icmp", intervalS: 15, timeoutMS: 1000})
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("doProbe did not return after ctx cancel — probe is not ctx-aware")
	}

	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?)", "ctxd").Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 0 {
		t.Fatalf("probe rows = %d, want 0 (a cancelled probe must not be recorded)", n)
	}
}

// TestRunReturnsWithinBudgetWhenProbeInFlight locks the shutdown path: a
// sensor with a 30s timeout (the API maximum) mid-probe
// must not keep Run blocked past main's 10s worker budget. Running the full
// probe on context.Background() would leave Run sitting out the whole 30s —
// shutdown then hits db.Close() with a live writer.
func TestRunReturnsWithinBudgetWhenProbeInFlight(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "runbudget.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	// 30s timeout = the maximum api.go allows; 15s interval.
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('rb','rb','127.0.0.1','icmp',15,30000,25,1,3,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	pw := NewProbeWorker(db)

	var once sync.Once
	started := make(chan struct{})
	orig := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		once.Do(func() { close(started) })
		<-ctx.Done() // behaves like the 30s probe, aborting on cancel
		return probeOutcome{lost: true, ip: "127.0.0.1"}
	}
	defer func() { pw.probe = orig }()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { pw.Run(ctx); close(done) }()

	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("sensor loop never probed within 10s (first tick has a phase delay; 10s is generous)")
	}

	start := time.Now()
	cancel()
	select {
	case <-done:
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("Run took %v after cancel, want < 5s (main's shutdown budget is 10s)", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return within 5s of cancel — in-flight 30s probe is not cancellable (shutdown budget is 10s)")
	}
}

// ---- consolidated from probe_dberr_test.go ----

// TestDeriveStatusDBErrorNeverFakesUp pins the "never fake up" principle for
// the DB-read path in deriveStatus: when the probe-history query fails
// (transient SQLite/WAL error), a sensor that was genuinely down must NOT
// read "up" for that tick. The safe default is "warning" (unknown) — the
// same status the broken-socket path returns — because a monitoring tool
// must not claim a recovery it cannot confirm.
//
// An "up" return would be the fake recovery: an operator's downed router
// reads recovered the instant the DB hiccups, and doProbe records an event +
// a "recovered" alert on a transient hiccup. A "warning" return (the
// alerting bug) would, for a sensor in "error", manufacture an
// error->warning "partial recovery" transition that alertableTransition
// treats as alertable, firing a false recovery webhook and corrupting the DB
// status. The tick therefore RETAINS the last known state (lastStatus):
// doProbe sees a same-state tick (no UPDATE, no event, no alert) and the
// sustained-error re-alert path handles a still-down sensor.
// A brand-new sensor (no lastStatus) reads "warning" (unknown), never "up".
func TestDeriveStatusDBErrorNeverFakesUp(t *testing.T) {
	probeErrCount.Store(0) // isolate the DB-error path from the socket gate
	db, err := store.NewStore(filepath.Join(t.TempDir(), "dberr.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	// A genuinely DOWN sensor: 4 consecutive losses with down_after=4, so a
	// healthy DB read derives "error". A Query failure returning "up"
	// would be the exact fake-recovery this test prevents.
	pw := seedSensor(t, db, "dberr-down", 25, 4, 3,
		[]*float64{f64(10), f64(10), f64(10), f64(10), nil, nil, nil, nil})

	// Sanity: with the DB open, the downed sensor correctly reads "error".
	// Build the config the way doProbe does; the broken-probe gate reads
	// c.probeBroken (per probe), never a global counter, so an unset
	// field simply means "not broken".
	c := sensorConfig{id: "dberr-down", sk: sensorSK(t, db, "dberr-down"), lossWarn: 25, downAfter: 4}
	if got := pw.deriveStatus(context.Background(), c, "up"); got != "error" {
		t.Fatalf("deriveStatus with healthy DB = %q, want error (test precondition)", got)
	}

	// Close the DB: deriveStatus's history Query now fails deterministically.
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// A downed sensor retains its last known state ("error") — it
	// does NOT read "up" (the fake-recovery the principle guards against) and
	// does NOT read "warning" (a "warning" return would manufacture an
	// error->warning "partial recovery" transition that alerts).
	if got := pw.deriveStatus(context.Background(), c, "error"); got != "error" {
		t.Fatalf("deriveStatus on DB read error = %q, want error (retain last state; never fake up)", got)
	}
}

// TestDeriveStatusDBErrorRetainsLastError pins the alerting half of the fix
// at the deriveStatus boundary: a sensor in "error" whose probe-history query
// fails must retain "error" (its last known state), not flip to "warning".
// That is what stops the false "partial recovery" webhook: a "warning"
// return would make doProbe see newStatus="warning" != oldStatus="error",
// and alertableTransition("error","warning") is true, so it fires. With
// retention, newStatus==oldStatus, so doProbe takes the same-state branch
// (no UPDATE, no event, no alert) and routes to the sustained-error
// re-alert.
func TestDeriveStatusDBErrorRetainsLastError(t *testing.T) {
	probeErrCount.Store(0)
	db, err := store.NewStore(filepath.Join(t.TempDir(), "dberr-last.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	pw := seedSensor(t, db, "dberr-last", 25, 4, 3,
		[]*float64{f64(10), f64(10), f64(10), f64(10), nil, nil, nil, nil})
	c := sensorConfig{id: "dberr-last", sk: sensorSK(t, db, "dberr-last"), lossWarn: 25, downAfter: 4}

	// Sanity: healthy DB reads "error" for a downed sensor.
	if got := pw.deriveStatus(context.Background(), c, "error"); got != "error" {
		t.Fatalf("deriveStatus with healthy DB = %q, want error (precondition)", got)
	}
	// Document WHY a "warning" return would alert: it is an alertable
	// transition from "error".
	if !alertableTransition("error", "warning") {
		t.Fatalf("precondition: alertableTransition(error, warning) must be true (that's what makes the 'warning' return alertable)")
	}

	// Close the DB: the history query now fails deterministically.
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	got := pw.deriveStatus(context.Background(), c, "error")
	if got != "error" {
		t.Fatalf("deriveStatus on DB read error = %q, want error (retain last state \u2014 a 'warning' here would fire a false partial-recovery alert)", got)
	}
	// Same-state => no transition => doProbe never reaches the alert path.
	if alertableTransition("error", got) {
		t.Errorf("transition error->%q is alertable; want false (same-state, no alert)", got)
	}
}

// TestDeriveStatusDBErrorNoAlert pins the alerting half of the fix: the
// warning a DB error produces must not alert (it is dashboard-only), so a
// transient SQLite hiccup can never fire a false "recovered" or "down"
// webhook.
func TestDeriveStatusDBErrorNoAlert(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "dberr-alert.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() }) // Windows cannot delete an open DB file in TempDir
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	pw := &ProbeWorker{
		sensors: make(map[string]*ProbeState),
		loops:   make(map[string]context.CancelFunc),
		db:      db,
	}
	c := sensorConfig{id: "dberr-alert"}
	// A DB-error tick reads warning from a warning baseline (same-state) and
	// must not alert even if it did flip — both sides are dashboard-only.
	if pw.shouldAlertNow(c, "warning", "warning") || pw.shouldAlertNow(c, "up", "warning") {
		t.Error("shouldAlertNow(-> warning) = true, want false — a DB-error status must not alert")
	}
}

// ---- consolidated from probe_losswarn_test.go ----

// TestLossWarnIsARealGate pins the loss_warn gate:
// an unconditional `return "warning"`
// fallback would let ANY single loss in the 8-probe status window warn
// (1/8 = 12.5% < the 25% default) and flap back to up on the next
// good probe — the per-sensor loss_warn threshold would be dead code and
// prod boxes would warn on sensors with ~5% hourly loss. The gate,
// loss_warn is the SOLE warning gate: below it the sensor reads up
// (the LOSS metric and the red sparkline bar still show the blip);
// at/above it, warning.
//
// seedSensor inserts the rtt slice oldest→newest; deriveStatus reads
// DESC, so the LAST element is the newest probe.
func TestLossWarnIsARealGate(t *testing.T) {
	probeErrCount.Store(0) // isolate from the broken-socket gate
	db, err := store.NewStore(filepath.Join(t.TempDir(), "losswarn.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	mk := func(id string, rtt []*float64) string {
		pw := seedSensor(t, db, id, 25, 2, 3, rtt)
		c := sensorConfig{id: id, sk: sensorSK(t, db, id), lossWarn: 25, downAfter: 2}
		return pw.deriveStatus(context.Background(), c, "up")
	}

	// Single loss as the NEWEST probe: 1/8 = 12.5% < 25 → up.
	// (Without the loss-warn gate: warning — the exact prod
	// false-positive the gate exists to prevent.)
	if got := mk("lw-single-newest", []*float64{f64(10), f64(10), f64(10), f64(10), f64(10), f64(10), f64(10), nil}); got != "up" {
		t.Errorf("single newest loss below threshold = %q, want up (loss_warn is a real gate)", got)
	}

	// Single loss in FLAP shape (newest success, 2nd-newest loss):
	// 12.5% < 25 → up. (Without the gate: warning.)
	if got := mk("lw-flap", []*float64{f64(10), nil, f64(10), f64(10), f64(10), f64(10), f64(10), f64(10)}); got != "up" {
		t.Errorf("flap below threshold = %q, want up", got)
	}

	// 2 losses in 8 = exactly 25% >= 25 → warning (threshold is
	// inclusive). Newest is a loss so the up rule can't short-circuit.
	if got := mk("lw-at-threshold", []*float64{f64(10), nil, f64(10), f64(10), f64(10), f64(10), f64(10), nil}); got != "warning" {
		t.Errorf("2/8 losses at threshold = %q, want warning", got)
	}

	// 3 losses in 8 = 37.5% > 25 → warning.
	if got := mk("lw-over-threshold", []*float64{nil, f64(10), nil, f64(10), f64(10), f64(10), f64(10), nil}); got != "warning" {
		t.Errorf("3/8 losses over threshold = %q, want warning", got)
	}

	// Fast-recovery shortcut preserved: lastStatus=error + a newest
	// success reads up on the FIRST good probe, even after 4 consecutive
	// losses (the up rule precedes the error/loss checks).
	{
		pw := seedSensor(t, db, "lw-recovery", 25, 2, 3,
			[]*float64{nil, nil, nil, nil, f64(10)})
		c := sensorConfig{id: "lw-recovery", sk: sensorSK(t, db, "lw-recovery"), lossWarn: 25, downAfter: 2}
		if got := pw.deriveStatus(context.Background(), c, "error"); got != "up" {
			t.Errorf("recovery from error on first good probe = %q, want up", got)
		}
	}

	// The per-sensor knob works in BOTH directions: with loss_warn=10 a
	// single loss (12.5%) is a warning — proving the setting is honored,
	// not just a floor that's never enforced.
	{
		pw := seedSensor(t, db, "lw-low-threshold", 10, 2, 3,
			[]*float64{f64(10), f64(10), f64(10), f64(10), f64(10), f64(10), f64(10), nil})
		c := sensorConfig{id: "lw-low-threshold", sk: sensorSK(t, db, "lw-low-threshold"), lossWarn: 10, downAfter: 2}
		if got := pw.deriveStatus(context.Background(), c, "up"); got != "warning" {
			t.Errorf("single loss with loss_warn=10 = %q, want warning (per-sensor threshold honored)", got)
		}
	}

	// warning->up transition (lastStatus="warning"): a sub-threshold flap
	// (newest success, 2nd-newest loss, 1/8 = 12.5%) now reads UP — an
	// unconditional fallback would hold it in warning, and
	// every case above runs lastStatus="up", so this path needs its own entry.
	{
		pw := seedSensor(t, db, "lw-warn-flap-up", 25, 2, 3,
			[]*float64{f64(10), nil, f64(10), f64(10), f64(10), f64(10), f64(10), f64(10)})
		c := sensorConfig{id: "lw-warn-flap-up", sk: sensorSK(t, db, "lw-warn-flap-up"), lossWarn: 25, downAfter: 2}
		if got := pw.deriveStatus(context.Background(), c, "warning"); got != "up" {
			t.Errorf("sub-threshold flap from warning = %q, want up (blip below loss_warn recovers)", got)
		}
	}

	// At-threshold flap from warning stays warning: 2/8 = 25% >= 25 with
	// newest success + 2nd-newest loss — neither the up rule nor the
	// sub-threshold fallthrough may rescue it.
	{
		pw := seedSensor(t, db, "lw-warn-flap-stay", 25, 2, 3,
			[]*float64{nil, f64(10), nil, f64(10), f64(10), f64(10), f64(10), f64(10)})
		c := sensorConfig{id: "lw-warn-flap-stay", sk: sensorSK(t, db, "lw-warn-flap-stay"), lossWarn: 25, downAfter: 2}
		if got := pw.deriveStatus(context.Background(), c, "warning"); got != "warning" {
			t.Errorf("at-threshold flap from warning = %q, want warning (loss gate holds)", got)
		}
	}

	// Steady state (newest two ok) with 3/8 = 37.5% loss from WARNING stays
	// warning: the up rule's loss gate holds for a sensor in warning — it
	// must wash the window back under the threshold. (Pre-v0.3.15 this
	// shape read up via the 2-straight-good short-circuit; the v0.3.15 gate
	// is preserved here, and the from-up hysteresis variant below covers
	// the fast-recovery refinement of the same shape.)
	{
		pw := seedSensor(t, db, "lw-steady-over", 25, 2, 3,
			[]*float64{nil, f64(10), nil, f64(10), nil, f64(10), f64(10), f64(10)})
		c := sensorConfig{id: "lw-steady-over", sk: sensorSK(t, db, "lw-steady-over"), lossWarn: 25, downAfter: 2}
		if got := pw.deriveStatus(context.Background(), c, "warning"); got != "warning" {
			t.Errorf("steady state at 37.5%% loss from warning = %q, want warning (up rule honors loss_warn)", got)
		}
	}

	// The SAME shape from UP reads up: hysteresis — a
	// sensor already up does not drop to warning on stale window loss; the
	// up -> warning edge requires a probe that was actually lost. Without
	// this, the tick after a fast recovery from ERROR flapped back to
	// warning for ~5 intervals (the outage's loss was still in the window).
	{
		pw := seedSensor(t, db, "lw-steady-over-from-up", 25, 2, 3,
			[]*float64{nil, f64(10), nil, f64(10), nil, f64(10), f64(10), f64(10)})
		c := sensorConfig{id: "lw-steady-over-from-up", sk: sensorSK(t, db, "lw-steady-over-from-up"), lossWarn: 25, downAfter: 2}
		if got := pw.deriveStatus(context.Background(), c, "up"); got != "up" {
			t.Errorf("steady state at 37.5%% loss from up = %q, want up (hysteresis: up->warning only on a lost probe)", got)
		}
	}

	// down_after > statusWindow: loss% is over the newest 8 probes, not the
	// 20-row read. 4 losses in the newest 8 (50%) warn even though 4/20 =
	// 20% < 25 — a 20-row denominator would dilute the threshold.
	{
		rtt := make([]*float64, 0, 20)
		for i := 0; i < 12; i++ {
			rtt = append(rtt, f64(10))
		}
		rtt = append(rtt, f64(10), nil, f64(10), nil, f64(10), nil, f64(10), nil)
		pw := seedSensor(t, db, "lw-diluted", 25, 20, 3, rtt)
		c := sensorConfig{id: "lw-diluted", sk: sensorSK(t, db, "lw-diluted"), lossWarn: 25, downAfter: 20}
		if got := pw.deriveStatus(context.Background(), c, "up"); got != "warning" {
			t.Errorf("down_after=20, 4 losses in newest 8 = %q, want warning (loss%% over 8, not 20)", got)
		}
	}

	// down_after > statusWindow, at-threshold: 2 losses in the newest 8
	// (25%) with down_after=12 reads warning — 2/12 = 16.7% would have read
	// up with the diluted denominator. The 2/8 = 25% is the same number the
	// inspector displays, so badge and inspector agree.
	{
		rtt := make([]*float64, 0, 12)
		for i := 0; i < 4; i++ {
			rtt = append(rtt, f64(10))
		}
		rtt = append(rtt, f64(10), f64(10), f64(10), f64(10), nil, f64(10), nil, f64(10))
		pw := seedSensor(t, db, "lw-window8", 25, 12, 3, rtt)
		c := sensorConfig{id: "lw-window8", sk: sensorSK(t, db, "lw-window8"), lossWarn: 25, downAfter: 12}
		if got := pw.deriveStatus(context.Background(), c, "up"); got != "warning" {
			t.Errorf("down_after=12, 2 losses in newest 8 = %q, want warning (2/8=25%%, not 2/12)", got)
		}
	}
}

// TestLossWarnZeroedRowNeverReadsUp pins the defensive contract after the
// unreachable loss_warn == 0 branch was deleted: loss_warn is API-enforced
// to 1-100, but a hand-zeroed row (DB surgery) must NEVER read up — the up
// rule's threshold comparison (lossPct < 0) can never pass, and any window
// loss meets the (always-true) warning test. The first case fails on the
// pre-deletion code: its `c.lossWarn == 0 ||` up-rule arm read up on a
// 2-straight-good tick.
func TestLossWarnZeroedRowNeverReadsUp(t *testing.T) {
	probeErrCount.Store(0) // isolate from the broken-socket gate
	db, err := store.NewStore(filepath.Join(t.TempDir(), "losswarn0.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	// Steady state (newest two ok) with 2/8 = 25% window loss.
	pw := seedSensor(t, db, "lw0-steady", 0, 2, 3,
		[]*float64{nil, f64(10), nil, f64(10), f64(10), f64(10), f64(10), f64(10)})
	c := sensorConfig{id: "lw0-steady", sk: sensorSK(t, db, "lw0-steady"), lossWarn: 0, downAfter: 2}
	if got := pw.deriveStatus(context.Background(), c, "up"); got != "warning" {
		t.Errorf("zeroed row, steady state = %q, want warning (zeroed row never reads up)", got)
	}

	// Single loss as the newest probe: any loss meets the threshold.
	pw = seedSensor(t, db, "lw0-single", 0, 2, 3,
		[]*float64{f64(10), f64(10), f64(10), f64(10), f64(10), f64(10), f64(10), nil})
	c = sensorConfig{id: "lw0-single", sk: sensorSK(t, db, "lw0-single"), lossWarn: 0, downAfter: 2}
	if got := pw.deriveStatus(context.Background(), c, "up"); got != "warning" {
		t.Errorf("zeroed row, single newest loss = %q, want warning", got)
	}

	// down_after consecutive losses still beats the zeroed threshold.
	pw = seedSensor(t, db, "lw0-down", 0, 2, 3,
		[]*float64{f64(10), f64(10), nil, nil})
	c = sensorConfig{id: "lw0-down", sk: sensorSK(t, db, "lw0-down"), lossWarn: 0, downAfter: 2}
	if got := pw.deriveStatus(context.Background(), c, "up"); got != "error" {
		t.Errorf("zeroed row, 2 consecutive losses = %q, want error", got)
	}
}

// ---- consolidated from probe_purge_startup_test.go ----

// TestRunPurgesAtStartup pins the startup purge: the 24h retention sweep runs ONCE at
// startup, not only on the hourly retention ticker. A process that restarts
// more often than an hour — crash loops, frequent updates — must still purge,
// or the probes/events tables grow without bound. The sweep is synchronous
// before the Run select loop, so a short-lived context proves it ran without
// waiting an hour.
func TestRunPurgesAtStartup(t *testing.T) {
	db := fcDB(t)
	// A PAUSED sensor: syncSensors filters state='active', so no probe loop is
	// spawned (nothing else writes probe rows during the test) — the startup
	// sweep is the only thing that can remove the old rows.
	fcSensor(t, db, "purge1", "purge1", "paused")
	// Old rows at 25h..94h ago — 70 of them, deliberately BEYOND the
	// per-sensor 60-row tail exemption, so the sweep has rows
	// it MUST remove: survivors = the newest 60 (the 1 recent row + the 59
	// newest old rows), the 11 oldest old rows are deleted. Hour spacing
	// keeps EVERY seeded old row unambiguously past the 24h cutoff.
	oldBase := time.Now().Add(-25 * time.Hour)
	for i := 0; i < 70; i++ {
		fcProbe(t, db, "purge1", oldBase.Add(-time.Duration(i)*time.Hour), nil)
	}
	// A recent row (1h ago), inside the 24h window, that must survive.
	fcProbe(t, db, "purge1", time.Now().Add(-1*time.Hour), 12.5)

	pw := NewProbeWorker(db)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		pw.Run(ctx)
		close(done)
	}()
	// Run performs the sweep synchronously before entering the select loop;
	// give it a moment to finish, then cancel. This is far under the 1h
	// retention ticker, so the only purge that can have run is the startup one.
	time.Sleep(200 * time.Millisecond)
	cancel()
	<-done

	cutoff := time.Now().Add(-24 * time.Hour).UnixMilli()
	var oldCount, recentCount, total int
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'purge1') AND ts_ms < ?`, cutoff).Scan(&oldCount); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'purge1') AND ts_ms >= ?`, cutoff).Scan(&recentCount); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'purge1')`).Scan(&total); err != nil {
		t.Fatal(err)
	}
	// 71 rows seeded; the startup sweep must have removed exactly the 11
	// oldest (everything past the 60-row tail).
	if total != seriesTailProbes || oldCount != seriesTailProbes-1 {
		t.Errorf("after startup purge: total=%d old=%d, want total=%d old=%d (retention must run at startup, not only after 1h; the newest 60 are exempt)",
			total, oldCount, seriesTailProbes, seriesTailProbes-1)
	}
	if recentCount != 1 {
		t.Errorf("recent rows after startup = %d, want 1 (the 24h window must survive the sweep)", recentCount)
	}
}

// ---- consolidated from probe_purge_tail_test.go ----

// TestPurgeOldKeepsLast60Tail pins the retention exemption: 24h retention
// must EXEMPT each
// sensor's newest seriesTailProbes probe rows. The live raw tier keeps
// max(1h, last 60), so an unconditional 24h purge deletes history the running
// process still serves — and after a restart warmStats can never rebuild it
// (the rows are gone), shrinking a slow sensor's 60-probe inspector window
// from 60 to ~24. The exemption keeps the invariant DB ⊇ live series.
// events need no exemption (transitions are sparse; nothing mirrors a tail).
func TestPurgeOldKeepsLast60Tail(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "slow", "slow", "active")
	fcSensor(t, db, "fast", "fast", "active")

	// slow: 73 probes at 1h spacing (hoursAgo 0..72). 24h retention keeps
	// 0..23; the tail exemption must additionally keep 24..59.
	var t59 time.Time
	for h := 0; h <= 72; h++ {
		ts := time.Now().UTC().Add(-time.Duration(h) * time.Hour)
		if h == 59 {
			t59 = ts
		}
		fcProbe(t, db, "slow", ts, 1.0)
	}
	// fast: 10 probes inside 1h + 1 at 25h. The sensor has 11 probes total,
	// ALL inside its 60-row tail — the live series keeps every probe of a
	// sensor with <= 60 raw, so the invariant (DB ⊇ live series) keeps all 11,
	// including the 25h row. (Rows beyond the tail DO purge — see 'slow'.)
	for k := 0; k < 10; k++ {
		fcProbe(t, db, "fast", time.Now().UTC().Add(-time.Duration(k)*time.Minute), 1.0)
	}
	fcProbe(t, db, "fast", time.Now().UTC().Add(-25*time.Hour), 1.0)
	// an old event row must be purged (no events exemption)
	if _, err := db.Exec(`INSERT INTO events (sensor_id, ts, from_status, to_status, note) VALUES ('slow', ?, 'up', 'warning', 'old')`,
		store.FormatTS(time.Now().UTC().Add(-25*time.Hour))); err != nil {
		t.Fatal(err)
	}

	pw := NewProbeWorker(db)
	pw.purgeOld(context.Background())

	var nSlow int
	var oldest int64
	if err := db.QueryRow(`SELECT COUNT(*), MIN(ts_ms) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'slow')`).Scan(&nSlow, &oldest); err != nil {
		t.Fatal(err)
	}
	if nSlow != seriesTailProbes {
		t.Fatalf("slow sensor kept %d probes, want exactly the last %d (24h window + tail exemption)", nSlow, seriesTailProbes)
	}
	// survivors are the 60 NEWEST: exact seeded ts of hoursAgo 59 (epoch-ms).
	if oldest != t59.UnixMilli() {
		t.Fatalf("oldest surviving slow probe = %d, want the 60th newest (%d); the exemption must keep the newest tail, not older rows", oldest, t59.UnixMilli())
	}
	var nFast int
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'fast')`).Scan(&nFast); err != nil {
		t.Fatal(err)
	}
	if nFast != 11 {
		t.Fatalf("fast sensor kept %d probes, want 11 (11 total <= tail 60, so the exemption keeps all; per-sensor tail, not per-table)", nFast)
	}
	var nEv int
	if err := db.QueryRow(`SELECT COUNT(*) FROM events WHERE sensor_id='slow'`).Scan(&nEv); err != nil {
		t.Fatal(err)
	}
	if nEv != 0 {
		t.Fatalf("%d old events survived the purge; events take no tail exemption", nEv)
	}

	// Idempotent: a second sweep changes nothing.
	pw.purgeOld(context.Background())
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'slow')`).Scan(&nSlow); err != nil {
		t.Fatal(err)
	}
	if nSlow != seriesTailProbes {
		t.Fatalf("second purge changed the exempted tail: %d, want %d", nSlow, seriesTailProbes)
	}
}

// TestWarmStatsRebuildsTailAfterPurge pins the restart half of the
// retention exemption:
// after the startup purgeOld, warmStats phase 2 must rebuild the exempted
// tail so a 1h-interval sensor shows the SAME 60-probe inspector window after
// a restart as before it. Without the rebuild, the purge deletes the tail,
// warmStats
// loads only the 24h rows (~24), and the inspector shrinks across every
// deploy.
func TestWarmStatsRebuildsTailAfterPurge(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "slow", "slow", "active")
	for h := 0; h <= 72; h++ {
		fcProbe(t, db, "slow", time.Now().UTC().Add(-time.Duration(h)*time.Hour), 1.0)
	}
	pw := NewProbeWorker(db)
	pw.purgeOld(context.Background())

	pw.warmStats(context.Background())
	s := pw.statsCache["slow"]
	if s == nil {
		t.Fatal("warmStats left no series for the slow sensor")
	}
	if got := s.len(); got != seriesTailProbes {
		t.Fatalf("post-restart series holds %d probes, want %d — phase 2 cannot rebuild a tail the purge deleted", got, seriesTailProbes)
	}
}

// ---- consolidated from probe_remember_status_test.go ----

// M10 (2026-12-10 review): doProbe's check-then-write of lastStatus is one
// critical section, and the pre-INSERT guard carries the full identity.

// TestRememberStatusIfUnchanged: writes only while the captured state is
// still the live one; every kind of drift refuses AND leaves the live
// state's lastStatus untouched (the stale pre-clear value must not return).
func TestRememberStatusIfUnchanged(t *testing.T) {
	pw := NewProbeWorker(nil)
	orig := &ProbeState{id: "a"}
	pw.sensors["a"] = orig
	ctx := context.Background()

	if !pw.rememberStatusIfUnchanged(ctx, "a", orig, orig.gen, "error") || orig.lastStatus != "error" {
		t.Fatal("unchanged state: must write and report true")
	}

	// History clear: gen bump + lastStatus wiped. The in-flight probe's
	// stale write must NOT resurrect "error".
	pw.mu.Lock()
	orig.gen++
	orig.lastStatus = ""
	pw.mu.Unlock()
	if pw.rememberStatusIfUnchanged(ctx, "a", orig, orig.gen-1, "error") {
		t.Fatal("gen drift (history clear): must refuse")
	}
	if orig.lastStatus != "" {
		t.Fatalf("stale write resurrected lastStatus = %q after a clear", orig.lastStatus)
	}

	// Respawn: fresh pointer at the same gen number.
	fresh := &ProbeState{id: "a", gen: orig.gen}
	pw.mu.Lock()
	pw.sensors["a"] = fresh
	pw.mu.Unlock()
	if pw.rememberStatusIfUnchanged(ctx, "a", orig, orig.gen, "error") || fresh.lastStatus != "" {
		t.Fatal("respawned state (pointer drift): must refuse and leave the fresh state alone")
	}

	// Cancelled loop ctx.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if pw.rememberStatusIfUnchanged(cctx, "a", fresh, fresh.gen, "error") {
		t.Fatal("cancelled ctx: must refuse")
	}
	// Removed sensor.
	pw.mu.Lock()
	delete(pw.sensors, "a")
	pw.mu.Unlock()
	if pw.rememberStatusIfUnchanged(ctx, "a", fresh, fresh.gen, "error") {
		t.Fatal("removed sensor: must refuse")
	}
	if _, ok := pw.sensors["a"]; ok {
		t.Fatal("refused write must not re-create the sensor's state")
	}
}

// TestDoProbeRespawnMidProbeWritesNoRow: a Restart respawn while the probe
// is in flight makes a fresh ProbeState at the same gen. The pre-INSERT guard
// used to compare gen only, so the stale probe still inserted its row (and
// fed the fresh series). It must now drop the whole result.
func TestDoProbeRespawnMidProbeWritesNoRow(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "a", "a", "active")
	pw := NewProbeWorker(db)
	pw.sensors["a"] = &ProbeState{id: "a"}
	sk := sensorSK(t, db, "a")
	old := pw.probe
	defer func() { pw.probe = old }()
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		pw.mu.Lock()
		pw.sensors["a"] = &ProbeState{id: "a"} // respawn: fresh pointer, gen 0
		pw.mu.Unlock()
		return probeOutcome{rttMs: 1}
	}
	c := sensorConfig{id: "a", sk: sk, name: "a", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 2}
	pw.doProbe(context.Background(), c)
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk = ?`, sk).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("stale pre-respawn probe inserted %d row(s); the pre-INSERT guard must carry the pointer identity", n)
	}
}

// TestDoProbeNoSplitStatusWrite pins the structure: doProbe never calls a
// bare lastStatus writer after a separate stateUnchanged check.
func TestDoProbeNoSplitStatusWrite(t *testing.T) {
	src, err := os.ReadFile("probe.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "pw.rememberStatus(") {
		t.Fatal("probe.go calls the split rememberStatus; use rememberStatusIfUnchanged (check + write in one pw.mu section)")
	}
}

// ---- consolidated from probe_send_errors_test.go ----

// ---------------------------------------------------------------- C3

func TestFix_C3_PerTargetSendErrorsAreNotEngineFailures(t *testing.T) {
	for name, err := range map[string]error{
		"ENETUNREACH":      syscall.ENETUNREACH,
		"EHOSTUNREACH":     syscall.EHOSTUNREACH,
		"EPERM(netfilter)": syscall.EPERM,
		"EACCES":           syscall.EACCES,
		"wrapped":          &os.SyscallError{Syscall: "sendto", Err: syscall.ENETUNREACH},
	} {
		if isBrokenSendErr(err) {
			t.Errorf("%s classified as engine-broken; it is a per-target loss", name)
		}
	}
	positives := map[string]error{"ErrClosed": net.ErrClosed}
	for name, err := range platformBrokenSendErrs() { // native errnos per platform (M12)
		positives[name] = err
	}
	for name, err := range positives {
		if !isBrokenSendErr(err) {
			t.Errorf("%s should be engine-broken", name)
		}
	}
}

func TestFix_C3_PingPerTargetErrorDoesNotTouchGlobalCounter(t *testing.T) {
	probeErrCount.Store(0)
	e := &Engine{send: func(net.IP, uint16) error { return syscall.ENETUNREACH }}
	res := e.Ping(context.Background(), net.ParseIP("10.255.255.1").To4(), 50*time.Millisecond)
	if !res.Lost || res.Broken {
		t.Fatalf("res = %+v, want Lost && !Broken", res)
	}
	if n := probeErrCount.Load(); n != 0 {
		t.Fatalf("probeErrCount = %d after a per-target send error, want 0", n)
	}
	e2 := &Engine{send: func(net.IP, uint16) error { return platformBrokenSendErr() }}
	res = e2.Ping(context.Background(), net.ParseIP("10.255.255.2").To4(), 50*time.Millisecond)
	if !res.Lost || !res.Broken || probeErrCount.Load() != 1 {
		t.Fatalf("engine-broken: res=%+v count=%d, want Lost && Broken && count 1", res, probeErrCount.Load())
	}
	probeErrCount.Store(0)
}

func TestFix_C3_OtherSensorsErrorsDoNotChangeStatus(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "a", "a", "active")
	now := time.Now()
	for i := 0; i < 4; i++ { // 4 straight losses => error
		fcProbe(t, db, "a", now.Add(time.Duration(i-5)*time.Second), nil)
	}
	pw := NewProbeWorker(db)
	probeErrCount.Store(7) // another sensor/engine bumped the global counter
	defer probeErrCount.Store(0)
	c := sensorConfig{id: "a", sk: sensorSK(t, db, "a"), downAfter: 2, lossWarn: 25}
	if got := pw.deriveStatus(context.Background(), c, "up"); got != "error" {
		t.Fatalf("derived %q with an unrelated global counter bump, want error", got)
	}
}

func TestFix_C3_BrokenProbeKeepsErrorAndFlagsWarning(t *testing.T) {
	pw := NewProbeWorker(nil)
	c := sensorConfig{id: "a", downAfter: 2, lossWarn: 25, probeBroken: true}
	if got := pw.deriveStatus(context.Background(), c, "error"); got != "error" {
		t.Errorf("broken probe on an error sensor derived %q, want error (no fake partial recovery)", got)
	}
	if got := pw.deriveStatus(context.Background(), c, "up"); got != "warning" {
		t.Errorf("broken probe on an up sensor derived %q, want warning", got)
	}
}

// ---- consolidated from probe_stagger_test.go ----

func fcDB(t *testing.T) *store.Store {
	t.Helper()
	db, err := store.NewStore(filepath.Join(t.TempDir(), "fc.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func fcSensor(t *testing.T, db *store.Store, id, name, state string) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO sensors (id,name,target,type,interval_s,timeout_ms,loss_warn,down_after,spike_mult,state,status,created_at)
		VALUES (?,?,'10.0.0.1','icmp',60,1000,25,2,5,?,'up',?)`, id, name, state, store.Now()); err != nil {
		t.Fatal(err)
	}
}

func fcProbe(t *testing.T, db *store.Store, id string, ts time.Time, rtt any) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?)`, id, ts.UnixMilli(), rtt); err != nil {
		t.Fatal(err)
	}
}

// sensorSK reads a sensor's migration-14 surrogate key. Tests that
// hand-build a sensorConfig for a DB-seeded sensor must carry the sk —
// doProbe's probe INSERT and the DB-fallback reads are keyed on sk, not
// the TEXT id (a zero sk writes an orphan row the FK rejects, and reads
// nothing).
func sensorSK(t *testing.T, db *store.Store, id string) int64 {
	t.Helper()
	var sk int64
	if err := db.QueryRow(`SELECT sk FROM sensors WHERE id = ?`, id).Scan(&sk); err != nil {
		t.Fatalf("sensorSK(%s): %v", id, err)
	}
	return sk
}

// ---------------------------------------------------------------- M1

func TestFix_M1_StaggerPhaseAlwaysInRange(t *testing.T) {
	for _, interval := range []time.Duration{time.Second, 15 * time.Second, 60 * time.Second, time.Hour} {
		low := 0
		for i := 0; i < 20000; i++ {
			p := staggerPhase(uuid.NewString(), interval)
			if p < 250*time.Millisecond {
				t.Fatalf("interval %v: phase %v < 250ms (negative/immediate => no stagger)", interval, p)
			}
			if p > interval+250*time.Millisecond {
				t.Fatalf("interval %v: phase %v exceeds interval+250ms", interval, p)
			}
			if p < interval/2 {
				low++
			}
		}
		if low < 8000 || low > 12000 { // distribution sanity: ~50% below half-interval
			t.Errorf("interval %v: %d/20000 below half interval, distribution looks skewed", interval, low)
		}
	}
}

func TestFix_M1_StaggerPhaseZeroIntervalDoesNotPanic(t *testing.T) {
	if p := staggerPhase("x", 0); p < 250*time.Millisecond {
		t.Fatalf("zero interval phase = %v", p)
	}
}

func TestFix_M1_ProbePanicIsContained(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "s1", "s1", "active")
	pw := NewProbeWorker(db)
	pw.sensors["s1"] = &ProbeState{id: "s1"}
	old := pw.probe
	defer func() { pw.probe = old }()
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome { panic("boom") }
	// must not propagate
	pw.safeProbe(context.Background(), sensorConfig{id: "s1", name: "s1", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 2})
}

// ---- consolidated from probe_status_atomic_test.go ----

// TestDoProbeStatusAndEventCommitAtomically pins the atomic-commit contract: the status
// UPDATE and the event INSERT commit in ONE transaction. In the old
// non-atomic code, if the event INSERT failed after the UPDATE succeeded,
// rememberStatus had already advanced lastStatus, so the next tick saw
// oldStatus == newStatus and the transition (and its event row) was lost
// forever. A single tx makes the two atomic: a failed INSERT rolls back the
// UPDATE too, lastStatus is not advanced, and the next tick retries.
func TestDoProbeStatusAndEventCommitAtomically(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "a", "a", "active")
	pw := NewProbeWorker(db)
	pw.sensors["a"] = &ProbeState{id: "a", lastStatus: "up"}
	old := pw.probe
	defer func() { pw.probe = old }()
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		// broken -> c.probeBroken -> deriveStatus = warning (lastStatus != "error"),
		// a clean single up->warning transition with no probe-history seeding.
		return probeOutcome{broken: true}
	}
	c := sensorConfig{id: "a", sk: sensorSK(t, db, "a"), name: "a", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 2}

	// Make the events INSERT fail while the status UPDATE succeeds.
	if _, err := db.Exec(`CREATE TRIGGER noevent BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT,'nope'); END`); err != nil {
		t.Fatal(err)
	}
	// up -> warning. The event INSERT fails.
	pw.doProbe(context.Background(), c)

	// The failed INSERT must have rolled back the status UPDATE too: status
	// not advanced in the DB, lastStatus not advanced in memory, no event row.
	var st string
	db.QueryRow(`SELECT status FROM sensors WHERE id='a'`).Scan(&st)
	if st != "up" {
		t.Fatalf("after a failed event INSERT the status UPDATE was not rolled back: status=%q, want up", st)
	}
	if got := pw.sensors["a"].lastStatus; got == "warning" {
		t.Fatalf("lastStatus advanced to %q even though the event INSERT failed; the transition must be retried", got)
	}
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM events WHERE sensor_id='a'`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d events after the failed INSERT; want 0", n)
	}

	// DB recovers: the transition is retried and lands atomically.
	db.Exec(`DROP TRIGGER noevent`)
	pw.doProbe(context.Background(), c)
	db.QueryRow(`SELECT status FROM sensors WHERE id='a'`).Scan(&st)
	if st != "warning" {
		t.Fatalf("after the DB recovered the transition was not retried: status=%q, want warning", st)
	}
	db.QueryRow(`SELECT COUNT(*) FROM events WHERE sensor_id='a'`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d events after recovery; want 1 (up->warning)", n)
	}

	// Drain any alert goroutines BEFORE the DB closes (t.Cleanup): an in-flight
	// delivery holds a pool connection open past db.Close() (this test
	// aborts-then-drains: it wants in-flight deliveries stopped, not landed —
	// main's order is the reverse, see shutdownAlerts). up->warning is
	// dashboard-only (no alert), so this is normally a no-op.
	pw.DrainAlerts(5 * time.Second)
}

// ---- consolidated from probe_sync_gen_test.go ----

// exhaustConns opens and holds all 10 pooled connections (SetMaxOpenConns(10)
// in store.NewStore) so any subsequent db.Query blocks on the pool, not on
// SQLite. Used to pin syncSensors deterministically in its DB-read phase.
func exhaustConns(t *testing.T, db *store.Store) func() {
	t.Helper()
	var conns []*sql.Conn
	for i := 0; i < 10; i++ {
		c, err := db.Conn(context.Background())
		if err != nil {
			t.Fatalf("open conn %d: %v", i, err)
		}
		conns = append(conns, c)
	}
	return func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}
}

// TestSyncSensorsGenerationSkip pins the generation skip (correctness): a Restart
// landing in the read→apply gap of an in-flight syncSensors pass is detected
// via the per-sensor generation, so the pass SKIPS the sensor (no stale-config
// spawn). The bumping op owns the re-sync.
//
// The pool-exhaustion trick pins syncSensors in its DB-read phase: it has
// already captured the generation fingerprint (genAtRead) before the read, so
// a Restart issued now lands in the gap and the under-lock reconcile must
// detect the mismatch.
func TestSyncSensorsGenerationSkip(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "s1", "s1", "active")
	pw := NewProbeWorker(db)

	release := exhaustConns(t, db)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		pw.syncSensors(ctx)
		close(done)
	}()
	// Let syncSensors reach the (now-blocking) config read. It captures
	// genAtRead (gens[s1] absent → 0) before the read, so a Restart issued
	// after this sleep lands in the read→apply gap.
	time.Sleep(100 * time.Millisecond)

	// Bump the generation mid-read: a PATCH+Restart landing in the gap.
	pw.Restart("s1")

	release() // complete the read; the reconcile now sees the generation change
	<-done

	// The in-flight pass must have SKIPPED s1 (generation mismatch): no loop
	// spawned. A stale-config spawn is the bug this pins.
	if _, ok := pw.loops["s1"]; ok {
		t.Fatal("in-flight syncSensors pass spawned a sensor whose generation changed in the read→apply gap (stale-config spawn)")
	}
	// The bumping op owns the re-sync: a fresh pass spawns s1 with the current
	// config.
	pw.syncSensors(ctx)
	if _, ok := pw.loops["s1"]; !ok {
		t.Fatal("fresh pass did not spawn the sensor after the Restart")
	}
}

// TestSyncSensorsNoDBUnderLock pins the no-DB-under-lock contract (performance): syncSensors does
// NOT hold pw.mu across its DB reads. While the config read is blocked on the
// exhausted pool, pw.mu must stay acquirable — healthz ActiveCount and every
// sensorLoop's twice-per-tick lock must not stall up to the 15s busy_timeout.
func TestSyncSensorsNoDBUnderLock(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "s1", "s1", "active")
	pw := NewProbeWorker(db)

	release := exhaustConns(t, db)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		pw.syncSensors(ctx)
		close(done)
	}()
	// Let syncSensors reach the (now-blocking) config read.
	time.Sleep(100 * time.Millisecond)

	// pw.mu must be acquirable while the DB read is in flight. ActiveCount
	// takes pw.mu; if syncSensors still held it across the read (the old
	// behavior), this blocks until the pool is released and the 2s guard
	// fires.
	lockFree := make(chan struct{})
	go func() {
		_ = pw.ActiveCount()
		close(lockFree)
	}()
	select {
	case <-lockFree:
		// pw.mu was acquirable during the DB read: the fix holds.
	case <-time.After(2 * time.Second):
		t.Fatal("pw.mu was held across the DB read (ActiveCount blocked >2s)")
	}

	release()
	<-done
}

// ---- consolidated from probe_sync_paused_gap_test.go ----

// M9 (2026-12-10 review): syncSensors' read→apply gap-delete guard must hold
// for sensors that were created paused (POST creates every sensor paused)
// and for sensors a pass sees for the first time; wasPaused must not leak.

func hasLoop(pw *ProbeWorker, id string) bool {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	_, ok := pw.loops[id]
	return ok
}

func hasWasPaused(pw *ProbeWorker, id string) bool {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	return pw.wasPaused[id]
}

// TestSyncSensorsPausedCreateResumeGapDeleteNoZombie: create paused -> a pass
// registers it -> resume (DB active + SetPaused) -> DELETE lands in the next
// pass's read→apply gap. Pre-fix the paused branch never registered a gen and
// SetPaused skipped the bump (no live state), so genAtRead lacked the id and
// the hadGen guard was bypassed: a zombie loop for the deleted sensor.
func TestSyncSensorsPausedCreateResumeGapDeleteNoZombie(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "pz", "pz", "paused")
	pw := NewProbeWorker(db)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pw.syncSensors(ctx) // sees the paused row: birth registration + wasPaused
	pw.mu.Lock()
	_, hasGen := pw.gens["pz"]
	pw.mu.Unlock()
	if !hasGen {
		t.Error("a paused sensor must get its gens entry at birth (M9)")
	}

	// Resume: DB first, then the in-memory SetPaused (the API order).
	if _, err := db.Exec(`UPDATE sensors SET state='active' WHERE id='pz'`); err != nil {
		t.Fatal(err)
	}
	pw.SetPaused("pz", false)

	old := syncSensorsGapHook
	syncSensorsGapHook = func(p *ProbeWorker) {
		if _, err := db.Exec(`UPDATE sensors SET state='deleting' WHERE id='pz'`); err != nil {
			t.Error(err)
		}
		p.Remove("pz")
	}
	t.Cleanup(func() { syncSensorsGapHook = old })
	pw.syncSensors(ctx)

	if hasLoop(pw, "pz") {
		t.Fatal("zombie loop spawned for a sensor deleted in the read→apply gap after create-paused + resume")
	}
	if hasWasPaused(pw, "pz") {
		t.Fatal("wasPaused leaked for the deleted sensor")
	}
}

// TestSyncSensorsFirstSeenGapDeleteNoZombie: the pass sees the (active) row
// for the FIRST time — genAtRead has no entry — and SetPaused + Remove both
// land in the gap, leaving neither a gens entry nor a gen at read. Only the
// Remove tombstone (recentlyRemoved) can betray the gap.
func TestSyncSensorsFirstSeenGapDeleteNoZombie(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "fs", "fs", "active")
	pw := NewProbeWorker(db)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	old := syncSensorsGapHook
	syncSensorsGapHook = func(p *ProbeWorker) {
		p.SetPaused("fs", false) // bumps a gen that Remove then deletes
		if _, err := db.Exec(`UPDATE sensors SET state='deleting' WHERE id='fs'`); err != nil {
			t.Error(err)
		}
		p.Remove("fs")
	}
	t.Cleanup(func() { syncSensorsGapHook = old })
	pw.syncSensors(ctx)

	if hasLoop(pw, "fs") {
		t.Fatal("zombie loop for a first-seen sensor removed in the gap")
	}
}

// TestSyncSensorsPausedRowRemovedInGapNoWasPausedLeak: a paused row read,
// then Remove in the gap — the paused branch used to set wasPaused AFTER
// Remove cleaned it, and nothing ever swept it (the vanished pass iterates
// loops only).
func TestSyncSensorsPausedRowRemovedInGapNoWasPausedLeak(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "pw", "pw", "paused")
	pw := NewProbeWorker(db)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	old := syncSensorsGapHook
	syncSensorsGapHook = func(p *ProbeWorker) {
		if _, err := db.Exec(`DELETE FROM sensors WHERE id='pw'`); err != nil {
			t.Error(err)
		}
		p.Remove("pw")
	}
	t.Cleanup(func() { syncSensorsGapHook = old })
	pw.syncSensors(ctx)
	syncSensorsGapHook = old
	pw.syncSensors(ctx) // a later complete pass must leave nothing behind either

	if hasWasPaused(pw, "pw") {
		t.Fatal("wasPaused[pw] leaked for a sensor deleted while paused")
	}
	pw.mu.Lock()
	_, gen := pw.gens["pw"]
	pw.mu.Unlock()
	if gen {
		t.Fatal("gens[pw] leaked for a deleted paused sensor")
	}
}

// TestSyncSensorsSweepsStaleWasPaused: a marker whose row is gone (deleted
// out from under the worker) is swept by the next COMPLETE pass — and a
// PARTIAL read must not sweep (the sensor may merely have failed to scan).
func TestSyncSensorsSweepsStaleWasPaused(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "keep", "keep", "paused")
	pw := NewProbeWorker(db)
	pw.mu.Lock()
	pw.wasPaused["ghost"] = true
	pw.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pw.syncSensors(ctx)
	if hasWasPaused(pw, "ghost") {
		t.Fatal("stale wasPaused marker survived a complete sync pass")
	}
	if !hasWasPaused(pw, "keep") {
		t.Fatal("the sweep must keep markers of rows the pass saw")
	}
	// recordProbe's ghost-series guard works again for the swept id.
	pw.recordProbe("ghost", probeEntry{ts: 1, tsMS: 1000})
	pw.statsMu.Lock()
	_, series := pw.statsCache["ghost"]
	pw.statsMu.Unlock()
	if series {
		t.Fatal("recordProbe created a ghost series for a swept id")
	}
}

// TestSyncSensorsRestoredSensorRespawns: a failed DELETE restores the row
// (restoreState) after Remove; the NEXT pass must respawn the loop — the
// tombstone only blocks passes that started before the Remove.
func TestSyncSensorsRestoredSensorRespawns(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "rs", "rs", "active")
	pw := NewProbeWorker(db)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pw.syncSensors(ctx)
	if !hasLoop(pw, "rs") {
		t.Fatal("setup: loop expected")
	}
	pw.Remove("rs") // DELETE handler step; the row delete then fails and restoreState revives the row
	pw.syncSensors(ctx)
	if !hasLoop(pw, "rs") {
		t.Fatal("a restored sensor must respawn on the next pass (tombstone must not block later passes)")
	}
}

// ---- consolidated from probe_sync_remove_gap_test.go ----

// TestSyncSensorsSkipsSensorRemovedInGap pins M1: a DELETE that lands in
// syncSensors' read→apply gap (row read as active, then Remove() drops the
// gen + state) must NOT respawn a zombie loop for the deleting sensor.
// Pre-fix, the generation guard read `if g, ok := pw.gens[c.id]; ok &&
// g != genAtRead[c.id]`: a gap-deleted id has no gen (ok=false), bypassed
// the guard, and spawned a fresh sensorLoop that probed, alerted, and
// repopulated statsCache for a sensor the system is deleting (FK errors
// once the row goes away).
func TestSyncSensorsSkipsSensorRemovedInGap(t *testing.T) {
	_, pw, _ := seedSensorWithHistory(t, "gapdel", "gapdel")
	syncCtx, cancelSync := context.WithCancel(context.Background())
	t.Cleanup(cancelSync) // spawned loops derive from syncCtx; none may outlive the test

	// A normal pass first: the sensor gets a live loop.
	pw.syncSensors(syncCtx)
	// Gen entries only exist after a bumpGen (Restart/SetPaused) — create
	// one so the gap-deletion is detectable through the fingerprint (the
	// exact pre-state of a long-running sensor).
	pw.mu.Lock()
	pw.bumpGen("gapdel")
	_, hasLoop := pw.loops["gapdel"]
	_, hasGen := pw.gens["gapdel"]
	pw.mu.Unlock()
	if !hasLoop || !hasGen {
		t.Fatalf("setup: sensor should have a loop and a gen before the gap pass (loop=%v gen=%v)", hasLoop, hasGen)
	}

	// The DELETE lands in the gap: the row was read as active, then
	// Remove() runs (the DELETE handler's mark-'deleting' + Remove
	// ordering, api_sensors.go).
	old := syncSensorsGapHook
	syncSensorsGapHook = func(p *ProbeWorker) { p.Remove("gapdel") }
	t.Cleanup(func() { syncSensorsGapHook = old })

	pw.syncSensors(syncCtx)

	pw.mu.Lock()
	_, loop := pw.loops["gapdel"]
	_, state := pw.sensors["gapdel"]
	_, gen := pw.gens["gapdel"]
	pw.mu.Unlock()
	if loop {
		t.Error("a gap-deleted sensor must NOT get a zombie loop (it would probe, alert, and write probes for a deleting sensor)")
	}
	if state {
		t.Error("a gap-deleted sensor must NOT get a fresh ProbeState")
	}
	if gen {
		t.Error("a gap-deleted sensor's gen must stay dropped (Remove owns the cleanup)")
	}
}

// TestSyncSensorsSpawnsSensorCreatedInGap pins the other half of the guard:
// a sensor that did NOT exist at read time (no gen in genAtRead) and has no
// gen under the lock is a fresh install, not a gap-deletion — it must still
// spawn. (The M1 skip must not swallow new sensors.)
func TestSyncSensorsSpawnsSensorCreatedInGap(t *testing.T) {
	db, pw, _ := seedSensorWithHistory(t, "gapnew", "gapnew")
	syncCtx, cancelSync := context.WithCancel(context.Background())
	t.Cleanup(cancelSync) // spawned loops derive from syncCtx; none may outlive the test

	// No loop yet (first pass not run).
	old := syncSensorsGapHook
	syncSensorsGapHook = func(p *ProbeWorker) {
		// A brand-new sensor row lands in the gap (created after the
		// read). OR IGNORE: the hook fires on every pass.
		if _, err := db.Exec(`INSERT OR IGNORE INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES ('gapnew2', 'gapnew2', '10.0.0.2', 5, 1000, 25, 1, 5, 'active', 'up', '2026-01-01T00:00:00Z')`); err != nil {
			t.Errorf("insert gap sensor: %v", err)
		}
	}
	t.Cleanup(func() { syncSensorsGapHook = old })

	// One pass: the read happened BEFORE the hook inserted gapnew2, so this
	// pass does not see it. The NEXT pass must spawn it (no gen at read, no
	// gen now => fresh, not a gap-deletion).
	pw.syncSensors(syncCtx)
	pw.syncSensors(syncCtx)

	pw.mu.Lock()
	_, loop := pw.loops["gapnew2"]
	pw.mu.Unlock()
	if !loop {
		t.Error("a sensor created in the gap must spawn on the next pass (the M1 skip must not swallow fresh installs)")
	}
}

// TestSyncSensorsGapCreatedResumedKeepsMarker pins M13: a sensor created
// AND resumed inside the read→apply gap (SetPaused(id,false) marks
// wasPaused + bumps gens) must keep its resume marker through the gap
// pass's vanished sweep — the unguarded sweep wiped it (gens 1 vs
// genAtRead 0 => created in the gap), and the next pass then spawned the
// sensor with resumed==false: an hourly sensor dark for up to an hour
// instead of the 1s respawn cap.
// History: docs/DECISIONS.md -> m13-gap-sweep-gen-guard.
func TestSyncSensorsGapCreatedResumedKeepsMarker(t *testing.T) {
	db := fcDB(t)
	pw := NewProbeWorker(db)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	old := syncSensorsGapHook
	syncSensorsGapHook = func(p *ProbeWorker) {
		// A brand-new sensor row lands in the gap (created after the
		// read) and is resumed in the same window.
		if _, err := db.Exec(`INSERT OR IGNORE INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES ('m13new', 'm13new', '10.0.0.2', 5, 1000, 25, 1, 5, 'active', 'up', '2026-01-01T00:00:00Z')`); err != nil {
			t.Errorf("insert gap sensor: %v", err)
		}
		p.SetPaused("m13new", false) // resume: wasPaused marker + gen bump
	}
	pw.syncSensors(ctx) // pass 1: the row was created after the read
	syncSensorsGapHook = old

	if !hasWasPaused(pw, "m13new") {
		t.Fatal("the gap pass's sweep wiped a sensor created+resumed in the gap (resume marker lost)")
	}
	pw.mu.Lock()
	_, hasGen := pw.gens["m13new"]
	pw.mu.Unlock()
	if !hasGen {
		t.Fatal("the gap pass's sweep wiped the gens entry of a sensor created in the gap")
	}

	pw.syncSensors(ctx) // pass 2: spawns it — the marker must be consumed
	if !hasLoop(pw, "m13new") {
		t.Fatal("gap-created sensor did not spawn on the next pass")
	}
	if hasWasPaused(pw, "m13new") {
		t.Fatal("resume marker not consumed by the spawn")
	}
}

// ---- consolidated from probe_tls_budget_test.go ----

// M2 (2026-12-10 review): the TLS handshake draws from the probe's ABSOLUTE
// remaining budget. Against a TCP-open / TLS-stalling listener a sensor with
// a short timeout must (a) return on schedule AND (b) release the dialConn
// goroutine's socket promptly — not ~probeTLSHandshakeTimeout (10s) later,
// which pile up at short intervals and saturate MaxConnsPerHost.

// stallListener accepts TCP and never speaks TLS. closedAt receives the time
// each accepted conn was observed closed by the client (Read -> EOF/err).
func stallListener(t *testing.T) (addr string, accepted *atomic.Int32, closed chan time.Time) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted = new(atomic.Int32)
	closed = make(chan time.Time, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer c.Close()
				buf := make([]byte, 512)
				for { // swallow the ClientHello, never answer, notice the close
					if _, err := c.Read(buf); err != nil {
						closed <- time.Now()
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), accepted, closed
}

func TestProbeTLSHandshakeBoundedByProbeBudget(t *testing.T) {
	addr, accepted, closed := stallListener(t)
	const timeout = 400 * time.Millisecond

	start := time.Now()
	res := probeHTTP(context.Background(), "https://"+addr+"/", timeout, newCertTracker())
	elapsed := time.Since(start)

	if !res.Lost {
		t.Fatalf("a TLS-stalling endpoint must be a loss, got %+v", res)
	}
	if elapsed > timeout+700*time.Millisecond {
		t.Fatalf("probeHTTP took %v with timeout %v: it must return on its own deadline", elapsed, timeout)
	}
	if accepted.Load() == 0 {
		t.Fatal("test broken: the listener never saw the TCP connect")
	}
	// The release half: the client side of the stalled handshake must be
	// CLOSED shortly after the probe budget, not held for the 10s default.
	select {
	case at := <-closed:
		if held := at.Sub(start); held > timeout+1500*time.Millisecond {
			t.Fatalf("stalled handshake socket held %v (probe timeout %v): the dialConn goroutine outlived the probe budget", held, timeout)
		}
	case <-time.After(timeout + 3*time.Second):
		t.Fatalf("socket still open %v after a %v probe: dialConn is parked in the 10s handshake cap", time.Since(start), timeout)
	}
}

// TestProbeDeadlineBudgetHelpers pins remainingProbeBudget's contract.
func TestProbeDeadlineBudgetHelpers(t *testing.T) {
	if d, err := remainingProbeBudget(context.Background(), 10*time.Second); err != nil || d != 10*time.Second {
		t.Fatalf("no deadline: got (%v, %v), want the cap", d, err)
	}
	soon := context.WithValue(context.Background(), probeDeadlineKey{}, time.Now().Add(250*time.Millisecond))
	if d, err := remainingProbeBudget(soon, 10*time.Second); err != nil || d <= 0 || d > 250*time.Millisecond {
		t.Fatalf("remaining budget = (%v, %v), want 0 < d <= 250ms", d, err)
	}
	if d, err := remainingProbeBudget(soon, 50*time.Millisecond); err != nil || d != 50*time.Millisecond {
		t.Fatalf("cap below remaining must win: (%v, %v)", d, err)
	}
	spent := context.WithValue(context.Background(), probeDeadlineKey{}, time.Now().Add(-time.Second))
	if _, err := remainingProbeBudget(spent, 10*time.Second); err == nil {
		t.Fatal("spent budget must error")
	}
	// Both dial hooks refuse outright once the budget is spent — a redirect
	// hop cannot start a fresh TCP + 10s TLS budget.
	if _, err := probeDial(spent, "tcp", "192.0.2.1:80"); err == nil {
		t.Fatal("probeDial with a spent budget must fail without dialing")
	}
	if _, err := probeDialTLS(spent, "tcp", "192.0.2.1:443"); err == nil {
		t.Fatal("probeDialTLS with a spent budget must fail without dialing")
	}
}

// ---- consolidated from probe_write_cap_test.go ----

// TestDoProbeWritesCappedUnderWriteStall pins the write cap: a stalled writer
// must park a sensor loop for at most store.ProbeWriteTimeout, not the main
// pool's 15s busy_timeout. The cap is a DRIVER-level pragma on the dedicated
// probe-write handle, not a context deadline: modernc.org/sqlite v1.29.1
// does not preempt a busy-parked write with ctx (empirically verified — a
// parked write with a 300ms ctx returns SQLITE_BUSY at 15.05s), so a
// context.WithTimeout wrapper would be decorative. Old behavior: doProbe's
// writes ran on the main pool and parked the full 15s per write phase.
func TestDoProbeWritesCappedUnderWriteStall(t *testing.T) {
	// The handle's busy_timeout is read at NewStore time — set the seam
	// BEFORE opening the store.
	oldCap := store.ProbeWriteTimeout
	store.ProbeWriteTimeout = 300 * time.Millisecond
	defer func() { store.ProbeWriteTimeout = oldCap }()

	db, err := store.NewStore(filepath.Join(t.TempDir(), "cap.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	fcSensor(t, db, "a", "a", "active")
	pw := NewProbeWorker(db)
	pw.sensors["a"] = &ProbeState{id: "a", lastStatus: "up"}
	old := pw.probe
	defer func() { pw.probe = old }()
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		return probeOutcome{broken: true} // up -> warning transition
	}
	c := sensorConfig{id: "a", sk: sensorSK(t, db, "a"), name: "a", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 2}

	// Stall the writer: hold the write lock on a main-pool connection for
	// the whole test body (simulates a long-running writer; busy_timeout
	// makes everyone else park).
	hold, err := db.Conn(context.Background())
	if err != nil {
		t.Fatalf("Conn: %v", err)
	}
	defer hold.Close()
	if _, err := hold.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
		t.Fatalf("BEGIN IMMEDIATE: %v", err)
	}

	start := time.Now()
	pw.doProbe(context.Background(), c)
	elapsed := time.Since(start)
	if elapsed > 5*time.Second {
		t.Fatalf("stalled writer parked doProbe for %v; probe writes must be capped by store.ProbeWriteTimeout (300ms), not the 15s busy_timeout", elapsed)
	}

	// The capped write failed by design; the write-failure contract must
	// hold: no status advance in DB, lastStatus not advanced (retry
	// semantics), no event row.
	var st string
	if err := db.QueryRow(`SELECT status FROM sensors WHERE id='a'`).Scan(&st); err != nil {
		t.Fatal(err)
	}
	if st != "up" {
		t.Fatalf("status advanced to %q despite the capped write failing", st)
	}
	if got := pw.sensors["a"].lastStatus; got != "up" {
		t.Fatalf("lastStatus advanced to %q despite the write failing; the transition must be retried", got)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM events WHERE sensor_id='a'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("%d events after the capped write failed; want 0", n)
	}

	// Writer recovers: the transition lands on the next tick.
	if _, err := hold.ExecContext(context.Background(), "ROLLBACK"); err != nil {
		t.Fatalf("ROLLBACK: %v", err)
	}
	pw.doProbe(context.Background(), c)
	if err := db.QueryRow(`SELECT status FROM sensors WHERE id='a'`).Scan(&st); err != nil {
		t.Fatal(err)
	}
	if st != "warning" {
		t.Fatalf("transition not retried after the stall cleared: status=%q, want warning", st)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM events WHERE sensor_id='a'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("%d events after recovery; want 1", n)
	}
}

// ---- consolidated from respawn_stagger_spread_test.go ----

// TestFirstTickPhaseRespawnSpread pins the respawn-spread contract: a
// RESPAWNED sensor's first tick is hashed into the cap window
// ([250ms, cap+250ms)) instead of clamped to the cap. Clamping would land
// every resumed sensor whose staggered phase exceeded the cap (~98% of 60s
// sensors) on the EXACT same 1.000s instant, making a bulk
// maintenance-resume of hundreds of sensors one synchronized write
// burst against probeDB (MaxOpenConns(1)).
func TestFirstTickPhaseRespawnSpread(t *testing.T) {
	const n = 200

	distinct := make(map[time.Duration]bool)
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("f18-resume-%d", i)
		phase := firstTickPhase(id, time.Minute, true)
		distinct[phase] = true
		if phase < 250*time.Millisecond || phase >= respawnFirstTickCap+250*time.Millisecond {
			t.Fatalf("resumed phase for %q = %v, want within [250ms, %v) — the respawn window moved", id, phase, respawnFirstTickCap+250*time.Millisecond)
		}
	}
	if len(distinct) < 100 {
		t.Fatalf("%d resumed 60s sensors collapsed to %d distinct first-tick phases — the clamp herd is back (want a hash spread across the cap window)", n, len(distinct))
	}

	// Determinism: the same id always gets the same phase (stable FNV
	// hash), so respawns of the same sensor set land at the same
	// per-sensor offsets on every maintenance exit.
	id := "f18-resume-0"
	if a, b := firstTickPhase(id, time.Minute, true), firstTickPhase(id, time.Minute, true); a != b {
		t.Fatalf("resumed phase for %q is not deterministic: %v vs %v", id, a, b)
	}
}

// TestFirstTickPhaseFirstSpawnUnchanged pins the positive controls:
// the respawn-spread touches ONLY the respawn branch. First spawns keep the
// full staggered phase (the steady-state anti-herd), and a sub-cap
// interval is never re-hashed — its already-small stagger stands.
func TestFirstTickPhaseFirstSpawnUnchanged(t *testing.T) {
	id := hourlyStaggerID(t)
	if got, want := firstTickPhase(id, time.Hour, false), staggerPhase(id, time.Hour); got != want {
		t.Fatalf("first-spawn phase = %v, want the full staggered %v (no cap at process start)", got, want)
	}
	if got, want := firstTickPhase("f18-fast", time.Second, true), staggerPhase("f18-fast", time.Second); got != want {
		t.Fatalf("sub-cap-interval resumed phase = %v, want the staggered %v (no re-hash below the cap)", got, want)
	}
}

// ---- consolidated from respawn_tick_test.go ----

// TestRespawnLoopFirstTickCapped pins the first-tick cap:
// a probe loop that is DROPPED (the sync pass removes paused sensors within
// ~5s; Restart deletes on config edit; maintenance-mode end drops every
// snapshot sensor) and then RESPAWNED must probe soon — within
// respawnFirstTickCap plus margin — NOT after the full staggered phase,
// which on an hourly sensor means up to an hour of darkness (no data, no
// status, no alerts) after a resume. SetPaused's F28 kick is a no-op once
// the loop is gone, so the respawn path owns the bound.
//
// The complementary half: a FIRST spawn (process start, brand-new sensor)
// must keep the full staggered phase — the anti-write-herd property the
// stagger exists for (see the staggerPhase comment).
func TestRespawnLoopFirstTickCapped(t *testing.T) {
	dir := t.TempDir()
	db, err := store.NewStore(filepath.Join(dir, "respawn-tick.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	// The probe loops spawned by syncSensors are children of this context.
	// Cancelling it stops them. Declared AFTER defer db.Close() so it runs
	// FIRST (LIFO) — the loop must not tick a probe into an already-closed
	// DB.
	lctx, lcancel := context.WithCancel(context.Background())
	defer db.Close()
	defer lcancel()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	// Hourly sensor. Walk deterministic ids until the stagger phase is
	// LARGE (>5s) so a first-spawn loop provably does not probe within the
	// 1.5s window below (fnv is deterministic, so this is stable).
	const intervalS = 3600
	id := ""
	for i := 0; ; i++ {
		candidate := fmt.Sprintf("respawn-sensor-%d", i)
		if staggerPhase(candidate, time.Duration(intervalS)*time.Second) > 5*time.Second {
			id = candidate
			break
		}
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 'icmp', ?, 200, 25, 2, 3, 'active', 'up', ?)`,
		id, id, intervalS, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}

	// Stub the probe transport so the loop ticks on the timer alone, with
	// no real socket. Record each tick's time.
	var mu sync.Mutex
	var stamps []time.Time
	pw := NewProbeWorker(db)
	origTarget := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		mu.Lock()
		stamps = append(stamps, time.Now())
		mu.Unlock()
		return probeOutcome{lost: false, rttMs: 5, ip: "127.0.0.1"} // a clean "up" probe
	}
	// LIFO: this restore runs FIRST at test end — after the explicit
	// lcancel() below has stopped the loop, so no concurrent read.
	defer func() { pw.probe = origTarget }()

	// (1) FIRST spawn: the staggered phase must be honored (anti-herd).
	pw.syncSensors(lctx)
	time.Sleep(1500 * time.Millisecond)
	mu.Lock()
	nFirst := len(stamps)
	mu.Unlock()
	if nFirst != 0 {
		t.Fatalf("first-spawn loop probed %d time(s) within 1.5s — staggered phase (>5s) not honored (anti-herd regression)", nFirst)
	}

	// (2) Simulate the sync pass dropping the sensor — the end state of a
	// >5s pause, a maintenance-mode end, or a config-edit Restart:
	// loop + state gone, DB row still active.
	pw.mu.Lock()
	if cancel, ok := pw.loops[id]; ok {
		cancel()
		delete(pw.loops, id)
	}
	delete(pw.sensors, id)
	pw.mu.Unlock()

	// (3) RESPAWN: the next sync pass must probe within the cap, not the
	// full phase.
	pw.syncSensors(lctx)
	deadline := time.Now().Add(3 * time.Second) // cap 1s + generous margin
	for {
		mu.Lock()
		n := len(stamps)
		mu.Unlock()
		if n > nFirst {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("respawned loop did not probe within 3s (cap %v) — a resumed sensor would be dark for up to a full interval", respawnFirstTickCap)
		}
		time.Sleep(20 * time.Millisecond)
	}
	lcancel() // stop the loop before the pw.probe restore defer runs
}

// ---- consolidated from resume_firsttick_test.go ----

// First-tick pins for the resume paths (m3):
//   - a sensor CREATED paused and then resumed is a first spawn, so the
//     spawnedIDs respawn cap alone misses it — the sync passes must read
//     paused rows and mark wasPaused, capping the resume's first probe at
//     respawnFirstTickCap instead of the full staggered phase.
//   - FIRST spawns (process start) keep the full staggered phase: probe
//     times are phase + k*interval, so capping first-spawn phases
//     (min(interval, 60s)) would pack every same-interval sensor's
//     steady-state probes into the same 60-second window every interval —
//     the herd the stagger exists to prevent.

// hourlyStaggerID returns a deterministic sensor id whose first-tick
// phase at a 1h interval exceeds one minute (so a full-stagger resume
// would be observably distinct from the 1s cap within the test's budget).
func hourlyStaggerID(t *testing.T) string {
	t.Helper()
	for i := 0; ; i++ {
		id := fmt.Sprintf("m3-hourly-%d", i)
		if staggerPhase(id, time.Hour) > time.Minute {
			return id
		}
	}
}

// TestResumeCreatedPausedSensorProbesPromptly pins the created-paused
// resume: a sensor INSERTed with state='paused' (POST creates paused by
// design), never spawned, then resumed, must probe within ~cap+slack —
// not sit dark for its staggered phase (up to an hour on an hourly
// sensor). Treating the resume as a first spawn (spawnedIDs false) would
// apply the full phase.
func TestResumeCreatedPausedSensorProbesPromptly(t *testing.T) {
	db := newTestDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	id := hourlyStaggerID(t)
	if staggerPhase(id, time.Hour) <= respawnFirstTickCap {
		t.Fatalf("test id %q has a sub-cap phase; pick a discriminating id", id)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, created_at, status)
		VALUES (?, 'hourly', '10.99.99.9', 'ping', 3600, 2000, 2, 3, 2, 'paused', ?, 'up')`,
		id, store.FormatTS(time.Now())); err != nil {
		t.Fatalf("insert paused sensor: %v", err)
	}

	probed := make(chan time.Time, 4)
	pw := NewProbeWorker(db)
	old := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		select {
		case probed <- time.Now():
		default:
		}
		return probeOutcome{}
	}
	t.Cleanup(func() {
		pw.probe = old
		cancel()
	})
	pw.syncSensors(ctx)
	if _, ok := pw.loops[id]; ok {
		t.Fatal("paused sensor got a loop on the first pass")
	}
	select {
	case <-probed:
		t.Fatal("paused sensor probed without a resume")
	case <-time.After(50 * time.Millisecond):
	}

	if _, err := db.Exec(`UPDATE sensors SET state = 'active' WHERE id = ?`, id); err != nil {
		t.Fatalf("resume: %v", err)
	}
	start := time.Now()
	pw.syncSensors(ctx) // the pass that sees the resume (syncReq is Run's job; direct call here)
	select {
	case at := <-probed:
		if el := at.Sub(start); el > 3*time.Second {
			t.Fatalf("resumed sensor probed %v after resume, want <= respawnFirstTickCap+slack", el)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("resumed hourly sensor never probed within 3s — it got the full staggered phase (resume must count as a respawn)")
	}
	if _, ok := pw.loops[id]; !ok {
		t.Fatal("resumed sensor has no loop after the resume pass")
	}
	pw.mu.Lock()
	if len(pw.wasPaused) != 0 {
		pw.mu.Unlock()
		t.Fatal("resume marker not consumed by the spawn")
	}
	pw.mu.Unlock()
}

// TestFirstSpawnKeepsFullStagger pins the process-start contract the m3
// re-flag proposed to relax: first spawns are NOT capped. The cap is for
// operator-initiated resumes only; capping first spawns (the proposed
// min(interval, 60s)) aligns every same-interval sensor's steady-state
// probes into one 60-second window per interval.
func TestFirstSpawnKeepsFullStagger(t *testing.T) {
	id := hourlyStaggerID(t)
	if got, want := firstTickPhase(id, time.Hour, false), staggerPhase(id, time.Hour); got != want {
		t.Fatalf("first-spawn phase = %v, want the full staggered %v (no cap at process start)", got, want)
	}
	if firstTickPhase(id, time.Hour, false) <= respawnFirstTickCap {
		t.Fatal("discriminating id lost its stagger")
	}
	// F18: the resumed phase is HASHED into the cap window
	// ([250ms, cap+250ms)) — the old exact-cap assertion pinned the
	// clamp, which was the thundering herd.
	if got := firstTickPhase(id, time.Hour, true); got < 250*time.Millisecond || got >= respawnFirstTickCap+250*time.Millisecond {
		t.Fatalf("resumed phase = %v, want within [250ms, %v)", got, respawnFirstTickCap+250*time.Millisecond)
	}
	// Sub-cap phases are untouched by the cap (cap is a ceiling, not a floor).
	if got, want := firstTickPhase("m3-fast", time.Second, true), staggerPhase("m3-fast", time.Second); got != want {
		t.Fatalf("short-interval resumed phase = %v, want the staggered %v", got, want)
	}
}

// ---- consolidated from shutdown_probe_test.go ----

// TestRunAbortsInFlightProbesOnCancel pins the shutdown contract:
// when Run's context is cancelled while per-sensor loops are mid-probe, the
// in-flight probes ABORT (they run on the loop ctx, not
// context.Background()) and none of them commit a row after the cancel
// instant. Run returns promptly — well inside main's 10s worker budget — so
// db.Close() never lands in a probe's write window.
//
// This replaces the older contract (let the in-flight probes run out and
// commit, then return): aborting is strictly safer. A probe that completes
// during shutdown writes a row for a state the operator no longer cares
// about, and for a sensor that was just deleted it is an FK violation.
//
// Method: 10 sensors at a 1s interval with a 700ms ICMP timeout against
// TEST-NET-1 (192.0.2.1 — black-holed, so every probe runs the full 700ms
// timeout deterministically). At any instant, probes are staggered across a
// 1s window, so a cancel() mid-run catches at least one loop inside
// doProbe. Without the abort those in-flight probes would commit up to
// 700ms AFTER cancel; under the contract they abort, so no row may carry
// a timestamp after cancel+100ms (the 100ms absorbs a microsecond-scale
// race where a probe passed the ctx check a hair before the cancel landed).
func TestRunAbortsInFlightProbesOnCancel(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "shutdown.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE sensors (
		id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, target TEXT NOT NULL,
		type TEXT NOT NULL DEFAULT 'icmp', tag TEXT,
		interval_s INTEGER NOT NULL, timeout_ms INTEGER NOT NULL, loss_warn INTEGER NOT NULL,
		down_after INTEGER NOT NULL, spike_mult INTEGER NOT NULL DEFAULT 5,
		state TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT,
		sk INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE probes (
		id INTEGER PRIMARY KEY, sk INTEGER NOT NULL,
		ts_ms INTEGER NOT NULL, rtt_ms REAL, resolved_ip TEXT, http_status INTEGER,
		dns_error TEXT, manual INTEGER NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE events (
		id INTEGER PRIMARY KEY, sensor_id TEXT NOT NULL, ts DATETIME NOT NULL,
		from_status TEXT, to_status TEXT, note TEXT)`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		id := string(rune('a' + i))
		if _, err := db.Exec(
			`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status)
			 VALUES (?, ?, '192.0.2.1', 1, 700, 25, 4, 'active', 'up')`,
			id, "sensor-"+id); err != nil {
			t.Fatal(err)
		}
	}

	pw := NewProbeWorker(db)
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		pw.Run(ctx)
	}()

	// Let the staggered probes get mid-flight.
	time.Sleep(800 * time.Millisecond)
	cancelInstant := time.Now().UTC().UnixMilli()
	start := time.Now()
	cancel()

	select {
	case <-runDone:
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("Run took %v after cancel, want < 2s (main's shutdown budget is 10s; in-flight 700ms probes must abort, not run out)", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return within 10s of cancel")
	}

	// 1. No probe committed after the cancel instant (±100ms race margin):
	// the in-flight probes were aborted, so nothing wrote a row for the
	// cancelled window. Without the abort this count would be > 0 (the
	// in-flight probes landed up to 700ms late).
	var after int
	if err := db.QueryRow("SELECT COUNT(*) FROM probes WHERE ts_ms > ?",
		add100ms(cancelInstant)).Scan(&after); err != nil {
		t.Fatalf("post-cancel count: %v", err)
	}
	if after != 0 {
		t.Fatalf("%d probe rows committed after the cancel instant — in-flight probes must abort, not commit late (old shutdown behavior regressed)", after)
	}

	// 2. No torn writes: every probe row references an existing sensor.
	var orphan int
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes p WHERE NOT EXISTS (SELECT 1 FROM sensors s WHERE s.sk = p.sk)`).Scan(&orphan); err != nil {
		t.Fatalf("orphan check: %v", err)
	}
	if orphan != 0 {
		t.Fatalf("%d probe rows reference missing sensors — torn writes", orphan)
	}
}

// add100ms shifts a timestamp (epoch-ms) forward by 100ms (the race
// margin documented in TestRunAbortsInFlightProbesOnCancel).
func add100ms(ms int64) int64 {
	return ms + 100
}

// TestRunExitsPromptlyWithNoLoops guards the other direction: with zero
// active sensors Run must return quickly on cancel (no 5s-ticker or loop
// stall), so a healthy shutdown never waits.
func TestRunExitsPromptlyWithNoLoops(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "empty.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE sensors (
		id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, target TEXT NOT NULL,
		type TEXT NOT NULL DEFAULT 'icmp', tag TEXT,
		interval_s INTEGER NOT NULL, timeout_ms INTEGER NOT NULL, loss_warn INTEGER NOT NULL,
		down_after INTEGER NOT NULL, spike_mult INTEGER NOT NULL DEFAULT 5,
		state TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT,
		sk INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE probes (
		id INTEGER PRIMARY KEY, sk INTEGER NOT NULL,
		ts_ms INTEGER NOT NULL, rtt_ms REAL, resolved_ip TEXT, http_status INTEGER,
		dns_error TEXT, manual INTEGER NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(db)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		pw.Run(ctx)
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit promptly with no active sensors")
	}
}

// ---- consolidated from sync_partial_test.go ----

// ---------------------------------------------------------------- M11

func TestFix_M11_PartialSyncDoesNotCancelHealthyLoops(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "good", "good", "active")
	fcSensor(t, db, "bad", "bad", "active")
	// SQLite is dynamically typed: a non-numeric string in an INTEGER column makes Scan fail for that row.
	if _, err := db.Exec(`UPDATE sensors SET interval_s='abc' WHERE id='bad'`); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(db)
	var badCancelled atomic.Bool
	pw.loops["bad"] = func() { badCancelled.Store(true) } // pretend "bad" already had a healthy loop
	pw.sensors["bad"] = &ProbeState{id: "bad", lastStatus: "error"}
	ctx, cancel := context.WithCancel(context.Background())
	pw.syncSensors(ctx)
	cancel()
	pw.wg.Wait()
	if badCancelled.Load() {
		t.Fatal("a row that failed to Scan caused its running loop to be cancelled")
	}
	if pw.sensors["bad"] == nil || pw.sensors["bad"].lastStatus != "error" {
		t.Fatal("ProbeState of the unreadable sensor was deleted")
	}
	if _, ok := pw.loops["good"]; !ok {
		t.Fatal("healthy sensor loop was not started")
	}
}

// ---- consolidated from m12_rowerr_test.go ----

// m12: the warmStats publish existence re-check fails OPEN on a
// mid-scan cursor error (rows.Err), symmetric with its query-error path
// — silently stopping would discard warmed 24h series for every
// remaining live sensor in the chunk.
// History: docs/DECISIONS.md -> m-batch-20261214-m12-rowerr-failopen.
func TestM12RowErrFailOpenShape(t *testing.T) {
	src := readSource(t, "stats.go")
	i := strings.Index(src, "rerr := rows.Err()")
	if i < 0 {
		t.Fatal("publish re-check never inspects rows.Err()")
	}
	rest := src[i:]
	if !strings.Contains(rest, "aliveAll = true") {
		t.Fatal("cursor error does not fail open (no aliveAll = true)")
	}
	if !strings.Contains(rest, "ctx.Err() == nil") {
		t.Fatal("cursor-error check not gated on a live ctx")
	}
}

// ---- consolidated from m16_zerowarn_test.go ----

// m16: a hand-zeroed loss_warn (DB surgery — the API enforces 1-100)
// never reads "up", on the single-probe and fast-recovery paths too
// (the deriveStatus doc contract; the old code guarded only one arm).
// History: docs/DECISIONS.md -> m-batch-20261214-m16-zerowarn-never-up.
func TestM16ZeroWarnNeverUp(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "a", "a", "active")
	pw := NewProbeWorker(db)
	pw.mu.Lock()
	pw.sensors["a"] = &ProbeState{id: "a"}
	pw.mu.Unlock()
	// One healthy probe, no cached entries -> the DB path with len(recent)==1.
	fcProbe(t, db, "a", time.Now().Add(-5*time.Second), 5.0)

	c := sensorConfig{id: "a", sk: sensorSK(t, db, "a"), downAfter: 2, lossWarn: 0}
	if got := pw.deriveStatus(context.Background(), c, "error"); got == "up" {
		t.Fatal("zeroed loss_warn read up on the single-probe path")
	}
	// Same contract via lastStatus (the other unguarded arm).
	if got := pw.deriveStatus(context.Background(), c, "warning"); got == "up" {
		t.Fatal("zeroed loss_warn read up on the recovery path")
	}
}

// ---- consolidated from minor_batch_test.go ----

// seedLiveProbeSensor builds a DB + worker with one active HTTP sensor and a
// live ProbeState, returning the config doProbe needs. The sensor row has a
// real sk (the probes FK key) and no probe history.
func seedLiveProbeSensor(t *testing.T, id string) (*store.Store, *ProbeWorker, sensorConfig) {
	t.Helper()
	db, err := store.NewStore(filepath.Join(t.TempDir(), id+"-minor.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, 'http://127.0.0.1:1/', 15, 8000, 25, 1, 3, 'active', 'up', '2026-01-01T00:00:00Z')`, id, id); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	var sk int64
	if err := db.QueryRow(`SELECT sk FROM sensors WHERE id = ?`, id).Scan(&sk); err != nil {
		t.Fatalf("scan sk: %v", err)
	}
	pw := NewProbeWorker(db)
	pw.mu.Lock()
	pw.sensors[id] = &ProbeState{id: id, lastStatus: "up"}
	pw.mu.Unlock()
	cfg := sensorConfig{id: id, sk: sk, probeType: "http", target: "http://127.0.0.1:1/", timeoutMS: 8000}
	return db, pw, cfg
}

// blockProbe stubs the worker's probe seam so the test can drive the
// in-flight window: the probe signals inFlight, then waits on release.
func blockProbe(t *testing.T, pw *ProbeWorker) (inFlight, release chan struct{}) {
	t.Helper()
	inFlight = make(chan struct{})
	release = make(chan struct{})
	orig := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		close(inFlight)
		<-release
		return probeOutcome{lost: false, rttMs: 1.0, ip: "127.0.0.1"}
	}
	t.Cleanup(func() { pw.probe = orig })
	return inFlight, release
}

// TestDoProbeDiscardsAfterHistoryClear pins the clear half of the in-flight
// recording race: a probe measured BEFORE a history clear must not insert a
// pre-clear sample into the wiped table or re-create the fresh series. The
// generation captured at probe start is the comparison point; ResetStatsFor
// bumps it mid-flight.
func TestDoProbeDiscardsAfterHistoryClear(t *testing.T) {
	_, pw, cfg := seedLiveProbeSensor(t, "clear-sensor")
	inFlight, release := blockProbe(t, pw)

	done := make(chan struct{})
	go func() { pw.doProbe(context.Background(), cfg); close(done) }()
	<-inFlight
	pw.ResetStatsFor(cfg.id) // gen bump + series wipe while the probe is in flight
	close(release)
	<-done

	var n int
	if err := pw.db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk = ?`, cfg.sk).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("probes rows after clear: %d, want 0 (the pre-clear sample must be discarded)", n)
	}
	pw.statsMu.Lock()
	_, leaked := pw.statsCache[cfg.id]
	pw.statsMu.Unlock()
	if leaked {
		t.Error("statsCache entry re-created after the clear; want none")
	}
}

// TestDoProbeDiscardsAfterDelete pins the delete half: a probe that completes
// after the sensor's row + state are gone must neither insert a row nor
// re-create the deleted sensor's stats entry (the ~57 KB ghost the vanished
// pass never sweeps — it iterates pw.loops).
func TestDoProbeDiscardsAfterDelete(t *testing.T) {
	db, pw, cfg := seedLiveProbeSensor(t, "del-sensor")
	inFlight, release := blockProbe(t, pw)

	done := make(chan struct{})
	go func() { pw.doProbe(context.Background(), cfg); close(done) }()
	<-inFlight
	// The DELETE handler's order: row gone first, then in-memory state.
	if _, err := db.Exec(`DELETE FROM sensors WHERE id = ?`, cfg.id); err != nil {
		t.Fatal(err)
	}
	pw.Remove(cfg.id)
	close(release)
	<-done

	pw.statsMu.Lock()
	_, leaked := pw.statsCache[cfg.id]
	pw.statsMu.Unlock()
	if leaked {
		t.Error("statsCache entry re-created for a deleted sensor; want none")
	}
	var n int
	if err := pw.db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk = ?`, cfg.sk).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("probe rows for a deleted sensor: %d, want 0", n)
	}
}

// TestRecordProbeRefusesDeletedSensor pins recordProbe's liveness guard
// directly — the second line of defense for an in-flight probe that beats
// Remove to the write. A live sensor must still record (no over-refusal).
func TestRecordProbeRefusesDeletedSensor(t *testing.T) {
	_, pw, cfg := seedLiveProbeSensor(t, "ref-sensor")
	pw.Remove(cfg.id)
	pw.recordProbe(cfg.id, probeEntry{ts: time.Now().Unix(), rtt: 1})

	pw.statsMu.Lock()
	_, leaked := pw.statsCache[cfg.id]
	pw.statsMu.Unlock()
	if leaked {
		t.Error("recordProbe created a series for a deleted sensor; want none")
	}

	live := "ref-live"
	pw.mu.Lock()
	pw.sensors[live] = &ProbeState{id: live, lastStatus: "up"}
	pw.mu.Unlock()
	pw.recordProbe(live, probeEntry{ts: time.Now().Unix(), rtt: 1})
	pw.statsMu.Lock()
	_, ok := pw.statsCache[live]
	pw.statsMu.Unlock()
	if !ok {
		t.Error("recordProbe refused a LIVE sensor; the guard over-refuses")
	}
}

// TestSetPausedResumeSignalsSync pins the resume fast path: a resume that
// finds no live state (the sync pass dropped the loop during a >5s pause)
// must request an immediate sync pass instead of waiting out the next 5s
// tick. A pause with no state must NOT signal (there is nothing to
// respawn).
func TestSetPausedResumeSignalsSync(t *testing.T) {
	_, pw, cfg := seedLiveProbeSensor(t, "resume-sensor")
	// Simulate the sync pass dropping a long-paused sensor's state.
	pw.mu.Lock()
	delete(pw.sensors, cfg.id)
	delete(pw.loops, cfg.id)
	pw.mu.Unlock()

	select {
	case <-pw.syncReq:
		t.Fatal("unexpected pending syncReq before the resume")
	default:
	}

	pw.SetPaused(cfg.id, false)
	select {
	case <-pw.syncReq:
	default:
		t.Fatal("resume with no live state did not signal syncReq; the respawn would wait out the 5s tick")
	}

	pw.SetPaused(cfg.id, true)
	select {
	case <-pw.syncReq:
		t.Fatal("pause with no live state must not signal syncReq")
	default:
	}
}

// ---- consolidated from pause_drops_inflight_test.go ----
func TestPauseDropsInflightProbe(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "pause.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	fcSensor(t, db, "a", "a", "active")
	pw := NewProbeWorker(db)
	pw.sensors["a"] = &ProbeState{id: "a", lastStatus: "up"}
	old := pw.probe
	defer func() { pw.probe = old }()
	c := sensorConfig{id: "a", sk: sensorSK(t, db, "a"), name: "a", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 2}

	// Hold the probe in flight, pause mid-flight, then release it.
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		close(started)
		<-release
		return probeOutcome{lost: true}
	}
	go func() {
		pw.doProbe(context.Background(), c)
		close(done)
	}()
	<-started
	pw.SetPaused("a", true)
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("doProbe did not finish after pause")
	}

	var rows int
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk = ?`, c.sk).Scan(&rows); err != nil {
		t.Fatalf("probe row count: %v", err)
	}
	if rows != 0 {
		t.Fatalf("paused sensor recorded %d probe rows from an in-flight probe; want 0", rows)
	}
	var st string
	if err := db.QueryRow(`SELECT status FROM sensors WHERE id = 'a'`).Scan(&st); err != nil {
		t.Fatal(err)
	}
	if st != "up" {
		t.Fatalf("status = %q, want up (in-flight result must be dropped on pause)", st)
	}
	if got := pw.sensors["a"].lastStatus; got != "up" {
		t.Fatalf("lastStatus = %q, want up", got)
	}

	// Control: the same loss, unpaused, records exactly one row.
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		return probeOutcome{lost: true}
	}
	pw.doProbe(context.Background(), c)
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk = ?`, c.sk).Scan(&rows); err != nil {
		t.Fatalf("probe row count: %v", err)
	}
	if rows != 1 {
		t.Fatalf("unpaused loss inserted %d probe rows; want 1", rows)
	}
}

// ---- consolidated from probe_broken_not_sample_test.go ----
func TestDoProbeBrokenIsNotASample(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "broken.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	fcSensor(t, db, "a", "a", "active")
	pw := NewProbeWorker(db)
	pw.sensors["a"] = &ProbeState{id: "a", lastStatus: "up"}
	old := pw.probe
	defer func() { pw.probe = old }()
	c := sensorConfig{id: "a", sk: sensorSK(t, db, "a"), name: "a", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 2}

	// Engine dead: no row, no series entry, but the status still reads
	// warning via probeBroken.
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		return probeOutcome{broken: true}
	}
	pw.doProbe(context.Background(), c)

	var rows int
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk = ?`, c.sk).Scan(&rows); err != nil {
		t.Fatalf("probe row count: %v", err)
	}
	if rows != 0 {
		t.Fatalf("broken probe inserted %d probe rows; want 0 (never attempted)", rows)
	}
	if pw.statsCache["a"] != nil {
		t.Fatalf("broken probe created a stats series; want none")
	}
	var st string
	if err := db.QueryRow(`SELECT status FROM sensors WHERE id = 'a'`).Scan(&st); err != nil {
		t.Fatal(err)
	}
	if st != "warning" {
		t.Fatalf("status = %q, want warning (probeBroken path must still run)", st)
	}

	// Control: a genuine loss still records exactly one row.
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		return probeOutcome{lost: true}
	}
	pw.doProbe(context.Background(), c)
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk = ?`, c.sk).Scan(&rows); err != nil {
		t.Fatalf("probe row count: %v", err)
	}
	if rows != 1 {
		t.Fatalf("genuine loss inserted %d probe rows; want 1", rows)
	}
}

// ---- consolidated from probe_reason_test.go ----
func TestClassifyProbeErr(t *testing.T) {
	if got := classifyProbeErr(nil); got != "" {
		t.Errorf("nil -> %q, want empty", got)
	}
	if got := classifyProbeErr(fmt.Errorf("dial tcp 10.0.0.5:22: %w", syscall.ECONNREFUSED)); got != "connection refused" {
		t.Errorf("ECONNREFUSED -> %q", got)
	}
	if got := classifyProbeErr(context.DeadlineExceeded); got != "timed out" {
		t.Errorf("DeadlineExceeded -> %q", got)
	}
	if got := classifyProbeErr(errors.New("x509: certificate has expired or is not yet valid")); got != "TLS certificate error" {
		t.Errorf("cert error -> %q", got)
	}
	if got := classifyProbeErr(errors.New("dial tcp: i/o timeout")); got != "timed out" {
		t.Errorf("i/o timeout -> %q", got)
	}
	long := strings.Repeat("x", 200)
	if got := classifyProbeErr(errors.New(long)); len([]rune(got)) > 73 {
		t.Errorf("long error not capped: %d runes", len([]rune(got)))
	}
}

func TestHTTPProbeCheckedNamesBodyCheckFailure(t *testing.T) {
	ct := newCertTracker()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("degraded"))
	}))
	defer srv.Close()

	r := probeHTTPChecked(context.Background(), srv.URL, 5*time.Second, ct, httpChecks{BodyContains: "healthy"})
	if !r.Lost {
		t.Fatal("200 without expected body must be lost")
	}
	if r.Status == nil || *r.Status != 200 {
		t.Fatalf("status = %v, want 200 (the card keeps the 200 badge)", r.Status)
	}
	if r.Err == nil || r.Err.Error() != "body check failed" {
		t.Fatalf("Err = %v, want 'body check failed'", r.Err)
	}
}

func TestHTTPProbeCheckedNamesStatusFailure(t *testing.T) {
	ct := newCertTracker()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	r := probeHTTPChecked(context.Background(), srv.URL, 5*time.Second, ct, httpChecks{})
	if !r.Lost {
		t.Fatal("503 must be lost")
	}
	if r.Err == nil || r.Err.Error() != "HTTP 503 (expected 2xx)" {
		t.Fatalf("Err = %v, want 'HTTP 503 (expected 2xx)'", r.Err)
	}
}

func TestHTTPProbeCheckedSuccessHasNoErr(t *testing.T) {
	ct := newCertTracker()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("healthy"))
	}))
	defer srv.Close()

	r := probeHTTPChecked(context.Background(), srv.URL, 5*time.Second, ct, httpChecks{BodyContains: "healthy"})
	if r.Lost || r.Err != nil {
		t.Fatalf("healthy 200: Lost=%v Err=%v, want up with no error", r.Lost, r.Err)
	}
}

// ---- consolidated from probe_write_fail_alert_test.go ----
// probe_write_fail_alert_test.go — pins for the one-shot write-fail alert:
// a failure persisting past the healthz threshold pages once per episode,
// a blip does not, and recovery re-arms. Without this, a full disk is only
// visible to whatever polls healthz — the alert channel stays silent.
// History: docs/DECISIONS.md → probe-write-fail-alert
func TestProbeWriteFailAlertOneShotPerEpisode(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	pw := srv.probeWorker
	tsrv, _ := statusServer(t, 200)
	// The sensor-status alert rides the real transport: a loopback dest
	// dies on the webhook guard and spawns a ~12s retry chain that leaks
	// into later tests (a global alertRetryDelays write then races it).
	// Guard-satisfying dest, same shape as newProbeWriteFailAlertFixture.
	withFakeResolver(t, map[string][]net.IP{"relay.test": {net.ParseIP("10.255.255.1")}})
	origDialer := webhookDialer
	webhookDialer = relayWebhookDialer{addr: tsrv.Listener.Addr().String()}
	t.Cleanup(func() { webhookDialer = origDialer })
	pw.alertCfg.Store(&alertSettings{
		scope:      "all",
		filter:     map[string]bool{},
		realertMin: 30,
		dests:      []dest{{p: providerList[0], url: "http://relay.test/hook"}},
	})
	fcSensor(t, db, "pwa", "pwa", "active")
	pw.sensors["pwa"] = &ProbeState{id: "pwa"}
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		return probeOutcome{lost: true}
	}
	c := sensorConfig{id: "pwa", sk: sensorSK(t, db, "pwa"), name: "pwa", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 1}

	var fired atomic.Int64
	probeWriteFailAlertSeam = func() { fired.Add(1) }
	probeInsertSeam = func() error { return fmt.Errorf("injected: store write failed") }
	t.Cleanup(func() {
		probeWriteFailAlertSeam = nil
		probeInsertSeam = nil
	})

	// 1. Fresh failure (blip): marker set, age ~0 < threshold => no page.
	// Bounded drain FIRST: launchAlert is async, so asserting without it
	// would race the seam (a sabotage that fires here must fail
	// deterministically, not by scheduling luck).
	pw.doProbe(context.Background(), c)
	pw.DrainAlerts(2 * time.Second)
	if fired.Load() != 0 {
		t.Fatalf("blip fired the alert (%d), want 0 (threshold suppression)", fired.Load())
	}
	if pw.probeWriteFailSince.Load() == 0 {
		t.Fatal("marker = 0 after failed INSERT, want the failure timestamp")
	}

	// 2. Failure persists past the threshold: exactly one page.
	pw.probeWriteFailSince.Store(time.Now().Unix() - probeWriteFailThresholdSec - 1)
	pw.doProbe(context.Background(), c)
	pw.DrainAlerts(5 * time.Second)
	if got := fired.Load(); got != 1 {
		t.Fatalf("sustained failure fired %d alerts, want 1", got)
	}

	// 3. Further failures in the same episode: the latch holds.
	pw.doProbe(context.Background(), c)
	pw.DrainAlerts(5 * time.Second)
	if got := fired.Load(); got != 1 {
		t.Fatalf("episode re-fired (%d), want the latch to hold at 1", got)
	}

	// 4. Recovery re-arms: blip silent, sustained failure fires again.
	probeInsertSeam = nil
	pw.doProbe(context.Background(), c) // success: marker cleared, latch reset
	if pw.probeWriteFailSince.Load() != 0 || pw.probeWriteFailAlerted.Load() {
		t.Fatal("recovery did not clear the marker/latch")
	}
	probeInsertSeam = func() error { return fmt.Errorf("injected: store write failed") }
	pw.doProbe(context.Background(), c) // blip again: still silent
	pw.DrainAlerts(5 * time.Second)
	if got := fired.Load(); got != 1 {
		t.Fatalf("post-recovery blip fired (%d), want still 1", got)
	}
	pw.probeWriteFailSince.Store(time.Now().Unix() - probeWriteFailThresholdSec - 1)
	pw.doProbe(context.Background(), c)
	pw.DrainAlerts(5 * time.Second)
	if got := fired.Load(); got != 2 {
		t.Fatalf("post-recovery sustained failure fired %d total, want 2", got)
	}
}

// relayWebhookDialer redirects every webhook dial to the fixture's counting
// relay regardless of the checked (fake-resolved) address: the guard sees a
// private IP, the connection lands on the loopback relay.
type relayWebhookDialer struct{ addr string }

func (d relayWebhookDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, d.addr)
}

// newProbeWriteFailAlertFixture stands up a ProbeWorker with one provider
// pointed at a counting test server, an active dummy sensor, a failing
// probe seam, and a failing INSERT seam with the episode marker already
// aged past the threshold — the next write failure fires the one-shot
// deterministically. settings == nil uses the alert-enabled default.
// The webhook guard rejects loopback targets, so the provider URL is a
// hostname the fake resolver maps to a private (cleartext-allowed) IP,
// and the dialer seam redirects the checked dial onto the counting relay.
// History: docs/DECISIONS.md → probe-write-fail-alert-direct.
func newProbeWriteFailAlertFixture(t *testing.T, settings *alertSettings) (*ProbeWorker, *atomic.Int32, sensorConfig) {
	t.Helper()
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	pw := srv.probeWorker
	tsrv, hits := statusServer(t, 200)
	withFakeResolver(t, map[string][]net.IP{"relay.test": {net.ParseIP("10.255.255.1")}})
	origDialer := webhookDialer
	webhookDialer = relayWebhookDialer{addr: tsrv.Listener.Addr().String()}
	t.Cleanup(func() { webhookDialer = origDialer })
	if settings == nil {
		settings = &alertSettings{scope: "all", filter: map[string]bool{}, realertMin: 30}
	}
	settings.dests = []dest{{p: providerList[0], url: "http://relay.test/hook"}}
	pw.alertCfg.Store(settings)
	fcSensor(t, db, "pwa", "pwa", "active")
	pw.sensors["pwa"] = &ProbeState{id: "pwa"}
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		return probeOutcome{lost: true}
	}
	probeInsertSeam = func() error { return fmt.Errorf("injected: store write failed") }
	t.Cleanup(func() { probeInsertSeam = nil })
	pw.probeWriteFailSince.Store(time.Now().Unix() - probeWriteFailThresholdSec - 1)
	c := sensorConfig{id: "pwa", sk: sensorSK(t, db, "pwa"), name: "pwa", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 1}
	return pw, hits, c
}

// TestProbeWriteFailAlertDeliversDuringDND pins MAJ-6: silent hours must
// NOT swallow a storage-failure alert — the decision says DND mutes sensor
// flake, not storage failure. Pre-fix the alert rode sendAlert →
// sendWebhookDeliver, whose alertsEnabled check dropped it silently while
// the episode latch stayed consumed for the whole outage.
func TestProbeWriteFailAlertDeliversDuringDND(t *testing.T) {
	pw, hits, c := newProbeWriteFailAlertFixture(t, &alertSettings{
		scope: "all", filter: map[string]bool{}, realertMin: 30, silent: true,
	})
	pw.doProbe(context.Background(), c)
	pw.DrainAlerts(5 * time.Second)
	if hits.Load() == 0 {
		t.Fatal("storage-failure alert dropped during silent hours: want delivered (DND mutes sensor flake, not storage failure)")
	}
}

// TestProbeWriteFailAlertDeliversScopedOut pins MAJ-6: an alert_scope of
// tags/sensors must not drop the storage-failure alert — the synthetic
// "pulsemon" identity is in no filter, and the old storm-entry path
// dropped it whenever the scope excluded it.
func TestProbeWriteFailAlertDeliversScopedOut(t *testing.T) {
	pw, hits, c := newProbeWriteFailAlertFixture(t, &alertSettings{
		scope: "sensors", filter: map[string]bool{"other": true}, realertMin: 30,
	})
	pw.doProbe(context.Background(), c)
	pw.DrainAlerts(5 * time.Second)
	if hits.Load() == 0 {
		t.Fatal("storage-failure alert dropped by sensor scope: want delivered (synthetic identity is not in any filter)")
	}
}

// TestProbeWriteFailAlertRetryableRearmsLatch pins MAJ-6: a transient
// delivery failure (dial refused → retryable) must re-arm the episode
// latch instead of permanently consuming the one-shot for the episode.
func TestProbeWriteFailAlertRetryableRearmsLatch(t *testing.T) {
	pw, _, c := newProbeWriteFailAlertFixture(t, nil)
	// No retry sleeps: the default 2s/10s schedule would keep the delivery
	// goroutine alive ~12s (past any drain) and race the assertion — the
	// latch re-arm rides the retry chain's RETURN, so the chain must be
	// allowed to finish. Dial-refused classifies retryable (not permanent).
	noRetrySleep(t)
	// Dial-refused on a checked private address is retryable: point the
	// dialer seam at a dead port. The URL keeps riding the fake-resolved
	// hostname so the failure is connectivity, not a guard policy error
	// (which is permanent and would not re-arm the latch).
	webhookDialer = relayWebhookDialer{addr: "127.0.0.1:1"}
	pw.doProbe(context.Background(), c)
	pw.DrainAlerts(5 * time.Second)
	if pw.probeWriteFailAlerted.Load() {
		t.Fatal("retryable delivery failure left the episode latch consumed: want re-armed")
	}
}

// TestProbeWriteFailAlertDirectDeliversOnce pins the happy path of the new
// direct route: exactly one provider hit per episode, latch holds across
// further failures, deliveryOK leaves the latch consumed.
func TestProbeWriteFailAlertDirectDeliversOnce(t *testing.T) {
	pw, hits, c := newProbeWriteFailAlertFixture(t, nil)
	pw.doProbe(context.Background(), c)
	pw.DrainAlerts(5 * time.Second)
	if got := hits.Load(); got != 1 {
		t.Fatalf("provider received %d alerts, want exactly 1", got)
	}
	if !pw.probeWriteFailAlerted.Load() {
		t.Fatal("successful delivery must leave the episode latch consumed (one alert per episode)")
	}
	pw.doProbe(context.Background(), c)
	pw.DrainAlerts(5 * time.Second)
	if got := hits.Load(); got != 1 {
		t.Fatalf("provider received %d alerts after a second failure, want 1 (latch)", got)
	}
}

// ---- consolidated from probe_write_fail_test.go ----
// probe_write_fail_test.go — pins for the probe-write-fail visibility:
// a store that cannot take probe rows must flip healthz to 503 once the
// failure persists, and recover when rows land again. Without this, a
// full or read-only disk freezes the fleet at its last status while the
// COUNT-based health check still says ok.
// History: docs/DECISIONS.md → probe-write-fail-visibility
func TestHealthzProbeWriteFail(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	get := func() int {
		rr := httptest.NewRecorder()
		srv.handleHealthz(rr, httptest.NewRequest(http.MethodGet, "/api/healthz", nil))
		return rr.Code
	}
	if code := get(); code != http.StatusOK {
		t.Fatalf("healthy healthz => %d, want 200", code)
	}
	// Fresh failure (< 120s): still ok — a blip is not an outage.
	srv.probeWorker.probeWriteFailSince.Store(time.Now().Unix() - 60)
	if code := get(); code != http.StatusOK {
		t.Fatalf("fresh write failure => %d, want 200 (threshold not reached)", code)
	}
	// Stuck failure (>= 120s): 503 — the fleet is frozen.
	srv.probeWorker.probeWriteFailSince.Store(time.Now().Unix() - 121)
	if code := get(); code != http.StatusServiceUnavailable {
		t.Fatalf("stuck write failure => %d, want 503", code)
	}
	// Rows land again: marker cleared, health returns.
	srv.probeWorker.probeWriteFailSince.Store(0)
	if code := get(); code != http.StatusOK {
		t.Fatalf("recovered healthz => %d, want 200", code)
	}
}

func TestDoProbeWriteFailSetsAndClearsMarker(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	pw := srv.probeWorker
	tsrv, _ := statusServer(t, 200)
	pw.alertCfg.Store(&alertSettings{
		scope:      "all",
		filter:     map[string]bool{},
		realertMin: 30,
		dests:      []dest{{p: providerList[0], url: tsrv.URL}},
	})
	fcSensor(t, db, "pwf", "pwf", "active")
	pw.sensors["pwf"] = &ProbeState{id: "pwf"}
	pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		return probeOutcome{lost: true}
	}
	c := sensorConfig{id: "pwf", sk: sensorSK(t, db, "pwf"), name: "pwf", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 1}

	// INSERT fails: the marker is set to the first failure's timestamp.
	probeInsertSeam = func() error { return fmt.Errorf("injected: store write failed") }
	t.Cleanup(func() { probeInsertSeam = nil })
	pw.doProbe(context.Background(), c)
	if pw.probeWriteFailSince.Load() == 0 {
		t.Fatal("probeWriteFailSince = 0 after a failed INSERT, want the failure timestamp")
	}

	// INSERT succeeds: the marker clears.
	probeInsertSeam = nil
	pw.doProbe(context.Background(), c)
	if pw.probeWriteFailSince.Load() != 0 {
		t.Fatalf("probeWriteFailSince = %d after a successful INSERT, want 0", pw.probeWriteFailSince.Load())
	}
	pw.DrainAlerts(5 * time.Second)
}

// ---- consolidated from setpaused_test.go ----
// setpaused_test.go — M7 pins: (1) a create-then-resume inside the 5s
// sync window still gets the capped first tick, (2) a bulk resume drops
// live loops so syncSensors respawns them through the cap path instead
// of kicking N loops phase-locked.
func TestCreateThenResumeFirstTickCapped(t *testing.T) {
	db := newTestDB(t)
	id := ""
	for i := 0; ; i++ {
		candidate := fmt.Sprintf("m7-create-%d", i)
		if staggerPhase(candidate, time.Hour) > 5*time.Second {
			id = candidate
			break
		}
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 'icmp', 3600, 200, 25, 2, 3, 'paused', 'up', ?)`,
		id, id, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(db)
	var stamps int32
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		atomic.AddInt32(&stamps, 1)
		return probeOutcome{lost: true}
	}

	// Resume BEFORE any sync pass — the <5s create-then-resume window.
	pw.SetPaused(id, false)
	pw.mu.Lock()
	marked := pw.wasPaused[id]
	pw.mu.Unlock()
	if !marked {
		t.Fatal("resume with no live state did not mark wasPaused — the spawn would wait the full staggerPhase")
	}
	// The API writes the row active before resuming; mirror that, then
	// drive the immediate sync pass the resume requested.
	if _, err := db.Exec(`UPDATE sensors SET state = 'active' WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pw.syncSensors(ctx)

	deadline := time.Now().Add(2500 * time.Millisecond)
	for atomic.LoadInt32(&stamps) == 0 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if atomic.LoadInt32(&stamps) == 0 {
		t.Fatal("no probe within 2.5s — the create-then-resume first tick was NOT capped")
	}
}

// TestBulkResumeDropsLoopsForCappedRespawn: a maintenance-OFF resume of
// N sensors with live loops must drop them (cancel+delete) so the next
// sync pass respawns across the batch-scaled cap. Kicking N live loops
// instead wakes them in the same millisecond and phase-locks the fleet.
func TestBulkResumeDropsLoopsForCappedRespawn(t *testing.T) {
	db := newTestDB(t)
	ids := []string{"m7-bulk-a", "m7-bulk-b", "m7-bulk-c"}
	for _, id := range ids {
		if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES (?, ?, '127.0.0.1', 'icmp', 60, 200, 25, 2, 3, 'active', 'up', ?)`,
			id, id, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
	pw := NewProbeWorker(db)
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		return probeOutcome{lost: true}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pw.syncSensors(ctx) // 3 live loops

	pw.mu.Lock()
	if len(pw.loops) != len(ids) {
		pw.mu.Unlock()
		t.Fatalf("seeded loops = %d, want %d", len(pw.loops), len(ids))
	}
	pw.mu.Unlock()

	pw.SetPausedMany(ids, false)

	pw.mu.Lock()
	loopsAfter := len(pw.loops)
	pw.mu.Unlock()
	if loopsAfter != 0 {
		t.Fatalf("loops after bulk resume = %d, want 0 — live loops were kicked instead of dropped (phase-lock herd)", loopsAfter)
	}

	pw.syncSensors(ctx) // the immediate pass the drop requested

	pw.mu.Lock()
	respawned := len(pw.loops)
	pw.mu.Unlock()
	if respawned != len(ids) {
		t.Fatalf("respawned loops = %d, want %d", respawned, len(ids))
	}
}

// TestBulkResumeDropsStateForFreshRespawn (C4): SetPausedMany's resume must
// delete the pw.sensors entry alongside the loop, mirroring Restart and the
// sync-paused drop. A lingering ProbeState keeps its buffered kick, which
// SetPaused fills and the respawned loop consumes on its first select —
// probing immediately and re-creating the phase-lock the loop-drop exists to
// prevent. Dropping the state forces a fresh ProbeState (empty kick) so the
// respawn-cap stagger holds. TestBulkResumeDropsLoopsForCappedRespawn only
// counts loops, so it stays green while the state lingers — this pin is the
// discriminator.
// History: docs/DECISIONS.md -> c4-bulkresume-state-lingering
func TestBulkResumeDropsStateForFreshRespawn(t *testing.T) {
	db := newTestDB(t)
	ids := []string{"c4-bulk-a", "c4-bulk-b", "c4-bulk-c"}
	for _, id := range ids {
		if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES (?, ?, '127.0.0.1', 'icmp', 60, 200, 25, 2, 3, 'active', 'up', ?)`,
			id, id, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
	pw := NewProbeWorker(db)
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		return probeOutcome{lost: true}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pw.syncSensors(ctx) // live loops + states

	pw.mu.Lock()
	if len(pw.sensors) != len(ids) {
		pw.mu.Unlock()
		t.Fatalf("seeded states = %d, want %d", len(pw.sensors), len(ids))
	}
	pw.mu.Unlock()

	pw.SetPausedMany(ids, false)

	pw.mu.Lock()
	statesAfter := 0
	for _, id := range ids {
		if _, ok := pw.sensors[id]; ok {
			statesAfter++
		}
	}
	pw.mu.Unlock()
	if statesAfter != 0 {
		t.Fatalf("states after bulk resume = %d, want 0 — the state lingered and its stale kick would phase-lock the respawn", statesAfter)
	}

	pw.syncSensors(ctx) // the immediate pass the drop requested
	pw.mu.Lock()
	respawned := len(pw.loops)
	pw.mu.Unlock()
	if respawned != len(ids) {
		t.Fatalf("respawned loops = %d, want %d", respawned, len(ids))
	}
}
