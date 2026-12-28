// canary_test.go — pins for the v1.5.2 gateway canary + auto path-down.
// Spec: docs/spec-gateway-canary.md. The tests stub the two seams
// (pw.canaryPing, pw.canaryGw) and shrink the timing overrides, so the
// state machine runs without a real gateway or ICMP socket.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"pulsemon/internal/store"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type canaryFixture struct {
	db    *store.Store
	pw    *ProbeWorker
	gwUp  atomic.Bool
	pings atomic.Int32
}

func newCanaryFixture(t *testing.T, up bool) *canaryFixture {
	t.Helper()
	db := fcDB(t)
	pw := NewProbeWorker(db)
	// path-down engages a keepalive goroutine on pw.stopCtx; cancel it at
	// test end (LIFO: registered AFTER fcDB's cleanup, so it runs BEFORE
	// the DB closes) — a leaked 20ms-tick goroutine pollutes the
	// process-wide allocation pins for the whole suite.
	t.Cleanup(pw.stopCancel)
	f := &canaryFixture{db: db, pw: pw}
	f.gwUp.Store(up)
	pw.canaryGw = func() (net.IP, error) { return net.ParseIP("192.168.1.1"), nil }
	pw.canaryPing = func(ctx context.Context, ip net.IP) bool {
		f.pings.Add(1)
		return f.gwUp.Load()
	}
	pw.canaryRetryGapOverride = time.Millisecond
	pw.canaryKeepEveryOverride = 20 * time.Millisecond
	pw.canaryRoundDeadlineOverride = 50 * time.Millisecond
	// Default probe stub: every sensor answers instantly (lost=false), so
	// the fresh-evidence digest round is immediate in tests. Tests that
	// need per-sensor verdicts override pw.probe.
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		return probeOutcome{}
	}
	return f
}

func (f *canaryFixture) setting(t *testing.T) string {
	t.Helper()
	return f.db.GetSetting(canarySilentSetting)
}

// primeReached marks the gateway reached with one successful gateway
// answer, then drops the gateway again, so the NEXT classify is a
// post-evidence failure and may enter path-down. The ping counter is
// reset so entry
// assertions count only the entry check's pings.
func (f *canaryFixture) primeReached(t *testing.T) {
	t.Helper()
	f.gwUp.Store(true)
	if !f.pw.canaryClassify(context.Background()) {
		t.Fatal("prime: gateway answer must classify reachable")
	}
	f.gwUp.Store(false)
	f.pings.Store(0)
}

func TestCanaryReachableGatewayNoPathDown(t *testing.T) {
	f := newCanaryFixture(t, true)
	ctx := context.Background()
	if !f.pw.canaryClassify(ctx) {
		t.Fatal("reachable gateway: classify must report reachable")
	}
	if f.pw.canaryDown() {
		t.Fatal("reachable gateway: path-down must not engage")
	}
	if got := f.setting(t); got == "1" {
		t.Fatal("reachable gateway: canary_silent must not be set")
	}
	if !f.pw.alertsEnabled() {
		t.Fatal("reachable gateway: alerts must stay enabled")
	}
}

func TestCanaryUnreachableEngagesPathDown(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.primeReached(t)
	fcSensor(t, f.db, "c1", "sensor-one", "active")
	fcSensor(t, f.db, "c2", "sensor-two", "active")
	fcSensor(t, f.db, "c3", "sensor-three", "paused") // paused: out of the baseline
	f.db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'c2'`)
	ctx := context.Background()

	if f.pw.canaryClassify(ctx) {
		t.Fatal("unreachable gateway: classify must report unreachable")
	}
	if !f.pw.canaryDown() {
		t.Fatal("unreachable gateway: path-down must engage")
	}
	if got := f.setting(t); got != "1" {
		t.Fatalf("canary_silent = %q, want 1", got)
	}
	if f.pw.alertsEnabled() {
		t.Fatal("path-down: alertsEnabled must be false (delivery muted)")
	}
	// The entry baseline is the ACTIVE sensors at entry: c1+c2, not paused c3.
	f.pw.canary.mu.Lock()
	entry := f.pw.canary.entry
	f.pw.canary.mu.Unlock()
	if len(entry) != 2 {
		t.Fatalf("entry snapshot = %d sensors, want 2 (paused excluded)", len(entry))
	}
}

func TestCanaryEntryRetriesThreePings(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.primeReached(t)
	f.pw.canaryClassify(context.Background())
	if got := f.pings.Load(); got != canaryRetries {
		t.Fatalf("entry pings = %d, want %d (one lost ping must not reclassify)", got, canaryRetries)
	}
}

func TestCanarySingleFlight(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.primeReached(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	results := make([]bool, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = f.pw.canaryClassify(ctx)
		}(i)
	}
	wg.Wait()
	if got := f.pings.Load(); got != canaryRetries {
		t.Fatalf("concurrent errors: pings = %d, want %d (one shared check)", got, canaryRetries)
	}
	for i, r := range results {
		if r {
			t.Fatalf("goroutine %d: unreachable verdict expected", i)
		}
	}
}

// TestCanarySingleFlightBroadcast: >=3 concurrent error transitions must
// ALL wake with the shared verdict. The pre-fix shape (buffered-1
// resultCh, one send, no close) satisfied the first waiter and left
// callers #3..N blocked on the channel until ctx death — TestCanarySingleFlight
// only spawns 2 goroutines, which cannot see it. Discriminator: elapsed
// time. The unreachable fixture's probe spans canaryRetries pings (ms with
// the 1ms test gap), so on the fixed shape every caller returns in ms; a
// pre-fix straggler parks until the 2s ctx deadline. The verdict is false
// for both shapes (unreachable), so elapsed is the only observable.
func TestCanarySingleFlightBroadcast(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.primeReached(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	const n = 4
	var wg sync.WaitGroup
	results := make([]bool, n)
	elapsed := make([]time.Duration, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			start := time.Now()
			results[i] = f.pw.canaryClassify(ctx)
			elapsed[i] = time.Since(start)
		}(i)
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if elapsed[i] >= time.Second {
			t.Fatalf("caller %d took %v — blocked on the single-flight verdict until the ctx deadline; the buffered-1 shape wakes only ONE waiter", i, elapsed[i])
		}
		if results[i] {
			t.Fatalf("caller %d: unreachable verdict expected, got reachable", i)
		}
	}
}

func TestCanaryCheckOnTransitionGuard(t *testing.T) {
	f := newCanaryFixture(t, true)
	pw := f.pw
	if !pw.canaryCheckOnTransition("error") {
		t.Fatal("error transition, canary idle, maintenance off: check must run")
	}
	if pw.canaryCheckOnTransition("up") || pw.canaryCheckOnTransition("warning") {
		t.Fatal("non-error transitions must not trigger the check")
	}
	// Manual maintenance keeps the canary dormant (manual always wins).
	if err := f.db.SetSetting("maintenance_mode", "1"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	if pw.canaryCheckOnTransition("error") {
		t.Fatal("manual maintenance ON: canary must stay dormant")
	}
	if err := f.db.SetSetting("maintenance_mode", "0"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	// Already down: the keepalive owns the cadence, checks are skipped.
	f.primeReached(t)
	pw.canaryClassify(context.Background()) // engages path-down
	if !pw.canaryDown() {
		t.Fatal("setup: path-down must be engaged")
	}
	if pw.canaryCheckOnTransition("error") {
		t.Fatal("already-down: error transitions must not re-trigger the check")
	}
}

func TestCanaryExitSendsOneDigestCard(t *testing.T) {
	withPlainTransport(t, func() {
		f := newCanaryFixture(t, false)
		fcSensor(t, f.db, "d1", "alpha", "active")
		fcSensor(t, f.db, "d2", "beta", "active")
		fcSensor(t, f.db, "d3", "gamma", "active")
		// Distinct targets so the probe stub can discriminate sensors
		// (the seam sees target, not id).
		f.db.Exec(`UPDATE sensors SET target = '10.0.0.1' WHERE id = 'd1'`)
		f.db.Exec(`UPDATE sensors SET target = '10.0.0.2' WHERE id = 'd2'`)
		f.db.Exec(`UPDATE sensors SET target = '10.0.0.3' WHERE id = 'd3'`)
		// Stale blind-window poisoning: ALL THREE read error in the status
		// column. The fresh round must override it — alpha+beta actually
		// answer, gamma does not (v1.5.3 fix: the card counts fresh probe
		// results, not the poisoned column).
		f.db.Exec(`UPDATE sensors SET status = 'error'`)
		var hits atomic.Int32
		var body atomic.Value
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			var p map[string]any
			json.NewDecoder(r.Body).Decode(&p)
			body.Store(p["content"])
			w.WriteHeader(200)
		}))
		defer srv.Close()
		fcProviders(t, f.db, map[string]string{"discord": srv.URL})
		f.pw.reloadAlertSettings()
		// Fresh evidence: alpha + beta answered; gamma lost.
		f.pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
			return probeOutcome{lost: target == "10.0.0.3"}
		}

		ctx := context.Background()
		f.primeReached(t)
		f.pw.canaryClassify(ctx) // gateway down -> path-down ON, baseline d1..d3
		if !f.pw.canaryDown() {
			t.Fatal("setup: path-down must be engaged")
		}
		f.gwUp.Store(true)

		f.pw.canaryExit(ctx)
		f.pw.DrainAlerts(3 * time.Second)

		if f.pw.canaryDown() {
			t.Fatal("exit: path-down must be off")
		}
		if got := f.setting(t); got != "0" {
			t.Fatalf("canary_silent = %q, want 0", got)
		}
		if got := hits.Load(); got != 1 {
			t.Fatalf("provider hits = %d, want exactly 1 digest card", got)
		}
		content, _ := body.Load().(string)
		for _, want := range []string{"path restored", "2 sensors back to normal", "Still down (1)", "gamma"} {
			if !strings.Contains(content, want) {
				t.Fatalf("digest card missing %q:\n%s", want, content)
			}
		}
	})
}

func TestCanaryDigestFallsBackToStatusWithoutFreshResult(t *testing.T) {
	withPlainTransport(t, func() {
		f := newCanaryFixture(t, false)
		fcSensor(t, f.db, "s1", "fast-one", "active")
		fcSensor(t, f.db, "s2", "slow-one", "active")
		f.db.Exec(`UPDATE sensors SET target = '10.0.0.1' WHERE id = 's1'`)
		f.db.Exec(`UPDATE sensors SET target = '10.0.0.2' WHERE id = 's2'`)
		// Both stale-error in the column; the fresh round decides s1, and
		// s2's probe outlives the round deadline -> no fresh result -> the
		// derived status is the fallback (never a silent drop).
		f.db.Exec(`UPDATE sensors SET status = 'error'`)
		var body atomic.Value
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var p map[string]any
			json.NewDecoder(r.Body).Decode(&p)
			body.Store(p["content"])
			w.WriteHeader(200)
		}))
		defer srv.Close()
		fcProviders(t, f.db, map[string]string{"discord": srv.URL})
		f.pw.reloadAlertSettings()
		// s1 answers instantly; s2's probe ignores the 50ms round deadline
		// and returns late -> cancelled -> not recorded.
		f.pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
			if target == "10.0.0.2" {
				time.Sleep(150 * time.Millisecond)
			}
			return probeOutcome{}
		}

		ctx := context.Background()
		f.primeReached(t)
		f.pw.canaryClassify(ctx) // path-down ON, baseline s1+s2
		f.gwUp.Store(true)
		f.pw.canaryExit(ctx)
		f.pw.DrainAlerts(3 * time.Second)

		content, _ := body.Load().(string)
		// s1: fresh ok -> recovered (overrides the stale error).
		// s2: no fresh result -> fallback status error -> still down.
		for _, want := range []string{"1 sensors back to normal", "Still down (1)", "slow-one"} {
			if !strings.Contains(content, want) {
				t.Fatalf("digest card missing %q:\n%s", want, content)
			}
		}
	})
}

func TestCanaryKeepaliveExitsOnFirstSuccess(t *testing.T) {
	f := newCanaryFixture(t, false)
	fcSensor(t, f.db, "k1", "keepalive-one", "active")
	f.primeReached(t)
	ctx := context.Background()
	f.pw.canaryClassify(ctx) // engage; keepalive goroutine starts
	if !f.pw.canaryDown() {
		t.Fatal("setup: path-down must be engaged")
	}
	f.gwUp.Store(true)
	deadline := time.Now().Add(3 * time.Second)
	for f.pw.canaryDown() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if f.pw.canaryDown() {
		t.Fatal("keepalive: first successful ping must exit path-down")
	}
	// canaryExit clears the flag AFTER the digest grace — wait for the
	// exit to finish before asserting (and before the test DB closes
	// under the keepalive goroutine).
	deadline = time.Now().Add(3 * time.Second)
	for f.setting(t) != "0" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	f.pw.DrainAlerts(3 * time.Second)
	if got := f.setting(t); got != "0" {
		t.Fatalf("canary_silent = %q after keepalive exit, want 0", got)
	}
}

func TestCanaryBootReconcile(t *testing.T) {
	// Stale flag + gateway reachable: clear the mute.
	f := newCanaryFixture(t, true)
	if err := f.db.SetSetting(canarySilentSetting, "1"); err != nil {
		t.Fatal(err)
	}
	// The binding key must match the derivable target for reconcile to
	// reach the ping verdict at all (boot binds the mute to the
	// answered gateway's IP).
	if err := f.db.SetSetting(canaryReachedIPSetting, "192.168.1.1"); err != nil {
		t.Fatal(err)
	}
	f.pw.reloadAlertSettings()
	if f.pw.alertsEnabled() {
		t.Fatal("setup: stale flag must mute before reconcile")
	}
	f.pw.canaryBootReconcile(context.Background())
	if got := f.setting(t); got != "0" {
		t.Fatalf("boot reconcile: canary_silent = %q, want 0", got)
	}
	if f.pw.canaryDown() {
		t.Fatal("boot reconcile: reachable gateway must not engage path-down")
	}
	if !f.pw.alertsEnabled() {
		t.Fatal("boot reconcile: alerts must be enabled after clearing")
	}

	// Stale flag + gateway unreachable: re-engage path-down.
	f2 := newCanaryFixture(t, false)
	fcSensor(t, f2.db, "b1", "boot-one", "active")
	if err := f2.db.SetSetting(canarySilentSetting, "1"); err != nil {
		t.Fatal(err)
	}
	// Binding key matches the derivable target: reconcile proceeds to
	// the ping verdict and re-engages.
	if err := f2.db.SetSetting(canaryReachedIPSetting, "192.168.1.1"); err != nil {
		t.Fatal(err)
	}
	f2.pw.reloadAlertSettings()
	f2.pw.canaryBootReconcile(context.Background())
	if !f2.pw.canaryDown() {
		t.Fatal("boot reconcile: unreachable gateway must re-engage path-down")
	}
	f2.gwUp.Store(true) // let the re-engaged keepalive exit instead of leaking
}

func TestCanaryManualUnmuteKeepsCanaryEngaged(t *testing.T) {
	f := newCanaryFixture(t, false)
	fcSensor(t, f.db, "m1", "manual-one", "active")
	f.primeReached(t)
	ctx := context.Background()
	f.pw.canaryClassify(ctx) // path-down ON
	// Operator clears the mute manually while the gateway is still down:
	// delivery resumes, the canary stays engaged (overlay truthful), and
	// re-entry needs a NEW error-triggered check — which the already-down
	// guard skips (the keepalive owns the cadence).
	if err := f.db.SetSetting(canarySilentSetting, "0"); err != nil {
		t.Fatal(err)
	}
	f.pw.reloadAlertSettings()
	if !f.pw.alertsEnabled() {
		t.Fatal("manual unmute: alertsEnabled must follow the snapshot")
	}
	if !f.pw.canaryDown() {
		t.Fatal("manual unmute: canary stays engaged while the gateway is down")
	}
	if f.pw.canaryCheckOnTransition("error") {
		t.Fatal("already-down: error transitions must not re-trigger the check")
	}
}

func TestCanaryOverlayInSensorsAPI(t *testing.T) {
	db := fcDB(t)
	if err := db.SetSetting("auth_bootstrapped", "1"); err != nil {
		t.Fatal(err)
	}
	fcSensor(t, db, "o1", "overlay-active", "active")
	fcSensor(t, db, "o2", "overlay-paused", "paused")
	pw := NewProbeWorker(db)
	t.Cleanup(pw.stopCancel) // no leaked keepalive goroutine into the suite's allocation pins
	pw.canaryGw = func() (net.IP, error) { return net.ParseIP("192.168.1.1"), nil }
	pw.canaryPing = func(ctx context.Context, ip net.IP) bool { return false }
	pw.canaryRetryGapOverride = time.Millisecond
	pw.canaryKeepEveryOverride = 20 * time.Millisecond
	pw.canary.mu.Lock()
	pw.canary.reached = map[string]bool{"192.168.1.1": true} // gateway answered earlier this process
	pw.canary.lastIP = "192.168.1.1"
	pw.canary.mu.Unlock()
	srv := NewServer(db, pw)
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	pw.canaryClassify(context.Background()) // unreachable -> path-down ON
	if !pw.canaryDown() {
		t.Fatal("setup: path-down must be engaged")
	}

	resp, err := http.Get(httpSrv.URL + "/api/sensors")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var views []struct {
		ID     string `json:"id"`
		State  string `json:"state"`
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&views); err != nil {
		t.Fatal(err)
	}
	for _, v := range views {
		switch v.ID {
		case "o1":
			if v.Status != "warning" {
				t.Fatalf("active sensor during path-down: status = %q, want warning", v.Status)
			}
		case "o2":
			if v.Status != "up" {
				t.Fatalf("paused sensor during path-down: status = %q, want untouched up", v.Status)
			}
		}
	}

	// healthz carries the banner flag.
	hzResp, err := http.Get(httpSrv.URL + "/api/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer hzResp.Body.Close()
	var hz map[string]any
	json.NewDecoder(hzResp.Body).Decode(&hz)
	if hz["canary_path_down"] != true {
		t.Fatalf("healthz canary_path_down = %v, want true", hz["canary_path_down"])
	}
}

func TestCanaryTargetSettingPut(t *testing.T) {
	db := fcDB(t)
	if err := db.SetSetting("auth_bootstrapped", "1"); err != nil {
		t.Fatal(err)
	}
	// The valid PUT below warms the new target off the request path
	// (canary-warm-on-target-change): stub the ping seam so the warm
	// cannot reach the real engine — where ICMP cannot open (CI
	// runners) the one-shot failure latches EngineDead() process-wide
	// and every later unreachable-gateway pin reads reachable.
	pw := NewProbeWorker(db)
	t.Cleanup(pw.stopCancel)
	pw.canaryPing = func(ctx context.Context, ip net.IP) bool { return true }
	srv := NewServer(db, pw)
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	// Invalid target: 400, store untouched.
	req, _ := http.NewRequest(http.MethodPut, httpSrv.URL+"/api/settings",
		strings.NewReader(`{"canary_target":"not-an-ip"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid canary_target: status = %d, want 400", resp.StatusCode)
	}
	if got := db.GetSetting("canary_target"); got != "" {
		t.Fatalf("rejected PUT still wrote canary_target = %q", got)
	}

	// Valid IPv4: stored.
	req, _ = http.NewRequest(http.MethodPut, httpSrv.URL+"/api/settings",
		strings.NewReader(`{"canary_target":"10.0.0.1"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid canary_target: status = %d, want 200", resp.StatusCode)
	}
	if got := db.GetSetting("canary_target"); got != "10.0.0.1" {
		t.Fatalf("canary_target = %q, want 10.0.0.1", got)
	}
	pw.DrainAlerts(2 * time.Second) // join the warm before the DB closes
}

// TestCanaryTargetChangeWarmsNewTarget pins the canary-warm-on-target-change
// fix: a PUT that changes canary_target must ping the NEW target right away
// (off the request path via the alert goroutine), so the first path-drop
// after the change has reached-evidence instead of one alert per sensor.
// Without the warm, nothing pings the new target until a sensor fails or the
// process restarts. The control asserts the ping hit the NEW target (read
// from the committed row), not the old one or the derived default route.
// History: docs/DECISIONS.md → canary-warm-on-target-change
func TestCanaryTargetChangeWarmsNewTarget(t *testing.T) {
	db := fcDB(t)
	if err := db.SetSetting("auth_bootstrapped", "1"); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(db)
	t.Cleanup(pw.stopCancel)
	var mu sync.Mutex
	var pinged []string
	pw.canaryGw = func() (net.IP, error) { return net.ParseIP("192.168.1.1"), nil }
	pw.canaryPing = func(ctx context.Context, ip net.IP) bool {
		mu.Lock()
		pinged = append(pinged, ip.String())
		mu.Unlock()
		return true
	}
	srv := NewServer(db, pw)
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	req, _ := http.NewRequest(http.MethodPut, httpSrv.URL+"/api/settings",
		strings.NewReader(`{"canary_target":"10.0.0.1"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	// The warm runs on the alert goroutine (launchAlert); join it.
	pw.DrainAlerts(3 * time.Second)

	mu.Lock()
	defer mu.Unlock()
	if len(pinged) == 0 {
		t.Fatal("canary_target change did not warm the new target: path-down would lack reached-evidence until the next sensor failure or restart")
	}
	for _, ip := range pinged {
		if ip != "10.0.0.1" {
			t.Fatalf("warm pinged %s, want the new canary_target 10.0.0.1", ip)
		}
	}
}

// TestCanaryTargetOffAccepted: "off" (any case, padded) is a valid
// canary_target and stores normalized as "off".
func TestCanaryTargetOffAccepted(t *testing.T) {
	db := fcDB(t)
	if err := db.SetSetting("auth_bootstrapped", "1"); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	for _, raw := range []string{"off", " OFF ", "Off"} {
		req, _ := http.NewRequest(http.MethodPut, httpSrv.URL+"/api/settings",
			strings.NewReader(`{"canary_target":`+strconv.Quote(raw)+`}`))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("canary_target=%q: status = %d, want 200", raw, resp.StatusCode)
		}
		if got := db.GetSetting("canary_target"); got != "off" {
			t.Fatalf("canary_target=%q: stored = %q, want off", raw, got)
		}
	}
}

func TestCanaryDigestRender(t *testing.T) {
	since := time.Now().Add(-45 * time.Minute)
	names := make([]canarySensorRef, 10)
	for i := range names {
		names[i] = canarySensorRef{id: string(rune('a' + i)), name: "sensor-" + string(rune('a'+i))}
	}
	dg := canaryDigest{since: since, entryN: 23, recovered: 13, stillDown: names}

	md := canaryDigestMarkdown(dg, false)
	for _, want := range []string{"path restored", "blind 45m", "13 sensors back to normal", "Still down (10)", "sensor-h", "+2 more"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown digest missing %q:\n%s", want, md)
		}
	}
	dd := canaryDigestMarkdown(dg, true)
	if !strings.Contains(dd, "**pulsemon: path restored**") {
		t.Fatalf("discord digest must use ** bold:\n%s", dd)
	}
	html := canaryDigestHTML(dg)
	if !strings.Contains(html, "<b>pulsemon: path restored</b>") || !strings.Contains(html, "+2 more") {
		t.Fatalf("telegram digest malformed:\n%s", html)
	}
	plain := canaryDigestPlain(dg)
	if !strings.Contains(plain, "Still down (10)") {
		t.Fatalf("smtp digest malformed:\n%s", plain)
	}

	// Booted into the outage: no known start.
	dg0 := canaryDigest{entryN: 1, recovered: 1}
	if b := canaryDigestBlurb(dg0); b != "blind since last boot" {
		t.Fatalf("zero-since blurb = %q", b)
	}
}

// TestCanaryEntryTransitionUnderSingleFlightLock: the entry transition
// (down/since/epoch) must be committed UNDER the single-flight lock, at
// the exact point the old code left a gap. A transition arriving there
// must find path-down already committed — re-probing and re-entering
// meant a second keepalive overwriting since/entry.
func TestCanaryEntryTransitionUnderSingleFlightLock(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.primeReached(t)
	var downAtHook bool
	var reprobe bool
	canaryEntryGapHook = func() {
		downAtHook = f.pw.canaryDown()
		reprobe = f.pw.canaryCheckOnTransition("error")
	}
	t.Cleanup(func() { canaryEntryGapHook = nil })
	if f.pw.canaryClassify(context.Background()) {
		t.Fatal("setup: unreachable gateway must report unreachable")
	}
	if !downAtHook {
		t.Fatal("entry gap: path-down must be committed before the single-flight lock is released")
	}
	if reprobe {
		t.Fatal("entry gap: an error transition must not re-trigger the check — path-down was not committed under the lock")
	}
	if got := f.pings.Load(); got != canaryRetries {
		t.Fatalf("pings = %d, want %d — the entry gap re-probed", got, canaryRetries)
	}
}

// TestCanaryStaleExitCannotClobberReentry: a gateway flap during the exit
// digest window must not let the older exit's unmute overwrite the mute a
// newer entry just set — the epoch the exit left under tells it the mute
// is no longer its own.
func TestCanaryStaleExitCannotClobberReentry(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.primeReached(t)
	fcSensor(t, f.db, "x1", "stale-one", "active")
	f.db.Exec(`UPDATE sensors SET status = 'error'`)
	// Slow digest: the exit's async flow is still mid-round when the
	// gateway flaps back down.
	f.pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		time.Sleep(150 * time.Millisecond)
		return probeOutcome{}
	}
	ctx := context.Background()
	if f.pw.canaryClassify(ctx) {
		t.Fatal("setup: unreachable gateway must report unreachable")
	}
	f.gwUp.Store(true)
	f.pw.canaryExit(ctx) // exit committed; digest runs ~150ms
	// Gateway flaps down again while the stale exit is mid-digest.
	f.gwUp.Store(false)
	if f.pw.canaryClassify(ctx) {
		t.Fatal("re-entry: unreachable gateway must report unreachable")
	}
	// Wait past the stale exit's unmute point, then assert the mute the
	// re-entry owns is still in place.
	deadline := time.Now().Add(700 * time.Millisecond)
	for time.Now().Before(deadline) {
		if f.setting(t) == "0" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.pw.DrainAlerts(3 * time.Second)
	if got := f.setting(t); got != "1" {
		t.Fatalf("canary_silent = %q after re-entry: the stale exit clobbered the re-entry's mute", got)
	}
	if !f.pw.canaryDown() {
		t.Fatal("re-entry must keep path-down engaged")
	}
}

// TestCanaryExitSkipsUnmuteOnShutdown: a shutdown-cancelled stopCtx must
// leave canary_silent at "1" so canaryBootReconcile re-resolves it next
// boot — clearing it mid-shutdown erases the flag the next boot needs.
func TestCanaryExitSkipsUnmuteOnShutdown(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.primeReached(t)
	fcSensor(t, f.db, "y1", "shutdown-one", "active")
	ctx := context.Background()
	if f.pw.canaryClassify(ctx) {
		t.Fatal("setup: unreachable gateway must report unreachable")
	}
	f.gwUp.Store(true)
	f.pw.stopCancel() // StopAlerts' cancel: shutdown in flight
	f.pw.canaryExit(ctx)
	f.pw.DrainAlerts(2 * time.Second)
	time.Sleep(100 * time.Millisecond) // let any (wrong) unmute land
	if got := f.setting(t); got != "1" {
		t.Fatalf("canary_silent = %q after a shutdown exit: the flag must stay set for boot reconcile", got)
	}
	if f.pw.canaryDown() {
		t.Fatal("exit must still clear the in-memory down state")
	}
}

// TestCanaryKeepaliveRidesRunCtx: the keepalive must ride Run's ctx and
// stay tracked in pw.wg — an untracked stopCtx-riding keepalive keeps
// ticking through the shutdown drain window (alertWG.Add racing
// alertWG.Wait) and outlives Run into db.Close.
func TestCanaryKeepaliveRidesRunCtx(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.primeReached(t)
	runCtx, runCancel := context.WithCancel(context.Background())
	t.Cleanup(runCancel)
	f.pw.runCtx = runCtx
	ctx := context.Background()
	if f.pw.canaryClassify(ctx) {
		t.Fatal("setup: unreachable gateway must report unreachable")
	}
	if !f.pw.canaryDown() {
		t.Fatal("setup: path-down must be engaged")
	}
	time.Sleep(60 * time.Millisecond) // keepalive ticks a few times (gw down)
	before := f.pings.Load()
	runCancel() // Run's ctx dies: the tracked keepalive must exit with it
	time.Sleep(80 * time.Millisecond)
	after := f.pings.Load()
	if after > before+1 {
		t.Fatalf("keepalive kept pinging after Run's ctx cancel (%d -> %d): it is not riding Run's ctx", before, after)
	}
	// Tracked in wg: Run's Wait must return once the keepalive exits.
	waited := make(chan struct{})
	go func() { f.pw.wg.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-time.After(2 * time.Second):
		t.Fatal("pw.wg.Wait never returned: the keepalive is not tracked in wg")
	}
	f.pw.stopCancel()
	f.pw.DrainAlerts(2 * time.Second)
}

// TestCanarySnapshotOutsideCanaryLock: the baseline DB read must run
// OUTSIDE cw.mu — canaryDown's readers (the sensor overlay, healthz)
// must not stall behind it.
func TestCanarySnapshotOutsideCanaryLock(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.primeReached(t)
	inSnapshot := make(chan struct{})
	release := make(chan struct{})
	canarySnapshotSeam = func() {
		close(inSnapshot)
		<-release
	}
	t.Cleanup(func() { canarySnapshotSeam = nil })
	classifyDone := make(chan bool, 1)
	go func() { classifyDone <- f.pw.canaryClassify(context.Background()) }()
	<-inSnapshot // entry committed; the snapshot is blocked inside the seam
	probed := make(chan bool, 1)
	go func() { probed <- f.pw.canaryDown() }()
	select {
	case <-probed:
	case <-time.After(2 * time.Second):
		close(release)
		<-classifyDone
		t.Fatal("canaryDown blocked behind the snapshot: the baseline DB read runs under cw.mu")
	}
	close(release)
	<-classifyDone
	if !f.pw.canaryDown() {
		t.Fatal("setup: path-down must be engaged")
	}
}

// TestDoProbeCanaryBlindInit: doProbe's canaryBlind must initialize from
// the live path-down state — an error transition arriving while path-down
// is already engaged skips the check, and a false init would fire
// individual cards into the mute window.
func TestDoProbeCanaryBlindInit(t *testing.T) {
	src := readSource(t, "probe.go")
	if !strings.Contains(src, "canaryBlind := pw.canaryDown()") {
		t.Fatal("doProbe must initialize canaryBlind from pw.canaryDown(): transitions during an engaged path-down must stay blind")
	}
	if strings.Contains(src, "canaryBlind := false") {
		t.Fatal("doProbe still initializes canaryBlind = false: transitions during path-down leak individual alerts")
	}
}

// TestCanaryRetryKeepsConfiguredTarget: a failed ping re-derives the
// target via canaryTarget — the configured canary_target must survive the
// retry; the old deriveGateway re-derivation dropped it and pinged the
// derived gateway instead.
func TestCanaryRetryKeepsConfiguredTarget(t *testing.T) {
	f := newCanaryFixture(t, false)
	if err := f.db.SetSetting(canaryTargetSetting, "10.9.8.7"); err != nil {
		t.Fatal(err)
	}
	var targets []string
	f.pw.canaryPing = func(ctx context.Context, ip net.IP) bool {
		targets = append(targets, ip.String())
		return false
	}
	if f.pw.canaryClassify(context.Background()) {
		t.Fatal("setup: unreachable gateway must report unreachable")
	}
	if len(targets) != canaryRetries {
		t.Fatalf("pings = %d, want %d", len(targets), canaryRetries)
	}
	for _, got := range targets {
		if got != "10.9.8.7" {
			t.Fatalf("retry pinged %s — the configured canary_target was dropped", got)
		}
	}
}

// TestCanaryBootReconcileNilTargetClearsMute: boot reconcile must not
// ping a nil target (no canary_target, derivation failed). With no
// derivable gateway there is no evidence of path-down, so the stale
// mute is cleared instead of re-engaging path-down forever.
func TestCanaryBootReconcileNilTargetClearsMute(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.pw.canaryGw = func() (net.IP, error) { return nil, nil }
	if err := f.db.SetSetting(canarySilentSetting, "1"); err != nil {
		t.Fatal(err)
	}
	// A stale mute must not survive a boot with no derivable gateway.
	if err := f.db.SetSetting(canaryTargetSetting, ""); err != nil {
		t.Fatal(err)
	}
	pinged := 0
	f.pw.canaryPing = func(ctx context.Context, ip net.IP) bool {
		pinged++
		return true // gateway "up" — but we cannot name it, so no evidence
	}
	f.pw.canaryBootReconcile(context.Background())
	if pinged != 0 {
		t.Fatal("boot reconcile pinged an unnameable target (nil IP)")
	}
	if got := f.setting(t); got != "0" {
		t.Fatalf("canary_silent = %q: a nil-target boot must clear the stale mute", got)
	}
	if f.pw.canaryDown() {
		t.Fatal("nil-target boot must not re-engage path-down")
	}
}

// TestCanaryNeverReachedDoesNotEnterPathDown: a gateway that never
// answers ICMP (firewalled router) must not engage path-down on the
// first sensor error. Only after the gateway has answered once in this
// process does a later failure prove path-down.
func TestCanaryNeverReachedDoesNotEnterPathDown(t *testing.T) {
	f := newCanaryFixture(t, false)
	if f.pw.canaryClassify(context.Background()) {
		t.Fatal("setup: unreachable gateway must report unreachable")
	}
	if f.pw.canaryDown() {
		t.Fatal("never-reached gateway: first failure must not engage path-down")
	}
	if got := f.setting(t); got == "1" {
		t.Fatal("never-reached gateway: canary_silent must not be set")
	}
	// The gateway answers once: it is marked reached for that IP.
	f.gwUp.Store(true)
	if !f.pw.canaryClassify(context.Background()) {
		t.Fatal("gateway answer must classify reachable")
	}
	// Now a failure is evidence: path-down engages.
	f.gwUp.Store(false)
	if f.pw.canaryClassify(context.Background()) {
		t.Fatal("post-evidence failure must report unreachable")
	}
	if !f.pw.canaryDown() {
		t.Fatal("post-evidence failure must engage path-down")
	}
}

// TestCanaryNilTargetIsSensorFault: no derivable gateway classifies as
// reachable (sensor fault), never as path-down, and pings nothing.
func TestCanaryNilTargetIsSensorFault(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.pw.canaryGw = func() (net.IP, error) { return nil, nil }
	if !f.pw.canaryClassify(context.Background()) {
		t.Fatal("nil target must classify as sensor fault (reachable verdict)")
	}
	if f.pw.canaryDown() {
		t.Fatal("nil target must not engage path-down")
	}
	if got := f.pings.Load(); got != 0 {
		t.Fatalf("nil target pinged %d times, want 0", got)
	}
}

// TestCanaryOffDisables: canary_target="off" disables the canary —
// classify reports sensor faults and no path-down engages.
func TestCanaryOffDisables(t *testing.T) {
	f := newCanaryFixture(t, false)
	if err := f.db.SetSetting(canaryTargetSetting, "off"); err != nil {
		t.Fatal(err)
	}
	if !f.pw.canaryDisabled(context.Background()) {
		t.Fatal("canary_target=off must report disabled")
	}
	if f.pw.canaryTarget(context.Background()) != nil {
		t.Fatal("disabled canary must have no target")
	}
	if !f.pw.canaryClassify(context.Background()) {
		t.Fatal("disabled canary must classify as sensor fault")
	}
	if f.pw.canaryDown() {
		t.Fatal("disabled canary must not engage path-down")
	}
}

// TestCanaryWarmLatchesEverReached: the Run warm ping lets the first
// sensor error after a reachable boot engage path-down on failure.
// (Name predates the per-IP reached map; it now checks the map.)
func TestCanaryWarmLatchesEverReached(t *testing.T) {
	f := newCanaryFixture(t, true)
	f.pw.canaryWarm(context.Background())
	f.pw.canary.mu.Lock()
	reached := f.pw.canary.reached["192.168.1.1"]
	f.pw.canary.mu.Unlock()
	if !reached {
		t.Fatal("canaryWarm with a reachable gateway must mark it reached")
	}
	f.gwUp.Store(false)
	if f.pw.canaryClassify(context.Background()) {
		t.Fatal("post-warm failure must report unreachable")
	}
	if !f.pw.canaryDown() {
		t.Fatal("post-warm failure must engage path-down")
	}
}

// TestCanaryBootReconcileOffClearsMute: canary_target="off" at boot
// clears a stale mute without pinging.
func TestCanaryBootReconcileOffClearsMute(t *testing.T) {
	f := newCanaryFixture(t, false)
	if err := f.db.SetSetting(canarySilentSetting, "1"); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetSetting(canaryTargetSetting, "off"); err != nil {
		t.Fatal(err)
	}
	pinged := 0
	f.pw.canaryPing = func(ctx context.Context, ip net.IP) bool { pinged++; return false }
	f.pw.canaryBootReconcile(context.Background())
	if pinged != 0 {
		t.Fatal("disabled canary must not ping at boot")
	}
	if got := f.setting(t); got != "0" {
		t.Fatalf("canary_silent = %q, want 0 after disabled boot", got)
	}
	if f.pw.canaryDown() {
		t.Fatal("disabled boot must not engage path-down")
	}
}

// TestWindowsRouteDerivationLocaleIndependent: the Windows leg must not
// match English section headers (non-English locales wedge the canary
// into permanent path-down) and must bound route.exe with a context.
func TestWindowsRouteDerivationLocaleIndependent(t *testing.T) {
	src := readSource(t, "canary_windows.go")
	if strings.Contains(src, "Active Routes:") {
		t.Fatal("canary_windows.go still matches the English route-table header — non-English locales wedge the canary")
	}
	if !strings.Contains(src, "exec.CommandContext(") {
		t.Fatal("canary_windows.go must bound route.exe with context.CommandContext")
	}
}

// TestCanaryDigestRespectsAlertsGate: maintenance or a manual mute begun
// between the exit decision and the delivery must suppress the card —
// same contract as deliverStormSummary (the exit flow is async).
func TestCanaryDigestRespectsAlertsGate(t *testing.T) {
	withPlainTransport(t, func() {
		f := newCanaryFixture(t, false)
		fcSensor(t, f.db, "q1", "gated-one", "active")
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(200)
		}))
		defer srv.Close()
		fcProviders(t, f.db, map[string]string{"discord": srv.URL})
		f.pw.reloadAlertSettings()
		ctx := context.Background()
		f.primeReached(t)
		if f.pw.canaryClassify(ctx) {
			t.Fatal("setup: unreachable gateway must report unreachable")
		}
		f.gwUp.Store(true)
		// Maintenance ON in the delivery gap: the exit flow already
		// decided; the card must not land in a silenced chat.
		if err := f.db.SetSetting("maintenance_mode", "1"); err != nil {
			t.Fatal(err)
		}
		f.pw.reloadAlertSettings()
		f.pw.canaryExit(ctx)
		f.pw.DrainAlerts(3 * time.Second)
		if got := hits.Load(); got != 0 {
			t.Fatalf("provider hits = %d, want 0 — the digest ignored the alerts gate", got)
		}
	})
}

// TestCanaryProbeRoundBounded: the digest round must fan out through a
// fixed worker pool — not one goroutine per entry sensor — while still
// reporting every sensor.
func TestCanaryProbeRoundBounded(t *testing.T) {
	f := newCanaryFixture(t, false)
	const n = 30
	entry := make([]canarySensorRef, n)
	for i := range entry {
		id := fmt.Sprintf("r%d", i)
		fcSensor(t, f.db, id, id, "active")
		entry[i] = canarySensorRef{id: id, name: id}
	}
	var cur, max int
	var mu sync.Mutex
	f.pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		mu.Lock()
		cur++
		if cur > max {
			max = cur
		}
		mu.Unlock()
		time.Sleep(10 * time.Millisecond)
		mu.Lock()
		cur--
		mu.Unlock()
		return probeOutcome{}
	}
	out := f.pw.canaryProbeRound(context.Background(), entry)
	if len(out) != n {
		t.Fatalf("fresh results = %d, want %d — the bound dropped sensors", len(out), n)
	}
	if max > canaryRoundConcurrency {
		t.Fatalf("round concurrency = %d, want <= %d", max, canaryRoundConcurrency)
	}
}

// TestCanaryProbeRoundCarriesProbeChecks pins the MAJ-3 fix: the digest
// round must probe each entry sensor with its FULL config — HTTP checks
// and DNS query config included. The legacy target-only dispatch ran DNS
// sensors as ICMP pings and HTTP sensors without their checks, misreading
// path-recovery digests. Stubbing ONLY the config-bearing seam (with the
// fixture's default pw.probe cleared — runProbeConfig honors it first) is
// the discriminator: the pre-fix round never reaches probeCfg.
func TestCanaryProbeRoundCarriesProbeChecks(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.pw.probe = nil
	fcSensor(t, f.db, "h1", "http-one", "active")
	f.db.Exec(`UPDATE sensors SET type = 'http', target = 'http://192.0.2.1/', expected_statuses = '401', body_contains = 'ok' WHERE id = 'h1'`)
	fcSensor(t, f.db, "d1", "dns-one", "active")
	f.db.Exec(`UPDATE sensors SET type = 'dns', target = 'example.com', dns_server = '192.0.2.53', dns_name = 'example.com', dns_type = 'A' WHERE id = 'd1'`)
	entry := []canarySensorRef{{id: "h1", name: "http-one"}, {id: "d1", name: "dns-one"}}
	var mu sync.Mutex
	got := map[string]sensorConfig{}
	f.pw.probeCfg = func(ctx context.Context, c sensorConfig, timeout time.Duration) probeOutcome {
		mu.Lock()
		got[c.id] = c
		mu.Unlock()
		return probeOutcome{}
	}
	out := f.pw.canaryProbeRound(context.Background(), entry)
	if len(got) != 2 {
		t.Fatalf("probeCfg received %d configs, want 2 — the digest round is not probing with the sensor's full config", len(got))
	}
	h := got["h1"]
	if h.expectedStatuses != "401" || h.bodyContains != "ok" {
		t.Fatalf("http checks lost in digest round: expected_statuses=%q body_contains=%q", h.expectedStatuses, h.bodyContains)
	}
	d := got["d1"]
	if d.dnsServer != "192.0.2.53" || d.dnsName != "example.com" || d.dnsType != "A" {
		t.Fatalf("dns config lost in digest round: server=%q name=%q type=%q", d.dnsServer, d.dnsName, d.dnsType)
	}
	if len(out) != 2 {
		t.Fatalf("fresh results = %d, want 2 — the round dropped sensors", len(out))
	}
}

// TestCanaryProbeRoundSkipsInactive: a sensor paused mid-outage is not
// being monitored — the round must not spend its budget probing it.
func TestCanaryProbeRoundSkipsInactive(t *testing.T) {
	f := newCanaryFixture(t, false)
	fcSensor(t, f.db, "p1", "active-one", "active")
	fcSensor(t, f.db, "p2", "paused-one", "active")
	f.db.Exec(`UPDATE sensors SET target = '10.0.0.1' WHERE id = 'p1'`)
	f.db.Exec(`UPDATE sensors SET target = '10.0.0.2' WHERE id = 'p2'`)
	ctx := context.Background()
	f.primeReached(t)
	if f.pw.canaryClassify(ctx) {
		t.Fatal("setup: unreachable gateway must report unreachable")
	}
	// Paused AFTER entry: the baseline holds both, the round must not.
	f.db.Exec(`UPDATE sensors SET state = 'paused' WHERE id = 'p2'`)
	f.gwUp.Store(true)
	var probed []string
	var mu sync.Mutex
	f.pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		mu.Lock()
		probed = append(probed, target)
		mu.Unlock()
		return probeOutcome{}
	}
	f.pw.canaryExit(ctx)
	f.pw.DrainAlerts(3 * time.Second)
	mu.Lock()
	defer mu.Unlock()
	for _, got := range probed {
		if got == "10.0.0.2" {
			t.Fatal("round probed a sensor paused mid-outage")
		}
	}
	if len(probed) == 0 {
		t.Fatal("active sensor was not probed")
	}
}

// TestCanaryProbeRoundRecoversPanics: a panic in one sensor's probe must
// not take the process down — the panicking sensor is left without a
// fresh result (the caller falls back to derived status); the others
// report normally.
func TestCanaryProbeRoundRecoversPanics(t *testing.T) {
	f := newCanaryFixture(t, false)
	fcSensor(t, f.db, "g1", "good-one", "active")
	fcSensor(t, f.db, "g2", "boom-one", "active")
	f.db.Exec(`UPDATE sensors SET target = '10.0.0.1' WHERE id = 'g1'`)
	f.db.Exec(`UPDATE sensors SET target = '10.0.0.2' WHERE id = 'g2'`)
	f.pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		if target == "10.0.0.2" {
			panic("test panic")
		}
		return probeOutcome{}
	}
	entry := []canarySensorRef{{id: "g1", name: "good-one"}, {id: "g2", name: "boom-one"}}
	out := f.pw.canaryProbeRound(context.Background(), entry)
	if lost, ok := out["g1"]; !ok || lost {
		t.Fatalf("healthy sensor fresh result = (%v, %v), want (false, true)", lost, ok)
	}
	if _, ok := out["g2"]; ok {
		t.Fatal("panicked sensor must be absent (recover -> no fresh result)")
	}
}

// TestContainerBridgeGatewayWarning pins the Docker-bridge detection:
// 172.16.0.0/12 derived gateways inside a container warn exactly once,
// other addresses and non-container hosts never warn.
func TestContainerBridgeGatewayWarning(t *testing.T) {
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"172.17.0.1", true},
		{"172.18.0.1", true},
		{"172.31.255.254", true},
		{"172.15.0.1", false},
		{"172.32.0.1", false},
		{"192.168.1.1", false},
		{"10.0.0.1", false},
	} {
		if got := isContainerBridgeGateway(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("isContainerBridgeGateway(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
	var buf bytes.Buffer
	oldOut, oldFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	canaryBridgeWarnOnce = sync.Once{}
	t.Cleanup(func() { log.SetOutput(oldOut); log.SetFlags(oldFlags) })
	warnContainerBridgeGateway(net.ParseIP("192.168.1.1"), true)
	warnContainerBridgeGateway(net.ParseIP("172.17.0.1"), false) // host, not container
	if buf.Len() != 0 {
		t.Fatalf("unexpected warning: %s", buf.String())
	}
	warnContainerBridgeGateway(net.ParseIP("172.17.0.1"), true)
	warnContainerBridgeGateway(net.ParseIP("172.18.0.1"), true) // once only
	if n := strings.Count(buf.String(), "Docker bridge address"); n != 1 {
		t.Fatalf("bridge warnings = %d, want exactly 1: %s", n, buf.String())
	}
	if !strings.Contains(buf.String(), "canary_target") {
		t.Fatalf("warning must point at canary_target: %s", buf.String())
	}
}

// TestCanaryPersistSerialization pins MAJ-9: both canary_silent
// transitions hold persistMu across the superseded check AND the write.
// mu alone cannot serialize them: both transitions release mu between
// check and write, so a stale exit's unmute can land after a newer
// entry's mute — unmuting alerts into a live path-down.
// History: docs/DECISIONS.md → canary-persist-serialization
func TestCanaryPersistSerialization(t *testing.T) {
	src := readSource(t, "canary.go")
	if !strings.Contains(src, "persistMu sync.Mutex") {
		t.Fatal("canaryState.persistMu missing")
	}
	iEnter := strings.Index(src, "func (pw *ProbeWorker) canaryEnter")
	iExit := strings.Index(src, "func (pw *ProbeWorker) canaryExit")
	if iEnter < 0 || iExit < 0 || iExit < iEnter {
		t.Fatalf("func anchors missing: enter=%d exit=%d", iEnter, iExit)
	}
	segE, segX := src[iEnter:iExit], src[iExit:]
	iLockEnter := strings.Index(segE, "cw.persistMu.Lock()")
	iWriteOne := strings.Index(segE, `canarySilentSetting, "1"`)
	iLockExit := strings.Index(segX, "cw.persistMu.Lock()")
	iWriteZero := strings.Index(segX, `canarySilentSetting, "0"`)
	if iLockEnter < 0 || iWriteOne < 0 || iLockExit < 0 || iWriteZero < 0 {
		t.Fatalf("anchors missing: enterLock=%d writeOne=%d exitLock=%d writeZero=%d", iLockEnter, iWriteOne, iLockExit, iWriteZero)
	}
	if iLockEnter > iWriteOne {
		t.Error("canaryEnter writes the mute without holding persistMu")
	}
	if iLockExit > iWriteZero {
		t.Error("canaryExit writes the unmute without holding persistMu")
	}
	segEnter := segE[iLockEnter:iWriteOne]
	if !strings.Contains(segEnter, "cw.epoch != myEpoch") {
		t.Error("canaryEnter does not re-check the epoch under persistMu before writing")
	}
	segExit := segX[iLockExit:iWriteZero]
	if !strings.Contains(segExit, "cw.epoch != myEpoch") || !strings.Contains(segExit, "cw.down") {
		t.Error("canaryExit does not re-check epoch/down under persistMu before writing")
	}
}

// TestCanaryEnterCancelReleasesPersistMu pins the canary-enter-cancel-unlock
// fix: the ctx-cancel early return in canaryEnter must release persistMu, or
// a later canaryExit blocks forever on the mute write. The seam fires right
// before the mute write: it first asserts persistMu IS held there (the
// control — the pin cannot pass because the lock is never taken), then
// cancels the ctx so SetSettingCtx fails on cancellation. After canaryEnter
// returns, persistMu must be acquirable.
// History: docs/DECISIONS.md → canary-enter-cancel-unlock
func TestCanaryEnterCancelReleasesPersistMu(t *testing.T) {
	f := newCanaryFixture(t, true)
	cw := &f.pw.canary
	t.Cleanup(func() { canaryEnterPersistHook = nil })

	// Prime: path-down committed, entry epoch known.
	f.pw.canary.mu.Lock()
	f.pw.canary.down = true
	f.pw.canary.epoch = 1
	f.pw.canary.mu.Unlock()

	var heldDuringEnter bool
	cancelCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	canaryEnterPersistHook = func() {
		// Mid-enter, before the mute write: persistMu MUST be held by
		// canaryEnter. TryLock returns false while it is held (we did not
		// acquire, so no Unlock); a true result means canaryEnter never
		// took it — unlock to restore state and fail the control.
		if cw.persistMu.TryLock() {
			cw.persistMu.Unlock()
			heldDuringEnter = false
		} else {
			heldDuringEnter = true
		}
		cancel() // SetSettingCtx must fail on this cancellation
	}
	f.pw.canaryEnter(cancelCtx, 1)

	if !heldDuringEnter {
		t.Fatal("canaryEnter did not hold persistMu before the mute write: the control is invalid — the pin could pass because the lock is never taken")
	}
	if !cw.persistMu.TryLock() {
		t.Fatal("ctx-cancel early return leaked persistMu: a later canaryExit would block forever on the mute write")
	}
	cw.persistMu.Unlock()
}

// ---- consolidated from canary_blind_test.go ----
// canary_blind_test.go — pins for the latched-state blind verdict (CRIT-1):
// a gateway that never answered ICMP must not swallow the outage card, and
// an engaged path-down must still swallow it.
// History: docs/DECISIONS.md → canary-blind-latched-state
func canaryBlindProbe(t *testing.T, f *canaryFixture) int64 {
	t.Helper()
	var srv *httptest.Server
	var hits *atomic.Int32
	srv, hits = statusServer(t, 200)
	f.pw.alertCfg.Store(&alertSettings{
		scope:      "all",
		filter:     map[string]bool{},
		realertMin: 30,
		dests:      []dest{{p: providerList[0], url: srv.URL}},
	})
	fcSensor(t, f.db, "crit1", "crit1", "active")
	f.pw.sensors["crit1"] = &ProbeState{id: "crit1"}
	f.pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
		return probeOutcome{lost: true}
	}
	c := sensorConfig{id: "crit1", sk: sensorSK(t, f.db, "crit1"), name: "crit1", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 1}
	f.pw.doProbe(context.Background(), c)
	f.pw.DrainAlerts(5 * time.Second)
	return int64(hits.Load())
}

// TestDoProbeNeverReachedGatewayAlertsSensorFault: the discriminator. A
// gateway that never answered (reached[lastIP] unset) declines to
// engage path-down, so its "unreachable" verdict must not read as blind —
// the outage card fires as a sensor fault. The old shape
// (canaryBlind = !canaryClassify) dropped this card with no record.
func TestDoProbeNeverReachedGatewayAlertsSensorFault(t *testing.T) {
	withPlainTransport(t, func() {
		f := newCanaryFixture(t, false) // never answers: reached[lastIP] stays unset
		hits := canaryBlindProbe(t, f)
		if f.pw.canaryDown() {
			t.Fatal("never-answered gateway engaged path-down")
		}
		if hits == 0 {
			t.Fatal("never-answered gateway swallowed the outage card: canaryBlind must come from the latched path-down state, not the reachability verdict")
		}
	})
}

// TestDoProbePathDownSwallowsCard: positive control — once the gateway
// answered and then fails, path-down engages and the card is swallowed
// into the blind-window digest. The fix must not over-correct.
func TestDoProbePathDownSwallowsCard(t *testing.T) {
	withPlainTransport(t, func() {
		f := newCanaryFixture(t, true)
		f.primeReached(t) // evidence latched through the real classify path, then the gateway drops
		hits := canaryBlindProbe(t, f)
		if !f.pw.canaryDown() {
			t.Fatal("setup: post-evidence failure must engage path-down")
		}
		if hits != 0 {
			t.Fatal("path-down engaged: the card must be swallowed into the digest, not fired")
		}
	})
}

// TestDoProbeEditDuringGatewayCheckStillAlerts pins the canary-blind-stopctx
// fix: an edit (Restart cancels the per-sensor loop ctx) landing inside the
// gateway-check window must not drop the outage card — the error status is
// already committed and the new loop sees no transition. The blind arm reads
// the worker's stopCtx, not the loop ctx. The ping seam cancels the loop ctx
// mid-check while reporting the gateway reachable (sensor fault).
// History: docs/DECISIONS.md → canary-blind-stopctx
func TestDoProbeEditDuringGatewayCheckStillAlerts(t *testing.T) {
	withPlainTransport(t, func() {
		f := newCanaryFixture(t, true)
		srv, hits := statusServer(t, 200)
		f.pw.alertCfg.Store(&alertSettings{
			scope:      "all",
			filter:     map[string]bool{},
			realertMin: 30,
			dests:      []dest{{p: providerList[0], url: srv.URL}},
		})
		fcSensor(t, f.db, "edit1", "edit1", "active")
		f.pw.sensors["edit1"] = &ProbeState{id: "edit1"}
		f.pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
			return probeOutcome{lost: true}
		}
		ctx, cancel := context.WithCancel(context.Background())
		f.pw.canaryPing = func(pctx context.Context, ip net.IP) bool {
			cancel() // the edit lands inside the check window
			return true
		}
		c := sensorConfig{id: "edit1", sk: sensorSK(t, f.db, "edit1"), name: "edit1", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 1}
		f.pw.doProbe(ctx, c)
		f.pw.DrainAlerts(5 * time.Second)
		if f.pw.canaryDown() {
			t.Fatal("reachable gateway must not engage path-down")
		}
		if hits.Load() == 0 {
			t.Fatal("loop-ctx cancellation during the gateway check dropped the outage card: the blind arm must read stopCtx, not the per-sensor ctx")
		}
	})
}

// TestDoProbeShutdownDuringGatewayCheckDropsCard is the control for
// canary-blind-stopctx: the shutdown arm still suppresses the card when
// the WORKER is stopping (stopCtx cancelled inside the check). The fix
// narrows the arm to real shutdown — it does not remove it.
// History: docs/DECISIONS.md → canary-blind-stopctx
func TestDoProbeShutdownDuringGatewayCheckDropsCard(t *testing.T) {
	withPlainTransport(t, func() {
		f := newCanaryFixture(t, true)
		srv, hits := statusServer(t, 200)
		f.pw.alertCfg.Store(&alertSettings{
			scope:      "all",
			filter:     map[string]bool{},
			realertMin: 30,
			dests:      []dest{{p: providerList[0], url: srv.URL}},
		})
		fcSensor(t, f.db, "shut1", "shut1", "active")
		f.pw.sensors["shut1"] = &ProbeState{id: "shut1"}
		f.pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
			return probeOutcome{lost: true}
		}
		f.pw.canaryPing = func(pctx context.Context, ip net.IP) bool {
			f.pw.stopCancel() // the worker is stopping inside the check
			return true
		}
		c := sensorConfig{id: "shut1", sk: sensorSK(t, f.db, "shut1"), name: "shut1", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 1}
		f.pw.doProbe(context.Background(), c)
		f.pw.DrainAlerts(5 * time.Second)
		if hits.Load() != 0 {
			t.Fatalf("shutdown during the gateway check sent %d cards, want 0 (the blind arm must still suppress on stopCtx)", hits.Load())
		}
	})
}

// ---- consolidated from canary_cancel_test.go ----
func receiveCanaryResult(t *testing.T, ch <-chan bool) bool {
	t.Helper()
	select {
	case got := <-ch:
		return got
	case <-time.After(3 * time.Second):
		t.Fatal("canaryClassify did not return")
		return false
	}
}

// TestCanaryLeaderCancelDoesNotEnterPathDown: cancelling the sensor that
// happens to lead the shared check must not turn that cancellation into a
// fleet outage. The worker's stopCtx keeps the shared probe alive and the
// reachable-gateway verdict wins.
func TestCanaryLeaderCancelDoesNotEnterPathDown(t *testing.T) {
	f := newCanaryFixture(t, true)
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	f.pw.canaryPing = func(ctx context.Context, _ net.IP) bool {
		once.Do(func() { close(started) })
		<-release
		return ctx.Err() == nil
	}
	leaderCtx, leaderCancel := context.WithCancel(context.Background())
	result := make(chan bool, 1)
	go func() { result <- f.pw.canaryClassify(leaderCtx) }()
	<-started
	leaderCancel()
	close(release)
	if got := receiveCanaryResult(t, result); !got {
		t.Fatal("cancelled sensor leader turned a reachable gateway into path-down")
	}
	if f.pw.canaryDown() {
		t.Fatal("cancelled sensor leader engaged path-down")
	}
	if got := f.setting(t); got == "1" {
		t.Fatal("cancelled sensor leader persisted canary_silent")
	}
}

// TestCanaryWorkerCancelAbortsSingleFlight: cancellation of Run's context
// during the shared probe aborts the transition and broadcasts a non-outage
// verdict instead of committing a false path-down and mute.
func TestCanaryWorkerCancelAbortsSingleFlight(t *testing.T) {
	f := newCanaryFixture(t, false)
	runCtx, runCancel := context.WithCancel(context.Background())
	f.pw.runCtx = runCtx
	t.Cleanup(runCancel)
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	f.pw.canaryPing = func(ctx context.Context, _ net.IP) bool {
		once.Do(func() { close(started) })
		<-release
		return false
	}
	result := make(chan bool, 1)
	go func() { result <- f.pw.canaryClassify(context.Background()) }()
	<-started
	runCancel()
	close(release)
	if got := receiveCanaryResult(t, result); !got {
		t.Fatal("worker cancellation was reported as a gateway outage")
	}
	if f.pw.canaryDown() {
		t.Fatal("worker cancellation committed path-down")
	}
	if got := f.setting(t); got == "1" {
		t.Fatal("worker cancellation persisted canary_silent")
	}
}

// TestCanaryShutdownDuringSnapshotDoesNotPersistMute: Run's cancellation
// during the entry snapshot must prevent the background mute write and the
// keepalive from being started after the snapshot fails.
func TestCanaryShutdownDuringSnapshotDoesNotPersistMute(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.primeReached(t)
	fcSensor(t, f.db, "cancel-snapshot", "cancel-snapshot", "active")
	runCtx, runCancel := context.WithCancel(context.Background())
	f.pw.runCtx = runCtx
	t.Cleanup(runCancel)
	snapshotStarted := make(chan struct{})
	releaseSnapshot := make(chan struct{})
	oldSeam := canarySnapshotSeam
	canarySnapshotSeam = func() {
		close(snapshotStarted)
		<-releaseSnapshot
	}
	t.Cleanup(func() { canarySnapshotSeam = oldSeam })
	result := make(chan bool, 1)
	go func() { result <- f.pw.canaryClassify(context.Background()) }()
	<-snapshotStarted
	runCancel()
	close(releaseSnapshot)
	_ = receiveCanaryResult(t, result)
	if got := f.setting(t); got == "1" {
		t.Fatal("shutdown during snapshot persisted canary_silent")
	}
}

// ---- consolidated from canary_digest_dnd_test.go ----
func TestDigestSilentMarksStillDownForReplay(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "digest.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	pw := NewProbeWorker(db)
	set := func(k, v string) {
		t.Helper()
		if err := db.SetSetting(k, v); err != nil {
			t.Fatalf("SetSetting %s: %v", k, err)
		}
		pw.reloadAlertSettings()
	}
	digest := func(ids ...string) {
		refs := make([]canarySensorRef, len(ids))
		for i, id := range ids {
			refs[i] = canarySensorRef{id: id, name: id}
		}
		pw.deliverCanaryDigest(canaryDigest{recovered: 1, stillDown: refs})
	}
	marked := func(id string) bool {
		pw.alertMemMu.Lock()
		defer pw.alertMemMu.Unlock()
		return pw.silentSuppressed[id]
	}

	// DND window outlasts path-down: still-down ids are marked.
	set("silent_active", "1")
	digest("a", "b")
	if !marked("a") || !marked("b") {
		t.Fatalf("silent digest did not mark still-down ids (a=%v, b=%v); want both marked for DND-exit replay", marked("a"), marked("b"))
	}

	// Maintenance suppresses the digest without marking.
	set("maintenance_mode", "1")
	digest("c")
	if marked("c") {
		t.Fatal("maintenance digest marked a still-down id; want no mark (maintenance exit reports its own)")
	}
	set("maintenance_mode", "")

	// Outside a window the digest delivers and marks nothing.
	set("silent_active", "")
	digest("d")
	if marked("d") {
		t.Fatal("non-silent digest marked a still-down id; want no mark")
	}
}

// ---- consolidated from canary_discord_escape_test.go ----
func TestCanaryDigestMarkdownDiscordEscapesSpoilersWithoutChangingGoogleChat(t *testing.T) {
	raw := "||@everyone|| _x_"
	dg := canaryDigest{stillDown: []canarySensorRef{{name: raw}}}

	discord := canaryDigestMarkdown(dg, true)
	wantDiscord := "\\|\\|@\u200beveryone\\|\\| \\_x\\_"
	if !strings.Contains(discord, wantDiscord) {
		t.Fatalf("Discord digest did not escape spoiler pipes and Markdown while neutralizing mentions:\n got: %q\nwant substring: %q", discord, wantDiscord)
	}

	google := canaryDigestMarkdown(dg, false)
	if !strings.Contains(google, "||@everyone||") {
		t.Fatalf("Google Chat digest must keep literal spoiler pipes and mention text: %q", google)
	}
	if strings.Contains(google, "\\|") {
		t.Fatalf("Google Chat digest must not use Discord-only pipe escaping: %q", google)
	}
}

// ---- consolidated from canary_engine_dead_test.go ----
// canary_engine_dead_test.go — MAJ-11 pins: a dead production ICMP engine
// must not wedge path-down. canaryProbe already treats EngineDead() as
// canary-unavailable; canaryKeepalive and canaryBootReconcile now do too.
// The canaryPing==nil guard in both gates keeps test stubs (which set
// canaryPing) out of EngineDead, so these pins nil the stub to exercise the
// production path.
func poisonEngineDead(t *testing.T) {
	t.Helper()
	sharedEngineMu.Lock()
	prevErr := sharedEngineErr
	sharedEngineErr = errNoIcmpTransport
	sharedEngineMu.Unlock()
	if !EngineDead() {
		sharedEngineMu.Lock()
		sharedEngineErr = prevErr
		sharedEngineMu.Unlock()
		t.Fatal("poison: EngineDead() did not latch true")
	}
	t.Cleanup(func() {
		sharedEngineMu.Lock()
		sharedEngineErr = prevErr
		sharedEngineMu.Unlock()
	})
}

// TestCanaryBootReconcileEngineDeadClearsMute: a persisted mute with a dead
// engine at boot must be CLEARED, not re-engaged. The reached-IP is bound to
// the derivable target so that, WITHOUT the engine-dead gate, reconcile would
// fall through to the boot ping (false on a dead engine) and RE-ENGAGE — so a
// clear here proves the gate fired.
func TestCanaryBootReconcileEngineDeadClearsMute(t *testing.T) {
	f := newCanaryFixture(t, true)
	// Production shape: no ping stub, so the EngineDead gate applies.
	f.pw.canaryPing = nil
	if err := f.db.SetSetting(canarySilentSetting, "1"); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetSetting(canaryReachedIPSetting, "192.168.1.1"); err != nil {
		t.Fatal(err)
	}
	f.pw.reloadAlertSettings()
	if f.pw.alertsEnabled() {
		t.Fatal("setup: stale flag must mute before reconcile")
	}
	poisonEngineDead(t)
	f.pw.canaryBootReconcile(context.Background())
	if got := f.setting(t); got != "0" {
		t.Fatalf("engine-dead boot reconcile: canary_silent = %q, want 0 (a dead engine must clear the mute, not wedge it)", got)
	}
	if f.pw.canaryDown() {
		t.Fatal("engine-dead boot reconcile: must not re-engage path-down on a dead engine")
	}
	if !f.pw.alertsEnabled() {
		t.Fatal("engine-dead boot reconcile: alerts must be enabled after clearing")
	}
}

// TestCanaryKeepaliveEngineDeadGatePresent: canaryKeepalive's exit flow is
// async (canaryExit runs the unmute on the alert goroutine behind a digest
// round), so a runtime pin here would race the drain. This source-shape pin
// pins the structural contract instead: the dead-engine gate exists, is
// paired with canaryExit, and precedes the recovery ping (a dead engine must
// not be pinged to prove recovery). The bootReconcile behavioral pin above
// proves the EngineDead pattern end-to-end on the synchronous sibling.
func TestCanaryKeepaliveEngineDeadGatePresent(t *testing.T) {
	src, err := os.ReadFile("canary.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	i := strings.Index(s, "func (pw *ProbeWorker) canaryKeepalive(")
	if i < 0 {
		t.Fatal("canaryKeepalive not found in canary.go")
	}
	j := strings.Index(s[i:], "\nfunc ")
	if j < 0 {
		t.Fatal("canaryKeepalive end not found")
	}
	body := s[i : i+j]
	gate := strings.Index(body, "(pw.canaryPing == nil && EngineDead())")
	if gate < 0 {
		t.Fatal("canaryKeepalive: missing the (pw.canaryPing == nil && EngineDead()) gate — a dead engine would wedge path-down on a false ping")
	}
	if !strings.Contains(body, "pw.canaryExit(ctx)") {
		t.Fatal("canaryKeepalive: the dead-engine gate must exit the mute (canaryExit)")
	}
	ping := strings.Index(body, "pw.canaryPingOnce(ctx, target)")
	if ping < 0 || gate > ping {
		t.Fatal("canaryKeepalive: the EngineDead gate must precede the recovery ping")
	}
}

// ---- consolidated from canary_order_test.go ----
func waitCanaryOrderDone(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal("canary operation did not finish")
	}
}

func TestCanaryRunBootReconcilePrecedesSensorLoops(t *testing.T) {
	src := readSource(t, "probe.go")
	boot := strings.Index(src, "\tpw.canaryBootReconcile(ctx)")
	sync := strings.Index(src, "\tpw.syncSensors(ctx) // immediate first pass")
	if boot < 0 || sync < 0 {
		t.Fatal("Run must contain the boot reconcile and immediate sensor sync calls")
	}
	if boot > sync {
		t.Fatal("Run starts sensor loops before resolving a stale canary mute")
	}
}

func TestCanaryRunWarmPrecedesSensorLoops(t *testing.T) {
	src := readSource(t, "probe.go")
	boot := strings.Index(src, "\tpw.canaryBootReconcile(ctx)")
	warm := strings.Index(src, "pw.canaryWarm(ctx)")
	sync := strings.Index(src, "\tpw.syncSensors(ctx) // immediate first pass")
	if boot < 0 || warm < 0 || sync < 0 {
		t.Fatal("Run must contain boot reconcile, warm ping, and immediate sensor sync calls")
	}
	if !(boot < warm && warm < sync) {
		t.Fatal("Run must warm the canary after boot reconcile and before sensor loops")
	}
}

func TestCanaryBootReconcileRechecksDownAfterPing(t *testing.T) {
	f := newCanaryFixture(t, true)
	if err := f.db.SetSetting(canarySilentSetting, "1"); err != nil {
		t.Fatal(err)
	}
	// The binding key must match the derivable target for reconcile to
	// reach the boot ping at all (boot binds the mute to the answered
	// gateway's IP).
	if err := f.db.SetSetting(canaryReachedIPSetting, "192.168.1.1"); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	f.pw.canaryPing = func(ctx context.Context, _ net.IP) bool {
		close(started)
		<-release
		return true
	}
	done := make(chan struct{})
	go func() {
		f.pw.canaryBootReconcile(context.Background())
		close(done)
	}()
	<-started
	// Simulate a sensor error winning the entry race while the boot ping is
	// in flight. A reachable boot result must not clear that newer mute.
	f.pw.canary.mu.Lock()
	f.pw.canary.down = true
	f.pw.canary.epoch++
	f.pw.canary.mu.Unlock()
	close(release)
	waitCanaryOrderDone(t, done)
	if got := f.setting(t); got != "1" {
		t.Fatalf("boot reconcile cleared a concurrent path-down mute: canary_silent=%q", got)
	}
}

func TestCanaryEnterEpochGuardKeepsNewerBaseline(t *testing.T) {
	f := newCanaryFixture(t, false)
	fcSensor(t, f.db, "old-a", "old-a", "active")
	// Keepalive goroutines are not the subject of this pin; make them exit
	// immediately while the entry functions still perform their DB writes.
	f.pw.stopCancel()
	f.pw.canary.mu.Lock()
	f.pw.canary.down = true
	f.pw.canary.epoch = 1
	f.pw.canary.mu.Unlock()

	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	oldSeam := canaryEntrySnapshotDoneHook
	var snapshotCalls int32
	canaryEntrySnapshotDoneHook = func() {
		if atomic.AddInt32(&snapshotCalls, 1) == 1 {
			close(firstStarted)
			<-releaseFirst
		}
	}
	t.Cleanup(func() { canaryEntrySnapshotDoneHook = oldSeam })

	firstCtx, cancelFirst := context.WithCancel(context.Background())
	t.Cleanup(cancelFirst)
	firstDone := make(chan struct{})
	go func() {
		f.pw.canaryEnter(firstCtx, 1)
		close(firstDone)
	}()
	<-firstStarted

	// The newer entry owns a different active-sensor baseline.
	if _, err := f.db.Exec(`DELETE FROM sensors`); err != nil {
		t.Fatal(err)
	}
	fcSensor(t, f.db, "new-b", "new-b", "active")
	f.pw.canary.mu.Lock()
	f.pw.canary.epoch = 2
	f.pw.canary.mu.Unlock()
	secondDone := make(chan struct{})
	go func() {
		f.pw.canaryEnter(context.Background(), 2)
		close(secondDone)
	}()
	waitCanaryOrderDone(t, secondDone)

	// Finish the older snapshot while its context is still live, so only the
	// epoch guard can reject it; M5's cancellation guard must not mask this pin.
	close(releaseFirst)
	waitCanaryOrderDone(t, firstDone)

	f.pw.canary.mu.Lock()
	entry := append([]canarySensorRef(nil), f.pw.canary.entry...)
	f.pw.canary.mu.Unlock()
	if len(entry) != 1 || entry[0].id != "new-b" {
		t.Fatalf("stale entry overwrote the newer baseline: %#v", entry)
	}
}

// ---- consolidated from canary_reached_ip_test.go ----
// canary_reached_ip_test.go — pins for the per-gateway reached binding:
// the "gateway has answered" gate is keyed to the CURRENT gateway IP,
// and boot reconcile re-engages the mute only for a stored answered IP
// that matches the derivable target. A route change must not carry the
// evidence (or the mute) to an unproven gateway.
// History: docs/DECISIONS.md → canary-reached-ip-binding
func TestCanaryTargetSwapToUnansweredGatewayDeclinesEntry(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.primeReached(t) // 192.168.1.1 answered; the gate holds for it only
	fcSensor(t, f.db, "s1", "sensor-one", "active")
	f.db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 's1'`)

	// Route change: the derivable gateway is now an IP that never answered.
	f.pw.canaryGw = func() (net.IP, error) { return net.ParseIP("10.99.99.1"), nil }
	f.pw.canaryPing = func(ctx context.Context, ip net.IP) bool {
		f.pings.Add(1)
		return false // the new gateway never answers
	}
	ctx := context.Background()
	if f.pw.canaryClassify(ctx) {
		t.Fatal("unreachable gateway: classify must report unreachable")
	}
	if f.pw.canaryDown() {
		t.Fatal("route change: an unanswered new gateway must not inherit the reached gate")
	}
	if got := f.setting(t); got == "1" {
		t.Fatal("route change: canary_silent must stay clear")
	}
}

func TestCanaryBootReconcileBindsToAnsweredIP(t *testing.T) {
	// Stored answered IP differs from the derivable target: clear.
	f := newCanaryFixture(t, false) // target 192.168.1.1, never answers
	fcSensor(t, f.db, "b1", "boot-one", "active")
	if err := f.db.SetSetting(canarySilentSetting, "1"); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetSetting(canaryReachedIPSetting, "10.99.99.1"); err != nil {
		t.Fatal(err)
	}
	f.pw.reloadAlertSettings()
	f.pw.canaryBootReconcile(context.Background())
	if got := f.setting(t); got != "0" {
		t.Fatalf("boot: stored IP != target => canary_silent = %q, want 0", got)
	}
	if f.pw.canaryDown() {
		t.Fatal("boot: route-changed gateway must not re-engage path-down")
	}

	// Legacy install (no stored IP): cannot prove — clear.
	f2 := newCanaryFixture(t, false)
	fcSensor(t, f2.db, "b2", "boot-two", "active")
	if err := f2.db.SetSetting(canarySilentSetting, "1"); err != nil {
		t.Fatal(err)
	}
	f2.pw.reloadAlertSettings()
	f2.pw.canaryBootReconcile(context.Background())
	if got := f2.setting(t); got != "0" {
		t.Fatalf("boot: legacy (no stored IP) => canary_silent = %q, want 0", got)
	}
	if f2.pw.canaryDown() {
		t.Fatal("boot: legacy install must not re-engage path-down")
	}
}

// ---- consolidated from canary_retry_rerive_test.go ----
func TestCanaryProbeRetryReDerivesTarget(t *testing.T) {
	if EngineDead() {
		t.Fatal("shared ICMP engine latched dead — pin would not exercise canaryProbe")
	}
	ctx := context.Background()

	// Arm A: mid-retry DISABLE -> unavailable after ONE ping.
	f := newCanaryFixture(t, false)
	if err := f.db.SetSetting(canaryTargetSetting, "10.9.8.7"); err != nil {
		t.Fatal(err)
	}
	f.pw.canaryPing = func(ctx context.Context, ip net.IP) bool {
		if f.pings.Add(1) == 1 {
			f.db.SetSetting(canaryTargetSetting, "off")
		}
		return false
	}
	if got := f.pw.canaryProbe(ctx); !got || f.pings.Load() != 1 {
		t.Errorf("mid-retry disable: canaryProbe=%v pings=%d, want (true, 1)", got, f.pings.Load())
	}

	// Arm B: mid-retry ROUTE LOSS -> unavailable after ONE ping.
	f2 := newCanaryFixture(t, false)
	lost := false
	f2.pw.canaryGw = func() (net.IP, error) {
		if lost {
			return nil, nil
		}
		return net.ParseIP("192.168.1.1"), nil
	}
	f2.pw.canaryPing = func(ctx context.Context, ip net.IP) bool {
		if f2.pings.Add(1) == 1 {
			lost = true
		}
		return false
	}
	if got := f2.pw.canaryProbe(ctx); !got || f2.pings.Load() != 1 {
		t.Errorf("mid-retry route loss: canaryProbe=%v pings=%d, want (true, 1)", got, f2.pings.Load())
	}

	// Control C: no flip, all pings fail -> unreachable after all retries.
	f3 := newCanaryFixture(t, false)
	if err := f3.db.SetSetting(canaryTargetSetting, "10.9.8.7"); err != nil {
		t.Fatal(err)
	}
	f3.pw.canaryPing = func(ctx context.Context, ip net.IP) bool {
		f3.pings.Add(1)
		return false
	}
	if got := f3.pw.canaryProbe(ctx); got || f3.pings.Load() != 3 {
		t.Errorf("unreachable control: canaryProbe=%v pings=%d, want (false, 3)", got, f3.pings.Load())
	}

	// Control D: second ping answers -> reachable (normal verdict intact).
	f4 := newCanaryFixture(t, false)
	if err := f4.db.SetSetting(canaryTargetSetting, "10.9.8.7"); err != nil {
		t.Fatal(err)
	}
	f4.pw.canaryPing = func(ctx context.Context, ip net.IP) bool {
		return f4.pings.Add(1) == 2
	}
	if got := f4.pw.canaryProbe(ctx); !got || f4.pings.Load() != 2 {
		t.Errorf("success-on-retry control: canaryProbe=%v pings=%d, want (true, 2)", got, f4.pings.Load())
	}
}

// ---- consolidated from canary_unmute_retry_test.go ----
// canary_unmute_retry_test.go — pins for canaryExit's unmute retry loop:
// a failed canary_silent clear (or a reload that does not take) must be
// retried until it takes effect, bounded by shutdown and by a newer
// path-down entry. Without the loop, one transient store error at
// recovery mutes the fleet until a restart while healthz looks normal.
// History: docs/DECISIONS.md → canary-unmute-retry
func TestCanaryUnmuteRetriesAfterFailedClear(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.primeReached(t)
	fcSensor(t, f.db, "c1", "sensor-one", "active")
	ctx := context.Background()
	if f.pw.canaryClassify(ctx) {
		t.Fatal("engage: unreachable gateway must classify unreachable")
	}
	if got := f.setting(t); got != "1" {
		t.Fatalf("engage: canary_silent = %q, want 1", got)
	}

	// First clear attempt fails (transient store error); the second
	// performs the real clear. The loop must retry until the live
	// snapshot shows the mute gone.
	calls := 0
	canaryClearSilentSeam = func(pw *ProbeWorker) error {
		calls++
		if calls == 1 {
			return fmt.Errorf("injected: store write failed")
		}
		return pw.db.SetSetting(canarySilentSetting, "0")
	}
	t.Cleanup(func() { canaryClearSilentSeam = nil })

	f.gwUp.Store(true)
	f.pw.canaryExit(ctx)
	f.pw.DrainAlerts(5 * time.Second)

	if got := f.setting(t); got != "0" {
		t.Fatalf("canary_silent = %q after retry, want 0 (unmute must not wedge)", got)
	}
	if calls < 2 {
		t.Fatalf("clear attempts = %d, want >= 2 (the loop must retry a failed clear)", calls)
	}
	if !f.pw.alertsEnabled() {
		t.Fatal("after unmute: alerts must be enabled again")
	}
}

func TestCanaryUnmuteRetryStopsWhenSuperseded(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.primeReached(t)
	fcSensor(t, f.db, "c1", "sensor-one", "active")
	ctx := context.Background()
	if f.pw.canaryClassify(ctx) {
		t.Fatal("engage: unreachable gateway must classify unreachable")
	}

	// The first clear attempt fails AND a newer path-down entry claims a
	// new epoch while the loop sleeps. The retry must stop and leave the
	// mute to the newer entry — unmuting here would silence a live
	// outage. (Epoch bump only: setting down=true here would also make
	// the caller's own canaryExit re-enter, racing the pin.)
	calls := 0
	canaryClearSilentSeam = func(pw *ProbeWorker) error {
		calls++
		if calls == 1 {
			cw := &pw.canary
			cw.mu.Lock()
			cw.epoch++
			cw.mu.Unlock()
			return fmt.Errorf("injected: store write failed")
		}
		return pw.db.SetSetting(canarySilentSetting, "0")
	}
	t.Cleanup(func() { canaryClearSilentSeam = nil })

	f.gwUp.Store(true)
	f.pw.canaryExit(ctx)
	f.pw.DrainAlerts(5 * time.Second)

	if calls != 1 {
		t.Fatalf("clear attempts = %d, want 1 (the loop must stop when superseded)", calls)
	}
	if got := f.setting(t); got != "1" {
		t.Fatalf("canary_silent = %q, want 1 (the newer entry owns the mute)", got)
	}
}

// ---- consolidated from canary_warm_wg_test.go ----
func readSrcPinned(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}

func TestCanaryWarmTrackedInRunWg(t *testing.T) {
	src := readSrcPinned(t, "probe.go")
	if strings.Contains(src, "go pw.canaryWarm(ctx)") {
		t.Error("canaryWarm is launched as a bare untracked goroutine; it must be inside Run's pw.wg")
	}
	idx := strings.Index(src, "pw.canaryWarm(ctx)")
	if idx < 0 {
		t.Fatal("canaryWarm launch missing from probe.go")
	}
	window := src[max(0, idx-220):idx]
	if !strings.Contains(window, "pw.wg.Add(1)") || !strings.Contains(window, "defer pw.wg.Done()") {
		t.Error("canaryWarm is not launched inside a pw.wg-tracked goroutine (pw.wg.Add/defer pw.wg.Done)")
	}
}

// ---- consolidated from canary_windows_parse_test.go ----
func TestWindowsDefaultRouteParseSelectsLowestMetric(t *testing.T) {
	cases := []struct {
		name string
		rows string
		want string
	}{
		{
			name: "lowest metric wins across NICs",
			rows: "0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.10 100\n" +
				"0.0.0.0 0.0.0.0 10.0.0.1 10.0.0.2 50\n",
			want: "10.0.0.1",
		},
		{
			name: "invalid metric is skipped",
			rows: "0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.10 invalid\n" +
				"0.0.0.0 0.0.0.0 10.0.0.1 10.0.0.2 50\n",
			want: "10.0.0.1",
		},
		{
			name: "zero gateway is skipped",
			rows: "0.0.0.0 0.0.0.0 0.0.0.0 0.0.0.0 0\n" +
				"0.0.0.0 0.0.0.0 10.0.0.1 10.0.0.2 50\n",
			want: "10.0.0.1",
		},
		{
			name: "persistent three-column row is ignored",
			rows: "0.0.0.0 0.0.0.0 10.0.0.1\n" +
				"0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.10 25\n",
			want: "192.168.1.1",
		},
		{
			name: "non-default route is ignored",
			rows: "10.0.0.0 255.0.0.0 10.0.0.1 10.0.0.2 1\n" +
				"0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.10 25\n",
			want: "192.168.1.1",
		},
		{name: "no default route", rows: "", want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseWindowsDefaultRoute([]byte(tc.rows))
			if tc.want == "" {
				if err == nil {
					t.Fatalf("parseWindowsDefaultRoute returned %v, want errNoDefaultRoute", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseWindowsDefaultRoute: %v", err)
			}
			if got.String() != tc.want {
				t.Fatalf("gateway = %v, want %s", got, tc.want)
			}
		})
	}
}

func TestWindowsRouteExecutablePathUsesSystemRoot(t *testing.T) {
	src := readSource(t, "canary_windows.go")
	if !strings.Contains(src, `filepath.Join(systemRoot, "System32", "route.exe")`) {
		t.Fatal("route.exe must be resolved from SystemRoot\\System32")
	}
	if !strings.Contains(src, "exec.CommandContext(cctx, routeExe,") {
		t.Fatal("route.exe must be invoked by its resolved absolute path")
	}
	if strings.Contains(src, `exec.CommandContext(cctx, "route.exe"`) {
		t.Fatal("route.exe must not be resolved through PATH")
	}
}

func TestWindowsRouteExecutableRefusesMissingSystemRoot(t *testing.T) {
	src := readSource(t, "canary_windows.go")
	if !strings.Contains(src, "if systemRoot == \"\"") || !strings.Contains(src, "SystemRoot is not set") {
		t.Fatal("an unset SystemRoot must fail closed instead of falling back to a relative route.exe")
	}
}
