package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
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
	"unicode/utf8"
)

func statusServer(t *testing.T, code int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if code == 302 {
			w.Header().Set("Location", "http://127.0.0.1:1/elsewhere")
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func noRetrySleep(t *testing.T) {
	t.Helper()
	old, oldDelay := alertRetryDelays, recoveryRetryDelay
	alertRetryDelays = nil
	recoveryRetryDelay = 20 * time.Millisecond
	t.Cleanup(func() { alertRetryDelays, recoveryRetryDelay = old, oldDelay })
}

// TestDeliveryOutcomeClassification: the per-provider classification and the
// any-success fold. Old code collapsed all of these to a bare false.
func TestDeliveryOutcomeClassification(t *testing.T) {
	noRetrySleep(t)
	withPlainTransport(t, func() {
		s200, _ := statusServer(t, 200)
		s401, _ := statusServer(t, 401)
		s404, _ := statusServer(t, 404)
		s302, _ := statusServer(t, 302)
		s500, _ := statusServer(t, 500)
		s429, _ := statusServer(t, 429)
		cases := []struct {
			name string
			urls map[string]string
			want deliveryOutcome
		}{
			{"none configured", nil, deliveryOK},
			{"200", map[string]string{"discord": s200.URL}, deliveryOK},
			{"401 permanent", map[string]string{"discord": s401.URL}, deliveryPermanent},
			{"404 permanent", map[string]string{"discord": s404.URL}, deliveryPermanent},
			{"redirect permanent", map[string]string{"discord": s302.URL}, deliveryPermanent},
			{"500 retryable", map[string]string{"discord": s500.URL}, deliveryRetryable},
			{"429 retryable", map[string]string{"discord": s429.URL}, deliveryRetryable},
			{"all permanent", map[string]string{"discord": s401.URL, "google_chat": s404.URL}, deliveryPermanent},
			{"permanent + transient", map[string]string{"discord": s401.URL, "google_chat": s500.URL}, deliveryRetryable},
			{"any-success beats permanent", map[string]string{"discord": s401.URL, "google_chat": s200.URL}, deliveryOK},
			{"any-success beats transient", map[string]string{"discord": s500.URL, "google_chat": s200.URL}, deliveryOK},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				db := fcDB(t)
				fcProviders(t, db, tc.urls)
				pw := NewProbeWorker(db)
				if got := pw.sendWebhook("id", "n", "10.0.0.1", "up", "error", 0, false); got != tc.want {
					t.Fatalf("outcome = %v, want %v", got, tc.want)
				}
			})
		}
	})
}

// TestShouldRetryDeliveryGate: retries only on Retryable and never once
// stopCtx is cancelled.
func TestShouldRetryDeliveryGate(t *testing.T) {
	pw := NewProbeWorker(nil)
	if !pw.shouldRetryDelivery(deliveryRetryable) {
		t.Fatal("retryable on a live worker must retry")
	}
	if pw.shouldRetryDelivery(deliveryOK) || pw.shouldRetryDelivery(deliveryPermanent) {
		t.Fatal("OK / permanent must never retry")
	}
	pw.StopAlerts()
	if pw.shouldRetryDelivery(deliveryRetryable) {
		t.Fatal("no retry once stopCtx is cancelled")
	}
}

// finalRecoveryHarness drives doProbe through the warning->up final
// recovery alert (the doProbe retry path) against one provider answering
// code, and returns the total deliveries after the retry window.
func finalRecoveryHits(t *testing.T, code int) int32 {
	t.Helper()
	var hits *atomic.Int32
	withPlainTransport(t, func() {
		db := newTestDB(t)
		fcSensor(t, db, "m3d", "m3d", "active")
		pw := NewProbeWorker(db)
		var srv *httptest.Server
		srv, hits = statusServer(t, code)
		pw.alertCfg.Store(&alertSettings{
			scope:      "all",
			filter:     map[string]bool{},
			realertMin: 30,
			dests:      []dest{{p: providerList[0], url: srv.URL}},
		})
		if _, err := db.Exec(`UPDATE sensors SET status='warning' WHERE id='m3d'`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO events (sensor_id, ts, from_status, to_status, note)
			VALUES ('m3d', ?, 'error', 'warning', 'error -> warning')`,
			store.FormatTS(time.Now().UTC().Add(-time.Minute))); err != nil {
			t.Fatal(err)
		}
		pw.sensors["m3d"] = &ProbeState{id: "m3d"}
		old := pw.probe
		defer func() { pw.probe = old }()
		pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
			return probeOutcome{rttMs: 1}
		}
		c := sensorConfig{id: "m3d", sk: sensorSK(t, db, "m3d"), name: "m3d", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 2}
		pw.doProbe(context.Background(), c)
		pw.DrainAlerts(5 * time.Second) // joins the delayed retry too
	})
	return hits.Load()
}

// TestDoProbePermanentFailureNotRetried: a 401 on the only provider is
// delivered once and never re-offered; a 500 (control) is re-offered once.
func TestDoProbePermanentFailureNotRetried(t *testing.T) {
	noRetrySleep(t)
	if got := finalRecoveryHits(t, 401); got != 1 {
		t.Fatalf("401: deliveries = %d, want 1 (a permanent refusal must not be re-offered)", got)
	}
	if got := finalRecoveryHits(t, 500); got != 2 {
		t.Fatalf("500 control: deliveries = %d, want 2 (one transient retry)", got)
	}
}

// TestMaybeRealertPermanentFailureNotBackdated: after a permanent refusal the
// re-alert stays on the realert_min cadence — scheduleAlertRetry's ~1-minute
// backdate (the lockout loop) must not run. Transient control IS backdated.
func TestMaybeRealertPermanentFailureNotBackdated(t *testing.T) {
	noRetrySleep(t)
	run := func(code int) time.Time {
		var last time.Time
		withPlainTransport(t, func() {
			db := fcDB(t)
			fcSensor(t, db, "m3r", "m3r", "active")
			srv, _ := statusServer(t, code)
			fcProviders(t, db, map[string]string{"discord": srv.URL})
			pw := NewProbeWorker(db)
			pw.alertMemMu.Lock()
			pw.alertMem = map[string]alertMemEntry{"m3r": {status: "error", ts: time.Now().UTC().Add(-3 * time.Hour)}}
			pw.alertMemMu.Unlock()
			pw.maybeRealert(context.Background(), sensorConfig{id: "m3r", name: "m3r", target: "10.0.0.1"}, "error", 0)
			pw.DrainAlerts(5 * time.Second)
			pw.alertMemMu.Lock()
			last = pw.alertMem["m3r"].ts
			pw.alertMemMu.Unlock()
		})
		return last
	}
	if ts := run(401); time.Since(ts) > time.Minute {
		t.Fatalf("permanent failure: alert stamp backdated to %v ago — it would re-fire in ~1 minute", time.Since(ts))
	}
	if ts := run(500); time.Since(ts) < 10*time.Minute {
		t.Fatalf("transient control: stamp not backdated (%v ago) — the quick retry must still be scheduled", time.Since(ts))
	}
}

// TestStormSummaryPermanentFailureNotRetried: a permanent refusal drops the
// coalesced summary instead of re-offering it (the transient control is
// TestStormSummaryTotalFailureRetriesOnce).
func TestStormSummaryPermanentFailureNotRetried(t *testing.T) {
	noRetrySleep(t)
	withPlainTransport(t, func() {
		db := newTestDB(t)
		pw := NewProbeWorker(db)
		defer pw.StopAlerts()
		srv, hits := statusServer(t, 403)
		_ = db.SetSetting("google_chat_url", srv.URL)
		pw.reloadAlertSettings()
		pw.mu.Lock()
		pw.sensors["p0"] = &ProbeState{id: "p0", lastStatus: "error"}
		pw.mu.Unlock()
		pw.deliverStormSummary([]stormEntry{{id: "p0", name: "p0", target: "127.0.0.1", oldState: "up", state: "error"}}, stormDirOutage, false)
		pw.DrainAlerts(5 * time.Second)
		time.Sleep(150 * time.Millisecond) // > recoveryRetryDelay*1.5: a retry would have landed
		if got := hits.Load(); got != 1 {
			t.Fatalf("summary deliveries = %d, want 1 (no retry after a permanent 403)", got)
		}
	})
}

// ---- consolidated from alert_gate_drop_test.go ----

// Regression tests for the alert-gate enqueue fix:
// enqueueAlert must DROP (return false) when the sensor's 8-slot FIFO is
// full instead of blocking while holding the GLOBAL alertMu. A blocking
// send under that lock stalled every other sensor's enqueue AND every idle
// consumer's exit check behind one stuck sensor for up to ~5 minutes during
// provider degradation. sendWebhook must also abort its <-done wait when
// stopCtx is cancelled, so a caller whose job never runs releases its
// alertWG count and DrainAlerts can finish.

// fillGateFull parks the consumer on a blocking job 1, then fills the
// 8-slot buffer with 7 more no-op jobs: the 10th enqueue finds the buffer
// full. It returns the release channel (close it to unblock the consumer)
// and asserts the 8 accepted enqueues.
func fillGateFull(t *testing.T, pw *ProbeWorker) (release chan struct{}) {
	t.Helper()
	release = make(chan struct{})
	started := make(chan struct{})
	if !pw.enqueueAlert("s1", func() { close(started); <-release }) {
		t.Fatal("job 1 dropped unexpectedly (buffer was empty)")
	}
	<-started // consumer has dequeued job 1 and is blocked inside it; buffer is empty
	for i := 2; i <= 9; i++ {
		if !pw.enqueueAlert("s1", func() {}) {
			t.Fatalf("job %d dropped unexpectedly (buffer should have room)", i)
		}
	}
	return release
}

// TestEnqueueAlertDropsWhenFull pins the core fix: with the 8-slot buffer
// full, enqueueAlert returns false immediately instead of blocking on
// `ch <- job` while holding alertMu. A blocking send would time out
// this test on the
// 10th enqueue (the send never completes because the consumer is
// parked on job 1).
func TestEnqueueAlertDropsWhenFull(t *testing.T) {
	pw := NewProbeWorker(nil)
	release := fillGateFull(t, pw)
	defer close(release)

	done := make(chan bool, 1)
	go func() { done <- pw.enqueueAlert("s1", func() {}) }()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("10th job was accepted into a full buffer (want drop, got accept)")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("enqueueAlert blocked on a full buffer — it must drop, not block")
	}
}

// TestSendWebhookAbortsOnStop pins the shutdown escape: a sendWebhook whose
// job is queued behind a blocked job must release its caller (and thus its
// alertWG count) when stopCtx is cancelled, instead of parking on <-done for
// the full DrainAlerts backstop. A plain `return <-done` would
// time out this test because the blocked job 1 is not stopCtx-aware.
func TestSendWebhookAbortsOnStop(t *testing.T) {
	pw := NewProbeWorker(nil)
	release := fillGateFull(t, pw)
	defer close(release)

	done := make(chan deliveryOutcome, 1)
	go func() { done <- pw.sendWebhook("s1", "n", "127.0.0.1", "up", "error", 0, false) }()
	// Shutdown begins: the <-done wait must abort, not run the full backstop.
	pw.StopAlerts()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("sendWebhook did not abort on stopCtx — parked on <-done (leaks its alertWG count)")
	}
}

// ---- consolidated from alert_gate_idle_test.go ----

// setAlertGateIdle shrinks the consumer's idle-exit window on the worker
// a test drives. The window is a ProbeWorker field, so the shrink is
// per-worker — no global swap, no restore.
func setAlertGateIdle(pw *ProbeWorker, d time.Duration) {
	pw.alertGateIdle = d
}

// gateEntry reports whether id currently has an alert gate registered.
func gateEntry(pw *ProbeWorker, id string) bool {
	pw.alertMu.Lock()
	defer pw.alertMu.Unlock()
	_, ok := pw.alertOrderGates[id]
	return ok
}

// waitGateGone polls until id's gate is gone. In these tests Remove is
// never called, and the ONLY thing that drops the entry is the consumer
// itself — as its last act, under alertMu, immediately before returning
// — so a gone entry proves the consumer goroutine has exited.
func waitGateGone(t *testing.T, pw *ProbeWorker, id string, deadline time.Duration) {
	t.Helper()
	by := time.Now().Add(deadline)
	for time.Now().Before(by) {
		if !gateEntry(pw, id) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("gate for %q still registered after %s (consumer did not exit on idle)", id, deadline)
}

// TestAlertGateIdleExits pins the idle-exit: a "for job :=
// range ch" consumer lives forever — Remove drops the map entry, the
// channel is never closed (a closed-channel send would panic an in-flight
// sendWebhook), so one goroutine would leak per deleted sensor for the
// process lifetime. The consumer therefore reaps itself after its alertGateIdle
// with an empty queue, and in this test (no Remove call) the ONLY thing
// that can drop the entry is the exiting consumer.
func TestAlertGateIdleExits(t *testing.T) {
	pw := NewProbeWorker(nil)
	setAlertGateIdle(pw, 30*time.Millisecond)

	pw.enqueueAlert("s1", func() {})
	waitGateGone(t, pw, "s1", 2*time.Second)
}

// TestAlertGateIdleRecycles: a quiet sensor's consumer is recycled, and
// the NEXT alert re-creates the gate and is delivered — idle exit must
// not make the sensor deaf.
func TestAlertGateIdleRecycles(t *testing.T) {
	pw := NewProbeWorker(nil)
	setAlertGateIdle(pw, 30*time.Millisecond)

	got := make(chan int, 8)
	pw.enqueueAlert("s1", func() { got <- 1 })
	select {
	case v := <-got:
		if v != 1 {
			t.Fatalf("job 1 delivered as %d", v)
		}
	case <-time.After(time.Second):
		t.Fatal("job 1 not delivered")
	}
	waitGateGone(t, pw, "s1", 2*time.Second)

	pw.enqueueAlert("s1", func() { got <- 2 })
	select {
	case v := <-got:
		if v != 2 {
			t.Fatalf("job 2 delivered as %d", v)
		}
	case <-time.After(time.Second):
		t.Fatal("job 2 not delivered after gate recycle (sensor went deaf)")
	}
}

// TestAlertGateBusyKeepsConsumer: a job queued behind a blocked one must
// keep the consumer alive across an idle fire — the exit check only
// passes on an EMPTY queue, so a non-empty queue at fire time resets the
// timer and both jobs get delivered, in order.
func TestAlertGateBusyKeepsConsumer(t *testing.T) {
	pw := NewProbeWorker(nil)
	setAlertGateIdle(pw, 30*time.Millisecond)

	release := make(chan struct{})
	got := make(chan int, 4)
	pw.enqueueAlert("s1", func() { <-release; got <- 1 })
	pw.enqueueAlert("s1", func() { got <- 2 })

	// Let the idle timer fire at least once while job 1 blocks with job 2
	// queued (the consumer is inside job(), not in its select — the fired
	// timer value is drained by the post-job reset).
	time.Sleep(150 * time.Millisecond)
	close(release)

	for i := 1; i <= 2; i++ {
		select {
		case v := <-got:
			if v != i {
				t.Fatalf("delivery %d = %d (out of order)", i, v)
			}
		case <-time.After(time.Second):
			t.Fatalf("job %d not delivered (consumer reaped a non-empty queue?)", i)
		}
	}
}

// TestAlertGateSendAfterIdleExit: a send that lands AFTER the consumer
// has exited must create a fresh gate and be delivered. The locked
// enqueue makes "send into an orphaned buffer" impossible: the map
// read and the send are one critical section, and the consumer's
// exit check runs under the same lock.
func TestAlertGateSendAfterIdleExit(t *testing.T) {
	pw := NewProbeWorker(nil)
	setAlertGateIdle(pw, 30*time.Millisecond)

	pw.enqueueAlert("s1", func() {})
	waitGateGone(t, pw, "s1", 2*time.Second)

	got := make(chan int, 1)
	pw.enqueueAlert("s1", func() { got <- 7 })
	select {
	case v := <-got:
		if v != 7 {
			t.Fatalf("job delivered as %d", v)
		}
	case <-time.After(time.Second):
		t.Fatal("post-exit send was orphaned (dropped alert)")
	}
}

// TestAlertGateFIFOOrder: the FIFO invariant under the current consumer shape —
// a sensor's alerts are delivered strictly in launch order, even when the
// enqueue fills the 8-slot buffer.
func TestAlertGateFIFOOrder(t *testing.T) {
	pw := NewProbeWorker(nil)
	setAlertGateIdle(pw, 30*time.Millisecond)

	const n = 8
	got := make(chan int, n)
	var wg sync.WaitGroup
	for i := 1; i <= n; i++ {
		i := i
		wg.Add(1)
		pw.enqueueAlert("s1", func() {
			got <- i
			wg.Done()
		})
	}
	for i := 1; i <= n; i++ {
		select {
		case v := <-got:
			if v != i {
				t.Fatalf("delivery %d = %d (FIFO order broken)", i, v)
			}
		case <-time.After(time.Second):
			t.Fatalf("job %d not delivered", i)
		}
	}
	wg.Wait()
}

// ---- consolidated from alert_gate_stop_spin_test.go ----

// m7 (2026-12-10 review): after stopCtx cancels, alertGateConsumer must drain
// its queued jobs BEFORE taking alertMu — otherwise the always-ready stop arm
// is picked at random, locks alertMu, sees queued jobs and spins. Pinned
// deterministically: hold alertMu, and require the queued jobs to run anyway
// (the old shape parks on alertMu with the queue undrained half the time per
// trial; 24 trials make a false pass ~6e-8).
func TestAlertGateConsumerDrainsBeforeLockingOnStop(t *testing.T) {
	for trial := 0; trial < 24; trial++ {
		pw := NewProbeWorker(nil)
		ch := make(chan func(), 8)
		var ran atomic.Int32
		for i := 0; i < 3; i++ {
			ch <- func() { ran.Add(1) }
		}
		pw.StopAlerts() // stopCtx cancelled: the stop arm is permanently ready

		pw.alertMu.Lock()
		exited := make(chan struct{})
		go func() {
			pw.alertGateConsumer("m7", ch, time.Hour)
			close(exited)
		}()
		deadline := time.Now().Add(2 * time.Second)
		for ran.Load() < 3 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		got := ran.Load()
		pw.alertMu.Unlock()
		if got != 3 {
			t.Fatalf("trial %d: only %d/3 queued jobs ran while alertMu was held — the consumer locks alertMu before draining (spin shape)", trial, got)
		}
		select {
		case <-exited:
		case <-time.After(2 * time.Second):
			t.Fatalf("trial %d: consumer did not exit after the drain", trial)
		}
	}
}

// ---- consolidated from alert_state_hotpath_test.go ----

// setAlertState must use the capped probe-write handle and must not
// stamp alertMem for deleted sensors; maybeRealert must not leave
// alertMem cold on cache miss (a SQLite SELECT per tick), and must reset
// the re-alert clock on a missing row only, not on ANY db error.

// TestSetAlertStateRoutesCappedProbeHandle: setAlertState is on the probe
// hot path (doProbe, maybeRealert), so its write must run on the capped
// probe-write handle (ProbeExecContext, busy_timeout =
// store.ProbeWriteTimeout), not the main pool (busy_timeout 15s) — a
// stalled writer must park the sensor loop for the cap, not 8s + 15s.
// Close ONLY the main pool: a write routed to the main pool fails, one on
// the probe handle succeeds.
func TestSetAlertStateRoutesCappedProbeHandle(t *testing.T) {
	dir := t.TempDir()
	db, err := store.NewStore(filepath.Join(dir, "probe-handle.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	const id = "s-probehdl"
	fcSensor(t, db, id, "probehdl", "active")
	pw := NewProbeWorker(db)

	// Close ONLY the main pool; the probe handle stays open.
	if err := db.DB.Close(); err != nil {
		t.Fatal(err)
	}

	pw.setAlertState(context.Background(), id, "error", time.Now().UTC())

	pw.alertMemMu.Lock()
	_, ok := pw.alertMem[id]
	pw.alertMemMu.Unlock()
	if !ok {
		t.Fatal("setAlertState did not stamp alertMem — the write must route the capped probe handle, not the (closed) main pool")
	}

	// The durable row landed (verified on a fresh raw connection to the
	// same file).
	raw, err := sql.Open("sqlite", filepath.Join(dir, "probe-handle.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var status string
	if err := raw.QueryRow(`SELECT status FROM alert_state WHERE sensor_id = ?`, id).Scan(&status); err != nil {
		t.Fatalf("no durable alert_state row after setAlertState: %v", err)
	}
	if status != "error" {
		t.Fatalf("durable status = %q, want %q", status, "error")
	}
}

// TestSetAlertStateDeletedSensorNoMemGhost: a guarded upsert that matches
// no sensor row (concurrent delete) writes nothing (RowsAffected = 0) and
// must NOT stamp the in-memory copy — an unconditional stamp would
// leave a ghost alertMem entry for a deleted sensor.
func TestSetAlertStateDeletedSensorNoMemGhost(t *testing.T) {
	db := fcDB(t)
	pw := NewProbeWorker(db)
	const id = "s-ghost" // no sensor row

	pw.setAlertState(context.Background(), id, "error", time.Now().UTC())

	pw.alertMemMu.Lock()
	_, ok := pw.alertMem[id]
	pw.alertMemMu.Unlock()
	if ok {
		t.Fatal("ghost alertMem entry for a sensor with no sensors row (RowsAffected=0 must not stamp)")
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM alert_state WHERE sensor_id = ?`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("alert_state rows for the missing sensor = %d, want 0", n)
	}

	// Positive control: a live sensor stamps both the durable row and
	// memory.
	fcSensor(t, db, "s-real", "real", "active")
	pw.setAlertState(context.Background(), "s-real", "error", time.Now().UTC())
	pw.alertMemMu.Lock()
	_, ok = pw.alertMem["s-real"]
	pw.alertMemMu.Unlock()
	if !ok {
		t.Fatal("live sensor: alertMem entry missing, want stamped")
	}
}

// TestMaybeRealertPopulatesAlertMemOnCacheMiss: with a COLD alertMem and a
// durable row (same status, ts inside the re-alert interval), the first
// tick performs one SELECT and STAMPS the in-memory copy, and steady
// ticks hit zero SELECTs. Early-return paths that never write
// would leave a cold process re-querying SQLite
// on every tick for the whole re-alert interval.
func TestMaybeRealertPopulatesAlertMemOnCacheMiss(t *testing.T) {
	db := fcDB(t)
	const id = "s-coldmem"
	fcSensor(t, db, id, "coldmem", "active")
	if _, err := db.Exec(`INSERT INTO alert_state (sensor_id, status, last_ts) VALUES (?, 'error', ?)`, id, store.Now()); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(db)

	lookups := 0
	orig := alertStateSelect
	t.Cleanup(func() { alertStateSelect = orig })
	alertStateSelect = func(ctx context.Context, db *store.Store, id string) (string, string, error) {
		lookups++
		return orig(ctx, db, id)
	}

	c := sensorConfig{id: id, name: "coldmem"}
	pw.maybeRealert(context.Background(), c, "error", 0)
	if lookups != 1 {
		t.Fatalf("cold tick did %d lookups, want 1", lookups)
	}
	pw.alertMemMu.Lock()
	_, inMem := pw.alertMem[id]
	pw.alertMemMu.Unlock()
	if !inMem {
		t.Fatal("cold-cache read did not populate alertMem — steady ticks will re-query SQLite every tick")
	}
	before := lookups
	pw.maybeRealert(context.Background(), c, "error", 0)
	pw.maybeRealert(context.Background(), c, "error", 0)
	if lookups != before {
		t.Fatalf("steady ticks did %d alert_state lookups, want 0 (the cache never warmed)", lookups-before)
	}
}

// TestMaybeRealertTransientDBErrorDoesNotSeed: a TRANSIENT db error from
// the alert_state read (BUSY, I/O, deadline) must NOT seed alert_state
// with "now" — treating every error like a missing row would
// reset the re-alert clock, suppressing an imminent re-alert. Only
// sql.ErrNoRows (a genuinely missing row) seeds.
func TestMaybeRealertTransientDBErrorDoesNotSeed(t *testing.T) {
	db := fcDB(t)
	const id = "s-transient"
	fcSensor(t, db, id, "transient", "active")
	pw := NewProbeWorker(db)

	orig := alertStateSelect
	t.Cleanup(func() { alertStateSelect = orig })
	alertStateSelect = func(ctx context.Context, db *store.Store, id string) (string, string, error) {
		return "", "", errors.New("SQLITE_BUSY (transient)")
	}
	c := sensorConfig{id: id, name: "transient"}
	pw.maybeRealert(context.Background(), c, "error", 0)

	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM alert_state WHERE sensor_id = ?`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("transient db error seeded alert_state (%d rows) — only a missing row may seed", n)
	}
	pw.alertMemMu.Lock()
	_, inMem := pw.alertMem[id]
	pw.alertMemMu.Unlock()
	if inMem {
		t.Fatal("transient db error stamped alertMem — the durable row must stay authoritative")
	}

	// Positive control: a genuine missing row (sql.ErrNoRows) DOES seed.
	alertStateSelect = orig
	pw.maybeRealert(context.Background(), c, "error", 0)
	if err := db.QueryRow(`SELECT COUNT(*) FROM alert_state WHERE sensor_id = ?`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("missing row did not seed alert_state (rows=%d, want 1)", n)
	}
}

// ---- consolidated from alert_state_test.go ----

// TestSensorDeleteCascadesAlertState pins the schema-level cascade:
// probes, events, sensor_tags and alert_state all declare
// ON DELETE CASCADE, and store.NewStore enables
// foreign_keys(1) on every connection — so the single DELETE FROM
// sensors in handleSensorByID cleans up all child rows atomically and
// no orphan rows remain. If this fails, the "no orphan rows" invariant
// is broken.
func TestSensorDeleteCascadesAlertState(t *testing.T) {
	db := fcDB(t)
	const id = "s-cascade"
	fcSensor(t, db, id, "cascade", "active")
	fcProbe(t, db, id, time.Now().UTC(), 12.5)
	if _, err := db.Exec(`INSERT INTO events (sensor_id, ts, from_status, to_status) VALUES (?, ?, 'up', 'down')`, id, store.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO sensor_tags (sensor_id, tag) VALUES (?, 't')`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO alert_state (sensor_id, status, last_ts) VALUES (?, 'error', ?)`, id, store.Now()); err != nil {
		t.Fatal(err)
	}
	// Capture the surrogate key BEFORE the delete: post-migration-14 the
	// probes table is keyed on sk, so the cascade check for probes must use
	// the captured key (the id subquery would be empty after the delete).
	var sk int64
	if err := db.QueryRow(`SELECT sk FROM sensors WHERE id = ?`, id).Scan(&sk); err != nil {
		t.Fatal(err)
	}
	res, err := db.Exec(`DELETE FROM sensors WHERE id = ?`, id)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("RowsAffected = %d, want 1", n)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk = ?`, sk).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("probes rows for deleted sensor = %d, want 0 (ON DELETE CASCADE)", n)
	}
	for _, table := range []string{"events", "sensor_tags", "alert_state"} {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM `+table+` WHERE sensor_id = ?`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("%s rows for deleted sensor = %d, want 0 (ON DELETE CASCADE)", table, n)
		}
	}
}

// TestSetAlertStateDeletedSensorNoResurrection pins the setAlertState
// guard: alert state is never re-created for a
// deleted sensor — even on a connection with FK enforcement OFF (bare
// sql.Open, no pragmas), where a plain INSERT would have created
// the orphan row the guard prevents. The guard is the SELECT inside
// the upsert itself, not the alert_state FK.
func TestSetAlertStateDeletedSensorNoResurrection(t *testing.T) {
	raw, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "raw.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	dbStore := store.NewStoreForTest(raw, raw)
	if err := dbStore.InitSchema(); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(dbStore)
	const id = "s-gone"
	if _, err := raw.Exec(`INSERT INTO sensors (id,name,target,type,interval_s,timeout_ms,loss_warn,down_after,spike_mult,state,status,created_at)
		VALUES (?,?,'10.0.0.2','icmp',60,1000,25,2,5,'active','up',?)`, id, "gone", store.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO alert_state (sensor_id, status, last_ts) VALUES (?, 'error', ?)`, id, store.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`DELETE FROM sensors WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	// Precondition: with FK off the child row SURVIVES the delete —
	// this is exactly the state a plain INSERT would have
	// resurrected on top of.
	var n int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM alert_state WHERE sensor_id = ?`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("precondition: alert_state rows = %d, want 1 (FK off: no cascade)", n)
	}
	// An in-flight alert for the deleted sensor must not touch state:
	// the surviving row keeps its existing status (a plain INSERT would
	// have hit ON CONFLICT and updated it).
	pw.setAlertState(context.Background(), id, "down", time.Now().UTC())
	var status string
	if err := raw.QueryRow(`SELECT status FROM alert_state WHERE sensor_id = ?`, id).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "error" {
		t.Fatalf("deleted sensor status = %q, want %q (untouched)", status, "error")
	}
	if err := raw.QueryRow(`SELECT COUNT(*) FROM alert_state WHERE sensor_id = ?`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("alert_state rows after setAlertState(deleted) = %d, want 1 (no resurrection)", n)
	}
	// Positive control: for a live sensor the guarded upsert behaves
	// exactly like an unguarded upsert — insert, then update on conflict.
	const live = "s-live"
	if _, err := raw.Exec(`INSERT INTO sensors (id,name,target,type,interval_s,timeout_ms,loss_warn,down_after,spike_mult,state,status,created_at)
		VALUES (?,?,'10.0.0.3','icmp',60,1000,25,2,5,'active','up',?)`, live, "live", store.Now()); err != nil {
		t.Fatal(err)
	}
	pw.setAlertState(context.Background(), live, "down", time.Now().UTC())
	pw.setAlertState(context.Background(), live, "error", time.Now().UTC())
	if err := raw.QueryRow(`SELECT status FROM alert_state WHERE sensor_id = ?`, live).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "error" {
		t.Fatalf("live sensor status = %q, want %q (upsert)", status, "error")
	}
	if err := raw.QueryRow(`SELECT COUNT(*) FROM alert_state WHERE sensor_id = ?`, live).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("live sensor alert_state rows = %d, want 1", n)
	}
}

// TestSetAlertStateWriteFailureDoesNotStampMemory pins the no-stamp-on-failure contract:
// a FAILED alert_state upsert is logged and returns WITHOUT stamping the
// in-memory copy, so the durable row stays authoritative and the next tick's
// maybeRealert cache-misses, re-reads the stale row, sees the mismatch, and
// retries the write. The old `_, _ =` stamped memory on failure too: memory
// then said "stamped now" while the durable row stayed stale, and every
// restart re-read the stale row — silently resetting re-alert timing with
// nothing in the log.
func TestSetAlertStateWriteFailureDoesNotStampMemory(t *testing.T) {
	db := fcDB(t)
	const id = "s-writefail"
	fcSensor(t, db, id, "writefail", "active")
	pw := NewProbeWorker(db)

	// Positive control: a healthy write stamps both the durable row and the
	// in-memory copy.
	pw.setAlertState(context.Background(), id, "error", time.Now().UTC())
	pw.alertMemMu.Lock()
	_, inMem := pw.alertMem[id]
	pw.alertMemMu.Unlock()
	if !inMem {
		t.Fatal("healthy write: alertMem entry missing, want stamped")
	}

	// Close the store: every subsequent Exec fails (fcDB's cleanup close is
	// idempotent).
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	// A failed upsert must NOT stamp memory: the pre-failure entry (the
	// durable row's mirror) stays, so the next tick re-reads and retries.
	pw.setAlertState(context.Background(), id, "up", time.Now().UTC())
	pw.alertMemMu.Lock()
	entry, ok := pw.alertMem[id]
	pw.alertMemMu.Unlock()
	if !ok {
		t.Fatal("alertMem entry vanished after failed write, want the pre-failure entry retained")
	}
	if entry.status != "error" {
		t.Fatalf("failed write stamped memory: status = %q, want %q (pre-failure value)", entry.status, "error")
	}
}

// ---- consolidated from alerts_error_retry_m13_test.go ----

// M13 regression pins: a failed INITIAL up->error alert must be retried once,
// independent of realert_min. The recovery direction has scheduleRecoveryRetry;
// the error direction used to route through scheduleAlertRetry, which no-ops
// when realert_min==0 ("alert once only"), silently losing the outage alert on
// any brief egress failure. scheduleErrorRetry is the dedicated one-shot retry
// (it never reads realert_min).

// setRealertMin pins the re-alert interval (0 = "alert once only") in the DB
// and reloads the worker's settings snapshot so realertMin() sees it.
func setRealertMin(t *testing.T, db *store.Store, pw *ProbeWorker, mins int) {
	t.Helper()
	if err := db.SetSetting("realert_min", strconv.Itoa(mins)); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
}

// TestDroppedErrorAlertIsRetriedAtZeroRealertMin pins the fix: with
// realert_min==0 and the sensor's FIFO full (a dropped sendAlert),
// scheduleErrorRetry must land the outage alert once the queue drains. Under
// the old path (scheduleAlertRetry) this delivery never happens at realert_min=0.
func TestDroppedErrorAlertIsRetriedAtZeroRealertMin(t *testing.T) {
	withPlainTransport(t, func() {
		withRecoveryRetryDelay(t, 50*time.Millisecond, func() {
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "s1")
			setRealertMin(t, db, pw, 0) // the M13 trap: "alert once only"

			release := fillGateFull(t, pw)
			if pw.sendAlert("s1", "s1", "127.0.0.1", "up", "error", 1.0) == deliveryOK {
				t.Fatal("error sendAlert must report failure on a full FIFO")
			}

			pw.scheduleErrorRetry("s1", "s1", "127.0.0.1", "up", "error", 1.0)
			close(release) // drain the parked queue so the retry's job can run
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 's1'`); err != nil {
				t.Fatal(err)
			}

			deadline := time.Now().Add(2 * time.Second)
			var n int
			for {
				n = len(getBodies())
				if n >= 1 || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if n != 1 {
				t.Fatalf("error deliveries after retry = %d, want 1 (dropped outage alert never retried at realert_min=0)", n)
			}
			pw.DrainAlerts(2 * time.Second)
			if n := len(getBodies()); n != 1 {
				t.Fatalf("error deliveries after drain = %d, want exactly 1 (one retry, no loop)", n)
			}
		})
	})
}

// TestErrorRetrySkippedWhenSensorReflapped pins the fire-time guard: a sensor
// that recovered to up during the delay must NOT get a stale "down" line — the
// fresh recovery owns the chat.
func TestErrorRetrySkippedWhenSensorReflapped(t *testing.T) {
	withPlainTransport(t, func() {
		withRecoveryRetryDelay(t, 100*time.Millisecond, func() {
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "s1")

			pw.scheduleErrorRetry("s1", "s1", "127.0.0.1", "up", "error", 1.0)
			// Recover to up BEFORE the delay fires.
			if _, err := db.Exec(`UPDATE sensors SET status = 'up' WHERE id = 's1'`); err != nil {
				t.Fatal(err)
			}
			time.Sleep(400 * time.Millisecond)
			if n := len(getBodies()); n != 0 {
				t.Fatalf("stale error deliveries after a flap-back to up = %d, want 0", n)
			}
			pw.DrainAlerts(time.Second)
		})
	})
}

// ---- consolidated from alerts_recovery_retry_test.go ----

// Tests for the dropped-recovery retry: when a
// recovery alert's first delivery fails — dropped on a full per-sensor
// FIFO during provider degradation, or every provider down — it must be
// re-offered exactly once after recoveryRetryDelay. The error direction
// self-heals via scheduleAlertRetry + the re-alert tick, but recovery has
// no such path (alert_state is already stamped "up" and maybeRealert only
// runs on sustained-error ticks), so a dropped recovery is lost
// forever and the chat's last word for a recovered sensor stays "error".

// withRecoveryRetryDelay shrinks the retry delay for tests and restores
// the production value afterwards.
func withRecoveryRetryDelay(t *testing.T, d time.Duration, fn func()) {
	t.Helper()
	old := recoveryRetryDelay
	recoveryRetryDelay = d
	defer func() { recoveryRetryDelay = old }()
	fn()
}

// TestDroppedRecoveryAlertIsRetried pins the fix: with the sensor's FIFO
// full (the production provider-degradation shape), the recovery sendAlert
// reports failure, and scheduleRecoveryRetry must land the recovery on the
// same provider once the queue drains.
func TestDroppedRecoveryAlertIsRetried(t *testing.T) {
	withPlainTransport(t, func() {
		withRecoveryRetryDelay(t, 50*time.Millisecond, func() {
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "s1")

			release := fillGateFull(t, pw) // park consumer + fill s1's FIFO
			if pw.sendAlert("s1", "s1", "127.0.0.1", "error", "up", 1.0) == deliveryOK {
				t.Fatal("recovery sendAlert must report failure on a full FIFO")
			}
			if n := len(getBodies()); n != 0 {
				t.Fatalf("deliveries after a dropped sendAlert = %d, want 0", n)
			}

			pw.scheduleRecoveryRetry("s1", "s1", "127.0.0.1", "error", "up", 1.0)
			close(release) // drain the parked queue so the retry's job can run

			// Mirror the engine: the probe loop stamps the new status in
			// the DB before the alert fires — the fire-time guard reads it.
			if _, err := db.Exec(`UPDATE sensors SET status = 'up' WHERE id = 's1'`); err != nil {
				t.Fatal(err)
			}

			deadline := time.Now().Add(2 * time.Second)
			var n int
			for {
				n = len(getBodies())
				if n >= 1 || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if n != 1 {
				t.Fatalf("recovery deliveries after retry = %d, want 1 (dropped recovery never retried)", n)
			}
			pw.DrainAlerts(2 * time.Second)
			if n := len(getBodies()); n != 1 {
				t.Fatalf("recovery deliveries after drain = %d, want exactly 1 (one retry, no loop)", n)
			}
		})
	})
}

// TestRecoveryRetrySkippedWhenSensorReflapped pins the fire-time guard: a
// sensor that fell back into error during the delay must NOT get a stale
// "recovered" line — the fresh error transition owns the chat. The
// per-sensor FIFO orders the queue, not a delayed re-entry, so the guard
// is the only thing keeping the last word correct.
func TestRecoveryRetrySkippedWhenSensorReflapped(t *testing.T) {
	withPlainTransport(t, func() {
		withRecoveryRetryDelay(t, 100*time.Millisecond, func() {
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "s1")

			pw.scheduleRecoveryRetry("s1", "s1", "127.0.0.1", "error", "up", 1.0)
			// Flap back to error BEFORE the delay fires.
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 's1'`); err != nil {
				t.Fatal(err)
			}
			time.Sleep(400 * time.Millisecond)
			pw.DrainAlerts(2 * time.Second)
			if n := len(getBodies()); n != 0 {
				t.Fatalf("deliveries after a flapped recovery retry = %d, want 0", n)
			}
		})
	})
}

// TestRecoveryRetryAbortedByStop pins the shutdown path: a retry pending
// when StopAlerts fires must be released by stopCtx immediately (never
// sleeping out the delay) and must not deliver — shutdown's own summary
// owns the chat.
func TestRecoveryRetryAbortedByStop(t *testing.T) {
	withPlainTransport(t, func() {
		withRecoveryRetryDelay(t, 10*time.Second, func() {
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "s1")

			pw.scheduleRecoveryRetry("s1", "s1", "127.0.0.1", "error", "up", 1.0)
			start := time.Now()
			pw.StopAlerts() // cancels stopCtx; must not wait out the 10s delay
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Fatalf("StopAlerts waited %v with a pending retry; stopCtx must release it", elapsed)
			}
			pw.DrainAlerts(2 * time.Second)
			if n := len(getBodies()); n != 0 {
				t.Fatalf("deliveries after StopAlerts = %d, want 0", n)
			}
		})
	})
}

// TestInFifoRetryBudgetUnderRecoveryRetryDelay pins the alert-retry-budget
// invariant: the per-sensor alert FIFO drains SERIALLY,
// so the worst-case single delivery job bounds the whole 8-slot queue's
// drain, and a degraded provider must not be able to keep the queue full
// past the scheduleRecoveryRetry deadline (recoveryRetryDelay) — a recovery
// dropped at t=0 AND at t=recoveryRetryDelay is lost permanently.
// Worst job = 3 webhook attempts at the shared client's 10s timeout, OR 3
// SMTP attempts at the 15s total transport budget (dial + conversation —
// smtpConnDeadline), plus the in-band delays. Webhook delays are worsted
// with the maxAlertRetryAfter cap (a 429 can ask for it); SMTP has no
// Retry-After — its classification returns 0 — so the fixed delays bound it.
// With the old 60s cap this was 150s/job: 8 jobs ≈ 20 min of drain,
// completions 24/h vs a sustained error sensor's 1/min re-alert arrivals —
// saturation guaranteed. Sabotage: maxAlertRetryAfter = 60s fails this test;
// restoring a separate 10s dial + 15s session budget for SMTP (87s/job)
// fails it too.
func TestInFifoRetryBudgetUnderRecoveryRetryDelay(t *testing.T) {
	const webhookAttempt = 10 * time.Second // webhook.go client Timeout
	if len(alertRetryDelays) != 2 {
		t.Fatalf("alertRetryDelays has %d entries; this budget assumes 3 attempts / 2 in-band delays", len(alertRetryDelays))
	}
	worst := 3*webhookAttempt + max(alertRetryDelays[0], maxAlertRetryAfter) + max(alertRetryDelays[1], maxAlertRetryAfter)
	if worst >= recoveryRetryDelay {
		t.Fatalf("worst in-band delivery job = %v >= recovery retry delay %v: a degraded provider can saturate the 8-slot FIFO past the retry window and permanently drop recovery alerts", worst, recoveryRetryDelay)
	}
	worstSMTP := 3*smtpConnDeadline + alertRetryDelays[0] + alertRetryDelays[1]
	if worstSMTP >= recoveryRetryDelay {
		t.Fatalf("worst in-band SMTP delivery job = %v >= recovery retry delay %v: a degraded relay can saturate the 8-slot FIFO past the retry window and permanently drop recovery alerts", worstSMTP, recoveryRetryDelay)
	}
}

// ---- consolidated from alerts_transport_pin_test.go ----

// --- resolveDestsGet skips an unconfigured provider, keeps the rest ---

// TestResolveDestsGetSkipsEmptyTelegramChatID: a missing telegram_chat_id
// must skip ONLY the telegram provider — the other configured providers
// (google_chat, discord) must still be resolved. (`return nil, err`
// on empty chat_id would abort the whole loop.)
func TestResolveDestsGetSkipsEmptyTelegramChatID(t *testing.T) {
	get := func(k string) (string, error) {
		switch k {
		case "google_chat_enabled":
			return "1", nil
		case "google_chat_url":
			return "https://chat.googleapis.com/v1/spaces/s/messages?key=K", nil
		case "discord_enabled":
			return "1", nil
		case "discord_url":
			return "https://discord.com/api/webhooks/123/abc", nil
		case "telegram_enabled":
			return "1", nil
		case "telegram_url":
			return "https://api.telegram.org/botT/sendMessage", nil
		case "telegram_chat_id":
			return "", nil
		}
		return "", nil
	}
	dests, err := resolveDestsGet(get)
	if err != nil {
		t.Fatalf("resolveDestsGet(empty chat_id) = err %v, want nil", err)
	}
	var kinds []string
	for _, d := range dests {
		kinds = append(kinds, d.p.Kind)
	}
	// Telegram is skipped; google_chat and discord remain.
	if len(kinds) != 2 {
		t.Fatalf("dests = %v, want exactly 2 (google_chat + discord)", kinds)
	}
	for _, k := range kinds {
		if k == "telegram" {
			t.Errorf("telegram must be skipped on empty chat_id, got %v", kinds)
		}
	}
}

// TestResolveDestsGetTelegramReadErrorFailsLoud: a chat_id read ERROR must
// abort the load (fail-loud), not be swallowed into a skip.
func TestResolveDestsGetTelegramReadErrorFailsLoud(t *testing.T) {
	get := func(k string) (string, error) {
		switch k {
		case "google_chat_enabled":
			return "1", nil
		case "google_chat_url":
			return "https://chat.googleapis.com/v1/spaces/s/messages?key=K", nil
		case "telegram_enabled":
			return "1", nil
		case "telegram_url":
			return "https://api.telegram.org/botT/sendMessage", nil
		case "telegram_chat_id":
			return "", errors.New("stub read error")
		}
		return "", nil
	}
	_, err := resolveDestsGet(get)
	if err == nil {
		t.Fatal("resolveDestsGet(read error) = nil, want a fail-loud error")
	}
}

// ---- consolidated from c5_realert_storm_test.go ----

// --- C5: re-alerts ride their OWN storm budget -------------------------
//
// The sustained-outage shape: every sensor in error re-alerts on its own
// cadence (maybeRealert, default 30m). Old code exempted re-alerts from
// storm coalescing entirely (`if !reAlert && !pw.stormAdmit(...)`), so a
// mass sustained outage fanned out N individual deliveries in the same
// window — the queued ones outlived the provider concurrency caps (the
// 10s webhook / 15s SMTP deadlines start BEFORE acquiring MaxConnsPerHost /
// smtpSem), failed, and scheduleAlertRetry backdated them into a
// self-sustaining 60-90s herd. Re-alerts now coalesce into ONE
// "re-alert storm" summary (the realertStorm* twins), WITHOUT burning the
// transition budget — the dedicated budget answers the old exemption's
// stated concern, and the "still error (re-alert)" summary lines answer
// the bogus-"error -> error"-line concern.

// withRealertStormBudget runs fn with the re-alert storm budget shrunk to
// (budget, window), restoring the originals afterwards.
func withRealertStormBudget(t *testing.T, budget int, window time.Duration, fn func()) {
	t.Helper()
	oldBudget, oldWindow := realertStormBudget, realertStormWindow
	realertStormBudget, realertStormWindow = budget, window
	defer func() { realertStormBudget, realertStormWindow = oldBudget, oldWindow }()
	fn()
}

// TestC5RealertStormCoalescesOverBudget: 5 simultaneous re-alerts (the
// mass sustained-outage fan-out) with a re-alert budget of 3... here 2 —
// must produce exactly 2 individual "still error (re-alert)" cards + ONE
// coalesced "re-alert storm" summary carrying the other 3. Under the old
// bypass there is NO summary and 5 individual cards — the pin fails on
// "summaries = 0, want exactly 1".
func TestC5RealertStormCoalescesOverBudget(t *testing.T) {
	withRealertStormBudget(t, 2, 300*time.Millisecond, func() {
		withPlainTransport(t, func() { // loopback httptest vs the SSRF blocklist
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			for i := 0; i < 5; i++ {
				insertStormSensor(t, db, fmt.Sprintf("r%d", i))
			}
			// Mirror the engine: the sensors are in a SUSTAINED error and
			// the probe loop stamps the DB before the alert fires — the
			// flush filter reads currentStatus.
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id IN ('r0','r1','r2','r3','r4')`); err != nil {
				t.Fatalf("set sensors error: %v", err)
			}
			// Fire the five re-alerts exactly the way maybeRealert does:
			// sendRealert (reAlert=true) on launchAlert goroutines.
			for i := 0; i < 5; i++ {
				i := i
				pw.launchAlert(func() {
					pw.sendRealert(fmt.Sprintf("r%d", i), fmt.Sprintf("r%d", i), "127.0.0.1", "error", 0)
				})
			}
			// Poll for the 2 individual cards + 1 summary (the flush lands
			// at window end, AFTER the individual deliveries — same shape
			// as TestStormCoalescing).
			var bodies []string
			deadline := time.Now().Add(3 * time.Second)
			for {
				bodies = getBodies()
				if len(bodies) >= 3 || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			var individual, summaries int
			var summaryBody string
			for _, b := range bodies {
				if strings.Contains(b, "re-alert storm") {
					summaries++
					summaryBody = b
				} else {
					individual++
				}
			}
			if individual != 2 {
				t.Errorf("individual re-alert cards = %d, want 2 (budget); deliveries=%d", individual, len(bodies))
			}
			if summaries != 1 {
				t.Fatalf("re-alert storm summaries = %d (deliveries=%d), want exactly 1 — "+
					"uncoalesced re-alerts fan out N deliveries per window (C5): %q", summaries, len(bodies), bodies)
			}
			if !strings.Contains(summaryBody, "3 sensors still error") {
				t.Errorf("summary must count the 3 coalesced sensors:\n%s", summaryBody)
			}
			// The summary lines carry the re-alert shape, not a bogus
			// "error → error" transition (the old exemption's stated fear).
			if !strings.Contains(summaryBody, ": still error (re-alert) (") {
				t.Errorf("summary must carry re-alert-shaped lines:\n%s", summaryBody)
			}
			if strings.Contains(summaryBody, "error → error") {
				t.Errorf("summary must not render bogus transitions:\n%s", summaryBody)
			}
			// Every sensor appears exactly once across individuals + summary
			// (which 2 got admitted is a goroutine race; the count holds
			// either way).
			for i := 0; i < 5; i++ {
				id := fmt.Sprintf("r%d", i)
				n := 0
				for _, b := range bodies {
					if strings.Contains(b, id) {
						n++
					}
				}
				if n != 1 {
					t.Errorf("sensor %s appears %d times, want exactly 1", id, n)
				}
			}
		})
	})
}

// TestC5RealertBudgetIndependentOfOtherDirections: the dedicated budget
// must not become a shared one. At re-alert budget 0 the re-alert coalesces
// (1 summary), while a fresh transition alert and a fresh recovery alert —
// whose outage/recovery budgets are untouched — still deliver individually.
// If re-alerts rode the outage budget (or everything shared one counter),
// the re-alert would be admitted individually and NO summary would land.
func TestC5RealertBudgetIndependentOfOtherDirections(t *testing.T) {
	withRealertStormBudget(t, 0, 500*time.Millisecond, func() {
		withPlainTransport(t, func() { // loopback httptest vs the SSRF blocklist
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "x0") // re-alert: coalesces at budget 0
			insertStormSensor(t, db, "x1") // transition: must still deliver
			insertStormSensor(t, db, "x2") // recovery: must still deliver
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'x0'`); err != nil {
				t.Fatalf("set x0 error: %v", err)
			}
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'x1'`); err != nil {
				t.Fatalf("set x1 error: %v", err)
			}
			if _, err := db.Exec(`UPDATE sensors SET status = 'up' WHERE id = 'x2'`); err != nil {
				t.Fatalf("set x2 up: %v", err)
			}
			pw.launchAlert(func() { pw.sendRealert("x0", "x0", "127.0.0.1", "error", 0) })
			pw.launchAlert(func() { pw.sendAlert("x1", "x1", "127.0.0.1", "up", "error", 0) })
			pw.launchAlert(func() { pw.sendAlert("x2", "x2", "127.0.0.1", "error", "up", 0) })
			// Poll for 3 deliveries: 1 summary + 2 individuals (the flush
			// lands at window end — poll, same shape as the other pins).
			var bodies []string
			deadline := time.Now().Add(3 * time.Second)
			for {
				bodies = getBodies()
				if len(bodies) >= 3 || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			var summaries, individuals int
			var summaryBody string
			for _, b := range bodies {
				if strings.Contains(b, "re-alert storm") {
					summaries++
					summaryBody = b
				} else {
					individuals++
				}
			}
			if summaries != 1 {
				t.Fatalf("re-alert summaries = %d (deliveries=%d), want 1 (budget 0 coalesces x0): %q", summaries, len(bodies), bodies)
			}
			if individuals != 2 {
				t.Errorf("individual deliveries = %d, want 2 (the x1 transition + x2 recovery must not burn — or be burned by — the re-alert budget)", individuals)
			}
			if !strings.Contains(summaryBody, "x0: still error (re-alert)") {
				t.Errorf("summary must carry the coalesced re-alert line:\n%s", summaryBody)
			}
			// The two individuals are transition/recovery cards, never
			// re-alert cards (x0 was the only re-alert and it coalesced).
			for _, b := range bodies {
				if strings.Contains(b, "re-alert storm") {
					continue
				}
				if strings.Contains(b, "(re-alert)") {
					t.Errorf("x1/x2 must deliver as transition/recovery cards, got a re-alert card:\n%s", b)
				}
			}
		})
	})
}

// TestC5RealertSummaryRendering: the formatter contract for the third
// direction — "re-alert storm" headers and "still <state> (re-alert)"
// lines in all three provider paths, the "still error" count noun, and
// (positive control) the outage/recovery directions render exactly as
// before.
func TestC5RealertSummaryRendering(t *testing.T) {
	entries := []stormEntry{
		{id: "a", name: "nas", target: "https://nas.lan/health", oldState: "error", state: "error"},
	}
	// Markdown (google_chat / discord).
	md := stormSummaryMarkdown(entries, 0, stormDirRealert, false)
	if !strings.Contains(md, "re-alert storm") || !strings.Contains(md, "1 sensors still error") {
		t.Errorf("markdown re-alert header wrong:\n%s", md)
	}
	if !strings.Contains(md, "*nas: still error (re-alert) (https://nas.lan/health)*") {
		t.Errorf("markdown re-alert line wrong:\n%s", md)
	}
	if strings.Contains(md, "error → error") {
		t.Errorf("markdown re-alert line must not render a bogus transition:\n%s", md)
	}
	// HTML (telegram).
	h := stormSummaryHTML(entries, 0, stormDirRealert)
	if !strings.Contains(h, "re-alert storm") || !strings.Contains(h, "nas: still error (re-alert) (https://nas.lan/health)") {
		t.Errorf("HTML re-alert summary wrong:\n%s", h)
	}
	// Plain (SMTP).
	p := stormSummaryPlain(entries, 0, stormDirRealert)
	if !strings.Contains(p, "re-alert storm") || !strings.Contains(p, "nas: still error (re-alert) (https://nas.lan/health)") {
		t.Errorf("plain re-alert summary wrong:\n%s", p)
	}
	if got := stormSummaryCountNoun(stormDirRealert); got != "still error" {
		t.Errorf("re-alert count noun = %q, want %q", got, "still error")
	}
	// Positive control: the outage direction is unchanged — transition
	// lines, "changed state" noun, "alert storm" header.
	mdO := stormSummaryMarkdown(entries, 0, stormDirOutage, false)
	if !strings.Contains(mdO, "alert storm") || !strings.Contains(mdO, "changed state") {
		t.Errorf("outage markdown must be unchanged:\n%s", mdO)
	}
	if !strings.Contains(mdO, "*nas: error → error (https://nas.lan/health)*") {
		t.Errorf("outage markdown transition line changed:\n%s", mdO)
	}
	if got := stormSummaryCountNoun(stormDirOutage); got != "changed state" {
		t.Errorf("outage count noun = %q, want %q", got, "changed state")
	}
	// The recovery direction's noun is unchanged too.
	if got := stormSummaryCountNoun(stormDirRecovery); got != "recovered" {
		t.Errorf("recovery count noun = %q, want %q", got, "recovered")
	}
}

// ---- consolidated from final_recovery_test.go ----

// TestFinalRecoveryAfterPartialRecoveryAlerts pins the final-recovery
// alert: an
// outage that heals THROUGH warning (error -> warning "partial recovery",
// then warning -> up) must end with a final "recovered" alert. Treating
// alertableTransition("warning","up") as false would leave
// the notification channel's last word as "partial recovery (warning)" on a sensor
// that is fully up. The decision reads the durable events log, so the
// distinction survives a process restart between the two transitions.
func TestFinalRecoveryAfterPartialRecoveryAlerts(t *testing.T) {
	withPlainTransport(t, func() {
		db := newTestDB(t)
		fcSensor(t, db, "fr1", "fr1", "active")
		pw := NewProbeWorker(db)
		var hits atomic.Int32
		relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer relay.Close()
		pw.alertCfg.Store(&alertSettings{
			maintenance: false,
			scope:       "all",
			filter:      map[string]bool{},
			realertMin:  30,
			dests:       []dest{{p: providerList[0], url: relay.URL}},
		})
		// The sensor sits in "warning" entered from "error": the durable
		// previous event is the alerted partial recovery.
		if _, err := db.Exec(`UPDATE sensors SET status='warning' WHERE id='fr1'`); err != nil {
			t.Fatalf("set warning: %v", err)
		}
		if _, err := db.Exec(`INSERT INTO events (sensor_id, ts, from_status, to_status, note)
			VALUES ('fr1', ?, 'error', 'warning', 'error -> warning')`,
			store.FormatTS(time.Now().UTC().Add(-time.Minute))); err != nil {
			t.Fatalf("seed previous event: %v", err)
		}
		pw.sensors["fr1"] = &ProbeState{id: "fr1"}
		old := pw.probe
		defer func() { pw.probe = old }()
		pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
			return probeOutcome{rttMs: 1}
		}
		c := sensorConfig{id: "fr1", sk: sensorSK(t, db, "fr1"), name: "fr1", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 2}
		pw.doProbe(context.Background(), c)
		pw.DrainAlerts(5 * time.Second)
		if got := hits.Load(); got != 1 {
			t.Fatalf("relay hits = %d, want 1 (final recovery after an alerted partial recovery must alert)", got)
		}
		var st string
		if err := db.QueryRow(`SELECT status FROM sensors WHERE id='fr1'`).Scan(&st); err != nil {
			t.Fatalf("read status: %v", err)
		}
		if st != "up" {
			t.Fatalf("status = %q, want up", st)
		}
	})
}

// TestWarningFlapRecoveryStaysSilent pins the silent-flap half:
// up -> warning -> up (loss flapping, no error ever) must NOT alert on
// the recovery — the previous event was up -> warning, and warning-only
// movement is dashboard-only in both directions. The pure gate matrix is
// unchanged (alertableTransition("warning","up") stays false); the fix is
// the extra doProbe clause, so this test fails only if the flap case
// starts alerting (a matrix change or a wrong previous-event read).
func TestWarningFlapRecoveryStaysSilent(t *testing.T) {
	withPlainTransport(t, func() {
		db := newTestDB(t)
		fcSensor(t, db, "fr2", "fr2", "active")
		pw := NewProbeWorker(db)
		var hits atomic.Int32
		relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer relay.Close()
		pw.alertCfg.Store(&alertSettings{
			maintenance: false,
			scope:       "all",
			filter:      map[string]bool{},
			realertMin:  30,
			dests:       []dest{{p: providerList[0], url: relay.URL}},
		})
		// Same warning baseline, but the previous event was up -> warning
		// (flapping, never an alerted outage).
		if _, err := db.Exec(`UPDATE sensors SET status='warning' WHERE id='fr2'`); err != nil {
			t.Fatalf("set warning: %v", err)
		}
		if _, err := db.Exec(`INSERT INTO events (sensor_id, ts, from_status, to_status, note)
			VALUES ('fr2', ?, 'up', 'warning', 'up -> warning')`,
			store.FormatTS(time.Now().UTC().Add(-time.Minute))); err != nil {
			t.Fatalf("seed previous event: %v", err)
		}
		if alertableTransition("warning", "up") {
			t.Fatal("precondition: alertableTransition(warning, up) must stay false (the gate matrix is unchanged)")
		}
		pw.sensors["fr2"] = &ProbeState{id: "fr2"}
		old := pw.probe
		defer func() { pw.probe = old }()
		pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
			return probeOutcome{rttMs: 1}
		}
		c := sensorConfig{id: "fr2", sk: sensorSK(t, db, "fr2"), name: "fr2", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 2}
		pw.doProbe(context.Background(), c)
		pw.DrainAlerts(5 * time.Second)
		if got := hits.Load(); got != 0 {
			t.Fatalf("relay hits = %d, want 0 (up -> warning -> up flapping must stay silent)", got)
		}
	})
}

// ---- consolidated from m10_retry_pin_test.go ----

// TestRetryOpenDgramAbortsOnCancel pins M10 (part 1): a cancelled ctx
// aborts the boot-retry loop immediately instead of sleeping through the
// linear backoff — a shutdown during a boot stall must not hang.
func TestRetryOpenDgramAbortsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	start := time.Now()
	_, _, _, err := retryOpenDgram(ctx, func() (dgramState, sendFunc, closeFunc, error) {
		calls++
		cancel() // cancel while the loop is sleeping or re-opening
		return nil, nil, nil, errors.New("transient (test)")
	}, func(error) bool { return false })
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected an error from the aborted retry loop")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("retry loop blocked %v after cancellation; it must return on ctx.Done()", elapsed)
	}
	if calls > 2 {
		t.Fatalf("open called %d times after cancellation; the loop must abort", calls)
	}
}

// TestRetryOpenDgramBailsOnFatal pins M10 (part 2): a non-transient error
// aborts the retry loop immediately — no 10-attempt, 22.5s burn.
func TestRetryOpenDgramBailsOnFatal(t *testing.T) {
	calls := 0
	start := time.Now()
	_, _, _, err := retryOpenDgram(context.Background(), func() (dgramState, sendFunc, closeFunc, error) {
		calls++
		return nil, nil, nil, errors.New("WSAEACCES (test)")
	}, func(error) bool { return true }) // everything is fatal
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected an error from the fatal open")
	}
	if calls != 1 {
		t.Fatalf("open called %d times on a fatal error; it must bail immediately", calls)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("retry loop took %v on a fatal error; it must return at once", elapsed)
	}
}

// TestRetryOpenDgramRecovers pins the transient-failure path: a retry that
// eventually succeeds returns the engine without burning the full budget.
func TestRetryOpenDgramRecovers(t *testing.T) {
	calls := 0
	d, send, closeFn, err := retryOpenDgram(context.Background(), func() (dgramState, sendFunc, closeFunc, error) {
		calls++
		if calls < 3 {
			return nil, nil, nil, errors.New("transient (test)")
		}
		return &fakeDgram{}, nil, func() error { return nil }, nil
	}, func(error) bool { return false })
	_ = send
	_ = closeFn
	if err != nil {
		t.Fatalf("expected recovery after transient failures, got %v", err)
	}
	if calls != 3 {
		t.Fatalf("open called %d times, want 3", calls)
	}
	_ = d
}

type fakeDgram struct{}

func (f *fakeDgram) run(e *Engine) {}
func (f *fakeDgram) stop()         {}

// ---- consolidated from m12_retry_fire_gate_test.go ----

// m12 pins: the UNIFIED fire-time gate (alertRetryMayFire) for both
// delayed alert retries. Pre-fix, scheduleErrorRetry omitted the n9
// routing re-check entirely, and NEITHER retry checked the sensor's
// state: currentStatus read `SELECT status` with no `state = 'active'`
// (and its in-memory fast path could not see state at all), so a sensor
// paused or mid-delete during the 60-90s retry window still received a
// stale alert. The gate reads state+status in ONE query (fail-closed),
// then alertsEnabled, then the CURRENT tags vs the routing scope
// (fail-open, matching n9).

// TestErrorRetrySuppressedByPausedSensor: a sensor PAUSED during the
// retry window (status still 'error') must not receive the stale outage
// line. Pre-fix shape: currentStatus matched on status alone and the
// retry fired.
func TestErrorRetrySuppressedByPausedSensor(t *testing.T) {
	withPlainTransport(t, func() {
		withRecoveryRetryDelay(t, 50*time.Millisecond, func() {
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "s1")
			if _, err := db.Exec(`UPDATE sensors SET state = 'paused', status = 'error' WHERE id = 's1'`); err != nil {
				t.Fatal(err)
			}

			pw.scheduleErrorRetry("s1", "s1", "127.0.0.1", "up", "error", 1.0)
			time.Sleep(400 * time.Millisecond)
			pw.DrainAlerts(time.Second)
			if n := len(getBodies()); n != 0 {
				t.Fatalf("stale error deliveries to a PAUSED sensor = %d, want 0 (the fire-time gate must check state)", n)
			}
		})
	})
}

// TestErrorRetrySuppressedByDeletingSensor: a sensor MID-DELETE during
// the retry window must not receive an alert for a sensor that is on its
// way out (the cascade owns the row's end).
func TestErrorRetrySuppressedByDeletingSensor(t *testing.T) {
	withPlainTransport(t, func() {
		withRecoveryRetryDelay(t, 50*time.Millisecond, func() {
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "s1")
			if _, err := db.Exec(`UPDATE sensors SET state = 'deleting', status = 'error' WHERE id = 's1'`); err != nil {
				t.Fatal(err)
			}

			pw.scheduleErrorRetry("s1", "s1", "127.0.0.1", "up", "error", 1.0)
			time.Sleep(400 * time.Millisecond)
			pw.DrainAlerts(time.Second)
			if n := len(getBodies()); n != 0 {
				t.Fatalf("stale error deliveries to a MID-DELETE sensor = %d, want 0", n)
			}
		})
	})
}

// TestErrorRetrySuppressedByRoutingExclusion is THE asymmetry pin: the
// error direction omitted n9's fire-time routing re-check, so a sensor
// whose tags/scope changed during the delay still got the stale line
// (the recovery direction already re-checked). scope='sensors' with a
// filter that excludes s1 must suppress.
func TestErrorRetrySuppressedByRoutingExclusion(t *testing.T) {
	withPlainTransport(t, func() {
		withRecoveryRetryDelay(t, 50*time.Millisecond, func() {
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "s1")
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 's1'`); err != nil {
				t.Fatal(err)
			}
			if err := db.SetSetting("alert_scope", "sensors"); err != nil {
				t.Fatal(err)
			}
			if err := db.SetSetting("alert_filter", `["other"]`); err != nil {
				t.Fatal(err)
			}
			pw.reloadAlertSettings()

			pw.scheduleErrorRetry("s1", "s1", "127.0.0.1", "up", "error", 1.0)
			time.Sleep(400 * time.Millisecond)
			pw.DrainAlerts(time.Second)
			if n := len(getBodies()); n != 0 {
				t.Fatalf("error deliveries to a routing-EXCLUDED sensor = %d, want 0 (the error direction must re-check routing at fire time like the recovery direction)", n)
			}
		})
	})
}

// TestRecoveryRetrySuppressedByPausedSensor: the state check is symmetric
// across both directions — a paused sensor must not receive a stale
// "recovered" line either.
func TestRecoveryRetrySuppressedByPausedSensor(t *testing.T) {
	withPlainTransport(t, func() {
		withRecoveryRetryDelay(t, 50*time.Millisecond, func() {
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "s1")
			if _, err := db.Exec(`UPDATE sensors SET state = 'paused', status = 'up' WHERE id = 's1'`); err != nil {
				t.Fatal(err)
			}

			pw.scheduleRecoveryRetry("s1", "s1", "127.0.0.1", "error", "up", 1.0)
			time.Sleep(400 * time.Millisecond)
			pw.DrainAlerts(time.Second)
			if n := len(getBodies()); n != 0 {
				t.Fatalf("stale recovery deliveries to a PAUSED sensor = %d, want 0", n)
			}
		})
	})
}

// TestRetryFiresWhenActiveAndInScope is the happy-path control: an ACTIVE
// sensor in newStatus with scope "all" must still get its retry — the
// unified gate must not over-suppress.
func TestRetryFiresWhenActiveAndInScope(t *testing.T) {
	withPlainTransport(t, func() {
		withRecoveryRetryDelay(t, 50*time.Millisecond, func() {
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "s1")
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 's1'`); err != nil {
				t.Fatal(err)
			}

			pw.scheduleErrorRetry("s1", "s1", "127.0.0.1", "up", "error", 1.0)
			deadline := time.Now().Add(2 * time.Second)
			var n int
			for {
				n = len(getBodies())
				if n >= 1 || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if n != 1 {
				t.Fatalf("error deliveries after retry = %d, want 1 (the unified gate must not over-suppress)", n)
			}
			pw.DrainAlerts(2 * time.Second)
			if n := len(getBodies()); n != 1 {
				t.Fatalf("error deliveries after drain = %d, want exactly 1 (one retry, no loop)", n)
			}
		})
	})
}

// TestRetryFiresWhenSensorIsInScopeFilter is the routing positive control:
// scope='sensors' WITH s1 in the filter must fire — brackets the routing
// gate from the other side so a gate that always suppresses cannot pass.
func TestRetryFiresWhenSensorIsInScopeFilter(t *testing.T) {
	withPlainTransport(t, func() {
		withRecoveryRetryDelay(t, 50*time.Millisecond, func() {
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "s1")
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 's1'`); err != nil {
				t.Fatal(err)
			}
			if err := db.SetSetting("alert_scope", "sensors"); err != nil {
				t.Fatal(err)
			}
			if err := db.SetSetting("alert_filter", `["s1"]`); err != nil {
				t.Fatal(err)
			}
			pw.reloadAlertSettings()

			pw.scheduleErrorRetry("s1", "s1", "127.0.0.1", "up", "error", 1.0)
			deadline := time.Now().Add(2 * time.Second)
			var n int
			for {
				n = len(getBodies())
				if n >= 1 || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if n != 1 {
				t.Fatalf("error deliveries for an IN-SCOPE sensor = %d, want 1", n)
			}
			pw.DrainAlerts(2 * time.Second)
		})
	})
}

// TestRetrySuppressedDuringMaintenance is the invariant control for the
// gate's alertsEnabled layer: maintenance mode that began during the
// delay must silence the retry. Both old shapes checked this; the
// unified gate keeps it — this pin is what makes the layer
// sabotage-detectable.
func TestRetrySuppressedDuringMaintenance(t *testing.T) {
	withPlainTransport(t, func() {
		withRecoveryRetryDelay(t, 50*time.Millisecond, func() {
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "s1")
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 's1'`); err != nil {
				t.Fatal(err)
			}
			if err := db.SetSetting("maintenance_mode", "1"); err != nil {
				t.Fatal(err)
			}
			pw.reloadAlertSettings()

			pw.scheduleErrorRetry("s1", "s1", "127.0.0.1", "up", "error", 1.0)
			time.Sleep(400 * time.Millisecond)
			pw.DrainAlerts(time.Second)
			if n := len(getBodies()); n != 0 {
				t.Fatalf("error deliveries during maintenance = %d, want 0", n)
			}
		})
	})
}

// ---- consolidated from m14_alertstate_ctx_test.go ----

// Pins for review m14#5 (residual): the two alert-path reads in
// alerts_state.go carry the caller's ctx, so a shutdown / request cancel
// aborts them instead of waiting on the DB.

// A cancelled ctx must make the events read fail (-> false). The fixture
// is a genuine error -> warning -> up tail, so without ctx threading the
// read succeeds and the answer is true.
func TestFinalRecoveryFromWarningHonoursCancelledCtx(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	fcSensor(t, db, "s1", "s1", "active")
	mustExecN2(t, db, `INSERT INTO events (sensor_id, ts, from_status, to_status) VALUES ('s1', ?, 'error', 'warning')`, store.FormatTS(time.Now().Add(-2*time.Hour)))
	mustExecN2(t, db, `INSERT INTO events (sensor_id, ts, from_status, to_status) VALUES ('s1', ?, 'warning', 'up')`, store.FormatTS(time.Now().Add(-time.Hour)))
	if !pw.finalRecoveryFromWarning(context.Background(), "s1", "warning", "up") {
		t.Fatal("control: live ctx must detect the final recovery")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if pw.finalRecoveryFromWarning(ctx, "s1", "warning", "up") {
		t.Fatal("cancelled ctx: the events read must be aborted (m14#5)")
	}
}

// The alertStateSelect default must pass ctx to the driver, and
// maybeRealert must hand its own ctx to the seam.
func TestAlertStateSelectHonoursCtx(t *testing.T) {
	db := newTestDB(t)
	fcSensor(t, db, "s1", "s1", "active")
	if _, _, err := alertStateSelect(context.Background(), db, "s1"); err == nil || err.Error() == "" {
		t.Fatalf("control: missing row should be sql.ErrNoRows, got %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := alertStateSelect(ctx, db, "s1")
	if err != context.Canceled {
		t.Fatalf("cancelled ctx: err = %v, want context.Canceled (m14#5)", err)
	}

	pw := NewProbeWorker(db)
	type key struct{}
	var got context.Context
	orig := alertStateSelect
	t.Cleanup(func() { alertStateSelect = orig })
	alertStateSelect = func(c context.Context, d *store.Store, id string) (string, string, error) {
		got = c
		return orig(c, d, id)
	}
	want := context.WithValue(context.Background(), key{}, 1)
	pw.maybeRealert(want, sensorConfig{id: "s1", name: "s1"}, "error", 0)
	if got == nil || got.Value(key{}) != 1 {
		t.Fatal("maybeRealert must pass its ctx to the alertStateSelect seam")
	}
}

// ---- consolidated from m1_gate_pin_test.go ----

// TestFinalRecoveryRespectsMaintenanceGate pins the maintenance gate:
// the final recovery
// (warning -> up after an alerted error -> warning) must NOT fire while
// maintenance mode is on. Running finalRecoveryFromWarning outside
// alertGates would send a recovery notification during maintenance.
func TestFinalRecoveryRespectsMaintenanceGate(t *testing.T) {
	withPlainTransport(t, func() {
		db := newTestDB(t)
		fcSensor(t, db, "m1m", "m1m", "active")
		pw := NewProbeWorker(db)
		var hits atomic.Int32
		relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer relay.Close()
		pw.alertCfg.Store(&alertSettings{
			maintenance: true,
			scope:       "all",
			filter:      map[string]bool{},
			realertMin:  30,
			dests:       []dest{{p: providerList[0], url: relay.URL}},
		})
		if _, err := db.Exec(`UPDATE sensors SET status='warning' WHERE id='m1m'`); err != nil {
			t.Fatalf("set warning: %v", err)
		}
		if _, err := db.Exec(`INSERT INTO events (sensor_id, ts, from_status, to_status, note)
			VALUES ('m1m', ?, 'error', 'warning', 'error -> warning')`,
			store.FormatTS(time.Now().UTC().Add(-time.Minute))); err != nil {
			t.Fatalf("seed previous event: %v", err)
		}
		pw.sensors["m1m"] = &ProbeState{id: "m1m"}
		old := pw.probe
		defer func() { pw.probe = old }()
		pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
			return probeOutcome{rttMs: 1}
		}
		c := sensorConfig{id: "m1m", sk: sensorSK(t, db, "m1m"), name: "m1m", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 2}
		pw.doProbe(context.Background(), c)
		pw.DrainAlerts(5 * time.Second)
		if got := hits.Load(); got != 0 {
			t.Fatalf("relay hits = %d, want 0 (maintenance mode must gate final recovery)", got)
		}
	})
}

// TestFinalRecoveryRespectsScopeGate pins the other half of M1: the final
// recovery must not fire for a sensor excluded by alert routing.
func TestFinalRecoveryRespectsScopeGate(t *testing.T) {
	withPlainTransport(t, func() {
		db := newTestDB(t)
		fcSensor(t, db, "m1s", "m1s", "active")
		pw := NewProbeWorker(db)
		var hits atomic.Int32
		relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer relay.Close()
		pw.alertCfg.Store(&alertSettings{
			maintenance: false,
			scope:       "sensors",
			filter:      map[string]bool{"other": true},
			realertMin:  30,
			dests:       []dest{{p: providerList[0], url: relay.URL}},
		})
		if _, err := db.Exec(`UPDATE sensors SET status='warning' WHERE id='m1s'`); err != nil {
			t.Fatalf("set warning: %v", err)
		}
		if _, err := db.Exec(`INSERT INTO events (sensor_id, ts, from_status, to_status, note)
			VALUES ('m1s', ?, 'error', 'warning', 'error -> warning')`,
			store.FormatTS(time.Now().UTC().Add(-time.Minute))); err != nil {
			t.Fatalf("seed previous event: %v", err)
		}
		pw.sensors["m1s"] = &ProbeState{id: "m1s"}
		old := pw.probe
		defer func() { pw.probe = old }()
		pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
			return probeOutcome{rttMs: 1}
		}
		c := sensorConfig{id: "m1s", sk: sensorSK(t, db, "m1s"), name: "m1s", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 2}
		pw.doProbe(context.Background(), c)
		pw.DrainAlerts(5 * time.Second)
		if got := hits.Load(); got != 0 {
			t.Fatalf("relay hits = %d, want 0 (excluded sensor must not alert)", got)
		}
	})
}

// ---- consolidated from m9_shutdown_reap_test.go ----

// m9 pins: shutdown must (a) flush pending storm summaries instead of
// letting a far-due flush drop on stopCtx (permanently for the recovery
// direction — alert_state already says "up"), (b) keep gate-queued jobs
// visible to the cleanup drain (each job holds its own alertWG count), and
// (c) reap idle consumers on stopCtx instead of waiting out idleDur — while
// KEEPING queued jobs (they hold the counts the drain joins).
// History: docs/DECISIONS.md → m9-shutdown-drain-reap

func TestShutdownAlertsFlushesPendingStormSummary(t *testing.T) {
	withPlainTransport(t, func() {
		db := newTestDB(t)
		pw := NewProbeWorker(db)
		defer pw.stopCancel()
		var hits atomic.Int32
		relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer relay.Close()
		pw.alertCfg.Store(&alertSettings{
			maintenance: false,
			scope:       "all",
			filter:      map[string]bool{},
			realertMin:  30,
			dests:       []dest{{p: providerList[0], url: relay.URL}},
		})
		oBudget, oWindow := stormBudget, stormWindow
		defer func() { stormBudget, stormWindow = oBudget, oWindow }()
		stormBudget = 0                // everything queues (and arms the flush)
		stormWindow = 10 * time.Minute // due FAR beyond the pre-drain
		if pw.stormAdmit("s1", "n1", "192.0.2.1", "up", "error", 0, false) {
			t.Fatal("budget 0 must queue the alert, not admit it")
		}
		// Shrink the production drains so the test stays fast: the armed
		// timer flush is 10 minutes out, so the pre-drain times out by
		// design — the shutdown flush must have delivered BEFORE it.
		oldPre, oldClean := shutdownPreDrain, shutdownCleanupDrain
		shutdownPreDrain, shutdownCleanupDrain = 500*time.Millisecond, 300*time.Millisecond
		t.Cleanup(func() { shutdownPreDrain, shutdownCleanupDrain = oldPre, oldClean })

		start := time.Now()
		shutdownAlerts(pw)
		elapsed := time.Since(start)

		if hits.Load() != 1 {
			t.Fatalf("relay hits = %d, want 1 — a pending storm summary due beyond the pre-drain must be flushed at shutdown, not dropped on stopCtx", hits.Load())
		}
		pw.stormMu.Lock()
		q := len(pw.storms[stormDirOutage].queue)
		pw.stormMu.Unlock()
		if q != 0 {
			t.Errorf("storm queue not flushed: %d entries remain", q)
		}
		if elapsed > 3*time.Second {
			t.Errorf("shutdownAlerts took %v — the shutdown flush must not stall the drain", elapsed)
		}
	})
}

// Control: with no pending storm the shutdown flush delivers nothing — the
// flush is not unconditional.
func TestShutdownAlertsEmptyStormQueueDeliversNothing(t *testing.T) {
	withPlainTransport(t, func() {
		pw := NewProbeWorker(nil)
		defer pw.stopCancel()
		var hits atomic.Int32
		relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer relay.Close()
		pw.alertCfg.Store(&alertSettings{
			maintenance: false,
			scope:       "all",
			filter:      map[string]bool{},
			realertMin:  30,
			dests:       []dest{{p: providerList[0], url: relay.URL}},
		})
		oldPre, oldClean := shutdownPreDrain, shutdownCleanupDrain
		shutdownPreDrain, shutdownCleanupDrain = 100*time.Millisecond, 100*time.Millisecond
		t.Cleanup(func() { shutdownPreDrain, shutdownCleanupDrain = oldPre, oldClean })
		shutdownAlerts(pw)
		if hits.Load() != 0 {
			t.Fatalf("relay hits = %d, want 0 — the shutdown storm flush is not unconditional", hits.Load())
		}
	})
}

// The cleanup drain must JOIN a gate job (the job holds its own alertWG
// count). Untracked shape: the caller releases its count on stopCtx while
// the job still runs, the counter hits 0, and the cleanup drain returns
// ~instantly with the delivery still in flight. The job blocks in the
// deliverDestinations seam — the delivery's request ctx is stopCtx-derived,
// so an HTTP-stall variant cannot hold the job: StopAlerts aborts the send
// and the job completes (observed: "webhook: send failed: context canceled").
// The seam stands in for any job body that outlives the caller's abort.
// The fast-delivery half of the contract is pinned by
// TestShutdownAlertsPreDrainLetsFastDeliveryLand.
func TestAlertGateJobTrackedByAlertWG(t *testing.T) {
	pw := NewProbeWorker(nil)
	defer pw.stopCancel()
	started := make(chan struct{})
	release := make(chan struct{})
	origDeliver := deliverDestinations
	deliverDestinations = func(pw *ProbeWorker) ([]dest, bool) {
		close(started)
		<-release
		return nil, false
	}
	defer func() { deliverDestinations = origDeliver }()

	pw.launchAlert(func() {
		pw.sendAlert("s1", "svc", "192.0.2.1", "error", "up", 0)
	})
	select {
	case <-started: // the job is blocked inside the delivery path
	case <-time.After(2 * time.Second):
		t.Fatal("delivery job never reached the seam")
	}
	oldPre, oldClean := shutdownPreDrain, shutdownCleanupDrain
	shutdownPreDrain, shutdownCleanupDrain = 500*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { shutdownPreDrain, shutdownCleanupDrain = oldPre, oldClean })

	start := time.Now()
	shutdownAlerts(pw)
	elapsed := time.Since(start)
	close(release) // let the job finish; its Done lands with no Wait in flight

	// Pre-drain (500ms, caller parked) + cleanup (300ms, job held) must
	// both be spent: >= 700ms proves the cleanup drain saw the job instead
	// of returning instantly.
	if elapsed < 700*time.Millisecond {
		t.Fatalf("shutdownAlerts returned after %v with a gate job still in flight — the cleanup drain never saw the job (untracked gate delivery)", elapsed)
	}
}

// Idle consumers must exit on stopCtx instead of sitting out idleDur
// (10 minutes in production). waitGateGone's observation is proven
// non-vacuous by TestAlertGateIdleExits (the idle-exit path drops the same
// entry via the same mechanism).
func TestConsumerReapedOnStopCtx(t *testing.T) {
	pw := NewProbeWorker(nil)
	setAlertGateIdle(pw, 10*time.Minute)
	if !pw.enqueueAlert("s1", func() {}) {
		t.Fatal("enqueueAlert failed")
	}
	if !gateEntry(pw, "s1") {
		t.Fatal("consumer gate not created")
	}
	pw.StopAlerts()
	waitGateGone(t, pw, "s1", 2*time.Second)
}

// The guard on the reaping: a consumer with a QUEUED job must keep it —
// the job holds an alertWG count the cleanup drain joins, and dropping it
// would orphan the count (drain burns the full backstop) and the alert.
func TestConsumerKeepsQueuedJobsAcrossStop(t *testing.T) {
	pw := NewProbeWorker(nil)
	setAlertGateIdle(pw, 10*time.Minute)
	release := make(chan struct{})
	started := make(chan struct{})
	if !pw.enqueueAlert("s1", func() { close(started); <-release }) {
		t.Fatal("job 1 dropped")
	}
	<-started // consumer is blocked inside job 1; job 2 queues behind it
	got := make(chan int, 1)
	if !pw.enqueueAlert("s1", func() { got <- 2 }) {
		t.Fatal("job 2 dropped")
	}
	pw.StopAlerts()
	close(release) // job 1 finishes; the consumer must KEEP job 2
	select {
	case v := <-got:
		if v != 2 {
			t.Fatalf("job 2 delivered as %d", v)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queued job dropped across StopAlerts — consumer exited with a non-empty queue (orphaned alert + alertWG count)")
	}
}

// ---- consolidated from realert_persist_gate_test.go ----

// TestMaybeRealertSkipsSendWhenStampNotPersisted pins M4 (2026-12-10 review):
// the re-alert is gated on the alert_state stamp actually persisting. With
// the write failing, the old code sent anyway — a duplicate on the next tick
// (stale last_ts) and a flood under a sustained DB failure.
func TestMaybeRealertSkipsSendWhenStampNotPersisted(t *testing.T) {
	withPlainTransport(t, func() {
		pw, db, getBodies, cleanup := newStormTestWorker(t)
		defer cleanup()
		insertStormSensor(t, db, "m4a")
		c := sensorConfig{id: "m4a", name: "m4a", target: "127.0.0.1"}
		old := time.Now().UTC().Add(-3 * time.Hour)

		seed := func() {
			pw.alertMemMu.Lock()
			if pw.alertMem == nil {
				pw.alertMem = make(map[string]alertMemEntry)
			}
			pw.alertMem["m4a"] = alertMemEntry{status: "error", ts: old}
			pw.alertMemMu.Unlock()
		}

		// Positive control: persistence works -> exactly one re-alert.
		seed()
		pw.maybeRealert(context.Background(), c, "error", 0)
		waitBodies(t, getBodies, 1)

		// Persistence broken (alert_state gone => the upsert errors).
		if _, err := db.Exec(`DROP TABLE alert_state`); err != nil {
			t.Fatal(err)
		}
		seed()
		for i := 0; i < 3; i++ { // three ticks of a sustained DB failure
			pw.maybeRealert(context.Background(), c, "error", 0)
		}
		pw.alertWG.Wait()
		if n := len(getBodies()); n != 1 {
			t.Fatalf("deliveries = %d after failed stamps, want 1 (no send when the stamp did not persist)", n)
		}
	})
}

// TestSetAlertStateReportsPersistence: the bool contract — true iff written.
func TestSetAlertStateReportsPersistence(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "s-ok", "ok", "active")
	pw := NewProbeWorker(db)
	if !pw.setAlertState(context.Background(), "s-ok", "error", time.Now().UTC()) {
		t.Fatal("live sensor write must report true")
	}
	if pw.setAlertState(context.Background(), "s-gone", "error", time.Now().UTC()) {
		t.Fatal("deleted/unknown sensor (rowsAffected 0) must report false")
	}
	if _, err := db.Exec(`DROP TABLE alert_state`); err != nil {
		t.Fatal(err)
	}
	if pw.setAlertState(context.Background(), "s-ok", "up", time.Now().UTC()) {
		t.Fatal("failed write must report false")
	}
}

// waitBodies polls until at least n deliveries arrived (or fails).
func waitBodies(t *testing.T, get func() []string, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for len(get()) < n {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d deliveries, have %d", n, len(get()))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ---- consolidated from recovery_storm_test.go ----

// A mass recovery after an outage must ride the same storm coalescing as
// the down direction: unconditional admission would fan out N×providers
// concurrent deliveries against unbounded transport dials (MaxConnsPerHost
// 0) and uncapped SMTP sessions, and an unjittered recoveryRetryDelay
// would re-fire every failed recovery in lockstep 60s later — a second
// thundering herd that drops most recovery alerts. These pins cover the
// symmetric recovery storm budget, the transport/SMTP caps, and the retry
// jitter.

// withRecoveryStormBudget runs fn with the recovery storm budget shrunk to
// (budget, window), restoring the originals afterwards.
func withRecoveryStormBudget(t *testing.T, budget int, window time.Duration, fn func()) {
	t.Helper()
	oldBudget, oldWindow := recoveryStormBudget, recoveryStormWindow
	recoveryStormBudget, recoveryStormWindow = budget, window
	defer func() { recoveryStormBudget, recoveryStormWindow = oldBudget, oldWindow }()
	fn()
}

// TestRecoveryStormIndependentBudgets: the down-storm and recovery-storm
// budgets are SEPARATE — a down storm burning its budget must not consume
// recovery budget, and vice versa. A mass outage followed by a mass
// recovery must coalesce in both directions without starving either.
func TestRecoveryStormIndependentBudgets(t *testing.T) {
	withStormBudget(t, 0, 500*time.Millisecond, func() {
		withRecoveryStormBudget(t, 10, 500*time.Millisecond, func() {
			withPlainTransport(t, func() { // loopback httptest vs the SSRF blocklist
				pw, db, getBodies, cleanup := newStormTestWorker(t)
				defer cleanup()
				insertStormSensor(t, db, "d0")
				insertStormSensor(t, db, "r0")
				if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'd0'`); err != nil {
					t.Fatalf("set d0 error: %v", err)
				}
				if _, err := db.Exec(`UPDATE sensors SET status = 'up' WHERE id = 'r0'`); err != nil {
					t.Fatalf("set r0 up: %v", err)
				}
				// d0's down alert is coalesced (down budget 0); r0's
				// recovery is delivered individually (recovery budget 10,
				// untouched by the down storm).
				pw.launchAlert(func() { pw.sendAlert("d0", "d0", "127.0.0.1", "up", "error", 0) })
				pw.launchAlert(func() { pw.sendAlert("r0", "r0", "127.0.0.1", "error", "up", 0) })
				// The down summary lands at window end (500ms); the
				// recovery card lands immediately. Poll for both.
				var bodies []string
				deadline := time.Now().Add(2 * time.Second)
				for {
					bodies = getBodies()
					if len(bodies) >= 2 || time.Now().After(deadline) {
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				var sawDownSummary, sawRecoveryCard bool
				for _, b := range bodies {
					if strings.Contains(b, "alert storm") && strings.Contains(b, "d0") {
						sawDownSummary = true
					}
					if strings.Contains(b, "recovered") && strings.Contains(b, "r0") {
						sawRecoveryCard = true
					}
				}
				joined := strings.Join(bodies, "\n---\n")
				if !sawDownSummary {
					t.Errorf("d0's down alert must be coalesced into a down storm summary:\n%s", joined)
				}
				if !sawRecoveryCard {
					t.Errorf("r0's recovery must be delivered individually (recovery budget untouched):\n%s", joined)
				}
			})
		})
	})
}

// TestRecoveryStormDropsFlappedBack: a recovery queued in the recovery
// storm whose sensor flaps back to error before the flush must not appear
// in the summary — its fresh error transition owns the chat. Symmetric
// with TestStormFlushDropsRecovered (a down-storm entry that recovers
// before the flush is dropped).
func TestRecoveryStormDropsFlappedBack(t *testing.T) {
	withRecoveryStormBudget(t, 0, 500*time.Millisecond, func() {
		withPlainTransport(t, func() { // loopback httptest vs the SSRF blocklist
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "a0")
			insertStormSensor(t, db, "a1")
			// Both up in the DB (mirrors the engine: status stamped
			// before the alert fires).
			if _, err := db.Exec(`UPDATE sensors SET status = 'up' WHERE id IN ('a0','a1')`); err != nil {
				t.Fatalf("set a0/a1 up: %v", err)
			}
			pw.launchAlert(func() { pw.sendAlert("a0", "a0", "127.0.0.1", "error", "up", 0) })
			pw.launchAlert(func() { pw.sendAlert("a1", "a1", "127.0.0.1", "error", "up", 0) })
			// Wait until BOTH are in the recovery queue (budget 0: both
			// are queued deterministically, no admission coin flip).
			deadline := time.Now().Add(3 * time.Second)
			for {
				pw.stormMu.Lock()
				n := len(pw.storms[stormDirRecovery].queue)
				pw.stormMu.Unlock()
				if n >= 2 || time.Now().After(deadline) {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			// a1 flaps back to error before the window elapses.
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'a1'`); err != nil {
				t.Fatalf("mark a1 error: %v", err)
			}
			// Poll for the recovery storm summary (the flush lands after
			// the individual deliveries drain alertWG).
			var bodies []string
			deadline = time.Now().Add(2 * time.Second)
			for {
				bodies = getBodies()
				hasSummary := false
				for _, b := range bodies {
					if strings.Contains(b, "recovery storm") {
						hasSummary = true
					}
				}
				if hasSummary || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			var summaries []string
			for _, b := range bodies {
				if strings.Contains(b, "recovery storm") {
					summaries = append(summaries, b)
				}
			}
			if len(summaries) != 1 {
				t.Fatalf("recovery storm summaries = %d, want 1", len(summaries))
			}
			s := summaries[0]
			if !strings.Contains(s, "a0: error → up") {
				t.Errorf("summary missing the still-up sensor a0:\n%s", s)
			}
			if strings.Contains(s, "a1:") {
				t.Errorf("summary includes the flapped-back sensor a1:\n%s", s)
			}
		})
	})
}

// TestRecoveryRetryJitterRange: the alert-retry delay is jittered
// UPWARD only — [base, 1.5×base], 60..90s at the production 1m base. The
// floor must stay at base: TestInFifoRetryBudgetUnderRecoveryRetryDelay
// checks the worst in-band FIFO job (50s) against recoveryRetryDelay
// (60s); a sub-base jitter (below the 45s floor) would re-open the
// permanent-drop window that invariant closes. The jitter is shared by
// BOTH retry directions (recovery + storm-summary re-offers) via
// retryJitter.
func TestRecoveryRetryJitterRange(t *testing.T) {
	const base = time.Minute
	var maxD time.Duration
	for i := 0; i < 200; i++ {
		d := retryJitter(base)
		if d < base {
			t.Fatalf("jittered delay %v < base %v: a sub-base jitter re-opens the FIFO budget window (TestInFifoRetryBudgetUnderRecoveryRetryDelay)", d, base)
		}
		if d >= 3*base/2 {
			t.Fatalf("jittered delay %v >= 1.5×base %v", d, 3*base/2)
		}
		if d > maxD {
			maxD = d
		}
	}
	if maxD == base {
		t.Fatal("200 jittered draws all landed exactly on the base: the jitter is a no-op")
	}
	// Sub-millisecond bases must not panic (Int63n(0)) — they jitter to
	// the base itself.
	if d := retryJitter(time.Nanosecond); d != time.Nanosecond {
		t.Fatalf("nanosecond base: jitter = %v, want unchanged %v", d, time.Nanosecond)
	}
}

// TestWebhookTransportCapsConnsPerHost: a mass-recovery fan-out must not
// open unbounded parallel dials (TLS handshakes) to one provider host —
// the cap makes excess requests queue in the transport instead of
// dialing, so the provider's rate limit (Discord ~5 req/2s, Telegram
// ~1 msg/s) is met with bounded concurrency.
func TestWebhookTransportCapsConnsPerHost(t *testing.T) {
	if webhookTransport.MaxConnsPerHost != 8 {
		t.Fatalf("webhookTransport.MaxConnsPerHost = %d, want 8 (0 = unlimited active dials per host)", webhookTransport.MaxConnsPerHost)
	}
}

// withSMTPSem runs fn with the SMTP concurrency semaphore shrunk to n
// slots, restoring the original afterwards.
func withSMTPSem(t *testing.T, n int, fn func()) {
	t.Helper()
	old := smtpSem
	smtpSem = make(chan struct{}, n)
	defer func() { smtpSem = old }()
	fn()
}

// TestSMTPSendCapsConcurrency: N concurrent SMTP sends must never exceed
// the semaphore's slots — a mass recovery fans out one conversation per
// sensor per SMTP provider, and an unbounded fan-out would open hundreds
// of parallel sessions against one relay.
func TestSMTPSendCapsConcurrency(t *testing.T) {
	withSMTPSem(t, 2, func() {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
		var (
			served        atomic.Int64
			dialsInFlight atomic.Int64
			maxDials      atomic.Int64
		)
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					defer served.Add(1)
					_ = smtpServeConversation(c, 150*time.Millisecond)
				}(c)
			}
		}()
		// The production dial (smtpDial = dialChecked) refuses loopback
		// by design — this test needs a plain dialer (same swap as
		// smtp_auth_flow_test.go).
		origDial := smtpDial
		smtpDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Count in-flight DIALS: a dial happens strictly inside the
			// smtpSem window (acquire -> dial -> ... -> release), so this
			// observer cannot see the server-conn-goroutine exit lag that
			// made a server-side max-flight observation flake cap+1 under
			// runner load (2026-12-14 CI).
			n := dialsInFlight.Add(1)
			defer dialsInFlight.Add(-1)
			for {
				old := maxDials.Load()
				if n <= old || maxDials.CompareAndSwap(old, n) {
					break
				}
			}
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
		}
		t.Cleanup(func() { smtpDial = origDial })

		host, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		cfg := smtpConfig{Host: host, Port: port, From: "pulsemon@example.com", To: "ops@example.com", TLS: "none"}

		const n = 6
		var wg sync.WaitGroup
		start := time.Now()
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := (&ProbeWorker{}).sendSMTPWith(context.Background(), cfg, "subject", "body"); err != nil {
					t.Errorf("send: %v", err)
				}
			}()
		}
		wg.Wait()
		elapsed := time.Since(start)
		// Bounded poll: the server's per-conn goroutine runs its defer (served++)
		// right after the client's QUIT round-trip, a hair after wg.Wait() here.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && served.Load() != n {
			time.Sleep(5 * time.Millisecond)
		}
		if got := served.Load(); got != n {
			t.Fatalf("served = %d, want %d", got, n)
		}
		if got := maxDials.Load(); got > 2 {
			t.Fatalf("max concurrent SMTP dials = %d, want <= 2 (the semaphore cap)", got)
		}
		// Teeth: 6 sends × 150ms at cap 2 takes >= 3 waves (~450ms);
		// uncapped they overlap into ~150ms.
		if elapsed < 300*time.Millisecond {
			t.Fatalf("all %d sends finished in %v: the cap is not constraining (3 waves want >= ~450ms)", n, elapsed)
		}
	})
}

// smtpServeConversation runs a minimal plaintext SMTP conversation (no
// STARTTLS, no AUTH) and holds the wire for hold at the DATA point so
// concurrent conversations overlap in a measurable window.
func smtpServeConversation(c net.Conn, hold time.Duration) error {
	io.WriteString(c, "220 test.local ESMTP\r\n")
	r := bufio.NewReader(c)
	inData := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return err
		}
		if inData {
			// Data lines are consumed silently — a real server responds only
			// at the "." terminator; a reply per line desyncs the client's
			// stream (QUIT then reads a leftover 250).
			if strings.TrimRight(line, "\r\n") == "." {
				inData = false
				io.WriteString(c, "250 OK\r\n")
			}
			continue
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"):
			// Continuation lines must carry the dash; a dashless line ends the
			// multi-line reply early and desyncs the client by one response.
			io.WriteString(c, "250-test.local\r\n250-SIZE 35882577\r\n250 OK\r\n")
		case strings.HasPrefix(cmd, "MAIL"):
			io.WriteString(c, "250 OK\r\n")
		case strings.HasPrefix(cmd, "RCPT"):
			io.WriteString(c, "250 OK\r\n")
		case cmd == "DATA":
			time.Sleep(hold)
			io.WriteString(c, "354 go ahead\r\n")
			inData = true
		case cmd == "QUIT":
			io.WriteString(c, "221 bye\r\n")
			return nil
		default:
			io.WriteString(c, "250 OK\r\n")
		}
	}
}

// ---- consolidated from retry_after_test.go ----

// TestParseRetryAfter pins the Retry-After parsing: integer seconds,
// HTTP-date relative to now, capped at maxAlertRetryAfter, and 0 (use
// the fixed schedule) for anything else.
func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 10, 19, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		in   string
		want time.Duration
	}{
		{"", 0},
		{"7", 7 * time.Second},
		{" 3 ", 3 * time.Second},
		{"-5", 0},
		{"86400", maxAlertRetryAfter},
		{now.Add(20 * time.Second).Format(http.TimeFormat), 20 * time.Second},
		{now.Add(-time.Minute).Format(http.TimeFormat), 0},
		{"soon", 0},
	}
	for _, c := range cases {
		if got := parseRetryAfter(c.in, now); got != c.want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// TestPostJSONHonorsRetryAfter: a 429 carrying Retry-After must delay the
// next attempt by at least that long, even when the fixed schedule is
// shorter — the fixed 2s/10s schedule would re-hit a
// rate-limited provider regardless. A 5xx keeps the fixed delay.
func TestPostJSONHonorsRetryAfter(t *testing.T) {
	withPlainTransport(t, func() {
		old := alertRetryDelays
		alertRetryDelays = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond}
		defer func() { alertRetryDelays = old }()
		pw := NewProbeWorker(nil)

		var mu sync.Mutex
		var hits []time.Time
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits = append(hits, time.Now())
			n := len(hits)
			mu.Unlock()
			if n == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		if err := pw.postJSON(srv.URL, map[string]any{"text": "x"}); err != nil {
			t.Fatalf("429 then 200 should succeed: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(hits) != 2 {
			t.Fatalf("hits = %d, want 2", len(hits))
		}
		if gap := hits[1].Sub(hits[0]); gap < 950*time.Millisecond {
			t.Fatalf("retry after 429 came %v later, want >= ~1s (Retry-After: 1)", gap)
		}
	})
}

// TestRespondThrottledSetsRetryAfter pins the 429 helper: it derives
// Retry-After by ceiling to whole seconds (minimum 1) and answers 429 with
// the caller's message. The five throttle/lockout sites now share this.
func TestRespondThrottledSetsRetryAfter(t *testing.T) {
	cases := []struct {
		name string
		wait time.Duration
		want string
	}{
		{"sub-second rounds up to 1", 200 * time.Millisecond, "1"},
		{"exact second", 5 * time.Second, "5"},
		{"ceiling to next second", 5*time.Second + time.Millisecond, "6"},
		{"zero floors to 1", 0, "1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rr := httptest.NewRecorder()
			respondThrottled(rr, c.wait, "too many")
			if rr.Code != http.StatusTooManyRequests {
				t.Fatalf("status = %d, want 429", rr.Code)
			}
			if got := rr.Header().Get("Retry-After"); got != c.want {
				t.Fatalf("Retry-After = %q, want %q", got, c.want)
			}
		})
	}
}

// ---- consolidated from shutdown_alert_test.go ----

// TestDrainAlertsWaitsForInFlightDelivery pins the shutdown alert-drain: a
// fire-and-forget alert delivery started via launchAlert must still be
// running when DrainAlerts is called, and DrainAlerts must block until it
// completes. Without the drain, main's deferred
// db.Close() would land mid-delivery — the webhook POST's first act is a
// settings read, so the alert dies the instant the store closes.
func TestDrainAlertsWaitsForInFlightDelivery(t *testing.T) {
	pw := &ProbeWorker{
		sensors:    make(map[string]*ProbeState),
		loops:      make(map[string]context.CancelFunc),
		db:         nil,
		statsCache: make(map[string]*probeSeries),
	}
	var started, finished atomic.Bool
	pw.launchAlert(func() {
		started.Store(true)
		time.Sleep(300 * time.Millisecond) // simulate TLS + POST
		finished.Store(true)
	})

	// Wait until the delivery is actually in flight before draining.
	deadline := time.Now().Add(2 * time.Second)
	for !started.Load() {
		if time.Now().After(deadline) {
			t.Fatal("delivery never started")
		}
		time.Sleep(time.Millisecond)
	}

	pw.DrainAlerts(2 * time.Second)
	if !finished.Load() {
		t.Fatal("DrainAlerts returned before the in-flight delivery finished — db.Close() would abort it")
	}

	// A second drain with nothing in flight must return immediately.
	start := time.Now()
	pw.DrainAlerts(2 * time.Second)
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Errorf("empty DrainAlerts took %v, want immediate", elapsed)
	}
}

// rawStallServer stands up a raw TCP listener that accepts one connection,
// records the hit, and then STALLS (sends no response) for up to stallDur
// before replying. Unlike httptest.NewServer, its .Close() returns
// immediately — it does not wait for the in-flight handler — so the test can
// assert on the client's abort latency without the test itself blocking on
// the handler. This isolates the context-cancellation behavior (the handler
// would otherwise hold the connection for the full stallDur, so only a
// cancelled client context can end the request early).
func rawStallServer(t *testing.T, stallDur time.Duration) (url string, hit *atomic.Bool) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	hit = &atomic.Bool{}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		// Read the request line so the client's write completes.
		bufio.NewReader(c).ReadLine()
		hit.Store(true)
		// Stall: hold the connection with no response. The client's context
		// cancellation (or 10s Timeout) is the only thing that ends it.
		time.Sleep(stallDur)
		c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
	}()
	return "http://" + ln.Addr().String(), hit
}

// withPlainTransport temporarily points webhookClient at a stock transport
// (no dialChecked SSRF blocklist) for the duration of fn, then restores the
// hardened one. The SSRF dial-check blocks loopback, which the raw test server
// binds to — so in-flight-delivery tests that need a POST to actually reach
// the server must run without it. The two concerns (SSRF blocklist, context
// cancellation) are independent and tested separately; this isolates the
// latter.
func withPlainTransport(t *testing.T, fn func()) {
	t.Helper()
	old := webhookClient.Transport
	webhookClient.Transport = &http.Transport{}
	// http:// deliveries route to webhookClientCleartext, so loopback
	// test servers need the plain transport on
	// BOTH clients or cleartext sends hit the SSRF dial guard.
	oldPlain := webhookClientCleartext.Transport
	webhookClientCleartext.Transport = &http.Transport{}
	defer func() {
		webhookClient.Transport = old
		webhookClientCleartext.Transport = oldPlain
	}()
	fn()
}

// TestStopAlertsAbortsInFlightPOST pins the context fix: a webhook POST stuck
// mid-delivery (server accepts the connection but stalls before sending a
// response) must be aborted promptly by StopAlerts instead of running to the
// client's full 10s timeout. The handler holds the connection for 10s, so a
// cancelled stopCtx is the only thing that ends the POST early.
func TestStopAlertsAbortsInFlightPOST(t *testing.T) {
	withPlainTransport(t, func() {
		url, hit := rawStallServer(t, 10*time.Second)
		pw := NewProbeWorker(nil)

		done := make(chan struct{})
		start := time.Now()
		go func() {
			defer close(done)
			pw.postJSON(url, map[string]any{"text": "slow"})
		}()

		// Wait until the POST is actually in flight (reached the server).
		deadline := time.Now().Add(2 * time.Second)
		for !hit.Load() {
			if time.Now().After(deadline) {
				t.Fatal("POST never reached the server")
			}
			time.Sleep(time.Millisecond)
		}

		// Shutdown: abort the in-flight POST.
		pw.StopAlerts()

		// The POST must return promptly (the context is cancelled), not run
		// the handler's full 10s stall. A context-less POST would
		// block ~10s here.
		select {
		case <-done:
			elapsed := time.Since(start)
			if elapsed > 5*time.Second {
				t.Errorf("in-flight POST took %v after StopAlerts, want prompt abort (<5s)", elapsed)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("in-flight POST did not return after StopAlerts — stopCtx did not abort it")
		}
	})
}

// TestPostJSONContextCancelledBeforeStart pins the degenerate case: a delivery
// launched into an already-cancelled stopCtx must fail fast with the context
// error, not attempt a connection.
func TestPostJSONContextCancelledBeforeStart(t *testing.T) {
	url, _ := rawStallServer(t, 5*time.Second)
	pw := NewProbeWorker(nil)
	pw.StopAlerts() // cancel before the POST starts
	start := time.Now()
	pw.postJSON(url, map[string]any{"text": "never"})
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Errorf("postJSON with pre-cancelled stopCtx took %v, want immediate failure", elapsed)
	}
}

// TestTestWebhookBoundedByRequestContext pins TestWebhook's context: a
// cancelled caller context aborts the in-flight POST at the next read instead
// of waiting for the server's stall. The handler holds the connection for 10s,
// so only the cancelled caller context ends the POST early.
func TestTestWebhookBoundedByRequestContext(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "testwebhook.db")
	db, err := store.NewStore(dbPath)
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	withPlainTransport(t, func() {
		url, _ := rawStallServer(t, 10*time.Second)
		_ = db.SetSetting("google_chat_url", url)
		pw := NewProbeWorker(db)

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		start := time.Now()
		go func() {
			defer close(done)
			pw.TestWebhook(ctx, "google_chat")
		}()

		// Let the POST get in flight, then cancel the caller context.
		time.Sleep(300 * time.Millisecond)
		cancel()
		select {
		case <-done:
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Errorf("TestWebhook took %v after context cancel, want prompt abort", elapsed)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("TestWebhook did not return after caller context was cancelled")
		}
	})
}

// ---- consolidated from shutdown_drain_order_test.go ----

// TestShutdownAlertsPreDrainLetsFastDeliveryLand pins the
// drain-before-abort order: a
// final-tick delivery (a recovery) that finishes quickly must COMPLETE
// across shutdown — shutdownAlerts' pre-abort drain runs BEFORE
// StopAlerts cancels stopCtx. Stopping alerts first would cancel
// stopCtx under the in-flight delivery: sendWebhook's stopCtx escape
// would report NOT delivered, and the recovery's one retry
// (scheduleRecoveryRetry) would be scheduled and then aborted by the same
// cancellation — permanently lost, because alert_state already says
// "up" and no re-alert tick comes for a sensor that is up.
func TestShutdownAlertsPreDrainLetsFastDeliveryLand(t *testing.T) {
	withPlainTransport(t, func() {
		db := newTestDB(t)
		pw := NewProbeWorker(db)
		var hits atomic.Int32
		relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(200 * time.Millisecond) // in flight when the old shape cancelled stopCtx
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer relay.Close()
		pw.alertCfg.Store(&alertSettings{
			maintenance: false,
			scope:       "all",
			filter:      map[string]bool{},
			realertMin:  30,
			dests:       []dest{{p: providerList[0], url: relay.URL}},
		})

		// The final-tick delivery, in flight (launchAlert = the doProbe shape).
		delivered := make(chan deliveryOutcome, 1)
		pw.launchAlert(func() {
			delivered <- pw.sendAlert("s1", "svc", "192.0.2.1", "error", "up", 0)
		})

		start := time.Now()
		shutdownAlerts(pw)
		elapsed := time.Since(start)

		if got := <-delivered; got != deliveryOK {
			t.Fatal("final-tick delivery reported NOT delivered across shutdown — the pre-abort drain must let it land before stopCtx cancels")
		}
		if hits.Load() != 1 {
			t.Errorf("relay hits = %d, want 1", hits.Load())
		}
		if elapsed > 2*time.Second {
			t.Errorf("shutdownAlerts took %v with a fast delivery; the pre-drain should return as soon as the delivery lands", elapsed)
		}
	})
}

// TestShutdownAlertsBoundedWithHungDelivery pins the other half of the
// Contract: a GENUINELY hung delivery (a relay that accepts and
// never answers) must not hold shutdown for its full client timeout —
// the pre-drain is bounded, StopAlerts aborts the in-flight POST at its
// next read, and the cleanup drain is short. A pre-drain that regrows to
// an unbounded (or 15s-class) backstop re-opens the slow-exit window the
// sequence is designed to close.
func TestShutdownAlertsBoundedWithHungDelivery(t *testing.T) {
	withPlainTransport(t, func() {
		pw := NewProbeWorker(nil)
		url, hit := rawStallServer(t, 10*time.Second)
		pw.alertCfg.Store(&alertSettings{
			maintenance: false,
			scope:       "all",
			filter:      map[string]bool{},
			realertMin:  30,
			dests:       []dest{{p: providerList[0], url: url}},
		})

		pw.launchAlert(func() {
			pw.sendAlert("s1", "svc", "192.0.2.1", "error", "up", 0)
		})

		// Wait until the POST is actually in flight (reached the server).
		deadline := time.Now().Add(2 * time.Second)
		for !hit.Load() {
			if time.Now().After(deadline) {
				t.Fatal("POST never reached the server")
			}
			time.Sleep(time.Millisecond)
		}

		// Shrink the production drains so the test stays fast: the BOUND
		// is the contract, not the exact seconds.
		oldPre, oldClean := shutdownPreDrain, shutdownCleanupDrain
		shutdownPreDrain, shutdownCleanupDrain = 500*time.Millisecond, 300*time.Millisecond
		t.Cleanup(func() { shutdownPreDrain, shutdownCleanupDrain = oldPre, oldClean })

		start := time.Now()
		shutdownAlerts(pw)
		elapsed := time.Since(start)

		if elapsed > 2500*time.Millisecond {
			t.Errorf("shutdownAlerts took %v with a hung delivery, want pre-drain + cleanup + margin (bounded abort, not the client's 10s timeout)", elapsed)
		}
		select {
		case <-pw.stopCtx.Done():
		case <-time.After(time.Second):
			t.Fatal("stopCtx not cancelled after shutdownAlerts")
		}
	})
}

// ---- consolidated from storm_flush_wg_test.go ----

// armStormFlushLocked must track the storm-summary flush goroutine in
// alertWG: a launch whose only Add had already been released would make
// the armed flush invisible to DrainAlerts, which returned immediately
// and let main reach db.Close while the flush fired later (fatal "Add
// called concurrently with Wait" / send-on-closed-db window at
// shutdown). The contract Adds at ARM time (the arming caller holds a
// WG count, so it can never race Wait at 0) and the goroutine keeps its
// stopCtx escape so shutdown is not delayed.

func stormFixture(t *testing.T) *ProbeWorker {
	t.Helper()
	db, err := store.NewStore(filepath.Join(t.TempDir(), "storm-wg.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	return NewProbeWorker(db)
}

// TestStormFlushTrackedByAlertWG: a queued flush must hold a DrainAlerts-
// visible count. An untracked flush would let DrainAlerts return ~instantly
// while the flush is still 500ms out — the shutdown race. The tracked flush
// JOINS the pending window and the queue is provably flushed by the time it returns.
func TestStormFlushTrackedByAlertWG(t *testing.T) {
	pw := stormFixture(t)
	defer pw.stopCancel()

	oBudget, oWindow := stormBudget, stormWindow
	defer func() { stormBudget, stormWindow = oBudget, oWindow }()
	stormBudget = 0 // everything queues (and arms the flush)
	stormWindow = 500 * time.Millisecond

	if pw.stormAdmit("s1", "n1", "t1", "up", "error", 0, false) {
		t.Fatalf("budget 0 must queue the alert, not admit it")
	}

	start := time.Now()
	pw.DrainAlerts(5 * time.Second)
	elapsed := time.Since(start)
	if elapsed < 400*time.Millisecond {
		t.Fatalf("DrainAlerts returned after %v with a flush armed ~500ms out — the flush goroutine is NOT tracked by alertWG (the untracked-flush shutdown race)", elapsed)
	}

	pw.stormMu.Lock()
	q := len(pw.storms[stormDirOutage].queue)
	pw.stormMu.Unlock()
	if q != 0 {
		t.Errorf("flush did not run: %d entries still queued after DrainAlerts returned", q)
	}
}

// TestStormFlushExitsOnStopAlerts: the fix must not turn a pending flush
// window into a shutdown stall — StopAlerts cancels stopCtx and the armed
// goroutine must release its WG count promptly, NOT sit out a 10s window.
func TestStormFlushExitsOnStopAlerts(t *testing.T) {
	pw := stormFixture(t)
	defer pw.stopCancel()

	oBudget, oWindow := stormBudget, stormWindow
	defer func() { stormBudget, stormWindow = oBudget, oWindow }()
	stormBudget = 0
	stormWindow = 10 * time.Second // far beyond any sane drain

	if pw.stormAdmit("s1", "n1", "t1", "up", "error", 0, false) {
		t.Fatalf("budget 0 must queue the alert")
	}
	pw.StopAlerts()

	done := make(chan struct{})
	go func() { pw.DrainAlerts(5 * time.Second); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("DrainAlerts stuck on a 10s storm window after StopAlerts — the flush goroutine lost its stopCtx escape hatch")
	}
}

// ---- consolidated from storm_summary_bounds_test.go ----

// m8 (2026-12-10 review): storm-summary bounds — per-line target cap,
// last-line footer reservation, queue dedupe/cap, and the fire-time
// paused / scope re-check on the (retry-capable) delivery path.

// TestStormSummaryLongTargetStillNamesSensors: validURL admits 2048-byte
// targets. Before the per-line cap one such entry alone blew Discord's
// 2000-char cap, so truncateSummaryLines emitted "… and N more" with ZERO
// sensor names.
func TestStormSummaryLongTargetStillNamesSensors(t *testing.T) {
	long := "https://example.com/" + strings.Repeat("a", 2000)
	entries := []stormEntry{
		{id: "big", name: "bigsensor", target: long, oldState: "up", state: "error"},
		{id: "small", name: "smallsensor", target: "10.0.0.2", oldState: "up", state: "error"},
	}
	for _, tc := range []struct {
		name string
		out  string
		max  int
	}{
		{"discord", stormSummaryMarkdown(entries, discordContentMax, stormDirOutage, true), discordContentMax},
		{"google_chat", stormSummaryMarkdown(entries, googleChatMax, stormDirOutage, false), googleChatMax},
		{"telegram", stormSummaryHTML(entries, telegramTextMax, stormDirOutage), telegramTextMax},
	} {
		if n := utf8.RuneCountInString(tc.out); n > tc.max {
			t.Errorf("%s: %d runes exceeds cap %d", tc.name, n, tc.max)
		}
		if !strings.Contains(tc.out, "bigsensor") || !strings.Contains(tc.out, "smallsensor") {
			t.Errorf("%s: summary lost sensor names:\n%s", tc.name, tc.out)
		}
		if strings.Contains(tc.out, "more") {
			t.Errorf("%s: everything fits once targets are capped, but got a footer:\n%s", tc.name, tc.out)
		}
	}
	if got := utf8.RuneCountInString(capStormTarget(long)); got != stormLineTargetMax {
		t.Errorf("capStormTarget = %d runes, want %d", got, stormLineTargetMax)
	}
}

// TestTruncateSummaryLinesNoFooterWhenAllFit: a body that fits EXACTLY must
// not be cut for a footer it does not need (the footer was reserved even for
// the last line).
func TestTruncateSummaryLinesNoFooterWhenAllFit(t *testing.T) {
	header := "header"
	lines := []string{"line-one", "line-two", "line-three"}
	full := truncateSummaryLines(header, lines, 0)
	max := utf8.RuneCountInString(full) // exact fit
	if got := truncateSummaryLines(header, lines, max); got != full {
		t.Fatalf("exact-fit body was cut:\n got: %q\nwant: %q", got, full)
	}
	// One rune less must still truncate, within the cap, with a footer.
	got := truncateSummaryLines(header, lines, max-1)
	if !strings.Contains(got, "more") || utf8.RuneCountInString(got) > max-1 {
		t.Fatalf("over-cap body must truncate within the cap with a footer: %q", got)
	}
}

// TestStormQueueDedupesAndCaps: a flapping sensor keeps ONE queue entry
// (latest wins, first-seen position), and the queue never exceeds the cap.
func TestStormQueueDedupesAndCaps(t *testing.T) {
	var q []stormEntry
	idx := map[string]int{}
	for i := 0; i < 50; i++ {
		st := "error"
		if i%2 == 1 {
			st = "up"
		}
		q = appendStormEntry(q, idx, stormEntry{id: "flappy", name: "flappy", oldState: "x", state: st})
	}
	if len(q) != 1 || q[0].state != "up" {
		t.Fatalf("flapping sensor: queue=%+v, want 1 entry holding the latest state", q)
	}
	q = appendStormEntry(q, idx, stormEntry{id: "other", state: "error"})
	if len(q) != 2 || q[0].id != "flappy" || q[1].id != "other" {
		t.Fatalf("first-seen order broken: %+v", q)
	}
	// The index mirrors the queue: one entry per distinct id, positions in
	// lockstep (appendStormEntry's O(1) replace depends on it).
	if len(idx) != 2 || idx["flappy"] != 0 || idx["other"] != 1 {
		t.Fatalf("index out of sync with queue: %+v", idx)
	}

	old := stormQueueMax
	stormQueueMax = 3
	defer func() { stormQueueMax = old }()
	q = nil
	idx = map[string]int{}
	for i := 0; i < 10; i++ {
		q = appendStormEntry(q, idx, stormEntry{id: fmt.Sprintf("s%d", i), state: "error"})
	}
	if len(q) != 3 {
		t.Fatalf("queue len = %d, want cap 3", len(q))
	}
	// A known id still updates when the queue is full.
	q = appendStormEntry(q, idx, stormEntry{id: "s0", state: "warning"})
	if len(q) != 3 || q[0].state != "warning" {
		t.Fatalf("full queue must still update a known sensor in place: %+v", q)
	}
	if len(idx) != 3 {
		t.Fatalf("cap-phase replacement must not grow the index: %+v", idx)
	}
}

// TestStormSummaryRechecksPausedAndScope: sensors paused or taken out of the
// routing scope between queueing and delivery (flush or retry) are not named.
func TestStormSummaryRechecksPausedAndScope(t *testing.T) {
	withPlainTransport(t, func() {
		pw, db, getBodies, cleanup := newStormTestWorker(t)
		defer cleanup()
		for _, id := range []string{"keep", "paused", "outscope"} {
			insertStormSensor(t, db, id)
		}
		if _, err := db.Exec(`UPDATE sensors SET status='error'`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE sensors SET state='paused' WHERE id='paused'`); err != nil {
			t.Fatal(err)
		}
		cur := pw.alertSettings()
		pw.alertCfg.Store(&alertSettings{
			scope:      "sensors",
			filter:     map[string]bool{"keep": true, "paused": true},
			realertMin: cur.realertMin,
			dests:      cur.dests,
		})
		var entries []stormEntry
		for _, id := range []string{"keep", "paused", "outscope"} {
			entries = append(entries, stormEntry{id: id, name: id, target: "127.0.0.1", oldState: "up", state: "error"})
		}
		pw.deliverStormSummary(entries, stormDirOutage, false)
		deadline := time.Now().Add(3 * time.Second)
		for len(getBodies()) == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		bodies := getBodies()
		if len(bodies) != 1 {
			t.Fatalf("deliveries = %d, want 1", len(bodies))
		}
		b := bodies[0]
		if !strings.Contains(b, "keep") {
			t.Errorf("in-scope active sensor missing:\n%s", b)
		}
		if strings.Contains(b, "paused") || strings.Contains(b, "outscope") {
			t.Errorf("paused / out-of-scope sensors must not be named:\n%s", b)
		}
		if !strings.Contains(b, "1 sensors") {
			t.Errorf("header must count only the surviving sensor:\n%s", b)
		}
	})
}

// stormQueryCount counts SQLite queries issued through the counting driver
// below. TestStormSummaryQueryCountConstant resets it around the call it
// measures; deliverStormSummary is synchronous up to the provider fan-out,
// which that test never reaches (no providers configured), so a plain
// counter needs no locking beyond the atomic the pool itself may touch.
var stormQueryCount int64

// countingConnector wraps the registered "sqlite" driver (modernc.org/sqlite,
// obtained via a lazy *sql.DB's Driver() handle — the package exports no
// driver constructor) and counts every Query/Exec the pool issues through
// it, so a test can assert a query count is CONSTANT in the input size.
// The store is then built on the wrapped pool via NewStoreForTest.
type countingConnector struct {
	d   driver.Driver
	dsn string
}

func (c countingConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.d.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return countingConn{Conn: conn}, nil
}

func (c countingConnector) Driver() driver.Driver { return c.d }

type countingConn struct{ driver.Conn }

// BeginTx delegates to the underlying conn's ConnBeginTx (the store's tx
// paths — InitSchema migrations, SetSetting — need it); exposing it here
// keeps database/sql on the tx-capable path through the wrapper.
func (c countingConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if b, ok := c.Conn.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	return nil, driver.ErrSkip
}

func (c countingConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	atomic.AddInt64(&stormQueryCount, 1)
	if qc, ok := c.Conn.(driver.QueryerContext); ok {
		return qc.QueryContext(ctx, q, args)
	}
	// ErrSkip: database/sql falls back to its own prepare/Query path.
	return nil, driver.ErrSkip
}

func (c countingConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	atomic.AddInt64(&stormQueryCount, 1)
	if ec, ok := c.Conn.(driver.ExecerContext); ok {
		return ec.ExecContext(ctx, q, args)
	}
	return nil, driver.ErrSkip
}

// TestStormSummaryQueryCountConstant pins the batched fire-time re-check:
// a 2,000-entry storm summary issues a CONSTANT number of queries (two
// chunked batch reads at InQueryChunk=500 → 4+4), not two per entry —
// the old per-entry stormEntryAlertable shape cost ~4,000 here. Counted
// through countingConnector wrapping the registered sqlite driver. Sensor
// rows are absent on purpose: the batch reads still run. Absent STATE rows
// are KEPT (the fail-open contract); absent TAG rows under "tags" scope
// route the entry out (correct — no matching tags). This pin counts
// queries, not delivered rows. The statuses leg stays per-entry and
// in-memory (currentStatus) — seeded below so it never falls back to
// SQLite.
func TestStormSummaryQueryCountConstant(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "storm.db")
	realDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer realDB.Close()
	sqlDB := sql.OpenDB(countingConnector{d: realDB.Driver(), dsn: dsn})
	defer sqlDB.Close()
	db := store.NewStoreForTest(sqlDB, sqlDB)
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	pw := NewProbeWorker(db)
	defer pw.StopAlerts()
	// The tag batch is scope-gated (external review): run under "tags" so
	// BOTH batch reads are exercised and this pin keeps proving the
	// constant-count contract where the tags read actually happens.
	if err := db.SetSetting("alert_scope", "tags"); err != nil {
		t.Fatalf("SetSetting alert_scope: %v", err)
	}
	pw.reloadAlertSettings()
	const n = 2000
	entries := make([]stormEntry, 0, n)
	pw.mu.Lock()
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("s%d", i)
		pw.sensors[id] = &ProbeState{id: id, lastStatus: "error"}
		entries = append(entries, stormEntry{id: id, name: id, target: "127.0.0.1", oldState: "up", state: "error"})
	}
	pw.mu.Unlock()
	atomic.StoreInt64(&stormQueryCount, 0)
	pw.deliverStormSummary(entries, stormDirOutage, false)
	got := atomic.LoadInt64(&stormQueryCount)
	// Floor = the two batch reads' chunk count (proof the batches ran);
	// ceiling = a small constant for the settings/destination reads. The
	// pre-batch shape would have been ~2n ≈ 4,000.
	if got < 8 || got > 40 {
		t.Fatalf("storm summary queries = %d, want a constant 8-40 (batched), not O(entries)", got)
	}
}

// ---- consolidated from storm_summary_edge_test.go ----

// Tests for the storm-summary edge
// cases: (1) truncateSummaryLines must reserve footer space so the capped
// body never exceeds the provider's content limit (Discord 400s the whole
// message otherwise — a non-retryable drop of the only outage alert),
// (2) re-alerts must not ride the new-transition storm budget (they are
// the operator's re-alert cadence, and coalescing them renders bogus
// "svc: error -> error" lines in a "sensors changed state" summary),
// (3) a storm summary that fails on ALL providers must be re-offered
// through the normal alert path, not logged and discarded (on a
// realert_min == 0 install the coalesced sensors #11..#N never alert
// otherwise).

// TestTruncateSummaryLinesReservesFooter pins the footer reservation:
// the cap check must
// leave room for the "\n… and N more" footer it is about to append. The
// input below was measured against the reference algorithm without the
// reservation (kept inline as
// oldTruncateSummaryLines): it lands its body at 2,002 runes for
// discordContentMax = 2,000 — a non-retryable HTTP 400 that drops the
// whole storm summary — and the reserved output at 1,961.
func TestTruncateSummaryLinesReservesFooter(t *testing.T) {
	const maxRunes = 2000 // discordContentMax
	header := strings.Repeat("H", 100)
	lines := make([]string, 50)
	for i := range lines {
		lines[i] = strings.Repeat("L", 41)
	}

	// The reference algorithm (without the reservation) on this input MUST
	// overflow the cap —
	// otherwise the pin no longer reproduces the defect shape.
	if old := oldTruncateSummaryLines(header, lines, maxRunes); utf8.RuneCountInString(old) <= maxRunes {
		t.Fatalf("test input no longer overflows the unreserved cap (got %d runes): the pin has no teeth", utf8.RuneCountInString(old))
	}

	out := truncateSummaryLines(header, lines, maxRunes)
	if n := utf8.RuneCountInString(out); n > maxRunes {
		t.Fatalf("capped summary = %d runes > %d: the provider 400s the whole message", n, maxRunes)
	}
	if !strings.HasPrefix(out, header) {
		t.Errorf("capped summary must keep the header verbatim:\n%q", out)
	}
	if !strings.Contains(out, "\n… and 6 more") {
		t.Errorf("capped summary must end with the overflow footer:\n%q", out)
	}

	// Everything fits: no footer, exact body.
	small := truncateSummaryLines("head", []string{"a: up → error (127.0.0.1)", "b: up → error (127.0.0.1)"}, maxRunes)
	if small != "head\na: up → error (127.0.0.1)\nb: up → error (127.0.0.1)" {
		t.Errorf("no-overflow body mangled:\n%q", small)
	}
	// 0 = uncapped (SMTP): every line, no footer.
	uncapped := truncateSummaryLines(header, lines, 0)
	if n := utf8.RuneCountInString(uncapped); n != utf8.RuneCountInString(header)+50*(1+41) {
		t.Errorf("uncapped body = %d runes, want header + all 50 lines", n)
	}
	if strings.Contains(uncapped, "… and") {
		t.Errorf("uncapped body must carry no footer:\n%q", uncapped)
	}
}

// oldTruncateSummaryLines is the pre-cap algorithm, kept so the pin
// above proves the overflow shape is reachable (sabotage: reverting
// truncateSummaryLines to this shape makes the test red).
func oldTruncateSummaryLines(header string, lines []string, maxRunes int) string {
	var b strings.Builder
	b.WriteString(header)
	runes := utf8.RuneCountInString(header)
	shown := 0
	for _, line := range lines {
		lineRunes := utf8.RuneCountInString(line)
		if maxRunes > 0 && runes+1+lineRunes > maxRunes {
			fmt.Fprintf(&b, "\n… and %d more", len(lines)-shown)
			break
		}
		b.WriteString("\n")
		b.WriteString(line)
		runes += 1 + lineRunes
		shown++
	}
	return b.String()
}

// TestRealertBypassesStormBudget pins the re-alert exemption: a
// sustained-error re-alert
// (oldState == state) must deliver individually even when the
// new-transition storm budget is exhausted (0) — and must NOT consume the
// budget or land in the storm queue. Riding it through stormAdmit like
// a transition would burn budget meant for new transitions and, when
// coalesced, render a bogus "s1: error → error" line in a "sensors
// changed state" summary.
func TestRealertBypassesStormBudget(t *testing.T) {
	withStormBudget(t, 0, 500*time.Millisecond, func() {
		withPlainTransport(t, func() { // loopback httptest vs the SSRF blocklist
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "s1")
			// Mirror the engine: the probe loop stamps the new status in
			// the DB before the alert fires — the flush filter reads it.
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 's1'`); err != nil {
				t.Fatalf("set s1 error: %v", err)
			}
			// Budget 0: a transition would coalesce. The re-alert must
			// still deliver individually (the re-alert cadence is the
			// operator's, not a transition burst).
			pw.launchAlert(func() { pw.sendRealert("s1", "s1", "127.0.0.1", "error", 0) })
			var bodies []string
			deadline := time.Now().Add(2 * time.Second)
			for {
				bodies = getBodies()
				if len(bodies) >= 1 || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if len(bodies) != 1 {
				t.Fatalf("re-alert deliveries at storm budget 0 = %d, want 1 (individual, not coalesced)", len(bodies))
			}
			if !strings.Contains(bodies[0], "still error") {
				t.Fatalf("re-alert must carry the re-alert card, got:\n%s", bodies[0])
			}
			// The re-alert consumed no budget and queued nothing.
			pw.stormMu.Lock()
			count, qlen := pw.storms[stormDirOutage].count, len(pw.storms[stormDirOutage].queue)
			pw.stormMu.Unlock()
			if count != 0 || qlen != 0 {
				t.Errorf("re-alert consumed storm budget: count=%d queue=%d, want 0/0", count, qlen)
			}
			// Contrast: a real transition at budget 0 coalesces into the
			// storm summary (the budget is intact for it).
			pw.launchAlert(func() { pw.sendAlert("s1", "s1", "127.0.0.1", "up", "error", 0) })
			deadline = time.Now().Add(2 * time.Second)
			for {
				bodies = getBodies()
				if len(bodies) >= 2 || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if len(bodies) != 2 {
				t.Fatalf("deliveries after the transition = %d, want 2 (re-alert + coalesced summary)", len(bodies))
			}
			if !strings.Contains(bodies[1], "alert storm") || !strings.Contains(bodies[1], "s1: up → error") {
				t.Errorf("the transition must coalesce into the storm summary, got:\n%s", bodies[1])
			}
		})
	})
}

// newFailingStormWorker is newStormTestWorker with a server that 500s
// while failMode is set — the brief-WAN-outage shape (the provider is
// DOWN, not misconfigured). reqCount counts every request (successes and
// failures) so a test can observe the failed attempts before restoring
// the egress.
func newFailingStormWorker(t *testing.T) (*ProbeWorker, *store.Store, func() []string, *atomic.Bool, *atomic.Int64, func()) {
	t.Helper()
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	var (
		mu     sync.Mutex
		bodies []string
	)
	failMode := &atomic.Bool{}
	reqCount := &atomic.Int64{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount.Add(1)
		if failMode.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		mu.Lock()
		bodies = append(bodies, b["text"])
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	_ = db.SetSetting("google_chat_url", srv.URL)
	// The provider is set AFTER NewProbeWorker, so reload the snapshot —
	// the same swap the production PUT /api/settings path does.
	pw.reloadAlertSettings()
	get := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := make([]string, len(bodies))
		copy(out, bodies)
		return out
	}
	cleanup := func() {
		pw.StopAlerts()
		srv.Close()
	}
	return pw, db, get, failMode, reqCount, cleanup
}

// TestStormSummaryAllProvidersFailReOffers: when the storm
// summary's post fails on EVERY provider (a brief WAN outage takes out
// the targets and the egress together), the batch must be re-offered
// through the normal alert path — not logged and discarded. On a
// realert_min == 0 install there is no re-alert tick to resurrect it, so
// without the re-offer the coalesced sensors (#11..#N) would never alert.
func TestStormSummaryAllProvidersFailReOffers(t *testing.T) {
	withStormBudget(t, 0, 500*time.Millisecond, func() {
		withPlainTransport(t, func() {
			oldDelays := alertRetryDelays
			alertRetryDelays = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond}
			defer func() { alertRetryDelays = oldDelays }()
			withRecoveryRetryDelay(t, 60*time.Millisecond, func() {
				pw, db, getBodies, failMode, reqCount, cleanup := newFailingStormWorker(t)
				defer cleanup()
				insertStormSensor(t, db, "s0")
				insertStormSensor(t, db, "s1")
				if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id IN ('s0','s1')`); err != nil {
					t.Fatalf("set s0/s1 error: %v", err)
				}
				failMode.Store(true) // the outage: every provider 500s
				pw.launchAlert(func() { pw.sendAlert("s0", "s0", "127.0.0.1", "up", "error", 0) })
				pw.launchAlert(func() { pw.sendAlert("s1", "s1", "127.0.0.1", "up", "error", 0) })
				// Wait for the FAILED summary attempts (3 in-band 500s)
				// before restoring the egress — the all-failure branch
				// must have run before the retry can fire.
				deadline := time.Now().Add(3 * time.Second)
				for reqCount.Load() < 3 && !time.Now().After(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				if reqCount.Load() < 3 {
					t.Fatalf("summary attempts = %d, want 3 (the coalesced summary was never posted)", reqCount.Load())
				}
				failMode.Store(false) // the egress comes back
				var bodies []string
				deadline = time.Now().Add(4 * time.Second)
				for {
					bodies = getBodies()
					if len(bodies) >= 1 || time.Now().After(deadline) {
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				if len(bodies) == 0 {
					t.Fatal("no delivery after the providers recovered: the failed storm batch was discarded, not re-offered")
				}
				b := bodies[0]
				if !strings.Contains(b, "alert storm") {
					t.Fatalf("re-offered batch must land as the coalesced summary, got:\n%s", b)
				}
				for _, id := range []string{"s0", "s1"} {
					if !strings.Contains(b, id+": up → error") {
						t.Errorf("re-offered summary missing %s:\n%s", id, b)
					}
				}
				// Exactly one re-offer per batch: one summary, no loop.
				pw.DrainAlerts(2 * time.Second)
				if n := len(getBodies()); n != 1 {
					t.Fatalf("deliveries after drain = %d, want exactly 1 (one re-offer, no loop)", n)
				}
			})
		})
	})
}

// TestStormSummaryNoReOfferOnSuccess (positive control): a
// healthy provider gets exactly ONE summary — the re-offer path must not
// fire when the first delivery succeeded.
func TestStormSummaryNoReOfferOnSuccess(t *testing.T) {
	withStormBudget(t, 0, 500*time.Millisecond, func() {
		withPlainTransport(t, func() {
			oldDelays := alertRetryDelays
			alertRetryDelays = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond}
			defer func() { alertRetryDelays = oldDelays }()
			withRecoveryRetryDelay(t, 60*time.Millisecond, func() {
				pw, db, getBodies, failMode, _, cleanup := newFailingStormWorker(t)
				defer cleanup()
				failMode.Store(false)
				insertStormSensor(t, db, "s0")
				insertStormSensor(t, db, "s1")
				if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id IN ('s0','s1')`); err != nil {
					t.Fatalf("set s0/s1 error: %v", err)
				}
				pw.launchAlert(func() { pw.sendAlert("s0", "s0", "127.0.0.1", "up", "error", 0) })
				pw.launchAlert(func() { pw.sendAlert("s1", "s1", "127.0.0.1", "up", "error", 0) })
				deadline := time.Now().Add(2 * time.Second)
				for len(getBodies()) == 0 && !time.Now().After(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				if n := len(getBodies()); n != 1 {
					t.Fatalf("deliveries = %d, want 1 (the coalesced summary)", n)
				}
				// Let a (buggy) re-offer fire and land a second body.
				time.Sleep(800 * time.Millisecond)
				pw.DrainAlerts(2 * time.Second)
				if n := len(getBodies()); n != 1 {
					t.Fatalf("deliveries after the retry window = %d, want 1 (no re-offer on success)", n)
				}
			})
		})
	})
}

// ---- consolidated from storm_summary_limits_test.go ----

// --- Storm-summary caps, maintenance gate, moved-on filter ---
//
// Three defects, one scenario: a real rack/router outage is exactly what
// storm coalescing exists for. A coalesced summary without the caps (a)
// is dropped by providers over their content limit (non-retryable HTTP 400 —
// the operator's ONLY outage alert vanishes), (b) fires during maintenance
// mode (no alertsEnabled() check on the storm path), and (c) lists sensors
// that have already moved on (a partial-recovery card for an error ->
// warning sensor, then a summary line saying it was down).

// stormCapEntries builds n entries sized so the UNCAPPED plain body falls
// strictly between the Discord (2,000) and Telegram / Google Chat (4,096)
// caps: the cap test is only meaningful if the full summary really does
// exceed the smaller limit and fit under the larger one.
func stormCapEntries(n int) []stormEntry {
	entries := make([]stormEntry, 0, n)
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("svc-%04d", i)
		entries = append(entries, stormEntry{id: name, name: name, target: "https://service.internal.example/health", oldState: "up", state: "error"})
	}
	return entries
}

// TestStormSummaryCapsPerProvider: the summary is rendered per provider,
// each under ITS content cap, with the overflow reported as a "… and N
// more" footer. Over the cap the post is a non-retryable HTTP 400 and the
// WHOLE summary is dropped — so a capped body (slightly lossy) beats an
// uncapped body (totally lost). The header still counts ALL sensors.
func TestStormSummaryCapsPerProvider(t *testing.T) {
	entries := stormCapEntries(40)

	// Sizing sanity: the uncapped body must straddle the two caps.
	full := stormSummaryPlain(entries, 0, stormDirOutage)
	if n := utf8.RuneCountInString(full); n <= discordContentMax || n >= telegramTextMax {
		t.Fatalf("test sizing broken: uncapped body is %d runes, want (2000, 4096)", n)
	}

	// Discord (2,000): the body stays under the cap and the footer names
	// exactly how many sensors were cut.
	md := stormSummaryMarkdown(entries, discordContentMax, stormDirOutage, false)
	if n := utf8.RuneCountInString(md); n > discordContentMax {
		t.Errorf("discord body is %d runes, exceeds the %d cap", n, discordContentMax)
	}
	var shown int
	for i := 0; i < len(entries); i++ {
		if strings.Contains(md, fmt.Sprintf("svc-%04d", i)) {
			shown = i + 1
		}
	}
	if shown == 0 {
		t.Fatalf("discord body shows no sensor lines:\n%s", md)
	}
	if !strings.Contains(md, fmt.Sprintf("\n… and %d more", len(entries)-shown)) {
		t.Errorf("discord body must end with '… and %d more' (showed %d of %d): %q", len(entries)-shown, shown, len(entries), md[max(0, len(md)-80):])
	}
	if strings.Contains(md, "svc-0039") {
		t.Errorf("discord body includes the last sensor — it was truncated:\n%s", md)
	}
	// The header counts ALL sensors, not just the ones shown.
	if !strings.Contains(md, "40 sensors changed state") {
		t.Errorf("truncated header must still count all 40 sensors:\n%s", md)
	}

	// Google Chat (4,096): the full list fits — no footer, every line.
	gc := stormSummaryMarkdown(entries, googleChatMax, stormDirOutage, false)
	if n := utf8.RuneCountInString(gc); n > googleChatMax {
		t.Errorf("google_chat body is %d runes, exceeds the %d cap", n, googleChatMax)
	}
	if strings.Contains(gc, "… and") {
		t.Errorf("google_chat body under its cap must not truncate:\n%s", gc)
	}
	if !strings.Contains(gc, "svc-0039") {
		t.Errorf("google_chat body must include the last sensor (full list fits):\n%s", gc)
	}

	// Telegram HTML (4,096 in production; 2,000 here to exercise the cut):
	// the cap is measured on the ESCAPED output — what Telegram counts.
	tg := stormSummaryHTML(entries, 2000, stormDirOutage)
	if n := utf8.RuneCountInString(tg); n > 2000 {
		t.Errorf("telegram body is %d runes, exceeds the 2000 cap", n)
	}
	if !strings.Contains(tg, "… and") {
		t.Errorf("telegram body over the cap must truncate:\n%s", tg)
	}

	// SMTP (0 = uncapped): every line, no footer.
	sm := stormSummaryPlain(entries, 0, stormDirOutage)
	if strings.Contains(sm, "… and") {
		t.Errorf("SMTP body is uncapped: no footer expected:\n%s", sm)
	}
	if !strings.Contains(sm, "svc-0039") {
		t.Errorf("SMTP body must include every sensor:\n%s", sm)
	}
}

// TestStormFlushSilencedInMaintenance: maintenance can begin AFTER the
// storm entries were queued (the individual alerts were each gated at
// launch, pre-maintenance; the flush fires up to stormWindow later).
// flushStorm must re-check alertsEnabled() and drop the summary — a storm
// summary is an alert, and maintenance silences all of them.
func TestStormFlushSilencedInMaintenance(t *testing.T) {
	withPlainTransport(t, func() {
		pw, db, getBodies, cleanup := newStormTestWorker(t)
		defer cleanup()
		// Two downed sensors in the queue — the exact rack-outage shape.
		insertStormSensor(t, db, "m0")
		insertStormSensor(t, db, "m1")
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id IN ('m0','m1')`); err != nil {
			t.Fatalf("set m0/m1 error: %v", err)
		}
		pw.mu.Lock()
		pw.sensors["m0"] = &ProbeState{id: "m0", lastStatus: "error"}
		pw.sensors["m1"] = &ProbeState{id: "m1", lastStatus: "error"}
		pw.mu.Unlock()
		pw.stormMu.Lock()
		pw.storms[stormDirOutage].queue = append(pw.storms[stormDirOutage].queue,
			stormEntry{id: "m0", name: "m0", target: "127.0.0.1", oldState: "up", state: "error"},
			stormEntry{id: "m1", name: "m1", target: "127.0.0.1", oldState: "up", state: "error"},
		)
		pw.stormMu.Unlock()
		// Maintenance flips on AFTER the queue filled.
		if err := db.SetSetting("maintenance_mode", "1"); err != nil {
			t.Fatalf("enable maintenance: %v", err)
		}
		pw.reloadAlertSettings()
		if pw.alertsEnabled() {
			t.Fatal("test setup: alerts must be silenced in maintenance")
		}
		pw.stormMu.Lock()
		armedAt := pw.storms[stormDirOutage].windowStart
		pw.stormMu.Unlock()
		pw.flushStorm(stormDirOutage, armedAt)
		time.Sleep(100 * time.Millisecond) // settle any (bogus) async delivery
		if bodies := getBodies(); len(bodies) != 0 {
			t.Errorf("maintenance: storm summary delivered (%d bodies), want 0", len(bodies))
		}
	})
}

// TestStormSummarySilencedInMaintenance: the delivery-time gate. The flush
// gate runs in flushStorm; deliverStormSummary is async (launchAlert), so
// maintenance can flip in the gap. The re-check at the top of
// deliverStormSummary drops the summary there.
func TestStormSummarySilencedInMaintenance(t *testing.T) {
	withPlainTransport(t, func() {
		pw, db, getBodies, cleanup := newStormTestWorker(t)
		defer cleanup()
		insertStormSensor(t, db, "g0")
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'g0'`); err != nil {
			t.Fatalf("set g0 error: %v", err)
		}
		pw.mu.Lock()
		pw.sensors["g0"] = &ProbeState{id: "g0", lastStatus: "error"}
		pw.mu.Unlock()
		if err := db.SetSetting("maintenance_mode", "1"); err != nil {
			t.Fatalf("enable maintenance: %v", err)
		}
		pw.reloadAlertSettings()
		// Exactly what flushStorm hands to launchAlert for a still-down
		// sensor — with maintenance on in the gap.
		pw.deliverStormSummary([]stormEntry{{id: "g0", name: "g0", target: "127.0.0.1", oldState: "up", state: "error"}}, stormDirOutage, false)
		if bodies := getBodies(); len(bodies) != 0 {
			t.Errorf("maintenance: storm summary delivered (%d bodies), want 0", len(bodies))
		}
	})
}

// TestStormFlushDropsMovedOnSensors: the flush filter only dropped "up",
// so a sensor that PARTIALLY recovered (error -> warning) stayed in the
// summary — contradicting the partial-recovery card already delivered
// individually (stormAdmit exempts recoveries from coalescing). The filter
// must drop every entry whose sensor no longer holds the entry's state:
// recovered (now "up"), partially recovered (now "warning"), and degraded
// further (entry "warning", now "error" — the newer error transition
// alerted individually, so the older line is stale). A sensor still in the
// entry's state is kept.
func TestStormFlushDropsMovedOnSensors(t *testing.T) {
	withPlainTransport(t, func() {
		pw, db, getBodies, cleanup := newStormTestWorker(t)
		defer cleanup()
		// p0: queued as up->error, now warning (partial recovery fired).
		// p1: queued as up->warning, now error (degraded further; the
		//     newer error transition alerted individually).
		// k0: queued as up->error, still error (the control — kept).
		for _, id := range []string{"p0", "p1", "k0"} {
			insertStormSensor(t, db, id)
		}
		if _, err := db.Exec(`UPDATE sensors SET status = 'warning' WHERE id = 'p0'`); err != nil {
			t.Fatalf("set p0 warning: %v", err)
		}
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id IN ('p1','k0')`); err != nil {
			t.Fatalf("set p1/k0 error: %v", err)
		}
		pw.mu.Lock()
		pw.sensors["p0"] = &ProbeState{id: "p0", lastStatus: "warning"}
		pw.sensors["p1"] = &ProbeState{id: "p1", lastStatus: "error"}
		pw.sensors["k0"] = &ProbeState{id: "k0", lastStatus: "error"}
		pw.mu.Unlock()
		pw.stormMu.Lock()
		pw.storms[stormDirOutage].queue = append(pw.storms[stormDirOutage].queue,
			stormEntry{id: "p0", name: "p0", target: "127.0.0.1", oldState: "up", state: "error"},
			stormEntry{id: "p1", name: "p1", target: "127.0.0.1", oldState: "up", state: "warning"},
			stormEntry{id: "k0", name: "k0", target: "127.0.0.1", oldState: "up", state: "error"},
		)
		pw.stormMu.Unlock()
		pw.stormMu.Lock()
		armedAt := pw.storms[stormDirOutage].windowStart
		pw.stormMu.Unlock()
		pw.flushStorm(stormDirOutage, armedAt)
		// k0 is kept, so a summary is delivered; poll for it (same reason
		// as TestStormCoalescing: the flush lands after alertWG drains).
		var bodies []string
		deadline := time.Now().Add(2 * time.Second)
		for {
			bodies = getBodies()
			done := false
			for _, b := range bodies {
				if strings.Contains(b, "alert storm") {
					done = true
				}
			}
			if done || time.Now().After(deadline) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		var s string
		for _, b := range bodies {
			if strings.Contains(b, "alert storm") {
				s = b
			}
		}
		if !strings.Contains(s, "k0") {
			t.Errorf("summary must keep the still-down sensor k0:\n%s", s)
		}
		if strings.Contains(s, "p0") {
			t.Errorf("summary lists p0 as down — it partially recovered (the card already fired):\n%s", s)
		}
		if strings.Contains(s, "p1") {
			t.Errorf("summary lists a stale warning line for p1 — it degraded to error individually:\n%s", s)
		}
	})
}

// TestStormSummaryDropsMovedOnBeforePost: the same contract at the post
// boundary — a sensor the flush filter KEPT (it was "error" at flush time)
// but that partially recovered in the gap (now "warning") must not be
// listed as "error" in a summary landing after its partial-recovery card.
func TestStormSummaryDropsMovedOnBeforePost(t *testing.T) {
	withPlainTransport(t, func() {
		pw, db, getBodies, cleanup := newStormTestWorker(t)
		defer cleanup()
		insertStormSensor(t, db, "q0")
		insertStormSensor(t, db, "q1")
		if _, err := db.Exec(`UPDATE sensors SET status = 'warning' WHERE id = 'q0'`); err != nil {
			t.Fatalf("set q0 warning: %v", err)
		}
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'q1'`); err != nil {
			t.Fatalf("set q1 error: %v", err)
		}
		pw.mu.Lock()
		pw.sensors["q0"] = &ProbeState{id: "q0", lastStatus: "warning"}
		pw.sensors["q1"] = &ProbeState{id: "q1", lastStatus: "error"}
		pw.mu.Unlock()
		pw.deliverStormSummary([]stormEntry{
			{id: "q0", name: "q0", target: "127.0.0.1", oldState: "up", state: "error"},
			{id: "q1", name: "q1", target: "127.0.0.1", oldState: "up", state: "error"},
		}, stormDirOutage, false)
		bodies := getBodies()
		if len(bodies) != 1 {
			t.Fatalf("deliveries = %d, want 1 (q1 still down)", len(bodies))
		}
		b := bodies[0]
		if strings.Contains(b, "q0") {
			t.Errorf("summary lists q0 as down — it partially recovered:\n%s", b)
		}
		if !strings.Contains(b, "q1") {
			t.Errorf("summary must keep q1 (still down):\n%s", b)
		}
	})
}

// ---- consolidated from storm_summary_retry_test.go ----

// --- m1: storm summary retry is a single batch, never N per-entry goroutines ---

// TestStormSummaryTotalFailureRetriesOnce: when the whole coalesced summary
// fails on all providers, the retry must be exactly ONE batch re-offer (not
// one goroutine per entry — N goroutines re-entering sendAlert/stormAdmit,
// ceil(N/10) cascading waves). With a dead endpoint the whole batch fails;
// the retry fires once (one extra POST), then stops.
func TestStormSummaryTotalFailureRetriesOnce(t *testing.T) {
	var (
		mu    sync.Mutex
		count int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		count++
		mu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	db := newTestDB(t)
	pw := NewProbeWorker(db)
	defer pw.StopAlerts()
	if err := db.SetSetting("google_chat_url", srv.URL); err != nil {
		t.Fatalf("set google_chat_url: %v", err)
	}
	pw.reloadAlertSettings()

	// Shorten the retry delays for the test: jitter uses recoveryRetryDelay
	// as its base, and in-band delivery attempts must fail fast so the batch
	// retry completes inside the closure (a deferred transport restore races
	// any goroutine still in the retry loop).
	oldDelay := recoveryRetryDelay
	oldRetries := alertRetryDelays
	recoveryRetryDelay = 20 * time.Millisecond
	alertRetryDelays = nil
	defer func() {
		recoveryRetryDelay = oldDelay
		alertRetryDelays = oldRetries
	}()

	var entries []stormEntry
	for i := 0; i < 3; i++ {
		id := fmt.Sprintf("s%d", i)
		entries = append(entries, stormEntry{id: id, name: id, target: "127.0.0.1", oldState: "up", state: "error"})
		pw.mu.Lock()
		pw.sensors[id] = &ProbeState{id: id, lastStatus: "error"}
		pw.mu.Unlock()
	}

	withPlainTransport(t, func() { // loopback httptest vs the SSRF blocklist
		pw.deliverStormSummary(entries, stormDirOutage, false)
		// Poll until the 1 immediate + 1 batch-retry POST have landed, then
		// settle briefly so no retry goroutine is in flight when the deferred
		// transport restore runs.
		deadline := time.Now().Add(5 * time.Second)
		for {
			mu.Lock()
			c := count
			mu.Unlock()
			if c >= 2 || time.Now().After(deadline) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		// Wait for the retry goroutine to fully exit so the deferred
		// transport/delay restores can't race its in-band retry loop.
		done := make(chan struct{})
		go func() {
			pw.alertWG.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("storm summary retry goroutine did not drain in 5s")
		}
	})

	mu.Lock()
	defer mu.Unlock()
	// 1 immediate attempt + 1 batch retry = 2 total POSTs. The old
	// per-entry path would have produced 1 + N (3) = 4.
	if count != 2 {
		t.Fatalf("POST count = %d, want 2 (1 batch attempt + 1 batch retry)", count)
	}
}

// ---- consolidated from storm_test.go ----

// sameCert reports whether two loaded certs carry identical leaf DER.
func sameCert(a, b *tls.Certificate) bool { return bytes.Equal(a.Leaf.Raw, b.Leaf.Raw) }

// withStormBudget runs fn with the storm budget shrunk to (budget, window),
// restoring the originals afterwards.
func withStormBudget(t *testing.T, budget int, window time.Duration, fn func()) {
	t.Helper()
	oldBudget, oldWindow := stormBudget, stormWindow
	stormBudget, stormWindow = budget, window
	defer func() { stormBudget, stormWindow = oldBudget, oldWindow }()
	fn()
}

// newStormTestWorker builds a worker with a google_chat provider pointing at
// a capture server; bodies (the "text" field) are returned via the closure.
func newStormTestWorker(t *testing.T) (*ProbeWorker, *store.Store, func() []string, func()) {
	t.Helper()
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	var (
		mu     sync.Mutex
		bodies []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		mu.Lock()
		bodies = append(bodies, b["text"])
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	_ = db.SetSetting("google_chat_url", srv.URL)
	// The provider is set AFTER NewProbeWorker (which loaded the snapshot
	// with no providers), so reload the snapshot to pick it up — the same
	// swap the production PUT /api/settings path does.
	pw.reloadAlertSettings()
	get := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := make([]string, len(bodies))
		copy(out, bodies)
		return out
	}
	cleanup := func() {
		pw.StopAlerts()
		srv.Close()
	}
	return pw, db, get, cleanup
}

func insertStormSensor(t *testing.T, db *store.Store, id string) {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 15, 1000, 25, 2, 5, 'active', 'up', ?)`, id, id, now); err != nil {
		t.Fatalf("insert sensor %s: %v", id, err)
	}
}

// TestStormCoalescing: 5 simultaneous error alerts with a budget of 3 must
// produce exactly 3 individual alerts + ONE coalesced summary carrying the
// 2 suppressed sensors — 4 deliveries total, not 5.
func TestStormCoalescing(t *testing.T) {
	withStormBudget(t, 3, 200*time.Millisecond, func() {
		withPlainTransport(t, func() { // loopback httptest vs the SSRF blocklist
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			for i := 0; i < 5; i++ {
				insertStormSensor(t, db, fmt.Sprintf("s%d", i))
			}
			for i := 0; i < 5; i++ {
				i := i
				pw.launchAlert(func() {
					pw.sendAlert(fmt.Sprintf("s%d", i), fmt.Sprintf("s%d", i), "127.0.0.1", "up", "error", 0)
				})
			}
			// Mirror the engine: the probe loop writes the new status to the DB
			// BEFORE launching the alert (probe.go: DB UPDATE → launchAlert).
			// The storm flush filters its queue on that column.
			for i := 0; i < 5; i++ {
				if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = ?`, fmt.Sprintf("s%d", i)); err != nil {
					t.Fatalf("set s%d error: %v", i, err)
				}
			}
			// Wait for the coalesced summary: the flush fires at window end,
			// AFTER the individual deliveries have drained alertWG, so
			// DrainAlerts alone returns before it (and racing it is what the
			// race detector flags). Poll for 3 individual + 1 summary.
			var bodies []string
			deadline := time.Now().Add(2 * time.Second)
			for {
				bodies = getBodies()
				if len(bodies) >= 4 || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			var individual, summaries int
			var summaryBody string
			for _, b := range bodies {
				if strings.Contains(b, "alert storm") {
					summaries++
					summaryBody = b
				} else {
					individual++
				}
			}
			if individual != 3 {
				t.Errorf("individual alerts = %d, want 3 (budget)", individual)
			}
			if summaries != 1 {
				t.Fatalf("storm summaries = %d, want exactly 1", summaries)
			}
			if !strings.Contains(summaryBody, "2 sensors changed state") {
				t.Errorf("summary should name 2 suppressed sensors, got:\n%s", summaryBody)
			}
			// Every sensor appears exactly once across individual + summary.
			for i := 0; i < 5; i++ {
				id := fmt.Sprintf("s%d", i)
				n := 0
				for _, b := range bodies {
					if strings.Contains(b, "*Sensor*: "+id) || strings.Contains(b, id+": up → error") {
						n++
					}
				}
				if n != 1 {
					t.Errorf("sensor %s appears %d times, want exactly 1", id, n)
				}
			}
		})
	})
}

// TestRecoveryStormCoalescingOverBudget: recoveries
// ride their OWN storm budget, symmetric with the down direction — at
// recovery budget 0 the operator hears ONE coalesced "recovery storm"
// summary, not N individual cards fanning out N×providers concurrent
// deliveries. (Always admitting recoveries would let a 500-1,000-sensor mass
// recovery bypass coalescing entirely.)
func TestRecoveryStormCoalescingOverBudget(t *testing.T) {
	withRecoveryStormBudget(t, 0, 500*time.Millisecond, func() {
		withPlainTransport(t, func() { // loopback httptest vs the SSRF blocklist
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "r0")
			insertStormSensor(t, db, "r1")
			// Mirror the engine: the probe loop stamps the new status in
			// the DB before the alert fires — the flush filter reads it.
			if _, err := db.Exec(`UPDATE sensors SET status = 'up' WHERE id IN ('r0','r1')`); err != nil {
				t.Fatalf("set r0/r1 up: %v", err)
			}
			pw.launchAlert(func() { pw.sendAlert("r0", "r0", "127.0.0.1", "error", "up", 0) })
			pw.launchAlert(func() { pw.sendAlert("r1", "r1", "127.0.0.1", "error", "up", 0) })
			// The flush lands at window end, AFTER alertWG drains — poll
			// (same shape as TestStormCoalescing).
			var bodies []string
			deadline := time.Now().Add(2 * time.Second)
			for {
				bodies = getBodies()
				if len(bodies) >= 1 || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if len(bodies) != 1 {
				t.Fatalf("deliveries at recovery budget 0 = %d, want 1 (the coalesced summary)", len(bodies))
			}
			b := bodies[0]
			if !strings.Contains(b, "recovery storm") {
				t.Fatalf("delivery must be a recovery storm summary:\n%s", b)
			}
			if !strings.Contains(b, "2 sensors recovered") {
				t.Errorf("summary must count 2 recovered sensors:\n%s", b)
			}
			for _, id := range []string{"r0", "r1"} {
				if !strings.Contains(b, id+": error → up") {
					t.Errorf("summary missing %s:\n%s", id, b)
				}
			}
		})
	})
}

// TestStormFlushDropsRecovered: a suppressed sensor that recovers before the
// flush must not appear in the summary (it would contradict the recovery
// alert it raced).
func TestStormFlushDropsRecovered(t *testing.T) {
	withStormBudget(t, 0, 500*time.Millisecond, func() {
		withPlainTransport(t, func() { // loopback httptest vs the SSRF blocklist
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "a0")
			insertStormSensor(t, db, "a1")
			pw.launchAlert(func() { pw.sendAlert("a0", "a0", "127.0.0.1", "up", "error", 0) })
			pw.launchAlert(func() { pw.sendAlert("a1", "a1", "127.0.0.1", "up", "error", 0) })
			// Mirror the engine's DB write (see TestStormCoalescing).
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id IN ('a0','a1')`); err != nil {
				t.Fatalf("set a0/a1 error: %v", err)
			}

			// Wait until BOTH are in the suppressed queue. Budget is 0, not 1:
			// with a budget of 1 the FIRST alert is admitted individually and
			// only the second is queued, so WHICH one ends up queued is a coin
			// flip between the two concurrent launchAlert goroutines — and the
			// assertions below (summary has a0, not a1) only hold when a0 is
			// the queued one. When the race went the other way (a0 admitted,
			// a1 queued), a1 recovered → dropped → empty queue → no summary
			// ("summaries = 0, want 1"): the flake. Budget 0 queues BOTH
			// deterministically (no admission), so the recovered-sensor drop is
			// tested against a guaranteed non-empty summary.
			deadline := time.Now().Add(3 * time.Second)
			for {
				pw.stormMu.Lock()
				n := len(pw.storms[stormDirOutage].queue)
				pw.stormMu.Unlock()
				if n >= 2 || time.Now().After(deadline) {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			// a1 recovers before the window elapses.
			if _, err := db.Exec(`UPDATE sensors SET status = 'up' WHERE id = 'a1'`); err != nil {
				t.Fatalf("mark a1 up: %v", err)
			}
			// Poll for the summary (same reason as TestStormCoalescing: the
			// flush lands after alertWG has drained).
			var bodies []string
			deadline = time.Now().Add(2 * time.Second)
			for {
				bodies = getBodies()
				hasSummary := false
				for _, b := range bodies {
					if strings.Contains(b, "alert storm") {
						hasSummary = true
					}
				}
				if hasSummary || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			var summaries []string
			for _, b := range bodies {
				if strings.Contains(b, "alert storm") {
					summaries = append(summaries, b)
				}
			}
			if len(summaries) != 1 {
				t.Fatalf("summaries = %d, want 1", len(summaries))
			}
			s := summaries[0]
			if !strings.Contains(s, "a0: up → error") {
				t.Errorf("summary missing the still-down sensor a0:\n%s", s)
			}
			if strings.Contains(s, "a1:") {
				t.Errorf("summary includes recovered sensor a1:\n%s", s)
			}
		})
	})
}

// TestPartialRecoveryStormCoalescing: a partial
// recovery (error -> warning) is a recovery — it rides the recovery storm
// budget exactly like error -> up. At recovery budget 0 it is coalesced
// into the "recovery storm" summary; the line shows "error → warning"
// verbatim so the partial nature is not lost.
func TestPartialRecoveryStormCoalescing(t *testing.T) {
	withRecoveryStormBudget(t, 0, 500*time.Millisecond, func() {
		withPlainTransport(t, func() { // loopback httptest vs the SSRF blocklist
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "p0")
			if _, err := db.Exec(`UPDATE sensors SET status = 'warning' WHERE id = 'p0'`); err != nil {
				t.Fatalf("set p0 warning: %v", err)
			}
			pw.launchAlert(func() { pw.sendAlert("p0", "p0", "127.0.0.1", "error", "warning", 0) })
			var bodies []string
			deadline := time.Now().Add(2 * time.Second)
			for {
				bodies = getBodies()
				if len(bodies) >= 1 || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if len(bodies) != 1 {
				t.Fatalf("partial recovery at recovery budget 0: deliveries = %d, want 1 (the coalesced summary)", len(bodies))
			}
			b := bodies[0]
			if !strings.Contains(b, "recovery storm") {
				t.Fatalf("delivery must be a recovery storm summary:\n%s", b)
			}
			if !strings.Contains(b, "p0: error → warning") {
				t.Errorf("summary must show the partial transition verbatim:\n%s", b)
			}
		})
	})
}

// TestStormFlushDedupesPerSensor: a sensor that flapped
// twice inside one storm window (up -> error, then warning -> error) leaves
// TWO entries in the queue. The summary must carry only the LATEST
// transition per sensor — the older line is stale by definition — with the
// header counting sensors, not transitions.
func TestStormFlushDedupesPerSensor(t *testing.T) {
	withStormBudget(t, 0, 500*time.Millisecond, func() {
		withPlainTransport(t, func() {
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "f0")
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'f0'`); err != nil {
				t.Fatalf("set f0 error: %v", err)
			}
			pw.mu.Lock()
			pw.sensors["f0"] = &ProbeState{id: "f0", lastStatus: "error"}
			pw.mu.Unlock()
			pw.stormMu.Lock()
			// Built through the PRODUCTION dedupe path: appendStormEntry
			// replaces in place via the id index, so the queue holds the
			// latest transition only — flushStorm renders as-is (the old
			// latest-wins dedupe inside flushStorm was dead code).
			pw.storms[stormDirOutage].queue = appendStormEntry(pw.storms[stormDirOutage].queue, pw.storms[stormDirOutage].queueIdx,
				stormEntry{id: "f0", name: "f0", target: "127.0.0.1", oldState: "up", state: "error"})
			pw.storms[stormDirOutage].queue = appendStormEntry(pw.storms[stormDirOutage].queue, pw.storms[stormDirOutage].queueIdx,
				stormEntry{id: "f0", name: "f0", target: "127.0.0.1", oldState: "warning", state: "error"})
			pw.stormMu.Unlock()
			pw.stormMu.Lock()
			armedAt := pw.storms[stormDirOutage].windowStart
			pw.stormMu.Unlock()
			pw.flushStorm(stormDirOutage, armedAt)
			var bodies []string
			deadline := time.Now().Add(2 * time.Second)
			for {
				bodies = getBodies()
				done := false
				for _, b := range bodies {
					if strings.Contains(b, "alert storm") {
						done = true
					}
				}
				if done || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			var s string
			for _, b := range bodies {
				if strings.Contains(b, "alert storm") {
					s = b
				}
			}
			if !strings.Contains(s, "f0: warning → error") {
				t.Errorf("summary must keep the latest transition:\\n%s", s)
			}
			if strings.Contains(s, "f0: up → error") {
				t.Errorf("summary must drop the superseded transition:\\n%s", s)
			}
			if !strings.Contains(s, "1 sensors changed state") {
				t.Errorf("header must count 1 sensor, not 2 transitions:\\n%s", s)
			}
		})
	})
}

// TestStormFlushUsesInMemoryStatus: flushStorm filters
// recovered sensors by their CURRENT status. During a real storm the sensors
// are actively probed, so the in-memory lastStatus is the freshest source —
// reading it (currentStatus) avoids one SQLite round-trip per queued entry
// and beats a DB row a tick behind. A sensor that is 'up' in memory but
// still 'error' in the DB must be DROPPED; one that is 'error' in both must
// be KEPT.
func TestStormFlushUsesInMemoryStatus(t *testing.T) {
	withStormBudget(t, 0, 500*time.Millisecond, func() {
		withPlainTransport(t, func() {
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			// Both a0 and a1 are 'error' in the DB (the storm that queued
			// them). a0 has since recovered IN MEMORY (lastStatus 'up');
			// a1 is still down in memory too.
			insertStormSensor(t, db, "a0")
			insertStormSensor(t, db, "a1")
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id IN ('a0','a1')`); err != nil {
				t.Fatalf("set a0/a1 error: %v", err)
			}
			pw.mu.Lock()
			pw.sensors["a0"] = &ProbeState{id: "a0", lastStatus: "up"}    // recovered in memory
			pw.sensors["a1"] = &ProbeState{id: "a1", lastStatus: "error"} // still down
			pw.mu.Unlock()
			pw.stormMu.Lock()
			pw.storms[stormDirOutage].queue = append(pw.storms[stormDirOutage].queue,
				stormEntry{id: "a0", name: "a0", target: "127.0.0.1", oldState: "up", state: "error"},
				stormEntry{id: "a1", name: "a1", target: "127.0.0.1", oldState: "up", state: "error"},
			)
			pw.stormMu.Unlock()
			pw.stormMu.Lock()
			armedAt := pw.storms[stormDirOutage].windowStart
			pw.stormMu.Unlock()
			pw.flushStorm(stormDirOutage, armedAt)
			// a1 is kept, so a summary is delivered; poll for it.
			var bodies []string
			deadline := time.Now().Add(2 * time.Second)
			for {
				bodies = getBodies()
				done := false
				for _, b := range bodies {
					if strings.Contains(b, "alert storm") {
						done = true
					}
				}
				if done || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			var s string
			for _, b := range bodies {
				if strings.Contains(b, "alert storm") {
					s = b
				}
			}
			if !strings.Contains(s, "a1") {
				t.Errorf("summary must keep a1 (still down):\n%s", s)
			}
			if strings.Contains(s, "a0") {
				t.Errorf("summary must drop a0 (recovered in memory):\n%s", s)
			}
		})
	})
}

// TestStormSummaryDropsRecoveredBeforePost: the flush-time
// filter (TestStormFlushDropsRecovered) only catches recoveries that happen
// BEFORE flushStorm runs. This covers the other half of the window: a sensor
// that the flush filter KEEPT (it was "error" at flush time) but that
// recovers AFTER the filter, before the async post. The summary bypasses the
// per-sensor ordering gate, so the recovery alert (ordered on that gate) can
// land first — then the summary lists the sensor as "error", contradicting
// the recovery. deliverStormSummary must re-check each entry's status and
// drop the recovered ones before building the body.
func TestStormSummaryDropsRecoveredBeforePost(t *testing.T) {
	withPlainTransport(t, func() {
		pw, db, getBodies, cleanup := newStormTestWorker(t)
		defer cleanup()
		// r10 is in the storm queue (errored at flush time). The flush filter
		// ran and kept it (it was "error" then). It has since recovered: the
		// in-memory lastStatus is "up" and the DB row agrees.
		insertStormSensor(t, db, "r10")
		if _, err := db.Exec(`UPDATE sensors SET status = 'up' WHERE id = 'r10'`); err != nil {
			t.Fatalf("set r10 up: %v", err)
		}
		pw.mu.Lock()
		pw.sensors["r10"] = &ProbeState{id: "r10", lastStatus: "up"}
		pw.mu.Unlock()
		// Deliver the summary with r10 (now "up") — exactly what flushStorm
		// hands to launchAlert after its filter keeps r10. deliverStormSummary
		// is synchronous here (no launchAlert), so the post is done by the
		// time it returns.
		pw.deliverStormSummary([]stormEntry{{id: "r10", name: "r10", target: "127.0.0.1", oldState: "up", state: "error"}}, stormDirOutage, false)
		bodies := getBodies()
		for _, b := range bodies {
			if strings.Contains(b, "r10") {
				t.Errorf("summary lists recovered sensor r10 (lands after its recovery alert):\n%s", b)
			}
		}
		// A summary whose entries all recovered before the post is not sent.
		if len(bodies) != 0 {
			t.Errorf("deliveries = %d, want 0 (every entry recovered before the post)", len(bodies))
		}
	})
}

// --- m10: TLS cert hot reload ---

// writeTestCertPEM writes a fresh self-signed ECDSA pair to (certPath,
// keyPath). Each call produces a distinct key/cert.
func writeTestCertPEM(t *testing.T, certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "pulsemon-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
}

// TestHotReloadCert pins the hot-reload contract: the served pair follows the files
// (a renewal takes effect at the next handshake, no restart), and a broken
// reload keeps the last good pair instead of failing handshakes.
func TestHotReloadCert(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	writeTestCertPEM(t, certPath, keyPath)

	certStatMemo = 0 // test: see every file change immediately
	t.Cleanup(func() { certStatMemo = time.Second })
	get := hotReloadCert(certPath, keyPath, nil)
	c1, err := get(nil)
	if err != nil {
		t.Fatalf("initial load: %v", err)
	}

	// Renew: new pair, explicitly bumped mtime (no reliance on FS
	// timestamp granularity).
	writeTestCertPEM(t, certPath, keyPath)
	future := time.Now().Add(time.Second)
	if err := os.Chtimes(certPath, time.Time{}, future); err != nil {
		t.Fatalf("chtime: %v", err)
	}
	c2, err := get(nil)
	if err != nil {
		t.Fatalf("reload after renewal: %v", err)
	}
	if sameCert(c1, c2) {
		t.Fatal("renewal did not take effect — the old pair is still served")
	}

	// Second call with unchanged files: same pair, no reload churn.
	c2b, err := get(nil)
	if err != nil {
		t.Fatalf("cached call: %v", err)
	}
	if !sameCert(c2, c2b) {
		t.Fatal("unchanged files must serve the cached pair")
	}

	// Corrupt the cert: the reload fails, but the LAST GOOD pair is kept
	// (handshakes keep working until the file is repaired).
	if err := os.WriteFile(certPath, []byte("garbage"), 0o600); err != nil {
		t.Fatalf("corrupt cert: %v", err)
	}
	if err := os.Chtimes(certPath, time.Time{}, time.Now().Add(2*time.Second)); err != nil {
		t.Fatalf("chtime: %v", err)
	}
	c3, err := get(nil)
	if err != nil {
		t.Fatalf("corrupt reload must keep the last good pair, got error: %v", err)
	}
	if !sameCert(c3, c2) {
		t.Fatal("corrupt reload changed the served pair")
	}

	// Repair: the next handshake picks up the good pair again.
	writeTestCertPEM(t, certPath, keyPath)
	if err := os.Chtimes(certPath, time.Time{}, time.Now().Add(3*time.Second)); err != nil {
		t.Fatalf("chtime: %v", err)
	}
	c4, err := get(nil)
	if err != nil {
		t.Fatalf("reload after repair: %v", err)
	}
	if sameCert(c4, c2) {
		t.Fatal("repair did not take effect — the old pair is still served")
	}
}

// logWriter is an io.Writer that hands each non-empty line to a callback.
type logWriter struct {
	add func(string)
}

func (w *logWriter) Write(p []byte) (int, error) {
	for _, line := range strings.Split(string(p), "\n") {
		if line != "" {
			w.add(line)
		}
	}
	return len(p), nil
}

// TestHotReloadCertNoRespinWhileBroken: a failed reload
// must NOT re-parse + re-log on every handshake for as long as the files stay
// broken. Leaving certMT/keyMT unset on failure would make
// every handshake see the changed mtime, re-run tls.LoadX509KeyPair, and log — a
// log-spam + CPU cost on a busy TLS server. Recording the (broken)
// mtimes on failure retries the reload only when a file's mtime changes
// again. Each failed reload logs exactly one line, so the log count is a
// direct count of re-parse attempts.
func TestHotReloadCertNoRespinWhileBroken(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	writeTestCertPEM(t, certPath, keyPath)

	certStatMemo = 0 // test: see every file change immediately
	t.Cleanup(func() { certStatMemo = time.Second })
	get := hotReloadCert(certPath, keyPath, nil)
	if _, err := get(nil); err != nil {
		t.Fatalf("initial load: %v", err)
	}

	// Capture log output (mutex-guarded: safe if any goroutine logs).
	var (
		lcMu    sync.Mutex
		lcLines []string
	)
	lcWriter := &logWriter{add: func(line string) {
		lcMu.Lock()
		lcLines = append(lcLines, line)
		lcMu.Unlock()
	}}
	oldOut := log.Writer()
	log.SetOutput(lcWriter)
	defer log.SetOutput(oldOut)
	failLines := func() int {
		lcMu.Lock()
		defer lcMu.Unlock()
		n := 0
		for _, line := range lcLines {
			if strings.Contains(line, "tls: cert reload from") {
				n++
			}
		}
		return n
	}
	clearLines := func() {
		lcMu.Lock()
		lcLines = nil
		lcMu.Unlock()
	}

	// Corrupt the cert and bump its mtime so the reload is triggered.
	if err := os.WriteFile(certPath, []byte("garbage"), 0o600); err != nil {
		t.Fatalf("corrupt cert: %v", err)
	}
	if err := os.Chtimes(certPath, time.Time{}, time.Now().Add(time.Second)); err != nil {
		t.Fatalf("chtime: %v", err)
	}

	// First broken handshake: reload attempted, fails, keeps the last good
	// pair, logs exactly ONCE.
	if _, err := get(nil); err != nil {
		t.Fatalf("broken reload must keep the last good pair: %v", err)
	}
	if n := failLines(); n != 1 {
		t.Fatalf("first broken handshake logged %d reload-failure lines, want 1", n)
	}
	clearLines()

	// Repeated handshakes, files STILL broken (same mtime): no re-parse, no
	// re-log. A missing mtime record would make each of these log again.
	for i := 0; i < 5; i++ {
		if _, err := get(nil); err != nil {
			t.Fatalf("broken handshake %d must keep the last good pair: %v", i, err)
		}
	}
	if n := failLines(); n != 0 {
		t.Fatalf("5 unchanged-broken handshakes logged %d reload-failure lines, want 0 (no respin while the files are unchanged)", n)
	}

	// Repair (new pair, bumped mtime): the reload is retried and succeeds —
	// no failure log.
	writeTestCertPEM(t, certPath, keyPath)
	if err := os.Chtimes(certPath, time.Time{}, time.Now().Add(2*time.Second)); err != nil {
		t.Fatalf("chtime: %v", err)
	}
	if _, err := get(nil); err != nil {
		t.Fatalf("repair reload: %v", err)
	}
	if n := failLines(); n != 0 {
		t.Fatalf("repair handshake logged %d reload-failure lines, want 0 (reload succeeded)", n)
	}
}

// TestStormSummaryMarkdownEscapesAsterisks: stormSummaryMarkdown wraps
// each line in *…*. * is
// legal in sensor names (validSensorName only blocks quotes/angles/backticks/
// controls), so a raw * in a NAME renders as literal formatting in Google
// Chat / Discord — the name must be backslash-escaped. The target's markup
// characters (including *) are percent-encoded (alertDisplayTarget, m10):
// a stray * in the target could pair with the line's own emphasis markers
// or with another entry's *, and %2A keeps the URL valid and clickable —
// the old n4 "verbatim" rule was about mdEscape's BACKSLASHES, which
// corrupt the link; percent-encoding does not (deliberate pin update,
// DECISIONS → m10-target-markup-caps). The emphasis markers (format
// string, not data) stay intact.
func TestStormSummaryMarkdownEscapesAsterisks(t *testing.T) {
	entries := []stormEntry{
		{id: "a", name: "nas*01", target: "https://nas.lan/x*y", oldState: "up", state: "error"},
	}
	md := stormSummaryMarkdown(entries, 0, stormDirOutage, false)
	// Name's * is escaped; the target's * is percent-encoded (clickable).
	want := "*nas\\*01: up → error (https://nas.lan/x%2Ay)*"
	if !strings.Contains(md, want) {
		t.Fatalf("markdown line wrong (name escaped, target markup-encoded):\n%s\nwant line %q", md, want)
	}
	if !strings.Contains(md, "*pulsemon: alert storm — 1 sensors changed state (coalesced to limit alert noise)*") {
		t.Fatalf("header emphasis lost: %q", md)
	}
}

// TestStormSummaryMentionNeutralizationScopedToMarkdown:
// discordMentionSafe injects an invisible \u200b into @everyone/@here to
// defuse Discord mass-mentions. That neutralization belongs ONLY to the
// Discord markdown path (m20 scoped it: the discord flag selects it) —
// the Google Chat markdown path keeps mention tokens verbatim (the
// neutralizer corrupts copy-pasteable URLs containing @here/@everyone,
// and Google Chat's mass-mention surface is the URL shape
// alertDisplayTarget already percent-encodes), and the Telegram (HTML)
// and SMTP (plain) summaries must carry the sensor name verbatim, or
// the invisible char corrupts email copy-paste and renders as tofu in
// non-UTF-8 readers.
// History: docs/DECISIONS.md -> m-batch-20261214-m20-storm-mention-scope.
func TestStormSummaryMentionNeutralizationScopedToMarkdown(t *testing.T) {
	entries := []stormEntry{
		{id: "a", name: "@everyone", target: "10.0.0.1", oldState: "up", state: "error"},
	}
	const zwsp = "\u200b"
	// Markdown (Discord): the mention IS neutralized.
	if md := stormSummaryMarkdown(entries, 0, stormDirOutage, true); !strings.Contains(md, zwsp) {
		t.Errorf("discord markdown summary must neutralize the mention (want %q present): %q", zwsp, md)
	}
	// Markdown (Google Chat): raw mention tokens survive (m20).
	if md := stormSummaryMarkdown(entries, 0, stormDirOutage, false); strings.Contains(md, zwsp) {
		t.Errorf("google chat markdown summary must NOT carry the zero-width space: %q", md)
	}
	// Plain (SMTP) and HTML (Telegram): the mention is NOT neutralized.
	if p := stormSummaryPlain(entries, 0, stormDirOutage); strings.Contains(p, zwsp) {
		t.Errorf("SMTP plain summary must not carry the zero-width space: %q", p)
	}
	if h := stormSummaryHTML(entries, 0, stormDirOutage); strings.Contains(h, zwsp) {
		t.Errorf("Telegram HTML summary must not carry the zero-width space: %q", h)
	}
	// The plain summary carries the sensor name verbatim.
	if p := stormSummaryPlain(entries, 0, stormDirOutage); !strings.Contains(p, "@everyone") {
		t.Errorf("SMTP plain summary must carry the sensor name verbatim: %q", p)
	}
}

// TestStormSummaryMarkdownTargetMentionNeutralized:
// the storm summary goes to Discord (case "discord" in
// deliverStormSummary). The payload's allowed_mentions.parse = [] covers
// compliant clients, but the codebase neutralizes mention tokens in the
// Markdown text for bridges/clients that ignore the field — the per-sensor
// discordCard/discordCardRe do this for the name AND the target. The
// summary's target would slip past: a target path like
// https://example.com/@everyone would mass-ping the channel. The target
// stays verbatim w.r.t. mdEscape (n4) and the non-Markdown paths are
// untouched — only the mention tokens are neutralized. m20 scoped the
// neutralizer to discord=true; this pin exercises the Discord contract.
// History: docs/DECISIONS.md -> m-batch-20261214-m20-storm-mention-scope.
func TestStormSummaryMarkdownTargetMentionNeutralized(t *testing.T) {
	const zwsp = "\u200b"
	entries := []stormEntry{
		{id: "a", name: "nas", target: "https://example.com/@everyone", oldState: "up", state: "error"},
		{id: "b", name: "cam", target: "https://user:pass@nas.lan/@here", oldState: "up", state: "error"},
	}
	md := stormSummaryMarkdown(entries, 0, stormDirOutage, true)
	// The target path's @everyone is neutralized (ZWSP right after the @).
	if !strings.Contains(md, "https://example.com/@"+zwsp+"everyone") {
		t.Errorf("storm markdown must neutralize the target's @everyone: %q", md)
	}
	// No RAW mention token remains anywhere in the markdown.
	if strings.Contains(md, "@everyone") || strings.Contains(md, "@here") {
		t.Errorf("storm markdown must not carry a raw mention token: %q", md)
	}
	// Credentials are still stripped (F22) and the rest of the URL verbatim.
	if !strings.Contains(md, "https://nas.lan/@"+zwsp+"here") {
		t.Errorf("target credentials must be stripped, mention neutralized: %q", md)
	}
	// Non-Markdown paths are untouched (no ZWSP — email/Telegram stay clean).
	if p := stormSummaryPlain(entries, 0, stormDirOutage); strings.Contains(p, zwsp) {
		t.Errorf("SMTP plain summary must not carry the zero-width space: %q", p)
	}
	if h := stormSummaryHTML(entries, 0, stormDirOutage); strings.Contains(h, zwsp) {
		t.Errorf("Telegram HTML summary must not carry the zero-width space: %q", h)
	}
}

// TestMarkdownEscapesEmphasisChars: sensor names may legally contain
// * _ ~ (underscores are common in
// service names), and a raw one in the Discord / Google Chat Markdown
// renders as italic/strikethrough — db_primary_01 would show "primary" in
// italics with the underscores stripped. So the NAME must be
// backslash-escaped in every Markdown builder. The TARGET, however, is a
// URL/hostname whose path may contain _ and ~; it must stay VERBATIM
// (no backslashes) so it renders and auto-links cleanly — escaping those
// chars injected visible backslashes into the URL and broke the link (n4).
// The Telegram (HTML) and SMTP (plain) paths carry both verbatim.
func TestMarkdownEscapesEmphasisChars(t *testing.T) {
	name := "db_primary_01"
	target := "https://nas.lan/api_v1/health~check"
	entries := []stormEntry{{id: "a", name: name, target: target, oldState: "up", state: "error"}}

	// Google Chat card + re-alert (cardFor / cardForRe): name escaped,
	// target verbatim.
	if gc := cardFor("up", "error", name, target, 0); !strings.Contains(gc, "db\\_primary\\_01") || !strings.Contains(gc, "api_v1/health~check") || strings.Contains(gc, "api\\_v1") || strings.Contains(gc, "health\\~check") {
		t.Errorf("google_chat card must escape the name's _ but keep the target verbatim: %q", gc)
	}
	if gc := cardForRe("error", name, target, 0); !strings.Contains(gc, "db\\_primary\\_01") || !strings.Contains(gc, "api_v1/health~check") {
		t.Errorf("google_chat re-alert card must escape the name's _ but keep the target verbatim: %q", gc)
	}
	// Discord card + re-alert (discordCard / discordCardRe).
	if dc := discordCard("up", "error", name, target, 0); !strings.Contains(dc, "db\\_primary\\_01") || !strings.Contains(dc, "api_v1/health~check") {
		t.Errorf("discord card must escape the name's _ but keep the target verbatim: %q", dc)
	}
	if dc := discordCardRe("error", name, target, 0); !strings.Contains(dc, "db\\_primary\\_01") || !strings.Contains(dc, "api_v1/health~check") {
		t.Errorf("discord re-alert card must escape the name's _ but keep the target verbatim: %q", dc)
	}
	// Storm summary (Markdown).
	if md := stormSummaryMarkdown(entries, 0, stormDirOutage, false); !strings.Contains(md, "db\\_primary\\_01") || !strings.Contains(md, "api_v1/health~check") {
		t.Errorf("storm markdown must escape the name's _ but keep the target verbatim: %q", md)
	}
	// The non-Markdown paths must NOT carry backslash escapes.
	if p := stormSummaryPlain(entries, 0, stormDirOutage); strings.Contains(p, "\\") {
		t.Errorf("SMTP plain summary must not carry backslash escapes: %q", p)
	}
	if h := stormSummaryHTML(entries, 0, stormDirOutage); strings.Contains(h, "\\") {
		t.Errorf("Telegram HTML summary must not carry backslash escapes: %q", h)
	}
}

// TestMarkdownEscapesLinkBrackets: validSensorName
// permits [ ] ( ), so a sensor named "[click here](https://evil.example)"
// is legal input. In Discord/Google Chat Markdown, [text](url) renders as a
// masked hyperlink — the brackets are what make it a link, so mdEscape must
// escape them. The parens stay unescaped (no link syntax can form without
// the brackets), and the URL in the name stays verbatim (same n4 rule).
func TestMarkdownEscapesLinkBrackets(t *testing.T) {
	name := "[click here](https://evil.example)"
	target := "https://nas.lan/health"
	entries := []stormEntry{{id: "a", name: name, target: target, oldState: "up", state: "error"}}

	wantEscaped := `\[click here\](https://evil.example)`
	if gc := cardFor("up", "error", name, target, 0); !strings.Contains(gc, wantEscaped) {
		t.Errorf("google_chat card must escape the name's link brackets: %q", gc)
	}
	if dc := discordCard("up", "error", name, target, 0); !strings.Contains(dc, wantEscaped) {
		t.Errorf("discord card must escape the name's link brackets: %q", dc)
	}
	if md := stormSummaryMarkdown(entries, 0, stormDirOutage, false); !strings.Contains(md, wantEscaped) {
		t.Errorf("storm markdown must escape the name's link brackets: %q", md)
	}
	// The non-Markdown paths must NOT carry backslash escapes.
	if p := stormSummaryPlain(entries, 0, stormDirOutage); strings.Contains(p, "\\") {
		t.Errorf("SMTP plain summary must not carry backslash escapes: %q", p)
	}
	if h := stormSummaryHTML(entries, 0, stormDirOutage); strings.Contains(h, "\\") {
		t.Errorf("Telegram HTML summary must not carry backslash escapes: %q", h)
	}
}

// TestMDEscapeEscapesAllMetachars pins mdEscape's exact contract: all six
// metacharacters validSensorName permits (* _ ~ ` [ ]) are backslash-escaped,
// and nothing else is. This is the direct unit pin for the mdEscape
// replacement table — the card-builder tests
// (TestMarkdownEscapesEmphasisChars / TestMarkdownEscapesLinkBrackets)
// only exercise a subset (_ [ ])
// indirectly, so this nails the full replacement table.
func TestMDEscapeEscapesAllMetachars(t *testing.T) {
	cases := map[string]string{
		"a*b": "a\\*b",
		"a_b": "a\\_b",
		"a~b": "a\\~b",
		"a`b": "a\\`b",
		"a[b": "a\\[b",
		"a]b": "a\\]b",
		// All six at once, in a single name.
		"*_~`[]": "\\*\\_\\~\\`\\[\\]",
		// A name with no metachars is untouched (no stray backslashes).
		"plain-host": "plain-host",
		// Parens stay unescaped: no link syntax can form without the
		// brackets (the documented escaping decision).
		"a(b)": "a(b)",
	}
	for in, want := range cases {
		if got := mdEscape(in); got != want {
			t.Errorf("mdEscape(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestDiscordMentionSafeKeepsAtSign: the
// neutralization inserts a zero-width space AFTER the @ (breaking Discord's
// mention token) while KEEPING the @ visible. The old code replaced the @
// entirely, so a sensor named "@everyone" rendered as "‌everyone" (no @) in
// the card.
func TestDiscordMentionSafeKeepsAtSign(t *testing.T) {
	const zwsp = "\u200b"
	if got := discordMentionSafe("@everyone"); got != "@"+zwsp+"everyone" {
		t.Errorf("discordMentionSafe(@everyone) = %q, want %q (keep the @, ZWSP after it)", got, "@"+zwsp+"everyone")
	}
	if got := discordMentionSafe("@here"); got != "@"+zwsp+"here" {
		t.Errorf("discordMentionSafe(@here) = %q, want %q", got, "@"+zwsp+"here")
	}
	// Non-mention text is untouched.
	if got := discordMentionSafe("db_primary_01"); got != "db_primary_01" {
		t.Errorf("discordMentionSafe must not touch non-mention text: %q", got)
	}
}

// ---- consolidated from m22_gate_before_stamp_test.go ----

// m22: maybeRealert checks pw.alertGates(c) BEFORE persisting the
// alert_state stamp — an out-of-scope sensor must not write SQLite
// every realert_min, and a fresh stamp must not delay its first
// in-scope re-alert.
// History: docs/DECISIONS.md -> m-batch-20261214-m22-gate-before-stamp.
func TestM22GateBeforeStamp(t *testing.T) {
	src := readSource(t, "alerts_state.go")
	i := strings.Index(src, "func (pw *ProbeWorker) maybeRealert")
	if i < 0 {
		t.Fatal("maybeRealert not found")
	}
	rest := src[i:]
	if j := strings.Index(rest[1:], "\nfunc "); j >= 0 {
		rest = rest[:j+1]
	}
	gi := strings.Index(rest, "if !pw.alertGates(c) {")
	si := strings.LastIndex(rest, "pw.setAlertState(ctx, c.id, status, now)")
	if gi < 0 {
		t.Fatal("alertGates check missing from maybeRealert")
	}
	if si < 0 {
		t.Fatal("setAlertState call missing from maybeRealert")
	}
	if gi > si {
		t.Fatal("alertGates check does not precede the main stamp in maybeRealert")
	}
}

// ---- consolidated from n5_alert_nits_test.go ----

// Review n5: six alerting/SMTP edge cleanups — unbounded SMTP port, an
// unreachable tls_mode default arm, a hardcoded DNS timeout, a double
// timestamp parse on the re-alert cache miss, an unused arm parameter,
// and eagerly formatted provider bodies.
// History: docs/DECISIONS.md -> n-batch-20261214-n5-alert-nits

func TestN5SMTPPortUpperBound(t *testing.T) {
	get := func(k string) (string, error) {
		switch k {
		case "smtp_port":
			return "70000", nil // above the TCP ceiling: must fall back
		default:
			return "", nil
		}
	}
	cfg, err := smtpConfigFromGet(get)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != 587 {
		t.Errorf("smtp port 70000 -> %d, want the 587 fallback (the upper bound must hold)", cfg.Port)
	}
	get2 := func(k string) (string, error) {
		if k == "smtp_port" {
			return "465", nil
		}
		return "", nil
	}
	cfg2, err := smtpConfigFromGet(get2)
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.Port != 465 {
		t.Errorf("smtp port 465 -> %d, want 465 (positive control)", cfg2.Port)
	}
}

func TestN5AlertNits(t *testing.T) {
	smtp := readSource(t, "smtp.go")
	// r-smtp-tls-precheck (batch R m10.3): the permanent classification
	// moved to the TOP-of-function pre-dial check — the post-dial arm
	// stays the n-batch-20261214-n5-alert-nits bare fail-closed backstop
	// (unreachable for out-of-domain modes; a bare error there never
	// burns the retry ladder). The old blanket absence check for
	// `errSMTPPermanentConfig, cfg.TLS` is scoped to the arm now: the
	// pre-check legitimately wraps it.
	if strings.Contains(smtp, `errSMTPPermanentConfig, cfg.TLS`) {
		// allowed ONLY in the pre-dial check; the arm must be bare.
		armIdx := strings.Index(smtp, "return fmt.Errorf(\"smtp: unknown tls_mode %q\", cfg.TLS)")
		preIdx := strings.Index(smtp, "%w: smtp: unknown tls_mode %q")
		if armIdx < 0 || preIdx < 0 || preIdx > armIdx {
			t.Error("smtp.go tls_mode classification is malformed: pre-check and bare arm both required (n-batch-20261214-n5-alert-nits + r-smtp-tls-precheck)")
		}
	}
	if !strings.Contains(smtp, `smtp: unknown tls_mode %q`) {
		t.Error("smtpDial's fail-closed backstop for an out-of-domain tls_mode is gone (n-batch-20261214-n5-alert-nits)")
	}
	if !strings.Contains(smtp, "%w: smtp: unknown tls_mode %q") {
		t.Error("the pre-dial unknown-tls_mode check is gone (r-smtp-tls-precheck)")
	}

	wh := readSource(t, "webhook.go")
	if !strings.Contains(wh, "context.WithTimeout(ctx, webhookLookupTimeout)") {
		t.Error("validateSMTPHost no longer rides webhookLookupTimeout (n5)")
	}

	as := readSource(t, "alerts_state.go")
	if strings.Contains(as, "lastTs") {
		t.Error("maybeRealert still carries the raw last_ts text — the miss path must parse once (n5)")
	}
	if n := strings.Count(as, "parseTSForRealert("); n != 2 {
		t.Errorf("alerts_state.go calls parseTSForRealert %d times, want 2 (definition + the single miss-path parse) (n5)", n)
	}

	st := readSource(t, "alerts_storm.go")
	if strings.Contains(st, "armStormFlushLocked(dir stormDir, now time.Time)") {
		t.Error("armStormFlushLocked still takes the unused now parameter (n5)")
	}
	if !strings.Contains(st, "func (pw *ProbeWorker) armStormFlushLocked(dir stormDir)") {
		t.Error("armStormFlushLocked signature changed unexpectedly (n5)")
	}
	// Provider bodies format lazily, inside each provider's goroutine:
	// each formatter appears exactly once (the positive control for
	// "not pre-computed before the dests loop").
	if n := strings.Count(st, "stormSummaryMarkdown(entries, googleChatMax"); n != 1 {
		t.Errorf("google_chat summary formatted %d times, want 1 (lazy, in-case) (n5)", n)
	}
	if n := strings.Count(st, "stormSummaryMarkdown(entries, discordContentMax"); n != 1 {
		t.Errorf("discord summary formatted %d times, want 1 (lazy, in-case) (n5)", n)
	}
	if n := strings.Count(st, "stormSummaryPlain(entries, 0, dir)"); n != 1 {
		t.Errorf("smtp summary formatted %d times, want 1 (lazy, in-case) (n5)", n)
	}
}

// ---- consolidated from w2a_tail_test.go ----

// W2-A tail pins: m11#4 scheduleAlertRetry logging, N2 Google Chat test
// markdown, parseRetryAfter fractional seconds, SMTP log hygiene.

func captureLogTo(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

// m11#4: a failed backdate write is logged (setAlertState already logs its
// own failures); a write aborted by shutdown (stopCtx) stays silent.
func TestScheduleAlertRetryLogsWriteError(t *testing.T) {
	db := newTestDB(t)
	_ = db.SetSetting("realert_min", "30")
	pw := NewProbeWorker(db)
	if _, err := db.Exec(`DROP TABLE alert_state`); err != nil {
		t.Fatal(err)
	}
	buf := captureLogTo(t)
	pw.scheduleAlertRetry("s1", "error", time.Time{})
	if !strings.Contains(buf.String(), "alert: failed to schedule retry for s1") {
		t.Fatalf("write error not logged; log = %q", buf.String())
	}
}

func TestScheduleAlertRetryShutdownAbortIsSilent(t *testing.T) {
	db := newTestDB(t)
	_ = db.SetSetting("realert_min", "30")
	pw := NewProbeWorker(db)
	if _, err := db.Exec(`DROP TABLE alert_state`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	pw.stopCtx = ctx
	cancel()
	buf := captureLogTo(t)
	pw.scheduleAlertRetry("s1", "error", time.Time{})
	if buf.Len() != 0 {
		t.Fatalf("shutdown abort must not log: %q", buf.String())
	}
}

// N2: the Google Chat test alert must use Google Chat markup (*bold*), not
// Discord's **bold**.
func TestGoogleChatTestAlertUsesGChatMarkup(t *testing.T) {
	db := newTestDB(t)
	var got string
	withPlainTransport(t, func() {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			got, _ = m["text"].(string)
			w.WriteHeader(200)
		}))
		defer srv.Close()
		if err := db.SetSetting("google_chat_url", srv.URL); err != nil {
			t.Fatal(err)
		}
		pw := NewProbeWorker(db)
		if ok, detail := pw.TestWebhook(context.Background(), "google_chat"); !ok {
			t.Fatalf("TestWebhook: %s", detail)
		}
	})
	if strings.Contains(got, "**") {
		t.Fatalf("Google Chat test alert carries Discord ** markup: %q", got)
	}
	if !strings.Contains(got, "*State*: *test*") {
		t.Fatalf("want the State line as *test*; got %q", got)
	}
}

// N2: Discord documents a FRACTIONAL Retry-After ("1.5") — Atoi missed it
// and fell back to the fixed schedule.
func TestParseRetryAfterFractionalSeconds(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		in   string
		want time.Duration
	}{
		{"1.5", 1500 * time.Millisecond},
		{" 0.25 ", 250 * time.Millisecond},
		{".5", 500 * time.Millisecond},
		{"999999.5", maxAlertRetryAfter},
		{"7", 7 * time.Second},
		// not a plain decimal -> fixed schedule
		{"NaN", 0}, {"Inf", 0}, {"+Inf", 0}, {"-1.5", 0}, {"1e3", 0},
		{"0x10", 0}, {"1.5.2", 0}, {".", 0}, {"1.5s", 0},
	} {
		if got := parseRetryAfter(c.in, now); got != c.want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// N2: no log line in alerts_transport.go may carry a bare `url` operand
// (for SMTP it is the operator's smtp_host) — it goes through logSafe like
// every other request/operator-supplied value (n9 log-forging guard).
func TestAlertTransportLogsSanitizeURL(t *testing.T) {
	src := readSource(t, "alerts_transport.go")
	for i, line := range strings.Split(src, "\n") {
		if strings.Contains(line, "log.Printf(") && strings.Contains(line, ", url") {
			t.Errorf("alerts_transport.go:%d logs a bare url: %s", i+1, strings.TrimSpace(line))
		}
	}
}

// ---- consolidated from alerts_m16_test.go ----
func TestResolveDestsGetTrimsEnvFallback(t *testing.T) {
	const want = "https://chat.googleapis.com/v1/spaces/s/messages?key=K"
	t.Setenv("GOOGLE_CHAT_WEBHOOK_URL", " \t"+want+" \n")
	get := func(k string) (string, error) {
		if k == "google_chat_enabled" {
			return "1", nil
		}
		return "", nil
	}
	dests, err := resolveDestsGet(get)
	if err != nil {
		t.Fatalf("resolveDestsGet: %v", err)
	}
	if len(dests) != 1 || dests[0].url != want {
		t.Fatalf("env fallback dests = %+v, want one URL %q without surrounding whitespace", dests, want)
	}
}

func TestResolveDestsGetIgnoresWhitespaceEnvFallback(t *testing.T) {
	t.Setenv("GOOGLE_CHAT_WEBHOOK_URL", " \t\n")
	get := func(k string) (string, error) {
		if k == "google_chat_enabled" {
			return "1", nil
		}
		return "", nil
	}
	dests, err := resolveDestsGet(get)
	if err != nil {
		t.Fatalf("resolveDestsGet: %v", err)
	}
	if len(dests) != 0 {
		t.Fatalf("whitespace-only env fallback produced %d destinations, want none", len(dests))
	}
}

func TestProviderStatusesFromTrimsEnvFallback(t *testing.T) {
	t.Setenv("GOOGLE_CHAT_WEBHOOK_URL", "  https://chat.googleapis.com/hook  ")
	statuses, err := providerStatusesFrom(map[string]string{"google_chat_enabled": "1"})
	if err != nil {
		t.Fatalf("providerStatusesFrom: %v", err)
	}
	for _, status := range statuses {
		if status.Kind == "google_chat" {
			if status.URL != "https://chat.googleapis.com/***" || status.Source != "env" {
				t.Fatalf("google_chat status = %+v, want trimmed env URL and env source", status)
			}
			return
		}
	}
	t.Fatal("google_chat status missing")
}

func TestAlertEnvReadsUseTrimmedHelper(t *testing.T) {
	src := readSource(t, "alerts_transport.go")
	if strings.Contains(src, "os.Getenv(p.EnvFallback)") || strings.Contains(src, `os.Getenv("GOOGLE_CHAT_WEBHOOK_URL")`) {
		t.Fatal("provider env fallbacks must go through the trimming helper")
	}
	if !strings.Contains(src, "strings.TrimSpace(os.Getenv(key))") {
		t.Fatal("alert env helper must trim surrounding whitespace")
	}
}

func TestPostJSON503HonorsRetryAfter(t *testing.T) {
	withPlainTransport(t, func() {
		old := alertRetryDelays
		alertRetryDelays = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond}
		defer func() { alertRetryDelays = old }()
		pw := NewProbeWorker(nil)
		var mu sync.Mutex
		var hits []time.Time
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits = append(hits, time.Now())
			n := len(hits)
			mu.Unlock()
			if n == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		if err := pw.postJSON(srv.URL, map[string]any{"text": "x"}); err != nil {
			t.Fatalf("503 with Retry-After then 200 should succeed: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(hits) != 2 {
			t.Fatalf("hits = %d, want 2", len(hits))
		}
		if gap := hits[1].Sub(hits[0]); gap < 950*time.Millisecond {
			t.Fatalf("503 retry gap = %v, want >= ~1s from Retry-After", gap)
		}
	})
}

func TestPostJSON408IsRetryable(t *testing.T) {
	withPlainTransport(t, func() {
		old := alertRetryDelays
		alertRetryDelays = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond}
		defer func() { alertRetryDelays = old }()
		pw := NewProbeWorker(nil)
		var mu sync.Mutex
		hits := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits++
			n := hits
			mu.Unlock()
			if n == 1 {
				w.WriteHeader(http.StatusRequestTimeout)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		if err := pw.postJSON(srv.URL, map[string]any{"text": "x"}); err != nil {
			t.Fatalf("408 then 200 should retry and succeed: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if hits != 2 {
			t.Fatalf("408 attempts = %d, want 2", hits)
		}
	})
}

func TestSMTPMessageIDUsesNormalizedEnvelope(t *testing.T) {
	src := readSource(t, "smtp.go")
	if strings.Contains(src, "mail.ParseAddress(from)") {
		t.Fatal("sendSMTP must not parse the already-normalized envelope address again")
	}
	if !strings.Contains(src, "smtpMsgIDDomain(from, cfg.Host)") {
		t.Fatal("Message-ID domain must be derived directly from the normalized envelope sender")
	}
}

// ---- consolidated from alerts_queue_gate_test.go ----
func TestSendWebhookDeliverRechecksAlertsEnabledWhenQueued(t *testing.T) {
	orig := deliverDestinations
	t.Cleanup(func() { deliverDestinations = orig })
	for _, tc := range []struct {
		name     string
		settings *alertSettings
	}{
		{name: "maintenance", settings: &alertSettings{maintenance: true}},
		{name: "silent", settings: &alertSettings{silent: true}},
		{name: "canary_path_down", settings: &alertSettings{canarySilent: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pw := &ProbeWorker{}
			pw.alertCfg.Store(tc.settings)
			called := false
			deliverDestinations = func(*ProbeWorker) ([]dest, bool) {
				called = true
				return nil, false
			}
			if got := pw.sendWebhookDeliver("s1", "s1", "10.0.0.1", "up", "error", 0, false); got != deliveryOK {
				t.Fatalf("silenced queued delivery = %v, want deliveryOK (consumed, not retried)", got)
			}
			if called {
				t.Fatal("silenced queued delivery resolved destinations; a provider could fire")
			}
		})
	}
}

// ---- consolidated from alerts_retry_guard_test.go ----
// alerts_retry_guard_test.go — M15 pins: a stale in-flight sendRealert
// completing with deliveryRetryable must not backdate a NEWER stamp
// (ResetAlertStates / a fresh error transition) — the retry is
// conditional on the stamp it was scheduled for, and bails entirely
// while alerts are silenced (maintenance).
func TestStaleRealertRetryCannotBackdateNewerStamp(t *testing.T) {
	db := newTestDB(t)
	if err := db.SetSetting("realert_min", "30"); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(db)
	fcSensor(t, db, "s1", "s1", "active")
	t0 := time.Now().UTC().Add(-40 * time.Minute)
	pw.setAlertState(context.Background(), "s1", "error", t0)

	// A newer stamp lands during the ~57s retry window (maintenance
	// reset / a fresh error transition).
	t1 := time.Now().UTC()
	if _, err := db.Exec(`UPDATE alert_state SET last_ts = ? WHERE sensor_id = 's1'`, store.FormatTS(t1)); err != nil {
		t.Fatal(err)
	}
	pw.alertMemMu.Lock()
	if cur, ok := pw.alertMem["s1"]; ok {
		cur.ts = t1
		pw.alertMem["s1"] = cur
	}
	pw.alertMemMu.Unlock()

	// The stale in-flight retry completes with its ORIGINAL stamp.
	pw.scheduleAlertRetry("s1", "error", t0)

	var ts string
	if err := db.QueryRow(`SELECT last_ts FROM alert_state WHERE sensor_id = 's1'`).Scan(&ts); err != nil {
		t.Fatal(err)
	}
	last, err := parseTSForRealert(ts)
	if err != nil {
		t.Fatal(err)
	}
	if !last.Equal(t1) {
		t.Fatalf("stale retry backdated a newer stamp: last_ts = %v, want %v", last, t1)
	}
	pw.alertMemMu.Lock()
	mem := pw.alertMem["s1"]
	pw.alertMemMu.Unlock()
	if !mem.ts.Equal(t1) {
		t.Fatalf("alertMem backdated: ts = %v, want %v", mem.ts, t1)
	}
}

func TestRealertRetryBailsWhileAlertsSilenced(t *testing.T) {
	db := newTestDB(t)
	if err := db.SetSetting("realert_min", "30"); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(db)
	fcSensor(t, db, "s2", "s2", "active")
	t0 := time.Now().UTC().Add(-40 * time.Minute)
	pw.setAlertState(context.Background(), "s2", "error", t0)

	// Maintenance silences alerts — the same state ResetAlertStates
	// rides; a stale retry must bail, not backdate.
	pw.alertCfg.Store(&alertSettings{
		maintenance: true,
		scope:       "all",
		filter:      map[string]bool{},
		realertMin:  30,
	})
	pw.scheduleAlertRetry("s2", "error", t0)

	var ts string
	if err := db.QueryRow(`SELECT last_ts FROM alert_state WHERE sensor_id = 's2'`).Scan(&ts); err != nil {
		t.Fatal(err)
	}
	last, err := parseTSForRealert(ts)
	if err != nil {
		t.Fatal(err)
	}
	if !last.Equal(t0) {
		t.Fatalf("retry backdated while silenced: last_ts = %v, want %v (unchanged)", last, t0)
	}
}

// ---- consolidated from scope_tag_gate_test.go ----
func setScopeFilter(t *testing.T, db *store.Store, pw *ProbeWorker, scope, filter string) {
	t.Helper()
	if err := db.SetSetting("alert_scope", scope); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("alert_filter", filter); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
}

func TestAlertRetryMayFireScopeGatesTagRead(t *testing.T) {
	db := fcDB(t)
	pw := NewProbeWorker(db)
	defer pw.StopAlerts()
	insertStormSensor(t, db, "s1")
	if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 's1'`); err != nil {
		t.Fatal(err)
	}
	setScopeFilter(t, db, pw, "sensors", `["other"]`)

	// Baseline (tags table alive): s1 excluded by the ID filter.
	if pw.alertRetryMayFire("s1", "error") {
		t.Error("baseline: excluded sensor passed the sensors-scope gate")
	}

	// Discriminator: tag read fails (table dropped). Pre-fix the gate
	// skipped shouldAlert on the error and failed OPEN; post-fix the
	// scope check is tag-independent and suppresses.
	if _, err := db.Exec(`DROP TABLE sensor_tags`); err != nil {
		t.Fatal(err)
	}
	if pw.alertRetryMayFire("s1", "error") {
		t.Error("tag-read failure failed open under sensors scope — excluded sensor passed")
	}

	// Control: "all" scope ignores tags entirely.
	setScopeFilter(t, db, pw, "all", `[]`)
	if !pw.alertRetryMayFire("s1", "error") {
		t.Error("all-scope control: sensor suppressed")
	}

	// Control: "tags" scope keeps the documented fail-open on a tag-read
	// error.
	setScopeFilter(t, db, pw, "tags", `["any"]`)
	if !pw.alertRetryMayFire("s1", "error") {
		t.Error("tags-scope fail-open control: suppressed on tag-read error")
	}
}

func TestStormEntryAlertableScopeGate(t *testing.T) {
	db := fcDB(t)
	pw := NewProbeWorker(db)
	defer pw.StopAlerts()
	setScopeFilter(t, db, pw, "sensors", `["other"]`)
	rc := stormRecheck{tagsErr: errors.New("injected tag-read failure")}
	if pw.stormEntryAlertable("s1", rc) {
		t.Error("tag-read failure failed open under sensors scope — entry kept")
	}
	setScopeFilter(t, db, pw, "all", `[]`)
	if !pw.stormEntryAlertable("s1", rc) {
		t.Error("all-scope control: entry dropped")
	}
}

func TestSilentReplayScopeGatesTagRead(t *testing.T) {
	withPlainTransport(t, func() {
		noRetrySleep(t)
		db := fcDB(t)
		pw := NewProbeWorker(db)
		defer pw.StopAlerts()
		setRealertMin(t, db, pw, 0)
		insertStormSensor(t, db, "srs")
		srv, _ := statusServer(t, 200)
		fcProviders(t, db, map[string]string{"discord": srv.URL})
		setScopeFilter(t, db, pw, "sensors", `["other"]`)
		if _, err := db.Exec(`DROP TABLE sensor_tags`); err != nil {
			t.Fatal(err)
		}
		if err := db.SetSetting("silent_active", "1"); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'srs'`); err != nil {
			t.Fatal(err)
		}
		pw.markSilentSuppressed("srs")
		if err := db.SetSetting("silent_active", ""); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		pw.replaySilentSuppressed(context.Background())
		pw.DrainAlerts(3 * time.Second)
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM alert_state WHERE sensor_id = 'srs'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Error("excluded sensor replayed under sensors scope despite tag-read failure — fail-open leak")
		}
	})

	// Control: in-scope sensor under the same failing-tags conditions
	// still replays (the gate suppresses only out-of-scope sensors).
	withPlainTransport(t, func() {
		noRetrySleep(t)
		db := fcDB(t)
		pw := NewProbeWorker(db)
		defer pw.StopAlerts()
		setRealertMin(t, db, pw, 0)
		insertStormSensor(t, db, "srs")
		srv, _ := statusServer(t, 200)
		fcProviders(t, db, map[string]string{"discord": srv.URL})
		setScopeFilter(t, db, pw, "sensors", `["srs"]`)
		if _, err := db.Exec(`DROP TABLE sensor_tags`); err != nil {
			t.Fatal(err)
		}
		if err := db.SetSetting("silent_active", "1"); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'srs'`); err != nil {
			t.Fatal(err)
		}
		pw.markSilentSuppressed("srs")
		if err := db.SetSetting("silent_active", ""); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		pw.replaySilentSuppressed(context.Background())
		pw.DrainAlerts(3 * time.Second)
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM alert_state WHERE sensor_id = 'srs'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("in-scope sensor alert_state rows = %d, want 1 (replay must proceed)", n)
		}
	})
}

// ---- consolidated from storm_arm_stop_test.go ----
func TestStormShutdownArmedTimerDoesNotStallPreDrain(t *testing.T) {
	withPlainTransport(t, func() {
		db := newTestDB(t)
		pw := NewProbeWorker(db)
		defer pw.stopCancel()
		var hits atomic.Int32
		relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer relay.Close()
		pw.alertCfg.Store(&alertSettings{
			maintenance: false,
			scope:       "all",
			filter:      map[string]bool{},
			realertMin:  30,
			dests:       []dest{{p: providerList[0], url: relay.URL}},
		})
		oBudget, oWindow := stormBudget, stormWindow
		defer func() { stormBudget, stormWindow = oBudget, oWindow }()
		stormBudget = 0                // everything queues (and arms the flush)
		stormWindow = 10 * time.Minute // due FAR beyond the pre-drain
		if pw.stormAdmit("s1", "n1", "192.0.2.1", "up", "error", 0, false) {
			t.Fatal("budget 0 must queue the alert, not admit it")
		}
		oldPre, oldClean := shutdownPreDrain, shutdownCleanupDrain
		shutdownPreDrain, shutdownCleanupDrain = 500*time.Millisecond, 300*time.Millisecond
		t.Cleanup(func() { shutdownPreDrain, shutdownCleanupDrain = oldPre, oldClean })

		buf := captureLogTo(t)
		start := time.Now()
		shutdownAlerts(pw)
		elapsed := time.Since(start)

		if hits.Load() != 1 {
			t.Fatalf("relay hits = %d, want 1 — the shutdown flush must deliver the pending summary", hits.Load())
		}
		if s := buf.String(); strings.Contains(s, "drain timed out") {
			t.Fatalf("pre-drain timed out (%v) — the armed storm timer held alertWG: %q", elapsed, s)
		}
		if elapsed > 400*time.Millisecond {
			t.Fatalf("shutdownAlerts took %v — an armed timer stalled the pre-drain", elapsed)
		}
	})
}

// ---- consolidated from m18_storm_batch_test.go ----

// m18: the storm paths batch their status re-check (SensorStatusesFor +
// in-memory preference) instead of a per-entry currentStatus point
// query, and currentStatus survives a nil db instead of panicking the
// alert goroutine.
// History: docs/DECISIONS.md -> m-batch-20261214-m18-storm-batch-status.
func TestM18StormBatchStatus(t *testing.T) {
	src := readSource(t, "alerts_storm.go")
	if !strings.Contains(src, "SensorStatusesFor") {
		t.Fatal("storm paths never batch the status read")
	}
	if strings.Contains(src, "pw.currentStatus(pw.stopCtx, e.id)") {
		t.Fatal("per-entry currentStatus fallback still present")
	}

	// currentStatus with a nil db: error, not panic.
	pw := &ProbeWorker{}
	if _, err := pw.currentStatus(nil, "ghost"); err == nil {
		t.Fatal("nil-db currentStatus returned no error")
	}

	// currentStatus itself keeps the nil-db guard.
	psrc := readSource(t, "probe.go")
	if !strings.Contains(psrc, "if pw.db == nil {") {
		t.Fatal("currentStatus nil-db guard missing")
	}
}

// ---- consolidated from m20_storm_mention_test.go ----

// m20: the storm summary mention neutralizer (\u200b insertion) applies
// to DISCORD ONLY — on Google Chat it corrupts copy-pasteable URLs
// containing @here/@everyone (the single Google Chat card omits it).
// History: docs/DECISIONS.md -> m-batch-20261214-m20-storm-mention-scope.
func TestM20StormMentionScope(t *testing.T) {
	entries := []stormEntry{
		{id: "a", name: "db@here", target: "https://host/x", oldState: "up", state: "error"},
	}
	chat := stormSummaryMarkdown(entries, 0, stormDirOutage, false)
	if strings.Contains(chat, "\u200b") {
		t.Fatal("Google Chat storm summary carries \\u200b mention neutralization")
	}
	if !strings.Contains(chat, "db@here") {
		t.Fatal("Google Chat summary lost the name")
	}
	discord := stormSummaryMarkdown(entries, 0, stormDirOutage, true)
	if !strings.Contains(discord, "\u200b") {
		t.Fatal("Discord storm summary missing mention neutralization")
	}
}

// ---- consolidated from storm_dnd_handoff_test.go ----
// storm_dnd_handoff_test.go — pins for MAJ-10: a transition queued in a
// storm, a delayed retry, or the per-sensor FIFO when DND starts is handed
// off to the silent-replay sets instead of being dropped — the exit edge
// replays it, the same contract deliverCanaryDigest applies to still-down
// sensors. Maintenance and canary silences keep their own semantics (no
// replay / digest handoff). History: docs/DECISIONS.md →
// dnd-queued-transition-handoff
func TestStormOutageSwallowedByDNDReplaysAtExit(t *testing.T) {
	withPlainTransport(t, func() {
		noRetrySleep(t)
		db := fcDB(t)
		pw := NewProbeWorker(db)
		setRealertMin(t, db, pw, 0)
		fcSensor(t, db, "sdh1", "storm-swallow", "active")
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
		fcProviders(t, db, map[string]string{"discord": srv.URL})
		pw.reloadAlertSettings()
		ctx := context.Background()

		// Queue the outage transition directly into the bucket (bypassing
		// the arm path, which would leave a flush-timer job in alertWG
		// this pin does not need to join).
		e := stormEntry{id: "sdh1", name: "storm-swallow", target: "10.0.0.1", oldState: "up", state: "error", rttMs: 1}
		pw.stormMu.Lock()
		b := &pw.storms[stormDirOutage]
		b.queueIdx = map[string]int{}
		b.queue = appendStormEntry(b.queue, b.queueIdx, e)
		armedAt := b.windowStart
		pw.stormMu.Unlock()

		// The window opens before the flush fires: the flush must hand
		// the queued outage off, not drop it.
		if err := db.SetSetting("silent_active", "1"); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		pw.flushStorm(stormDirOutage, armedAt)
		if got := hits.Load(); got != 0 {
			t.Fatalf("storm summary delivered during DND: hits=%d", got)
		}
		if !pw.hasSilentSuppressed() {
			t.Fatal("queued outage not handed off for replay")
		}

		// The window ends: the exit edge replays the swallowed outage
		// (the sensor is still down — the card belongs).
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'sdh1'`); err != nil {
			t.Fatal(err)
		}
		if err := db.SetSetting("silent_active", ""); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		pw.replaySilentSuppressed(ctx)
		pw.DrainAlerts(3 * time.Second)

		if got := hits.Load(); got != 1 {
			t.Fatalf("provider hits = %d, want exactly 1 replayed outage card", got)
		}
		content, _ := body.Load().(string)
		if !strings.Contains(content, "storm-swallow") {
			t.Fatalf("replayed card missing sensor name:\n%s", content)
		}
	})
}

func TestRetryRecoverySwallowedByDNDReplaysAtExit(t *testing.T) {
	withPlainTransport(t, func() {
		noRetrySleep(t)
		db := fcDB(t)
		pw := NewProbeWorker(db)
		setRealertMin(t, db, pw, 0)
		fcSensor(t, db, "sdh2", "retry-swallow", "active")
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
		fcProviders(t, db, map[string]string{"discord": srv.URL})
		pw.reloadAlertSettings()
		ctx := context.Background()

		// The outage alerted BEFORE the window (the derived row the
		// replay's recovered card rides on).
		pw.setAlertState(ctx, "sdh2", "error", time.Now().UTC())
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'sdh2'`); err != nil {
			t.Fatal(err)
		}

		// The window opens; the sensor recovers inside it and its retry
		// is scheduled. DND swallows the retry at fire time: the handoff
		// must mark it, not drop it.
		if err := db.SetSetting("silent_active", "1"); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		if _, err := db.Exec(`UPDATE sensors SET status = 'up' WHERE id = 'sdh2'`); err != nil {
			t.Fatal(err)
		}
		pw.scheduleRecoveryRetry("sdh2", "retry-swallow", "10.0.0.2", "error", "up", 1.0)
		pw.DrainAlerts(5 * time.Second)
		if got := hits.Load(); got != 0 {
			t.Fatalf("recovery delivered during DND: hits=%d", got)
		}
		if !pw.hasSilentSuppressed() {
			t.Fatal("swallowed recovery not handed off for replay")
		}

		// The window ends: the exit edge replays the recovery.
		if err := db.SetSetting("silent_active", ""); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		pw.replaySilentSuppressed(ctx)
		pw.DrainAlerts(3 * time.Second)

		if got := hits.Load(); got != 1 {
			t.Fatalf("provider hits = %d, want exactly 1 replayed recovery card", got)
		}
		content, _ := body.Load().(string)
		if !strings.Contains(content, "retry-swallow") || !strings.Contains(content, "recovered") {
			t.Fatalf("replayed card missing recovery content:\n%s", content)
		}
	})
}

// TestDNDHandoffCoversEveryDropSite: the handoff rides every cited drop
// path — storm flush, storm summary (direct + retry), the error/recovery
// retry gates, and the per-sensor FIFO — and the helper fires only when
// silent is the SOLE gate.
func TestDNDHandoffCoversEveryDropSite(t *testing.T) {
	sites := []struct{ file, fn string }{
		{"alerts_storm.go", "func (pw *ProbeWorker) flushStorm("},
		{"alerts_storm.go", "func (pw *ProbeWorker) deliverStormSummary("},
		{"alerts_storm.go", "func (pw *ProbeWorker) scheduleStormSummaryRetry("},
		{"alerts_state.go", "func (pw *ProbeWorker) scheduleErrorRetry("},
		{"alerts_state.go", "func (pw *ProbeWorker) scheduleRecoveryRetry("},
		{"alerts_transport.go", "func (pw *ProbeWorker) sendWebhookDeliver("},
	}
	for _, s := range sites {
		src := readSource(t, s.file)
		i := strings.Index(src, s.fn)
		if i < 0 {
			t.Fatalf("%s: %s not found", s.file, s.fn)
		}
		rest := src[i:]
		body := rest
		if j := strings.Index(rest[1:], "\nfunc "); j >= 0 {
			body = rest[:j+1]
		}
		if !strings.Contains(body, "handoffSilentDrops(") {
			t.Errorf("%s: %s has no DND handoff", s.file, s.fn)
		}
	}
	srcH := readSource(t, "alerts_state.go")
	if !strings.Contains(srcH, "!s.silent || s.maintenance || s.canarySilent") {
		t.Error("handoffSilentDrops does not gate on DND-only (silent as sole gate)")
	}
}
