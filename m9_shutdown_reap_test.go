package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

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
		q := len(pw.stormQueue)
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
