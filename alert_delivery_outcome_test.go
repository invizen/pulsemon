package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"pulsemon/internal/store"
)

// M3 (2026-12-10 review): delivery is tri-state. Permanent failures (HTTP
// 3xx / non-429 4xx, SMTP 5xx) must NOT feed any outer retry loop — only
// deliveryRetryable does, and never during shutdown.

// statusServer answers every request with code and counts hits.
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
