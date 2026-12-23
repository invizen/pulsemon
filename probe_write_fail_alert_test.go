// probe_write_fail_alert_test.go — pins for the one-shot write-fail alert:
// a failure persisting past the healthz threshold pages once per episode,
// a blip does not, and recovery re-arms. Without this, a full disk is only
// visible to whatever polls healthz — the alert channel stays silent.
// History: docs/DECISIONS.md → probe-write-fail-alert
package main

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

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
