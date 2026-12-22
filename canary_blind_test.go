// canary_blind_test.go — pins for the latched-state blind verdict (CRIT-1):
// a gateway that never answered ICMP must not swallow the outage card, and
// an engaged path-down must still swallow it.
// History: docs/DECISIONS.md → canary-blind-latched-state
package main

import (
	"context"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// canaryBlindProbe drives a full doProbe up→error transition (failed
// probe, downAfter=1) against one provider answering 200 and returns the
// delivery count after the drain window. The canary seams come from the
// fixture; alertCfg routes delivery to the status server.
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
// gateway that never answered (everReached never latched) declines to
// engage path-down, so its "unreachable" verdict must not read as blind —
// the outage card fires as a sensor fault. The old shape
// (canaryBlind = !canaryClassify) dropped this card with no record.
func TestDoProbeNeverReachedGatewayAlertsSensorFault(t *testing.T) {
	withPlainTransport(t, func() {
		f := newCanaryFixture(t, false) // never answers: everReached never latches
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
