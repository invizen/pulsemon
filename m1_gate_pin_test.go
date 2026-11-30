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
		old := probeTarget
		defer func() { probeTarget = old }()
		probeTarget = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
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
		old := probeTarget
		defer func() { probeTarget = old }()
		probeTarget = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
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
