// probe_write_fail_test.go — pins for the probe-write-fail visibility:
// a store that cannot take probe rows must flip healthz to 503 once the
// failure persists, and recover when rows land again. Without this, a
// full or read-only disk freezes the fleet at its last status while the
// COUNT-based health check still says ok.
// History: docs/DECISIONS.md → probe-write-fail-visibility
package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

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
