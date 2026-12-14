// storm_arm_stop_test.go — M16 pin: an armed storm flush timer (window
// far beyond the pre-drain) must be RELEASED by the shutdown flush
// instead of holding alertWG until the pre-drain times out and logs a
// false "deliveries may be aborted" warning.
package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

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
