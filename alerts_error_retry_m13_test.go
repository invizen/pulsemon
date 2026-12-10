// M13 regression pins: a failed INITIAL up->error alert must be retried once,
// independent of realert_min. The recovery direction has scheduleRecoveryRetry;
// the error direction used to route through scheduleAlertRetry, which no-ops
// when realert_min==0 ("alert once only"), silently losing the outage alert on
// any brief egress failure. scheduleErrorRetry is the dedicated one-shot retry
// (it never reads realert_min).
package main

import (
	"strconv"
	"testing"
	"time"

	"pulsemon/internal/store"
)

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
