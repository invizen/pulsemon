package main

// m12 pins: the UNIFIED fire-time gate (alertRetryMayFire) for both
// delayed alert retries. Pre-fix, scheduleErrorRetry omitted the n9
// routing re-check entirely, and NEITHER retry checked the sensor's
// state: currentStatus read `SELECT status` with no `state = 'active'`
// (and its in-memory fast path could not see state at all), so a sensor
// paused or mid-delete during the 60-90s retry window still received a
// stale alert. The gate reads state+status in ONE query (fail-closed),
// then alertsEnabled, then the CURRENT tags vs the routing scope
// (fail-open, matching n9).

import (
	"testing"
	"time"
)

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
