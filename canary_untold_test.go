// canary_untold_test.go — pins for the path-down "untold" recovery mark
// (canary-untold-recovery): an error swallowed by an engaged path-down must
// not fire a lone "recovered" card when the sensor later comes back up, and a
// sensor the exit digest lists as still-down must keep its recovery card.
// History: docs/DECISIONS.md → canary-untold-recovery
package main

import (
	"context"
	"testing"
	"time"
)

func untoldMarked(t *testing.T, pw *ProbeWorker, id string) bool {
	t.Helper()
	pw.alertMemMu.Lock()
	defer pw.alertMemMu.Unlock()
	return pw.canaryUntoldMarks[id]
}

// TestCanaryUntoldStateMachine pins the mark logic directly: the defect shape
// is a blind-swallowed error whose recovery later fires a card; the positive
// controls prove an unmarked recovery and a non-blind error are unaffected.
func TestCanaryUntoldStateMachine(t *testing.T) {
	db := fcDB(t)
	pw := NewProbeWorker(db)
	t.Cleanup(pw.stopCancel)

	// error while blind -> set the mark, return false (the gate's own value).
	if pw.canaryUntold("s1", "error", true) {
		t.Fatal("blind error: canaryUntold must return false")
	}
	if !untoldMarked(t, pw, "s1") {
		t.Fatal("blind error: the untold mark must be set")
	}

	// recovery of a marked sensor -> return the mark (suppress the card) and
	// clear it once up.
	if !pw.canaryUntold("s1", "up", false) {
		t.Fatal("recovery of a marked sensor: canaryUntold must return the mark (suppress the card)")
	}
	if untoldMarked(t, pw, "s1") {
		t.Fatal("recovery: the mark must clear once the sensor is up")
	}

	// positive control: an UNMARKED sensor's recovery must NOT be suppressed.
	if pw.canaryUntold("s2", "up", false) {
		t.Fatal("recovery of an unmarked sensor: canaryUntold must return false (card fires)")
	}

	// a non-blind error clears the mark (a normal outage alerts on its own).
	pw.canaryUntold("s3", "error", true)
	if pw.canaryUntold("s3", "error", false) {
		t.Fatal("non-blind error: canaryUntold must return false")
	}
	if untoldMarked(t, pw, "s3") {
		t.Fatal("non-blind error: the mark must clear (a normal outage is not untold)")
	}

	// dropCanaryUntold clears the mark (sensor removed / digest still-down).
	pw.canaryUntold("s4", "error", true)
	pw.dropCanaryUntold("s4")
	if untoldMarked(t, pw, "s4") {
		t.Fatal("dropCanaryUntold: the mark must be cleared")
	}
}

// TestCanaryUntoldRecoveryOwesNoCard drives doProbe's recovery path directly:
// a sensor marked untold (what an engaged path-down records when it swallows
// its error card) must NOT fire a lone "recovered" card on its next good probe.
// The positive control proves the same recovery fires the card when the mark is
// absent, so the pin cannot pass for the wrong reason. Path-down is never
// engaged here (the gateway stays up), so no keepalive interferes.
func TestCanaryUntoldRecoveryOwesNoCard(t *testing.T) {
	withPlainTransport(t, func() {
		f := newCanaryFixture(t, true) // gateway reachable: path-down stays off
		srv, hits := statusServer(t, 200)
		defer srv.Close()
		f.pw.alertCfg.Store(&alertSettings{
			scope: "all", filter: map[string]bool{}, realertMin: 30,
			dests: []dest{{p: providerList[0], url: srv.URL}},
		})
		fcSensor(t, f.db, "u1", "untold-one", "active")
		c := sensorConfig{id: "u1", sk: sensorSK(t, f.db, "u1"), name: "untold-one", target: "10.0.0.1", probeType: "icmp", intervalS: 60, timeoutMS: 100, lossWarn: 25, downAfter: 1}
		f.pw.probe = func(ctx context.Context, typ, target string, d time.Duration) probeOutcome {
			return probeOutcome{} // the sensor answers: error -> up
		}

		// Arm 1: the sensor sits at error and carries the untold mark (a
		// blind-swallowed outage). The recovery must be suppressed.
		f.pw.sensors["u1"] = &ProbeState{id: "u1", lastStatus: "error"}
		if _, err := f.db.Exec(`UPDATE sensors SET status='error' WHERE id='u1'`); err != nil {
			t.Fatal(err)
		}
		f.pw.canaryUntold("u1", "error", true) // mark the swallowed outage
		f.pw.doProbe(context.Background(), c)
		f.pw.DrainAlerts(3 * time.Second)
		if hits.Load() != 0 {
			t.Fatal("recovery of a blind-swallowed outage fired a lone card: the untold mark must suppress it")
		}

		// Arm 2 (positive control): the same error -> up recovery with NO mark
		// must fire the card. doProbe's own canaryUntold call cleared the mark
		// in arm 1, so this arm runs unmarked.
		f.pw.sensors["u1"] = &ProbeState{id: "u1", lastStatus: "error"}
		if _, err := f.db.Exec(`UPDATE sensors SET status='error' WHERE id='u1'`); err != nil {
			t.Fatal(err)
		}
		before := hits.Load()
		f.pw.doProbe(context.Background(), c)
		f.pw.DrainAlerts(3 * time.Second)
		if hits.Load() == before {
			t.Fatal("recovery without an untold mark must fire the card (positive control)")
		}
	})
}
