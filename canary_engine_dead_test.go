// canary_engine_dead_test.go — MAJ-11 pins: a dead production ICMP engine
// must not wedge path-down. canaryProbe already treats EngineDead() as
// canary-unavailable; canaryKeepalive and canaryBootReconcile now do too.
// The canaryPing==nil guard in both gates keeps test stubs (which set
// canaryPing) out of EngineDead, so these pins nil the stub to exercise the
// production path.
package main

import (
	"context"
	"os"
	"strings"
	"testing"
)

// poisonEngineDead latches the shared ICMP engine dead for the test (the
// same poisoning probe_test.go / icmp_reader_restart_test.go use). Cleanup
// restores the prior state so EngineDead() is false for the rest of the suite.
func poisonEngineDead(t *testing.T) {
	t.Helper()
	sharedEngineMu.Lock()
	prevErr := sharedEngineErr
	sharedEngineErr = errNoIcmpTransport
	sharedEngineMu.Unlock()
	if !EngineDead() {
		sharedEngineMu.Lock()
		sharedEngineErr = prevErr
		sharedEngineMu.Unlock()
		t.Fatal("poison: EngineDead() did not latch true")
	}
	t.Cleanup(func() {
		sharedEngineMu.Lock()
		sharedEngineErr = prevErr
		sharedEngineMu.Unlock()
	})
}

// TestCanaryBootReconcileEngineDeadClearsMute: a persisted mute with a dead
// engine at boot must be CLEARED, not re-engaged. The reached-IP is bound to
// the derivable target so that, WITHOUT the engine-dead gate, reconcile would
// fall through to the boot ping (false on a dead engine) and RE-ENGAGE — so a
// clear here proves the gate fired.
func TestCanaryBootReconcileEngineDeadClearsMute(t *testing.T) {
	f := newCanaryFixture(t, true)
	// Production shape: no ping stub, so the EngineDead gate applies.
	f.pw.canaryPing = nil
	if err := f.db.SetSetting(canarySilentSetting, "1"); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetSetting(canaryReachedIPSetting, "192.168.1.1"); err != nil {
		t.Fatal(err)
	}
	f.pw.reloadAlertSettings()
	if f.pw.alertsEnabled() {
		t.Fatal("setup: stale flag must mute before reconcile")
	}
	poisonEngineDead(t)
	f.pw.canaryBootReconcile(context.Background())
	if got := f.setting(t); got != "0" {
		t.Fatalf("engine-dead boot reconcile: canary_silent = %q, want 0 (a dead engine must clear the mute, not wedge it)", got)
	}
	if f.pw.canaryDown() {
		t.Fatal("engine-dead boot reconcile: must not re-engage path-down on a dead engine")
	}
	if !f.pw.alertsEnabled() {
		t.Fatal("engine-dead boot reconcile: alerts must be enabled after clearing")
	}
}

// TestCanaryKeepaliveEngineDeadGatePresent: canaryKeepalive's exit flow is
// async (canaryExit runs the unmute on the alert goroutine behind a digest
// round), so a runtime pin here would race the drain. This source-shape pin
// pins the structural contract instead: the dead-engine gate exists, is
// paired with canaryExit, and precedes the recovery ping (a dead engine must
// not be pinged to prove recovery). The bootReconcile behavioral pin above
// proves the EngineDead pattern end-to-end on the synchronous sibling.
func TestCanaryKeepaliveEngineDeadGatePresent(t *testing.T) {
	src, err := os.ReadFile("canary.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	i := strings.Index(s, "func (pw *ProbeWorker) canaryKeepalive(")
	if i < 0 {
		t.Fatal("canaryKeepalive not found in canary.go")
	}
	j := strings.Index(s[i:], "\nfunc ")
	if j < 0 {
		t.Fatal("canaryKeepalive end not found")
	}
	body := s[i : i+j]
	gate := strings.Index(body, "(pw.canaryPing == nil && EngineDead())")
	if gate < 0 {
		t.Fatal("canaryKeepalive: missing the (pw.canaryPing == nil && EngineDead()) gate — a dead engine would wedge path-down on a false ping")
	}
	if !strings.Contains(body, "pw.canaryExit(ctx)") {
		t.Fatal("canaryKeepalive: the dead-engine gate must exit the mute (canaryExit)")
	}
	ping := strings.Index(body, "pw.canaryPingOnce(ctx, target)")
	if ping < 0 || gate > ping {
		t.Fatal("canaryKeepalive: the EngineDead gate must precede the recovery ping")
	}
}
