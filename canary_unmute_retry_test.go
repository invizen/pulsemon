// canary_unmute_retry_test.go — pins for canaryExit's unmute retry loop:
// a failed canary_silent clear (or a reload that does not take) must be
// retried until it takes effect, bounded by shutdown and by a newer
// path-down entry. Without the loop, one transient store error at
// recovery mutes the fleet until a restart while healthz looks normal.
// History: docs/DECISIONS.md → canary-unmute-retry
package main

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestCanaryUnmuteRetriesAfterFailedClear(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.primeReached(t)
	fcSensor(t, f.db, "c1", "sensor-one", "active")
	ctx := context.Background()
	if f.pw.canaryClassify(ctx) {
		t.Fatal("engage: unreachable gateway must classify unreachable")
	}
	if got := f.setting(t); got != "1" {
		t.Fatalf("engage: canary_silent = %q, want 1", got)
	}

	// First clear attempt fails (transient store error); the second
	// performs the real clear. The loop must retry until the live
	// snapshot shows the mute gone.
	calls := 0
	canaryClearSilentSeam = func(pw *ProbeWorker) error {
		calls++
		if calls == 1 {
			return fmt.Errorf("injected: store write failed")
		}
		return pw.db.SetSetting(canarySilentSetting, "0")
	}
	t.Cleanup(func() { canaryClearSilentSeam = nil })

	f.gwUp.Store(true)
	f.pw.canaryExit(ctx)
	f.pw.DrainAlerts(5 * time.Second)

	if got := f.setting(t); got != "0" {
		t.Fatalf("canary_silent = %q after retry, want 0 (unmute must not wedge)", got)
	}
	if calls < 2 {
		t.Fatalf("clear attempts = %d, want >= 2 (the loop must retry a failed clear)", calls)
	}
	if !f.pw.alertsEnabled() {
		t.Fatal("after unmute: alerts must be enabled again")
	}
}

func TestCanaryUnmuteRetryStopsWhenSuperseded(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.primeReached(t)
	fcSensor(t, f.db, "c1", "sensor-one", "active")
	ctx := context.Background()
	if f.pw.canaryClassify(ctx) {
		t.Fatal("engage: unreachable gateway must classify unreachable")
	}

	// The first clear attempt fails AND a newer path-down entry claims a
	// new epoch while the loop sleeps. The retry must stop and leave the
	// mute to the newer entry — unmuting here would silence a live
	// outage. (Epoch bump only: setting down=true here would also make
	// the caller's own canaryExit re-enter, racing the pin.)
	calls := 0
	canaryClearSilentSeam = func(pw *ProbeWorker) error {
		calls++
		if calls == 1 {
			cw := &pw.canary
			cw.mu.Lock()
			cw.epoch++
			cw.mu.Unlock()
			return fmt.Errorf("injected: store write failed")
		}
		return pw.db.SetSetting(canarySilentSetting, "0")
	}
	t.Cleanup(func() { canaryClearSilentSeam = nil })

	f.gwUp.Store(true)
	f.pw.canaryExit(ctx)
	f.pw.DrainAlerts(5 * time.Second)

	if calls != 1 {
		t.Fatalf("clear attempts = %d, want 1 (the loop must stop when superseded)", calls)
	}
	if got := f.setting(t); got != "1" {
		t.Fatalf("canary_silent = %q, want 1 (the newer entry owns the mute)", got)
	}
}
