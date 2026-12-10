//go:build linux

// R1-followup2 concern-4 pins: the tlsRestarting flag is TIME-BOUND.
// The systemd path reports restarted=true as soon as the DETACHED
// helper starts; if the helper's `systemctl restart` then fails, the
// process is never replaced — a bare flag would 503 every TLS mutation
// forever (until a manual restart). The deadline layer: the flag
// expires tlsRestartExpiry after it was set, and an expired flag clears
// + re-arms the dedupe gate instead of 503-ing. A FRESH flag still
// blocks (the expiry must not over-correct and let mutations rename
// files under a genuine restart).
package main

import (
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestTLSRestartingFlagExpiresAndReArms(t *testing.T) {
	oldFn := tlsRestartFn
	var calls int32
	tlsRestartFn = func() restartOutcome {
		atomic.AddInt32(&calls, 1)
		return restartOutcome{restarted: true}
	}
	t.Cleanup(func() {
		tlsRestartFn = oldFn
		atomic.StoreInt32(&tlsRestartPending, 0)
		tlsSettingsMu.Lock()
		tlsRestarting = false
		tlsRestartingUntil = time.Time{}
		tlsSettingsMu.Unlock()
	})

	srv, _ := newTLSTestServer(t)
	installTestPair(t, srv, "8443")

	// PUT#1 installs the pair and schedules the restart; the goroutine
	// fires and marks the flag in flight WITH a fresh deadline.
	if code := tlsPutPortOnly(t, srv, 8444).Code; code != http.StatusOK {
		t.Fatalf("PUT#1: %d, want 200", code)
	}
	waitForRestartCalls(t, &calls, 1)
	time.Sleep(50 * time.Millisecond) // the fire→flag-set gap

	tlsSettingsMu.Lock()
	inFlight := tlsRestarting
	freshUntil := tlsRestartingUntil
	tlsSettingsMu.Unlock()
	if !inFlight {
		t.Fatal("tlsRestarting not set after a restarted=true fire")
	}
	if !time.Now().Before(freshUntil) {
		t.Fatalf("tlsRestartingUntil = %v (now %v); want a FRESH deadline — the goroutine must stamp one when it sets the flag, or the flag reads as expired immediately", freshUntil, time.Now())
	}

	// The helper's restart FAILED: the process was never replaced.
	// Past the deadline the flag is stale — backdate it (the 60s window
	// is production cadence; tests simulate expiry, they do not wait).
	tlsSettingsMu.Lock()
	tlsRestartingUntil = time.Now().Add(-time.Second)
	tlsSettingsMu.Unlock()

	// PUT#2 must NOT 503: the stale flag clears and the mutation
	// proceeds (R1-followup2 concern 4).
	if code := tlsPutPortOnly(t, srv, 8445).Code; code != http.StatusOK {
		t.Fatalf("PUT#2 after the restart flag expired: %d, want 200 — a FAILED detached restart must not 503 the endpoint forever", code)
	}
	// ... and its restart must actually SCHEDULE: the gate re-armed the
	// dedupe flag, so the second schedule's CAS succeeds (a stale
	// pending=1 would silently drop it — m3's re-arm contract, extended
	// to the expiry path).
	waitForRestartCalls(t, &calls, 2)
	if got := atomic.LoadInt32(&calls); got < 2 {
		t.Errorf("tlsRestartFn calls = %d after the expired-flag PUT; want >= 2 — the expiry re-arm must let the next restart schedule", got)
	}
	// Let the second goroutine run to completion BEFORE the deferred
	// restore puts the real requestRestart back.
	time.Sleep(300 * time.Millisecond)
}

func TestTLSRestartingFreshFlagStillBlocks(t *testing.T) {
	oldFn := tlsRestartFn
	var calls int32
	tlsRestartFn = func() restartOutcome {
		atomic.AddInt32(&calls, 1)
		return restartOutcome{}
	}
	t.Cleanup(func() {
		tlsRestartFn = oldFn
		atomic.StoreInt32(&tlsRestartPending, 0)
		tlsSettingsMu.Lock()
		tlsRestarting = false
		tlsRestartingUntil = time.Time{}
		tlsSettingsMu.Unlock()
	})

	srv, _ := newTLSTestServer(t)
	installTestPair(t, srv, "8443")

	// A restart genuinely in flight: fresh flag + future deadline.
	tlsSettingsMu.Lock()
	tlsRestarting = true
	tlsRestartingUntil = time.Now().Add(time.Minute)
	tlsSettingsMu.Unlock()

	if code := tlsPutPortOnly(t, srv, 8444).Code; code != http.StatusServiceUnavailable {
		t.Errorf("PUT with a fresh in-flight flag: %d, want 503 (the expiry must not over-correct into never blocking)", code)
	}
	if code := tlsDelete(srv, t); code != http.StatusServiceUnavailable {
		t.Errorf("DELETE with a fresh in-flight flag: %d, want 503", code)
	}
	// The flag stays set until its deadline (no premature clearing).
	tlsSettingsMu.Lock()
	stillSet := tlsRestarting
	tlsSettingsMu.Unlock()
	if !stillSet {
		t.Error("tlsRestarting cleared while fresh; want it held until the deadline")
	}
}
