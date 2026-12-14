// m21_restore_restart_false_test.go — M21 pin: verifySensorsIntactWatchdog
// must return false (exit 1) when the post-restore restart fails or no
// restart bus exists — a CLEAN stop does not trigger recovery actions
// (systemd Restart=on-failure, SCM `sc failure`), so returning true left
// the monitor permanently stopped while exiting 0.
package main

import (
	"errors"
	"path/filepath"
	"testing"

	"pulsemon/internal/store"
)

func TestM21VerifierReturnsFalseWhenPostRestoreRestartFails(t *testing.T) {
	h := &verifyHarness{liveCount: 1, liveOK: true, serviceState: "running"}
	dir, prevBin, dstBin := setupVerifyFixture(t, 1, 3)
	withVerifyHarness(t, h)
	performRestart = func(string, bool) error { return errors.New("restart failed") }
	st, err := store.NewStore(filepath.Join(dir, "pulsemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	if verifySensorsIntactWatchdog(st, prevBin, dstBin, "user") {
		t.Fatal("post-restore restart failure must return false — recovery actions do not fire after a clean stop")
	}
}

func TestM21VerifierReturnsFalseWhenNoRestartBus(t *testing.T) {
	h := &verifyHarness{liveCount: 1, liveOK: true, serviceState: "running"}
	dir, prevBin, dstBin := setupVerifyFixture(t, 1, 3)
	withVerifyHarness(t, h)
	detectRestart = func() string { return "" }
	st, err := store.NewStore(filepath.Join(dir, "pulsemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	if verifySensorsIntactWatchdog(st, prevBin, dstBin, "") {
		t.Fatal("no restart bus must return false — recovery actions do not fire after a clean stop")
	}
}
