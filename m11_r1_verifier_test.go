package main

// M11 verifier-outcome behavioral pins — ADOPTED from claude's R1
// adversarial probe (r1_probe_m11_test.go, 2026-12-10; R1 verdict on
// 4539953). The lane's TestM11VerifierOutcomeGatesExitCode is source-
// text only for the verifier's return contract; these execute
// verifySensorsIntactWatchdog itself and assert its BEHAVIOR: false on
// stop-denied and on unconfirmed state (both data-loss cases), true on
// a completed self-heal.

import (
	"errors"
	"path/filepath"
	"testing"

	"pulsemon/internal/store"
)

func r1VerifierOutcome(t *testing.T, h *verifyHarness) bool {
	dir, prevBin, dstBin := setupVerifyFixture(t, 1, 3) // data loss: live 1 < backup 3
	withVerifyHarness(t, h)
	st, err := store.NewStore(filepath.Join(dir, "pulsemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	return verifySensorsIntactWatchdog(st, prevBin, dstBin, "user")
}

func TestR1VerifierReturnsFalseWhenStopDenied(t *testing.T) {
	h := &verifyHarness{liveCount: 1, liveOK: true, serviceState: "running", stopErr: errors.New("denied")}
	if r1VerifierOutcome(t, h) {
		t.Fatal("stop denied on data loss must return false (exit 1)")
	}
}

func TestR1VerifierReturnsFalseWhenStateUnconfirmed(t *testing.T) {
	h := &verifyHarness{liveCount: 1, liveOK: true, serviceState: "running"}
	h.stateErr = errors.New("scm unreachable")
	if r1VerifierOutcome(t, h) {
		t.Fatal("unconfirmed state on data loss must return false")
	}
}

func TestR1VerifierReturnsTrueOnCleanSelfHeal(t *testing.T) {
	h := &verifyHarness{liveCount: 1, liveOK: true, serviceState: "stopped"}
	if !r1VerifierOutcome(t, h) {
		t.Fatal("completed self-heal must return true")
	}
}
