package main

// Batch-7 m26: a failed performRestart left the spawned watchdog alive
// for wdOldProcTimeout; a second update inside that window wrote a fresh
// .preupdate that the orphan then deleted on timeout. spawnUpdateWatchdog
// now returns a stopper, every spawn gets a unique unit name
// (--unit=pulsemon-watchdog-<pid>-<ns>), and the failure path stops the
// watchdog BEFORE the stale-backup sweep.
// History: docs/DECISIONS.md -> m-batch-20261214-m26-orphanwatchdog.

import (
	"strings"
	"testing"
)

func TestM26WatchdogUnitStopWiring(t *testing.T) {
	srcW := readSource(t, "update_watchdog.go")
	if !strings.Contains(srcW, "func spawnUpdateWatchdog(exe, bus string) (func(), error)") {
		t.Error("spawnUpdateWatchdog no longer returns a stop func — the restart-failure path cannot reap the watchdog (m26)")
	}
	if !strings.Contains(srcW, `"--unit=" + unit`) {
		t.Error("buildWatchdogCommand no longer emits --unit=<unit> — orphaned units are unnameable and unstoppable (m26)")
	}
	srcA := readSource(t, "update_api.go")
	iStop := strings.Index(srcA, "stopWatchdog()")
	if iStop < 0 {
		t.Error("handleUpdate never calls stopWatchdog() — a failed performRestart leaves the watchdog orphaned (m26)")
	}
	// The failure branch reaps the orphan BEFORE the stale-backup sweep.
	// (An earlier removeStalePreUpdateBackup() exists on the success
	// path — anchor relative to the stop, not the first occurrence.)
	if iStop >= 0 && strings.Index(srcA[iStop:], "removeStalePreUpdateBackup()") < 0 {
		t.Error("no stale-backup sweep follows stopWatchdog() — the failure path's ordering contract is gone (m26)")
	}
}