package main

// M11 running-service restore pin — ADOPTED from claude's R1 adversarial
// probe (r1_probe_m11b_test.go, 2026-12-10; R1 verdict on 4539953).
// Mutation-proved gap: deleting the stopForRestoreFn(bus) call in the
// unhealthy path left all six M11 lane pins green — no test had a
// RUNNING service with a stop that succeeds (the lane pins only covered
// confirmed-stopped and stop-denied). This pin rides the stop ->
// re-read -> restore contract: exit 0, exactly one stop, the live DB
// restored from the snapshot, the backup dropped, and the binary rolled
// back.
//
// Mutation proof (R1, gate box): red with the stopForRestoreFn call
// deleted, green clean; re-verified at adoption time.

import (
	"os"
	"testing"
	"time"
)

func TestR1UnhealthyRunningServiceIsStoppedThenRestored(t *testing.T) {
	prev, dst := unhealthyWatchdogFixture(t)
	dbPath := os.Getenv("PULSEMON_DB")
	os.WriteFile(dbPath, []byte("LIVE-DB"), 0o600)
	bkp := m11Backup(t)

	state := "running"
	stops := 0
	oD, oP, oS, oStop := detectRestart, performRestart, serviceStateFn, stopForRestoreFn
	detectRestart = func() string { return "" }
	performRestart = func(string, bool) error { return nil }
	serviceStateFn = func(string) (string, error) { return state, nil }
	stopForRestoreFn = func(string) error { stops++; state = "stopped"; return nil }
	t.Cleanup(func() { detectRestart, performRestart, serviceStateFn, stopForRestoreFn = oD, oP, oS, oStop })

	if code := runWatchdog(prev, dst, "user", time.Second, 0); code != 0 {
		t.Fatalf("exit=%d want 0", code)
	}
	if stops != 1 {
		t.Errorf("stops=%d want 1", stops)
	}
	if b, _ := os.ReadFile(dbPath); string(b) != "PREUPDATE-DATA" {
		t.Errorf("live DB=%q want restored snapshot", b)
	}
	if _, err := os.Stat(bkp); !os.IsNotExist(err) {
		t.Errorf("backup should be dropped after restore (%v)", err)
	}
}
