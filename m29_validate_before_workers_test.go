package main

// Batch-7 m29: the certFatal validation inside startListener fired only
// after pw.Run and the maint scheduler were already writing — a fatal
// terminated the process mid-WAL-write with no ctx cancel and no
// db.Close. runServer now validates the pair (tlsPairFatalMsg) BEFORE
// any worker starts; startListener re-runs the same checks so its
// fail-closed contract and the certFatal test stubs are unchanged.
// History: docs/DECISIONS.md -> m-batch-20261214-m29-validate-before-workers.

import (
	"strings"
	"testing"
)

func TestM29ValidateBeforeWorkers(t *testing.T) {
	src := readSource(t, "main.go")
	iCheck := strings.Index(src, "tlsPairFatalMsg(db)")
	iSweep := strings.Index(src, "sweepInterruptedDeletes")
	iRun := strings.Index(src, "pw.Run(ctx)")
	if iCheck < 0 {
		t.Fatal("tlsPairFatalMsg pre-check not found in runServer — the hoisted validation is gone (m29)")
	}
	if iSweep < 0 || iRun < 0 {
		t.Fatal("worker anchors not found — update this pin")
	}
	if !(iCheck < iSweep && iSweep < iRun) {
		t.Errorf("ordering broken: tlsPairFatalMsg@%d sweep@%d pw.Run@%d — TLS validation must run before any worker starts (m29)", iCheck, iSweep, iRun)
	}
}

func TestM29PairFatalMsgEmptyConfig(t *testing.T) {
	db := newTestDB(t)
	// No listener settings: TLS is off — nothing is fatal.
	if msg := tlsPairFatalMsg(db); msg != "" {
		t.Errorf("tlsPairFatalMsg on an empty config = %q, want \"\" — the pre-check must not fire when TLS is off (m29)", msg)
	}
}