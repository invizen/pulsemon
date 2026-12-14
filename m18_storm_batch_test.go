package main

import (
	"strings"
	"testing"
)

// m18: the storm paths batch their status re-check (SensorStatusesFor +
// in-memory preference) instead of a per-entry currentStatus point
// query, and currentStatus survives a nil db instead of panicking the
// alert goroutine.
// History: docs/DECISIONS.md -> m-batch-20261214-m18-storm-batch-status.
func TestM18StormBatchStatus(t *testing.T) {
	src := readSource(t, "alerts_storm.go")
	if !strings.Contains(src, "SensorStatusesFor") {
		t.Fatal("storm paths never batch the status read")
	}
	if strings.Contains(src, "pw.currentStatus(pw.stopCtx, e.id)") {
		t.Fatal("per-entry currentStatus fallback still present")
	}

	// currentStatus with a nil db: error, not panic.
	pw := &ProbeWorker{}
	if _, err := pw.currentStatus(nil, "ghost"); err == nil {
		t.Fatal("nil-db currentStatus returned no error")
	}

	// currentStatus itself keeps the nil-db guard.
	psrc := readSource(t, "probe.go")
	if !strings.Contains(psrc, "if pw.db == nil {") {
		t.Fatal("currentStatus nil-db guard missing")
	}
}
