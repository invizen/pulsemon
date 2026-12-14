package main

// Batch-7 m25: backupPreUpdateForWatchdog (VACUUM INTO) ran AFTER the
// 202 + Flush, holding the chunked HTTP response open for the whole
// backup and contradicting the "before the 202" contract. The backup now
// runs before the 202 — and still AFTER the restart decision, so the
// install-and-hint (no-watchdog) branch never strands a full DB copy.
// History: docs/DECISIONS.md -> m-batch-20261214-m25-backup-before-202.

import (
	"strings"
	"testing"
)

func TestM25BackupBefore202(t *testing.T) {
	src := readSource(t, "update_api.go")
	iBackup := strings.Index(src, "backupPreUpdateForWatchdog(s.db)")
	iResp := strings.Index(src, `updateResponse{Status: "restarting"`)
	if iBackup < 0 {
		t.Fatal("backupPreUpdateForWatchdog(s.db) call not found in update_api.go")
	}
	if iResp < 0 {
		t.Fatal("restarting-response anchor not found — update this pin")
	}
	if iBackup > iResp {
		t.Error("backup runs AFTER the restarting response is built — the VACUUM INTO would hold the 202+Flush response open for the backup's duration (m25)")
	}
	if n := strings.Count(src, "backupPreUpdateForWatchdog(s.db)"); n != 1 {
		t.Errorf("backupPreUpdateForWatchdog(s.db) appears %d times, want exactly 1 (a second call site would re-introduce the post-202 copy)", n)
	}
}