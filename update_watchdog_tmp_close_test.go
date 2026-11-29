// M4 residual (2026-11-28): restoreDatabaseFile close discipline.
// Two residuals the M4 fix (bf8cd7a) left behind:
//   1. The final close tested the PREVIOUS step's error (always nil after a
//      successful Sync), so a Close/flush failure was swallowed and the
//      rename ran over a possibly-incomplete file.
//   2. Every early return (copy/Chmod/Sync failure) left tmp OPEN when the
//      deferred Remove ran — on Windows the Remove then fails with a sharing
//      violation and the staged copy leaks.
//
// Run with: go test -run 'TestRestoreDatabaseFileTmpCloseDiscipline' .

package main

import (
	"os"
	"strings"
	"testing"
)

// The Close error must be checked against its own variable, and the deferred
// cleanup must close an unclosed tmp before removing it. The platform
// behavior (a Windows sharing violation on Remove-with-open-handle) is
// unreachable from the Linux gate box, so this is a source-shape pin; the
// no-orphan contract that IS observable on Linux is pinned behaviorally in
// TestRestoreDatabaseFileStagesBeforeWalDeletion.
//
// History: docs/DECISIONS.md → watchdog-restore-tmp-close-discipline
func TestRestoreDatabaseFileTmpCloseDiscipline(t *testing.T) {
	src, err := os.ReadFile("update_watchdog.go")
	if err != nil {
		t.Fatalf("read update_watchdog.go: %v", err)
	}
	body, ok := funcBody(string(src), "restoreDatabaseFile")
	if !ok {
		t.Fatal("restoreDatabaseFile not found in update_watchdog.go")
	}
	// Vector 1: the close is checked against its OWN error.
	if !strings.Contains(body, "cerr := tmp.Close(); cerr != nil") {
		t.Error("restoreDatabaseFile must check tmp.Close() against its own error (cerr != nil) — the old shape tested the previous step's always-nil result and swallowed flush/close failures")
	}
	// Vector 2: the deferred cleanup closes an unclosed tmp before removing
	// it, so no early return leaves the staged copy open.
	if !strings.Contains(body, "if !closed {") || !strings.Contains(body, "_ = tmp.Close()") {
		t.Error("restoreDatabaseFile's deferred cleanup must close an unclosed tmp before removing it — every early return must not leave the staged copy open")
	}
}
