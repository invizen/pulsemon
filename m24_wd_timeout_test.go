package main

// Batch-7 m24: Linux wdOldProcTimeout was 20s — shorter than runServer's
// structural worst-case shutdown (~25s of drain timeouts + db.Close's WAL
// checkpoint). A slow clean shutdown made the watchdog abort and drop
// .preupdate, leaving the new binary unguarded. Default is now 45s
// (matching Windows and reexecBindDeadline).
// History: docs/DECISIONS.md -> m-batch-20261214-m24-wdtimeout.

import (
	"testing"
	"time"
)

func TestM24WdOldProcTimeoutCoversShutdown(t *testing.T) {
	// Read the SHIPPED default without touching the var: tests that
	// shrink the var restore it; a leaked shrink reds here loudly
	// instead of passing silently.
	if wdOldProcTimeout < 45*time.Second {
		t.Fatalf("wdOldProcTimeout = %s < 45s — the watchdog would abort a slow clean shutdown (~25s of drain timeouts + the WAL checkpoint), drop .preupdate, and leave the new binary unguarded", wdOldProcTimeout)
	}
}