package main

// Regression pin for external-review batch 3, MIN-5
// (docs/DECISIONS.md -> canary-warm-run-wg-tracked): canaryWarm queries
// pw.db, so its goroutine must be tracked in Run's wg -- an untracked one
// could outlive wg.Wait() and hit a closed DB. Lifecycle contract: no
// behavioral seam, the shape is the fix. This file also defines
// readSrcPinned, shared with the MIN-6/MIN-7 shape pins.

import (
	"os"
	"strings"
	"testing"
)

// readSrcPinned reads a source file for the source-shape pins.
func readSrcPinned(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}

func TestCanaryWarmTrackedInRunWg(t *testing.T) {
	src := readSrcPinned(t, "probe.go")
	if strings.Contains(src, "go pw.canaryWarm(ctx)") {
		t.Error("canaryWarm is launched as a bare untracked goroutine; it must be inside Run's pw.wg")
	}
	idx := strings.Index(src, "pw.canaryWarm(ctx)")
	if idx < 0 {
		t.Fatal("canaryWarm launch missing from probe.go")
	}
	window := src[max(0, idx-220):idx]
	if !strings.Contains(window, "pw.wg.Add(1)") || !strings.Contains(window, "defer pw.wg.Done()") {
		t.Error("canaryWarm is not launched inside a pw.wg-tracked goroutine (pw.wg.Add/defer pw.wg.Done)")
	}
}
