package main

// Regression pin for external-review batch 3, MIN-7
// (docs/DECISIONS.md -> max-version-seen-read-fail-closed): the
// anti-downgrade floor must never be LOWERED by a swallowed read error.
// Error-injection has no store seam; the shape is the fix.

import (
	"strings"
	"testing"
)

func TestBumpMaxVersionSeenFailsClosed(t *testing.T) {
	src := readSrcPinned(t, "update_install.go")
	i := strings.Index(src, "func bumpMaxVersionSeen")
	if i < 0 {
		t.Fatal("bumpMaxVersionSeen missing from update_install.go")
	}
	region := src[i:min(len(src), i+1400)]
	if !strings.Contains(region, "GetSettingErr") {
		t.Error("bumpMaxVersionSeen does not read the floor via GetSettingErr (swallow-to-empty lowers the floor)")
	}
	if !strings.Contains(region, "read highest version seen") {
		t.Error("bumpMaxVersionSeen does not fail closed (bail) on a settings read error")
	}
}
