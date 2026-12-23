package main

// Regression pin for external-review batch 3, MIN-6
// (docs/DECISIONS.md -> update-lock-chown-binary-owner): a root-run
// update must not leave a root:root lock beside the binary, or every
// later non-root run EACCESes. Root-only path: no CI seam, the shape is
// the fix.

import (
	"strings"
	"testing"
)

func TestUpdateLockChownsToBinaryOwner(t *testing.T) {
	src := readSrcPinned(t, "update_lock.go")
	if !strings.Contains(src, "binaryOwner") {
		t.Error("update lock is not chowned to binaryOwner; a root-created lock would block the post-update non-root run")
	}
	if !strings.Contains(src, "Geteuid") {
		t.Error("update lock chown is not gated on euid==0 (only root can chown)")
	}
}
