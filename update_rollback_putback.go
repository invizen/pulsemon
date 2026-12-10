package main

import (
	"fmt"
	"os"
)

// rollbackSelfSetAside is the platform-neutral body of the MANUAL
// `pulsemon update rollback` restore (review-M12): set the current image
// aside, rename prev into the freed slot, and PUT THE SET-ASIDE IMAGE
// BACK if that rename fails — a failed rollback must never leave the exe
// path missing.
//
// renameFn is a seam (R1 follow-up nit on 8090b4f) so the prev->exe-
// FAILS path can be executed BEHAVIORALLY on the Linux gate box instead
// of source-shape-only: the Windows build passes os.Rename; a test
// injects the mapped-image failure. os.Remove stays direct — removing a
// stale .old is best-effort on every platform, and the rename below is
// the real check.
//
// The set-aside .old image is deliberately LEFT in place on success:
// cleanupStaleBinary() reclaims it on the next start (and on the next
// update). docs/DECISIONS.md -> review-M12-windows-rollback-self.
func rollbackSelfSetAside(exe string, renameFn func(string, string) error) error {
	prev := exe + ".prev"
	if _, err := os.Stat(prev); err != nil {
		return fmt.Errorf("no previous binary at %s to roll back to", prev)
	}
	old := exe + ".old"
	// A stale .old from a previous rollback must not block the set-aside
	// rename (its removal is best-effort).
	_ = os.Remove(old)
	if err := renameFn(exe, old); err != nil {
		return fmt.Errorf("set aside current binary %s: %w", exe, err)
	}
	if err := renameFn(prev, exe); err != nil {
		// Put the set-aside image back so the rollback failure leaves
		// the exe path intact.
		if rerr := renameFn(old, exe); rerr != nil {
			return fmt.Errorf("restore previous binary over %s: %w (and could not restore %s: %v)", exe, err, old, rerr)
		}
		return fmt.Errorf("restore previous binary over %s: %w", exe, err)
	}
	return nil
}
