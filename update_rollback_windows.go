//go:build windows

package main

import (
	"fmt"
	"os"
)

// rollbackBinaryFile restores <prev> over <dst>. On Windows the running
// service LOCKS <dst> — a rename over a loaded image fails with
// ERROR_USER_MAPPED_FILE — so stop the service FIRST. The stop is
// BEST-EFFORT: the VSA (the watchdog's token) does not hold
// SERVICE_STOP (integrity-enforced — see update_windows.go), so from the
// in-service watchdog the stop is access-denied. Proceed to the rename
// anyway: a crash-looping service releases its image lock between SCM
// recovery restart attempts, so the rename succeeds in the common
// broken-binary case (the service is not running). Only the rename's
// own failure is fatal.
func rollbackBinaryFile(prev, dst string) error {
	if err := stopWindowsServiceFn(""); err != nil {
		uWarn("watchdog: stop before rollback denied (expected from the VSA; proceeding — the rename is the real check): " + err.Error())
	}
	if err := os.Rename(prev, dst); err != nil {
		return fmt.Errorf("restore %s over %s (the service may still be holding it): %w", prev, dst, err)
	}
	return nil
}

// rollbackSelf restores <exe>.prev over <exe> for the MANUAL
// `pulsemon update rollback` path (review-M12). The CLI process itself
// has <exe> mapped as its loaded image, and a rename OVER a mapped image
// (MoveFileExW REPLACE_EXISTING) fails with a sharing violation
// (ERROR_ACCESS_DENIED / ERROR_USER_MAPPED_FILE) even with the service
// stopped — so a plain prev→exe rename here would ALWAYS fail on
// Windows. The workaround: set the current image aside first — renaming
// a running/mapped .exe to a NEW name is permitted (the process keeps
// its image under the new name; it is overwriting the mapped file that
// fails) — then rename prev→exe into the freed slot. If the prev→exe
// rename fails, restore old→exe so a failed rollback never leaves the
// exe path missing. The .old file is garbage-collected by
// cleanupStaleBinary() on the next pulsemon boot.
//
// Win32 rename semantics are reasoned, not executed (no Windows runner
// on the gate box): see docs/DECISIONS.md → review-M12-windows-rollback-self.
func rollbackSelf(exe string) error {
	prev := exe + ".prev"
	if _, err := os.Stat(prev); err != nil {
		return fmt.Errorf("no previous binary at %s to roll back to", prev)
	}
	old := exe + ".old"
	// A stale .old from a previous rollback must not block the set-aside
	// rename (and its removal is best-effort: the rename below is the
	// real check).
	_ = os.Remove(old)
	if err := os.Rename(exe, old); err != nil {
		return fmt.Errorf("set aside current binary %s: %w", exe, err)
	}
	if err := os.Rename(prev, exe); err != nil {
		// Put the set-aside image back so the rollback failure leaves
		// the exe path intact.
		if rerr := os.Rename(old, exe); rerr != nil {
			return fmt.Errorf("restore previous binary over %s: %w (and could not restore %s: %v)", exe, err, old, rerr)
		}
		return fmt.Errorf("restore previous binary over %s: %w", exe, err)
	}
	return nil
}
