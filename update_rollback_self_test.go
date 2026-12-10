package main

// review-M12 regression pins: the MANUAL `pulsemon update rollback` must
// route through the platform seam rollbackSelf, never a plain prev→exe
// rename over the CLI's own mapped image.
//
// The defect shape (2026-12-10 review, review-M12): update.go's manual
// rollback branch called rollbackBinary(exe), which does
// os.Rename(exe+".prev", exe). On Win32/NTFS a MoveFileExW REPLACE_EXISTING
// over a mapped image fails with a sharing violation
// (ERROR_ACCESS_DENIED / ERROR_USER_MAPPED_FILE) — and the CLI process
// (`pulsemon.exe update rollback`) ITSELF has exe mapped as its loaded
// image, so the manual rollback on Windows ALWAYS failed, even with the
// service stopped.
//
// The fix: a platform seam rollbackSelf. On Windows it sets the mapped
// image aside as .old FIRST (renaming a running/mapped .exe to a NEW name
// is permitted; overwriting the mapped file is what fails), renames
// prev→exe into the freed slot, and puts .old back if that rename fails.
// The .old file is garbage-collected by cleanupStaleBinary() on the next
// boot. On non-Windows a plain rename is fine (the old inode stays mapped
// for running processes), so rollbackSelf == rollbackBinary there.
//
// Gate-box limit: this box is Linux-only, so the Windows variant is pinned
// at source level + GOOS=windows vet/build — real Win32 rename semantics
// are reasoned, not executed here (docs/DECISIONS.md →
// review-M12-windows-rollback-self). The behavioral test below is
// platform-independent: it runs on this box AND in the Windows CI job
// (M17#3) — the user-visible contract (exe gets the previous bytes, .prev
// is consumed, missing .prev is an error) holds on every platform.

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestReviewM12ManualRollbackRoutesThroughRollbackSelf is the core
// failing-first pin: the manual rollback branch in update.go must call
// rollbackSelf(exe), and update.go must NOT call rollbackBinary — a plain
// prev→exe rename is exactly the shape that always fails on Windows,
// where the CLI has exe mapped as its own image.
func TestReviewM12ManualRollbackRoutesThroughRollbackSelf(t *testing.T) {
	src, err := os.ReadFile("update.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	if !strings.Contains(s, "rollbackSelf(exe)") {
		t.Fatalf("update.go no longer calls rollbackSelf(exe) — the manual `update rollback` is off the platform seam")
	}
	if strings.Contains(s, "rollbackBinary(") {
		t.Errorf("update.go still calls rollbackBinary( — a plain prev→exe rename over the CLI's own mapped image always fails on Windows (review-M12)")
	}
}

// TestReviewM12RollbackSelfSetAsideShape pins the set-aside seam at
// source level. R1 follow-up (nit on 8090b4f, 2026-12-10) moved the body
// into the tagless rollbackSelfSetAside (update_rollback_putback.go) so
// the prev→exe-fails path executes BEHAVIORALLY on the Linux gate box
// (update_rollback_putback_test.go); this pin covers both halves: the
// Windows delegation (os.Rename) and the shared rename ordering. The
// Win32 rename semantics themselves remain reasoned, not executed here.
func TestReviewM12RollbackSelfSetAsideShape(t *testing.T) {
	// Windows side: the seam must delegate through rollbackSelfSetAside
	// with os.Rename (the mapped-image shape).
	src, err := os.ReadFile("update_rollback_windows.go")
	if err != nil {
		t.Fatalf("update_rollback_windows.go missing: %v", err)
	}
	s := string(src)
	iFn := strings.Index(s, "func rollbackSelf(exe string) error")
	if iFn < 0 {
		t.Fatalf("update_rollback_windows.go does not define rollbackSelf(exe string) error — the manual rollback has no Windows seam (review-M12)")
	}
	if !strings.Contains(s[iFn:], "rollbackSelfSetAside(exe, os.Rename)") {
		t.Errorf("rollbackSelf must delegate to rollbackSelfSetAside(exe, os.Rename) — the shared set-aside/put-back body")
	}

	// Shared body: set aside first, restore after, put-back inside the
	// failure branch — all through the renameFn seam.
	shared, err := os.ReadFile("update_rollback_putback.go")
	if err != nil {
		t.Fatalf("update_rollback_putback.go missing: %v", err)
	}
	b := string(shared)
	// Ordering: set aside first, restore after, put-back inside the failure.
	iAside := strings.Index(b, "renameFn(exe, old)")
	iRestore := strings.Index(b, "renameFn(prev, exe)")
	iPutBack := strings.Index(b, "renameFn(old, exe)")
	if iAside < 0 || iRestore < 0 {
		t.Fatalf("rollbackSelfSetAside missing the set-aside or restore rename (aside=%d restore=%d)", iAside, iRestore)
	}
	if iAside > iRestore {
		t.Errorf("set-aside rename exe→old must come BEFORE the restore rename prev→exe (aside@%d restore@%d) — restoring over the still-mapped image is the always-failing shape", iAside, iRestore)
	}
	if iPutBack < 0 {
		t.Errorf("rollbackSelfSetAside missing the old→exe put-back: a failed prev→exe rename must not leave the exe path missing")
	} else if iPutBack < iRestore {
		t.Errorf("old→exe put-back must sit inside the prev→exe failure branch (restore@%d putback@%d)", iRestore, iPutBack)
	}
	// Suffix contract: .prev is the rollback source, .old is the set-aside
	// slot (cleaned by cleanupStaleBinary on the next boot).
	for _, want := range []string{".prev", ".old"} {
		if !strings.Contains(b, want) {
			t.Errorf("rollbackSelfSetAside body never references %q", want)
		}
	}
}

// TestReviewM12RollbackSelfRestoresPrevBytes is the platform-independent
// behavioral contract of the seam (runs on the gate box and in the
// Windows CI job): after a successful rollbackSelf, exe holds the previous
// binary's bytes and .prev is consumed; with no .prev present it fails
// cleanly without touching exe.
func TestReviewM12RollbackSelfRestoresPrevBytes(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pulsemon")
	newBytes := []byte("NEW-BINARY")
	oldBytes := []byte("OLD-BINARY")
	fixWriteFile(t, exe, newBytes, 0o755)
	fixWriteFile(t, exe+".prev", oldBytes, 0o755)

	if err := rollbackSelf(exe); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(exe); !bytes.Equal(b, oldBytes) {
		t.Errorf("exe after rollbackSelf = %q, want the previous binary's bytes", b)
	}
	if _, err := os.Stat(exe + ".prev"); !os.IsNotExist(err) {
		t.Errorf(".prev should be consumed by rollbackSelf (stat err = %v)", err)
	}
	if err := rollbackSelf(exe); err == nil {
		t.Error("rollbackSelf with no .prev must fail, got nil")
	}
	// The failed second call must not have touched exe.
	if b, _ := os.ReadFile(exe); !bytes.Equal(b, oldBytes) {
		t.Errorf("exe changed after the missing-.prev failure: %q", b)
	}
}
