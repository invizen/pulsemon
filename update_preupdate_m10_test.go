// M10 regression pins: the .preupdate safety copy is consumed ONLY by the
// in-process watchdog. A failed watchdog-branch backup must remove any stale
// copy so the verifier never restores a months-old baseline over a
// legitimately smaller live DB, and the path helper is stable.
package main

import (
	"os"
	"path/filepath"
	"testing"

	"pulsemon/internal/store"
)

// preUpdateBackupPath is <dir of PULSEMON_DB>/pulsemon.db.preupdate.
func TestPreUpdateBackupPath(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PULSEMON_DB", filepath.Join(dir, "pulsemon.db"))
	want := filepath.Join(dir, "pulsemon.db.preupdate")
	if got := preUpdateBackupPath(); got != want {
		t.Fatalf("preUpdateBackupPath = %q, want %q", got, want)
	}
}

// removeStalePreUpdateBackup drops a planted .preupdate and is idempotent on
// a missing file (no error, no panic).
func TestRemoveStalePreUpdateBackup(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PULSEMON_DB", filepath.Join(dir, "pulsemon.db"))
	stale := filepath.Join(dir, "pulsemon.db.preupdate")
	if err := os.WriteFile(stale, []byte("stale-baseline"), 0o600); err != nil {
		t.Fatalf("plant stale: %v", err)
	}
	removeStalePreUpdateBackup()
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale .preupdate still present after removal (err=%v)", err)
	}
	// Idempotent: a second removal (file already gone) is a no-op.
	removeStalePreUpdateBackup()
}

// The watchdog-branch backup, when it FAILS, must remove a stale .preupdate
// so the watchdog skips verification. The failure is forced deterministically
// by making the .preupdate destination a DIRECTORY (VACUUM INTO cannot write
// a file over a directory), so BackupTo errors and the stale copy is dropped.
func TestBackupPreUpdateForWatchdogRemovesStaleOnFailure(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pulsemon.db")
	t.Setenv("PULSEMON_DB", dbPath)
	seedSensors(t, dbPath, 2)

	stale := filepath.Join(dir, "pulsemon.db.preupdate")
	if err := os.Mkdir(stale, 0o755); err != nil {
		t.Fatalf("make stale a dir: %v", err)
	}

	backupPreUpdateForWatchdog(nil)

	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale .preupdate (dir) still present after a failed backup (err=%v)", err)
	}
}

// Control: a SUCCESSFUL watchdog-branch backup leaves a fresh .preupdate in
// place (the watchdog will consume it) — the removal only fires on failure.
func TestBackupPreUpdateForWatchdogKeepsFreshOnSuccess(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pulsemon.db")
	t.Setenv("PULSEMON_DB", dbPath)
	seedSensors(t, dbPath, 2)

	backupPreUpdateForWatchdog(nil)

	b, err := store.NewStore(filepath.Join(dir, "pulsemon.db.preupdate"))
	if err != nil {
		t.Fatalf("fresh backup not openable: %v", err)
	}
	defer b.Close()
	if n, err := b.SensorCount(); err != nil || n != 2 {
		t.Fatalf("fresh backup SensorCount = %d, %v; want 2", n, err)
	}
}
