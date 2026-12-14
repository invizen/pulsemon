package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pulsemon/internal/store"
)

// Review n4: BackupTo's staging cleanup used os.Remove(stage) — a failed
// VACUUM INTO can leave a journal sidecar inside the stage dir, and
// os.Remove on a non-empty dir fails silently, leaking .pulsemon-backup-*
// dirs. The fix defers os.RemoveAll. (The finding's BackupToCtx suggestion
// is a design addition — deferred, see the DECISIONS entry.)
// History: docs/DECISIONS.md -> n-batch-20261214-n4-backup-stage

func TestN4BackupStageCleanup(t *testing.T) {
	// Source shape: the stage dir is removed with RemoveAll via defer,
	// and no bare stage removal remains on the error paths.
	st := readSource(t, "internal/store/store.go")
	if !strings.Contains(st, "defer func() { _ = os.RemoveAll(stage) }()") {
		t.Error("BackupTo no longer defers os.RemoveAll(stage) — a sidecar in the stage dir leaks it (n4)")
	}
	if strings.Contains(st, "os.Remove(stage)") {
		t.Error("BackupTo still carries a bare stage removal (n4)")
	}

	// Behavior: a successful backup leaves no staging dir behind.
	dir := t.TempDir()
	db, err := store.NewStore(filepath.Join(dir, "n4.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.BackupTo(filepath.Join(dir, "snap.db")); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".pulsemon-backup-") {
			t.Errorf("BackupTo leaked staging dir %s (n4)", e.Name())
		}
	}
}