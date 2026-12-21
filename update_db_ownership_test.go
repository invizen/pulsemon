package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupDatabasePreUpdateMissingFileDoesNotCreateDB(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pulsemon.db")
	backup := filepath.Join(dir, "pulsemon.db.preupdate")
	t.Setenv("PULSEMON_DB", dbPath)
	if err := os.WriteFile(backup, []byte("stale baseline"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := backupDatabasePreUpdate(nil); err != nil {
		t.Fatalf("missing DB should be a clean best-effort skip: %v", err)
	}
	for _, path := range []string{dbPath, dbPath + "-wal", dbPath + "-shm", backup} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("missing-DB backup left %s behind (err=%v)", path, err)
		}
	}
}

func TestBackupDatabasePreUpdateUsesReadOnlyAndPreservesOwner(t *testing.T) {
	b, err := os.ReadFile("update_install.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	start := strings.Index(src, "func backupDatabasePreUpdate(")
	if start < 0 {
		t.Fatal("backupDatabasePreUpdate not found")
	}
	body := src[start:]
	if !strings.Contains(body, "store.NewStoreReadOnlyNoSidecars(dbPath)") {
		t.Fatal("CLI pre-update backup must use the no-sidecar read-only constructor")
	}
	if strings.Contains(body, "store.NewStore(dbPath)") {
		t.Fatal("CLI pre-update backup must not open the source DB read-write/create")
	}
	if !strings.Contains(body, "os.Chown(backup") {
		t.Fatal("pre-update backup must preserve the live DB owner")
	}
}

func TestRestoreDatabaseFilePreservesOwnerBeforeRename(t *testing.T) {
	b, err := os.ReadFile("update_watchdog.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	start := strings.Index(src, "func restoreDatabaseFile(")
	if start < 0 {
		t.Fatal("restoreDatabaseFile not found")
	}
	body := src[start:]
	owner := strings.Index(body, "binaryOwner(live)")
	chown := strings.Index(body, "tmp.Chown(")
	rename := strings.LastIndex(body, "os.Rename(tmpName, live)")
	if owner < 0 || chown < 0 || rename < 0 {
		t.Fatal("restore must capture owner, chown the staged file, and rename it")
	}
	if !(owner < chown && chown < rename) {
		t.Fatal("restore owner capture/chown must happen before the atomic rename")
	}
}
