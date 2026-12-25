package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestStoreBackupToSnapshotIsConsistent(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "pulsemon.db")
	s, err := NewStore(src)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := s.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	// Three sensors, exactly as db_test.go seeds them.
	for _, name := range []string{"a", "b", "c"} {
		id := NewID()
		if _, err := s.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
			VALUES (?, ?, ?, 60, 1000, 25, 2, 'paused', 'up', ?)`, id, name, "127.0.0.1", Now()); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
	}

	backup := filepath.Join(dir, "pulsemon.db.preupdate")
	if err := s.BackupTo(backup); err != nil {
		t.Fatalf("BackupTo: %v", err)
	}

	// A write AFTER the backup must not leak into the snapshot.
	id := NewID()
	if _, err := s.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
		VALUES (?, ?, ?, 60, 1000, 25, 2, 'paused', 'up', ?)`, id, "late", "127.0.0.1", Now()); err != nil {
		t.Fatalf("late insert: %v", err)
	}
	live, err := s.SensorCount()
	if err != nil {
		t.Fatalf("live SensorCount: %v", err)
	}
	if live != 4 {
		t.Fatalf("live SensorCount = %d, want 4", live)
	}

	// The snapshot is a standalone DB (opens without the source) with the
	// pre-backup count.
	s.Close()
	b, err := NewStore(backup)
	if err != nil {
		t.Fatalf("NewStore(backup): %v", err)
	}
	defer b.Close()
	got, err := b.SensorCount()
	if err != nil {
		t.Fatalf("backup SensorCount: %v", err)
	}
	if got != 3 {
		t.Fatalf("backup SensorCount = %d, want 3 (snapshot must not include post-backup writes)", got)
	}
}

// ---- consolidated from store_backup_replace_test.go ----
func TestStoreBackupToReplacesExistingSnapshot(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "pulsemon.db")
	s, err := NewStore(src)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer s.Close()
	if err := s.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	seed := func(name string) {
		t.Helper()
		id := NewID()
		if _, err := s.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
			VALUES (?, ?, ?, 60, 1000, 25, 2, 'paused', 'up', ?)`, id, name, "127.0.0.1", Now()); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
	}
	backup := filepath.Join(dir, "pulsemon.db.preupdate")

	// Update #1: fresh dst (the shape that already worked).
	for _, name := range []string{"a", "b", "c"} {
		seed(name)
	}
	if err := s.BackupTo(backup); err != nil {
		t.Fatalf("first BackupTo: %v", err)
	}

	// Update #2: the dst EXISTS. A create-only backup would fail here with
	// "output file already exists" and leave the 3-sensor snapshot.
	if _, err := s.Exec(`DELETE FROM sensors WHERE name = 'a'`); err != nil {
		t.Fatal(err)
	}
	if err := s.BackupTo(backup); err != nil {
		t.Fatalf("second BackupTo over an existing snapshot: %v (the replace-on-exist defect)", err)
	}

	// The snapshot must be the FRESH 2-sensor DB, not the stale 3.
	b, err := NewStore(backup)
	if err != nil {
		t.Fatalf("NewStore(backup): %v", err)
	}
	defer b.Close()
	got, err := b.SensorCount()
	if err != nil {
		t.Fatalf("backup SensorCount: %v", err)
	}
	if got != 2 {
		t.Fatalf("backup SensorCount = %d, want 2 (the replaced snapshot must carry the new state, not the stale one)", got)
	}

	// No tmp orphan may survive a successful backup. The tmp name is
	// unique per backup (dst + ".tmp." + id), so scan for ANY
	// remnant, not just a fixed name (a check for one exact name would
	// pass vacuously and miss a leaked unique tmp).
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), filepath.Base(backup)+".tmp.") {
			t.Errorf("a tmp orphan survived the backup: %s", e.Name())
		}
	}
}

// A FIXED tmp name (dst + ".tmp") would let two concurrent backups
// race the same file — the second VACUUM INTO fails with "output file
// already exists" (a missed pre-update snapshot), and a rename failure
// leaves a full DB copy orphaned. The tmp is unique per backup:
// concurrent backups must ALL succeed and leave no orphans.
func TestStoreBackupToConcurrentBackups(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "pulsemon.db")
	s, err := NewStore(src)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer s.Close()
	if err := s.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	for _, name := range []string{"a", "b", "c"} {
		id := NewID()
		if _, err := s.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
			VALUES (?, ?, ?, 60, 1000, 25, 2, 'paused', 'up', ?)`, id, name, "127.0.0.1", Now()); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
	}
	backup := filepath.Join(dir, "pulsemon.db.preupdate")

	const N = 8
	var wg sync.WaitGroup
	errs := make(chan error, N)
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- s.BackupTo(backup)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent BackupTo failed: %v (the fixed-.tmp collision)", err)
		}
	}

	// The snapshot is a valid DB carrying the current state.
	b, err := NewStore(backup)
	if err != nil {
		t.Fatalf("NewStore(backup): %v", err)
	}
	got, err := b.SensorCount()
	b.Close()
	if err != nil {
		t.Fatalf("backup SensorCount: %v", err)
	}
	if got != 3 {
		t.Fatalf("backup SensorCount = %d, want 3", got)
	}

	// No tmp orphans after the race settles.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), filepath.Base(backup)+".tmp.") {
			t.Errorf("a tmp orphan survived the concurrent backups: %s", e.Name())
		}
	}
}

// On Windows a concurrent BackupTo's rename onto the same dst fails
// transiently with "Access is denied" (MoveFileEx replace-existing
// while the destination is momentarily locked). The lock clears in
// milliseconds, so BackupTo must RETRY the rename — a single attempt
// turns a self-clearing lock into a missed pre-update snapshot. The
// seam forces the transient failures deterministically, so the pin
// does not depend on a real Windows lock to reproduce.
func TestStoreBackupToRetriesTransientRenameFailure(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "pulsemon.db")
	s, err := NewStore(src)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer s.Close()
	if err := s.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	for _, name := range []string{"a", "b", "c"} {
		id := NewID()
		if _, err := s.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
			VALUES (?, ?, ?, 60, 1000, 25, 2, 'paused', 'up', ?)`, id, name, "127.0.0.1", Now()); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
	}
	backup := filepath.Join(dir, "pulsemon.db.preupdate")

	orig := renameBackupFile
	defer func() { renameBackupFile = orig }()

	// Transient arm: two access-denied failures, then the real rename.
	calls := 0
	renameBackupFile = func(old, new string) error {
		calls++
		if calls <= 2 {
			return errors.New("Access is denied.")
		}
		return orig(old, new)
	}
	if err := s.BackupTo(backup); err != nil {
		t.Fatalf("BackupTo with transient rename failures: %v (the retry must ride out the lock)", err)
	}
	if calls != 3 {
		t.Fatalf("rename called %d times, want 3 (2 transient failures + 1 success)", calls)
	}
	b, err := NewStore(backup)
	if err != nil {
		t.Fatalf("NewStore(backup): %v", err)
	}
	got, err := b.SensorCount()
	b.Close()
	if err != nil {
		t.Fatalf("backup SensorCount: %v", err)
	}
	if got != 3 {
		t.Fatalf("backup SensorCount = %d, want 3", got)
	}

	// Exhaustion arm: a permanent failure must stop after the bound,
	// return the error, and leave no stage dir behind.
	calls = 0
	renameBackupFile = func(old, new string) error {
		calls++
		return errors.New("Access is denied.")
	}
	if err := s.BackupTo(backup); err == nil {
		t.Fatal("BackupTo with a permanent rename failure: expected an error")
	}
	if calls != backupRenameAttempts {
		t.Fatalf("rename called %d times on permanent failure, want %d (the retry bound)", calls, backupRenameAttempts)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".pulsemon-backup-") {
			t.Errorf("a stage dir survived the exhausted backup: %s", e.Name())
		}
	}
}

// A FAILED rename must remove the tmp — leaving it would orphan a full DB
// copy (bcrypt hashes + plaintext webhook/SMTP secrets) on disk.
// The dst-as-directory case makes the rename fail deterministically
// (a file cannot replace a directory).
func TestStoreBackupToRenameFailureLeavesNoOrphan(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "pulsemon.db")
	s, err := NewStore(src)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer s.Close()
	if err := s.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	id := NewID()
	if _, err := s.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
		VALUES (?, ?, ?, 60, 1000, 25, 2, 'paused', 'up', ?)`, id, "a", "127.0.0.1", Now()); err != nil {
		t.Fatalf("seed: %v", err)
	}
	backup := filepath.Join(dir, "pulsemon.db.preupdate")
	if err := os.Mkdir(backup, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := s.BackupTo(backup); err == nil {
		t.Fatal("BackupTo over a directory dst: expected the rename to fail")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), filepath.Base(backup)+".tmp.") {
			t.Errorf("a full-DB tmp copy was orphaned by the failed rename: %s", e.Name())
		}
	}
}

// NewStoreReadOnly must open a VACUUM INTO snapshot in a mode that (a)
// reads, (b) REFUSES writes, and (c) creates no -wal/-shm sidecars (a
// read-write WAL open creates them beside the snapshot and can strand
// uncheckpointed frames if the process dies mid-open). The `file:` URI
// DSN form is load-bearing: the bare `path?mode=ro` DSN is opened
// READWRITE|CREATE by modernc.org/sqlite (probe-verified 2026-11-25), so
// this test is the guard against regressing to the bare form.
func TestStoreReadOnlyRefusesWritesAndSidecars(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "pulsemon.db")
	s, err := NewStore(src)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := s.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	for _, name := range []string{"a", "b", "c"} {
		id := NewID()
		if _, err := s.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
			VALUES (?, ?, ?, 60, 1000, 25, 2, 'paused', 'up', ?)`, id, name, "127.0.0.1", Now()); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
	}
	backup := filepath.Join(dir, "pulsemon.db.preupdate")
	if err := s.BackupTo(backup); err != nil {
		t.Fatalf("BackupTo: %v", err)
	}
	s.Close()

	ro, err := NewStoreReadOnly(backup)
	if err != nil {
		t.Fatalf("NewStoreReadOnly: %v", err)
	}
	defer ro.Close()
	got, err := ro.SensorCount()
	if err != nil {
		t.Fatalf("read-only SensorCount: %v", err)
	}
	if got != 3 {
		t.Fatalf("read-only SensorCount = %d, want 3", got)
	}
	if _, err := ro.Exec("CREATE TABLE ro_probe (id INTEGER)"); err == nil {
		t.Fatal("read-only store accepted a write — the safety copy is not protected")
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(backup + suffix); err == nil {
			t.Errorf("sidecar %s created by the read-only open (a WAL sidecar can strand uncheckpointed frames)", suffix)
		}
	}
}

// mode=ro must NOT create a missing file (a read-write open would).
func TestStoreReadOnlyMissingFileIsAnError(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "no-such-snapshot.db")
	if _, err := NewStoreReadOnly(missing); err == nil {
		t.Fatal("NewStoreReadOnly of a missing file succeeded — mode=ro must not create files")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("NewStoreReadOnly created the missing file (stat err=%v)", err)
	}
}
