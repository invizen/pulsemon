// update_watchdog.go — DB-close ordering + WAL survival.
// Two failure modes the old code had:
//   1. runWatchdog deferred db.Close() until return, leaving the live handle
//      OPEN during verifySensorsIntactWatchdog's restoreDatabaseFile — on
//      Windows the -wal/-shm deletion and the rename fail (sharing violation),
//      on Linux the deferred close checkpoints against the unlinked inode.
//   2. restoreDatabaseFile deleted the live -wal/-shm BEFORE opening/copying/
//      syncing the backup — a copy/disk-full error destroyed live WAL data.
//
// Run with: go test -run 'TestM4|TestRestoreDatabaseFileStages' .

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pulsemon/internal/store"
)

// restoreDatabaseFile must STAGE (open backup → copy → Chmod → Sync → Close
// the temp file) BEFORE removing the live -wal/-shm or renaming. A failed
// copy must leave the live file AND its WAL sidecars untouched.
func TestRestoreDatabaseFileStagesBeforeWalDeletion(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "pulsemon.db")
	backup := filepath.Join(dir, "backup.db")
	// A live file + stale WAL sidecars standing in for the in-flight session.
	if err := os.WriteFile(live, []byte("LIVE"), 0o600); err != nil {
		t.Fatal(err)
	}
	walPath := live + "-wal"
	shmPath := live + "-shm"
	if err := os.WriteFile(walPath, []byte("STALE-WAL"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shmPath, []byte("STALE-SHM"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The backup is a DIRECTORY, not a readable file — the staging copy fails.
	if err := os.Mkdir(backup, 0o755); err != nil {
		t.Fatal(err)
	}

	err := restoreDatabaseFile(backup, live)
	if err == nil {
		t.Fatal("restoreDatabaseFile on a directory backup must fail")
	}

	// The live file must still be the old bytes.
	if got, _ := os.ReadFile(live); string(got) != "LIVE" {
		t.Errorf("live file = %q, want %q (untouched)", got, "LIVE")
	}
	// The stale WAL sidecars must survive — they hold un-checkpointed data.
	if got, _ := os.ReadFile(walPath); string(got) != "STALE-WAL" {
		t.Errorf("-wal = %q, want %q (must survive a failed restore)", got, "STALE-WAL")
	}
	if got, _ := os.ReadFile(shmPath); string(got) != "STALE-SHM" {
		t.Errorf("-shm = %q, want %q (must survive a failed restore)", got, "STALE-SHM")
	}
	// No staged temp file may be left behind by the failed copy.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".pulsemon-restore-") {
			t.Errorf("a failed restore must not leave a staged temp file behind: %s", e.Name())
		}
	}
}

// Positive control: a successful restore removes the live -wal/-shm and the
// live file becomes the backup bytes.
func TestRestoreDatabaseFileSuccessRemovesWal(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "pulsemon.db")
	backup := filepath.Join(dir, "backup.db")
	if err := os.WriteFile(live, []byte("LIVE"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(live+"-wal", []byte("W"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backup, []byte("SNAPSHOT"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := restoreDatabaseFile(backup, live); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got, _ := os.ReadFile(live); string(got) != "SNAPSHOT" {
		t.Errorf("live file = %q, want %q", got, "SNAPSHOT")
	}
	if _, err := os.Stat(live + "-wal"); !os.IsNotExist(err) {
		t.Error("-wal must be removed after a successful restore")
	}
}

// The healthy path (data loss) must close the live handle BEFORE the restore:
// a query on the handed-in db must fail after the call returns. This is the
// behavioral observable of "close after restartSensorWait, before restore".
func TestVerifySensorsClosesLiveDBBeforeRestore(t *testing.T) {
	dir, prevBin, dstBin := setupVerifyFixture(t, 1, 3)
	h := &verifyHarness{liveCount: 1, liveOK: true, serviceState: "stopped"}
	withVerifyHarness(t, h)

	st, err := store.NewStore(filepath.Join(dir, "pulsemon.db"))
	if err != nil {
		t.Fatal(err)
	}

	verifySensorsIntactWatchdog(st, prevBin, dstBin, "")

	if _, err := st.DB.Query("SELECT count(*) FROM sensors"); err == nil {
		t.Error("live DB handle must be closed by the verifier (query succeeded after verify) — restore must not run under a live handle")
	}
	if h.stopped {
		t.Error("stopped service: no stop call expected")
	}
	if n := liveSensorCount(t, dir); n != 3 {
		t.Errorf("live DB = %d sensors, want 3 (restored from backup)", n)
	}
}

// Source-shape pin: db.Close() in verifySensorsIntactWatchdog must precede
// the restoreDatabaseFile call (the behavioral test above cannot see the
// intra-function ordering).
func TestVerifySensorsClosesDBBeforeRestoreInSource(t *testing.T) {
	// readSource normalizes CRLF -> LF (7799210): the exact-string guard
	// match below ("if db != nil {\n		db.Close()\n	}") never hit on a
	// Windows autocrlf checkout (\r\n between every pair of lines), which
	// reddened the pin with "must contain an early db.Close() guard".
	// Pins test the FILE's shape, not the checkout's line-ending policy.
	body := readSource(t, "update_watchdog.go")
	start := strings.Index(body, "func verifySensorsIntactWatchdog(")
	if start < 0 {
		t.Fatal("verifySensorsIntactWatchdog not found in update_watchdog.go")
	}
	end := strings.Index(body[start:], "\n}")
	if end < 0 {
		t.Fatal("verifySensorsIntactWatchdog body not found")
	}
	fn := body[start : start+end]
	// The early close is INSIDE an explicit guard (not the deferred close at
	// the top of the function) and must precede the restore call.
	guardIdx := strings.Index(fn, "if db != nil {\n\t\tdb.Close()\n\t}")
	restoreIdx := strings.Index(fn, "restoreDatabaseFile(")
	if guardIdx < 0 || restoreIdx < 0 {
		t.Fatal("verifySensorsIntactWatchdog must contain an early db.Close() guard and a restoreDatabaseFile call")
	}
	if guardIdx > restoreIdx {
		t.Error("Early db.Close() must appear BEFORE restoreDatabaseFile — the live handle must not survive into the restore")
	}
}
