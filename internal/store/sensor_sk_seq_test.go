package store

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// seedSensor is the standard 10-column INSERT that omits sk, so the
// sensors_sk_autogen trigger assigns it — the shape of every real
// creation path (API create, clone, CLI, tests).
const seedSensor = `INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
	VALUES (?, ?, '127.0.0.1', 30, 1000, 25, 2, 'active', 'up', ?)`

// TestSensorSKSeqNoReuseAfterDelete pins the monotonic-sk contract:
// deleting the max-rowid sensor hands its ROWID to the next INSERT
// (SQLite reuses the max free rowid), but its sk must never come back —
// an in-flight probe row of the deleted sensor (holding the old sk) must
// fail the probes(sk) FK, not land in the new sensor's history.
func TestSensorSKSeqNoReuseAfterDelete(t *testing.T) {
	db := openTestStore(t)
	if _, err := db.Exec(seedSensor, "a", "a", Now()); err != nil {
		t.Fatalf("seed a: %v", err)
	}
	var skA int64
	if err := db.QueryRow(`SELECT sk FROM sensors WHERE id = 'a'`).Scan(&skA); err != nil {
		t.Fatalf("read sk a: %v", err)
	}
	if _, err := db.Exec(`DELETE FROM sensors WHERE id = 'a'`); err != nil {
		t.Fatalf("delete a: %v", err)
	}
	if _, err := db.Exec(seedSensor, "b", "b", Now()); err != nil {
		t.Fatalf("seed b: %v", err)
	}
	var ridB, skB int64
	if err := db.QueryRow(`SELECT rowid, sk FROM sensors WHERE id = 'b'`).Scan(&ridB, &skB); err != nil {
		t.Fatalf("read b: %v", err)
	}
	// Test premise: SQLite handed the freed rowid back (so the old
	// rowid-based trigger WOULD have reused the sk too).
	if ridB != 1 {
		t.Fatalf("rowid %d not reused after delete — premise broken, this test no longer discriminates", ridB)
	}
	if skB == skA {
		t.Fatalf("sk %d reused after delete: a stale in-flight probe row would land in b's history", skA)
	}
	if skB != skA+1 {
		t.Fatalf("sequence not monotonic: b sk=%d, want a+1=%d", skB, skA+1)
	}
	// The stale-probe row (an in-flight PingNow's insert, captured sk
	// before the delete) must be rejected: no sensor carries skA.
	if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, manual) VALUES (?, ?, 1)`, skA, 1767225600000); err == nil {
		t.Fatal("stale probe row accepted after delete — the FK parent (skA) was reused")
	}
}

// TestSensorSKSeqVacuumRestore pins the restore contract: a VACUUM INTO
// snapshot (BackupTo) swapped back over the live DB must not wedge sensor
// creation — the next INSERT gets a unique sk no matter what rowids the
// snapshot carries.
func TestSensorSKSeqVacuumRestore(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "pulsemon.db")
	st, err := NewStore(live)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := st.InitSchema(); err != nil {
		st.Close()
		t.Fatalf("InitSchema: %v", err)
	}
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("s%d", i)
		if _, err := st.Exec(seedSensor, id, id, Now()); err != nil {
			st.Close()
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	if _, err := st.Exec(`DELETE FROM sensors WHERE id IN ('s1','s2')`); err != nil {
		st.Close()
		t.Fatalf("delete s1,s2: %v", err)
	}
	backup := filepath.Join(dir, "snapshot.db")
	if err := st.BackupTo(backup); err != nil {
		st.Close()
		t.Fatalf("BackupTo: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	// Restore: the snapshot replaces the live file (watchdog-rollback
	// shape — service stopped, file swapped, service started).
	src, err := os.ReadFile(backup)
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	if err := os.WriteFile(live, src, 0o600); err != nil {
		t.Fatalf("restore: %v", err)
	}
	st2, err := NewStore(live)
	if err != nil {
		t.Fatalf("NewStore (restore): %v", err)
	}
	t.Cleanup(func() { st2.Close() })
	if err := st2.InitSchema(); err != nil {
		t.Fatalf("InitSchema (restore): %v", err)
	}
	if _, err := st2.Exec(seedSensor, "s6", "s6", Now()); err != nil {
		t.Fatalf("sensor create after restore (the wedge): %v", err)
	}
	var sk6 int64
	if err := st2.QueryRow(`SELECT sk FROM sensors WHERE id = 's6'`).Scan(&sk6); err != nil {
		t.Fatalf("read s6 sk: %v", err)
	}
	var dup int
	if err := st2.QueryRow(`SELECT COUNT(*) FROM sensors WHERE sk = ?`, sk6).Scan(&dup); err != nil {
		t.Fatalf("dup probe: %v", err)
	}
	if dup != 1 {
		t.Fatalf("s6 sk=%d collides with %d row(s) — idx_sensors_sk must stay unique", sk6, dup)
	}
}
