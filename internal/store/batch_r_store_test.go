// batch_r_store_test.go — batch-R regression pins for internal/store.
// One file per batch; each pin names its DECISIONS slug.
package store

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ---- m11.2: a DB newer than this build's head is a refused downgrade ----

// TestMigrationHeadRejectsNewerSchema: with user_version stamped past the
// head, applyMigrationOnce must fail loud instead of no-op-ing every step
// (cur >= v) and letting an old binary run a schema it does not know.
func TestMigrationHeadRejectsNewerSchema(t *testing.T) {
	db := openTestStore(t)
	stamp := schemaVersionHead + 1
	if _, err := db.Exec("PRAGMA user_version = " + strconv.Itoa(stamp)); err != nil {
		t.Fatal(err)
	}
	err := db.applyMigrationOnce(schemaVersionHead, schemaMigrations[schemaVersionHead-1])
	if err == nil {
		t.Fatal("applyMigrationOnce on a newer-than-head DB: got nil, want the downgrade refusal")
	}
	if !strings.Contains(err.Error(), "newer than this build") {
		t.Fatalf("error does not name the downgrade: %v", err)
	}
}

// ---- m11.3: hygiene passes serialize — the final pass skips, never blocks ----

// TestFinalHygieneSkipsOnHeldLock: Close's final pass TryLocks — a periodic
// tick already running must not meet it (two concurrent TRUNCATE checkpoints
// on one file), and Close must never stall behind the tick.
func TestFinalHygieneSkipsOnHeldLock(t *testing.T) {
	db, err := NewStore(filepath.Join(t.TempDir(), "hygiene.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.hygieneMu.Lock()
	done := make(chan struct{})
	go func() {
		db.finalSQLiteHygiene()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("finalSQLiteHygiene blocked behind a held hygieneMu — it must TryLock and skip")
	}
	db.hygieneMu.Unlock()
}

// TestHygienePassSkipsOnHeldLock: the periodic pass takes the same gate —
// the loop and the final pass never interleave.
func TestHygienePassSkipsOnHeldLock(t *testing.T) {
	db, err := NewStore(filepath.Join(t.TempDir(), "hygiene2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.hygieneMu.Lock()
	done := make(chan struct{})
	go func() {
		db.sqliteHygienePass(context.Background())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("sqliteHygienePass blocked behind a held hygieneMu — it must TryLock and skip")
	}
	db.hygieneMu.Unlock()
}
