package store

// m6 pins (docs/DECISIONS.md → m6-migration-tx-recheck): a negative
// PRAGMA user_version must be REFUSED (the old shape indexed
// schemaMigrations[-1] and panicked the boot — probe-verified), and a step
// that a concurrent migrator stamped mid-flight must be SKIPPED by the
// in-tx re-check + BUSY_SNAPSHOT retry instead of re-running its body.

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
)

func TestInitSchemaRejectsNegativeVersion(t *testing.T) {
	db := openTestStore(t) // healthy, stamped at head
	if _, err := db.Exec(`PRAGMA user_version = -1`); err != nil {
		t.Fatalf("stamp -1: %v", err)
	}
	err := db.InitSchema()
	if err == nil {
		t.Fatal("InitSchema must refuse a negative user_version, not replay the migration list from -1 (old shape: index out of range [-1] panic)")
	}
	if !strings.Contains(err.Error(), "negative") {
		t.Fatalf("error = %v, want it to name the negative version", err)
	}
	// Positive control: a healthy DB at the head re-runs as a pure skip.
	if _, err := db.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, schemaVersionHead)); err != nil {
		t.Fatalf("re-stamp head: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema at head: %v", err)
	}
	if v := getUserVersion(t, db); v != schemaVersionHead {
		t.Fatalf("user_version = %d, want head %d", v, schemaVersionHead)
	}
}

// TestApplyMigrationConcurrentStampSkipsStep pins the convergence: the seam
// stamps step v on a competing conn INSIDE applyMigration's transaction —
// after the re-check read (which establishes the snapshot), before the body.
// The body's write then fails BUSY_SNAPSHOT (517), rolls back, and the retry
// re-enters a fresh tx whose re-check skips the step. The old shape (no
// re-check, no retry) never sees a conflict because the seam is not called —
// but its body write PERSISTS, which is the discriminating assertion.
func TestApplyMigrationConcurrentStampSkipsStep(t *testing.T) {
	db := openTestStore(t)
	if _, err := db.Exec(`PRAGMA user_version = 5`); err != nil {
		t.Fatalf("walk back to 5: %v", err)
	}
	ran := false
	m := schemaMigration{
		name: "test/concurrent-stamp",
		run: func(db *Store, tx *sql.Tx) error {
			ran = true
			_, err := tx.Exec(`INSERT INTO settings (setting_key, value) VALUES ('m6_concurrent_probe', 'x')`)
			return err
		},
	}
	ctx := context.Background()
	migrationConcurrentSeam = func(v int) {
		c, err := db.DB.Conn(ctx)
		if err != nil {
			t.Errorf("seam conn: %v", err)
			return
		}
		defer c.Close()
		for _, stmt := range []string{"BEGIN IMMEDIATE", fmt.Sprintf("PRAGMA user_version = %d", v), "COMMIT"} {
			if _, err := c.ExecContext(ctx, stmt); err != nil {
				t.Errorf("seam %q: %v", stmt, err)
				return
			}
		}
	}
	t.Cleanup(func() { migrationConcurrentSeam = nil })

	if err := db.applyMigration(6, m); err != nil {
		t.Fatalf("applyMigration with a competing mid-flight stamp: %v (the 517 retry must converge on the skipped step)", err)
	}
	if !ran {
		t.Fatal("migration body never ran — the seam window must exercise attempt 1")
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM settings WHERE setting_key='m6_concurrent_probe'`).Scan(&n); err != nil {
		t.Fatalf("count body write: %v", err)
	}
	if n != 0 {
		t.Fatalf("body write persisted (n=%d): a concurrently-stamped step must be SKIPPED by the in-tx re-check, not re-run and committed", n)
	}
	if v := getUserVersion(t, db); v != 6 {
		t.Fatalf("user_version = %d, want 6 (the competing stamp)", v)
	}
}
