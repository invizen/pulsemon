package store

// M14 pins (docs/DECISIONS.md → m14-init-schema-guard-first): the version
// guards run BEFORE the base DDL. A fresh (never-InitSchema'd) DB stamped
// with an out-of-range user_version must be refused WITHOUT creating any
// table — the old shape ran db.Exec(schema) first, so the refusal arrived
// only after the base tables (sensors, users, …) already existed, and an
// older binary against a newer DB re-created tables a future migration
// had dropped. The pre-existing refusal tests (TestInitSchemaRefuses-
// NewerVersion, TestInitSchemaRejectsNegativeVersion) run on an
// already-migrated DB, where the DDL is a no-op — they cannot see the
// ordering; the table-absence assertion here is the discriminator.

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// tableExists reports whether the named table is present in sqlite_master.
func tableExists(t *testing.T, db *Store, name string) bool {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name = ?`, name).Scan(&n); err != nil {
		t.Fatalf("sqlite_master probe for %q: %v", name, err)
	}
	return n > 0
}

func TestM14RefusalLeavesFreshDBUntouched(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version int
		wantMsg string
	}{
		{"newer-version", schemaVersionHead + 1, "newer than this binary"},
		{"negative-version", -1, "negative"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// NewStore opens the handles but does NOT run InitSchema —
			// the DB file is fresh and table-less.
			db, err := NewStore(filepath.Join(t.TempDir(), "m14.db"))
			if err != nil {
				t.Fatalf("NewStore: %v", err)
			}
			t.Cleanup(func() { db.Close() })
			if _, err := db.Exec(`PRAGMA user_version = ` + strconv.Itoa(tc.version)); err != nil {
				t.Fatalf("stamp user_version=%d: %v", tc.version, err)
			}
			err = db.InitSchema()
			if err == nil {
				t.Fatalf("InitSchema accepted user_version=%d", tc.version)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Fatalf("error = %v, want it to name %q", err, tc.wantMsg)
			}
			// The sharp M14 assertion: the refusal must arrive BEFORE
			// any DDL. The old shape ran db.Exec(schema) first, so the
			// base tables existed by the time the guard fired.
			if tableExists(t, db, "sensors") {
				t.Fatal("sensors table exists after refusal — the version guard must run before the base DDL (M14)")
			}
			if tableExists(t, db, "users") {
				t.Fatal("users table exists after refusal — the version guard must run before the base DDL (M14)")
			}
		})
	}
}

// Positive control: a fresh DB at version 0 (pre-versioning) still
// initializes normally after the guard move — the guards must not have
// become a blanket refusal.
func TestM14FreshDBStillInitializes(t *testing.T) {
	db, err := NewStore(filepath.Join(t.TempDir(), "m14-ok.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema on a fresh DB: %v", err)
	}
	if !tableExists(t, db, "sensors") {
		t.Fatal("fresh DB initialized but the sensors table is missing")
	}
	if v := getUserVersion(t, db); v != schemaVersionHead {
		t.Fatalf("user_version = %d, want head %d", v, schemaVersionHead)
	}
}
