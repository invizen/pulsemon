package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ---- consolidated from legacy_token_test.go ----
func legacyTokenFixture(t *testing.T) *Store {
	t.Helper()
	db, err := NewStore(filepath.Join(t.TempDir(), "legacy-token.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	return db
}

// TestLegacyTokenKeptOnMigrationFailure: with the users table gone
// (simulating any UserCount/INSERT failure), the helper must NOT clear the
// token — clearing it here would destroy it with zero users migrated.
func TestLegacyTokenKeptOnMigrationFailure(t *testing.T) {
	db := legacyTokenFixture(t)
	const tok = "$2a$10$dummybchashvalue"
	if err := db.SetSetting("auth_token", tok); err != nil {
		t.Fatalf("set token: %v", err)
	}
	if _, err := db.Exec("DROP TABLE users"); err != nil {
		t.Fatalf("drop users: %v", err)
	}
	if err := MigrateLegacyAuthToken(db); err != nil {
		t.Fatalf("migration failure must defer, not fail boot: %v", err)
	}
	if got := db.GetSetting("auth_token"); got != tok {
		t.Fatalf("legacy token destroyed on a failed migration (got %q, want it kept for retry) — operator credential lost + setup-mode downgrade", got)
	}
}

// TestLegacyTokenMigratesOnRetry: once the failure clears (InitSchema
// recreates users), the kept token migrates to 'admin' and is THEN cleared,
// with auth_bootstrapped set. The retry is a plain re-run of the startup
// step (MigrateLegacyAuthToken) — no version-stamp reset: the token
// migration is no longer a versioned step, so nothing can stamp it complete
// on deferral.
func TestLegacyTokenMigratesOnRetry(t *testing.T) {
	db := legacyTokenFixture(t)
	const tok = "$2a$10$dummybchashvalue"
	if err := db.SetSetting("auth_token", tok); err != nil {
		t.Fatalf("set token: %v", err)
	}
	if _, err := db.Exec("DROP TABLE users"); err != nil {
		t.Fatalf("drop users: %v", err)
	}
	if err := MigrateLegacyAuthToken(db); err != nil {
		t.Fatalf("first pass: %v", err)
	}
	if db.GetSetting("auth_token") == "" {
		t.Fatalf("token cleared despite failed migration")
	}
	// Recovery: users table back (InitSchema's base schema recreates it);
	// the next boot's startup step migrates the kept token.
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if err := MigrateLegacyAuthToken(db); err != nil {
		t.Fatalf("retry pass (startup step): %v", err)
	}
	if got := db.GetSetting("auth_token"); got != "" {
		t.Errorf("token not cleared after a SUCCESSFUL migration (got %q)", got)
	}
	var hash string
	if err := db.QueryRow("SELECT password_hash FROM users WHERE username = 'admin'").Scan(&hash); err != nil {
		t.Fatalf("admin user not migrated: %v", err)
	}
	if hash != tok {
		t.Errorf("migrated hash = %q, want the original token (login must verify unchanged)", hash)
	}
	if db.GetSetting("auth_bootstrapped") != "1" {
		t.Errorf("auth_bootstrapped not set — a later auth-off state would read as a fresh install")
	}
}

// TestDeferredLegacyTokenMigrationRetriesNextBoot pins the versioned-regime
// defect end to end: a pre-versioning legacy install (token set, 0 users,
// probe history) whose first boot DEFERS the token migration on a transient
// DB failure must complete it on the next boot. A shape that stamps
// user_version 11+12 inside the deferred pass skips the migration on
// every later boot forever — 0 users + a dead token = a token-protected
// install booted fully open. The token migration is an unversioned
// startup step, so a deferral can never be stamped permanent.
func TestDeferredLegacyTokenMigrationRetriesNextBoot(t *testing.T) {
	db := legacyTokenFixture(t)
	const tok = "$2a$10$dummybchashvalue"
	// Pre-versioning legacy shape: token + probe history, no users.
	if err := db.SetSetting("auth_token", tok); err != nil {
		t.Fatalf("set token: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('s1', 'legacy', '10.0.0.1', 'icmp', 60, 1000, 25, 2, 3, 'active', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed sensor: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = 's1'), 1791867600000, 1.5)`); err != nil {
		t.Fatalf("seed probe: %v", err)
	}
	if _, err := db.Exec("DROP TABLE users"); err != nil {
		t.Fatalf("drop users: %v", err)
	}
	if _, err := db.Exec(`PRAGMA user_version = 0`); err != nil {
		t.Fatalf("reset user_version: %v", err)
	}

	// Boot 1: the migration defers on a transient UserCount failure.
	orig := legacyTokenUserCount
	legacyTokenUserCount = func(*sql.Conn) (int, error) { return 0, errors.New("transient db failure") }
	if err := db.InitSchema(); err != nil {
		t.Fatalf("boot 1 InitSchema: %v", err)
	}
	legacyTokenUserCount = orig
	if got := db.GetSetting("auth_token"); got != tok {
		t.Fatalf("token destroyed on a deferred migration (got %q, want it kept for retry)", got)
	}

	// Boot 2: the failure cleared; the startup step must complete the
	// migration (a versioned-only shape would skip it forever here).
	if err := MigrateLegacyAuthToken(db); err != nil {
		t.Fatalf("boot 2 startup step: %v", err)
	}
	if got := db.GetSetting("auth_token"); got != "" {
		t.Fatalf("token not cleared after the retry (got %q)", got)
	}
	var admin int
	if err := db.QueryRow("SELECT COUNT(*) FROM users WHERE username = 'admin' AND is_admin = 1").Scan(&admin); err != nil {
		t.Fatalf("count: %v", err)
	}
	if admin != 1 {
		t.Fatalf("migrated admin (is_admin=1) missing after the retry: count=%d", admin)
	}
}

// TestLegacyTokenMigrationSingleTxInterleaving pins M19.2: the token read,
// the user-count check, and the admin INSERT run in ONE transaction, so a
// concurrent pass that clears the token between the count check and the
// INSERT cannot make the INSERT commit an 'admin' with an EMPTY
// password_hash (an unusable admin + a destroyed token = a locked-out
// dashboard). The seam stub replays the old interleaving INSIDE the tx: it
// clears the token on the pinned conn while the migration is mid-flight.
// The old shape read the token OUTSIDE the tx and the INSERT's subquery
// re-read the CURRENT value, so the clear landed before the INSERT and
// committed hash = ” (this pin goes red there); the new shape read tok
// under the write lock BEFORE the seam runs, so the INSERT carries the
// real hash.
func TestLegacyTokenMigrationSingleTxInterleaving(t *testing.T) {
	db := legacyTokenFixture(t)
	const tok = "$2a$10$dummybchashvalue"
	if err := db.SetSetting("auth_token", tok); err != nil {
		t.Fatalf("set token: %v", err)
	}
	orig := legacyTokenUserCount
	legacyTokenUserCount = func(c *sql.Conn) (int, error) {
		// The interleaved concurrent pass: clear the token mid-migration
		// (on the tx's own conn — a second connection would deadlock on
		// the write lock the tx holds), report 0 users.
		if _, err := c.ExecContext(context.Background(), `UPDATE settings SET value = '' WHERE setting_key = 'auth_token'`); err != nil {
			t.Errorf("interleaved clear: %v", err)
		}
		return 0, nil
	}
	err := MigrateLegacyAuthToken(db)
	legacyTokenUserCount = orig
	if err != nil {
		t.Fatalf("migration: %v", err)
	}
	var hash string
	if err := db.QueryRow("SELECT password_hash FROM users WHERE username = 'admin'").Scan(&hash); err != nil {
		t.Fatalf("admin user not migrated: %v", err)
	}
	if hash != tok {
		t.Fatalf("admin password_hash = %q, want the original token — the old out-of-tx read let a concurrent clear land between the count check and the INSERT, committing an empty hash", hash)
	}
}

// TestMigrateUserAdminColumnAtomicWithStamp pins slot 12's tx atomicity:
// when the step's promotion statement fails, the WHOLE step rolls back —
// the is_admin column added earlier in the same step must not survive, and
// the version stamp must not advance. The old shape ran both statements on
// pool connections, so the ALTER committed independently of the stamp and
// a failed step left a half-migrated schema.
func TestMigrateUserAdminColumnAtomicWithStamp(t *testing.T) {
	db := legacyTokenFixture(t) // fresh: head stamped, is_admin column present
	// Pre-slot-12 shape: column gone, version at 11.
	if _, err := db.Exec("ALTER TABLE users DROP COLUMN is_admin"); err != nil {
		t.Fatalf("drop column: %v", err)
	}
	if _, err := db.Exec(`PRAGMA user_version = 11`); err != nil {
		t.Fatalf("set version: %v", err)
	}
	// Fail the promotion statement: the step must roll back as a unit.
	orig := userAdminPromoteSQL
	userAdminPromoteSQL = `UPDATE nonexistent_table SET x = 1`
	err := db.InitSchema()
	userAdminPromoteSQL = orig
	if err == nil {
		t.Fatal("InitSchema with a failing slot-12 statement must return an error")
	}
	var col int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('users') WHERE name = 'is_admin'`).Scan(&col); err != nil {
		t.Fatalf("pragma: %v", err)
	}
	if col != 0 {
		t.Fatal("is_admin column survived a failed slot-12 step — the step ran outside its transaction")
	}
	if v, err := db.schemaVersion(); err != nil {
		t.Fatalf("schemaVersion: %v", err)
	} else if v != 11 {
		t.Fatalf("user_version = %d after a failed step, want 11 (the stamp must not commit on failure)", v)
	}
	// Recovery: the step replays whole and succeeds (and any later steps
	// — added after slot 12 — replay to the head too).
	if err := db.InitSchema(); err != nil {
		t.Fatalf("replay InitSchema: %v", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('users') WHERE name = 'is_admin'`).Scan(&col); err != nil {
		t.Fatalf("pragma: %v", err)
	}
	if col != 1 {
		t.Fatal("is_admin column missing after the replayed step")
	}
	if v, _ := db.schemaVersion(); v != schemaVersionHead {
		t.Fatalf("user_version = %d after replay, want head %d", v, schemaVersionHead)
	}
}

// TestLegacyTokenClearedWhenUsersExist: existing users mean the migration
// already happened (or was skipped legitimately) — the token is cleared with
// NO duplicate admin row.
func TestLegacyTokenClearedWhenUsersExist(t *testing.T) {
	db := legacyTokenFixture(t)
	if _, err := db.Exec(`INSERT INTO users (username, password_hash, created_at) VALUES ('ops', 'h', ?)`,
		time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if err := db.SetSetting("auth_token", "stale-token"); err != nil {
		t.Fatalf("set token: %v", err)
	}
	if err := MigrateLegacyAuthToken(db); err != nil {
		t.Fatalf("helper: %v", err)
	}
	if got := db.GetSetting("auth_token"); got != "" {
		t.Errorf("stale token not cleared when users exist (got %q)", got)
	}
	var admins int
	if err := db.QueryRow("SELECT COUNT(*) FROM users WHERE username = 'admin'").Scan(&admins); err != nil {
		t.Fatalf("count: %v", err)
	}
	if admins != 0 {
		t.Errorf("duplicate admin inserted despite existing users")
	}
}

// the write phase is ONE transaction. A FAILED admin-promotion
// statement must roll back the whole phase — running the promotion on a
// pool connection and then clearing the token ANYWAY would
// leave a zero-admin install with no credential (the open-dashboard
// downgrade this migration exists to prevent).
func TestLegacyTokenKeptWhenPromotionFails(t *testing.T) {
	db := legacyTokenFixture(t)
	const tok = "$2a$10$dummybchashvalue"
	// A non-admin user exists → the promotion path (n > 0).
	if _, err := db.Exec(`INSERT INTO users (username, password_hash, created_at) VALUES ('ops', 'h', ?)`,
		time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if err := db.SetSetting("auth_token", tok); err != nil {
		t.Fatalf("set token: %v", err)
	}
	// Fail the promotion statement: the whole write phase must roll back.
	orig := userAdminPromoteSQL
	userAdminPromoteSQL = `UPDATE nonexistent_table SET x = 1`
	err := MigrateLegacyAuthToken(db)
	userAdminPromoteSQL = orig
	if err != nil {
		t.Fatalf("a failed promotion must defer, not fail boot: %v", err)
	}
	if got := db.GetSetting("auth_token"); got != tok {
		t.Fatalf("token cleared despite a failed promotion (got %q) — a zero-admin install with no credential is a fully open dashboard", got)
	}
	// Recovery: the next boot's pass runs whole and succeeds.
	if err := MigrateLegacyAuthToken(db); err != nil {
		t.Fatalf("replayed migration: %v", err)
	}
	if got := db.GetSetting("auth_token"); got != "" {
		t.Fatalf("token not cleared after the replayed migration (got %q)", got)
	}
	var admins int
	if err := db.QueryRow("SELECT COUNT(*) FROM users WHERE is_admin = 1").Scan(&admins); err != nil {
		t.Fatalf("count: %v", err)
	}
	if admins != 1 {
		t.Fatalf("admins after the replayed migration = %d, want 1 (the promotion guarantee)", admins)
	}
}

// ---- consolidated from m6_migration_tx_test.go ----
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

// ---- consolidated from m14_init_schema_guard_test.go ----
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

// ---- consolidated from probes_int_schema_test.go ----
func freshProbesColumns(t *testing.T, db *Store) []string {
	t.Helper()
	rows, err := db.Query(`SELECT name FROM pragma_table_info('probes') ORDER BY cid`)
	if err != nil {
		t.Fatalf("pragma_table_info(probes): %v", err)
	}
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatalf("scan column: %v", err)
		}
		cols = append(cols, c)
	}
	return cols
}

// TestProbesIntSchemaFresh pins the fresh-DB shape after 1..14: the probes
// table is the INTEGER layout (sk + ts_ms), sensors carries the sk
// surrogate with its unique index and autogen trigger, and the covering
// index covers (sk, ts_ms, rtt_ms, manual) — the exact SELECT list of
// warmStats Phase 1/2, recentFromDB, and /history.
func TestProbesIntSchemaFresh(t *testing.T) {
	db := openTestStore(t)

	want := []string{"id", "sk", "ts_ms", "rtt_ms", "resolved_ip", "http_status", "dns_error", "manual"}
	got := freshProbesColumns(t, db)
	if len(got) != len(want) {
		t.Fatalf("probes columns = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("probes column %d = %q, want %q", i, got[i], want[i])
		}
	}
	for _, dead := range []string{"idx_probes_sensor_ts", "idx_probes_sensor_ts_cov"} {
		if indexExists(t, db, dead) {
			t.Errorf("TEXT-era index %s still present on a fresh DB", dead)
		}
	}
	cov := indexColumns(t, db, "idx_probes_cov")
	if len(cov) != 4 || cov[0] != "sk" || cov[1] != "ts_ms" || cov[2] != "rtt_ms" || cov[3] != "manual" {
		t.Fatalf("idx_probes_cov = %v, want [sk ts_ms rtt_ms manual]", cov)
	}
	var sensorSk int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('sensors') WHERE name = 'sk'`).Scan(&sensorSk); err != nil {
		t.Fatalf("sensors.sk probe: %v", err)
	}
	if sensorSk != 1 {
		t.Fatal("sensors table is missing the sk surrogate column")
	}
	if !indexExists(t, db, "idx_sensors_sk") {
		t.Fatal("idx_sensors_sk missing")
	}
	var trig int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name = 'sensors_sk_autogen'`).Scan(&trig); err != nil {
		t.Fatalf("trigger probe: %v", err)
	}
	if trig != 1 {
		t.Fatal("sensors_sk_autogen trigger missing")
	}
	if v := getUserVersion(t, db); v != schemaVersionHead {
		t.Fatalf("fresh DB user_version = %d, want head %d", v, schemaVersionHead)
	}
}

// TestSensorsSkAutogen pins the surrogate-key contract: an INSERT that
// omits sk gets one assigned (rowid), an INSERT with an explicit sk keeps
// it, and the unique index rejects a second row with the same sk. This is
// what lets every existing sensor-creation path (API create, clone, seed,
// CLI, tests) keep working without a single INSERT touched.
func TestSensorsSkAutogen(t *testing.T) {
	db := openTestStore(t)
	seed := `INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 30, 1000, 25, 2, 'active', 'up', ?)`
	if _, err := db.Exec(seed, "a", "a", Now()); err != nil {
		t.Fatalf("seed a: %v", err)
	}
	var skA int64
	if err := db.QueryRow(`SELECT sk FROM sensors WHERE id = 'a'`).Scan(&skA); err != nil {
		t.Fatalf("read sk a: %v", err)
	}
	if skA == 0 {
		t.Fatal("autogen trigger did not assign a sk (0 = unassigned)")
	}
	// Explicit sk is preserved by the trigger's WHEN guard.
	if _, err := db.Exec(seed, "b", "b", Now()); err != nil {
		t.Fatalf("seed b: %v", err)
	}
	if _, err := db.Exec(`UPDATE sensors SET sk = 4242 WHERE id = 'b'`); err != nil {
		t.Fatalf("set explicit sk: %v", err)
	}
	var skB int64
	if err := db.QueryRow(`SELECT sk FROM sensors WHERE id = 'b'`).Scan(&skB); err != nil {
		t.Fatalf("read sk b: %v", err)
	}
	if skB != 4242 {
		t.Fatalf("explicit sk = %d, want 4242 (the trigger must not clobber it)", skB)
	}
	// A fresh INSERT must not collide with an existing sk: the trigger
	// assigns the next sequence value, which is unique by construction.
	if _, err := db.Exec(seed, "c", "c", Now()); err != nil {
		t.Fatalf("seed c: %v", err)
	}
	var skC int64
	if err := db.QueryRow(`SELECT sk FROM sensors WHERE id = 'c'`).Scan(&skC); err != nil {
		t.Fatalf("read sk c: %v", err)
	}
	if skC == skA || skC == skB {
		t.Fatalf("sk collision: c=%d a=%d b=%d", skC, skA, skB)
	}
	// The unique index is what makes sk a usable FK parent.
	if _, err := db.Exec(`UPDATE sensors SET sk = 4242 WHERE id = 'a'`); err == nil {
		t.Fatal("duplicate sk accepted — idx_sensors_sk is not unique")
	}
}

// buildV13Store creates a fresh store (which boots to v14) and reverts the
// probes layout to the legacy v13 shape — TEXT sensor_id + RFC3339Nano ts,
// the covering index on the old columns, no sensors.sk — then stamps
// user_version 13. The result is byte-for-byte the state of a fleet DB
// right before this change.
func buildV13Store(t *testing.T, dir string) *Store {
	t.Helper()
	st, err := NewStore(filepath.Join(dir, "v13.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := st.InitSchema(); err != nil {
		st.Close()
		t.Fatalf("InitSchema: %v", err)
	}
	stmts := []string{
		`DROP INDEX idx_probes_cov`,
		`DROP TABLE probes`,
		`CREATE TABLE probes (
			id INTEGER PRIMARY KEY,
			sensor_id TEXT NOT NULL,
			ts DATETIME NOT NULL,
			rtt_ms REAL,
			resolved_ip TEXT,
			http_status INTEGER,
			dns_error TEXT,
			manual INTEGER NOT NULL DEFAULT 0,
			FOREIGN KEY (sensor_id) REFERENCES sensors(id) ON DELETE CASCADE
		)`,
		`DROP TRIGGER sensors_sk_autogen`,
		`DROP INDEX idx_sensors_sk`,
		`ALTER TABLE sensors DROP COLUMN sk`,
		`PRAGMA user_version = 13`,
	}
	for _, s := range stmts {
		if _, err := st.Exec(s); err != nil {
			st.Close()
			t.Fatalf("revert to v13 (%s): %v", s, err)
		}
	}
	return st
}

// TestMigration14UpgradesV13ToV14 is the upgrade pin: a fleet DB stamped
// at 13 (the shape every live install had) boots through InitSchema into
// the INTEGER layout with its data converted — row counts preserved,
// ts_ms exact to the millisecond (both integer-second and fractional
// legacy rows), sensors.sk backfilled and unique, the FK live, the old
// indexes gone, and the version stamped at the head.
func TestMigration14UpgradesV13ToV14(t *testing.T) {
	dir := t.TempDir()
	st := buildV13Store(t, dir)

	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	seed := `INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 30, 1000, 25, 2, 'active', 'up', ?)`
	if _, err := st.Exec(seed, "a", "a", base.UTC().Format(time.RFC3339Nano)); err != nil {
		st.Close()
		t.Fatalf("seed sensor: %v", err)
	}
	// A SECOND sensor: with only one sensor, a broken join that maps every
	// probe to a constant sk is indistinguishable from the correct mapping
	// (sensor a's sk is 1, the same as any plausible constant). Two sensors
	// make the per-sensor sk assignment checkable.
	if _, err := st.Exec(seed, "b", "b", base.UTC().Format(time.RFC3339Nano)); err != nil {
		st.Close()
		t.Fatalf("seed sensor b: %v", err)
	}
	rows := []struct {
		ts     string
		rtt    string
		manual int
	}{
		{base.UTC().Format(time.RFC3339Nano), "10.0", 0},
		{base.Add(500 * time.Millisecond).UTC().Format(time.RFC3339Nano), "12.5", 0},
		{base.Add(time.Second).UTC().Format(time.RFC3339Nano), "NULL", 1},
	}
	for i, r := range rows {
		if _, err := st.Exec(`INSERT INTO probes (sensor_id, ts, rtt_ms, manual) VALUES ('a', ?, `+r.rtt+`, `+strconv.Itoa(r.manual)+`)`, r.ts); err != nil {
			st.Close()
			t.Fatalf("seed probe %d: %v", i, err)
		}
	}
	// sensor b: one row at base + 100ms, so the per-sensor sk check has a
	// second anchor.
	if _, err := st.Exec(`INSERT INTO probes (sensor_id, ts, rtt_ms, manual) VALUES ('b', ?, 7.25, 0)`,
		base.Add(100*time.Millisecond).UTC().Format(time.RFC3339Nano)); err != nil {
		st.Close()
		t.Fatalf("seed probe b: %v", err)
	}
	st.Close()

	// Boot again: InitSchema must run migration 14 over the v13 DB.
	st2, err := NewStore(filepath.Join(dir, "v13.db"))
	if err != nil {
		t.Fatalf("NewStore (reboot): %v", err)
	}
	defer st2.Close()
	if err := st2.InitSchema(); err != nil {
		t.Fatalf("InitSchema over v13 DB: %v", err)
	}
	if v := getUserVersion(t, st2); v != schemaVersionHead {
		t.Fatalf("user_version after migration = %d, want head %d", v, schemaVersionHead)
	}

	var n int
	if err := st2.QueryRow(`SELECT COUNT(*) FROM probes`).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != len(rows)+1 {
		t.Fatalf("probe rows after migration = %d, want %d (the swap must lose no rows)", n, len(rows)+1)
	}

	// Sorted by ts_ms: a@base, b@base+100ms, a@base+500ms, a@base+1s.
	wantTS := []int64{
		base.UnixMilli(),
		base.Add(100 * time.Millisecond).UnixMilli(),
		base.Add(500 * time.Millisecond).UnixMilli(),
		base.Add(time.Second).UnixMilli(),
	}
	var gotTS []int64
	skCounts := map[int64]int{}
	rttVals := []float64{}
	manuals := []int{}
	rows2, err := st2.Query(`SELECT sk, ts_ms, rtt_ms, manual FROM probes ORDER BY ts_ms`)
	if err != nil {
		t.Fatalf("read probes: %v", err)
	}
	defer rows2.Close()
	for rows2.Next() {
		var sk int64
		var tsMS int64
		var rtt *float64
		var manual int
		if err := rows2.Scan(&sk, &tsMS, &rtt, &manual); err != nil {
			t.Fatalf("scan probe: %v", err)
		}
		gotTS = append(gotTS, tsMS)
		skCounts[sk]++
		if rtt != nil {
			rttVals = append(rttVals, *rtt)
		}
		manuals = append(manuals, manual)
	}
	for i := range wantTS {
		if gotTS[i] != wantTS[i] {
			t.Errorf("ts_ms[%d] = %d, want %d (the TEXT->ms backfill must be exact, fractional rows included)", i, gotTS[i], wantTS[i])
		}
	}
	// Per-sensor sk assignment: the join must map each row to ITS sensor's
	// sk (a -> 1, b -> 2), not to a constant.
	if skCounts[1] != 3 || skCounts[2] != 1 || len(skCounts) != 2 {
		t.Errorf("per-sensor sk counts = %v, want {1:3, 2:1} (the copy join must key on the sensor, not a constant)", skCounts)
	}
	for sk := range skCounts {
		if sk == 0 {
			t.Fatal("a probe row's sk is 0 (unassigned) — the sensors.sk backfill did not run")
		}
	}
	if len(rttVals) != 3 || rttVals[0] != 10.0 || rttVals[1] != 7.25 || rttVals[2] != 12.5 {
		t.Errorf("rtt_ms after migration = %v, want [10 7.25 12.5] (NULL stays NULL, ts_ms order)", rttVals)
	}
	if len(manuals) != 4 || manuals[3] != 1 {
		t.Errorf("manual flags after migration = %v, want [0 0 0 1]", manuals)
	}
	if !indexExists(t, st2, "idx_probes_cov") {
		t.Error("idx_probes_cov missing after migration")
	}
	for _, dead := range []string{"idx_probes_sensor_ts", "idx_probes_sensor_ts_cov"} {
		if indexExists(t, st2, dead) {
			t.Errorf("TEXT-era index %s survived the migration", dead)
		}
	}
	// FK is live on the new column: an orphan sk must be rejected.
	if _, err := st2.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES (9999, ?, 1.0)`, base.UnixMilli()); err == nil {
		t.Error("orphan probe sk accepted — the probes.sk FK is not enforced")
	}
	// ...and ON DELETE CASCADE follows the surrogate now — per sensor:
	// deleting a leaves b's row, deleting b leaves none.
	if _, err := st2.Exec(`DELETE FROM sensors WHERE id = 'a'`); err != nil {
		t.Fatalf("delete sensor: %v", err)
	}
	if err := st2.QueryRow(`SELECT COUNT(*) FROM probes`).Scan(&n); err != nil {
		t.Fatalf("count after cascade: %v", err)
	}
	if n != 1 {
		t.Errorf("probe rows after deleting sensor a = %d, want 1 (only a's rows cascade)", n)
	}
	if _, err := st2.Exec(`DELETE FROM sensors WHERE id = 'b'`); err != nil {
		t.Fatalf("delete sensor b: %v", err)
	}
	if err := st2.QueryRow(`SELECT COUNT(*) FROM probes`).Scan(&n); err != nil {
		t.Fatalf("count after second cascade: %v", err)
	}
	if n != 0 {
		t.Errorf("probe rows after deleting both sensors = %d, want 0 (ON DELETE CASCADE on sk)", n)
	}
}

// TestMigration14RefusesUnparseableTS pins the integrity guard: a legacy
// row whose ts is not parseable TEXT (a numeric ts, the classic corrupt
// shape) must fail the step LOUDLY — strftime would interpret an integer
// as a Julian day number and backfill plausible-looking garbage — and the
// step must roll back whole (version stays 13, the legacy table intact).
func TestMigration14RefusesUnparseableTS(t *testing.T) {
	dir := t.TempDir()
	st := buildV13Store(t, dir)
	seed := `INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
		VALUES ('a', 'a', '127.0.0.1', 30, 1000, 25, 2, 'active', 'up', '2026-01-01T00:00:00Z')`
	if _, err := st.Exec(seed); err != nil {
		st.Close()
		t.Fatalf("seed sensor: %v", err)
	}
	if _, err := st.Exec(`INSERT INTO probes (sensor_id, ts, rtt_ms) VALUES ('a', 12345, 1.0)`); err != nil {
		st.Close()
		t.Fatalf("seed numeric-ts row: %v", err)
	}
	st.Close()

	st2, err := NewStore(filepath.Join(dir, "v13.db"))
	if err != nil {
		t.Fatalf("NewStore (reboot): %v", err)
	}
	defer st2.Close()
	err = st2.InitSchema()
	if err == nil {
		t.Fatal("InitSchema succeeded over a numeric-ts row — the guard is dead")
	}
	if !strings.Contains(err.Error(), "refusing to convert") {
		t.Fatalf("error = %v, want the integrity guard's refusal message", err)
	}
	// The step rolled back: version is still 13 and the legacy table is
	// untouched (no half-converted state on disk).
	if v := getUserVersion(t, st2); v != 13 {
		t.Fatalf("user_version after failed step = %d, want 13 (the step must roll back whole)", v)
	}
	var n int
	if err := st2.QueryRow(`SELECT COUNT(*) FROM probes WHERE typeof(ts) = 'integer'`).Scan(&n); err != nil {
		t.Fatalf("legacy table check: %v", err)
	}
	if n != 1 {
		t.Fatalf("legacy probes rows = %d, want 1 (the rollback must leave the old table intact)", n)
	}
}

// TestMigration14ReplayIsNoOp pins the replay contract on the new layout:
// a second InitSchema over an already-migrated DB touches nothing (the
// ts_ms presence guard + the version stamp), and the data survives.
func TestMigration14ReplayIsNoOp(t *testing.T) {
	st, err := NewStore(filepath.Join(t.TempDir(), "replay.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer st.Close()
	if err := st.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := st.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
		VALUES ('a', 'a', '127.0.0.1', 30, 1000, 25, 2, 'active', 'up', ?)`, base.UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("seed sensor: %v", err)
	}
	if _, err := st.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = 'a'), ?, 10.0)`, base.UnixMilli()); err != nil {
		t.Fatalf("seed probe: %v", err)
	}
	if err := st.InitSchema(); err != nil {
		t.Fatalf("replay InitSchema: %v", err)
	}
	var n int
	if err := st.QueryRow(`SELECT COUNT(*) FROM probes`).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Fatalf("probe rows after replay = %d, want 1", n)
	}
	if v := getUserVersion(t, st); v != schemaVersionHead {
		t.Fatalf("user_version after replay = %d, want head %d", v, schemaVersionHead)
	}
}

// ---- consolidated from schema_migration11_retry_test.go ----
func TestInitSchemaMigration11RetryWithoutReset(t *testing.T) {
	db := openTestStore(t)
	if v := getUserVersion(t, db); v != schemaVersionHead {
		t.Fatalf("fresh DB user_version = %d, want head %d", v, schemaVersionHead)
	}

	// Walk back to the migration-11 boundary (before the no-op 11).
	if _, err := db.Exec(`PRAGMA user_version = 10`); err != nil {
		t.Fatalf("reset user_version to 10: %v", err)
	}

	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema retry from user_version=10: %v", err)
	}

	if v := getUserVersion(t, db); v != schemaVersionHead {
		t.Fatalf("user_version after retry = %d, want head %d (retry must reach the head without a reset to 0)", v, schemaVersionHead)
	}
	// On a fresh store the DB already carries migration 14's INTEGER
	// layout, so migrations 13/14 replay as shape-guarded no-ops — the
	// observable contract is that the NEW covering index is present and
	// the TEXT-era one is absent (the guards exist precisely so the
	// replay cannot resurrect an index whose columns the swapped table
	// no longer has).
	var cov, legacyCov int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_probes_cov'`).Scan(&cov); err != nil || cov != 1 {
		t.Fatalf("new covering index after retry: present=%d err=%v, want 1", cov, err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_probes_sensor_ts_cov'`).Scan(&legacyCov); err != nil || legacyCov != 0 {
		t.Fatalf("legacy covering index after retry: present=%d err=%v, want 0 (migration 13 must no-op on the new layout)", legacyCov, err)
	}
}

// ---- consolidated from schema_version_test.go ----
func openTestStore(t *testing.T) *Store {
	t.Helper()
	db, err := NewStore(filepath.Join(t.TempDir(), "schema.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	return db
}

func getUserVersion(t *testing.T, db *Store) int {
	t.Helper()
	v, err := db.schemaVersion()
	if err != nil {
		t.Fatalf("schemaVersion: %v", err)
	}
	return v
}

// TestSchemaVersionStampedOnFresh: a fresh DB baselines at the current
// schema, replays every numbered migration as a guarded no-op, and lands
// stamped at the head. Re-running InitSchema is a pure skip.
func TestSchemaVersionStampedOnFresh(t *testing.T) {
	db := openTestStore(t)
	if v := getUserVersion(t, db); v != schemaVersionHead {
		t.Fatalf("fresh DB user_version = %d, want head %d (all migrations replayed + stamped)", v, schemaVersionHead)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("second InitSchema: %v", err)
	}
	if v := getUserVersion(t, db); v != schemaVersionHead {
		t.Fatalf("re-run user_version = %d, want %d (re-run must be a pure skip)", v, schemaVersionHead)
	}
}

// TestTagMigrationReplayFromZero drives migration 1 end-to-end on a
// stamped DB: re-add the legacy sensors.tag column with rows, reset
// user_version to 0 (the state of every pre-versioning DB), and re-run
// InitSchema. The copy+DROP must land atomically, the tags must be in
// sensor_tags, the tag column must be gone, and the version must return
// to the head. This is the replay-safety proof: replaying the whole
// numbered list over an already-migrated DB is a no-op EXCEPT where
// legacy shapes are (re-)introduced.
func TestTagMigrationReplayFromZero(t *testing.T) {
	db := openTestStore(t)
	if _, err := db.Exec(`ALTER TABLE sensors ADD COLUMN tag TEXT`); err != nil {
		t.Fatal(err)
	}
	now := Now()
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at, tag)
		VALUES ('s1', 's1', '10.0.0.1', 30, 1000, 25, 2, 'active', 'up', ?, 'edge')`, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`PRAGMA user_version = 0`); err != nil {
		t.Fatal(err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema replay: %v", err)
	}
	var tags int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sensor_tags WHERE sensor_id='s1' AND tag='edge'`).Scan(&tags); err != nil || tags != 1 {
		t.Fatalf("tag row after replay: count=%d err=%v, want 1", tags, err)
	}
	var col int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('sensors') WHERE name='tag'`).Scan(&col); err != nil || col != 0 {
		t.Fatalf("legacy tag column after replay: present=%d err=%v, want dropped", col, err)
	}
	if v := getUserVersion(t, db); v != schemaVersionHead {
		t.Fatalf("user_version after replay = %d, want head %d", v, schemaVersionHead)
	}
}

// TestMigrationAtomicRollback pins the framework guarantee: a step that
// fails AFTER it has written must roll its
// writes back AND leave user_version unstamped — the exact half-applied
// crash window a non-transactional tag migration has (there, only
// INSERT OR IGNORE's dedup makes the replay survivable; a step without
// that trick is a crash-loop).
func TestMigrationAtomicRollback(t *testing.T) {
	db := openTestStore(t)
	before := getUserVersion(t, db)
	boom := errors.New("injected failure")
	err := db.applyMigration(99, schemaMigration{
		name: "test/injected",
		run: func(db *Store, tx *sql.Tx) error {
			if _, err := tx.Exec(`INSERT INTO settings (setting_key, value) VALUES ('atomic_probe', 'x')`); err != nil {
				return err
			}
			return boom
		},
	})
	if err == nil {
		t.Fatal("applyMigration must propagate the step failure")
	}
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), "schema migration 99") {
		t.Fatalf("error = %v, want wrapped injected failure naming the migration", err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM settings WHERE setting_key='atomic_probe'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("step writes survived rollback: n=%d err=%v, want 0 (step + stamp must be atomic)", n, err)
	}
	if v := getUserVersion(t, db); v != before {
		t.Fatalf("user_version stamped for a rolled-back migration: %d != %d", v, before)
	}
}

// ---- consolidated from sensor_tags_index_test.go ----
func TestSensorTagsTagIndexBootReplay(t *testing.T) {
	st := openTestStore(t)
	if !indexExists(t, st, "idx_sensor_tags_tag") {
		t.Fatal("idx_sensor_tags_tag missing after fresh schema initialization")
	}
	var column string
	if err := st.QueryRow(`SELECT name FROM pragma_index_info('idx_sensor_tags_tag')`).Scan(&column); err != nil {
		t.Fatalf("read idx_sensor_tags_tag columns: %v", err)
	}
	if column != "tag" {
		t.Fatalf("idx_sensor_tags_tag first column = %q, want tag", column)
	}

	// The index belongs to the every-boot DDL, not a new migration slot.
	if _, err := st.Exec(`DROP INDEX idx_sensor_tags_tag`); err != nil {
		t.Fatalf("drop index for replay probe: %v", err)
	}
	if err := st.InitSchema(); err != nil {
		t.Fatalf("re-run InitSchema: %v", err)
	}
	if !indexExists(t, st, "idx_sensor_tags_tag") {
		t.Fatal("boot DDL did not restore idx_sensor_tags_tag on an existing DB")
	}
}
