package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSensorTagsFor(t *testing.T) {
	db, err := NewStore(filepath.Join(t.TempDir(), "tags.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	// Use names as ids here for readability (schema allows any TEXT id).
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
		VALUES ('a','a','127.0.0.1',5,1000,25,4,'active','up','2026-01-01T00:00:00Z'),
		           ('b','b','127.0.0.1',5,1000,25,4,'active','up','2026-01-01T00:00:00Z'),
		           ('c','c','127.0.0.1',5,1000,25,4,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed sensors: %v", err)
	}
	if err := db.SetSensorTags("a", []string{"Linux Servers", "Core, Network"}); err != nil { // comma in tag
		t.Fatalf("tags a: %v", err)
	}
	if err := db.SetSensorTags("b", []string{"Zeta", "Alpha"}); err != nil { // out-of-order, tests sort
		t.Fatalf("tags b: %v", err)
	}
	// c intentionally has no tags.

	got, err := db.SensorTagsFor(context.Background(), []string{"a", "b", "c"})
	if err != nil {
		t.Fatalf("SensorTagsFor: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("len(map) = %d, want 2 (untagged sensor absent)", len(got))
	}
	if want := []string{"Core, Network", "Linux Servers"}; !equalTags(got["a"], want) {
		t.Errorf("a = %v, want %v (comma tag must survive, sorted)", got["a"], want)
	}
	if want := []string{"Alpha", "Zeta"}; !equalTags(got["b"], want) {
		t.Errorf("b = %v, want %v (sorted)", got["b"], want)
	}

	// Empty input: no query, empty map.
	if m, _ := db.SensorTagsFor(context.Background(), nil); len(m) != 0 {
		t.Errorf("nil input: got %v, want empty map", m)
	}
	// Unknown ids: empty map entries, no error.
	if m, _ := db.SensorTagsFor(context.Background(), []string{"nope"}); len(m) != 0 {
		t.Errorf("unknown id: got %v, want empty map", m)
	}
}

func equalTags(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// TestSetSensorTagsAtomic locks the transactional tag replacement: when an
// insert fails MID-LOOP (simulated with a BEFORE-INSERT trigger that
// RAISE(ABORT)s on one specific tag), the whole operation rolls back — the
// sensor keeps its ORIGINAL tags, never an empty or partial set. A torn set
// is the real-world harm: with alert_scope='tags' it silently changes which
// sensors alert. A delete-then-insert code path (delete committed,
// partial/empty set left behind) would fail this test.
func TestSetSensorTagsAtomic(t *testing.T) {
	db, err := NewStore(filepath.Join(t.TempDir(), "atomic.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
		VALUES ("a","a","127.0.0.1",5,1000,25,4,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed sensor: %v", err)
	}
	original := []string{"one", "two"}
	if err := db.SetSensorTags("a", original); err != nil {
		t.Fatalf("initial SetSensorTags: %v", err)
	}

	// Force a mid-loop failure: any insert of tag "bad" aborts.
	if _, err := db.Exec(`CREATE TRIGGER tagblock BEFORE INSERT ON sensor_tags
		FOR EACH ROW WHEN NEW.tag = 'bad'
		BEGIN SELECT RAISE(ABORT, 'boom'); END`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	defer db.Exec(`DROP TRIGGER IF EXISTS tagblock`)

	// Replace [one, two] with [three, bad, four]: "bad" is the 2nd insert,
	// so the delete and the "three" insert have already run when it fires.
	err = db.SetSensorTags("a", []string{"three", "bad", "four"})
	if err == nil {
		t.Fatal("SetSensorTags with failing insert: expected an error")
	}

	got, err2 := db.SensorTags(context.Background(), "a")
	if err2 != nil {
		t.Fatalf("SensorTags: %v", err2)
	}
	if !equalTags(got, original) {
		t.Errorf("after rolled-back replacement, tags = %v, want original %v (must not be empty or partial)", got, original)
	}

	// The trigger must NOT leak into later successful updates.
	if err := db.SetSensorTags("a", []string{"three", "four"}); err != nil {
		t.Fatalf("post-rollback SetSensorTags: %v", err)
	}
	if got, _ := db.SensorTags(context.Background(), "a"); !equalTags(got, []string{"four", "three"}) {
		t.Errorf("replacement tags = %v, want [four three] (sorted)", got)
	}
}

// TestStatusRenameMigration locks the one-time v0.1.13 migration: existing
// databases store "down"/"degraded" in sensors, events, and alert_state.
// After InitSchema, all must be renamed to "error"/"warning" so the first
// post-upgrade probe does not log a spurious transition or fire a one-time
// alert on every already-affected sensor.
func TestStatusRenameMigration(t *testing.T) {
	db, err := NewStore(filepath.Join(t.TempDir(), "migration.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	// Seed rows the way an OLD-version pulsemon would have left them.
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
		VALUES ('s1','s1','127.0.0.1',15,1000,25,4,'active','down','2026-01-01T00:00:00Z'),
		           ('s2','s2','127.0.0.1',15,1000,25,4,'active','degraded','2026-01-01T00:00:00Z'),
		           ('s3','s3','127.0.0.1',15,1000,25,4,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed sensors: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO events (sensor_id, ts, from_status, to_status, note) VALUES
		('s1','2026-01-01T00:01:00Z','up','down','up -> down'),
		('s2','2026-01-01T00:02:00Z','up','degraded','up -> degraded')`); err != nil {
		t.Fatalf("seed events: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO alert_state (sensor_id, status, last_ts) VALUES
		('s1','down','2026-01-01T00:01:00Z'),('s2','degraded','2026-01-01T00:02:00Z')`); err != nil {
		t.Fatalf("seed alert_state: %v", err)
	}

	// Versioned migrations: InitSchema skips the migration
	// list once user_version is at the head, so a boot against a
	// legacy-shaped DB is simulated by resetting the stamp — the state
	// every real pre-versioning DB is in on its first boot of the new
	// binary. Re-running InitSchema then applies the rename.
	if _, err := db.Exec(`PRAGMA user_version = 0`); err != nil {
		t.Fatalf("reset user_version: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("re-InitSchema: %v", err)
	}

	check := func(table, col, id, want string) {
		t.Helper()
		var got string
		q := `SELECT ` + col + ` FROM ` + table + ` WHERE sensor_id = ?`
		if table == "sensors" {
			q = `SELECT status FROM sensors WHERE id = ?`
		}
		if err := db.QueryRow(q, id).Scan(&got); err != nil {
			t.Fatalf("query %s.%s for %s: %v", table, col, id, err)
		}
		if got != want {
			t.Errorf("%s.%s[%s] = %q, want %q", table, col, id, got, want)
		}
	}

	check("sensors", "status", "s1", "error")
	check("sensors", "status", "s2", "warning")
	check("sensors", "status", "s3", "up")

	var from, to string
	if err := db.QueryRow(`SELECT from_status, to_status FROM events WHERE sensor_id = 's1'`).Scan(&from, &to); err != nil {
		t.Fatalf("events s1: %v", err)
	}
	if from != "up" || to != "error" {
		t.Errorf("events s1 = %s -> %s, want up -> error", from, to)
	}
	if err := db.QueryRow(`SELECT from_status, to_status FROM events WHERE sensor_id = 's2'`).Scan(&from, &to); err != nil {
		t.Fatalf("events s2: %v", err)
	}
	if from != "up" || to != "warning" {
		t.Errorf("events s2 = %s -> %s, want up -> warning", from, to)
	}

	// Historical notes ("up -> degraded", "up -> down") get the same rename.
	var note1, note2 string
	if err := db.QueryRow(`SELECT note FROM events WHERE sensor_id = 's1'`).Scan(&note1); err != nil {
		t.Fatalf("events s1 note: %v", err)
	}
	if note1 != "up -> error" {
		t.Errorf("events s1 note = %q, want %q", note1, "up -> error")
	}
	if err := db.QueryRow(`SELECT note FROM events WHERE sensor_id = 's2'`).Scan(&note2); err != nil {
		t.Fatalf("events s2 note: %v", err)
	}
	if note2 != "up -> warning" {
		t.Errorf("events s2 note = %q, want %q", note2, "up -> warning")
	}

	check("alert_state", "status", "s1", "error")
	check("alert_state", "status", "s2", "warning")

	// Idempotency: a second pass must not error or double-translate
	// (replay from 0 over renamed rows is a no-op by the WHERE filters).
	if _, err := db.Exec(`PRAGMA user_version = 0`); err != nil {
		t.Fatalf("reset user_version: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("second re-InitSchema: %v", err)
	}
	check("sensors", "status", "s1", "error")
	check("sensors", "status", "s2", "warning")
}

// TestStatusRenameMigrationIsNoOpWhenMigrated locks the WHERE-filter on
// the v0.1.13 status-rename migration. An unfiltered
// `UPDATE ... SET col = CASE ... ELSE col END` would match
// EVERY row and — in SQLite — re-assign+re-write each one even where the
// value was unchanged. On a fully-migrated Store that would force a full-table WAL
// write on every single boot, churning pages and blocking active probe writes
// (WAL has one writer). This test proves the contract: after a migration has
// already run, a re-InitSchema (a fresh process boot) must write ZERO rows.
//
// It uses SQLite's total_changes() counter (rows modified since connection
// open) as a delta around the re-InitSchema. Unfiltered UPDATEs would give
// a delta > 0 (every row rewritten); with the WHERE filter it
// is exactly 0.
func TestStatusRenameMigrationIsNoOpWhenMigrated(t *testing.T) {
	db, err := NewStore(filepath.Join(t.TempDir(), "noop.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	// Seed rows the way a pre-v0.1.13 install would have left them: legacy
	// statuses in all four tables plus a legacy note, so the FIRST re-run
	// below genuinely has work to do.
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
		VALUES ('s1','s1','127.0.0.1',15,1000,25,4,'active','down','2026-01-01T00:00:00Z'),
		       ('s2','s2','127.0.0.1',15,1000,25,4,'active','degraded','2026-01-01T00:00:00Z'),
		       ('s3','s3','127.0.0.1',15,1000,25,4,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed sensors: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO events (sensor_id, ts, from_status, to_status, note) VALUES
		('s1','2026-01-01T00:01:00Z','up','down','up -> down'),
		('s2','2026-01-01T00:02:00Z','up','degraded','up -> degraded')`); err != nil {
		t.Fatalf("seed events: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO alert_state (sensor_id, status, last_ts) VALUES
		('s1','down','2026-01-01T00:01:00Z'),('s2','degraded','2026-01-01T00:02:00Z')`); err != nil {
		t.Fatalf("seed alert_state: %v", err)
	}

	changes := func() (int64, error) {
		var n int64
		return n, db.QueryRow(`SELECT total_changes()`).Scan(&n)
	}

	// FIRST re-run: the migration must actually do work (rename the legacy
	// rows). This guards that adding the WHERE didn't accidentally skip the
	// real migration. Versioned regime: the replay is
	// requested by resetting the stamp, as a pre-versioning DB boots with.
	if _, err := db.Exec(`PRAGMA user_version = 0`); err != nil {
		t.Fatalf("reset user_version: %v", err)
	}
	before, err := changes()
	if err != nil {
		t.Fatalf("total_changes: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("migration InitSchema: %v", err)
	}
	after, err := changes()
	if err != nil {
		t.Fatalf("total_changes: %v", err)
	}
	if after <= before {
		t.Fatalf("migration re-run wrote %d rows, want > 0 (the rename must actually apply on first run)", after-before)
	}
	// Sanity: the rename did happen.
	var st1 string
	if err := db.QueryRow(`SELECT status FROM sensors WHERE id='s1'`).Scan(&st1); err != nil {
		t.Fatalf("s1 status: %v", err)
	}
	if st1 != "error" {
		t.Fatalf("after migration s1 = %q, want error", st1)
	}

	// SECOND re-run (a boot on an already-migrated Store): must write ZERO
	// rows. Old unfiltered code rewrites every row here (delta > 0) — this
	// is the regression the fix eliminates. The stamp is reset so the
	// UPDATEs genuinely run (a versioned boot would skip the list whole).
	if _, err := db.Exec(`PRAGMA user_version = 0`); err != nil {
		t.Fatalf("reset user_version: %v", err)
	}
	before2, err := changes()
	if err != nil {
		t.Fatalf("total_changes: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("second InitSchema: %v", err)
	}
	after2, err := changes()
	if err != nil {
		t.Fatalf("total_changes: %v", err)
	}
	if delta := after2 - before2; delta != 0 {
		t.Errorf("re-InitSchema on migrated Store wrote %d rows, want 0 (unfiltered UPDATEs rewrite the whole table every boot)", delta)
	}
}

// TestSeedSensorsFreshInstallTuning locks the fresh-install demo sensors:
// they must match the UI-created defaults for interval/timeout/loss_warn/
// down_after (POST /api/sensors: 60s / 1000ms / 25% / 2) so a seeded sensor
// behaves identically to a dashboard-created one; spike_mult is written
// explicitly (3, below the column default of 5). They start PAUSED with
// environment-neutral
// 127.0.0.1 targets (not every host runs a router or server on
// 192.168.1.x; a wrong ACTIVE target would fire down alerts on day one),
// and they must carry their tags.
func TestSeedSensorsFreshInstallTuning(t *testing.T) {
	db, err := NewStore(filepath.Join(t.TempDir(), "seed.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	if err := db.SeedSensors(); err != nil {
		t.Fatalf("SeedSensors: %v", err)
	}

	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM sensors").Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 2 {
		t.Fatalf("seeded sensors = %d, want 2", count)
	}

	for _, want := range []struct {
		name, target, tag string
	}{
		{"router", "127.0.0.1", "Networking"},
		{"server", "127.0.0.1", "Servers"},
	} {
		var id string
		var intervalS, timeoutMS, lossWarn, downAfter, spikeMult int
		var target, state, status string
		if err := db.QueryRow(`SELECT id, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status
			FROM sensors WHERE name = ?`, want.name).
			Scan(&id, &target, &intervalS, &timeoutMS, &lossWarn, &downAfter, &spikeMult, &state, &status); err != nil {
			t.Fatalf("read %s: %v", want.name, err)
		}
		// Seed ids are UUIDs (NewID()), matching API-created sensors — not
		// the legacy name-as-id shape.
		if len(id) != 36 {
			t.Errorf("%s seed id = %q, want a 36-char UUID (NewID())", want.name, id)
		}
		if target != want.target {
			t.Errorf("%s target = %q, want %q (environment-neutral placeholder, not 192.168.1.x)", want.name, target, want.target)
		}
		if intervalS != 60 || timeoutMS != 1000 || lossWarn != 25 || downAfter != 2 || spikeMult != 3 {
			t.Errorf("%s tuning = %ds/%dms/%d%%/%d/spike%d, want 60s/1000ms/25%%/2/spike3 (must match UI-created defaults)",
				want.name, intervalS, timeoutMS, lossWarn, downAfter, spikeMult)
		}
		if state != "paused" {
			t.Errorf("%s state = %q, want paused (placeholder targets must not alert on a fresh install)", want.name, state)
		}
		if status != "up" {
			t.Errorf("%s status = %q, want up (never fake a down state at seed time)", want.name, status)
		}
		var nTags int
		if err := db.QueryRow("SELECT COUNT(*) FROM sensor_tags WHERE sensor_id = ? AND tag = ?", id, want.tag).Scan(&nTags); err != nil {
			t.Fatalf("tag %s: %v", want.name, err)
		}
		if nTags != 1 {
			t.Errorf("%s tag %q missing (count=%d)", want.name, want.tag, nTags)
		}
	}
}

// TestSeedSensorsSkipsNonEmptyDB locks the count>0 guard: on a database
// that already has sensors (a fresh install where the user created one
// before a restart, or any later boot) SeedSensors must be a no-op —
// no duplicates, no clobbering of existing tuning.
func TestSeedSensorsSkipsNonEmptyDB(t *testing.T) {
	db, err := NewStore(filepath.Join(t.TempDir(), "seed-skip.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
		VALUES ('mine','mine','10.0.0.1',60,3000,90,8,'paused','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("pre-seed: %v", err)
	}

	if err := db.SeedSensors(); err != nil {
		t.Fatalf("SeedSensors: %v", err)
	}

	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM sensors").Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Fatalf("sensors after SeedSensors = %d, want 1 (guard must skip a non-empty Store)", count)
	}
	var intervalS int
	if err := db.QueryRow("SELECT interval_s FROM sensors WHERE id='mine'").Scan(&intervalS); err != nil {
		t.Fatalf("read: %v", err)
	}
	if intervalS != 60 {
		t.Errorf("existing sensor's interval_s = %d, want 60 (must not be clobbered)", intervalS)
	}
}

// A per-row scan error is a real Store failure, not "no tags". The
// old `if rows.Scan(...) == nil` shape would swallow the error and render
// a corrupt row as an empty list — a lie to the operator (a 200 with "no
// tags" where a 500 belongs). With modernc.org/sqlite every value
// storable in the TEXT tag column scans to a string without error (TEXT
// affinity converts numerics to text, and the driver stringifies BLOBs —
// probed live: a BLOB row scans to a string, err=nil), so the failure is
// not data-reachable in a behavioral pin; the contract is pinned by
// source shape: the Scan error must be RETURNED, and
// the swallow-to-empty pattern must be gone.
func TestSensorTagsScanErrorSurfaces(t *testing.T) {
	src, err := os.ReadFile("store.go")
	if err != nil {
		t.Fatalf("read store.go: %v", err)
	}
	body := funcBody(string(src), "func (db *Store) SensorTags")
	if strings.Contains(body, "if rows.Scan(&t) == nil") {
		t.Fatal("SensorTags swallows the per-row scan error (the `if rows.Scan(...) == nil` shape renders a corrupt row as an empty list — a 200 where a 500 belongs)")
	}
	if !strings.Contains(body, "if err := rows.Scan(&t); err != nil {") || !strings.Contains(body, "return nil, err") {
		t.Fatal("SensorTags must return the per-row scan error (a Store failure, not \"no tags\")")
	}
}

// The same contract for the fleet-wide tag-count map — a failed
// read must not render as "the fleet has no tags". Source-shape pin for
// the same reason as TestSensorTagsScanErrorSurfaces (the failure is not
// data-reachable with this driver).
func TestAllTagsScanErrorSurfaces(t *testing.T) {
	src, err := os.ReadFile("store.go")
	if err != nil {
		t.Fatalf("read store.go: %v", err)
	}
	body := funcBody(string(src), "func (db *Store) AllTags")
	if strings.Contains(body, "if rows.Scan(&t, &n) == nil") {
		t.Fatal("AllTags swallows the per-row scan error (the `if rows.Scan(...) == nil` shape rendered a corrupt row as \"the fleet has no tags\")")
	}
	if !strings.Contains(body, "if err := rows.Scan(&t, &n); err != nil {") || !strings.Contains(body, "return nil, err") {
		t.Fatal("AllTags must return the per-row scan error (a Store failure, not \"the fleet has no tags\")")
	}
}

// funcBody returns the source of the named top-level function — the
// source-shape pins read the contract out of the code.
func funcBody(src, sig string) string {
	i := strings.Index(src, sig)
	if i < 0 {
		return ""
	}
	rest := src[i+len(sig):]
	if j := strings.Index(rest, "\nfunc "); j >= 0 {
		return rest[:j]
	}
	return rest
}

// the seed's multi-step writes (two sensors + tags) must run in ONE
// transaction — a mid-seed failure would leave a half-seeded install
// (one demo sensor, no tags), and the count>0 guard would then skip the
// seed on every later boot. A BEFORE-INSERT trigger aborts the SECOND seed row
// (after 'router' has landed), exactly the mid-seed failure shape.
func TestSeedSensorsAtomic(t *testing.T) {
	db, err := NewStore(filepath.Join(t.TempDir(), "seed-atomic.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`CREATE TRIGGER seedblock BEFORE INSERT ON sensors
		FOR EACH ROW WHEN NEW.name = 'server'
		BEGIN SELECT RAISE(ABORT, 'boom'); END`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	defer db.Exec(`DROP TRIGGER IF EXISTS seedblock`)

	if err := db.SeedSensors(); err == nil {
		t.Fatal("SeedSensors with a failing second insert: expected an error")
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM sensors").Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 0 {
		t.Fatalf("sensors after a failed seed = %d, want 0 (the seed must roll back as a unit — a half-seeded install is the defect)", count)
	}
	var nTags int
	if err := db.QueryRow("SELECT COUNT(*) FROM sensor_tags").Scan(&nTags); err != nil {
		t.Fatalf("tag count: %v", err)
	}
	if nTags != 0 {
		t.Fatalf("sensor_tags after a failed seed = %d, want 0", nTags)
	}

	// Recovery: the next boot's seed replays as a unit.
	if _, err := db.Exec(`DROP TRIGGER seedblock`); err != nil {
		t.Fatal(err)
	}
	if err := db.SeedSensors(); err != nil {
		t.Fatalf("replayed SeedSensors: %v", err)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM sensors").Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 2 {
		t.Fatalf("sensors after the replayed seed = %d, want 2", count)
	}
}

// TestSensorStatesForBatches pins SensorStatesFor's chunking and the
// absent-id contract the batched storm re-check depends on: 1,200 ids
// (> InQueryChunk=500) must all come back across the chunks, an id with no
// row must be ABSENT from the map (callers KEEP absent ids — the operator
// still sees the sensor a storm took down), and empty ids → empty map.
func TestSensorStatesForBatches(t *testing.T) {
	db := openTestStore(t)
	now := Now()
	const n = 1200
	placeholders := make([]string, 0, n)
	args := make([]any, 0, n*3)
	for i := 0; i < n; i++ {
		placeholders = append(placeholders, "(?, ?, ?, 30, 1000, 25, 2, ?, 'up', ?)")
		state := "active"
		if i%7 == 0 {
			state = "paused"
		}
		args = append(args, fmt.Sprintf("b%d", i), fmt.Sprintf("b%d", i), "10.0.0.1", state, now)
	}
	if _, err := db.Exec("INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at) VALUES "+
		strings.Join(placeholders, ","), args...); err != nil {
		t.Fatalf("seed: %v", err)
	}
	ids := make([]string, 0, n+1)
	for i := 0; i < n; i++ {
		ids = append(ids, fmt.Sprintf("b%d", i))
	}
	ids = append(ids, "missing")
	got, err := db.SensorStatesFor(context.Background(), ids)
	if err != nil {
		t.Fatalf("SensorStatesFor: %v", err)
	}
	if len(got) != n {
		t.Fatalf("map size = %d, want %d (chunked across >InQueryChunk ids)", len(got), n)
	}
	if _, ok := got["missing"]; ok {
		t.Fatal("absent id must not appear in the map (callers keep absent ids)")
	}
	for i := 0; i < n; i++ {
		want := "active"
		if i%7 == 0 {
			want = "paused"
		}
		if got[fmt.Sprintf("b%d", i)] != want {
			t.Fatalf("b%d state = %q, want %q", i, got[fmt.Sprintf("b%d", i)], want)
		}
	}
	empty, err := db.SensorStatesFor(context.Background(), nil)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty ids: map=%v err=%v, want empty map, nil", empty, err)
	}
}

// ---- consolidated from batch_r_store_test.go ----
// batch_r_store_test.go — batch-R regression pins for internal/store.
// One file per batch; each pin names its DECISIONS slug.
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

// ---- consolidated from batch_s_store_test.go ----
// batch_s_store_test.go — batch-S (NIT batch) regression pins for internal/store.
func TestImmediateTxGoexitRollsBack(t *testing.T) {
	db := openTestStore(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = db.ImmediateTx(context.Background(), func(c *sql.Conn) error {
			runtime.Goexit()
			return nil // unreachable: Goexit unwinds the goroutine
		})
	}()
	<-done // the goroutine died; immediateTx's defers ran before close(done)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.ImmediateTx(ctx, func(c *sql.Conn) error {
		_, err := c.ExecContext(ctx, `INSERT INTO settings (setting_key, value, updated_at) VALUES ('goexit-probe', '1', datetime('now'))`)
		return err
	}); err != nil {
		t.Fatalf("second ImmediateTx after a Goexit wedged: %v", err)
	}
}

// ---- s-maintwin-id-purpose: the store generates the ID and validates purpose ----

// TestInsertMaintWindowIdPurpose: the doc contract promises a caller can
// never collide or backdate an ID — a caller-supplied ID must not be
// honored — and the "validated window" claim must hold at the store
// boundary (the API 400s first; this keeps every caller honest).
func TestInsertMaintWindowIdPurpose(t *testing.T) {
	db := openTestStore(t)
	_, err := db.InsertMaintWindow(context.Background(), MaintWindow{
		ID: "caller-supplied", Label: "x", Repeat: "daily",
		StartMin: 0, DurMin: 30, Purpose: "nonsense",
	})
	if err == nil {
		t.Fatal("bogus purpose accepted at the store boundary")
	}
	if !strings.Contains(err.Error(), "purpose") {
		t.Fatalf("error does not name the purpose gate: %v", err)
	}
	w, err := db.InsertMaintWindow(context.Background(), MaintWindow{
		ID: "caller-supplied", Label: "x", Repeat: "daily", StartMin: 0, DurMin: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	if w.ID == "caller-supplied" {
		t.Fatal("caller-supplied ID honored — the store must generate it")
	}
	if w.Purpose != PurposeMaintenance {
		t.Fatalf("purpose = %q, want the default", w.Purpose)
	}
}

// ---- consolidated from ctx_resources_test.go ----
func TestApplyMaintenanceTxHonorsCancelledCtx(t *testing.T) {
	db := openTestStore(t)
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, state, status)
		VALUES ('s1', 's1', 'http://127.0.0.1:1', 'http', 10, 1000, 10, 2, 'active', 'up')`); err != nil {
		t.Fatalf("seed sensor: %v", err)
	}
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := applyMaintenanceStmts(ctx, tx, true, []string{"s1"}, `["s1"]`); err == nil {
		t.Fatal("applyMaintenanceStmts succeeded with a cancelled context; the Execs must be ctx-aware")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("rollback after aborted transition: %v", err)
	}
	var mode string
	err = db.QueryRow(`SELECT value FROM settings WHERE setting_key = 'maintenance_mode'`).Scan(&mode)
	if err == nil && mode == "1" {
		t.Fatal("aborted transition persisted maintenance_mode=1")
	}
	var state string
	if err := db.QueryRow(`SELECT state FROM sensors WHERE id = 's1'`).Scan(&state); err != nil {
		t.Fatalf("read sensor state: %v", err)
	}
	if state != "active" {
		t.Fatalf("aborted transition changed sensor state to %q, want active", state)
	}
}

// TestDeleteTagReturningRemovesAndLists: DELETE ... RETURNING must remove
// exactly the tag's rows and hand back the sensor ids (the respawn list
// for the probe loops), leaving other tags untouched.
func TestDeleteTagReturningRemovesAndLists(t *testing.T) {
	db := openTestStore(t)
	for _, id := range []string{"a", "b"} {
		if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, state, status)
			VALUES (?, ?, 'http://127.0.0.1:1', 'http', 10, 1000, 10, 2, 'active', 'up')`, id, id); err != nil {
			t.Fatalf("seed sensor %s: %v", id, err)
		}
	}
	if _, err := db.Exec(`INSERT INTO sensor_tags (sensor_id, tag) VALUES ('a','x'), ('b','x'), ('a','y')`); err != nil {
		t.Fatalf("seed tags: %v", err)
	}
	ids, err := db.DeleteTagReturning(context.Background(), "x")
	if err != nil {
		t.Fatalf("DeleteTagReturning: %v", err)
	}
	got := map[string]bool{}
	for _, id := range ids {
		got[id] = true
	}
	if len(ids) != 2 || !got["a"] || !got["b"] {
		t.Fatalf("returned ids = %v, want exactly [a b]", ids)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sensor_tags WHERE tag = 'x'`).Scan(&n); err != nil {
		t.Fatalf("count x: %v", err)
	}
	if n != 0 {
		t.Fatalf("%d 'x' rows remain after delete, want 0", n)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM sensor_tags WHERE tag = 'y'`).Scan(&n); err != nil {
		t.Fatalf("count y: %v", err)
	}
	if n != 1 {
		t.Fatalf("unrelated 'y' tag rows = %d, want 1 (untouched)", n)
	}
}

// TestInitSchemaRefusesNewerVersion: a DB stamped by a NEWER binary
// (user_version > this build's head) would be accepted silently — the
// migration loop is a pure skip, so the server would boot against a
// schema it cannot fully read. It must fail loudly.
func TestInitSchemaRefusesNewerVersion(t *testing.T) {
	db := openTestStore(t)
	if _, err := db.Exec("PRAGMA user_version = " + strconv.Itoa(schemaVersionHead+1)); err != nil {
		t.Fatalf("bump user_version: %v", err)
	}
	err := db.InitSchema()
	if err == nil {
		t.Fatal("InitSchema accepted a DB stamped newer than this binary's schema head")
	}
	if !strings.Contains(err.Error(), "newer than this binary") {
		t.Fatalf("error %q does not explain the version mismatch", err)
	}
}

// TestNewStoreProbeFailureReturnsError: a DSN that sql.Open accepts but
// SELECT 1 rejects (an existing DIRECTORY) must come back as an error —
// the failure path is where a missing db.Close would leak the handle.
// *sql.DB exposes no observable closed state, so the Close
// itself is verified by inspection; this pins the failure path stays a
// clean error.
func TestNewStoreProbeFailureReturnsError(t *testing.T) {
	dir := t.TempDir() // an existing directory: sqlite3_open is lazy, SELECT 1 fails
	if _, err := NewStore(dir); err == nil {
		t.Fatal("NewStore on a directory path: want a probe failure, got success")
	}
}

// ---- consolidated from m11_store_test.go ----
func TestMigration14RolloverBackfill(t *testing.T) {
	dir := t.TempDir()
	st := buildV13Store(t, dir)
	if _, err := st.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
		VALUES ('a', 'a', '127.0.0.1', 30, 1000, 25, 2, 'active', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		st.Close()
		t.Fatalf("seed sensor: %v", err)
	}
	// Expected values are probe-verified on modernc 1.29.1 (2026-12-10):
	// the engine rounds the fraction half-up at the ms position
	// (floor(f*1000 + 0.5) ms), so a fraction >= 999.5ms carries into the
	// next second — want = trunc + carry. The two rollover rows are the
	// discriminating cases: the OLD strftime mix overshot them by ~1s
	// (%s carried to the next minute, %f stayed at 59.999), the new shape
	// lands on the correctly carried value.
	cases := []struct {
		ts       string
		fracNS   int64
		rollover bool
	}{
		{"2026-12-10T09:00:00.000000000Z", 0, false},
		{"2026-12-10T09:00:00.123456789Z", 123456789, false},
		{"2026-12-10T09:00:00.999499999Z", 999499999, false},
		{"2026-12-10T09:00:00.999500000Z", 999500000, false}, // rounds up, no carry past the second
		{"2026-12-10T09:59:59.999999999Z", 999999999, true},  // minute rollover
		{"2026-12-31T23:59:59.999999999Z", 999999999, true},  // hour + day rollover
	}
	for i, c := range cases {
		if _, err := st.Exec(`INSERT INTO probes (sensor_id, ts, rtt_ms) VALUES ('a', ?, 1.0)`, c.ts); err != nil {
			st.Close()
			t.Fatalf("seed probe %d: %v", i, err)
		}
	}
	st.Close()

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
	// probes lost its TEXT ts in the swap — rows are matched by id order
	// (INTEGER PRIMARY KEY, insertion order).
	rows, err := st2.Query(`SELECT id, ts_ms FROM probes ORDER BY id`)
	if err != nil {
		t.Fatalf("read probes: %v", err)
	}
	defer rows.Close()
	var gotTS []int64
	for rows.Next() {
		var id int64
		var tsMS int64
		if err := rows.Scan(&id, &tsMS); err != nil {
			t.Fatalf("scan probe: %v", err)
		}
		gotTS = append(gotTS, tsMS)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	if len(gotTS) != len(cases) {
		t.Fatalf("probe rows after migration = %d, want %d", len(gotTS), len(cases))
	}
	for i, c := range cases {
		tm, err := time.Parse("2006-01-02T15:04:05.000000000Z", c.ts)
		if err != nil {
			t.Fatalf("parse %q: %v", c.ts, err)
		}
		want := tm.UnixMilli()
		if c.fracNS >= 999500000 {
			want++ // half-up carry at ms: floor(f*1000 + 0.5) reaches the next second
		}
		if gotTS[i] != want {
			t.Errorf("ts_ms[%d] (%s) = %d, want %d%s", i, c.ts, gotTS[i], want,
				map[bool]string{true: " — ROLLOVER case: the old strftime mix overshot this by ~1s", false: ""}[c.rollover])
		}
	}
}

func seedMaintenanceSensor(t *testing.T, db *Store, id string) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, state, status)
		VALUES (?, ?, 'http://127.0.0.1:1', 'http', 10, 1000, 10, 2, 'active', 'up')`, id, id); err != nil {
		t.Fatalf("seed %s: %v", id, err)
	}
}

func TestLeaveMaintenanceDoubleLeaveIsNoOp(t *testing.T) {
	db := openTestStore(t)
	seedMaintenanceSensor(t, db, "s1")
	seedMaintenanceSensor(t, db, "s2")
	if _, err := db.EnterMaintenanceWithFreshSnapshot(context.Background()); err != nil {
		t.Fatalf("enter maintenance: %v", err)
	}
	ids1, changed1, err := db.LeaveMaintenanceFromSnapshot(context.Background())
	if err != nil {
		t.Fatalf("first leave: %v", err)
	}
	if !changed1 {
		t.Error("first leave: changed = false, want true (mode was ON)")
	}
	if len(ids1) != 2 {
		t.Errorf("first leave resumed %v, want 2 sensors", ids1)
	}
	// Second leave: the in-tx mode re-check must short-circuit — the
	// winner's resume + snapshot clear stand.
	ids2, changed2, err := db.LeaveMaintenanceFromSnapshot(context.Background())
	if err != nil {
		t.Fatalf("second leave: %v", err)
	}
	if changed2 {
		t.Error("second leave: changed = true, want false (mode already OFF — the double-reset regression is back)")
	}
	if len(ids2) != 0 {
		t.Errorf("second leave resumed %v, want nothing", ids2)
	}
	if got := db.GetSetting("maintenance_mode"); got != "0" {
		t.Errorf("maintenance_mode = %q, want 0", got)
	}
	// A leave with maintenance never on is also a no-op.
	ids3, changed3, err := db.LeaveMaintenanceFromSnapshot(context.Background())
	if err != nil {
		t.Fatalf("third leave: %v", err)
	}
	if changed3 || len(ids3) != 0 {
		t.Errorf("leave with mode OFF: changed=%v ids=%v, want false/empty", changed3, ids3)
	}
}

func TestLeaveMaintenanceConcurrentLeaveRunsOnce(t *testing.T) {
	db := openTestStore(t)
	seedMaintenanceSensor(t, db, "s1")
	seedMaintenanceSensor(t, db, "s2")
	if _, err := db.EnterMaintenanceWithFreshSnapshot(context.Background()); err != nil {
		t.Fatalf("enter maintenance: %v", err)
	}
	// Two concurrent leaves both passed the handler's stale pre-tx read
	// (maintAlreadyOn=true): the txlock pin serializes them, and the
	// in-tx mode re-check must make exactly ONE of them run the
	// transition. Without the re-check both commit a resume and both
	// run ResetAlertStates in the handler.
	var (
		wg      sync.WaitGroup
		start   = make(chan struct{})
		mu      sync.Mutex
		changed = make([]bool, 2)
		ids     = make([][]string, 2)
		errs    = make([]error, 2)
	)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			id, ch, err := db.LeaveMaintenanceFromSnapshot(context.Background())
			mu.Lock()
			ids[i], changed[i], errs[i] = id, ch, err
			mu.Unlock()
		}(i)
	}
	close(start)
	wg.Wait()
	n := 0
	for i := 0; i < 2; i++ {
		if errs[i] != nil {
			t.Fatalf("leave %d: %v", i, errs[i])
		}
		if changed[i] {
			n++
		}
	}
	if n != 1 {
		t.Errorf("changed = %v (ids %v, %v), want exactly one transition to run", changed, ids[0], ids[1])
	}
	if got := db.GetSetting("maintenance_mode"); got != "0" {
		t.Errorf("maintenance_mode = %q, want 0", got)
	}
	for _, id := range []string{"s1", "s2"} {
		var state string
		if err := db.QueryRow(`SELECT state FROM sensors WHERE id = ?`, id).Scan(&state); err != nil {
			t.Fatalf("sensor %s: %v", id, err)
		}
		if state != "active" {
			t.Errorf("sensor %s state = %q, want active (the resume must land)", id, state)
		}
	}
}

func TestM11StoreReadOnlyTempStoreAndPoolCap(t *testing.T) {
	// Fixture through the PRODUCTION code path (house rule for RO pins).
	dir := t.TempDir()
	src := filepath.Join(dir, "pulsemon.db")
	s, err := NewStore(src)
	if err != nil {
		t.Fatalf("NewStore fixture: %v", err)
	}
	if err := s.InitSchema(); err != nil {
		t.Fatalf("InitSchema fixture: %v", err)
	}
	if err := s.SetSetting("max_version_seen", "v1.2.8"); err != nil {
		t.Fatalf("seed: %v", err)
	}
	s.Close()

	ro, err := NewStoreReadOnly(src)
	if err != nil {
		t.Fatalf("NewStoreReadOnly: %v", err)
	}
	defer ro.Close()

	var ts int
	if err := ro.QueryRow("PRAGMA temp_store").Scan(&ts); err != nil {
		t.Fatalf("PRAGMA temp_store: %v", err)
	}
	if ts != 2 {
		t.Errorf("PRAGMA temp_store = %d, want 2 (MEMORY) — a sorter on the RO handle would spill to a temp dir the read-only context may not have", ts)
	}
	if n := ro.Stats().MaxOpenConnections; n != 2 {
		t.Errorf("RO pool MaxOpenConnections = %d, want 2 (a stuck/leaked healthz reader must not grow fds without bound)", n)
	}
	// Positive control: the extra pragma did not break the read path.
	if got := ro.GetSetting("max_version_seen"); got != "v1.2.8" {
		t.Errorf("GetSetting = %q, want v1.2.8 (reads must survive the temp_store DSN)", got)
	}
}

func TestSqliteBusySnapshotNamedConstant(t *testing.T) {
	if sqliteBusySnapshot != 517 {
		t.Fatalf("sqliteBusySnapshot = %d, want 517 (SQLITE_BUSY_SNAPSHOT — the retry check lost its meaning)", sqliteBusySnapshot)
	}
}

// ---- consolidated from maj_store_test.go ----
// maj_store_test.go — MAJ batch regression pins (external review).
// One file per batch; each finding's pin names its DECISIONS slug.
func TestSensorProbeConfigsForCarriesCheckColumns(t *testing.T) {
	db, err := NewStore(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, expected_statuses, body_contains, body_not_contains, dns_server, dns_name, dns_type, dns_expected, state, status, created_at)
		VALUES ('c1', 'c1', 'example.com', 'dns', 15, 1000, 10, 10, 5, '', '', '', '192.0.2.53', 'example.com', 'A', 'example.com', 'active', 'up', '2026-01-01T00:00:00Z'),
		       ('c2', 'c2', 'http://192.0.2.1/', 'http', 15, 1000, 10, 10, 5, '401', 'ok', 'err', '', '', '', '', 'active', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	cfgs, err := db.SensorProbeConfigsFor(context.Background(), []string{"c1", "c2"})
	if err != nil {
		t.Fatal(err)
	}
	d := cfgs["c1"]
	if d.DNSServer != "192.0.2.53" || d.DNSName != "example.com" || d.DNSType != "A" || d.DNSExpected != "example.com" {
		t.Fatalf("dns config columns lost: %+v", d)
	}
	h := cfgs["c2"]
	if h.ExpectedStatuses != "401" || h.BodyContains != "ok" || h.BodyNotContains != "err" {
		t.Fatalf("http check columns lost: %+v", h)
	}
}

// ---- consolidated from sensor_count_test.go ----
func TestSensorCountExcludesDeletingRows(t *testing.T) {
	s, err := NewStore(filepath.Join(t.TempDir(), "pulsemon.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer s.Close() // Windows TempDir cleanup cannot unlink an open DB file
	if err := s.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	seed := func(name, state string) {
		t.Helper()
		if _, err := s.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
			VALUES (?, ?, ?, 60, 1000, 25, 2, ?, 'up', ?)`, NewID(), name, "127.0.0.1", state, Now()); err != nil {
			t.Fatalf("seed %s (%s): %v", name, state, err)
		}
	}
	seed("live-a", "active")
	seed("live-b", "active")
	seed("half-deleted", "deleting")

	got, err := s.SensorCount()
	if err != nil {
		t.Fatalf("SensorCount: %v", err)
	}
	if got != 2 {
		t.Fatalf("SensorCount = %d, want 2 (deleting rows excluded)", got)
	}
}

// ---- consolidated from sensor_sk_seq_test.go ----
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
