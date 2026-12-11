package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSensorTagsFor locks the batched tag fetch: one query returns every
// sensor's sorted tags, comma-containing tags survive intact (the reason
// this uses an IN-list instead of GROUP_CONCAT), and empty input is safe.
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
