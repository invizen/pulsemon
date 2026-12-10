package store

// m11 regression pins (docs/DECISIONS.md → m11-store-concurrency-edges):
//
//  1. Migration 14's ts backfill must carry correctly at minute/hour
//     rollovers — the old strftime('%s')*1000 + SUBSTR(strftime('%f'),4)
//     mix OVERSHOT ~1s at X:59:59.999999999 (%s carries, %f doesn't;
//     probe-verified on modernc 1.29.1), while being equivalent at every
//     intra-second fraction. The unixepoch(ts,'subsec')*1000 shape fixes
//     the rollover and keeps the intra-second equivalence.
//  2. LeaveMaintenanceFromSnapshot re-checks the mode flag IN-TX (the
//     symmetric mirror of the enter path): a concurrent second leave is a
//     no-op (changed=false), so the handler never double-runs
//     ResetAlertStates — which would push every down sensor's re-alert
//     timer a full realert_min cycle forward.
//  3. NewStoreReadOnly carries temp_store(MEMORY) + a pool cap: a
//     FROM-scratch reader must not spill sorters to a temp dir the
//     read-only context may not have, nor let a stuck reader grow fds
//     without bound.
//  4. The BUSY_SNAPSHOT retry check uses the named constant, not a bare
//     magic number (the driver package does not export the code).

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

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
