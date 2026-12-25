package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestDSNPragmaOrderPinsBusyTimeoutFirst(t *testing.T) {
	dsn := dsnWithPragmas("file:/tmp/x.db", 15000, -8000)
	bt := strings.Index(dsn, "busy_timeout(15000)")
	wal := strings.Index(dsn, "journal_mode(WAL)")
	if bt < 0 || wal < 0 {
		t.Fatalf("DSN missing busy_timeout/journal_mode: %s", dsn)
	}
	if bt > wal {
		t.Fatalf("busy_timeout (offset %d) must precede journal_mode(WAL) (offset %d) — the driver runs _pragma params in order and journal_mode is the only one that writes", bt, wal)
	}
	for _, want := range []string{
		"foreign_keys(1)",
		"synchronous(NORMAL)",
		"temp_store(MEMORY)",
		"journal_size_limit(67108864)",
		"cache_size(-8000)",
	} {
		if !strings.Contains(dsn, want) {
			t.Errorf("DSN missing %s: %s", want, dsn)
		}
	}
}

// TestPragmasReachEveryPooledConnection is the functional side of the DSN
// pin: the pragmas must be in effect on a connection drawn from the pool
// (not just present in the DSN string). temp_store(MEMORY) matters in the
// FROM-scratch container (no /tmp, non-writable / — a temp B-tree spill
// would fail with SQLITE_CANTOPEN); journal_size_limit bounds the WAL
// after large deletes instead of pinning hundreds of MB on disk;
// cache_size keeps the warmStats 24h-window read from churning the
// default 2 MiB page cache.
//
// Read-back contract (verified against this driver): PRAGMA temp_store
// returns the C enum — 0=DEFAULT (the compile-time default, FILE in
// modernc), 1=FILE, 2=MEMORY. With the DSN pragma set it reads 2; with
// the pragma removed it reads 0, so the assertion discriminates.
func TestPragmasReachEveryPooledConnection(t *testing.T) {
	st, err := NewStore(filepath.Join(t.TempDir(), "tune.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer st.Close()
	if err := st.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	var tempStore int
	if err := st.QueryRow(`PRAGMA temp_store`).Scan(&tempStore); err != nil {
		t.Fatalf("PRAGMA temp_store: %v", err)
	}
	if tempStore != 2 {
		t.Errorf("temp_store = %d, want 2 (MEMORY) — the scratch container has no /tmp; a temp B-tree spill must not hit disk (0 = the compile-time FILE default)", tempStore)
	}
	var walLimit int
	if err := st.QueryRow(`PRAGMA journal_size_limit`).Scan(&walLimit); err != nil {
		t.Fatalf("PRAGMA journal_size_limit: %v", err)
	}
	if walLimit != 67108864 {
		t.Errorf("journal_size_limit = %d, want 67108864 (64 MiB) — an unbounded WAL stays at its post-purge high-water mark for the process lifetime", walLimit)
	}
	var cache int
	if err := st.QueryRow(`PRAGMA cache_size`).Scan(&cache); err != nil {
		t.Fatalf("PRAGMA cache_size: %v", err)
	}
	if cache != -8000 {
		t.Errorf("cache_size = %d, want -8000 (8 MiB, in KiB)", cache)
	}
}

// TestPragmasReachProbeHandle pins the same contract on the second handle:
// the probe-write pool opens its OWN connection from the same
// dsnWithPragmas output, so temp_store(MEMORY) must reach it too — a
// probe-path query that spills a temp B-tree in the container would
// otherwise fail on the write handle even though the main pool is fine.
func TestPragmasReachProbeHandle(t *testing.T) {
	st, err := NewStore(filepath.Join(t.TempDir(), "tune-probe.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer st.Close()
	if err := st.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	var tempStore int
	err = st.ProbeImmediateTx(context.Background(), func(c *sql.Conn) error {
		return c.QueryRowContext(context.Background(), `PRAGMA temp_store`).Scan(&tempStore)
	})
	if err != nil {
		t.Fatalf("ProbeImmediateTx: %v", err)
	}
	if tempStore != 2 {
		t.Errorf("probe handle temp_store = %d, want 2 (MEMORY)", tempStore)
	}
}

// indexColumns returns a named index's columns in index order.
func indexColumns(t *testing.T, db *Store, name string) []string {
	t.Helper()
	rows, err := db.Query("SELECT name FROM pragma_index_info('" + name + "') ORDER BY seqno")
	if err != nil {
		t.Fatalf("pragma_index_info(%s): %v", name, err)
	}
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatalf("scan index column: %v", err)
		}
		cols = append(cols, c)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("index info ended early: %v", err)
	}
	return cols
}

func indexExists(t *testing.T, db *Store, name string) bool {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, name).Scan(&n); err != nil {
		t.Fatalf("index exists check: %v", err)
	}
	return n == 1
}

// TestProbesIndexCoveringFresh pins the fresh-DB shape after migration 14:
// the probes read path (warmStats Phase 1/2, recentFromDB, /history)
// selects (sk, ts_ms, rtt_ms, manual), so the index must COVER that list —
// the TEXT-era (sensor_id, ts) indexes forced both a column decode and a
// random table B-tree lookup per row. The old index names must be gone
// (two equivalent indexes double every probe INSERT), and the planner must
// serve the warm-stats query from the covering index.
func TestProbesIndexCoveringFresh(t *testing.T) {
	db := openTestStore(t)

	want := []string{"sk", "ts_ms", "rtt_ms", "manual"}
	got := indexColumns(t, db, "idx_probes_cov")
	if len(got) != len(want) {
		t.Fatalf("idx_probes_cov columns = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("idx_probes_cov column %d = %q, want %q (the SELECT list must be the index prefix, in order)", i, got[i], want[i])
		}
	}
	for _, dead := range []string{"idx_probes_sensor_ts", "idx_probes_sensor_ts_cov"} {
		if indexExists(t, db, dead) {
			t.Errorf("TEXT-era index %s is still present — it duplicates the covering index and doubles every probe INSERT", dead)
		}
	}

	// Seed rows so the planner has stats to choose the index (an empty
	// table makes it prefer the trivial empty scan). The sensor row must
	// exist first: the probes FK (foreign_keys=1 on every DSN) rejects
	// orphan probe rows. sk is NULL here — the autogen trigger assigns it.
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
		VALUES ('s1', 's1', '10.0.0.1', 30, 1000, 25, 2, 'active', 'up', ?)`, Now()); err != nil {
		t.Fatalf("seed sensor: %v", err)
	}
	for i := 0; i < 200; i++ {
		if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms, manual)
			VALUES ((SELECT sk FROM sensors WHERE id = 's1'), ?, ?, 0)`,
			time.Now().UTC().Add(-time.Duration(86400-i)*time.Second).UnixMilli(), 5.0+float64(i%50)); err != nil {
			t.Fatalf("seed probe row: %v", err)
		}
	}
	// EXPLAIN QUERY PLAN is a top-level statement (it cannot be nested in
	// a subquery): run it raw and collect the detail column.
	rows, err := db.Query(`EXPLAIN QUERY PLAN
		SELECT sk, ts_ms, rtt_ms, manual FROM probes
		WHERE sk = (SELECT sk FROM sensors WHERE id = 's1') AND ts_ms >= ? ORDER BY sk, ts_ms`,
		time.Now().UTC().Add(-time.Hour).UnixMilli())
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN: %v", err)
	}
	defer rows.Close()
	var detail string
	for rows.Next() {
		var id, parent, notused int
		var d string
		if err := rows.Scan(&id, &parent, &notused, &d); err != nil {
			t.Fatalf("scan EQP row: %v", err)
		}
		detail += d + " | "
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("EQP ended early: %v", err)
	}
	if !strings.Contains(detail, "COVERING INDEX") || !strings.Contains(detail, "idx_probes_cov") {
		t.Errorf("the warm-stats query is not served by the covering index: %q", detail)
	}
}

// The pre-migration-14 version of this file pinned migration 13's replay
// (old index -> covering index on the TEXT layout). That replay is no
// longer reachable on a fresh DB — migration 14 supersedes the layout —
// and the v13->v14 upgrade path is pinned by TestMigration14UpgradesV13ToV14
// in probes_int_schema_test.go.

// ---- consolidated from db_writepool_test.go ----
func TestConcurrentProbeWritesDoNotBusy(t *testing.T) {
	db, err := NewStore(filepath.Join(t.TempDir(), "writepool.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	const nSensors = 24
	for i := 0; i < nSensors; i++ {
		id := fmt.Sprintf("w%d", i)
		if _, err := db.Exec(`INSERT INTO sensors (id,name,target,interval_s,timeout_ms,loss_warn,down_after,state,status,created_at)
			VALUES (?,?,?,5,1000,25,2,'active','up','2026-01-01T00:00:00Z')`, id, id, "127.0.0.1"); err != nil {
			t.Fatalf("insert sensor: %v", err)
		}
	}

	// Lock-holder: a goroutine grabs the exclusive SQLite write lock with an
	// uncommitted write and holds it for 400ms, then releases it. Writers that
	// land inside that window block on the write lock; busy_timeout(15000) makes
	// them WAIT (400ms << 15s) and then succeed — zero errors. (Holding the lock
	// for the whole test would keep it past the 15s busy timeout and legitimately
	// fail — that is NOT the production pattern, where no single write holds the
	// lock for seconds.)
	lockReleased := make(chan struct{})
	go func() {
		defer close(lockReleased)
		hx, err := db.Begin()
		if err != nil {
			t.Errorf("begin lock-holder: %v", err)
			return
		}
		if _, err := hx.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = 'w0'), ?, 5.0)",
			time.Now().UTC().UnixMilli()); err != nil {
			_ = hx.Rollback()
			t.Errorf("lock-holder write: %v", err)
			return
		}
		time.Sleep(400 * time.Millisecond)
		if err := hx.Commit(); err != nil {
			_ = hx.Rollback()
			t.Errorf("lock-holder commit: %v", err)
		}
	}()

	var wg sync.WaitGroup
	var mu sync.Mutex
	var errCount int
	const workers = 12
	const iters = 40
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(seed int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				id := fmt.Sprintf("w%d", (seed+i)%nSensors)
				ts := time.Now().UTC().UnixMilli()
				if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?)", id, ts, "10.5"); err != nil {
					mu.Lock()
					errCount++
					mu.Unlock()
					t.Errorf("insert probe: %v", err)
					return
				}
				if _, err := db.Exec("UPDATE sensors SET status=? WHERE id=?", "up", id); err != nil {
					mu.Lock()
					errCount++
					mu.Unlock()
					t.Errorf("update sensor: %v", err)
					return
				}
				if i%10 == 0 {
					if err := db.SetSensorTags(id, []string{"a", "b"}); err != nil {
						mu.Lock()
						errCount++
						mu.Unlock()
						t.Errorf("set tags (tx path): %v", err)
						return
					}
				}
			}
		}(w)
	}
	wg.Wait()
	// Wait for the lock-holder to commit so its row is durable and the
	// exclusive write lock is released before we assert on the row count.
	<-lockReleased

	if errCount > 0 {
		t.Fatalf("%d write errors under MaxOpenConns(10)+WAL+busy_timeout with an active write-lock holder — expected 0 "+
			"(writes serialize at the SQLite layer; busy_timeout makes blocked writers wait, not fail)", errCount)
	}
	// All writer inserts landed, plus exactly the one lock-holder row.
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM probes").Scan(&n); err != nil {
		t.Fatalf("count probes: %v", err)
	}
	if want := workers*iters + 1; n != want {
		t.Fatalf("probes = %d, want %d (some writes lost)", n, want)
	}

	// Pool drains: a query after the burst completes promptly.
	done := make(chan error, 1)
	go func() {
		// Scan, not .Err(): Row.Err does NOT close the row, which leaks the
		// pooled connection past db.Close() (the file stays open — Windows
		// then cannot delete the TempDir).
		var one int
		done <- db.QueryRow("SELECT 1").Scan(&one)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("post-burst query: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("post-burst query timed out (pool exhausted)")
	}
}

// TestMaxOpenConnsOneSelfDeadlocksOnNestedQuery is the deterministic rebuttal
// to the proposed "fix" (db.SetMaxOpenConns(1)). A single pooled connection
// self-deadlocks on any nested query while iterating rows.Next(): the outer
// cursor holds the ONLY connection, so the nested query blocks forever waiting
// for a connection that will never be released. This is the historical
// production bug the current SetMaxOpenConns(10) config prevents. The test
// runs the identical nested-query pattern under MaxOpenConns(1) (expect a
// deadlock, asserted via a deadline) and under MaxOpenConns(10) (expect it to
// complete), so "do not drop to 1" is settled by evidence, not debate.
func TestMaxOpenConnsOneSelfDeadlocksOnNestedQuery(t *testing.T) {
	seed := func(t *testing.T, maxConns int) (*sql.DB, func()) {
		t.Helper()
		db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "oneconn.db"))
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		db.SetMaxOpenConns(maxConns)
		if _, err := db.Exec("CREATE TABLE x (id INTEGER)"); err != nil {
			t.Fatalf("create: %v", err)
		}
		for i := 0; i < 5; i++ {
			if _, err := db.Exec("INSERT INTO x VALUES (?)", i); err != nil {
				t.Fatalf("insert: %v", err)
			}
		}
		return db, func() { db.Close() }
	}

	// MaxOpenConns(1): the cursor holds the only connection; the nested query
	// must block (self-deadlock). Assert the block with a deadline.
	db1, close1 := seed(t, 1)
	rows, err := db1.Query("SELECT id FROM x")
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if !rows.Next() {
		rows.Close()
		close1()
		t.Fatal("no rows")
	}
	done := make(chan error, 1)
	go func() {
		var n int
		done <- db1.QueryRow("SELECT COUNT(*) FROM x").Scan(&n)
	}()
	select {
	case <-done:
		rows.Close()
		close1()
		t.Fatal("nested query COMPLETED under MaxOpenConns(1) — expected a self-deadlock (this is why the pool must not be 1)")
	case <-time.After(2 * time.Second):
		// Expected: the nested query is still blocked on the exhausted pool.
	}
	rows.Close()
	// Once the cursor releases the connection, the pool is usable again.
	var n int
	if err := db1.QueryRow("SELECT COUNT(*) FROM x").Scan(&n); err != nil {
		t.Fatalf("post-close query: %v", err)
	}
	if n != 5 {
		t.Errorf("count = %d, want 5", n)
	}
	close1()

	// Control: the SAME nested-query pattern under MaxOpenConns(10) completes,
	// because the cursor and the nested query use different pooled connections.
	db10, close10 := seed(t, 10)
	r10, err := db10.Query("SELECT id FROM x")
	if err != nil {
		t.Fatalf("query(10): %v", err)
	}
	if !r10.Next() {
		r10.Close()
		close10()
		t.Fatal("no rows (10)")
	}
	if err := db10.QueryRow("SELECT COUNT(*) FROM x").Scan(&n); err != nil {
		t.Fatalf("nested query under MaxOpenConns(10) failed: %v", err)
	}
	r10.Close()
	close10()
}

// ---- consolidated from probe_handle_test.go ----
func TestProbeHandleCarriesCappedBusyTimeout(t *testing.T) {
	old := ProbeWriteTimeout
	ProbeWriteTimeout = 1234 * time.Millisecond
	defer func() { ProbeWriteTimeout = old }()

	st, err := NewStore(filepath.Join(t.TempDir(), "cap.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer st.Close()

	var probeMs int
	err = st.ProbeImmediateTx(context.Background(), func(c *sql.Conn) error {
		return c.QueryRowContext(context.Background(), `PRAGMA busy_timeout`).Scan(&probeMs)
	})
	if err != nil {
		t.Fatalf("ProbeImmediateTx: %v", err)
	}
	if probeMs != 1234 {
		t.Fatalf("probe handle busy_timeout = %d ms, want 1234 (the ProbeWriteTimeout seam must reach the driver)", probeMs)
	}

	var mainMs int
	if err := st.QueryRow(`PRAGMA busy_timeout`).Scan(&mainMs); err != nil {
		t.Fatalf("main pool pragma: %v", err)
	}
	if mainMs != 15000 {
		t.Fatalf("main pool busy_timeout = %d ms, want 15000 (the tuned knob must not move)", mainMs)
	}
}
