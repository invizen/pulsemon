package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func seedSensors(t *testing.T, st *Store, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		_, err := st.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
			VALUES (?, ?, '10.0.0.1', 30, 1000, 25, 2, 'active', 'up', ?)`,
			fmt.Sprintf("s%05d", i), fmt.Sprintf("sensor-%05d", i), Now())
		if err != nil {
			t.Fatalf("seed sensor %d: %v", i, err)
		}
	}
}

// walSize returns the -wal file's size in bytes; -1 when it does not exist.
func walSize(path string) int64 {
	fi, err := os.Stat(path + "-wal")
	if err != nil {
		return -1
	}
	return fi.Size()
}

// TestStoreHygieneWALTruncatedOnTick is the behavioral pin for the periodic
// half of the fix: with a short interval, the background loop's
// wal_checkpoint(TRUNCATE) must reset the -wal file to zero bytes. Without
// the tick (the pre-fix shape), the file stays at its post-write high-water
// mark — journal_size_limit(64 MiB) is far above these writes and passive
// autocheckpointing does not shrink the file, so the assertion is
// discriminating.
func TestStoreHygieneWALTruncatedOnTick(t *testing.T) {
	old := sqliteHygieneInterval
	sqliteHygieneInterval = 50 * time.Millisecond
	t.Cleanup(func() { sqliteHygieneInterval = old })

	path := filepath.Join(t.TempDir(), "hygiene-tick.db")
	st, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer st.Close()
	// The 50ms tick can race InitSchema's migration writes: a TRUNCATE
	// checkpoint on another connection blocks a read->write migration
	// upgrade with a non-retryable SQLITE_BUSY (busy_timeout does not
	// cover upgrade conflicts). Retry the whole InitSchema on BUSY —
	// setup robustness only; the truncation assertion below is untouched.
	// Seen under parallel CI jobs; production's first tick is 15min out
	// (windows-triage-wave-2).
	var schemaErr error
	for attempt := 0; attempt < 10; attempt++ {
		schemaErr = st.InitSchema()
		if schemaErr == nil || !strings.Contains(schemaErr.Error(), "SQLITE_BUSY") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if schemaErr != nil {
		t.Fatalf("InitSchema: %v", schemaErr)
	}
	seedSensors(t, st, 2000)

	// Poll for the truncation: the first tick after the last write resets
	// the file; the deadline absorbs -race slowdown and lock contention.
	deadline := time.Now().Add(30 * time.Second)
	size := walSize(path)
	for time.Now().Before(deadline) && size != 0 {
		time.Sleep(50 * time.Millisecond)
		size = walSize(path)
	}
	if size != 0 {
		t.Fatalf("-wal size = %d after hygiene ticks, want 0 — the periodic wal_checkpoint(TRUNCATE) did not run (or did not truncate)", size)
	}
}

// TestStoreHygieneFinalPassTruncatesWAL pins the Close-path mechanism: with
// the default (15 min) interval no tick fires inside the test window, so a
// zeroed -wal after calling finalSQLiteHygiene directly can only have come
// from that pass. The wiring (Close calls it) is pinned separately by
// TestStoreHygieneWiringSourceShape — checking -wal after Close would NOT
// discriminate: closing the last connection removes the sidecar files.
func TestStoreHygieneFinalPassTruncatesWAL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hygiene-final.db")
	st, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer st.Close()
	if err := st.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	seedSensors(t, st, 500)
	if s := walSize(path); s <= 0 {
		t.Fatalf("seed left -wal at %d bytes, want > 0 (test precondition)", s)
	}
	st.finalSQLiteHygiene()
	if s := walSize(path); s != 0 {
		t.Fatalf("-wal size = %d after finalSQLiteHygiene, want 0", s)
	}
}

// TestProbeHandleCacheSizeTrimmed pins the per-handle cache split: the main
// pool keeps -8000 (8 MiB — warmStats window reads), the write-only probe
// handle drops to -2000 (2 MiB). Read back on both handles.
func TestProbeHandleCacheSizeTrimmed(t *testing.T) {
	st, err := NewStore(filepath.Join(t.TempDir(), "hygiene-cache.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer st.Close()
	if err := st.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	var mainCache int
	if err := st.QueryRow(`PRAGMA cache_size`).Scan(&mainCache); err != nil {
		t.Fatalf("PRAGMA cache_size (main): %v", err)
	}
	if mainCache != -8000 {
		t.Errorf("main handle cache_size = %d, want -8000 (8 MiB, in KiB)", mainCache)
	}
	var probeCache int
	err = st.ProbeImmediateTx(context.Background(), func(c *sql.Conn) error {
		return c.QueryRowContext(context.Background(), `PRAGMA cache_size`).Scan(&probeCache)
	})
	if err != nil {
		t.Fatalf("ProbeImmediateTx: %v", err)
	}
	if probeCache != -2000 {
		t.Errorf("probe handle cache_size = %d, want -2000 (2 MiB, in KiB)", probeCache)
	}
}

// storeFuncBody returns the source of one function (signature line through
// its closing brace) for source-shape pins.
func storeFuncBody(t *testing.T, src, sig string) string {
	t.Helper()
	i := strings.Index(src, sig)
	if i < 0 {
		t.Fatalf("signature %q not found in store.go", sig)
	}
	j := strings.Index(src[i:], "\n}\n")
	if j < 0 {
		t.Fatalf("no function body end found for %q", sig)
	}
	return src[i : i+j]
}

func readStoreSource(t *testing.T) string {
	t.Helper()
	src, err := os.ReadFile("store.go")
	if err != nil {
		t.Fatalf("read store.go: %v", err)
	}
	// Windows autocrlf checkouts turn every line into ...\r\n, which breaks
	// line-anchored slicing ("\n}\n") in storeFuncBody; normalize before
	// slicing (the 7799210 class — windows-triage-wave-2).
	return strings.ReplaceAll(string(src), "\r\n", "\n")
}

// TestStoreHygieneWiringSourceShape pins the wiring the behavioral tests
// cannot reach: NewStore must start the loop, Close must cancel it and run
// the bounded final pass BEFORE closing the handles, and the pass must issue
// both pragmas.
func TestStoreHygieneWiringSourceShape(t *testing.T) {
	src := readStoreSource(t)

	if !strings.Contains(src, "go s.runSQLiteHygieneLoop(hctx)") {
		t.Error("NewStore does not start the hygiene loop (want `go s.runSQLiteHygieneLoop(hctx)`)")
	}

	closeBody := storeFuncBody(t, src, "func (db *Store) Close() error {")
	if !strings.Contains(closeBody, "db.hygieneCancel()") {
		t.Error("Close does not cancel the hygiene loop (want db.hygieneCancel())")
	}
	iFinal := strings.Index(closeBody, "db.finalSQLiteHygiene()")
	iJoin := strings.Index(closeBody, "errors.Join(")
	if iFinal < 0 {
		t.Error("Close does not run the final hygiene pass (want db.finalSQLiteHygiene())")
	} else if iJoin >= 0 && iFinal > iJoin {
		t.Error("Close runs the final hygiene pass AFTER closing the handles — it must run while the pool is still open")
	}

	passBody := storeFuncBody(t, src, "func (db *Store) sqliteHygienePass(ctx context.Context) {")
	if !strings.Contains(passBody, "sqliteHygieneOnConn(") {
		t.Error("sqliteHygienePass does not run the pass on a dedicated connection (want sqliteHygieneOnConn(...)) — the main-pool form parks the full 15s DSN busy_timeout against held readers (R1 follow-up 5a)")
	}
	if !strings.Contains(passBody, "hygieneAcquireTimeout") {
		t.Error("sqliteHygienePass does not bound its pool acquisition (want hygieneAcquireTimeout — a saturated pool must skip, not park; R1 follow-up 5b)")
	}
	onConnBody := storeFuncBody(t, src, "func sqliteHygieneOnConn(ctx context.Context, conn *sql.Conn, busyMs int) {")
	if !strings.Contains(onConnBody, "PRAGMA optimize") {
		t.Error("sqliteHygieneOnConn does not issue PRAGMA optimize")
	}
	if !strings.Contains(onConnBody, "PRAGMA wal_checkpoint(TRUNCATE)") {
		t.Error("sqliteHygieneOnConn does not issue wal_checkpoint(TRUNCATE)")
	}
	if !strings.Contains(onConnBody, "PRAGMA busy_timeout=") {
		t.Error("sqliteHygieneOnConn does not set/restore busy_timeout — a leftover short timeout would degrade later writers on the pooled connection (R1 follow-up 5a)")
	}
	if !strings.Contains(onConnBody, "mainDSNBusyMs") {
		t.Error("sqliteHygieneOnConn does not RESTORE the busy_timeout to mainDSNBusyMs — the connection returns to the pool carrying the short pass timeout")
	}
	finalBody := storeFuncBody(t, src, "func (db *Store) finalSQLiteHygiene() {")
	if !strings.Contains(finalBody, "hygieneAcquireTimeout") {
		t.Error("finalSQLiteHygiene does not bound its pool acquisition (want hygieneAcquireTimeout — measured 30.0s parked behind a saturated pool; R1 follow-up 5b)")
	}
}

// TestStoreConnMaxIdleTimeFiveMinutes pins the idle-reaping change: every
// parked idle connection pins its 8 MiB cache, so the main pool must reap
// idle conns after 5 minutes. The probe handle deliberately keeps 0 (a
// single always-hot writer) and is not pinned here.
func TestStoreConnMaxIdleTimeFiveMinutes(t *testing.T) {
	src := readStoreSource(t)
	if !strings.Contains(src, "db.SetConnMaxIdleTime(5 * time.Minute)") {
		t.Error("main pool does not reap idle conns (want db.SetConnMaxIdleTime(5 * time.Minute) in NewStore)")
	}
}

// TestStoreDoubleCloseSafe pins that Close is safe twice on a NewStore store
// (the hygieneCancel path runs twice: the second final pass finds a closed
// pool and returns; sql.DB.Close is idempotent).
func TestStoreDoubleCloseSafe(t *testing.T) {
	st, err := NewStore(filepath.Join(t.TempDir(), "hygiene-double.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := st.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

// TestStoreCloseBoundedWithHeldReaders pins R1 follow-up concern 5b
// (behavioral, not source-shape): Close's final hygiene pass must not park
// behind a SATURATED pool. Measured on the gate box pre-fix: 30.0s —
// Conn(ctx) waiting for a free connection while all MaxOpenConns were in
// use. With the bounded acquisition budget the final pass skips and Close
// returns promptly. The held readers also hold WAL read marks, so even a
// pass that got a connection could not TRUNCATE — the shape R1 reproduced.
func TestStoreCloseBoundedWithHeldReaders(t *testing.T) {
	st, err := NewStore(filepath.Join(t.TempDir(), "hygiene-close-bounded.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := st.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	// Saturate the main pool: one held read transaction per connection.
	// SELECTs (not INSERTs) — concurrent write transactions would serialize
	// on the write lock and stall the TEST, not just the hygiene pass.
	var txs []*sql.Tx
	for i := 0; i < 10; i++ { // MaxOpenConns is 10 (NewStore)
		tx, err := st.Begin()
		if err != nil {
			t.Fatalf("Begin %d: %v", i, err)
		}
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM sensors`).Scan(&n); err != nil {
			t.Fatalf("held read %d: %v", i, err)
		}
		txs = append(txs, tx)
	}
	start := time.Now()
	closeErr := st.Close()
	elapsed := time.Since(start)
	for _, tx := range txs {
		tx.Rollback() // pool is closed; errors here are expected and ignored
	}
	if closeErr != nil {
		t.Errorf("Close: %v", closeErr)
	}
	if elapsed >= 5*time.Second {
		t.Fatalf("Close took %v with a saturated pool + held readers, want < 5s (R1 follow-up 5b: the final pass must skip its acquisition, not park 30s)", elapsed)
	}
}

// ctxTestDriver is a minimal database/sql driver that HONORS expired
// contexts (ExecContext/QueryContext check ctx.Err() first).
// The pinned modernc v1.29.1 does NOT (probe-verified 2026-12-14: an
// expired-ctx Exec runs anyway; v1.64.0 rejects) — the pin below must not
// depend on that leniency, so it exercises the restore contract against a
// driver that enforces the documented ExecContext semantics.
type ctxTestDriver struct{}

type ctxTestConn struct{ busyMs int }

func (ctxTestDriver) Open(string) (driver.Conn, error) { return &ctxTestConn{}, nil }

func (c *ctxTestConn) ExecContext(ctx context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if v, err := parseBusyTimeoutSet(query); err == nil {
		c.busyMs = v
	}
	return ctxTestResult{}, nil
}

func (c *ctxTestConn) QueryContext(ctx context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(query) == "PRAGMA busy_timeout" {
		return &ctxTestRows{val: strconv.Itoa(c.busyMs)}, nil
	}
	return nil, fmt.Errorf("ctxtest: unexpected query %q", query)
}

func (c *ctxTestConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("ctxtest: unsupported")
}
func (c *ctxTestConn) Close() error              { return nil }
func (c *ctxTestConn) Begin() (driver.Tx, error) { return nil, errors.New("ctxtest: unsupported") }

type ctxTestResult struct{}

func (ctxTestResult) LastInsertId() (int64, error) { return 0, nil }
func (ctxTestResult) RowsAffected() (int64, error) { return 0, nil }

type ctxTestRows struct {
	val  string
	done bool
}

func (r *ctxTestRows) Columns() []string { return []string{"busy_timeout"} }
func (r *ctxTestRows) Close() error      { return nil }
func (r *ctxTestRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	dest[0] = r.val
	r.done = true
	return nil
}

func parseBusyTimeoutSet(query string) (int, error) {
	f := strings.Fields(query)
	if len(f) != 2 || f[0] != "PRAGMA" || !strings.HasPrefix(f[1], "busy_timeout=") {
		return 0, errors.New("ctxtest: not a busy_timeout set")
	}
	return strconv.Atoi(strings.TrimPrefix(f[1], "busy_timeout="))
}

func init() { sql.Register("ctxtest", ctxTestDriver{}) }

// TestStoreHygieneRestoreOnExpiredCtx pins the M5 fix: a hygiene pass
// whose ctx expires mid-pass (checkpoint I/O outrunning the bound) must
// still restore the conn's busy_timeout — the restore runs on a
// BACKGROUND ctx. Under the pinned modernc v1.29.1 an expired-ctx restore
// runs anyway (the driver is lenient — probe-verified), but a
// ctx-honoring driver (modernc v1.64.0+ already is) rejects it, and the
// conn would return to the pool pinned at the short hygiene timeout — the
// degradation the restore exists to prevent. The ctxTestDriver above makes
// the pin enforce the documented ExecContext contract regardless of the
// pinned driver's leniency.
func TestStoreHygieneRestoreOnExpiredCtx(t *testing.T) {
	db, err := sql.Open("ctxtest", "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Simulate the post-mid-pass state: the short timeout is already set
	// on the conn (the pass body set it while the ctx was still valid).
	if _, err := conn.ExecContext(context.Background(), fmt.Sprintf(`PRAGMA busy_timeout=%d`, shutdownHygieneBusyMs)); err != nil {
		t.Fatal(err)
	}
	expired, cancel := context.WithTimeout(context.Background(), -time.Second)
	defer cancel()
	sqliteHygieneOnConn(expired, conn, shutdownHygieneBusyMs)
	var got int
	if err := conn.QueryRowContext(context.Background(), `PRAGMA busy_timeout`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != mainDSNBusyMs {
		t.Fatalf("busy_timeout = %d after an expired-ctx pass, want %d — the restore was skipped and the conn would return to the pool degraded", got, mainDSNBusyMs)
	}
}

// ---- consolidated from hygiene_close_test.go ----
func newHygieneCloseTestStore(t *testing.T) *Store {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "hygiene-close.db")
	mainDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	probeDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		mainDB.Close()
		t.Fatal(err)
	}
	db := NewStoreForTest(mainDB, probeDB)
	db.hygieneCancel = func() {}
	db.hygieneDone = make(chan struct{})
	return db
}

func TestCloseWaitsForHygieneDone(t *testing.T) {
	db := newHygieneCloseTestStore(t)
	returned := make(chan error, 1)
	go func() { returned <- db.Close() }()
	select {
	case err := <-returned:
		t.Fatalf("Close returned before hygieneDone closed: %v", err)
	case <-time.After(100 * time.Millisecond):
		// Expected: Close is waiting for the loop's checked-out conn.
	}
	close(db.hygieneDone)
	select {
	case err := <-returned:
		if err != nil {
			t.Fatalf("Close after hygieneDone: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not finish after hygieneDone closed")
	}
}

func TestNewStoreHygieneLoopSignalsDone(t *testing.T) {
	db, err := NewStore(filepath.Join(t.TempDir(), "hygiene-done.db"))
	if err != nil {
		t.Fatal(err)
	}
	if db.hygieneDone == nil {
		t.Fatal("NewStore did not initialize hygieneDone")
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-db.hygieneDone:
	default:
		t.Fatal("hygiene loop had not signaled done when Close returned")
	}
}
