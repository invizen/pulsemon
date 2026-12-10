package store

// store_hygiene_test.go — regression pins for the review-M5 store-hygiene
// fix (2026-12-10 review batch, W3-B): periodic PRAGMA optimize +
// wal_checkpoint(TRUNCATE), idle-connection reaping on the main pool, and
// the write-only probe handle's trimmed page cache. The WAL/freelist/cache
// gaps were in internal/store/store.go only; the probe.go/http.go portions
// of M5 belong to W3-A. History: docs/DECISIONS.md → review-m5-store-hygiene.

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// seedSensors inserts n sensor rows (unique ids/names) to grow the WAL.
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
	if err := st.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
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
	return string(src)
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
	if !strings.Contains(passBody, "PRAGMA optimize") {
		t.Error("sqliteHygienePass does not issue PRAGMA optimize")
	}
	if !strings.Contains(passBody, "PRAGMA wal_checkpoint(TRUNCATE)") {
		t.Error("sqliteHygienePass does not issue wal_checkpoint(TRUNCATE)")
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
