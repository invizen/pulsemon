package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// ---- consolidated from immediatetx_recovery_test.go ----
func immediatetxFixture(t *testing.T) *Store {
	t.Helper()
	db, err := NewStore(filepath.Join(t.TempDir(), "imtx.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	return db
}

// TestImmediateTxPanicRollsBack: a panic inside fn must not poison the
// pool, and the panicking partial write must not become visible.
func TestImmediateTxPanicRollsBack(t *testing.T) {
	db := immediatetxFixture(t)

	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Errorf("panic did not propagate to the caller (http-layer semantics preserved expectation)")
			}
		}()
		_ = db.ImmediateTx(context.Background(), func(c *sql.Conn) error {
			if _, err := c.ExecContext(context.Background(),
				"INSERT INTO settings (setting_key, value) VALUES ('panic-key', 'ghost')"); err != nil {
				return err
			}
			panic("boom")
		})
	}()

	// The pool must still accept a transaction (without recovery: "cannot
	// start a transaction within a transaction" on the reused conn,
	// forever).
	if err := db.ImmediateTx(context.Background(), func(c *sql.Conn) error {
		_, err := c.ExecContext(context.Background(),
			"INSERT INTO settings (setting_key, value) VALUES ('after-panic', 'ok')")
		return err
	}); err != nil {
		t.Fatalf("pool poisoned after panic — ImmediateTx failed: %v", err)
	}
	var ghost int
	if err := db.QueryRow("SELECT COUNT(*) FROM settings WHERE setting_key = 'panic-key'").Scan(&ghost); err != nil {
		t.Fatalf("count: %v", err)
	}
	if ghost != 0 {
		t.Errorf("panicking partial write became visible (tx was never rolled back)")
	}
}

// TestImmediateTxCommitFailureRescuesPool drives a DETERMINISTIC COMMIT
// failure — a deferred FK violation that only surfaces at COMMIT time — and
// pins the contract: the error propagates, nothing half-committed
// is visible, and the pooled conn comes back CLEAN (next writer succeeds).
// (The obvious cancel-the-ctx approach was tried first and rejected: this
// driver stack empirically LANDS a single-step COMMIT on an already-canceled
// ctx, so it never exercises the failure path. The real production triggers
// — SQLITE_BUSY past busy_timeout, an I/O error at fsync — cannot be induced
// in-process; the deferred-FK failure exercises the same rescue branch:
// COMMIT returns error, rescue ROLLBACK runs — here against SQLite's own
// auto-rollback, so the ROLLBACK itself errors ("no transaction is
// active"), which under the rollback-failure contract (pinned in
// immediatetx_rollback_discard_test.go) DISCARDS the conn instead of
// pooling it; the follow-up writer gets a fresh one.)
func TestImmediateTxCommitFailureRescuesPool(t *testing.T) {
	db := immediatetxFixture(t)

	err := db.ImmediateTx(context.Background(), func(c *sql.Conn) error {
		if _, err := c.ExecContext(context.Background(), "PRAGMA defer_foreign_keys = ON"); err != nil {
			return err
		}
		// FK to sensors(id) — violation is deferred to COMMIT, where it fails.
		_, err := c.ExecContext(context.Background(),
			"INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = 'ghost-sensor'), 1767247200000, 1.0)")
		return err
	})
	if err == nil {
		t.Fatalf("expected the deferred-FK COMMIT to fail")
	}

	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'ghost-sensor')").Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 0 {
		t.Errorf("FK-violating row became visible despite failed COMMIT")
	}

	// THE regression: the next writer must not inherit an open tx.
	if err := db.ImmediateTx(context.Background(), func(c *sql.Conn) error {
		_, err := c.ExecContext(context.Background(),
			"INSERT INTO settings (setting_key, value) VALUES ('rescue-next', 'ok')")
		return err
	}); err != nil {
		t.Fatalf("pool poisoned after failed COMMIT — ImmediateTx failed: %v", err)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM settings WHERE setting_key = 'rescue-next'").Scan(&n); err != nil || n != 1 {
		t.Fatalf("follow-up write did not commit (n=%d, err=%v)", n, err)
	}
}

// ---- consolidated from immediatetx_rollback_discard_test.go ----
type rbConn struct {
	mu     sync.Mutex
	id     int
	closed bool
	fc     *rbConnector
}

func (c *rbConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("no prepare") }
func (c *rbConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return nil
}
func (c *rbConn) Begin() (driver.Tx, error) { return nil, errors.New("no begin") }

// rbResult is the driver.Result the fake returns for non-ROLLBACK
// statements (immediateTx ignores it; the shape just has to satisfy the
// interface).
type rbResult struct{}

func (rbResult) LastInsertId() (int64, error) { return 0, nil }
func (rbResult) RowsAffected() (int64, error) { return 0, nil }

func (c *rbConn) ExecContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
	if strings.HasPrefix(q, "ROLLBACK") {
		c.fc.mu.Lock()
		fr := c.fc.failRoll
		c.fc.mu.Unlock()
		if fr {
			return nil, errors.New("simulated ROLLBACK failure")
		}
	}
	return rbResult{}, nil
}
func (c *rbConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

type rbConnector struct {
	mu       sync.Mutex
	n        int
	conns    []*rbConn
	failRoll bool
}

func (f *rbConnector) Connect(context.Context) (driver.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	c := &rbConn{id: f.n, fc: f}
	f.conns = append(f.conns, c)
	return c, nil
}
func (f *rbConnector) Driver() driver.Driver { return rbDriver{} }

type rbDriver struct{}

func (rbDriver) Open(string) (driver.Conn, error) { return nil, errors.New("no Open") }

func (f *rbConnector) last() *rbConn {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conns[len(f.conns)-1]
}

func rbPool(t *testing.T) (*sql.DB, *rbConnector) {
	t.Helper()
	fc := &rbConnector{}
	db := sql.OpenDB(fc)
	db.SetMaxIdleConns(2)
	t.Cleanup(func() { db.Close() })
	return db, fc
}

// TestImmediateTxRollbackFailureDiscardsConn: fn fails and the rescue
// ROLLBACK fails too → the original error is preserved, the conn is
// closed at the driver level (NOT pooled), and the next immediateTx gets
// a fresh conn and succeeds.
func TestImmediateTxRollbackFailureDiscardsConn(t *testing.T) {
	db, fc := rbPool(t)
	ctx := context.Background()
	fc.mu.Lock()
	fc.failRoll = true
	fc.mu.Unlock()

	boom := errors.New("boom")
	if err := immediateTx(ctx, db, func(c *sql.Conn) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("immediateTx error = %v, want the fn's error preserved", err)
	}
	c1 := fc.last()
	if c1.id != 1 {
		t.Fatalf("first tx used conn %d; want conn 1", c1.id)
	}
	if !c1.isClosed() {
		t.Error("rescue ROLLBACK failed but the conn was POOLED (driver Close never ran) — a tx-wedged conn is in the pool; every later BEGIN IMMEDIATE on it fails until restart")
	}

	fc.mu.Lock()
	fc.failRoll = false
	fc.mu.Unlock()
	if err := immediateTx(ctx, db, func(c *sql.Conn) error { return nil }); err != nil {
		t.Fatalf("next immediateTx failed — the pool is wedged: %v", err)
	}
	if c2 := fc.last(); c2.id != 2 {
		t.Errorf("next immediateTx reused conn %d; want fresh conn 2 (the wedged conn must be discarded, not reused)", c2.id)
	}
}

// TestImmediateTxHealthyPathStillPools: the discard is scoped to rescue-
// ROLLBACK failure — a healthy tx returns its conn to the pool and the
// next one REUSES it (otherwise the fix would be a blanket conn leak).
func TestImmediateTxHealthyPathStillPools(t *testing.T) {
	db, fc := rbPool(t)
	ctx := context.Background()
	for i := 1; i <= 3; i++ {
		if err := immediateTx(ctx, db, func(c *sql.Conn) error { return nil }); err != nil {
			t.Fatalf("tx %d: %v", i, err)
		}
	}
	fc.mu.Lock()
	n := fc.n
	fc.mu.Unlock()
	if n != 1 {
		t.Errorf("3 healthy txs opened %d conns; want 1 (returned to the pool and reused)", n)
	}
}
