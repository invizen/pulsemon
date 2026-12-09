package store

// immediatetx_rollback_discard_test.go — when the rescue ROLLBACK itself
// fails, immediateTx must DISCARD the conn, never return it to the pool
// with a possibly-open tx: a pooled tx-wedged conn fails every later
// BEGIN IMMEDIATE ("cannot start a transaction within a transaction")
// until restart. The fake driver makes "ROLLBACK itself fails"
// deterministic — real SQLite only fails a rescue ROLLBACK when no tx is
// active (auto-rollback after a failed COMMIT) or the conn is truly
// broken, neither inducible in-process (immediatetx_recovery_test.go
// documents the same constraint). The pooling mechanism under test lives
// in database/sql and is driver-independent: Conn.Raw returning
// driver.ErrBadConn is the documented discard signal (probe-verified Go
// 1.27.4). History: docs/DECISIONS.md → immediatetx-rollback-failure-discards-conn

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"sync"
	"testing"
)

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
