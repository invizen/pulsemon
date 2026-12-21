package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pulsemon/internal/store"
)

type sensorCountTestConnector struct {
	d     driver.Driver
	dsn   string
	onRow func()
	count *atomic.Int64
}

func (c *sensorCountTestConnector) Connect(context.Context) (driver.Conn, error) {
	conn, err := c.d.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return &sensorCountTestConn{Conn: conn, onRow: c.onRow, count: c.count}, nil
}

func (c *sensorCountTestConnector) Driver() driver.Driver { return c.d }

type sensorCountTestConn struct {
	driver.Conn
	onRow func()
	count *atomic.Int64
}

func (c *sensorCountTestConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if b, ok := c.Conn.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	return nil, driver.ErrSkip
}

func (c *sensorCountTestConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	if ec, ok := c.Conn.(driver.ExecerContext); ok {
		return ec.ExecContext(ctx, q, args)
	}
	return nil, driver.ErrSkip
}

func (c *sensorCountTestConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	qc, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	isCount := strings.Contains(q, "SELECT COUNT(*) FROM sensors")
	if isCount {
		c.count.Add(1)
	}
	rows, err := qc.QueryContext(ctx, q, args)
	if err != nil || !isCount {
		return rows, err
	}
	return &sensorCountTestRows{Rows: rows, onNext: c.onRow}, nil
}

type sensorCountTestRows struct {
	driver.Rows
	onNext func()
}

func (r *sensorCountTestRows) Next(dest []driver.Value) error {
	err := r.Rows.Next(dest)
	if err == nil && r.onNext != nil {
		r.onNext()
	}
	return err
}

func newSensorCountTestServer(t *testing.T, onRow func()) (*Server, *store.Store, *atomic.Int64) {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "sensor-count.db")
	realDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	count := &atomic.Int64{}
	sqlDB := sql.OpenDB(&sensorCountTestConnector{d: realDB.Driver(), dsn: dsn, onRow: onRow, count: count})
	db := store.NewStoreForTest(sqlDB, sqlDB)
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(db)
	t.Cleanup(func() {
		pw.StopAlerts()
		sqlDB.Close()
		realDB.Close()
	})
	return NewServer(db, pw), db, count
}

func TestCachedSensorCountInvalidationPreventsStaleWrite(t *testing.T) {
	var block atomic.Bool
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	srv, db, _ := newSensorCountTestServer(t, func() {
		if !block.Load() {
			return
		}
		once.Do(func() { close(started) })
		<-release
	})
	fcSensor(t, db, "s1", "s1", "active")
	if _, err := db.Exec(`PRAGMA journal_mode=WAL`); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if n, err := srv.cachedSensorCount(ctx); err != nil || n != 1 {
		t.Fatalf("prime count = %d, %v; want 1", n, err)
	}
	srv.sensorCountMu.Lock()
	srv.sensorCountAt = time.Time{}
	srv.sensorCountMu.Unlock()
	block.Store(true)

	type result struct {
		n   int
		err error
	}
	resultCh := make(chan result, 1)
	go func() {
		n, err := srv.cachedSensorCount(ctx)
		resultCh <- result{n: n, err: err}
	}()
	<-started
	if _, err := db.Exec(`DELETE FROM sensors WHERE id = 's1'`); err != nil {
		t.Fatal(err)
	}
	srv.invalidateSensorCount()
	close(release)

	select {
	case got := <-resultCh:
		if got.err != nil || got.n != 0 {
			t.Fatalf("count after invalidated query = %d, %v; want fresh 0", got.n, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("invalidated count did not finish")
	}
}

func TestCachedSensorCountCoalescesExpiryQueries(t *testing.T) {
	srv, db, count := newSensorCountTestServer(t, nil)
	fcSensor(t, db, "s1", "s1", "active")
	ctx := context.Background()
	if _, err := srv.cachedSensorCount(ctx); err != nil {
		t.Fatal(err)
	}
	count.Store(0)
	srv.sensorCountMu.Lock()
	srv.sensorCountAt = time.Time{}
	srv.sensorCountMu.Unlock()

	const callers = 24
	start := make(chan struct{})
	var ready sync.WaitGroup
	ready.Add(callers)
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		go func() {
			ready.Done()
			<-start
			n, err := srv.cachedSensorCount(ctx)
			if err == nil && n != 1 {
				t.Errorf("count = %d, want 1", n)
			}
			errs <- err
		}()
	}
	ready.Wait()
	close(start)
	time.Sleep(100 * time.Millisecond)
	for i := 0; i < callers; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if got := count.Load(); got != 1 {
		t.Fatalf("expiry queries = %d, want 1 shared query", got)
	}
}
