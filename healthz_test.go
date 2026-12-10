package main

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
	"pulsemon/internal/store"
)

// TestHealthzPragmaParity pins the -healthz DSN
// pragmas. A bare sql.Open (no
// _pragma=busy_timeout / journal_mode / foreign_keys) would run the healthcheck
// with a 0 ms busy timeout — any moment of write contention (probe worker
// mid-write, WAL checkpoint) fails it with SQLITE_BUSY and can crash-loop
// a container. -healthz must open the store exactly like the app does (store.NewStore).
func TestHealthzPragmaParity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "healthz.db")
	app, err := store.NewStore(path)
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer app.Close()
	if _, err := app.Exec("CREATE TABLE sensors (id TEXT PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec("INSERT INTO sensors (id) VALUES ('a')"); err != nil {
		t.Fatal(err)
	}
	// app stays open for the whole test — it simulates the running instance
	// whose write transactions the healthcheck has to coexist with.

	t.Run("old-style bare open has zero busy timeout", func(t *testing.T) {
		bare, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatalf("bare open: %v", err)
		}
		defer bare.Close()
		var bt int
		if err := bare.QueryRow("PRAGMA busy_timeout").Scan(&bt); err != nil {
			t.Fatalf("query busy_timeout: %v", err)
		}
		if bt != 0 {
			t.Fatalf("bare open busy_timeout = %d, want 0 (this is the bug the old -healthz had)", bt)
		}
	})

	t.Run("healthz open via store.NewStore has the app pragmas", func(t *testing.T) {
		// This is exactly what `pulsemon -healthz` does now.
		hz, err := store.NewStore(path)
		if err != nil {
			t.Fatalf("healthz store.NewStore: %v", err)
		}
		defer hz.Close()
		var bt int
		if err := hz.QueryRow("PRAGMA busy_timeout").Scan(&bt); err != nil {
			t.Fatalf("query busy_timeout: %v", err)
		}
		if bt != 15000 {
			t.Fatalf("healthz busy_timeout = %d, want 15000", bt)
		}
		var jm string
		if err := hz.QueryRow("PRAGMA journal_mode").Scan(&jm); err != nil {
			t.Fatalf("query journal_mode: %v", err)
		}
		if jm != "wal" {
			t.Fatalf("healthz journal_mode = %q, want wal", jm)
		}
		var n int
		if err := hz.QueryRow("SELECT COUNT(*) FROM sensors").Scan(&n); err != nil {
			t.Fatalf("healthz count query: %v", err)
		}
		if n != 1 {
			t.Fatalf("sensors count = %d, want 1", n)
		}
	})

	t.Run("write contention: bare fails instantly, store.NewStore waits it out", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		// Hold a write transaction for ~700 ms (simulates a probe write).
		holder, err := store.NewStore(path)
		if err != nil {
			t.Fatal(err)
		}
		defer holder.Close()
		hconn, err := holder.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer hconn.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			if _, err := hconn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
				t.Errorf("holder begin: %v", err)
				return
			}
			time.Sleep(700 * time.Millisecond)
			_, _ = hconn.ExecContext(ctx, "COMMIT")
		}()
		time.Sleep(50 * time.Millisecond) // let the holder grab the lock

		// The old healthz (bare open, 0 ms timeout) dies the instant it
		// hits the write lock.
		start := time.Now()
		bare, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatalf("bare open: %v", err)
		}
		_, bareErr := bare.Exec("BEGIN IMMEDIATE")
		bareDur := time.Since(start)
		bare.Close()
		if bareErr == nil {
			t.Fatal("bare open: expected SQLITE_BUSY under write contention")
		}
		if !strings.Contains(strings.ToLower(bareErr.Error()), "busy") &&
			!strings.Contains(strings.ToLower(bareErr.Error()), "locked") {
			t.Fatalf("bare open error = %v, want busy/locked", bareErr)
		}
		if bareDur > 500*time.Millisecond {
			t.Fatalf("bare open should fail instantly (0 ms timeout), took %v", bareDur)
		}

		// The fixed healthz (store.NewStore, 15 s timeout) blocks until the writer
		// commits, then proceeds.
		waiter, err := store.NewStore(path)
		if err != nil {
			t.Fatal(err)
		}
		defer waiter.Close()
		wconn, err := waiter.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer wconn.Close()
		start = time.Now()
		if _, err := wconn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
			t.Fatalf("store.NewStore connection should wait out the 700 ms write lock (15 s timeout): %v", err)
		}
		waitDur := time.Since(start)
		if _, err := wconn.ExecContext(ctx, "COMMIT"); err != nil {
			t.Fatal(err)
		}
		<-done
		// It must have actually waited (the lock is held until ~700 ms),
		// not succeeded before the holder had it.
		if waitDur < 300*time.Millisecond {
			t.Fatalf("waiter succeeded in %v — it did not wait on the held write lock", waitDur)
		}
	})
}

// TestHealthzEnvDefault pins the db path resolution shared by -healthz and the
// server: PULSEMON_DB wins, the platform default otherwise.
func TestHealthzEnvDefault(t *testing.T) {
	t.Setenv("PULSEMON_DB", "")
	// The default is platform-shaped: /data/pulsemon.db on Linux (the
	// Docker layout, main_linux.go) vs %ProgramData%\Pulsemon\pulsemon.db
	// on Windows (the machine-wide service store, main_windows.go). The
	// first real test-windows run reddened the hardcoded Linux path; the
	// pin is the per-platform default, not one platform's.
	want := "/data/pulsemon.db"
	if runtime.GOOS == "windows" {
		want = filepath.Join(os.Getenv("ProgramData"), "Pulsemon", "pulsemon.db")
	}
	if got := dbPathFromEnv(); got != want {
		t.Fatalf("default path = %q, want %q", got, want)
	}
	t.Setenv("PULSEMON_DB", "/tmp/elsewhere.db")
	if got := dbPathFromEnv(); got != "/tmp/elsewhere.db" {
		t.Fatalf("env path = %q, want /tmp/elsewhere.db", got)
	}
}
