package store

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// ---- consolidated from m10_readonly_busy_timeout_test.go ----
func TestM10StoreReadOnlyBusyTimeoutApplied(t *testing.T) {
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

	var bt int
	if err := ro.QueryRow("PRAGMA busy_timeout").Scan(&bt); err != nil {
		t.Fatalf("PRAGMA busy_timeout: %v", err)
	}
	if bt != 5000 {
		t.Errorf("PRAGMA busy_timeout = %d, want 5000 — the RO DSN lost its busy_timeout; a transient SQLITE_BUSY against the live writer would fail the fail-closed healthz/downgrade reads immediately instead of waiting", bt)
	}
	// Positive control: the pragma DSN did not break the read path.
	if got := ro.GetSetting("max_version_seen"); got != "v1.2.8" {
		t.Errorf("GetSetting = %q, want v1.2.8 (reads must survive the busy_timeout DSN)", got)
	}
	// The pragma must NOT have turned the open writable.
	if err := ro.SetSetting("m10_probe", "x"); err == nil {
		t.Error("read-only store ACCEPTED a write with the busy_timeout DSN — mode=ro regressed")
	}
}

// ---- consolidated from store_readonly_no_sidecars_test.go ----
func TestNewStoreReadOnlyNoSidecarsReadsLiveWAL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "live.db")
	db, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (username, password_hash, created_at, is_admin) VALUES (?, ?, ?, ?)", "alice", "hash", "2026-12-20T00:00:00Z", 1); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(path + suffix); err != nil {
			t.Fatalf("live WAL fixture missing %s: %v", path+suffix, err)
		}
	}

	ro, err := NewStoreReadOnlyNoSidecars(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	users, err := ro.ListUsers()
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[0].Username != "alice" {
		t.Fatalf("read-only live-WAL users = %+v, want alice", users)
	}
}

// ---- consolidated from store_readonly_uri_test.go ----
func TestNewStoreReadOnlyEscapesURIPath(t *testing.T) {
	// Contract pin 1: the RW constructor refuses a
	// '?'-bearing path LOUDLY and creates nothing — without the guard,
	// NewStore
	// ("…/we?ird.db") would silently open/create the truncated phantom "…/we".
	dir := t.TempDir()
	weird := filepath.Join(dir, "d?a?b")
	real := filepath.Join(weird, "pulsemon.db")
	if _, err := NewStore(real); err == nil {
		t.Fatal("NewStore must refuse a '?'-bearing path — the driver's DSN query split at the first '?' would truncate the filename and open a phantom")
	}
	// Windows note (first real test-windows CI run, 2026-12-10): CreateFile
	// rejects '?' in a path outright, so os.Stat fails with a *syntax* error
	// for any '?'-bearing path — it cannot distinguish "never created" from
	// "created", making this assertion meaningless there. The "created
	// nothing" contract is still enforced on Windows by the ReadDir phantom
	// scan below (a truncated 'd' fragment or the 'd?a?b' dir would show).
	if runtime.GOOS != "windows" {
		if _, err := os.Stat(real); !os.IsNotExist(err) {
			t.Errorf("a refused '?' path must not create the file (stat err = %v, want not-exist)", err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() == "d" {
			t.Error("a refused '?' path must not leave the truncated phantom fragment 'd' behind (the unescaped DSN split shape)")
		}
	}

	// Contract pin 2: the read-only open of a '?' path fails loudly — no
	// silent empty-phantom open, ever.
	if _, err := NewStoreReadOnly(real); err == nil {
		t.Fatal("NewStoreReadOnly on a '?'-bearing (missing) path must not silently succeed — the loud failure is the contract")
	}
}
