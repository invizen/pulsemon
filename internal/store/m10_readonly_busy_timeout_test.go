package store

// M10 pin: the read-only DSN carries busy_timeout(5000) as the driver-level
// `_pragma` query parameter. The healthz/downgrade config read (openHealthzDB
// in update_install.go) shares the DB file with the live server's writer, and
// downgradeGuard fails CLOSED on a read error — without a busy bound, a
// transient SQLITE_BUSY refuses a legitimate update. The pragma is a
// connection setting applied by the driver after the open, NOT a journal
// write: mode=ro must still refuse writes, and the existing no-sidecar and
// missing-file contracts must survive the DSN change.

import (
	"path/filepath"
	"testing"
)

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
