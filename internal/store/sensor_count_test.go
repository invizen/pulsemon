package store

import (
	"path/filepath"
	"testing"
)

// TestSensorCountExcludesDeletingRows pins that SensorCount matches the
// healthz count: rows mid-deletion must not be counted, or a delete in
// flight at backup time makes the post-update verifier see a "lost"
// sensor and restore the old database over a healthy one.
// History: docs/DECISIONS.md → sensor-count-excludes-deleting
func TestSensorCountExcludesDeletingRows(t *testing.T) {
	s, err := NewStore(filepath.Join(t.TempDir(), "pulsemon.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer s.Close() // Windows TempDir cleanup cannot unlink an open DB file
	if err := s.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	seed := func(name, state string) {
		t.Helper()
		if _, err := s.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
			VALUES (?, ?, ?, 60, 1000, 25, 2, ?, 'up', ?)`, NewID(), name, "127.0.0.1", state, Now()); err != nil {
			t.Fatalf("seed %s (%s): %v", name, state, err)
		}
	}
	seed("live-a", "active")
	seed("live-b", "active")
	seed("half-deleted", "deleting")

	got, err := s.SensorCount()
	if err != nil {
		t.Fatalf("SensorCount: %v", err)
	}
	if got != 2 {
		t.Fatalf("SensorCount = %d, want 2 (deleting rows excluded)", got)
	}
}
