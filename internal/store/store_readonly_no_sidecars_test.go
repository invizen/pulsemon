package store

import (
	"os"
	"path/filepath"
	"testing"
)

// TestNewStoreReadOnlyNoSidecarsReadsLiveWAL ensures the no-sidecar CLI
// variant does not use immutable mode while a live WAL contains committed
// data: the existing WAL/SHM pair takes the normal read-only path.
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
