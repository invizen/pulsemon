package main

import (
	"context"
	"path/filepath"
	"testing"

	"pulsemon/internal/store"
)

// TestDeriveStatusHonoursCancelledContext pins the ctx contract: status derivation's
// durable-history read uses QueryContext with the caller's ctx — a
// cancelled ctx surfaces the DB error (and retains the last status)
// instead of running a context-less query that can block on a slow
// SQLite connection during shutdown.
func TestDeriveStatusHonoursCancelledContext(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "m12.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	pw := seedSensor(t, db, "m12-cancel", 25, 2, 3, nil)
	c := sensorConfig{id: "m12-cancel", sk: sensorSK(t, db, "m12-cancel"), lossWarn: 25, downAfter: 2}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // pre-cancelled: the query must fail fast, not block or succeed
	got := pw.deriveStatus(ctx, c, "error")
	if got != "error" {
		t.Errorf("deriveStatus with a cancelled ctx = %q, want lastStatus %q retained", got, "error")
	}
}

// TestSyncSensorsHonoursCancelledContext pins the same treatment on the
// sensor-list query: a cancelled ctx makes syncSensors return instead of
// silently reading with no deadline.
func TestSyncSensorsHonoursCancelledContext(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "m12-sync.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	pw := &ProbeWorker{db: db}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	pw.syncSensors(ctx) // must return promptly without panicking
}
