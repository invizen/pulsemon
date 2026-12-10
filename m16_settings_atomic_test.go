package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"pulsemon/internal/store"
	"testing"
)

// M16 pin: settings + maintenance commit atomically. The TLS
// port-save-rollback pin lives in m16_tls_port_linux_test.go (it needs
// newTLSTestServer, which is //go:build linux). History:
// docs/DECISIONS.md → m16-settings-maintenance-atomic,
// m16-tls-port-save-rollback.

// TestM16SettingsAndMaintenanceCommitAtomically pins M16 part 1: the
// maintenance transition runs INSIDE applySettingsTx's transaction, so
// settings and maintenance commit together or roll back together. The
// pre-M16 shape committed settings FIRST and ran the transition
// afterwards — a transition that 400'd (stale pre-check: the last active
// sensor paused/deleted in between) left the other fields committed
// behind an error the client reads as "nothing changed". The failure
// shape is pinned by TestSettingsPutMaintenanceFailureRollsBackSettings
// (settings_patch_test.go, inverted from the old commit-first pin); this
// file pins the refused-transition 400 and the atomic success path.
func TestM16SettingsAndMaintenanceCommitAtomically(t *testing.T) {
	t.Run("success-lands-both", func(t *testing.T) {
		srv, db := fixServerWithDB(t)
		id := store.NewID()
		if _, err := db.Exec(`INSERT INTO sensors (id,name,target,type,interval_s,timeout_ms,loss_warn,down_after,spike_mult,state,status,created_at) VALUES (?, 'active1','10.0.0.1','icmp',60,1000,25,2,5,'active','up',?)`, id, store.Now()); err != nil {
			t.Fatal(err)
		}
		if err := db.SetSetting("realert_min", "30"); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("PUT", "/api/settings", bytes.NewReader([]byte(`{"realert_min": 10, "maintenance_mode": true}`)))
		rr := httptest.NewRecorder()
		srv.handleSettingsPut(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("PUT: want 200, got %d: %s", rr.Code, rr.Body.String())
		}
		// Both halves of the folded tx landed.
		if got := db.GetSetting("realert_min"); got != "10" {
			t.Errorf("store realert_min = %q, want \"10\"", got)
		}
		if got := db.GetSetting("maintenance_mode"); got != "1" {
			t.Errorf("maintenance_mode = %q, want \"1\"", got)
		}
		if got := sensorState(t, db, id); got != "paused" {
			t.Errorf("sensor = %s, want paused (the transition ran in the same tx)", got)
		}
		var snap []string
		if err := json.Unmarshal([]byte(db.GetSetting("maintenance_active_ids")), &snap); err != nil || len(snap) != 1 || snap[0] != id {
			t.Errorf("maintenance_active_ids = %q (err %v), want [%s]", db.GetSetting("maintenance_active_ids"), err, id)
		}
	})

	t.Run("refused-transition-400-rolls-back-settings", func(t *testing.T) {
		srv, db := fixServerWithDB(t)
		id := store.NewID()
		if _, err := db.Exec(`INSERT INTO sensors (id,name,target,type,interval_s,timeout_ms,loss_warn,down_after,spike_mult,state,status,created_at) VALUES (?, 'active1','10.0.0.1','icmp',60,1000,25,2,5,'active','up',?)`, id, store.Now()); err != nil {
			t.Fatal(err)
		}
		if err := db.SetSetting("realert_min", "30"); err != nil {
			t.Fatal(err)
		}
		// The pre-check passes (the sensor is active at read time), but
		// the authoritative in-tx snapshot refuses: the exact stale-read
		// shape M16 fixes — the old code 400'd AFTER committing
		// realert_min=10.
		origEnter := enterMaintenanceInTx
		enterMaintenanceInTx = func(ctx context.Context, tx *sql.Tx) ([]string, error) {
			return nil, store.ErrNoActiveSensors
		}
		defer func() { enterMaintenanceInTx = origEnter }()

		req := httptest.NewRequest("PUT", "/api/settings", bytes.NewReader([]byte(`{"realert_min": 10, "maintenance_mode": true}`)))
		rr := httptest.NewRecorder()
		srv.handleSettingsPut(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("PUT with refused transition: %d, want 400: %s", rr.Code, rr.Body.String())
		}
		// M16 core contract: the 400 leaves the store EXACTLY as it was.
		if got := db.GetSetting("realert_min"); got != "30" {
			t.Errorf("store realert_min = %q, want \"30\" (M16: a refused transition rolls the whole save back)", got)
		}
		if got := db.GetSetting("maintenance_mode"); got == "1" {
			t.Errorf("maintenance_mode = ON after the refused transition — the mode flag must not move")
		}
		if got := sensorState(t, db, id); got != "active" {
			t.Errorf("sensor = %s, want active (the transition must not pause on a refused enter)", got)
		}
	})
}

// TestM16EnterMaintenanceInTxDoesNotSelfCommit pins the store contract
// behind the fold: EnterMaintenanceInTx runs its statements on the
// CALLER's tx and never commits it — a caller that rolls back undoes
// everything. (Sabotage vector: re-adding tx.Commit() inside the InTx
// transition makes this pin red — the mode flag survives the rollback.)
func TestM16EnterMaintenanceInTxDoesNotSelfCommit(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive})
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := store.EnterMaintenanceInTx(context.Background(), tx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 {
		t.Fatalf("EnterMaintenanceInTx paused %v, want 1 id", ids)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if got := db.GetSetting("maintenance_mode"); got == "1" {
		t.Errorf("maintenance_mode = ON after tx.Rollback — EnterMaintenanceInTx self-committed")
	}
	if got := sensorState(t, db, "a1"); got != "active" {
		t.Errorf("a1 = %s after tx.Rollback, want active — EnterMaintenanceInTx self-committed", got)
	}
}
