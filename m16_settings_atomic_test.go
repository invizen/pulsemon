package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"pulsemon/internal/store"
	"testing"
)

// M16 pins: settings + maintenance commit atomically, and a TLS port-save
// failure after install rolls the pair back. History: docs/DECISIONS.md →
// m16-settings-maintenance-atomic, m16-tls-port-save-rollback.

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

// TestM16TLSPortSaveFailureRollsBackPair pins M16 part 2: when the port
// save fails AFTER install() renamed the new pair into place, the pair
// goes back to its pre-install state — disk and DB must never diverge
// (the old shape 500'd with the new pair on disk and the old port in
// the DB, no restart to reconcile).
func TestM16TLSPortSaveFailureRollsBackPair(t *testing.T) {
	failPortSave := func(t *testing.T) {
		t.Helper()
		origSet := tlsSetListenerPort
		tlsSetListenerPort = func(db *store.Store, port int) error {
			return errors.New("simulated port save failure")
		}
		t.Cleanup(func() { tlsSetListenerPort = origSet })
	}
	putTLS := func(t *testing.T, srv *Server, body map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/settings/tls", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.handleTLSSettingsPut(rec, req)
		return rec
	}

	t.Run("first-install-removes-pair", func(t *testing.T) {
		srv, _ := newTLSTestServer(t)
		dir := tlsDir(srv.db)
		failPortSave(t)
		cert, key, _ := makeTestCert(t, "ec")
		rec := putTLS(t, srv, map[string]any{"cert": cert, "key": key, "port": 8443})
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("PUT with failing port save: %d, want 500: %s", rec.Code, rec.Body.String())
		}
		// First install rolled back: NOTHING on disk.
		if _, err := os.Stat(filepath.Join(dir, "cert.pem")); !os.IsNotExist(err) {
			t.Errorf("cert.pem survived the rolled-back install (stat err = %v) — disk diverged from DB", err)
		}
		if _, err := os.Stat(filepath.Join(dir, "key.pem")); !os.IsNotExist(err) {
			t.Errorf("key.pem survived the rolled-back install (stat err = %v) — a private key on disk for a failed request", err)
		}
		if got := srv.db.GetSetting("listener_https_port"); got == "8443" {
			t.Errorf("listener_https_port = %q — the port must not persist when the pair rolled back", got)
		}
	})

	t.Run("replace-restores-old-pair", func(t *testing.T) {
		srv, _ := newTLSTestServer(t)
		dir := tlsDir(srv.db)
		oldCert, oldKey, _ := makeTestCert(t, "ec")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cert.pem"), []byte(oldCert), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "key.pem"), []byte(oldKey), 0o600); err != nil {
			t.Fatal(err)
		}
		failPortSave(t)
		newCert, newKey, _ := makeTestCert(t, "ec") // fresh generation — different bytes
		rec := putTLS(t, srv, map[string]any{"cert": newCert, "key": newKey, "port": 9443})
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("PUT with failing port save: %d, want 500: %s", rec.Code, rec.Body.String())
		}
		// The replace rolled back: the OLD pair bytes are back on disk.
		got, err := os.ReadFile(filepath.Join(dir, "cert.pem"))
		if err != nil {
			t.Fatalf("read cert.pem after rollback: %v", err)
		}
		if string(got) != oldCert {
			t.Errorf("cert.pem on disk is NOT the pre-install pair after the rolled-back replace")
		}
		gotKey, err := os.ReadFile(filepath.Join(dir, "key.pem"))
		if err != nil {
			t.Fatalf("read key.pem after rollback: %v", err)
		}
		if string(gotKey) != oldKey {
			t.Errorf("key.pem on disk is NOT the pre-install pair after the rolled-back replace")
		}
		if got := srv.db.GetSetting("listener_https_port"); got == "9443" {
			t.Errorf("listener_https_port = %q — the port must not persist when the pair rolled back", got)
		}
	})
}
