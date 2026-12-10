//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"pulsemon/internal/store"
	"testing"
)

// Linux-only: this pin needs newTLSTestServer (tls_race_test.go,
// //go:build linux) and the tlsTestBind/tlsSetListenerPort seams. It
// was split out of m16_settings_atomic_test.go (untagged) so the
// GOOS=windows vet gate type-checks the cross-platform M16 pins
// without tripping on the linux-only helper — the untagged file's
// imports no longer carry errors/os/path/filepath for this pin.

// TestM16TLSPortSaveFailureRollsBackPair pins M16 part 2: when the port
// save fails AFTER install() renamed the new pair into place, the pair
// goes back to its pre-install state — disk and DB must never diverge
// (the old shape 500'd with the new pair on disk and the old port in
// the DB, no restart to reconcile).
func TestM16TLSPortSaveFailureRollsBackPair(t *testing.T) {
	failPortSave := func(t *testing.T) {
		t.Helper()
		origSet := tlsSetListenerPort
		tlsSetListenerPort = func(ctx context.Context, db *store.Store, port int) error {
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
