package main

// m15 pins: a PARTIAL TLS state (key.pem removed, cert.pem removal failed —
// or vice versa) must stay retryable via DELETE /api/settings/tls. The
// handler gated on source == "dashboard", which loadListenerCfg sets only
// when BOTH files exist, so the retry 409'd and orphaned the remaining
// file forever — breaking the key-first retry contract the removal order
// exists to provide.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// m15SetupTLSDir points PULSEMON_DB at a temp dir (tlsDir is env-derived
// and ignores its store arg) and creates the tls dir, returning its path.
func m15SetupTLSDir(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	t.Setenv("PULSEMON_DB", filepath.Join(base, "data", "pulsemon.db"))
	dir := filepath.Join(base, "data", "tls")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// m15StubRestart swaps tlsRestartFn and returns the call counter. The
// scheduled goroutine sleeps 200ms before calling it, so m15WaitRestart
// must run before the caller's defer restores the real requestRestart.
func m15StubRestart(t *testing.T) *int32 {
	t.Helper()
	atomic.StoreInt32(&tlsRestartPending, 0)
	oldFn := tlsRestartFn
	var calls int32
	tlsRestartFn = func() restartOutcome {
		atomic.AddInt32(&calls, 1)
		return restartOutcome{}
	}
	t.Cleanup(func() {
		m15WaitRestart(t, &calls)
		tlsRestartFn = oldFn
		atomic.StoreInt32(&tlsRestartPending, 0)
	})
	return &calls
}

// m15WaitRestart waits for the scheduled restart goroutine to fire the
// fake fn (up to 2s) plus a settle margin, so the cleanup never restores
// requestRestart while the goroutine is still in flight.
func m15WaitRestart(t *testing.T, calls *int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(calls) < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
}

// TestTLSSettingsDeleteRetryAfterPartialFailure pins the m15 defect: with
// only cert.pem left (the key already removed, the cert removal failed),
// the DELETE retry must complete instead of 409ing on source == "".
func TestTLSSettingsDeleteRetryAfterPartialFailure(t *testing.T) {
	dir := m15SetupTLSDir(t)
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), []byte("orphan"), 0o600); err != nil {
		t.Fatal(err)
	}
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	calls := m15StubRestart(t)

	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/api/settings/tls", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE on a partial TLS state: %d, want 200 (the retry must complete), body %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "cert.pem")); !os.IsNotExist(err) {
		t.Fatalf("cert.pem still present after the delete: %v", err)
	}
	if n := atomic.LoadInt32(calls); n < 1 {
		// The wait below guarantees the fire; this is a belt-and-braces
		// read for the race detector's sake.
		m15WaitRestart(t, calls)
	}

	// A DELETE with truly nothing left still 409s (the admin_gate contract).
	w = httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/api/settings/tls", nil))
	if w.Code != http.StatusConflict {
		t.Fatalf("DELETE with no TLS files: %d, want 409, body %s", w.Code, w.Body.String())
	}
}

// TestTLSSettingsDeleteRemovesFullPair is the regression control: the
// normal dashboard pair (both files) deletes exactly as before.
func TestTLSSettingsDeleteRemovesFullPair(t *testing.T) {
	dir := m15SetupTLSDir(t)
	for _, f := range []string{"cert.pem", "key.pem"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	m15StubRestart(t)

	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/api/settings/tls", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE on a full dashboard pair: %d, want 200, body %s", w.Code, w.Body.String())
	}
	for _, f := range []string{"cert.pem", "key.pem"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Fatalf("%s still present after delete: %v", f, err)
		}
	}
}
