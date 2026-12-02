package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// M5 pins: a client that disconnects MID-KDF (the bcrypt KDF ran to
// completion against a wrong password, kdfRan=true) must still charge the
// known-good revocation counter (recordUserFail). Pre-fix, that path
// refunded nothing AND recorded nothing, so an attacker on a
// knownGood-exempt (username, IP) pair — e.g. a shared NAT bucket — could
// spray passwords with a disconnect after each KDF and never revoke the
// 30-day exemption.
//
// The request ctx is the test's own cancelable ctx (calling the handler
// directly, so client and server share one context — over real TCP they
// differ and a client-side cancel is racy). authDisconnectHook (set by the
// test) cancels it at exactly the kdfRan=true moment, inside the handler.

func m5NewServer(t *testing.T) *Server {
	t.Helper()
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	if err := srv.auth.AddUser(context.Background(), "admin", "c0rrect-horse-battery"); err != nil {
		t.Fatalf("AddUser: %v", err)
	}
	// Initialize the throttle maps so tests can seed knownGood directly
	// (ensureThrottleMaps assumes the lock is already held).
	srv.auth.loginThrottle.Lock()
	srv.auth.ensureThrottleMaps()
	srv.auth.loginThrottle.Unlock()
	return srv
}

func m5LoginDirect(t *testing.T, srv *Server, ctx context.Context, user, pw, remoteAddr string) *httptest.ResponseRecorder {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "/api/auth/login",
		strings.NewReader(`{"username":"`+user+`","password": "***"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = remoteAddr
	rec := httptest.NewRecorder()
	srv.handleAuthLogin(rec, req)
	return rec
}

// A single mid-KDF disconnect on a knownGood-exempt pair charges the
// revocation counter exactly once.
func TestLoginMidKDFDisconnectChargesKnownGoodFail(t *testing.T) {
	srv := m5NewServer(t)
	k := knownGoodKey("admin", "10.1.1.5")
	srv.auth.loginThrottle.knownGood[k] = time.Now()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	authDisconnectHook = cancel
	t.Cleanup(func() { authDisconnectHook = nil })

	m5LoginDirect(t, srv, ctx, "admin", "wrong-password-xyz", "10.1.1.5:1234")

	if got := srv.auth.loginThrottle.knownGoodFails[k]; got != 1 {
		t.Fatalf("knownGoodFails = %d, want 1 (a mid-KDF disconnect must charge the revocation counter)", got)
	}
}

// knownGoodRevokeFails mid-KDF disconnects revoke the 30-day exemption.
// The per-IP layer is cleared between iterations so the loop reaches the
// KDF each time (the per-IP budget would otherwise lock at loginFailMax).
func TestLoginMidKDFDisconnectRevokesKnownGoodExemption(t *testing.T) {
	srv := m5NewServer(t)
	k := knownGoodKey("admin", "10.1.1.5")
	srv.auth.loginThrottle.knownGood[k] = time.Now()
	t.Cleanup(func() { authDisconnectHook = nil })

	for i := 0; i < knownGoodRevokeFails; i++ {
		// Reset the per-IP layer so iteration i+1 is not a 429.
		srv.auth.loginThrottle.fails = map[string][]time.Time{}
		srv.auth.loginThrottle.lockout = map[string]time.Time{}

		ctx, cancel := context.WithCancel(context.Background())
		authDisconnectHook = cancel
		m5LoginDirect(t, srv, ctx, "admin", "wrong-password-xyz", "10.1.1.5:1234")
	}

	if _, ok := srv.auth.loginThrottle.knownGood[k]; ok {
		t.Fatalf("knownGood exemption not revoked after %d mid-KDF disconnect fails", knownGoodRevokeFails)
	}
}
