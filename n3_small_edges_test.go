package main

// Pins for finding N3 (small auth, validation, and observability edges):
// all-whitespace password rejection at both creation gates + the handler
// pre-check, the auth-off reauth guard (no dummy KDF, no "" throttle
// bucket), lockout-engage logging at all three engage sites, zoned-IPv6
// validURL rejection, and the store error-shape fixes.

import (
	"bytes"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pulsemon/internal/store"
)

// TestWhitespacePasswordsRejected: 8+ spaces pass the rune-count floor —
// every creation gate must reject an all-whitespace password as weak.
// Controls: a real password is accepted; surrounding whitespace with real
// content is NOT rejected (whitespace inside a credential is part of the
// credential, per the SMTP-trim stance).
func TestWhitespacePasswordsRejected(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	for _, pw := range []string{"        ", "   \t  \t   ", "\n\n\n\n\n\n\n\n"} {
		if err := a.AddUserMode(t.Context(), "ws.user", pw, false); !errors.Is(err, errPasswordWeak) {
			t.Errorf("AddUserMode(%q) = %v, want errPasswordWeak", pw, err)
		}
	}
	if err := a.AddUserMode(t.Context(), "real.user", "Xk9#mQ2vL$7p", false); err != nil {
		t.Fatalf("control AddUserMode: %v", err)
	}
	if err := a.AddUserMode(t.Context(), "pad.user", " Xk9#mQ2vL$7p ", false); err != nil {
		t.Fatalf("control padded AddUserMode: %v", err)
	}
	if err := a.SetUserPassword(t.Context(), "real.user", "         "); !errors.Is(err, errPasswordWeak) {
		t.Errorf("SetUserPassword(whitespace) = %v, want errPasswordWeak", err)
	}
}

// TestReauthEmptyCallerGuard: with auth off, sessionFrom is "" — the
// destructive endpoints must get a 403 WITHOUT a dummy KDF and WITHOUT a
// "" username bucket in the throttle maps.
func TestReauthEmptyCallerGuard(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodDelete, "/api/auth/users/admin", nil)
	if srv.reauthCurrentPassword(rr, req, "", "whatever") {
		t.Fatal("empty caller must not reauth")
	}
	if rr.Code != http.StatusForbidden {
		t.Fatalf("want 403, got %d", rr.Code)
	}
	if _, ok := srv.auth.loginThrottle.userFails[""]; ok {
		t.Error(`throttle map polluted with a "" username bucket`)
	}
	if _, ok := srv.auth.loginThrottle.userLock[""]; ok {
		t.Error(`userLock polluted with a "" username bucket`)
	}
}

// TestLockoutEngagementLogs: all three engage sites must log once when
// the lockout engages — per-IP (beginAttempt), per-username rolling
// window, and per-username hourly budget.
func TestLockoutEngagementLogs(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(old) })

	key := throttleKey("192.168.1.55") // private → full-address bucket

	// Per-IP: 7 admitted attempts fill the 60s window; the 8th engages.
	for i := 0; i < 7; i++ {
		if ok, _ := a.beginAttempt(key); !ok {
			t.Fatalf("per-IP attempt %d should be admitted", i)
		}
	}
	if ok, _ := a.beginAttempt(key); ok {
		t.Fatal("8th per-IP attempt must be refused")
	}
	if !strings.Contains(buf.String(), "locked out") || !strings.Contains(buf.String(), "IP bucket") {
		t.Errorf("per-IP engage not logged; got %q", buf.String())
	}

	// Per-username rolling: beginUserAttempt appends its own fail on
	// admission (recordUserFail only touches the known-good counters),
	// so 7 admissions fill the account window and the 8th engages.
	buf.Reset()
	for i := 0; i < 7; i++ {
		if ok, _, _ := a.beginUserAttempt("victim", key); !ok {
			t.Fatalf("username attempt %d should be admitted", i)
		}
	}
	if ok, _, _ := a.beginUserAttempt("victim", key); ok {
		t.Fatal("8th username attempt must be refused")
	}
	if !strings.Contains(buf.String(), "locked out") || !strings.Contains(buf.String(), "victim") {
		t.Errorf("username rolling engage not logged; got %q", buf.String())
	}

	// Per-username hourly: the rolling window engages first for a fresh
	// account, so seed the hourly budget directly (the rolling layer
	// stays empty) — the same map seam the disconnect tests use.
	buf.Reset()
	a.ensureThrottleMaps()
	a.loginThrottle.Lock()
	a.loginThrottle.userHour["spray"] = &userHourBudget{start: time.Now(), count: loginHourFailMax}
	a.loginThrottle.Unlock()
	if ok, _, _ := a.beginUserAttempt("spray", key); ok {
		t.Fatal("hourly-budget attempt must be refused")
	}
	if !strings.Contains(buf.String(), "hourly failure budget") || !strings.Contains(buf.String(), "spray") {
		t.Errorf("hourly engage not logged; got %q", buf.String())
	}
}

// TestValidURLRejectsZonedIPv6: url.Parse decodes %25 to % and netip
// parses "fe80::1%eth0" with Zone()="eth0" — validURL must refuse a
// zone'd literal (a probe dial has no link scope). Controls: unzoned
// literals still pass.
func TestValidURLRejectsZonedIPv6(t *testing.T) {
	if validURL("http://[fe80::1%25eth0]") {
		t.Error("zoned IPv6 (%25-encoded) must be rejected")
	}
	if validURL("http://[fe80::1%eth0]") {
		t.Error("raw-% zone form must be rejected (url.Parse already errors)")
	}
	if !validURL("http://[::1]:9443/") {
		t.Error("control: unzoned loopback literal must pass")
	}
	if !validURL("http://[2001:db8::1]") {
		t.Error("control: unzoned global literal must pass")
	}
}

// TestSetUserPasswordWrapsErrUserNotFound: the store's missing-user error
// must be errors.Is-matchable against ErrUserNotFound while keeping the
// human-readable shape (the message is byte-identical to the old one).
func TestSetUserPasswordWrapsErrUserNotFound(t *testing.T) {
	db := newTestDB(t)
	err := db.SetUserPassword("ghost", "hash")
	if !errors.Is(err, store.ErrUserNotFound) {
		t.Fatalf("SetUserPassword(missing) = %v, want ErrUserNotFound", err)
	}
	if err.Error() != "no such user: ghost" {
		t.Errorf("message shape changed: %q", err.Error())
	}
}

// TestActiveSensorIDsScanErrorReturnsNil: a scan error must never hand
// back a PARTIAL id set — resume restores exactly the snapshot.
func TestActiveSensorIDsScanErrorReturnsNil(t *testing.T) {
	src := readSource(t, "internal/store/store.go")
	i := strings.Index(src, "func (db *Store) ActiveSensorIDs(")
	if i < 0 {
		t.Fatal("ActiveSensorIDs not found")
	}
	body := src[i:]
	if end := strings.Index(body, "\n}\n"); end > 0 {
		body = body[:end]
	}
	if strings.Contains(body, "return ids, err") {
		t.Fatal("ActiveSensorIDs must return nil (not a partial set) on a scan error (N3)")
	}
}
