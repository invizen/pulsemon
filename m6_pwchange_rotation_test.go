package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// M6 pins: password-change rotation vs authGate renewal.

func m6Fixture(t *testing.T, secure bool) (*Server, string) {
	t.Helper()
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	tok, ok, _ := srv.auth.CreateSession(context.Background(), "admin", "secretpw", secure)
	if !ok {
		t.Fatal("CreateSession")
	}
	return srv, tok
}

func m6AgeCookie(srv *Server, tok string) {
	srv.auth.mu.Lock()
	s := srv.auth.sessions[tok]
	s.cookieIssued = time.Now().Add(-authSessionTTL)
	srv.auth.sessions[tok] = s
	srv.auth.mu.Unlock()
}

func m6Change(srv *Server, tok string, https bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/api/auth/users/admin/password",
		strings.NewReader(`{"current_password":"secretpw","password":"another-secret-pw"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: authSessionName, Value: tok})
	if https {
		req.TLS = &tls.ConnectionState{}
	}
	rec := httptest.NewRecorder()
	srv.authGate().ServeHTTP(rec, req)
	return rec
}

func m6Cookies(rec *httptest.ResponseRecorder) []*http.Cookie {
	var out []*http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == authSessionName {
			out = append(out, c)
		}
	}
	return out
}

// A renewal-due caller changing their password gets exactly ONE session
// Set-Cookie — the rotated token — not a renewal of the dying old token
// riding ahead of it.
func TestPasswordChangeSingleSetCookieWhenRenewalDue(t *testing.T) {
	srv, tok := m6Fixture(t, false)
	m6AgeCookie(srv, tok)
	rec := m6Change(srv, tok, false)
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	cs := m6Cookies(rec)
	if len(cs) != 1 {
		t.Fatalf("got %d session Set-Cookie headers %v; want exactly 1", len(cs), rec.Header().Values("Set-Cookie"))
	}
	if cs[0].Value == tok || cs[0].Value == "" {
		t.Fatalf("the single cookie must carry the NEW token, got %q", cs[0].Value)
	}
	if _, ok := srv.auth.SessionUser(context.Background(), cs[0].Value); !ok {
		t.Fatal("rotated token is not a live session")
	}
}

// Ratchet-up: an HTTP-minted session rotating its password over HTTPS
// must end up pinned Secure.
func TestPasswordChangeRatchetsSecureUp(t *testing.T) {
	srv, tok := m6Fixture(t, false)
	rec := m6Change(srv, tok, true)
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	cs := m6Cookies(rec)
	if len(cs) != 1 || !cs[0].Secure {
		t.Fatalf("cookie must be Secure after an HTTPS change: %v", rec.Header().Values("Set-Cookie"))
	}
	if !srv.auth.SessionCookieSecure(cs[0].Value) {
		t.Fatal("rotated session's cookieSecure pin is false; the ratchet must OR, not overwrite")
	}
}

// And the reverse must not ratchet down: a Secure-pinned session changing
// over plain HTTP keeps its pin.
func TestPasswordChangeKeepsSecurePin(t *testing.T) {
	srv, tok := m6Fixture(t, true)
	rec := m6Change(srv, tok, false)
	cs := m6Cookies(rec)
	if rec.Code != 200 || len(cs) != 1 || !srv.auth.SessionCookieSecure(cs[0].Value) {
		t.Fatalf("pin lost: code=%d %v", rec.Code, rec.Header().Values("Set-Cookie"))
	}
}

// A failed rotation fails closed (all sessions dropped) — the handler must
// log it and CLEAR the client cookie rather than silently 200 with a dead one.
func TestPasswordChangeRotateFailureClearsCookie(t *testing.T) {
	srv, tok := m6Fixture(t, false)
	old := newSessionTokenFn
	newSessionTokenFn = func() (string, error) { return "", errors.New("entropy exhausted") }
	defer func() { newSessionTokenFn = old }()
	rec := m6Change(srv, tok, false)
	cs := m6Cookies(rec)
	if len(cs) != 1 || cs[0].Value != "" || cs[0].MaxAge >= 0 {
		t.Fatalf("want one clearing Set-Cookie, got %v", rec.Header().Values("Set-Cookie"))
	}
	if _, ok := srv.auth.SessionUser(context.Background(), tok); ok {
		t.Fatal("old session survived a failed rotation (must fail closed)")
	}
}

// Another user's password path is NOT noRenew-exempt (the handler 404s it
// anyway); only the caller's own path is exempt — a renewal-due request to
// somebody else's path still renews normally.
func TestNoRenewOnlyForOwnPasswordPath(t *testing.T) {
	srv, tok := m6Fixture(t, false)
	m6AgeCookie(srv, tok)
	req := httptest.NewRequest("POST", "/api/auth/users/bob/password", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: authSessionName, Value: tok})
	rec := httptest.NewRecorder()
	srv.authGate().ServeHTTP(rec, req)
	if rec.Code != 404 || len(m6Cookies(rec)) != 1 {
		t.Fatalf("code=%d cookies=%v; want 404 + a normal renewal", rec.Code, rec.Header().Values("Set-Cookie"))
	}
}
