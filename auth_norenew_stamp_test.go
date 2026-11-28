package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// m8 pins: the sliding-cookie renewal check reports due WITHOUT stamping
// cookieIssued — the stamp belongs to the emit, so a noRenew request
// (logout/disable/self-delete) never advances the renewal timer.
// History: docs/DECISIONS.md → no-renew-cookie-stamp.

// TestRenewalCheckDoesNotStamp: an aged session reports due on the check
// and STILL reports due on the immediately-following check — the check
// itself never advances cookieIssued.
func TestRenewalCheckDoesNotStamp(t *testing.T) {
	a, tok := newAuthSessionFixture(t)

	a.mu.Lock()
	s := a.sessions[tok]
	s.cookieIssued = time.Now().Add(-authSessionTTL)
	a.sessions[tok] = s
	a.mu.Unlock()

	for i, call := 0, 0; i < 2; i++ {
		call++
		if _, ok, due, _, _ := a.SessionUserAndRenewal(tok, true); !ok || !due {
			t.Fatalf("call %d: due=%v; want true (aged past half-TTL)", call+1, due)
		}
	}

	a.mu.Lock()
	issued := a.sessions[tok].cookieIssued
	a.mu.Unlock()
	if time.Since(issued) < authSessionTTL/2 {
		t.Fatalf("cookieIssued advanced by the CHECK (%v ago); the stamp belongs to the emit", time.Since(issued))
	}
}

// TestEmitStampsCookieIssued: the emit (stampCookieIssued, what the gate
// calls alongside setAuthCookieLifetime) is what advances the timer —
// after it, the renewal is no longer due.
func TestEmitStampsCookieIssued(t *testing.T) {
	a, tok := newAuthSessionFixture(t)

	a.mu.Lock()
	s := a.sessions[tok]
	s.cookieIssued = time.Now().Add(-authSessionTTL)
	a.sessions[tok] = s
	a.mu.Unlock()

	a.stampCookieIssued(tok)

	if _, ok, due, _, _ := a.SessionUserAndRenewal(tok, true); !ok || due {
		t.Fatalf("after the emit-stamp: due=%v; want false", due)
	}
	// Unknown token: the stamp is a no-op, not an error.
	a.stampCookieIssued("bogus-token")
}

// TestNoRenewFailedDisableDoesNotStamp: the finding's exact scenario,
// end-to-end through the gate — a session aged past half-TTL hits
// /api/auth/disable and the request FAILS (wrong password). No
// Set-Cookie rides the response, the session stays live, and the
// renewal is still due (a stamped check would have delayed the next
// real renewal by half a TTL).
func TestNoRenewFailedDisableDoesNotStamp(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	tok, ok, _ := srv.auth.CreateSession(context.Background(), "admin", "secretpw", false)
	if !ok {
		t.Fatal("CreateSession")
	}
	// Age the cookie past half-TTL: a renewal is due.
	srv.auth.mu.Lock()
	s := srv.auth.sessions[tok]
	s.cookieIssued = time.Now().Add(-authSessionTTL)
	srv.auth.sessions[tok] = s
	srv.auth.mu.Unlock()

	req, err := http.NewRequest("POST", httpSrv.URL+"/api/auth/disable",
		strings.NewReader(`{"current_password": "***"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: authSessionName, Value: tok})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode < 400 {
		t.Fatalf("disable with a wrong password = %d; want 4xx", resp.StatusCode)
	}
	if cs := resp.Header.Values("Set-Cookie"); len(cs) > 0 {
		t.Fatalf("noRenew response carried a Set-Cookie: %v", cs)
	}
	// The session is live (the disable failed) and the renewal is STILL
	// due — the noRenew check must not have stamped.
	srv.auth.mu.Lock()
	live, issued := true, time.Time{}
	if ss, ok := srv.auth.sessions[tok]; ok {
		issued = ss.cookieIssued
	} else {
		live = false
	}
	srv.auth.mu.Unlock()
	if !live {
		t.Fatal("the session died on a FAILED disable")
	}
	if time.Since(issued) < authSessionTTL/2 {
		t.Fatalf("cookieIssued advanced by the noRenew check (%v ago); the stamp belongs to the emit", time.Since(issued))
	}
}
