package main

// M4 regression pins: the session-cookie cap.
//
// sessionCookieValues used to return EVERY same-name cookie on the
// request; under MaxHeaderBytes one unauthenticated request could carry
// ~3,000 pulsemon_session cookies, and both authGate and the handler
// scanned them all — each value costing a pass over the global AuthState
// mutex (~6,000 lock acquisitions per request, outside any rate limit).
// The cap bounds the per-request work to maxSessionCookies values.
// Trade-off: a VALID session cookie beyond the cap is not read — far
// beyond any realistic client (shadowing siblings send 1-2; browsers cap
// per-domain cookie counts), and the cap is what makes the bound real.
//
// History: docs/DECISIONS.md → m4-session-cookie-cap

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// m4FloodHeader builds a Cookie header of n same-name cookies with the
// valid token planted at index validAt (0-based); the rest are junk
// values, in the shape a duplicate-cookie flood arrives in.
func m4FloodHeader(t *testing.T, n, validAt int, valid string) string {
	t.Helper()
	parts := make([]string, 0, n)
	for i := 0; i < n; i++ {
		if i == validAt {
			parts = append(parts, authSessionName+"="+valid)
			continue
		}
		parts = append(parts, authSessionName+"=flood-"+strconv.Itoa(i))
	}
	return strings.Join(parts, "; ")
}

// TestM4SessionCookieValuesCapped pins the iterator contract under a
// flood: more than cap duplicates collapse to exactly cap values, in
// client send order — the shadowing contract (send order preserved,
// store acceptance discriminates) survives the cap. Positive control:
// a normal request is untouched.
func TestM4SessionCookieValuesCapped(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/sensors", nil)
	var b strings.Builder
	for i := 0; i < maxSessionCookies+24; i++ {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(authSessionName + "=v" + strconv.Itoa(i))
	}
	req.Header.Set("Cookie", b.String())
	got := sessionCookieValues(req)
	if len(got) != maxSessionCookies {
		t.Fatalf("capped values: %d, want %d", len(got), maxSessionCookies)
	}
	for i, v := range got {
		if want := "v" + strconv.Itoa(i); v != want {
			t.Fatalf("value %d = %q, want %q (send order must survive the cap)", i, v, want)
		}
	}

	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.Header.Set("Cookie", "other=1; "+authSessionName+"=v1; x=2; "+authSessionName+"=v2")
	if got := sessionCookieValues(req2); len(got) != 2 || got[0] != "v1" || got[1] != "v2" {
		t.Fatalf("normal request: %v, want [v1 v2]", got)
	}
}

// TestM4GateIgnoresValidCookieBeyondCap is the load-bearing gate pin:
// the valid token sits PAST the cap (position maxSessionCookies+1), so
// the gate never reads it — 401. Without the cap the gate would scan
// every cookie, find the valid one, and return 200 (behavioral red on
// cap removal).
func TestM4GateIgnoresValidCookieBeyondCap(t *testing.T) {
	srv, tok := newShadowServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/sensors", nil)
	req.Header.Set("Cookie", m4FloodHeader(t, maxSessionCookies+1, maxSessionCookies, tok))
	rr := httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("valid cookie beyond the cap: %d, want 401 (the gate reads at most %d values)", rr.Code, maxSessionCookies)
	}
}

// TestM4GateAcceptsValidCookieAtCap pins the boundary from the other
// side: 15 shadows + the valid token as the LAST allowed value must
// authenticate — the cap may not shrink below the shadowing contract
// (session_cookie_shadow_test.go) for realistic clients.
func TestM4GateAcceptsValidCookieAtCap(t *testing.T) {
	srv, tok := newShadowServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/sensors", nil)
	req.Header.Set("Cookie", m4FloodHeader(t, maxSessionCookies, maxSessionCookies-1, tok))
	rr := httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("valid cookie at the cap: %d, want 200 (shadow contract at the boundary)", rr.Code)
	}
}
