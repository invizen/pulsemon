package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func ageSessionCookie(t *testing.T, srv *Server, tok string) {
	t.Helper()
	srv.auth.mu.Lock()
	sess := srv.auth.sessions[tok]
	sess.cookieIssued = time.Now().Add(-authSessionTTL)
	srv.auth.sessions[tok] = sess
	srv.auth.mu.Unlock()
}

// mustAddUser adds a dashboard user (first is admin).
func mustAddUser(t *testing.T, srv *Server, user, pw string) {
	t.Helper()
	if err := srv.auth.AddUser(context.Background(), user, pw); err != nil {
		t.Fatal(err)
	}
}

// mustSession mints a live session for user.
func mustSession(t *testing.T, srv *Server, user, pw string) string {
	t.Helper()
	tok, ok, _ := srv.auth.CreateSession(context.Background(), user, pw, false)
	if !ok {
		t.Fatalf("CreateSession(%s)", user)
	}
	return tok
}

// setCookies parses the response's Set-Cookie headers for the session
// cookie (empty value = the clearing form).
func setCookies(t *testing.T, rr *httptest.ResponseRecorder) []string {
	t.Helper()
	var out []string
	for _, raw := range rr.Result().Header.Values("Set-Cookie") {
		c, err := http.ParseSetCookie(raw)
		if err != nil {
			t.Fatalf("unparseable Set-Cookie %q: %v", raw, err)
		}
		if c.Name == authSessionName {
			out = append(out, c.Value)
		}
	}
	return out
}

// TestLogoutSkipsSlidingRenewal: an aged session logging out must get
// exactly ONE Set-Cookie — the clear. Renewing the token
// ahead of the handler's clear would emit two Set-Cookies for one name, and
// a re-issued token for a session about to die.
func TestLogoutSkipsSlidingRenewal(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mustAddUser(t, srv, "admin", "secretpw")
	tok := mustSession(t, srv, "admin", "secretpw")
	ageSessionCookie(t, srv, tok)

	req := httptest.NewRequest("POST", "/api/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: authSessionName, Value: tok})
	rr := httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("logout: %d", rr.Code)
	}
	cookies := setCookies(t, rr)
	if len(cookies) != 1 {
		t.Fatalf("logout Set-Cookie count = %d (%v); want 1 (the clear, no renewal)", len(cookies), cookies)
	}
	if cookies[0] != "" {
		t.Fatalf("logout cookie value = %q; want empty (clear)", cookies[0])
	}
}

// TestDisableSkipsSlidingRenewal: same contract on /api/auth/disable — the
// last authenticated response must carry only the clearing cookie.
func TestDisableSkipsSlidingRenewal(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mustAddUser(t, srv, "admin", "secretpw")
	mustAddUser(t, srv, "viewer", "viewerpw")
	tok := mustSession(t, srv, "admin", "secretpw")
	ageSessionCookie(t, srv, tok)

	req := httptest.NewRequest("POST", "/api/auth/disable", strings.NewReader(`{"current_password":"secretpw"}`))
	req.AddCookie(&http.Cookie{Name: authSessionName, Value: tok})
	rr := httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("disable: %d %s", rr.Code, rr.Body.String())
	}
	cookies := setCookies(t, rr)
	if len(cookies) != 1 {
		t.Fatalf("disable Set-Cookie count = %d (%v); want 1 (the clear, no renewal)", len(cookies), cookies)
	}
	if cookies[0] != "" {
		t.Fatalf("disable cookie value = %q; want empty (clear)", cookies[0])
	}
}

// TestSelfDeleteClearsRenewedCookie: an admin deleting their own account
// with an aged session must get the clearing cookie — renewing
// the token moments before the delete would leave the response with no
// Set-Cookie at all, so the browser keeps presenting the dead renewed token.
func TestSelfDeleteClearsRenewedCookie(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mustAddUser(t, srv, "admin", "secretpw")
	mustAddUser(t, srv, "viewer", "viewerpw")
	tok := mustSession(t, srv, "admin", "secretpw")
	ageSessionCookie(t, srv, tok)

	req := httptest.NewRequest("DELETE", "/api/auth/users/admin", strings.NewReader(`{"current_password":"secretpw"}`))
	req.AddCookie(&http.Cookie{Name: authSessionName, Value: tok})
	rr := httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("self-delete: %d %s", rr.Code, rr.Body.String())
	}
	cookies := setCookies(t, rr)
	if len(cookies) != 1 || cookies[0] != "" {
		t.Fatalf("self-delete Set-Cookie = %v; want exactly [\"\"] (the clear)", cookies)
	}
}

// TestSelfDeleteOtherUserNoCookie: deleting someone else's account must NOT
// clear the caller's (live) cookie — the clear is self-delete-only.
func TestSelfDeleteOtherUserNoCookie(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mustAddUser(t, srv, "admin", "secretpw")
	mustAddUser(t, srv, "viewer", "viewerpw")
	mustAddUser(t, srv, "third", "thirdpw1")
	tok := mustSession(t, srv, "admin", "secretpw")

	req := httptest.NewRequest("DELETE", "/api/auth/users/viewer", strings.NewReader(`{"current_password":"secretpw"}`))
	req.AddCookie(&http.Cookie{Name: authSessionName, Value: tok})
	rr := httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete other: %d %s", rr.Code, rr.Body.String())
	}
	if cookies := setCookies(t, rr); len(cookies) != 0 {
		t.Fatalf("delete-other Set-Cookie = %v; want none (caller session is live)", cookies)
	}
}

// TestRenewalStillIssuesOnNormalTraffic: positive control — an aged session
// on an ordinary authenticated read MUST still get the renewal (the skip is
// logout/disable-only, not a global renewal kill).
func TestRenewalStillIssuesOnNormalTraffic(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mustAddUser(t, srv, "admin", "secretpw")
	tok := mustSession(t, srv, "admin", "secretpw")
	ageSessionCookie(t, srv, tok)

	req := httptest.NewRequest("GET", "/api/sensors", nil)
	req.AddCookie(&http.Cookie{Name: authSessionName, Value: tok})
	rr := httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("sensors: %d", rr.Code)
	}
	cookies := setCookies(t, rr)
	if len(cookies) != 1 || cookies[0] != tok {
		t.Fatalf("normal-traffic Set-Cookie = %v; want [%s] (the renewal)", cookies, tok)
	}
}

// ---- consolidated from cookie_secure_test.go ----

// The session cookie Secure decision is pinned at mint and carried through
// sliding renewals (a renewal must not drop Secure).

func TestCookieSecurePinAcrossRenewal(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	if err := a.AddUserMode(context.Background(), "admin", "secretpw", true); err != nil {
		t.Fatal(err)
	}
	age := func(tok string) {
		a.mu.Lock()
		s := a.sessions[tok]
		s.cookieIssued = time.Now().Add(-authSessionTTL)
		a.sessions[tok] = s
		a.mu.Unlock()
	}

	secureTok, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", true)
	if !ok {
		t.Fatal("CreateSession(secure) failed")
	}
	plainTok, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false)
	if !ok {
		t.Fatal("CreateSession failed")
	}
	age(secureTok)
	age(plainTok)

	if _, _, due, pin, _ := a.SessionUserAndRenewal(context.Background(), secureTok, true); !due || !pin {
		t.Fatalf("Secure-minted session lost its pin: due=%v pin=%v", due, pin)
	}
	if _, _, due, pin, _ := a.SessionUserAndRenewal(context.Background(), plainTok, true); !due || pin {
		t.Fatalf("plain session wrongly reported a Secure pin: due=%v pin=%v", due, pin)
	}
}

// ---- consolidated from m11_session_rotation_test.go ----

// M11 pins: a password change must ROTATE the caller's session, not
// keep it. The old contract (dropUserSessionsExcept keeping the
// caller's token) left a stolen copy of the change-password cookie
// valid for up to authSessionMaxAge across every non-reauth endpoint.

// m11TokenFromJar pulls the pulsemon_session value out of a client's jar.
func m11TokenFromJar(t *testing.T, jar *cookiejar.Jar, baseURL string) string {
	t.Helper()
	u, err := url.Parse(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range jar.Cookies(u) {
		if c.Name == authSessionName {
			return c.Value
		}
	}
	t.Fatalf("no %s cookie in jar for %s", authSessionName, baseURL)
	return ""
}

// m11SetCookieValue extracts the named cookie's value from Set-Cookie headers.
func m11SetCookieValue(t *testing.T, headers []string, name string) string {
	t.Helper()
	prefix := name + "="
	for _, h := range headers {
		v, _, _ := strings.Cut(h, ";")
		if val, ok := strings.CutPrefix(v, prefix); ok {
			return val
		}
	}
	return ""
}

// TestM11RotateUserSessionsDropsAllAndMints pins M11 at the store level:
// EVERY session of the rotating user dies — not just the "other" ones,
// which was the keep-session defect — while another user's session
// survives. Positive controls: the minted token resolves, and the
// generation counters move (an in-flight login that verified the OLD
// hash must abort at CreateSession's gates, not slip through).
func TestM11RotateUserSessionsDropsAllAndMints(t *testing.T) {
	a, firstTok := newAuthSessionFixture(t) // admin/secretpw + one live session
	secondTok, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false)
	if !ok {
		t.Fatal("second CreateSession failed")
	}
	if err := a.AddUser(context.Background(), "helper", "helper-pw-123"); err != nil {
		t.Fatal(err)
	}
	helperTok, ok, _ := a.CreateSession(context.Background(), "helper", "helper-pw-123", false)
	if !ok {
		t.Fatal("helper CreateSession failed")
	}

	a.mu.Lock()
	genBefore, credBefore := a.removeGen, a.credGen["admin"]
	a.mu.Unlock()

	// The rotation binds its mint to the COMMITTED hash (m9): pass the
	// hash the row carries now — the happy path of the new gate.
	adminHash, err := a.db.UserHashCtx(context.Background(), "admin")
	if err != nil {
		t.Fatalf("UserHashCtx: %v", err)
	}
	newTok, err := a.RotateUserSessions("admin", true, genBefore, adminHash)
	if err != nil {
		t.Fatalf("RotateUserSessions: %v", err)
	}
	if newTok == "" || newTok == firstTok || newTok == secondTok {
		t.Fatalf("rotated token %q: want a fresh value distinct from both prior tokens", newTok)
	}
	if u, ok := a.SessionUser(context.Background(), firstTok); ok {
		t.Errorf("first admin session still resolves to %q — M11: the rotation drops ALL of them", u)
	}
	if u, ok := a.SessionUser(context.Background(), secondTok); ok {
		t.Errorf("second admin session still resolves to %q — M11: the rotation drops ALL of them", u)
	}
	// Generations + cache eviction are checked BEFORE SessionUser(newTok):
	// resolving the fresh token is a cache MISS (the rotation evicted it)
	// that re-primes userOKCache[admin] and would mask the eviction.
	a.mu.Lock()
	genAfter, credAfter := a.removeGen, a.credGen["admin"]
	_, cacheStill := a.userOKCache["admin"]
	a.mu.Unlock()
	if credAfter == credBefore {
		t.Errorf("credGen[admin] did not move (%d→%d) — an in-flight login on the OLD hash could slip through", credBefore, credAfter)
	}
	// m-8: a rotation is NOT a removal — removeGen must stay put, or
	// concurrent unrelated rotations cross-abort (each sees the changed
	// generation and deletes its own sessions). The per-user credGen
	// bump above is what invalidates in-flight logins of THIS user.
	if genAfter != genBefore {
		t.Errorf("removeGen moved (%d→%d) on a rotation — m-8: removeGen is the REMOVAL generation", genBefore, genAfter)
	}
	if cacheStill {
		t.Error("userOKCache[admin] survived the rotation — a zombie session could ride it")
	}
	if u, ok := a.SessionUser(context.Background(), newTok); !ok || u != "admin" {
		t.Errorf("rotated token: user=%q ok=%v, want admin/true", u, ok)
	}
	if u, ok := a.SessionUser(context.Background(), helperTok); !ok || u != "helper" {
		t.Errorf("helper session: user=%q ok=%v, want helper/true (other users unaffected)", u, ok)
	}
	if !a.SessionCookieSecure(newTok) {
		t.Error("rotated session lost its mint-time Secure pin")
	}
}

// TestM11PasswordChangeRotatesCallerCookie pins M11 end to end: the
// password-change response hands the caller a FRESH session cookie, the
// caller's OLD token is dead at the store (a stolen copy of it must not
// ride for authSessionMaxAge), a second session for the same account
// (the stolen-cookie shape) dies with it, and the owner — whose jar
// picked up the rotated cookie — is NOT locked out (positive control).
func TestM11PasswordChangeRotatesCallerCookie(t *testing.T) {
	_, httpSrv, _, auth := adminFlagServer(t)

	ojar, _ := cookiejar.New(nil)
	owner := &http.Client{Jar: ojar}
	bootstrapAdmin(t, owner, httpSrv.URL)
	if code := postJSONStatus(t, owner, httpSrv.URL+"/api/auth/login",
		`{"username":"admin","password":"secretpw"}`); code != 200 {
		t.Fatalf("owner login: %d", code)
	}
	oldTok := m11TokenFromJar(t, ojar, httpSrv.URL)

	// A second legitimate session for the SAME account — what a stolen
	// cookie looks like to the server.
	ajar, _ := cookiejar.New(nil)
	attacker := &http.Client{Jar: ajar}
	if code := postJSONStatus(t, attacker, httpSrv.URL+"/api/auth/login",
		`{"username":"admin","password":"secretpw"}`); code != 200 {
		t.Fatalf("attacker login: %d", code)
	}
	stolenTok := m11TokenFromJar(t, ajar, httpSrv.URL)

	req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/api/auth/users/admin/password",
		strings.NewReader(`{"current_password":"secretpw","password":"newpass99"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := owner.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	setCookies := resp.Header.Values("Set-Cookie")
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("owner change: %d, want 200", resp.StatusCode)
	}
	newTok := m11SetCookieValue(t, setCookies, authSessionName)
	if newTok == "" {
		t.Fatal("password-change response carried no Set-Cookie — the caller was rotated into a logged-out state")
	}
	if newTok == oldTok {
		t.Fatal("Set-Cookie reused the old token — the rotation did not rotate")
	}
	if u, ok := auth.SessionUser(context.Background(), oldTok); ok {
		t.Errorf("caller's OLD token still resolves to %q — the M11 defect shape", u)
	}
	if u, ok := auth.SessionUser(context.Background(), stolenTok); ok {
		t.Errorf("attacker's session still resolves to %q — a legitimate change drops EVERY session", u)
	}
	if u, ok := auth.SessionUser(context.Background(), newTok); !ok || u != "admin" {
		t.Errorf("rotated token: user=%q ok=%v, want admin/true", u, ok)
	}
	if !authedStatus(t, owner, httpSrv.URL) {
		t.Error("owner locked out by its own password change — the rotated cookie must keep the jar working")
	}
	if authedStatus(t, attacker, httpSrv.URL) {
		t.Error("attacker still authenticated after a legitimate password change")
	}
}

// ---- consolidated from m4_cookie_cap_test.go ----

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

// ---- consolidated from m6_pwchange_rotation_test.go ----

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

// ---- consolidated from session_cookie_shadow_test.go ----

// Cookie-shadowing regression tests.
//
// RFC 6265 does not isolate cookies by port: every app on the same
// homelab IP shares one cookie jar per domain, and browsers sort
// same-name cookies by PATH length (longest first) when sending them.
// A sibling app that sets pulsemon_session=x; Path=/api (or a sibling
// subdomain setting the same name) therefore sends its cookie AHEAD of
// Pulsemon's Path=/ cookie on every /api/* request. r.Cookie() returns
// only the FIRST same-name cookie, so the stranger's value won the
// session lookup: a browser holding a perfectly valid session got 401
// on every gated route (the login→401 loop), /api/auth/status reported
// unauthenticated, healthz hid the version, and logout dropped the
// stranger's value while the operator's session survived.
//
// The fix: every read site iterates ALL same-name cookies and accepts
// through the session store (sessionCookieValues / sessionCookieFrom) —
// store acceptance is the only discriminator cookie order cannot spoof.

// shadowCookieRequest builds a request whose Cookie header carries two
// same-name cookies in the exact order a browser sends them when the
// shadowing app's longer-Path cookie sorts ahead of Pulsemon's: the
// stranger's value FIRST, the operator's valid token second.
func shadowCookieRequest(t *testing.T, method, path, shadow, valid string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Cookie", authSessionName+"="+shadow+"; "+authSessionName+"="+valid)
	return req
}

// newShadowServer builds a server with one admin account and a live
// session, returning the server and the session token.
func newShadowServer(t *testing.T) (*Server, string) {
	t.Helper()
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	tok, ok, _ := srv.auth.CreateSession(context.Background(), "admin", "secretpw", false)
	if !ok {
		t.Fatal("CreateSession failed")
	}
	return srv, tok
}

const shadowValue = "shadow-value-from-sibling-app"

// TestSessionCookieValues pins the iterator contract: every same-name
// value in client send order, other cookie names ignored, empty when
// none.
func TestSessionCookieValues(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/sensors", nil)
	req.Header.Set("Cookie", "other=1; "+authSessionName+"=v1; x=2; "+authSessionName+"=v2")
	got := sessionCookieValues(req)
	if len(got) != 2 || got[0] != "v1" || got[1] != "v2" {
		t.Fatalf("sessionCookieValues: %v, want [v1 v2]", got)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.Header.Set("Cookie", "other=1")
	if got := sessionCookieValues(req2); len(got) != 0 {
		t.Fatalf("no session cookies: %v, want empty", got)
	}

	req3 := httptest.NewRequest(http.MethodGet, "/", nil)
	if got := sessionCookieValues(req3); got != nil {
		t.Fatalf("no Cookie header: %v, want nil", got)
	}
}

// TestShadowedSessionCookieGate is the DoS pin: the browser's send order
// (shadowing cookie FIRST, valid token second) must authenticate.
// Reading only the first cookie would make a valid session read as absent
// on every /api/* request — the login→401 loop.
func TestShadowedSessionCookieGate(t *testing.T) {
	srv, tok := newShadowServer(t)

	// 1. A gated route: the valid cookie behind the shadow must win.
	rr := httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, shadowCookieRequest(t, http.MethodGet, "/api/sensors", shadowValue, tok))
	if rr.Code != http.StatusOK {
		t.Fatalf("shadowed /api/sensors: %d, want 200 (valid cookie must beat the shadow)", rr.Code)
	}

	// 2. /api/auth/status (gate-exempt): the sessionFrom cookie
	// fallback is the ONLY check here — dispatch through the mux so
	// the gate's context stash can't mask it (admin_gate_test.go
	// convention). The operator reads as authenticated.
	rr = httptest.NewRecorder()
	srv.Mux().ServeHTTP(rr, shadowCookieRequest(t, http.MethodGet, "/api/auth/status", shadowValue, tok))
	var st authStatusPayload
	if err := json.NewDecoder(rr.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	if rr.Code != http.StatusOK || !st.Authed || st.User != "admin" {
		t.Fatalf("shadowed /api/auth/status: %d authed=%v user=%q, want 200/authed/admin", rr.Code, st.Authed, st.User)
	}

	// 3. healthz version reveal: the live session must be seen.
	rr = httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, shadowCookieRequest(t, http.MethodGet, "/api/healthz", shadowValue, tok))
	var hz map[string]any
	if err := json.NewDecoder(rr.Body).Decode(&hz); err != nil {
		t.Fatal(err)
	}
	if rr.Code != http.StatusOK || hz["version"] != Version {
		t.Fatalf("shadowed /api/healthz: %d version=%v, want 200/%q (a live session reveals it)", rr.Code, hz["version"], Version)
	}

	// 4. Negative control: a shadow with NO valid cookie behind it is
	// still a 401 — acceptance is by store lookup, not cookie count.
	rr = httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, shadowCookieRequest(t, http.MethodGet, "/api/sensors", shadowValue, "another-bogus"))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("bogus-only cookies: %d, want 401", rr.Code)
	}
}

// TestShadowedLogoutDropsValidSession pins the logout arm: a shadowed
// logout must drop the operator's REAL session. Dropping only the first
// cookie's value (the stranger's) would let the operator's
// session survive a logout.
func TestShadowedLogoutDropsValidSession(t *testing.T) {
	srv, tok := newShadowServer(t)

	// No Origin header: a non-browser client, which the CSRF gate
	// allows (csrf_test.go pins that arm).
	rr := httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, shadowCookieRequest(t, http.MethodPost, "/api/auth/logout", shadowValue, tok))
	if rr.Code != http.StatusOK {
		t.Fatalf("shadowed logout: %d, want 200", rr.Code)
	}

	// The operator's session must be GONE now.
	req := httptest.NewRequest(http.MethodGet, "/api/sensors", nil)
	req.AddCookie(&http.Cookie{Name: authSessionName, Value: tok})
	rr = httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("after shadowed logout: %d, want 401 (the real session must be dropped)", rr.Code)
	}
}

// ---- consolidated from session_cookie_slide_test.go ----

// TestFix_SessionCookieSlides pins the sliding-cookie fix: the session
// cookie was issued once at login with a fixed Max-Age=7d, and
// ValidSession slid only the IN-MEMORY expiry — so the browser deleted
// the cookie exactly 7 days after login even for a daily user, defeating
// the sliding-session design (server expiry = last-use+7d is always >=
// cookie expiry = login+7d, so the cookie always died first). The gate
// now re-issues the SAME token once the cookie ages past half the TTL
// (the gate's renewal decision), and SessionUser (the gate-exempt /api/auth/status
// path) slides like ValidSession. A regression fails (no Set-Cookie on an
// aged session; SessionUser leaves the backdated expiry alone).
func TestFix_SessionCookieSlides(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}

	// Login: cookie issued, cookieIssued = now.
	resp, err := client.Post(httpSrv.URL+"/api/auth/login", "application/json", strings.NewReader(`{"username":"admin","password":"secretpw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login: %d", resp.StatusCode)
	}

	// A fresh (young) session must NOT re-issue: no Set-Cookie on a
	// normal authenticated request (no per-poll header churn).
	resp, err = client.Get(httpSrv.URL + "/api/sensors")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sensors: %d", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == authSessionName {
			t.Fatalf("young session re-issued a cookie on a plain request: %v (at most one per half-TTL of activity)", c)
		}
	}

	// Age the cookie past half the TTL (5d) — as a daily user's cookie
	// would be on day 5. The next authenticated request must re-issue
	// the SAME token with a fresh 7-day Max-Age.
	su, _ := url.Parse(httpSrv.URL)
	var tok string
	for _, c := range jar.Cookies(su) {
		if c.Name == authSessionName {
			tok = c.Value
		}
	}
	if tok == "" {
		t.Fatal("no session cookie in jar")
	}
	srv.auth.mu.Lock()
	s := srv.auth.sessions[tok]
	s.cookieIssued = time.Now().Add(-5 * 24 * time.Hour)
	srv.auth.sessions[tok] = s
	srv.auth.mu.Unlock()

	resp, err = client.Get(httpSrv.URL + "/api/sensors")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sensors after aged cookie: %d", resp.StatusCode)
	}
	var reissued *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == authSessionName {
			reissued = c
		}
	}
	if reissued == nil {
		t.Fatal("aged session (cookie 5d old): no Set-Cookie re-issue — the browser would delete the cookie at day 7 and log the active user out (the sliding design is defeated)")
	}
	if reissued.Value != tok {
		t.Errorf("re-issued cookie value = %q, want the SAME token %q (refresh, not rotate)", reissued.Value, tok)
	}
	if reissued.MaxAge != int(authSessionTTL.Seconds()) {
		t.Errorf("re-issued cookie MaxAge = %d, want %d (full TTL from now)", reissued.MaxAge, int(authSessionTTL.Seconds()))
	}

	// A second request right after: no immediate re-issue (the stamp
	// was refreshed by the re-issue).
	resp, err = client.Get(httpSrv.URL + "/api/sensors")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for _, c := range resp.Cookies() {
		if c.Name == authSessionName {
			t.Fatalf("cookie re-issued again immediately (the stamp must reset after a re-issue): %v", c)
		}
	}

	// SessionUser (the gate-exempt /api/auth/status path) must slide like
	// ValidSession: backdate the expiry an hour, call SessionUser, and the
	// expiry must be back at now+TTL.
	srv.auth.mu.Lock()
	s = srv.auth.sessions[tok]
	s.expiry = time.Now().Add(authSessionTTL - time.Hour)
	srv.auth.sessions[tok] = s
	srv.auth.mu.Unlock()
	if _, ok := srv.auth.SessionUser(context.Background(), tok); !ok {
		t.Fatal("SessionUser rejected a live session")
	}
	srv.auth.mu.Lock()
	after := srv.auth.sessions[tok].expiry
	srv.auth.mu.Unlock()
	want := time.Now().Add(authSessionTTL)
	if after.Before(want.Add(-2*time.Second)) || after.After(want.Add(2*time.Second)) {
		t.Errorf("SessionUser did not slide expiry to now+TTL: got %v, want ~ %v", after, want)
	}
}

// TestFix_RenewalCookieCappedByMaxAge: the re-issue
// lifetime is min(authSessionTTL, created + authSessionMaxAge − now).
// Uncapped, a renewal on day 29.x handed the browser a fresh Max-Age=7d
// cookie for a session the server rejects within a day — the browser kept
// sending a cookie it believed was a week young while every request 401d
// at the absolute cap. Capped, the browser drops the cookie when the
// session actually dies; a session at/past the cap gets no renewal at all.
//
// Method-level: SessionUserAndRenewal's maxAge return is the capped
// lifetime (full TTL for a young session, ≈1d at day 29, 0/due=false at
// the cap).
// Gate-level: the Set-Cookie on a day-29 renewal carries Max-Age ≈ 1d —
// NOT the full 7d — and the value is the same token.
func TestFix_RenewalCookieCappedByMaxAge(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}

	age := func(tok string, created time.Time, issued time.Time) {
		srv.auth.mu.Lock()
		s := srv.auth.sessions[tok]
		s.created = created
		s.cookieIssued = issued
		// Keep the sliding expiry comfortably alive: the renewal question
		// is the ABSOLUTE cap, not the idle window.
		s.expiry = time.Now().Add(authSessionTTL)
		srv.auth.sessions[tok] = s
		srv.auth.mu.Unlock()
	}

	// Method level: young session → full TTL on renewal.
	tok, ok, _ := srv.auth.CreateSession(context.Background(), "admin", "secretpw", false)
	if !ok {
		t.Fatal("CreateSession failed")
	}
	age(tok, time.Now().Add(-10*24*time.Hour), time.Now().Add(-authSessionTTL/2))
	if _, _, due, _, maxAge := srv.auth.SessionUserAndRenewal(context.Background(), tok, true); !due || maxAge != authSessionTTL {
		t.Fatalf("day-10 renewal: due=%v maxAge=%v, want due + full %v", due, maxAge, authSessionTTL)
	}
	// Day 29 + 1h (→ ~23h remaining): renewal due, lifetime capped to the
	// remaining absolute lifetime, not the full TTL.
	age(tok, time.Now().Add(-29*24*time.Hour-time.Hour), time.Now().Add(-authSessionTTL/2))
	if _, _, due, _, maxAge := srv.auth.SessionUserAndRenewal(context.Background(), tok, true); !due || maxAge > 24*time.Hour || maxAge < 22*time.Hour {
		t.Fatalf("day-29 renewal: due=%v maxAge=%v, want due + ~23h cap (not the full %v)", due, maxAge, authSessionTTL)
	}
	// At/past the cap: no renewal (the session is dead to validation
	// anyway; advertising any cookie life would be a lie).
	age(tok, time.Now().Add(-30*24*time.Hour-time.Hour), time.Now().Add(-authSessionTTL/2))
	if _, _, due, _, maxAge := srv.auth.SessionUserAndRenewal(context.Background(), tok, true); due || maxAge != 0 {
		t.Fatalf("past-cap renewal: due=%v maxAge=%v, want no renewal", due, maxAge)
	}

	// Gate level: real login, age to day 29 (+1d → ~1d remaining), one
	// authenticated request must re-issue with Max-Age ≈ 1d.
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	resp, err := client.Post(httpSrv.URL+"/api/auth/login", "application/json", strings.NewReader(`{"username":"admin","password":"secretpw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login: %d", resp.StatusCode)
	}
	u, _ := url.Parse(httpSrv.URL)
	var tok2 string
	for _, c := range jar.Cookies(u) {
		if c.Name == authSessionName {
			tok2 = c.Value
		}
	}
	if tok2 == "" {
		t.Fatal("no session cookie in jar")
	}
	age(tok2, time.Now().Add(-29*24*time.Hour), time.Now().Add(-authSessionTTL/2))
	resp, err = client.Get(httpSrv.URL + "/api/sensors")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sensors at day 29: %d", resp.StatusCode)
	}
	var reissued *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == authSessionName {
			reissued = c
		}
	}
	if reissued == nil {
		t.Fatal("day-29 aged cookie got no re-issue")
	}
	if reissued.Value != tok2 {
		t.Errorf("re-issue rotated the token: %q", reissued.Value)
	}
	wantMax := int((24 * time.Hour).Seconds())
	if reissued.MaxAge <= 0 || reissued.MaxAge > wantMax {
		t.Errorf("re-issue Max-Age = %d, want ≈ %d (capped to the remaining absolute lifetime, NOT the full %d)", reissued.MaxAge, wantMax, int(authSessionTTL.Seconds()))
	}
}

// ---- consolidated from session_validsession_test.go ----

// ValidSession is the test-suite twin of SessionUser (the production
// session validator): it exists so session semantics can be asserted as a
// boolean validity test, and production never calls it (m6 sweep — moved
// out of auth.go so the production file carries only live code).

// ValidSession validates a session token: a live hit slides its expiry
// forward; an unknown, expired, OR past-max-age token is rejected AND
// deleted — the returned value is the validity test, never just a map hit.
// Delegates to SessionUserAndRenewal (the production core) so the test
// twin can't drift from gate semantics.
func (a *AuthState) ValidSession(tok string) bool {
	_, ok, _, _, _ := a.SessionUserAndRenewal(context.Background(), tok, false)
	return ok
}

// ---- consolidated from m2_login_norenew_test.go ----

func TestM2LoginIsNoRenew(t *testing.T) {
	src := readSource(t, "api_middleware.go")
	i := strings.Index(src, "noRenew := r.URL.Path ==")
	if i < 0 {
		t.Fatal("noRenew list not found (pin anchor drifted)")
	}
	window := src[i : i+300]
	if !strings.Contains(window, `"/api/auth/login"`) {
		t.Fatal("/api/auth/login missing from noRenew — a renewal Set-Cookie for the old token ships ahead of the new one")
	}
}

func TestM2LoginDropsPriorSessions(t *testing.T) {
	src := readSource(t, "auth_handlers.go")
	i := strings.Index(src, "func (s *Server) handleAuthLogin(")
	if i < 0 {
		t.Fatal("handleAuthLogin not found (pin anchor drifted)")
	}
	end := strings.Index(src[i:], "\nfunc ")
	body := src[i : i+end]
	j := strings.Index(body, "s.auth.loginSuccess")
	k := strings.Index(body, "s.setAuthCookie")
	if j < 0 || k < 0 || j > k {
		t.Fatal("handleAuthLogin anchors drifted")
	}
	mid := body[j:k]
	if !strings.Contains(mid, "sessionCookieValues(r)") || !strings.Contains(mid, "DropSession(") {
		t.Fatal("handleAuthLogin does not drop prior session tokens — the aged cookie keeps working and the old session is never revoked")
	}
}

// ---- consolidated from auth_session_hash_race_test.go ----
func newSessionHashRaceFixture(t *testing.T) (*AuthState, string, string) {
	t.Helper()
	a := NewAuthState(newTestDB(t))
	now := time.Now()
	a.sessions["stale-token"] = authSession{user: "alice", expiry: now.Add(time.Hour), created: now, cookieIssued: now, passwordHash: "hash-old"}
	a.sessions["current-token"] = authSession{user: "alice", expiry: now.Add(time.Hour), created: now, cookieIssued: now, passwordHash: "hash-new"}
	a.userOKCache["alice"] = userOKEntry{at: now.Add(-userOKTTL), hash: "hash-old"}
	a.adminCache["alice"] = adminEntry{at: now, admin: true}
	a.removeGen = 7
	a.credGen["alice"] = 4
	a.adminCacheGen = 2
	return a, "stale-token", "current-token"
}

// TestSessionHashMismatchPreservesCurrentSessions pins the scoped side of
// the hash-binding revocation: a stale poll must not delete sessions minted
// under the current hash or cross-abort rotation state.
func TestSessionHashMismatchPreservesCurrentSessions(t *testing.T) {
	a, stale, current := newSessionHashRaceFixture(t)
	oldQuery := userHashQuery
	userHashQuery = func(*AuthState, context.Context, string) (string, error) {
		return "hash-new", nil
	}
	t.Cleanup(func() { userHashQuery = oldQuery })

	if user, ok, _, _, _ := a.SessionUserAndRenewal(context.Background(), stale, false); ok || user != "" {
		t.Fatalf("stale session validated: user=%q ok=%v", user, ok)
	}

	a.mu.Lock()
	_, staleLive := a.sessions[stale]
	currentSession, currentLive := a.sessions[current]
	removeGen := a.removeGen
	credGen := a.credGen["alice"]
	_, userOKLive := a.userOKCache["alice"]
	_, adminLive := a.adminCache["alice"]
	adminGen := a.adminCacheGen
	a.mu.Unlock()
	if staleLive {
		t.Fatal("stale-hash session survived its mismatch")
	}
	if !currentLive || currentSession.passwordHash != "hash-new" {
		t.Fatal("hash mismatch deleted the newly minted current-hash session")
	}
	if removeGen != 7 || credGen != 4 {
		t.Fatalf("hash mismatch changed rotation generations: removeGen=%d credGen=%d", removeGen, credGen)
	}
	if userOKLive || adminLive || adminGen != 3 {
		t.Fatal("hash mismatch did not invalidate only the stale caches")
	}

	if user, ok, _, _, _ := a.SessionUserAndRenewal(context.Background(), current, false); !ok || user != "alice" {
		t.Fatalf("current-hash session is no longer valid: user=%q ok=%v", user, ok)
	}
}

// TestSessionAccountGoneStillWipesUserSessions is the positive control for
// the blanket revocation: only a missing account gets removeGen/credGen
// semantics and deletion of every session belonging to that user.
func TestSessionAccountGoneStillWipesUserSessions(t *testing.T) {
	a, stale, current := newSessionHashRaceFixture(t)
	now := time.Now()
	a.sessions["other-user"] = authSession{user: "bob", expiry: now.Add(time.Hour), created: now, cookieIssued: now, passwordHash: "hash-new"}
	oldQuery := userHashQuery
	userHashQuery = func(*AuthState, context.Context, string) (string, error) {
		return "", sql.ErrNoRows
	}
	t.Cleanup(func() { userHashQuery = oldQuery })

	if user, ok, _, _, _ := a.SessionUserAndRenewal(context.Background(), stale, false); ok || user != "" {
		t.Fatalf("missing-account session validated: user=%q ok=%v", user, ok)
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	for _, tok := range []string{stale, current} {
		if _, live := a.sessions[tok]; live {
			t.Fatalf("missing account left session %s live", tok)
		}
	}
	if _, live := a.sessions["other-user"]; !live {
		t.Fatal("missing account deleted another user's session")
	}
	if a.removeGen != 8 {
		t.Fatalf("missing-account removeGen = %d, want 8", a.removeGen)
	}
	if _, ok := a.credGen["alice"]; ok {
		t.Fatal("missing account left credGen behind")
	}
	if _, ok := a.userOKCache["alice"]; ok {
		t.Fatal("missing account left userOKCache behind")
	}
	if _, ok := a.adminCache["alice"]; ok || a.adminCacheGen != 3 {
		t.Fatal("missing account did not invalidate the admin cache")
	}
}

// ---- consolidated from rotation_independence_test.go ----
type rotationResult struct {
	tok string
	err error
}

func TestRotateUserSessionsUnrelatedRemovalDoesNotAbort(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	ctx := context.Background()
	for _, u := range []string{"alice", "bob"} {
		if err := a.AddUser(ctx, u, u+"-long-pw"); err != nil {
			t.Fatal(err)
		}
	}
	committed, err := a.SetUserPassword(ctx, "alice", "alice-rotated-pw")
	if err != nil {
		t.Fatal(err)
	}

	oldMint := newSessionTokenFn
	started := make(chan struct{})
	release := make(chan struct{})
	newSessionTokenFn = func() (string, error) {
		close(started)
		<-release
		return oldMint()
	}
	t.Cleanup(func() { newSessionTokenFn = oldMint })

	result := make(chan rotationResult, 1)
	go func() {
		tok, err := a.RotateUserSessions("alice", false, 0, committed)
		result <- rotationResult{tok: tok, err: err}
	}()
	<-started
	if err := a.RemoveUser(ctx, "bob"); err != nil {
		t.Fatal(err)
	}
	close(release)

	select {
	case got := <-result:
		if got.err != nil || got.tok == "" {
			t.Fatalf("unrelated removal aborted alice rotation: tok=%q err=%v", got.tok, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("rotation did not finish after token release")
	}
	a.mu.Lock()
	rotations := len(a.rotations)
	a.mu.Unlock()
	if rotations != 0 {
		t.Fatalf("rotation state leaked after completion: %d entries", rotations)
	}
}

func TestRotateUserSessionsTargetRemovalAbortsWithoutExtraBump(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	ctx := context.Background()
	for _, u := range []string{"alice", "bob"} {
		if err := a.AddUser(ctx, u, u+"-long-pw"); err != nil {
			t.Fatal(err)
		}
	}
	committed, err := a.SetUserPassword(ctx, "alice", "alice-rotated-pw")
	if err != nil {
		t.Fatal(err)
	}

	oldMint := newSessionTokenFn
	started := make(chan struct{})
	release := make(chan struct{})
	newSessionTokenFn = func() (string, error) {
		close(started)
		<-release
		return oldMint()
	}
	t.Cleanup(func() { newSessionTokenFn = oldMint })

	result := make(chan rotationResult, 1)
	go func() {
		tok, err := a.RotateUserSessions("alice", false, 0, committed)
		result <- rotationResult{tok: tok, err: err}
	}()
	<-started
	if err := a.RemoveUser(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	removeBeforeAbort := a.removeGen
	a.mu.Unlock()
	close(release)

	select {
	case got := <-result:
		if !errors.Is(got.err, errUserChangedMidRotation) || got.tok != "" {
			t.Fatalf("target removal rotation = tok %q err %v, want errUserChangedMidRotation", got.tok, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("rotation did not finish after target removal")
	}
	a.mu.Lock()
	removeAfterAbort := a.removeGen
	_, rotations := a.rotations["alice"]
	_, credLeaked := a.credGen["alice"]
	a.mu.Unlock()
	if removeAfterAbort != removeBeforeAbort {
		t.Fatalf("abort bumped removeGen: before=%d after=%d", removeBeforeAbort, removeAfterAbort)
	}
	if rotations {
		t.Fatal("target rotation state was not cleaned up")
	}
	if credLeaked {
		t.Fatal("aborted rotation resurrected the removed user's credGen")
	}
}

func TestRotateHashMismatchPreservesCredentialGeneration(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	ctx := context.Background()
	if err := a.AddUser(ctx, "alice", "alice-long-pw"); err != nil {
		t.Fatal(err)
	}
	committed, err := a.SetUserPassword(ctx, "alice", "alice-rotated-pw")
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	credBefore := a.credGen["alice"]
	removeBefore := a.removeGen
	a.mu.Unlock()
	if _, err := a.SetUserPassword(ctx, "alice", "alice-new-pw"); err != nil {
		t.Fatal(err)
	}

	tok, err := a.RotateUserSessions("alice", false, 0, committed)
	if !errors.Is(err, errUserChangedMidRotation) || tok != "" {
		t.Fatalf("hash-mismatch rotation = tok %q err %v, want fail-closed error", tok, err)
	}
	a.mu.Lock()
	credAfter := a.credGen["alice"]
	removeAfter := a.removeGen
	a.mu.Unlock()
	if credAfter != credBefore {
		t.Fatalf("hash-mismatch abort changed credGen: before=%d after=%d", credBefore, credAfter)
	}
	if removeAfter != removeBefore {
		t.Fatalf("hash-mismatch abort changed removeGen: before=%d after=%d", removeBefore, removeAfter)
	}
}

// ---- consolidated from session_revoke_test.go ----
func TestSessionRevokedOnOutBandRecreate(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	ctx := context.Background()
	if err := a.AddUser(ctx, "bob", "longenoughpw"); err != nil {
		t.Fatal(err)
	}
	tok, ok, _ := a.CreateSession(ctx, "bob", "longenoughpw", false)
	if !ok {
		t.Fatal("CreateSession failed")
	}
	// Sanity: the fresh session validates (and primes the liveness cache).
	if _, ok, _, _, _ := a.SessionUserAndRenewal(ctx, tok, false); !ok {
		t.Fatal("fresh session rejected before any out-of-band change")
	}
	// Out-of-band (a separate CLI process — invisible to this session
	// map): remove bob and recreate the name with a new password. The
	// session carries the OLD hash; the row now carries a different one
	// (bcrypt's random salt).
	newHash, err := bcrypt.GenerateFromPassword([]byte("differentenoughpw"), bcryptCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM users WHERE username = 'bob'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO users (username, password_hash, is_admin, created_at) VALUES ('bob', ?, 0, '2026-01-01T00:00:00Z')`, string(newHash)); err != nil {
		t.Fatal(err)
	}
	// Simulate the liveness-cache TTL expiring (the 2s window is wall
	// clock; the check below must not depend on it).
	a.mu.Lock()
	delete(a.userOKCache, "bob")
	a.mu.Unlock()
	// The existence-only re-check used to pass here (COUNT(*) = 1).
	if _, ok, _, _, _ := a.SessionUserAndRenewal(ctx, tok, false); ok {
		t.Fatal("session survived an out-of-band delete+recreate")
	}
}

// TestRotateAbortsWhenUserRemovedMidRotation pins M4: a remove landing
// between the handler's removeGen capture and RotateUserSessions' lock
// aborts the rotation — no session for a user that no longer exists,
// and no credGen resurrection.
func TestRotateAbortsWhenUserRemovedMidRotation(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	ctx := context.Background()
	if err := a.AddUser(ctx, "rootuser", "rootlongpw12345"); err != nil {
		t.Fatal(err)
	}
	if err := a.AddUser(ctx, "bob", "boblongpw12345"); err != nil {
		t.Fatal(err)
	}
	genBefore := a.removeGenSnapshot()
	if err := a.RemoveUser(ctx, "bob"); err != nil {
		t.Fatal(err)
	}
	tok, err := a.RotateUserSessions("bob", false, genBefore, "")
	if err == nil || tok != "" {
		t.Fatal("rotation minted a session for a user removed mid-rotation")
	}
	a.mu.Lock()
	_, leaked := a.credGen["bob"]
	a.mu.Unlock()
	if leaked {
		t.Error("aborted rotation resurrected a credGen entry")
	}
}
