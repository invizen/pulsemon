package main

// M11 pins: a password change must ROTATE the caller's session, not
// keep it. The old contract (dropUserSessionsExcept keeping the
// caller's token) left a stolen copy of the change-password cookie
// valid for up to authSessionMaxAge across every non-reauth endpoint.

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
)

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

	newTok, err := a.RotateUserSessions("admin", true)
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
	if genAfter == genBefore || credAfter == credBefore {
		t.Errorf("generations did not move (removeGen %d→%d, credGen[admin] %d→%d) — an in-flight login on the OLD hash could slip through", genBefore, genAfter, credBefore, credAfter)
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
