package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"pulsemon/internal/store"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

func newTestDB(t *testing.T) *store.Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "auth.db")
	db, err := store.NewStore(path)
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	return db
}

// TestAuthUserValidation pins the account rules: username shape, minimum
// password length, case-insensitive uniqueness, and the "first user
// enables auth" transition.
func TestAuthUserValidation(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	if a.Enabled() {
		t.Fatal("fresh DB must have auth disabled")
	}
	cases := []struct {
		user, pass string
		ok         bool
	}{
		{"", "secretpw", false},
		{"9bad", "secretpw", false},                  // must start with a letter
		{"bad name", "secretpw", false},              // no spaces
		{"bad/name", "secretpw", false},              // no slashes
		{strings.Repeat("x", 33), "secretpw", false}, // over 32
		{"ok", "short", false},                       // under 8 chars
		{"operator", "secretpw", true},
	}
	for i, c := range cases {
		err := a.AddUser(context.Background(), c.user, c.pass)
		if c.ok && err != nil {
			t.Fatalf("case %d (%q): AddUser: %v", i, c.user, err)
		}
		if !c.ok && err == nil {
			t.Fatalf("case %d (%q): expected rejection", i, c.user)
		}
	}
	if !a.Enabled() {
		t.Fatal("auth must be enabled after the first user is added")
	}
	// Case-insensitive uniqueness: OPERATOR and operator are one account.
	if err := a.AddUser(context.Background(), "OPERATOR", "secretpw"); err == nil {
		t.Fatal("duplicate user (case variant) must be rejected")
	}
	n, err := db.UserCount()
	if err != nil || n != 1 {
		t.Fatalf("UserCount = %d, %v; want 1", n, err)
	}
}

// TestAuthStateVerifyRoundTrip exercises add → verify (right + wrong
// password + unknown user) against a real DB row, proving the bcrypt hash
// stored is what VerifyUser checks.
func TestAuthStateVerifyRoundTrip(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	if err := a.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	if u, ok, _ := a.VerifyUser(context.Background(), "Admin", "secretpw"); !ok || u != "admin" {
		t.Fatalf("VerifyUser = %q, %v; want admin (case-insensitive)", u, ok)
	}
	if _, ok, _ := a.VerifyUser(context.Background(), "admin", "wrongpw123"); ok {
		t.Fatal("VerifyUser accepted a wrong password")
	}
	if _, ok, _ := a.VerifyUser(context.Background(), "nobody", "secretpw"); ok {
		t.Fatal("VerifyUser accepted an unknown user")
	}
	// The stored value must be a bcrypt hash, never the plaintext.
	h, err := db.UserHash("admin")
	if err != nil {
		t.Fatal(err)
	}
	if h == "secretpw" || !strings.HasPrefix(h, "$2") {
		t.Fatalf("stored hash %q is not a bcrypt hash", h)
	}
}

// TestAuthRemoveLastUserProtected: the last remaining account cannot be
// removed through RemoveUser — only through Disable (the explicit
// auth-off action).
func TestAuthRemoveLastUserProtected(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	if err := a.AddUser(context.Background(), "only", "secretpw"); err != nil {
		t.Fatal(err)
	}
	if err := a.RemoveUser(context.Background(), "only"); err == nil {
		t.Fatal("removing the last user must fail")
	}
	if n, _ := db.UserCount(); n != 1 {
		t.Fatalf("UserCount = %d, want 1", n)
	}
	if err := a.AddUser(context.Background(), "second", "secretpw"); err != nil {
		t.Fatal(err)
	}
	if err := a.RemoveUser(context.Background(), "only"); err != nil {
		t.Fatalf("RemoveUser with two users: %v", err)
	}
	if err := a.Disable(context.Background()); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if a.Enabled() {
		t.Fatal("auth still enabled after Disable")
	}
	if n, _ := db.UserCount(); n != 0 {
		t.Fatalf("UserCount after Disable = %d, want 0", n)
	}
	if _, ok, _ := a.VerifyUser(context.Background(), "second", "secretpw"); ok {
		t.Fatal("VerifyUser must fail after Disable")
	}
}

// TestAuthSessions: create → valid → drop, plus SessionUser ownership and
// rejection of bogus tokens.
func TestAuthSessions(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	if err := a.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := a.CreateSession(context.Background(), "admin", "wrongpw123", false); ok {
		t.Fatal("CreateSession must reject a bad password")
	}
	sess, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false)
	if !ok || sess == "" {
		t.Fatal("CreateSession failed for valid credentials")
	}
	if !a.ValidSession(sess) {
		t.Fatal("fresh session must be valid")
	}
	if u, ok := a.SessionUser(context.Background(), sess); !ok || u != "admin" {
		t.Fatalf("SessionUser = %q, %v; want admin", u, ok)
	}
	if a.ValidSession("bogussessiontoken") {
		t.Fatal("unknown session must be invalid")
	}
	if a.ValidSession("") {
		t.Fatal("empty session must be invalid")
	}
	a.DropSession(sess)
	if a.ValidSession(sess) {
		t.Fatal("dropped session must be invalid")
	}
}

// TestExpiredSessionRejected: the sliding expiry must be enforced,
// not cosmetic. Backdates a live session's stored expiry directly (no
// waiting) and asserts both layers: ValidSession rejects + deletes the
// entry, and the auth gate 401s a request carrying the stale cookie.
// None of the other auth tests can catch this — they all run against
// fresh sessions.
func TestExpiredSessionRejected(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	// backdate backdates the session token's stored expiry in place.
	backdate := func(tok string) {
		t.Helper()
		srv.auth.mu.Lock()
		defer srv.auth.mu.Unlock()
		s, ok := srv.auth.sessions[tok]
		if !ok {
			t.Fatalf("session %q not found in map", tok)
		}
		s.expiry = time.Now().Add(-time.Minute)
		srv.auth.sessions[tok] = s
	}
	// cookieTok reads the session cookie the jar holds.
	cookieTok := func() string {
		t.Helper()
		su, _ := url.Parse(httpSrv.URL)
		for _, c := range jar.Cookies(su) {
			if c.Name == authSessionName {
				return c.Value
			}
		}
		t.Fatal("no session cookie in jar")
		return ""
	}
	post := func(path, body string) *http.Response {
		t.Helper()
		resp, err := client.Post(httpSrv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// --- unit level: expired token is invalid and deleted on check ---
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	sess, ok, _ := srv.auth.CreateSession(context.Background(), "admin", "secretpw", false)
	if !ok {
		t.Fatal("CreateSession failed")
	}
	backdate(sess)
	if srv.auth.ValidSession(sess) {
		t.Fatal("ValidSession accepted an EXPIRED session token")
	}
	srv.auth.mu.Lock()
	_, stillThere := srv.auth.sessions[sess]
	srv.auth.mu.Unlock()
	if stillThere {
		t.Fatal("expired session entry must be deleted on rejection")
	}

	// A live session still slides: a hit moves expiry back to now+TTL.
	// Backdate it an hour first so the slide is measurable.
	sess2, ok, _ := srv.auth.CreateSession(context.Background(), "admin", "secretpw", false)
	if !ok {
		t.Fatal("CreateSession failed")
	}
	srv.auth.mu.Lock()
	s2 := srv.auth.sessions[sess2]
	s2.expiry = time.Now().Add(authSessionTTL - time.Hour)
	srv.auth.sessions[sess2] = s2
	srv.auth.mu.Unlock()
	if !srv.auth.ValidSession(sess2) {
		t.Fatal("ValidSession rejected a live session")
	}
	srv.auth.mu.Lock()
	after := srv.auth.sessions[sess2].expiry
	srv.auth.mu.Unlock()
	want := time.Now().Add(authSessionTTL)
	if after.Before(want.Add(-2*time.Second)) || after.After(want.Add(2*time.Second)) {
		t.Fatalf("live hit did not slide expiry to now+TTL: got %v, want ≈ %v", after, want)
	}

	// --- gate level: a stale cookie on the wire must 401 ---
	resp := post("/api/auth/login", `{"username":"admin","password":"secretpw"}`)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("login: got %d", resp.StatusCode)
	}
	backdate(cookieTok())
	resp, err := client.Get(httpSrv.URL + "/api/sensors")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("gate admitted an EXPIRED session cookie: got %d, want 401", resp.StatusCode)
	}
}

// TestSessionAbsoluteMaxAge: the sliding expiry must NOT let a
// session live forever. authSessionMaxAge caps the total lifetime from LOGIN
// time (s.created), independent of activity — so a continuously-active
// session (an open dashboard tab polling every few seconds, or a stolen
// cookie used periodically, whose sliding expiry ValidSession/SessionUser
// keep pushing out) is rejected and deleted once authSessionMaxAge elapses
// from login, even though its sliding expiry is still far in the future. The
// sliding TTL alone cannot do this; the cap is the absolute bound.
//
// Like TestExpiredSessionRejected this backdates the stored fields directly
// (no 30-day wait): an "active" session is one whose sliding expiry is in the
// future but whose login time (created) is past the cap.
func TestSessionAbsoluteMaxAge(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	if err := a.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}

	// activeWithLoginAgo mints a real session, then backdates its LOGIN time
	// by createdAgo while keeping its sliding expiry in the future (now+TTL) —
	// the exact state a continuously-active session reaches createdAgo after
	// login.
	activeWithLoginAgo := func(createdAgo time.Duration) string {
		tok, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false)
		if !ok {
			t.Fatal("CreateSession failed")
		}
		a.mu.Lock()
		s := a.sessions[tok]
		s.created = time.Now().Add(-createdAgo)
		s.expiry = time.Now().Add(authSessionTTL) // actively slid: far in the future
		a.sessions[tok] = s
		a.mu.Unlock()
		return tok
	}

	// 1. Within the cap: an active session still validates (and slides).
	within := activeWithLoginAgo(29 * 24 * time.Hour)
	if !a.ValidSession(within) {
		t.Fatal("a session within the max-age cap must stay valid")
	}

	// 2. Past the cap: an ACTIVE session (future sliding expiry) is rejected
	//    AND deleted once authSessionMaxAge elapses from login.
	past := activeWithLoginAgo(31 * 24 * time.Hour)
	if a.ValidSession(past) {
		t.Fatal("ValidSession accepted a session past its absolute max-age")
	}
	a.mu.Lock()
	_, stillValid := a.sessions[past]
	a.mu.Unlock()
	if stillValid {
		t.Fatal("a past-max-age session entry must be deleted on rejection")
	}

	// 3. The cap must hold on SessionUser too (the gate-exempt
	//    /api/auth/status path) — not just ValidSession — otherwise a
	//    status-poll-only client would slide its session forever.
	past2 := activeWithLoginAgo(31 * 24 * time.Hour)
	if _, ok := a.SessionUser(context.Background(), past2); ok {
		t.Fatal("SessionUser accepted a session past its absolute max-age")
	}
	a.mu.Lock()
	_, stillValid2 := a.sessions[past2]
	a.mu.Unlock()
	if stillValid2 {
		t.Fatal("SessionUser must delete a past-max-age session on rejection")
	}

	// 4. A just-logged-in session is unaffected by the cap.
	fresh, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false)
	if !ok {
		t.Fatal("CreateSession failed")
	}
	if !a.ValidSession(fresh) {
		t.Fatal("a just-logged-in session must be valid")
	}
}

// TestAuthEnabledCacheServesFromCache proves the core claim: Enabled() stops
// issuing the per-request COUNT(*). userCountFn is a per-instance seam that
// counts how many times the underlying count source is actually read. Once
// the cache is primed, further reads within the TTL must come from memory.
func TestAuthEnabledCacheServesFromCache(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	reads := 0
	a.userCountFn = func() (int, error) {
		reads++
		return 0, nil // no users
	}

	// Prime: cold cache -> exactly one read.
	if a.Enabled() {
		t.Fatal("Enabled() true with zero users")
	}
	if reads != 1 {
		t.Fatalf("prime Enabled() read the count %d times, want 1", reads)
	}
	// Many more reads within the TTL: all served from cache, zero new reads.
	// Without the cache this would be +50.
	for i := 0; i < 50; i++ {
		_ = a.Enabled()
	}
	if reads != 1 {
		t.Fatalf("Enabled() within TTL re-read the count: total %d, want 1", reads)
	}

	// After the TTL expires, the next read must refresh (read again).
	time.Sleep(enabledTTL + 50*time.Millisecond)
	_ = a.Enabled()
	if reads != 2 {
		t.Fatalf("Enabled() after TTL did not refresh: total reads %d, want 2", reads)
	}
}

// TestAuthInAppMutationIsInstant confirms the dashboard's own user mutations
// are never stale: an in-app AddUser/Disable flips Enabled() immediately,
// with no TTL wait. The cache is primed "disabled" first and the test runs in
// milliseconds (well under the 2s TTL), so Enabled() can only be correct right
// after the mutation if the mutation refreshes the cache eagerly. Sabotaging
// refreshEnabledNow (removing it from AddUser/Disable) makes this fail.
func TestAuthInAppMutationIsInstant(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	if a.Enabled() {
		t.Fatal("Enabled() true on a fresh DB")
	}
	// Prime the cache with "disabled" so any subsequent "enabled" reading can
	// only come from the mutation's eager refresh, not a natural TTL expiry.
	_ = a.Enabled()

	start := time.Now()
	if err := a.AddUser(context.Background(), "operator", "secretpw"); err != nil {
		t.Fatal(err)
	}
	if !a.Enabled() {
		t.Fatal("Enabled() not true immediately after in-app AddUser (eager refresh missing)")
	}
	if elapsed := time.Since(start); elapsed > enabledTTL {
		t.Fatalf("mutation+read took %v (> TTL %v); the instant-read assertion is no longer meaningful", elapsed, enabledTTL)
	}

	if err := a.Disable(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.Enabled() {
		t.Fatal("Enabled() still true immediately after in-app Disable (eager refresh missing)")
	}
}

// TestAuthStateRefreshSeesExternalWrite simulates `pulsemon auth-user add`
// running OUTSIDE the server process: a second DB handle inserts a user and
// the live AuthState picks it up on its next check without a restart. With
// the Enabled() cache, out-of-band writes are honored within enabledTTL
// (in-app mutations are instant via refreshEnabledNow).
func TestAuthStateRefreshSeesExternalWrite(t *testing.T) {
	// Own path (not newTestDB) so the sibling handle below reopens the same
	// file without a shared package var.
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.db")
	db, err := store.NewStore(path)
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	a := NewAuthState(db)
	if a.Enabled() {
		t.Fatal("Enabled before any user exists")
	}
	// A sibling process (host CLI) writes through its own DB handle.
	sibling, err := store.NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer sibling.Close()
	if err := sibling.InitSchema(); err != nil {
		t.Fatal(err)
	}
	if err := (NewAuthState(sibling)).AddUser(context.Background(), "cliuser", "secretpw"); err != nil {
		t.Fatal(err)
	}
	// Within the TTL the live state MAY still be cached (disabled) — that's
	// the documented ≤2s out-of-band staleness. Wait it out, then it MUST be
	// current.
	time.Sleep(enabledTTL + 50*time.Millisecond)
	if !a.Enabled() {
		t.Fatal("live AuthState did not pick up the external user write after the TTL")
	}
	if u, ok, _ := a.VerifyUser(context.Background(), "cliuser", "secretpw"); !ok || u != "cliuser" {
		t.Fatalf("VerifyUser after external write = %q, %v", u, ok)
	}
	// And back again: auth-user remove from the host clears it live.
	if err := sibling.RemoveAllUsers(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(enabledTTL + 50*time.Millisecond)
	if a.Enabled() {
		t.Fatal("live AuthState still enabled after external disable (post-TTL)")
	}
}

// TestAuthGateEndToEnd drives the real HTTP server with the auth gate:
// open dashboard → add user → 401s everywhere except healthz/auth-login →
// login sets a session cookie → API open → user management → logout →
// 401 again.
func TestAuthGateEndToEnd(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	post := func(path, body string) *http.Response {
		t.Helper()
		resp, err := client.Post(httpSrv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	get := func(path string) *http.Response {
		t.Helper()
		resp, err := client.Get(httpSrv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	t.Run("setup mode: bootstrap surface only", func(t *testing.T) {
		// Fresh install (no account has ever existed): non-bootstrap
		// endpoints are 403 — no unauthenticated sensor access before the
		// first account. healthz stays open.
		resp := get("/api/sensors")
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Fatalf("sensors in setup mode: got %d, want 403", resp.StatusCode)
		}
		resp = get("/api/healthz")
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("healthz in setup mode: got %d, want 200", resp.StatusCode)
		}
	})

	// Auth is off, so the (session-gated) user endpoint is reachable:
	// creating the first account is what flips the gate on.
	t.Run("first user enables auth", func(t *testing.T) {
		resp := post("/api/auth/users", `{"username":"admin","password":"secretpw"}`)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("add first user: got %d", resp.StatusCode)
		}
	})

	t.Run("locked out after enable", func(t *testing.T) {
		for _, path := range []string{"/api/sensors", "/api/settings", "/api/events"} {
			resp := get(path)
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%s: got %d, want 401", path, resp.StatusCode)
			}
		}
		// healthz stays open.
		resp := get("/api/healthz")
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("healthz: got %d, want 200", resp.StatusCode)
		}
		// The document still loads (the UI gate handles it).
		resp = get("/")
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("document: got %d, want 200", resp.StatusCode)
		}
	})

	t.Run("login requires valid credentials", func(t *testing.T) {
		resp := post("/api/auth/login", `{"username":"admin","password":"wrongpw123"}`)
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("bad password: got %d, want 401", resp.StatusCode)
		}
		resp = post("/api/auth/login", `{"username":"nobody","password":"secretpw"}`)
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("unknown user: got %d, want 401", resp.StatusCode)
		}
		resp = post("/api/auth/login", `{"username":"admin"}`)
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Fatalf("missing password: got %d, want 400", resp.StatusCode)
		}
	})

	t.Run("login sets session cookie", func(t *testing.T) {
		resp := post("/api/auth/login", `{"username":"Admin","password":"secretpw"}`)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("login: got %d, want 200", resp.StatusCode)
		}
		su, _ := url.Parse(httpSrv.URL)
		cookies := jar.Cookies(su)
		if len(cookies) != 1 || cookies[0].Name != authSessionName {
			t.Fatalf("session cookie not set: %v", cookies)
		}
		// The HttpOnly flag is asserted on the wire (the Set-Cookie
		// header), which is what browsers honor. net/http/cookiejar does
		// not preserve HttpOnly/SameSite on the cookies it returns.
		resp2 := post("/api/auth/login", `{"username":"Admin","password":"secretpw"}`)
		resp2.Body.Close()
		var found *http.Cookie
		for _, c := range resp2.Cookies() {
			if c.Name == authSessionName {
				found = c
			}
		}
		if found == nil {
			t.Fatalf("session cookie not on the wire: %v", resp2.Cookies())
		}
		if !found.HttpOnly {
			t.Fatal("session cookie must be HttpOnly on the wire")
		}
		if found.SameSite != http.SameSiteStrictMode {
			t.Fatalf("session cookie SameSite = %v, want Strict", found.SameSite)
		}
		if found.Path != "/" {
			t.Fatalf("session cookie Path = %q, want /", found.Path)
		}
		if !found.Expires.After(time.Now()) {
			t.Fatal("session cookie must have a future expiry")
		}
		// Max-Age is relative to the client's receipt time (RFC 6265
		// §5.3 gives it precedence over Expires), so a client clock
		// skewed ahead of the server can't treat the expiry as already
		// past and drop the cookie.
		if found.MaxAge != int(authSessionTTL.Seconds()) {
			t.Fatalf("session cookie MaxAge = %d, want %d", found.MaxAge, int(authSessionTTL.Seconds()))
		}
		// API is open with the session.
		resp = get("/api/sensors")
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("sensors with session: got %d", resp.StatusCode)
		}
	})

	t.Run("user management", func(t *testing.T) {
		// List: just admin.
		resp := get("/api/auth/users")
		var users []struct{ Username string }
		jsonDecode(t, resp, &users)
		resp.Body.Close()
		if len(users) != 1 || users[0].Username != "admin" {
			t.Fatalf("user list = %v, want [admin]", users)
		}
		// Add a second account.
		resp = post("/api/auth/users", `{"username":"bob","password":"bobpass1","current_password": "secretpw"}`)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("add bob: got %d", resp.StatusCode)
		}
		// Duplicate (case variant) is rejected.
		resp = post("/api/auth/users", `{"username":"BOB","password":"bobpass1","current_password": "secretpw"}`)
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Fatalf("duplicate user: got %d, want 400", resp.StatusCode)
		}
		// Change my own password (current password required).
		resp = post("/api/auth/users/admin/password", `{"current_password":"secretpw","password":"newpass9"}`)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("change own password: got %d", resp.StatusCode)
		}
		// ... but not someone else's.
		resp = post("/api/auth/users/bob/password", `{"password":"newpass9"}`)
		resp.Body.Close()
		if resp.StatusCode != 404 {
			t.Fatalf("change other's password: got %d, want 404", resp.StatusCode)
		}
		// Old password is dead, new one works (fresh client, no cookie).
		bare := &http.Client{}
		req, _ := http.NewRequest("POST", httpSrv.URL+"/api/auth/login",
			strings.NewReader(`{"username":"admin","password":"secretpw"}`))
		req.Header.Set("Content-Type", "application/json")
		r2, err := bare.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r2.Body.Close()
		if r2.StatusCode != 401 {
			t.Fatalf("old password: got %d, want 401", r2.StatusCode)
		}
		req, _ = http.NewRequest("POST", httpSrv.URL+"/api/auth/login",
			strings.NewReader(`{"username":"admin","password":"newpass9"}`))
		req.Header.Set("Content-Type", "application/json")
		r3, err := bare.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r3.Body.Close()
		if r3.StatusCode != 200 {
			t.Fatalf("new password: got %d, want 200", r3.StatusCode)
		}
		// Remove bob (a non-last user).
		req, _ = http.NewRequest("DELETE", httpSrv.URL+"/api/auth/users/bob", strings.NewReader(`{"current_password": "newpass9"}`))
		r4, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r4.Body.Close()
		if r4.StatusCode != 200 {
			t.Fatalf("remove bob: got %d", r4.StatusCode)
		}
		// Remove the last user is refused (400).
		req, _ = http.NewRequest("DELETE", httpSrv.URL+"/api/auth/users/admin", strings.NewReader(`{"current_password": "newpass9"}`))
		r5, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r5.Body.Close()
		if r5.StatusCode != 400 {
			t.Fatalf("remove last user: got %d, want 400", r5.StatusCode)
		}
	})

	t.Run("user management requires a session", func(t *testing.T) {
		bare := &http.Client{}
		resp, err := bare.Get(httpSrv.URL + "/api/auth/users")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("user list without session: got %d, want 401", resp.StatusCode)
		}
	})

	t.Run("logout locks out again", func(t *testing.T) {
		resp := post("/api/auth/logout", "{}")
		// The deletion cookie must carry Max-Age=0 ("delete now" per
		// RFC 6265). Go's cookie parser reports a PRESENT Max-Age=0 as
		// MaxAge == -1; MaxAge == 0 means the attribute is ABSENT (only the
		// clock-absolute 1970 Expires), which defeats the client-clock-skew
		// resilience (m1).
		var del *http.Cookie
		for _, c := range resp.Cookies() {
			if c.Name == authSessionName {
				del = c
			}
		}
		if del == nil {
			t.Fatalf("logout did not send a deletion cookie: %v", resp.Cookies())
		}
		if del.MaxAge != -1 {
			t.Fatalf("deletion cookie MaxAge = %d, want -1 (Max-Age=0 present)", del.MaxAge)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("logout: got %d", resp.StatusCode)
		}
		resp = get("/api/sensors")
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("after logout: got %d, want 401", resp.StatusCode)
		}
	})
}

// TestAuthDisableViaAPI turns auth off through the endpoint and proves the
// dashboard is open again without a restart.
func TestAuthDisableViaAPI(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	resp, err := client.Post(httpSrv.URL+"/api/auth/users", "application/json",
		strings.NewReader(`{"username":"admin","password":"secretpw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = client.Post(httpSrv.URL+"/api/auth/login", "application/json",
		strings.NewReader(`{"username":"admin","password":"secretpw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("login: %d", resp.StatusCode)
	}
	resp, err = client.Post(httpSrv.URL+"/api/auth/disable", "application/json", strings.NewReader(`{"current_password": "secretpw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("disable: %d", resp.StatusCode)
	}
	// Fresh client (no cookie): the dashboard is open again.
	bare := &http.Client{}
	resp, err = bare.Get(httpSrv.URL + "/api/sensors")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("after disable: got %d, want 200", resp.StatusCode)
	}
}

// TestAuthLegacyTokenMigration: a DB created by the old single-token build
// (settings row `auth_token` holding a bcrypt hash) must boot into the new
// user model with an `admin` account whose password is the old token, and
// the legacy row must be cleared so the migration only ever runs once.
func TestAuthLegacyTokenMigration(t *testing.T) {
	db := newTestDB(t)
	const tok = "pm_abcdefGhijklMNopqr2345"
	hash, err := bcrypt.GenerateFromPassword([]byte(tok), bcryptCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("auth_token", string(hash)); err != nil {
		t.Fatal(err)
	}
	// Re-init the schema + run the startup auth migrations: this is what a
	// server boot does on the old DB (versioned regime: pre-versioning DBs
	// replay from user_version 0; the token conversion is the post-InitSchema
	// startup step, not a versioned slot).
	if _, err := db.Exec(`PRAGMA user_version = 0`); err != nil {
		t.Fatal(err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema on legacy DB: %v", err)
	}
	startupAuthMigrations(db)
	if n, _ := db.UserCount(); n != 1 {
		t.Fatalf("UserCount after migration = %d, want 1", n)
	}
	a := NewAuthState(db)
	if u, ok, _ := a.VerifyUser(context.Background(), "admin", tok); !ok || u != "admin" {
		t.Fatalf("VerifyUser(admin, old token) = %q, %v; want ok", u, ok)
	}
	if got := db.GetSetting("auth_token"); got != "" {
		t.Fatalf("legacy auth_token row not cleared: %q", got)
	}
	// Idempotent: a second boot must not fail or add a user.
	if _, err := db.Exec(`PRAGMA user_version = 0`); err != nil {
		t.Fatal(err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("second InitSchema: %v", err)
	}
	startupAuthMigrations(db)
	if n, _ := db.UserCount(); n != 1 {
		t.Fatalf("UserCount after re-migration = %d, want 1", n)
	}
}

// loginPost is a helper that POSTs a login body with an optional
// X-Forwarded-For override (to simulate distinct client IPs through the
// same test server).
func loginPost(t *testing.T, base, body, xff string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("POST", base+"/api/auth/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// TestLoginThrottleLockout drives the real server: loginFailMax failed
// attempts from one IP lock it out (subsequent attempts — even with the
// CORRECT password — return 429 + Retry-After, and never run the bcrypt
// KDF), while a DIFFERENT IP is unaffected. A successful login from an
// IP that has some failures clears its counter.
func TestLoginThrottleLockout(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	// Trust the loopback peer so the X-Forwarded-For values below are honored
	// as distinct client IPs (models a reverse-proxied install). Without this,
	// the new default ignores XFF and every request would key to the peer.
	srv.auth.trustedProxies = parseTrustedProxies("127.0.0.0/8")
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	// A second user for the "unaffected IP" assertions: the per-username
	// lockout trips for "admin" after loginFailMax failures,
	// so the per-IP isolation check must use a different account.
	if err := srv.auth.AddUser(context.Background(), "other", "secretpw"); err != nil {
		t.Fatal(err)
	}

	// Fill the failure window from a single simulated IP.
	const attackerIP = "203.0.113.7"
	for i := 0; i < loginFailMax; i++ {
		resp := loginPost(t, httpSrv.URL, `{"username":"admin","password":"wrongpw"}`, attackerIP)
		resp.Body.Close()
		if i < loginFailMax-1 {
			if resp.StatusCode != 401 {
				t.Fatalf("attempt %d: got %d, want 401 (before lockout)", i, resp.StatusCode)
			}
		} else {
			// The Nth failure trips the lockout; it is still a 401 this time
			// (the attempt ran), but the NEXT one is throttled.
			if resp.StatusCode != 401 {
				t.Fatalf("attempt %d: got %d, want 401", i, resp.StatusCode)
			}
		}
	}

	// Now locked out: even the CORRECT password is refused with 429.
	resp := loginPost(t, httpSrv.URL, `{"username":"admin","password":"secretpw"}`, attackerIP)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("locked-out correct login: got %d, want 429 (body %s)", resp.StatusCode, body)
	}
	if ra := resp.Header.Get("Retry-After"); ra == "" {
		t.Fatal("429 must carry a Retry-After header")
	}

	// A DIFFERENT client IP is unaffected by the attacker's per-IP lockout.
	// (Uses "other" to isolate the per-IP behavior: "admin" is also
	// per-username-locked after loginFailMax failures.)
	resp = loginPost(t, httpSrv.URL, `{"username":"other","password":"secretpw"}`, "198.51.100.1")
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("unaffected IP: got %d, want 200", resp.StatusCode)
	}

	// A direct-IP path (no XFF) also works — the lockout is per-IP.
	resp = loginPost(t, httpSrv.URL, `{"username":"other","password":"secretpw"}`, "")
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("direct-IP login: got %d, want 200", resp.StatusCode)
	}
}

// TestLoginSuccessClearsThrottle: a few failures, then a SUCCESS, must reset
// the counter so the operator is not carrying forward stale failures.
func TestLoginSuccessClearsThrottle(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	// Trust the loopback peer so the X-Forwarded-For value below is honored
	// as the client IP (models a reverse-proxied install).
	srv.auth.trustedProxies = parseTrustedProxies("127.0.0.0/8")
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	const ip = "203.0.113.9"
	// loginFailMax-1 failures (one short of lockout), then a success.
	for i := 0; i < loginFailMax-1; i++ {
		resp := loginPost(t, httpSrv.URL, `{"username":"admin","password":"wrong"}`, ip)
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("pre-success failure %d: got %d, want 401", i, resp.StatusCode)
		}
	}
	resp := loginPost(t, httpSrv.URL, `{"username":"admin","password":"secretpw"}`, ip)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("success after failures: got %d, want 200", resp.StatusCode)
	}
	// The success cleared the counter: the NEXT loginFailMax failures should
	// all be plain 401s (not a 429), proving the counter restarted.
	for i := 0; i < loginFailMax-1; i++ {
		r2 := loginPost(t, httpSrv.URL, `{"username":"admin","password":"wrong"}`, ip)
		r2.Body.Close()
		if r2.StatusCode != 401 {
			t.Fatalf("post-reset failure %d: got %d, want 401", i, r2.StatusCode)
		}
	}
}

// TestRejectedLoginIsSlowed: every rejected login must take at least the
// constant-time delay (loginSlowDown). This is what equalizes the
// unknown-user / wrong-password response times (closing the timing oracle)
// and caps online-cracking speed. Measured end-to-end over HTTP.
func TestRejectedLoginIsSlowed(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	// Warm up (first bcrypt call may include some one-time init).
	_ = loginPost(t, httpSrv.URL, `{"username":"admin","password":"wrong"}`, "203.0.113.20")
	start := time.Now()
	resp := loginPost(t, httpSrv.URL, `{"username":"admin","password":"wrong"}`, "203.0.113.20")
	resp.Body.Close()
	elapsed := time.Since(start)
	if resp.StatusCode != 401 {
		t.Fatalf("want 401, got %d", resp.StatusCode)
	}
	if elapsed < loginSlowDown {
		t.Fatalf("rejected login took %v, want >= %v (constant-time delay)", elapsed, loginSlowDown)
	}
}

// TestClientIP pins the IP-extraction rules the throttle keys on:
//   - default: the direct TCP peer; X-Forwarded-For from an untrusted peer is
//     IGNORED (so it cannot be rotated to dodge the lockout).
//   - trusted peer (in PULSEMON_TRUSTED_PROXIES): the rightmost XFF entry
//     that is not itself a trusted proxy wins (entries left
//     of it are client-supplied and rotatable).
//   - an unparseable XFF entry ends the walk (fail closed to
//     the peer): entries left of it are client-supplied and rotatable.
func TestClientIP(t *testing.T) {
	newReq := func(remote, xff string) *http.Request {
		r := httptest.NewRequest("POST", "/api/auth/login", nil)
		r.RemoteAddr = remote
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		return r
	}
	// default: no trusted proxies — XFF must be ignored.
	def := NewAuthState(nil)
	// trusted: loopback peer is trusted, so XFF is honored.
	proxied := NewAuthState(nil)
	proxied.trustedProxies = parseTrustedProxies("127.0.0.0/8")

	if got := def.ClientIP(newReq("10.0.0.5:1234", "")); got != "10.0.0.5" {
		t.Errorf("direct peer (default) = %q, want 10.0.0.5", got)
	}
	// The fix: an untrusted peer's XFF is ignored, even a well-formed one.
	if got := def.ClientIP(newReq("10.0.0.5:1234", "203.0.113.7, 10.0.0.1")); got != "10.0.0.5" {
		t.Errorf("untrusted-peer XFF = %q, want peer 10.0.0.5 (XFF must be ignored)", got)
	}
	// Trusted peer: the rightmost untrusted XFF entry is used — 10.0.0.1 is
	// the hop our proxy appended; 203.0.113.7 is client-supplied.
	if got := proxied.ClientIP(newReq("127.0.0.1:999", "203.0.113.7, 10.0.0.1")); got != "10.0.0.1" {
		t.Errorf("trusted-peer XFF = %q, want 10.0.0.1 (rightmost untrusted)", got)
	}
	// Trusted peer but no XFF: falls back to the peer.
	if got := proxied.ClientIP(newReq("127.0.0.1:999", "")); got != "127.0.0.1" {
		t.Errorf("trusted peer, no XFF = %q, want 127.0.0.1", got)
	}
	// Unparseable entry ends the walk (M7): 10.0.0.1 sits LEFT of the
	// malformed hop, so it is client-supplied — fail closed to the peer.
	if got := proxied.ClientIP(newReq("127.0.0.1:999", "10.0.0.1, garbage")); got != "127.0.0.1" {
		t.Errorf("unparseable-hop trusted XFF = %q, want peer 127.0.0.1 (fail closed)", got)
	}
	// Entirely unparseable XFF: fall back to the peer.
	if got := proxied.ClientIP(newReq("127.0.0.1:999", "garbage, nonsense")); got != "127.0.0.1" {
		t.Errorf("unparseable trusted XFF = %q, want peer 127.0.0.1", got)
	}
	// Bare-IP trust entry (no /32) still matches.
	bare := NewAuthState(nil)
	bare.trustedProxies = parseTrustedProxies("10.99.99.50")
	if got := bare.ClientIP(newReq("10.99.99.50:443", "9.9.9.9")); got != "9.9.9.9" {
		t.Errorf("bare-IP trusted peer XFF = %q, want 9.9.9.9", got)
	}
}

// TestClientIPRotationIgnored is the security proof for the X-Forwarded-For
// spoofing fix: an attacker who rotates the XFF header on every request must
// still be keyed to the SAME IP (the real TCP peer), so the per-IP throttle
// cannot be dodged. With the old "trust XFF unconditionally" code each
// rotated value produced a fresh throttle key and the lockout never tripped.
func TestClientIPRotationIgnored(t *testing.T) {
	a := NewAuthState(nil) // no trusted proxies — the default, safest config.
	const peer = "203.0.113.7:55555"
	saw := map[string]bool{}
	for i := 0; i < 50; i++ {
		r := httptest.NewRequest("POST", "/api/auth/login", nil)
		r.RemoteAddr = peer
		r.Header.Set("X-Forwarded-For", fmt.Sprintf("1.1.1.%d", i)) // rotate every call
		saw[a.ClientIP(r)] = true
	}
	if len(saw) != 1 {
		t.Fatalf("rotating XFF produced %d distinct throttle keys %v; want exactly 1 (the peer)", len(saw), saw)
	}
	if _, ok := saw["203.0.113.7"]; !ok {
		t.Fatalf("throttle key = %v; want the peer 203.0.113.7", saw)
	}
}

// TestLoginThrottleIgnoresUntrustedXFF drives the REAL server over HTTP with
// NO trusted proxies (the default). An attacker rotates X-Forwarded-For on
// every attempt, hoping each request looks like a new IP. Because the XFF is
// ignored, every attempt is keyed to the same loopback peer, so after
// loginFailMax failures the peer is locked out — the 429 fires regardless of
// how many fake IPs the attacker cycled. This test FAILS on a regressed implementation
// (where each rotated XFF was a fresh key and no lockout ever tripped).
func TestLoginThrottleIgnoresUntrustedXFF(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	// Default: no trusted proxies (NewAuthState reads PULSEMON_TRUSTED_PROXIES,
	// which is unset here). Be explicit so a stray env var can't change it.
	srv.auth.trustedProxies = nil
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	// loginFailMax attempts, each with a DIFFERENT spoofed XFF. If XFF were
	// trusted these would be loginFailMax distinct IPs (no lockout); since it
	// isn't, they're all the same peer and the lockout trips.
	for i := 0; i < loginFailMax; i++ {
		resp := loginPost(t, httpSrv.URL, `{"username":"admin","password":"wrongpw"}`, fmt.Sprintf("10.99.%d.%d", i/256, i%256))
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("attempt %d: got %d, want 401 (still below lockout)", i, resp.StatusCode)
		}
	}
	// Next attempt (yet another spoofed IP) must now be 429 — the peer is
	// locked out, rotation didn't help.
	resp := loginPost(t, httpSrv.URL, `{"username":"admin","password":"secretpw"}`, "10.99.255.255")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("post-rotation: got %d, want 429 (body %s) — XFF rotation must not dodge the lockout", resp.StatusCode, body)
	}
}

// jsonDecode decodes a JSON response body into v.
func jsonDecode(t *testing.T, resp *http.Response, v any) {
	t.Helper()
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatalf("decode response: %v", err)
	}
}

// TestSweepThrottleDropsStaleEntries locks the sweep contract: the opportunistic GC
// drops throttle entries that can no longer affect a decision (no recent
// failures AND no active lockout), while keeping entries with a recent
// failure or an unexpired lockout. This bounds memory under a multi-IP spray.
func TestSweepThrottleDropsStaleEntries(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()
	now := time.Now()

	// stale: failures older than the window, no lockout → dropped.
	a.loginThrottle.fails["stale"] = []ipFail{{at: now.Add(-2 * loginFailWindow)}}
	// recent: a failure within the window → kept.
	a.loginThrottle.fails["recent"] = []ipFail{{at: now.Add(-time.Second)}}
	// locked: stale failures but an active (unexpired) lockout → kept.
	a.loginThrottle.fails["locked"] = []ipFail{{at: now.Add(-2 * loginFailWindow)}}
	a.loginThrottle.lockout["locked"] = now.Add(loginLockout)

	a.sweepThrottle(now)

	if _, ok := a.loginThrottle.fails["stale"]; ok {
		t.Error("stale entry not swept")
	}
	if _, ok := a.loginThrottle.fails["recent"]; !ok {
		t.Error("recent entry swept (should be kept)")
	}
	if _, ok := a.loginThrottle.fails["locked"]; !ok {
		t.Error("locked entry swept (should be kept while lockout is active)")
	}
	if _, ok := a.loginThrottle.lockout["locked"]; !ok {
		t.Error("active lockout removed (should be kept)")
	}
}

// TestLoginThrottlePerUsername drives the real server: failures spread
// across multiple IPs for the same username accumulate in the per-username
// counter, so a multi-IP attacker (an IPv6 /48 is 65k distinct
// /64 buckets) hammering one account is locked out even though no single IP
// exhausted its per-IP budget. A different username is unaffected.
func TestLoginThrottlePerUsername(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	srv.auth.trustedProxies = parseTrustedProxies("127.0.0.0/8")
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}

	// Spread loginFailMax (7) failures across 3 IPs: no single IP reaches
	// the per-IP lockout threshold, but the per-username counter does.
	// Private IPs are bucketed per host (/32), so each IP is its own
	// per-IP budget — the per-IP throttle never trips.
	// IP 1: 3, IP 2: 3, IP 3: 1 = 7 total for "admin".
	ips := []string{"10.1.1.10", "10.1.1.11", "10.1.1.12"}
	counts := []int{3, 3, 1}
	for i, ip := range ips {
		for j := 0; j < counts[i]; j++ {
			resp := loginPost(t, httpSrv.URL, `{"username":"admin","password":"wrongpw"}`, ip)
			resp.Body.Close()
			if resp.StatusCode != 401 {
				t.Fatalf("IP %s attempt %d: got %d, want 401 (before account lockout)", ip, j, resp.StatusCode)
			}
		}
	}

	// The per-username counter has 7 failures → the account is locked.
	// A FRESH IP with the CORRECT password must get 429 (per-username lockout).
	resp := loginPost(t, httpSrv.URL, `{"username":"admin","password":"secretpw"}`, "10.1.1.20")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("fresh IP, correct pw, locked account: got %d, want 429 (body %s)", resp.StatusCode, body)
	}
	if ra := resp.Header.Get("Retry-After"); ra == "" {
		t.Fatal("429 must carry a Retry-After header")
	}

	// A DIFFERENT username is unaffected by admin's account lockout.
	resp = loginPost(t, httpSrv.URL, `{"username":"otheruser","password":"whatever"}`, "10.1.1.21")
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("different username: got %d, want 401 (not 429 — the lockout is per-username)", resp.StatusCode)
	}
}

// TestLoginThrottleHardCapWipePreservesUserMaps pins the per-map hard-cap
// wipe: when the PER-IP map exceeds throttleHardCap, only
// the per-IP layer (fails + lockout) is reset. The per-username maps are
// strictly bounded by the existing DB accounts (recordUserFail counts
// existing users only) and can hold an ACTIVE account lockout — the old
// all-or-nothing wipe let a per-IP spray clear a 30/hr account lock and
// its hourly budget mid-attack.
func TestLoginThrottleHardCapWipePreservesUserMaps(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()

	// Lower the thresholds so we don't need 131k entries.
	origThreshold := throttleSweepThreshold
	origHardCap := throttleHardCap
	throttleSweepThreshold = 2
	throttleHardCap = 3
	t.Cleanup(func() {
		throttleSweepThreshold = origThreshold
		throttleHardCap = origHardCap
	})

	now := time.Now()
	// Seed the per-IP map past the hard cap (5 > 3).
	for i := 0; i < 5; i++ {
		a.loginThrottle.fails[fmt.Sprintf("ip%d", i)] = []ipFail{{at: now.Add(-time.Second)}}
	}
	// Seed the per-username maps with ACTIVE state (an in-flight attack).
	a.loginThrottle.userFails["admin"] = []time.Time{now.Add(-time.Second)}
	a.loginThrottle.userLock["admin"] = now.Add(loginLockout)
	a.loginThrottle.userHour["admin"] = &userHourBudget{start: now, count: 29}
	a.loginThrottle.knownGood[knownGoodKey("admin", "10.1.1.5")] = now

	// Force the sweep to run on the next beginAttempt.
	a.loginThrottle.nextSweep = time.Time{}

	// beginAttempt triggers the sweep + hard-cap wipe, then counts the new IP.
	ok, _ := a.beginAttempt("newip", "")
	if !ok {
		t.Fatal("beginAttempt rejected a fresh IP after the hard-cap wipe")
	}

	// The per-IP layer is reset; only the new IP's entry survives.
	if len(a.loginThrottle.fails) != 1 {
		t.Fatalf("per-IP map size = %d, want 1 (only newip)", len(a.loginThrottle.fails))
	}
	if _, ok := a.loginThrottle.fails["newip"]; !ok {
		t.Fatal("newip missing from per-IP map after wipe")
	}
	if len(a.loginThrottle.lockout) != 0 {
		t.Fatalf("per-IP lockout size = %d, want 0", len(a.loginThrottle.lockout))
	}
	// The per-username layer must SURVIVE: the account lockout and hourly
	// budget are the defense an IP spray is trying to clear.
	if _, ok := a.loginThrottle.userFails["admin"]; !ok {
		t.Fatal("an IP-spray hard-cap wipe cleared userFails — it must not")
	}
	if _, ok := a.loginThrottle.userLock["admin"]; !ok {
		t.Fatal("an IP-spray hard-cap wipe cleared the ACTIVE account lockout — it must not")
	}
	if _, ok := a.loginThrottle.userHour["admin"]; !ok {
		t.Fatal("an IP-spray hard-cap wipe cleared the hourly budget — it must not")
	}
	if _, ok := a.loginThrottle.knownGood[knownGoodKey("admin", "10.1.1.5")]; !ok {
		t.Fatal("an IP-spray hard-cap wipe cleared a known-good exemption — it must not")
	}
}

// TestLoginSuccessClearsUserFail verifies that a successful login clears the
// per-username failure counter: typos that eventually succeed
// don't accumulate toward the account lockout.
func TestLoginSuccessClearsUserFail(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	srv.auth.trustedProxies = parseTrustedProxies("127.0.0.0/8")
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}

	// loginFailMax-1 failures from distinct IPs (one short of the
	// per-username lockout; each IP is well under its per-IP budget).
	for i := 0; i < loginFailMax-1; i++ {
		resp := loginPost(t, httpSrv.URL, `{"username":"admin","password":"wrong"}`, fmt.Sprintf("203.0.113.%d", 30+i))
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("pre-success failure %d: got %d, want 401", i, resp.StatusCode)
		}
	}

	// Success: clears the per-username counter.
	resp := loginPost(t, httpSrv.URL, `{"username":"admin","password":"secretpw"}`, "203.0.113.40")
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("success after failures: got %d, want 200", resp.StatusCode)
	}

	// The counter is reset: the NEXT loginFailMax-1 failures (from fresh IPs)
	// should all be plain 401s, not a 429 — proving the per-username counter
	// restarted from zero.
	for i := 0; i < loginFailMax-1; i++ {
		r2 := loginPost(t, httpSrv.URL, `{"username":"admin","password":"wrong"}`, fmt.Sprintf("203.0.113.%d", 50+i))
		r2.Body.Close()
		if r2.StatusCode != 401 {
			t.Fatalf("post-reset failure %d: got %d, want 401 (counter must have restarted)", i, r2.StatusCode)
		}
	}
}

// TestCheckUserLockClearsElapsed verifies that checkUserLock clears an
// elapsed per-username lockout: after the lockout duration
// passes, the next check returns "not locked" and removes the stale entries.
func TestCheckUserLockClearsElapsed(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()

	// Set an expired lockout (1 minute ago) with stale failures.
	a.loginThrottle.userLock["admin"] = time.Now().Add(-time.Minute)
	a.loginThrottle.userFails["admin"] = []time.Time{time.Now().Add(-2 * time.Minute)}

	// checkUserLock should return "not locked" and clear the entries.
	// "" is the IP bucket (no known-good entry): the non-exempt path.
	ok, _ := a.checkUserLock("admin", "")
	if !ok {
		t.Fatal("checkUserLock returned locked for an elapsed lockout")
	}
	if _, exists := a.loginThrottle.userLock["admin"]; exists {
		t.Fatal("elapsed userLock entry not cleared by checkUserLock")
	}
	if _, exists := a.loginThrottle.userFails["admin"]; exists {
		t.Fatal("elapsed userFails entry not cleared by checkUserLock")
	}
}

// TestCheckUserLockActive verifies that checkUserLock returns "locked" with
// the remaining duration when the per-username lockout is active.
func TestCheckUserLockActive(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()

	// Set an active lockout (2 minutes from now).
	a.loginThrottle.userLock["admin"] = time.Now().Add(2 * time.Minute)

	ok, remaining := a.checkUserLock("admin", "")
	if ok {
		t.Fatal("checkUserLock returned not-locked for an active lockout")
	}
	if remaining < time.Minute || remaining > 2*time.Minute {
		t.Fatalf("remaining = %v, want between 1m and 2m", remaining)
	}
}

// TestKnownGoodIPExemptFromUserLock pins the
// known-good exemption: a (username, IP bucket) pair that has logged in
// successfully within knownGoodTTL is EXEMPT from the per-username lockout,
// so a single LAN host hammering the account can't lock the operator out.
// A new (never-seen) IP bucket is NOT exempt — it is subject to the hard
// lockout.
func TestKnownGoodIPExemptFromUserLock(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()

	// An ACTIVE per-username lockout for "admin".
	a.loginThrottle.userLock["admin"] = time.Now().Add(5 * time.Minute)

	// A known-good (admin, IP bucket) pair (admin logged in recently):
	// EXEMPT.
	a.loginThrottle.knownGood[knownGoodKey("admin", "10.1.1.5")] = time.Now()
	if ok, _ := a.checkUserLock("admin", "10.1.1.5"); !ok {
		t.Fatal("a known-good IP must be exempt from the per-username lockout")
	}
	// A NEW IP bucket (never logged in): subject to the lockout.
	if ok, _ := a.checkUserLock("admin", "10.1.1.99"); ok {
		t.Fatal("a new IP must be subject to the per-username lockout")
	}
	// The empty bucket (no known-good entry): subject to the lockout.
	if ok, _ := a.checkUserLock("admin", ""); ok {
		t.Fatal("the empty bucket must be subject to the per-username lockout")
	}
}

// TestKnownGoodExemptionExpires: a known-good
// (username, IP bucket) pair stops being exempt once knownGoodTTL elapses
// from its last successful login — a stale IP (a device that hasn't logged
// in in a month) must not keep a permanent pass on the per-username
// lockout.
func TestKnownGoodExemptionExpires(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()

	a.loginThrottle.userLock["admin"] = time.Now().Add(5 * time.Minute)
	// A known-good entry OLDER than knownGoodTTL.
	a.loginThrottle.knownGood[knownGoodKey("admin", "10.1.1.5")] = time.Now().Add(-knownGoodTTL - time.Hour)
	if ok, _ := a.checkUserLock("admin", "10.1.1.5"); ok {
		t.Fatal("a known-good IP past its TTL must NOT be exempt")
	}
}

// TestKnownGoodExemptionScopedPerAccount pins the
// (username, ip) keying of the known-good exemption: a successful login by
// ONE account from a shared IP (workstation, jump box, NAT exit) exempts
// ONLY that account from the per-username lockout on that IP. A compromised
// low-privilege session must not give its IP a pass to spray admin — the
// per-username layer is what stops a multi-source account spray, and an
// IP-wide exemption would void it for the 30-day TTL.
func TestKnownGoodExemptionScopedPerAccount(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()

	// An ACTIVE per-username lockout for "admin" (a multi-IP spray got
	// here).
	a.loginThrottle.userLock["admin"] = time.Now().Add(5 * time.Minute)

	// A "viewer" account logs in successfully from 10.1.1.5.
	a.loginSuccess("viewer", "10.1.1.5")

	// admin on the SAME IP is NOT exempt: the viewer's success only
	// exempts viewer there.
	if ok, _ := a.checkUserLock("admin", "10.1.1.5"); ok {
		t.Fatal("admin must NOT be exempt on an IP that is known-good only for viewer")
	}
	// viewer on its own known-good IP is exempt (the operator-signal
	// contract for the account that actually logged in).
	if ok, _ := a.checkUserLock("viewer", "10.1.1.5"); !ok {
		t.Fatal("viewer must be exempt on the IP it logged in from")
	}
	// admin on ITS OWN known-good IP is exempt (the original self-DoS
	// protection is intact)…
	a.loginSuccess("admin", "10.1.1.50")
	if ok, _ := a.checkUserLock("admin", "10.1.1.50"); !ok {
		t.Fatal("admin must be exempt on its own known-good IP")
	}
	// …and not on any other IP.
	if ok, _ := a.checkUserLock("admin", "10.1.1.99"); ok {
		t.Fatal("admin must NOT be exempt on an IP it never logged in from")
	}
}

// TestLoginKnownGoodIPExemptFromAccountLockout is the
// end-to-end proof of the fix: the operator's IP logs in
// successfully (becoming known-good), a LAN host (a fresh IP) then hammers
// the account to the per-username lockout, and the operator's own IP can
// STILL log in with the correct password — while the LAN host (a new IP, not
// known-good) gets 429. Without the exemption the operator's IP would also
// 429 (the self-DoS vector).
func TestLoginKnownGoodIPExemptFromAccountLockout(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	srv.auth.trustedProxies = parseTrustedProxies("127.0.0.0/8")
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}

	const operatorIP = "10.1.1.50"
	// 1. The operator logs in from their own IP: success, and their IP
	//    bucket becomes known-good.
	resp := loginPost(t, httpSrv.URL, `{"username":"admin","password":"secretpw"}`, operatorIP)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("operator login: got %d, want 200", resp.StatusCode)
	}
	srv.auth.loginThrottle.Lock()
	_, isKnownGood := srv.auth.loginThrottle.knownGood[knownGoodKey("admin", throttleKey(operatorIP))]
	srv.auth.loginThrottle.Unlock()
	if !isKnownGood {
		t.Fatal("the operator's IP must be recorded known-good after a successful login")
	}

	// 2. A LAN host (a fresh IP, not known-good) hammers the account to the
	//    per-username lockout: loginFailMax failures across fresh IPs + the
	//    locking (loginFailMax+1)-th. Private IPs are bucketed per host
	//    (/32), so no single IP trips the per-IP lockout — only the
	//    per-username counter does. beginUserAttempt reserves BEFORE the
	//    KDF (C3): the first 7 each run the KDF (401); the 8th finds the
	//    window full and sets the lockout (429).
	for i := 0; i < loginFailMax+1; i++ {
		r := loginPost(t, httpSrv.URL, `{"username":"admin","password":"wrongpw"}`, fmt.Sprintf("10.2.2.%d", i+1))
		r.Body.Close()
		if r.StatusCode != 401 && r.StatusCode != 429 {
			t.Fatalf("LAN-host failure %d: got %d, want 401 (429 on the locking attempt)", i, r.StatusCode)
		}
	}

	// 3. A NEW-IP attacker (not known-good) is locked out: 429 even for the
	//    correct password. This MUST run before the operator's successful
	//    login below (a success clears the per-username counter via
	//    clearUserFail, which would unlock the account).
	r := loginPost(t, httpSrv.URL, `{"username":"admin","password":"secretpw"}`, "10.2.2.99")
	body, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("new-IP attacker during account lockout: got %d, want 429 (body %s)", r.StatusCode, body)
	}
	if ra := r.Header.Get("Retry-After"); ra == "" {
		t.Fatal("new-IP attacker 429 must carry a Retry-After header")
	}

	// 4. The operator's own IP (known-good) can STILL log in with the
	//    correct password — the exemption. Without it this is a 429.
	//    (This success also clears the account's failure budget, but that is
	//    the final assertion.)
	resp = loginPost(t, httpSrv.URL, `{"username":"admin","password":"secretpw"}`, operatorIP)
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("operator login during account lockout: got %d, want 200 (known-good exemption; body %s)", resp.StatusCode, body)
	}
}

// TestLoginThrottleSweepTriggerWatchesUserFails pins
// the sweep-trigger fix: the opportunistic GC would fire only when the
// PER-IP map (fails) crossed throttleSweepThreshold, but userFails is keyed
// by the raw request username — a small IP pool rotating random usernames
// grows userFails while len(fails) stays tiny, so the sweep never ran and
// userFails grew without bound. The trigger must watch len(userFails) too:
// with a 1-entry per-IP map and a userFails map past the threshold, the
// next beginAttempt must sweep (pruning the stale entries below).
func TestLoginThrottleSweepTriggerWatchesUserFails(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()
	origThreshold := throttleSweepThreshold
	throttleSweepThreshold = 2
	t.Cleanup(func() { throttleSweepThreshold = origThreshold })

	now := time.Now()
	// Tiny per-IP map (below the threshold on its own)…
	a.loginThrottle.fails["ip1"] = []ipFail{{at: now.Add(-time.Second)}}
	// …and a userFails map past it, holding STALE entries (outside the
	// 60s window, no lockout) that only a sweep can prune.
	for i := 0; i < 4; i++ {
		a.loginThrottle.userFails[fmt.Sprintf("u%d", i)] = []time.Time{now.Add(-2 * loginFailWindow)}
	}
	a.loginThrottle.nextSweep = time.Time{}

	if ok, _ := a.beginAttempt("ip2", ""); !ok {
		t.Fatal("beginAttempt rejected a fresh IP")
	}
	for i := 0; i < 4; i++ {
		if _, ok := a.loginThrottle.userFails[fmt.Sprintf("u%d", i)]; ok {
			t.Errorf("stale userFails entry u%d survived beginAttempt — the sweep trigger must watch len(userFails), not just len(fails)", i)
		}
	}
}

// TestLoginThrottleUserFailsHardCapWipe pins the hard-cap half of the
// per-map wipe: with a 1-entry
// per-IP map and a userFails map past the cap (every entry fresh, so the
// sweep prunes nothing), beginAttempt must wipe the per-username maps —
// bounding userFails at the cap even under a pure random-username spray —
// while leaving the per-IP layer (fails + lockout) INTACT: the per-username
// overflow is an account-bound condition, not an IP condition, and wiping
// the per-IP spray defense here would be the same over-broad reset the old
// all-or-nothing wipe was.
func TestLoginThrottleUserFailsHardCapWipe(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()
	origThreshold := throttleSweepThreshold
	origHardCap := throttleHardCap
	throttleSweepThreshold = 2
	throttleHardCap = 3
	t.Cleanup(func() {
		throttleSweepThreshold = origThreshold
		throttleHardCap = origHardCap
	})

	now := time.Now()
	// 1 per-IP entry: below both thresholds on its own.
	a.loginThrottle.fails["ip1"] = []ipFail{{at: now.Add(-time.Second)}}
	// 5 userFails entries past the cap (3), all IN-WINDOW: a sweep prunes
	// nothing, only the wipe can bound this.
	for i := 0; i < 5; i++ {
		a.loginThrottle.userFails[fmt.Sprintf("u%d", i)] = []time.Time{now.Add(-time.Second)}
	}
	a.loginThrottle.nextSweep = time.Time{}

	if ok, _ := a.beginAttempt("ip2", ""); !ok {
		t.Fatal("beginAttempt rejected a fresh IP after the hard-cap wipe")
	}
	// The per-username layer is reset (the overflow it tripped on).
	if len(a.loginThrottle.userFails) != 0 {
		t.Fatalf("userFails size = %d, want 0 (hard cap on len(userFails) must wipe the per-username maps)", len(a.loginThrottle.userFails))
	}
	if len(a.loginThrottle.userLock) != 0 {
		t.Fatalf("userLock size = %d, want 0 (per-username layer wipe)", len(a.loginThrottle.userLock))
	}
	// The per-IP layer SURVIVES: a userFails overflow says nothing about
	// the IP layer's entries, which the per-IP hard cap bounds itself.
	if len(a.loginThrottle.fails) != 2 {
		t.Fatalf("per-IP map size = %d, want 2 (ip1 + ip2 — the per-IP layer is untouched by a per-username overflow)", len(a.loginThrottle.fails))
	}
	if _, ok := a.loginThrottle.fails["ip1"]; !ok {
		t.Fatal("ip1 missing from the per-IP map — a per-username overflow must not clear the per-IP layer")
	}
	if _, ok := a.loginThrottle.fails["ip2"]; !ok {
		t.Fatal("ip2 missing from the per-IP map after the wipe")
	}
}

// TestLoginUnknownUserRecordsUserFail drives the real handler: a failed
// login for a name with NO account DOES grow userFails — an "unknown
// names don't count" contract would be the username-enumeration oracle
// (an existing name's multi-IP spray trips the per-username lockout
// while a phantom name's never does). Unknown and known names must lock
// identically; the attacker-chosen key space is
// bounded by sweepThrottle + the hard cap, not by account count.
func TestLoginUnknownUserRecordsUserFail(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	login := func(username, ip string) int {
		body := fmt.Sprintf(`{"username":%q,"password":"wrong"}`, username)
		req := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(body))
		req.RemoteAddr = ip
		rr := httptest.NewRecorder()
		srv.handleAuthLogin(rr, req)
		return rr.Code
	}

	// Five unknown usernames from five fresh IPs (well under every
	// per-IP budget): all 401, and EACH of them lands in userFails —
	// identical accounting to a known name (the oracle is closed).
	for i := 0; i < 5; i++ {
		if code := login(fmt.Sprintf("nouser%d", i), fmt.Sprintf("10.5.5.%d", i+1)); code != http.StatusUnauthorized {
			t.Fatalf("unknown-user login %d: got %d, want 401", i, code)
		}
	}
	srv.auth.loginThrottle.Lock()
	n := len(srv.auth.loginThrottle.userFails)
	srv.auth.loginThrottle.Unlock()
	if n != 5 {
		t.Fatalf("userFails size = %d after 5 unknown-user failures, want 5 (unknown names must count — the userExists gate was the enumeration oracle)", n)
	}

	// An EXISTING account's failure IS recorded the same way: the
	// per-username lockout works for every name.
	if code := login("admin", "10.6.6.1"); code != http.StatusUnauthorized {
		t.Fatalf("known-user failure: got %d, want 401", code)
	}
	srv.auth.loginThrottle.Lock()
	_, ok := srv.auth.loginThrottle.userFails["admin"]
	srv.auth.loginThrottle.Unlock()
	if !ok {
		t.Fatal("userFails[admin] missing after a failed login for an existing account")
	}
}

// TestBcryptSemCapacity pins the bcrypt semaphore capacity to the process CPU
// budget: max(1, GOMAXPROCS(0)-1). GOMAXPROCS is cgroup-aware, so inside a
// CPU-quota'd container the cap follows the quota instead of the host core
// count (NumCPU). The -1 leaves one P for non-KDF work; max(1,…) keeps a
// single-P box from deadlocking (a 0 cap parks every KDF forever). A blocking
// semaphore (not select/default) queues the excess rather than rejecting it —
// under attack the operator's login waits, it doesn't fail.
func TestBcryptSemCapacity(t *testing.T) {
	a := NewAuthState(nil)
	want := max(1, runtime.GOMAXPROCS(0)-1)
	if cap(a.bcryptSem) != want {
		t.Fatalf("bcryptSem capacity = %d, want %d (max(1, GOMAXPROCS(0)-1))", cap(a.bcryptSem), want)
	}
}

// fillBcryptSem fills a.bcryptSem so no slot frees until release is
// called, and returns the release func.
func fillBcryptSem(a *AuthState) func() {
	for i := 0; i < cap(a.bcryptSem); i++ {
		a.bcryptSem <- struct{}{}
	}
	return func() {
		for i := 0; i < cap(a.bcryptSem); i++ {
			<-a.bcryptSem
		}
	}
}

// TestBcryptSemCoversGenerate pins that the GenerateFromPassword calls in
// AddUserMode / SetUserPassword run under the SAME bcryptSem as VerifyUser:
// with the semaphore FULL, a canceled ctx must make
// the call return ctx.Err() promptly (the KDF is skipped, no side effects).
// Without the semaphore, GenerateFromPassword would run unblocked and
// return nil.
func TestBcryptSemCoversGenerate(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	// Positive controls FIRST (sem free): the KDF-under-sem path works and
	// leaves no slot behind.
	if err := a.AddUser(context.Background(), "semuser", "secretpw-1"); err != nil {
		t.Fatalf("AddUser (live ctx, free sem): %v", err)
	}
	if n := len(a.bcryptSem); n != 0 {
		t.Fatalf("sem occupied after AddUser = %d, want 0 (slot leaked)", n)
	}
	if _, err := a.SetUserPassword(context.Background(), "semuser", "newpassword-1"); err != nil {
		t.Fatalf("SetUserPassword (live ctx, free sem): %v", err)
	}
	if u, ok, _ := a.VerifyUser(context.Background(), "semuser", "newpassword-1"); !ok || u != "semuser" {
		t.Fatalf("VerifyUser after SetUserPassword = %q, %v; want semuser, true", u, ok)
	}

	release := fillBcryptSem(a)
	// No defer: release is called exactly once below — a second drain
	// would block on the (already empty) channel.
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already canceled: the calls must skip the KDF entirely

	if err := a.AddUserMode(ctx, "semuser2", "secretpw-2", false); !errors.Is(err, context.Canceled) {
		t.Fatalf("AddUserMode(canceled ctx, full sem) = %v, want context.Canceled (KDF skipped)", err)
	}
	if err := a.AddUser(ctx, "semuser3", "secretpw-3"); !errors.Is(err, context.Canceled) {
		t.Fatalf("AddUser(canceled ctx, full sem) = %v, want context.Canceled", err)
	}
	// No side effects: the canceled calls created no accounts.
	var n int
	if err := a.db.QueryRow("SELECT COUNT(*) FROM users WHERE username IN ('semuser2','semuser3')").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("users rows from canceled calls = %d, want 0", n)
	}
	if _, err := a.SetUserPassword(ctx, "semuser", "newpassword-2"); !errors.Is(err, context.Canceled) {
		t.Fatalf("SetUserPassword(canceled ctx, full sem) = %v, want context.Canceled", err)
	}
	// Release BEFORE the live VerifyUser below: it needs a slot, and a
	// live (non-canceled) ctx would park forever on a full sem.
	release()
	// The old password is still the one (the KDF never ran).
	if u, ok, _ := a.VerifyUser(context.Background(), "semuser", "newpassword-1"); !ok || u != "semuser" {
		t.Fatalf("password changed despite canceled ctx: VerifyUser = %q, %v", u, ok)
	}
}

// TestVerifyUserCtxCancelSkipsQueuedKDF pins the ctx-aware acquire in
// VerifyUser: with the semaphore FULL, a canceled
// ctx makes VerifyUser return WITHOUT taking a slot. The old blocking send
// (bcryptSem <- struct{}{}) would have parked here until a slot freed.
func TestVerifyUserCtxCancelSkipsQueuedKDF(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	release := fillBcryptSem(a)
	defer release()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan struct {
		user string
		ok   bool
	}, 1)
	go func() {
		u, ok, _ := a.VerifyUser(ctx, "nobody", "secretpw")
		done <- struct {
			user string
			ok   bool
		}{u, ok}
	}()
	select {
	case r := <-done:
		if r.user != "" || r.ok {
			t.Fatalf("VerifyUser(canceled ctx) = %q, %v; want \"\", false", r.user, r.ok)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("VerifyUser did not return with a canceled ctx while the sem was full (blocking acquire?)")
	}
	// The semaphore must STILL be full: the call took no slot.
	if free := cap(a.bcryptSem) - len(a.bcryptSem); free != 0 {
		t.Fatalf("free sem slots after canceled VerifyUser = %d, want 0 (no slot taken)", free)
	}
}

// TestSweepExpiredSessionsEvictsAbandoned locks the opportunistic session
// GC: when CreateSession runs past the sweep threshold, expired sessions
// are evicted from the map while live sessions survive. Without the sweep,
// an abandoned session (cookie discarded, never presented again) pins its
// map entry for the process's entire uptime — ValidSession/SessionUser only
// delete the specific token they are asked about.
func TestSweepExpiredSessionsEvictsAbandoned(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	if err := a.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	// Isolate this test from the per-user session cap: it fills the map with
	// 70 sessions for ONE user to exercise the sweep, which would trip the
	// cap (default 32) mid-fill. Raise the cap so only the sweep is under test.
	origCap := maxSessionsPerUser
	maxSessionsPerUser = 1000
	t.Cleanup(func() { maxSessionsPerUser = origCap })

	// Fill the map past the sweep threshold (64).
	const n = 70
	toks := make([]string, 0, n)
	for i := 0; i < n; i++ {
		tok, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false)
		if !ok {
			t.Fatal("create session")
		}
		toks = append(toks, tok)
	}

	// Age every session EXCEPT the last five past its expiry: the five
	// survivors must outlive the sweep, the rest must not.
	a.mu.Lock()
	for i, tok := range toks {
		if i < n-5 {
			s := a.sessions[tok]
			s.expiry = time.Now().Add(-time.Minute)
			a.sessions[tok] = s
		}
	}
	a.mu.Unlock()

	// The next CreateSession crosses the threshold and must sweep. The
	// sweep is rate-limited (a full walk on
	// every past-threshold create was O(n^2)); the fill loop above already
	// consumed this window's sweep, so open it again to observe eviction.
	a.mu.Lock()
	a.nextSweepSessions = time.Time{}
	a.mu.Unlock()
	fresh, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false)
	if !ok {
		t.Fatal("create session after sweep")
	}

	a.mu.Lock()
	got := len(a.sessions)
	_, freshAlive := a.sessions[fresh]
	a.mu.Unlock()
	if !freshAlive {
		t.Fatal("new session missing from map")
	}
	if want := 6; got != want { // 5 live survivors + the new session
		t.Fatalf("map size after sweep = %d, want %d (expired entries evicted, live ones kept)", got, want)
	}
	// The aged tokens must be gone — not merely expired, evicted.
	a.mu.Lock()
	for i, tok := range toks[:n-5] {
		if _, ok := a.sessions[tok]; ok {
			t.Fatalf("expired token %d (age %s) still in map after sweep", i, tok[:8])
		}
	}
	a.mu.Unlock()
	for i, tok := range toks[n-5:] {
		if !a.ValidSession(tok) {
			t.Fatalf("live token %d rejected after sweep", i)
		}
	}
}

// TestCreateSessionCapsPerUser pins the per-user session cap: a repeated
// login from ONE credential (the cookie-discarding script vector — a valid
// viewer/compromised account that mints a fresh 30-day session on every
// POST /api/auth/login, clearing the IP throttle and skipping loginSlowDown)
// must not grow the session map unboundedly. At the cap, CreateSession evicts
// the user's OLDEST session and keeps the newest live. sweepExpiredSessions
// alone can't bound this (it reclaims only EXPIRED sessions; fresh ones
// aren't expired). Sabotage: dropping the eviction lets the count climb past
// the cap and leaves the oldest alive.
func TestCreateSessionCapsPerUser(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	if err := a.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	if err := a.AddUser(context.Background(), "viewer", "viewerpw"); err != nil {
		t.Fatal(err)
	}
	origCap := maxSessionsPerUser
	maxSessionsPerUser = 3
	t.Cleanup(func() { maxSessionsPerUser = origCap })

	now := time.Now()
	a.mu.Lock()
	// admin at the cap, with KNOWN distinct created times (oldest → newest)
	// so the eviction order is deterministic regardless of clock resolution.
	a.sessions["admin-oldest"] = authSession{user: "admin", expiry: now.Add(time.Hour), created: now.Add(-3 * time.Hour), cookieIssued: now.Add(-3 * time.Hour)}
	a.sessions["admin-middle"] = authSession{user: "admin", expiry: now.Add(time.Hour), created: now.Add(-2 * time.Hour), cookieIssued: now.Add(-2 * time.Hour)}
	a.sessions["admin-newest"] = authSession{user: "admin", expiry: now.Add(time.Hour), created: now.Add(-1 * time.Hour), cookieIssued: now.Add(-1 * time.Hour)}
	// a second user, well under the cap — must be untouched by admin's cap.
	a.sessions["viewer-1"] = authSession{user: "viewer", expiry: now.Add(time.Hour), created: now.Add(-time.Hour), cookieIssued: now.Add(-time.Hour)}
	a.mu.Unlock()

	// admin's 4th login is at the cap → evict admin's OLDEST only.
	tok, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false)
	if !ok {
		t.Fatal("CreateSession failed")
	}
	a.mu.Lock()
	_, adminOldest := a.sessions["admin-oldest"]
	_, adminMiddle := a.sessions["admin-middle"]
	_, adminNewest := a.sessions["admin-newest"]
	_, viewer1 := a.sessions["viewer-1"]
	_, fresh := a.sessions[tok]
	adminN, viewerN := 0, 0
	for _, s := range a.sessions {
		switch s.user {
		case "admin":
			adminN++
		case "viewer":
			viewerN++
		}
	}
	a.mu.Unlock()

	if adminN != 3 {
		t.Fatalf("admin session count = %d, want the cap (3) — the per-user cap did not bound the map", adminN)
	}
	if adminOldest {
		t.Fatal("admin's OLDEST session survived a cap-overflow login — it must be evicted first")
	}
	if !adminMiddle || !adminNewest {
		t.Fatal("a non-oldest admin session was evicted — the cap evicts the OLDEST only")
	}
	if !fresh {
		t.Fatal("the freshly minted admin session is missing")
	}
	if viewerN != 1 || !viewer1 {
		t.Fatal("the cap evicted a DIFFERENT user's session — it must be per-user, not global")
	}
}

// TestFix_m6_SecureCookieBehindTrustedProxy pins the secure-cookie contract: behind a
// TLS-terminating reverse proxy (plain HTTP at the socket, trusted peer,
// X-Forwarded-Proto: https) the session cookie must carry Secure — the old
// code set Secure only when r.TLS != nil, so a proxied install handed the
// session token to a plaintext hop. A spoofed X-Forwarded-Proto from a
// peer that is NOT in the trusted list must not gain Secure.
func TestFix_m6_SecureCookieBehindTrustedProxy(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	// Trust the loopback peer (the httptest client) so its
	// X-Forwarded-Proto is honored — models a reverse-proxied install.
	srv.auth.trustedProxies = parseTrustedProxies("127.0.0.0/8")
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}

	login := func(xfp string) *http.Cookie {
		t.Helper()
		req, _ := http.NewRequest("POST", httpSrv.URL+"/api/auth/login", strings.NewReader(`{"username":"admin","password":"secretpw"}`))
		req.Header.Set("Content-Type", "application/json")
		if xfp != "" {
			req.Header.Set("X-Forwarded-Proto", xfp)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("login: got %d, want 200", resp.StatusCode)
		}
		var c *http.Cookie
		for _, cc := range resp.Cookies() {
			if cc.Name == authSessionName {
				c = cc
				break
			}
		}
		if c == nil {
			t.Fatalf("no session cookie in response")
		}
		return c
	}

	t.Run("trusted proxy + XFP https => Secure", func(t *testing.T) {
		if c := login("https"); !c.Secure {
			t.Error("cookie not Secure behind a trusted proxy reporting https")
		}
	})
	t.Run("trusted proxy + XFP http => not Secure", func(t *testing.T) {
		if c := login("http"); c.Secure {
			t.Error("cookie Secure behind a trusted proxy reporting http")
		}
	})
	t.Run("no XFP header => not Secure", func(t *testing.T) {
		if c := login(""); c.Secure {
			t.Error("cookie Secure on plain HTTP without X-Forwarded-Proto")
		}
	})
}

// TestClientIPRightmostUntrusted pins the rightmost-untrusted rule: behind
// a trusted proxy, the client controls everything LEFT of the hop the proxy
// appended, so rotating the leftmost XFF entry must not change the throttle
// key. Nested trusted proxies are skipped right-to-left; if every entry is
// trusted, the leftmost is used.
func TestClientIPRightmostUntrusted(t *testing.T) {
	a := NewAuthState(nil)
	a.trustedProxies = parseTrustedProxies("127.0.0.0/8, 10.99.99.0/24")
	req := func(xff string) *http.Request {
		r := httptest.NewRequest("POST", "/api/auth/login", nil)
		r.RemoteAddr = "127.0.0.1:443"
		r.Header.Set("X-Forwarded-For", xff)
		return r
	}
	saw := map[string]bool{}
	for i := 0; i < 20; i++ {
		saw[a.ClientIP(req(fmt.Sprintf("1.1.1.%d, 203.0.113.7", i)))] = true
	}
	if len(saw) != 1 || !saw["203.0.113.7"] {
		t.Fatalf("rotating leftmost XFF produced keys %v; want only 203.0.113.7", saw)
	}
	// Nested trusted hop (10.99.99.2) on the right is skipped.
	if got := a.ClientIP(req("1.1.1.1, 203.0.113.7, 10.99.99.2")); got != "203.0.113.7" {
		t.Errorf("nested trusted hop: got %q, want 203.0.113.7", got)
	}
	// Every entry trusted: leftmost wins.
	if got := a.ClientIP(req("10.99.99.3, 10.99.99.2")); got != "10.99.99.3" {
		t.Errorf("all-trusted XFF: got %q, want leftmost 10.99.99.3", got)
	}
}

// TestThrottleKey pins the throttle-key bucketing: private/loopback
// IPv4 per host (/32), other IPv4
// shares a /24, IPv6 shares a /64, unparseable strings pass through.
func TestThrottleKey(t *testing.T) {
	cases := map[string]string{
		// private + loopback IPv4: per-host
		"10.99.99.7":        "10.99.99.7",
		"10.99.99.250":      "10.99.99.250",
		"192.168.1.5":       "192.168.1.5",
		"172.16.0.1":        "172.16.0.1",
		"127.0.0.1":         "127.0.0.1",
		"::ffff:10.99.99.7": "10.99.99.7",
		// public IPv4: /24 (rotation within the /24 stays in one bucket)
		"93.184.216.34": "93.184.216.0",
		"93.184.216.99": "93.184.216.0",
		// IPv6: /64
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::",
		"2001:db8:1:2:ffff::9": "2001:db8:1:2::",
		"2001:db8:1:3::1":      "2001:db8:1:3::",
		"not-an-ip":            "not-an-ip",
	}
	for in, want := range cases {
		if got := throttleKey(in); got != want {
			t.Errorf("throttleKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestLoginThrottleIPv6Slash64 drives the real server: failures spread
// across addresses in ONE /64 share a single budget, so the lockout trips
// for the whole /64.
func TestLoginThrottleIPv6Slash64(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	srv.auth.trustedProxies = parseTrustedProxies("127.0.0.0/8")
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	if err := srv.auth.AddUser(context.Background(), "other", "secretpw"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < loginFailMax; i++ {
		resp := loginPost(t, httpSrv.URL, `{"username":"admin","password":"wrongpw"}`, fmt.Sprintf("2001:db8:1:2::%x", i+1))
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("attempt %d: got %d, want 401", i, resp.StatusCode)
		}
	}
	resp := loginPost(t, httpSrv.URL, `{"username":"admin","password":"secretpw"}`, "2001:db8:1:2::ffff")
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("fresh address in locked /64: got %d, want 429", resp.StatusCode)
	}
	// A different /64 is unaffected by the per-IP lockout. (Uses "other"
	// to isolate the per-IP behavior: "admin" is per-username-locked.)
	resp = loginPost(t, httpSrv.URL, `{"username":"other","password":"secretpw"}`, "2001:db8:1:3::1")
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("other /64: got %d, want 200", resp.StatusCode)
	}
}

// TestLoginThrottleLANPerHost pins the LAN per-host bucketing: private
// IPv4 is bucketed per host (/32), NOT per /24 — one
// misbehaving LAN client (stale saved password, an old polling script)
// must not lock out every other device on the homelab subnet. The
// "other LAN host still logs in" assertion is what a /24 bucketing
// fails: it would answer 429 there.
func TestLoginThrottleLANPerHost(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	srv.auth.trustedProxies = parseTrustedProxies("127.0.0.0/8")
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	if err := srv.auth.AddUser(context.Background(), "other", "secretpw"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < loginFailMax; i++ {
		resp := loginPost(t, httpSrv.URL, `{"username":"admin","password":"wrongpw"}`, "192.168.1.7")
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("attempt %d: got %d, want 401", i, resp.StatusCode)
		}
	}
	// The locked host stays locked...
	resp := loginPost(t, httpSrv.URL, `{"username":"admin","password":"secretpw"}`, "192.168.1.7")
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("locked host: got %d, want 429", resp.StatusCode)
	}
	// ...while a DIFFERENT host on the same /24 is unaffected. (Uses
	// "other" to isolate the per-IP behavior: "admin" is per-username-locked.)
	resp = loginPost(t, httpSrv.URL, `{"username":"other","password":"secretpw"}`, "192.168.1.8")
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("other LAN host: got %d, want 200", resp.StatusCode)
	}
}

// TestRemoveUserConcurrentNeverZero is the never-zero regression:
// two concurrent RemoveUser calls on the last two accounts must never both
// succeed (the old COUNT-then-DELETE did, leaving zero users = auth off).
func TestRemoveUserConcurrentNeverZero(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	for round := 0; round < 100; round++ {
		if err := db.RemoveAllUsers(); err != nil {
			t.Fatal(err)
		}
		// Bypass bcrypt (cost is irrelevant here) — insert rows directly
		// (the DB-level AddUser helper is gone: a non-atomic
		// COUNT-then-INSERT would duplicate the first-admin invariant
		// that AuthState.AddUserMode owns atomically, with no
		// production callers).
		for _, u := range []string{"alice", "bob"} {
			if _, err := db.Exec(`INSERT INTO users (username, password_hash, created_at, is_admin) VALUES (?, 'x', ?, 0)`, u, store.Now()); err != nil {
				t.Fatal(err)
			}
		}
		var wg sync.WaitGroup
		for _, u := range []string{"alice", "bob"} {
			wg.Add(1)
			go func(u string) {
				defer wg.Done()
				_ = a.RemoveUser(context.Background(), u)
			}(u)
		}
		wg.Wait()
		if n, err := db.UserCount(); err != nil || n == 0 {
			t.Fatalf("round %d: user count = %d (err %v), want >= 1", round, n, err)
		}
	}
	// Direct DB call on the last user is refused too.
	if n, _ := db.UserCount(); n == 1 {
		users, _ := db.ListUsers()
		if err := db.RemoveUser(context.Background(), users[0].Username); err == nil {
			t.Fatal("db.RemoveUser of the last user succeeded, want error")
		}
	}
}

// TestPasswordOver72Bytes pins the 72-byte cap: a >72-byte
// password is a 400 with our message on create (was a 500) and a clean
// errPasswordTooLong on change (was raw bcrypt text).
func TestPasswordOver72Bytes(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	long := strings.Repeat("a", 73)
	req := httptest.NewRequest(http.MethodPost, "/api/auth/users",
		strings.NewReader(`{"username":"admin","password":"`+long+`"}`))
	req.Header.Set("Content-Type", "application/json")
	// httptest.NewRequest defaults req.Host to "example.com" — a public-zone
	// name the default open-mode shape gate refuses (421). This test pins
	// the password cap, so use a LAN-shaped Host to reach the handler.
	req.Host = "192.168.1.50:9299"
	rr := httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "exceeds 72 bytes") {
		t.Fatalf("create with 73-byte password: %d %s, want 400 'exceeds 72 bytes'", rr.Code, rr.Body.String())
	}
	if err := srv.auth.AddUser(context.Background(), "admin", strings.Repeat("a", 72)); err != nil {
		t.Fatalf("72-byte password must be accepted: %v", err)
	}
	if _, err := srv.auth.SetUserPassword(context.Background(), "admin", long); !errors.Is(err, errPasswordTooLong) {
		t.Fatalf("SetUserPassword 73 bytes: err %v, want errPasswordTooLong", err)
	}
}

// ---------- admin-flag tests ----------

// adminFlagServer builds a fresh test DB + server and returns the worker
// alongside so a test that drives the probe surface (e.g. Pulse Now) can
// stub the worker's probe seam directly instead of a shared global.
func adminFlagServer(t *testing.T) (*store.Store, *httptest.Server, *ProbeWorker, *AuthState) {
	t.Helper()
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)
	httpSrv := httptest.NewServer(srv.authGate())
	t.Cleanup(httpSrv.Close)
	return db, httpSrv, pw, srv.auth
}

func userByName(t *testing.T, db *store.Store, name string) (store.AuthUser, bool) {
	t.Helper()
	users, err := db.ListUsers()
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	for _, u := range users {
		if u.Username == name {
			return u, true
		}
	}
	return store.AuthUser{}, false
}

// TestSetupBootstrapUserIsAdmin pins the admin-flag invariant: the first
// account created through the setup gate is the admin, and later accounts
// (added by the admin) are regular users.
func TestSetupBootstrapUserIsAdmin(t *testing.T) {
	db, httpSrv, _, _ := adminFlagServer(t)

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	// Setup mode: unauthenticated first account.
	if code := postJSONStatus(t, client, httpSrv.URL+"/api/auth/users",
		`{"username":"admin","password":"secretpw"}`); code != 200 {
		t.Fatalf("bootstrap: %d", code)
	}
	// Log in as admin, add a helper.
	if code := postJSONStatus(t, client, httpSrv.URL+"/api/auth/login",
		`{"username":"admin","password":"secretpw"}`); code != 200 {
		t.Fatalf("login: %d", code)
	}
	if code := postJSONStatus(t, client, httpSrv.URL+"/api/auth/users",
		`{"username":"helper","password":"helperpw1","current_password": "secretpw"}`); code != 200 {
		t.Fatalf("admin add helper: %d", code)
	}

	admin, ok := userByName(t, db, "admin")
	if !ok || !admin.IsAdmin {
		t.Fatalf("bootstrap user must be admin: %+v (ok=%v)", admin, ok)
	}
	helper, ok := userByName(t, db, "helper")
	if !ok || helper.IsAdmin {
		t.Fatalf("admin-added user must NOT be admin: %+v (ok=%v)", helper, ok)
	}
}

// TestNonAdminCannotManageUsers is the horizontal-privilege-escalation
// pin: a regular (non-admin) session must
// NOT be able to remove users (anyone's, including its own), add users, or
// disable auth. Each attempt is a 403 AND the state must be unchanged.
func TestNonAdminCannotManageUsers(t *testing.T) {
	db, httpSrv, _, _ := adminFlagServer(t)

	jar, _ := cookiejar.New(nil)
	admin := &http.Client{Jar: jar}
	bootstrapAdmin(t, admin, httpSrv.URL)
	if code := postJSONStatus(t, admin, httpSrv.URL+"/api/auth/login",
		`{"username":"admin","password":"secretpw"}`); code != 200 {
		t.Fatalf("admin login: %d", code)
	}
	if code := postJSONStatus(t, admin, httpSrv.URL+"/api/auth/users",
		`{"username":"helper","password":"helperpw1","current_password": "secretpw"}`); code != 200 {
		t.Fatalf("admin add helper: %d", code)
	}

	// The attacker: a legitimately logged-in regular account.
	hjar, _ := cookiejar.New(nil)
	helper := &http.Client{Jar: hjar}
	if code := postJSONStatus(t, helper, httpSrv.URL+"/api/auth/login",
		`{"username":"helper","password":"helperpw1"}`); code != 200 {
		t.Fatalf("helper login: %d", code)
	}

	if code := deleteStatus(t, helper, httpSrv.URL+"/api/auth/users/admin"); code != http.StatusForbidden {
		t.Errorf("helper delete admin: got %d, want 403", code)
	}
	if code := deleteStatus(t, helper, httpSrv.URL+"/api/auth/users/helper"); code != http.StatusForbidden {
		t.Errorf("helper delete self: got %d, want 403", code)
	}
	if code := postJSONStatus(t, helper, httpSrv.URL+"/api/auth/users",
		`{"username":"evil","password":"evilevpw1"}`); code != http.StatusForbidden {
		t.Errorf("helper add user: got %d, want 403", code)
	}
	if code := postJSONStatus(t, helper, httpSrv.URL+"/api/auth/disable", "{}"); code != http.StatusForbidden {
		t.Errorf("helper disable auth: got %d, want 403", code)
	}

	// State must be exactly as before: both accounts exist, no "evil",
	// auth still enabled.
	if _, ok := userByName(t, db, "admin"); !ok {
		t.Error("admin account missing after helper attacks")
	}
	if _, ok := userByName(t, db, "helper"); !ok {
		t.Error("helper account missing after self-delete attempt")
	}
	if _, ok := userByName(t, db, "evil"); ok {
		t.Error("'evil' account was created by a non-admin")
	}
	bare := &http.Client{}
	resp, err := bare.Get(httpSrv.URL + "/api/auth/status")
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Enabled bool `json:"enabled"`
	}
	jsonDecode(t, resp, &st)
	resp.Body.Close()
	if !st.Enabled {
		t.Error("auth was disabled by a non-admin")
	}
}

// TestAdminRemovalAndPromotion: an admin CAN remove a regular user; when
// the LAST ADMIN is removed, the oldest remaining user is promoted in the
// same transaction (the install is never left without an admin); and the
// last user still cannot be removed at all.
func TestAdminRemovalAndPromotion(t *testing.T) {
	db, httpSrv, _, _ := adminFlagServer(t)

	jar, _ := cookiejar.New(nil)
	admin := &http.Client{Jar: jar}
	bootstrapAdmin(t, admin, httpSrv.URL)
	if code := postJSONStatus(t, admin, httpSrv.URL+"/api/auth/login",
		`{"username":"admin","password":"secretpw"}`); code != 200 {
		t.Fatalf("admin login: %d", code)
	}
	if code := postJSONStatus(t, admin, httpSrv.URL+"/api/auth/users",
		`{"username":"helper","password":"helperpw1","current_password": "secretpw"}`); code != 200 {
		t.Fatalf("admin add helper: %d", code)
	}

	// Admin removes the regular user: allowed, no promotion needed.
	if code := deleteStatusJSON(t, admin, httpSrv.URL+"/api/auth/users/helper", `{"current_password": "secretpw"}`); code != http.StatusOK {
		t.Fatalf("admin remove helper: got %d, want 200", code)
	}
	if _, ok := userByName(t, db, "helper"); ok {
		t.Fatal("helper still exists after admin removal")
	}
	if a, _ := userByName(t, db, "admin"); !a.IsAdmin {
		t.Fatal("admin must keep the flag after removing a regular user")
	}

	// Admin re-adds helper, then removes SELF — the last admin. Allowed:
	// the oldest remaining user (helper) is promoted atomically.
	if code := postJSONStatus(t, admin, httpSrv.URL+"/api/auth/users",
		`{"username":"helper","password":"helperpw1","current_password": "secretpw"}`); code != 200 {
		t.Fatalf("admin re-add helper: %d", code)
	}
	if code := deleteStatusJSON(t, admin, httpSrv.URL+"/api/auth/users/admin", `{"current_password": "secretpw"}`); code != http.StatusOK {
		t.Fatalf("admin self-remove (last admin): got %d, want 200", code)
	}
	if _, ok := userByName(t, db, "admin"); ok {
		t.Fatal("admin account must be gone after self-removal")
	}
	helper, ok := userByName(t, db, "helper")
	if !ok {
		t.Fatal("helper missing after admin self-removal")
	}
	if !helper.IsAdmin {
		t.Fatal("oldest remaining user must be promoted to admin")
	}

	// The promoted helper is now the ONLY user: removal refused.
	hjar, _ := cookiejar.New(nil)
	hclient := &http.Client{Jar: hjar}
	if code := postJSONStatus(t, hclient, httpSrv.URL+"/api/auth/login",
		`{"username":"helper","password":"helperpw1"}`); code != 200 {
		t.Fatalf("helper login: %d", code)
	}
	req, _ := http.NewRequest(http.MethodDelete, httpSrv.URL+"/api/auth/users/helper", strings.NewReader(`{"current_password": "helperpw1"}`))
	resp, err := hclient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "last user") {
		t.Fatalf("last-user self-remove: got %d %s, want 400 'last user'", resp.StatusCode, body)
	}
	if n, _ := db.UserCount(); n != 1 {
		t.Fatalf("UserCount = %d, want 1 (last user must be protected)", n)
	}
}

// TestLegacyTokenMigrationUserIsAdmin: a pre-user-model install (single
// auth_token) migrates to the 'admin' account, which must carry the admin
// flag — otherwise a long-running legacy install would boot with zero
// admins and every account-management endpoint locked.
func TestLegacyTokenMigrationUserIsAdmin(t *testing.T) {
	db := newTestDB(t)
	const tok = "pm_abcdefGhijklMNopqr4567"
	hash, err := bcrypt.GenerateFromPassword([]byte(tok), bcryptCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("auth_token", string(hash)); err != nil {
		t.Fatal(err)
	}
	// Re-init the schema + run the startup auth migrations: this is what a
	// server boot does on the old DB (versioned regime: pre-versioning DBs
	// replay from user_version 0; the token conversion is the post-InitSchema
	// startup step, not a versioned slot).
	if _, err := db.Exec(`PRAGMA user_version = 0`); err != nil {
		t.Fatal(err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	startupAuthMigrations(db)
	admin, ok := userByName(t, db, "admin")
	if !ok {
		t.Fatal("legacy 'admin' account missing after migration")
	}
	if !admin.IsAdmin {
		t.Fatal("legacy-migrated 'admin' account must be the admin")
	}
}

// TestAdminColumnMigration: a DB created before the is_admin column existed
// (old users schema, two accounts) boots through InitSchema and comes out
// with the column added and the OLDEST user promoted — an existing install
// must never boot with zero admins.
func TestAdminColumnMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := store.NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	// Build the PRE-migration schema by hand (no is_admin column).
	if _, err := db.Exec(`CREATE TABLE users (
		username TEXT PRIMARY KEY,
		password_hash TEXT NOT NULL,
		created_at TEXT
	)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO users VALUES ('oldest', 'x', '2020-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO users VALUES ('newer', 'y', '2021-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}

	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema on old-schema DB: %v", err)
	}

	oldest, ok := userByName(t, db, "oldest")
	if !ok || !oldest.IsAdmin {
		t.Fatalf("oldest user must be promoted to admin: %+v (ok=%v)", oldest, ok)
	}
	newer, ok := userByName(t, db, "newer")
	if !ok || newer.IsAdmin {
		t.Fatalf("newer user must stay a regular user: %+v (ok=%v)", newer, ok)
	}

	// Idempotent: a second boot must not change anything.
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	newer, _ = userByName(t, db, "newer")
	if newer.IsAdmin {
		t.Fatal("second InitSchema must not promote a second admin")
	}
}

func deleteStatus(t *testing.T, client *http.Client, url string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodDelete, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// deleteStatusJSON is deleteStatus with a JSON body — the L1
// current_password reauth made the delete endpoint body-
// carrying, so admin-path deletes in tests send the caller's current
// password. The non-admin 403 pins keep using deleteStatus (the
// requireAdmin gate refuses before any body is read).
func deleteStatusJSON(t *testing.T, client *http.Client, url, body string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodDelete, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// TestSetupBootstrapGate pins the bootstrap gate:
// setup mode (unauthenticated first-account creation) is keyed off a
// VALID session, not raw cookie presence, and is a FRESH-INSTALL
// surface only.
//
//   - Fresh install + a dead pulsemon_session cookie (30-day TTL, or a
//     replayed one): bootstrap proceeds (200). The old cookie-presence
//     check made setup=false here and 403'd "Create First Account".
//   - Operator-disabled install (accounts wiped, auth_bootstrapped
//     set): unauthenticated account creation is refused (403) — the
//     one open-mode operation with a lockout consequence (the new
//     account is admin and re-enables auth server-wide). /api/auth/
//     status reports bootstrapped so the UI swaps the bootstrap button
//     for the CLI hint.
//   - The CLI path (AddUser, setupMode=false) stays the operator's
//     re-enable route in the disabled state.
func TestSetupBootstrapGate(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	// (1) Fresh install with a STALE cookie: present but dead (no such
	// session), so setup mode must still apply.
	req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/api/auth/users",
		strings.NewReader(`{"username":"admin","password":"secretpw"}`))
	req.AddCookie(&http.Cookie{Name: authSessionName, Value: "stale-token-from-an-old-install"})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fresh install + stale cookie: got %d, want 200 (bootstrap)", resp.StatusCode)
	}

	// Log in, then disable auth (wipes the account, keeps the
	// auth_bootstrapped flag).
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	resp, err = client.Post(httpSrv.URL+"/api/auth/login", "application/json",
		strings.NewReader(`{"username":"admin","password":"secretpw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = client.Post(httpSrv.URL+"/api/auth/disable", "application/json", strings.NewReader(`{"current_password": "secretpw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable: %d", resp.StatusCode)
	}

	// status must report the disabled (bootstrapped) state so the UI
	// can swap the bootstrap button for the CLI hint.
	stResp, err := http.Get(httpSrv.URL + "/api/auth/status")
	if err != nil {
		t.Fatal(err)
	}
	stBody, _ := io.ReadAll(stResp.Body)
	stResp.Body.Close()
	var st struct {
		Enabled      bool `json:"enabled"`
		Bootstrapped bool `json:"bootstrapped"`
	}
	if err := json.Unmarshal(stBody, &st); err != nil {
		t.Fatalf("status unmarshal: %v", err)
	}
	if st.Enabled {
		t.Fatal("status.enabled = true after disable, want false")
	}
	if !st.Bootstrapped {
		t.Fatal("status.bootstrapped = false after disable, want true")
	}

	// (2) Disabled install: unauthenticated account creation is
	// refused — no LAN client can mint the admin account and re-enable
	// auth. With AND without the (now dead) session cookie.
	bare := &http.Client{}
	for _, stale := range []bool{false, true} {
		req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/api/auth/users",
			strings.NewReader(`{"username":"intruder","password":"intrapass1"}`))
		if stale {
			req.AddCookie(&http.Cookie{Name: authSessionName, Value: "stale-token-from-an-old-install"})
		}
		r2, err := bare.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r2.Body.Close()
		label := "no cookie"
		if stale {
			label = "stale cookie"
		}
		if r2.StatusCode != http.StatusForbidden {
			t.Fatalf("disabled install, %s: got %d, want 403", label, r2.StatusCode)
		}
	}
	if n, _ := db.UserCount(); n != 0 {
		t.Fatalf("user count after refused creates = %d, want 0", n)
	}

	// (3) CLI re-enable (direct AddUser, setupMode=false) keeps working
	// in the disabled state.
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatalf("CLI re-enable (AddUser) in disabled state: %v", err)
	}
	if !srv.auth.Enabled() {
		t.Fatal("auth not re-enabled after CLI AddUser")
	}
}

// TestCSRFCrossPortGate pins both arms of the cross-port CSRF gate
// (authGate): state-changing requests are refused on a non-same-origin
// Sec-Fetch-Site (the modern-browser signal — "same-site" included, i.e.
// a page on another PORT of the same IP) or a foreign Origin, and pass
// for same-origin browsers and for Origin-less non-browser clients
// (curl, server-to-server, the test suite), which cannot be a browser
// CSRF (SFS arm + Origin arm).
func TestCSRFCrossPortGate(t *testing.T) {
	db := newTestDB(t)
	// Operator-disabled state: zero users + bootstrapped flag → the
	// documented "auth off = fully open" mode, so a POST that passes the
	// CSRF gate reaches the handler and 201s — a clean pass/fail signal.
	if err := db.SetSetting("auth_bootstrapped", "1"); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	postWith := func(name, sfs, origin string) int {
		body := `{"name":"` + name + `","target":"127.0.0.1","type":"icmp","tags":[],"interval_s":60,"timeout_ms":1000,"loss_warn":25,"down_after":2,"spike_mult":5}`
		req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/api/sensors", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if sfs != "" {
			req.Header.Set("Sec-Fetch-Site", sfs)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	// Pass: non-browser client (no SFS, no Origin) — the documented
	// curl / server-to-server path must keep working.
	if code := postWith("csrf-curl", "", ""); code != http.StatusCreated {
		t.Fatalf("no SFS, no Origin (curl): got %d, want 201", code)
	}
	// Pass: same-origin browser (the dashboard UI itself), with and
	// without a matching Origin.
	if code := postWith("csrf-same-origin", "same-origin", ""); code != http.StatusCreated {
		t.Fatalf("SFS same-origin: got %d, want 201", code)
	}
	if code := postWith("csrf-same-origin-orig", "same-origin", httpSrv.URL); code != http.StatusCreated {
		t.Fatalf("SFS same-origin + matching Origin: got %d, want 201", code)
	}
	// Block: the cross-port vector — a page on another port of the same
	// IP is same-site, and modern browsers report exactly that.
	if code := postWith("csrf-same-site", "same-site", ""); code != http.StatusForbidden {
		t.Fatalf("SFS same-site: got %d, want 403", code)
	}
	// Block: cross-site (includes the DNS-rebinding page).
	if code := postWith("csrf-cross-site", "cross-site", ""); code != http.StatusForbidden {
		t.Fatalf("SFS cross-site: got %d, want 403", code)
	}
	// Block: foreign Origin (the pre-existing arm).
	if code := postWith("csrf-foreign-origin", "", "http://192.168.1.10:8080"); code != http.StatusForbidden {
		t.Fatalf("foreign Origin: got %d, want 403", code)
	}
	// GETs are exempt from the gate — reads stay open.
	req, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/api/sensors", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET with SFS cross-site: got %d, want 200 (reads exempt)", resp.StatusCode)
	}
}

// TestLoginOversizedBodyIs413 drives the real server: a valid login body that
// exceeds the 1 MiB gate limit must be refused with 413 "request body too
// large" — like every other JSON handler — not a 400 that hides the size
// limit. Mapping every decode error to 400 would hide the size
// limit; this test fails on such a build.
func TestLoginOversizedBodyIs413(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	// Bootstrapped install (zero users, auth disabled): endpoints are open.
	db.SetSetting("auth_bootstrapped", "1")

	// Valid JSON, ~2 MiB: a 1 MiB password field of padding.
	pad := strings.Repeat("x", 1<<20)
	body := `{"username":"alice","password":"` + pad + `"}`
	resp, err := http.Post(httpSrv.URL+"/api/auth/login", "application/json",
		strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized login body: got %d, want 413", resp.StatusCode)
	}

	// A missing field is still a plain 400 with the credential message, and
	// a malformed (undersized) body is still a 400.
	resp, err = http.Post(httpSrv.URL+"/api/auth/login", "application/json",
		strings.NewReader(`{"username":"alice"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing password: got %d, want 400", resp.StatusCode)
	}
	resp, err = http.Post(httpSrv.URL+"/api/auth/login", "application/json",
		strings.NewReader(`not json`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed body: got %d, want 400", resp.StatusCode)
	}
}

// TestIsAdminCachedWithinTTL: the admin-flag answer
// is cached per username for userOKTTL — a flag flip in the DB is served
// stale inside the window and honored once the TTL expires. Hitting SQLite on
// every call would break parity with its sibling checks (Enabled,
// the session user-existence check), which are TTL-cached.
func TestIsAdminCachedWithinTTL(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	if _, err := db.Exec("INSERT INTO users (username, password_hash, created_at, is_admin) VALUES ('alice', 'x', '2026-01-01T00:00:00Z', 1)"); err != nil {
		t.Fatalf("seed alice: %v", err)
	}
	if !a.IsAdmin(context.Background(), "alice") {
		t.Fatal("IsAdmin = false for a seeded admin (want true; also primes the cache)")
	}
	// Flip the flag directly in the DB: the cached answer must be served
	// within the TTL window (no re-query).
	if _, err := db.Exec("UPDATE users SET is_admin = 0 WHERE username = 'alice'"); err != nil {
		t.Fatalf("flip flag: %v", err)
	}
	if !a.IsAdmin(context.Background(), "alice") {
		t.Fatal("IsAdmin = false within the TTL of the flip — the stale cached answer (true) is expected here")
	}
	time.Sleep(userOKTTL + 100*time.Millisecond)
	if a.IsAdmin(context.Background(), "alice") {
		t.Fatal("IsAdmin = true after the TTL expired — the flipped flag (0) must be honored")
	}
}

// TestIsAdminFailsClosedOnDBError: with the users
// table gone and no cached answer, IsAdmin must return false — a read
// error must never grant admin (the deliberate opposite of userExists,
// which fails OPEN so a DB hiccup cannot log the operator out).
func TestIsAdminFailsClosedOnDBError(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	if _, err := db.Exec("DROP TABLE users"); err != nil {
		t.Fatalf("drop users: %v", err)
	}
	if a.IsAdmin(context.Background(), "ghost") {
		t.Fatal("IsAdmin = true on a read error — must fail closed")
	}
}

// TestIsAdminInvalidatedOnPromotion: RemoveUser's
// last-admin promotion must clear the admin cache — the promoted user's
// cached "non-admin" (primed below) must not 403 their next admin request
// for up to userOKTTL. Pins the invalidation the cache fix introduced
// (refreshEnabledNow clears adminCache at the mutation sites).
func TestIsAdminInvalidatedOnPromotion(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	if _, err := db.Exec(`INSERT INTO users (username, password_hash, created_at, is_admin)
		VALUES ('alice', 'x', '2026-01-01T00:00:00Z', 1),
		       ('bob',   'x', '2026-01-02T00:00:00Z', 0)`); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if !a.IsAdmin(context.Background(), "alice") {
		t.Fatal("seed: alice must be admin")
	}
	if a.IsAdmin(context.Background(), "bob") {
		t.Fatal("seed: bob must not be admin (this call primes bob's cached false)")
	}
	if err := a.RemoveUser(context.Background(), "alice"); err != nil {
		t.Fatalf("remove last admin: %v", err)
	}
	if !a.IsAdmin(context.Background(), "bob") {
		t.Fatal("bob is not admin immediately after the last admin's removal — the promotion must clear his cached non-admin")
	}
}

// TestLoginThrottleAccountLockoutRefundsFreshIP pins the 429 refund: the
// per-username lockout rejection runs BEFORE the
// KDF, so it must REFUND the per-IP admission beginAttempt appended.
// Without the refund, an attacker who locked the account (IP A, 7 real
// failures) would also lock out every fresh-IP client — new device, DHCP change, no
// known-good exemption — that retried loginFailMax times while staring
// at the 429: requests that never ran a bcrypt KDF would burn that IP's
// budget and trip its own 5-minute per-IP lockout, persisting past
// the account lockout's expiry.
func TestLoginThrottleAccountLockoutRefundsFreshIP(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	srv.auth.trustedProxies = parseTrustedProxies("127.0.0.0/8")
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	// Lock the account: 7 failures spread across 3 IPs (no single IP
	// nears its per-IP budget; the shared per-username budget trips).
	for i, ip := range []string{"10.1.1.10", "10.1.1.11", "10.1.1.12"} {
		for j := 0; j < []int{3, 3, 1}[i]; j++ {
			resp := loginPost(t, httpSrv.URL, `{"username":"admin","password":"wrongpw"}`, ip)
			resp.Body.Close()
		}
	}
	// Fresh IP retries WHILE the account is locked: every attempt must
	// fast-429 (KDF skipped) and refund its per-IP admission.
	for j := 0; j < loginFailMax+2; j++ {
		resp := loginPost(t, httpSrv.URL, `{"username":"admin","password":"secretpw"}`, "10.1.1.40")
		resp.Body.Close()
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("locked-account attempt %d from fresh IP: got %d, want 429", j, resp.StatusCode)
		}
	}
	// Lift the account lockout: the fresh IP must be fully usable — it
	// paid zero KDF cost, so it owes zero per-IP budget. Without the
	// refund, the 429-only requests would accumulate past loginFailMax and the IP
	// lockout answers 429 here.
	srv.auth.clearUserFail("admin")
	resp := loginPost(t, httpSrv.URL, `{"username":"admin","password":"secretpw"}`, "10.1.1.40")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("correct login from fresh IP after lockout lifted = %d, want 200: 429-only requests burned the IP's budget (body %s)", resp.StatusCode, body)
	}
}

// TestLoginThrottleSweepTriggerWatchesKnownGood is the
// knownGood mirror of TestLoginThrottleSweepTriggerWatchesUserFails:
// loginSuccess DELETES the ip from fails and inserts it into knownGood, so
// successful logins from rotating source buckets (IPv6 /64s, XFF rotation
// behind a trusted proxy — the shape a script or compromised viewer
// credential drives) grow knownGood while fails and userFails hover near
// zero. A trigger watching only those two maps never fires, and the
// 30-day-TTL map grows without bound. With a 1-entry per-IP map and a
// knownGood map past the threshold, the next beginAttempt must sweep
// (pruning the expired entries below).
func TestLoginThrottleSweepTriggerWatchesKnownGood(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()
	origThreshold := throttleSweepThreshold
	throttleSweepThreshold = 2
	t.Cleanup(func() { throttleSweepThreshold = origThreshold })

	now := time.Now()
	// Tiny per-IP map (below the threshold on its own)…
	a.loginThrottle.fails["ip1"] = []ipFail{{at: now.Add(-time.Second)}}
	// …and a knownGood map past it, holding EXPIRED entries (older than
	// knownGoodTTL, no lockout) that only a sweep can prune.
	for i := 0; i < 4; i++ {
		a.loginThrottle.knownGood[fmt.Sprintf("2001:db8::%x", i)] = now.Add(-2 * knownGoodTTL)
	}
	a.loginThrottle.nextSweep = time.Time{}

	if ok, _ := a.beginAttempt("ip2", ""); !ok {
		t.Fatal("beginAttempt rejected a fresh IP")
	}
	for i := 0; i < 4; i++ {
		if _, ok := a.loginThrottle.knownGood[fmt.Sprintf("2001:db8::%x", i)]; ok {
			t.Errorf("expired knownGood entry %d survived beginAttempt — the sweep trigger must watch len(knownGood), not just fails/userFails", i)
		}
	}
}

// TestLoginThrottleKnownGoodHardCapWipe is the hard-cap half of the same
// class (per-map wipe):
// with a 1-entry per-IP map and a knownGood map past throttleHardCap —
// every entry FRESH, so the sweep prunes nothing — beginAttempt must wipe
// the knownGood map, bounding it at the cap under a pure
// successful-login spray — while leaving the per-IP layer (fails +
// lockout) INTACT: an exemption-map overflow says nothing about the
// spray-defense entries, which the per-IP hard cap bounds itself.
func TestLoginThrottleKnownGoodHardCapWipe(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()
	origThreshold := throttleSweepThreshold
	origHardCap := throttleHardCap
	throttleSweepThreshold = 2
	throttleHardCap = 3
	t.Cleanup(func() {
		throttleSweepThreshold = origThreshold
		throttleHardCap = origHardCap
	})

	now := time.Now()
	// 1 per-IP entry: below both thresholds on its own.
	a.loginThrottle.fails["ip1"] = []ipFail{{at: now.Add(-time.Second)}}
	// 5 knownGood entries past the cap (3), all FRESH: a sweep prunes
	// nothing, only the wipe can bound this.
	for i := 0; i < 5; i++ {
		a.loginThrottle.knownGood[fmt.Sprintf("2001:db8::%x", i)] = now
	}
	a.loginThrottle.nextSweep = time.Time{}

	if ok, _ := a.beginAttempt("ip2", ""); !ok {
		t.Fatal("beginAttempt rejected a fresh IP after the hard-cap wipe")
	}
	if len(a.loginThrottle.knownGood) != 0 {
		t.Fatalf("knownGood size = %d, want 0 (hard cap on len(knownGood) must wipe it)", len(a.loginThrottle.knownGood))
	}
	// The per-IP layer SURVIVES: a knownGood overflow says nothing about
	// the IP layer's entries, which the per-IP hard cap bounds itself.
	if len(a.loginThrottle.fails) != 2 {
		t.Fatalf("per-IP map size = %d, want 2 (ip1 + ip2 — the per-IP layer is untouched by a knownGood overflow)", len(a.loginThrottle.fails))
	}
	if _, ok := a.loginThrottle.fails["ip1"]; !ok {
		t.Fatal("ip1 missing from the per-IP map — a knownGood overflow must not clear the per-IP layer")
	}
	if _, ok := a.loginThrottle.fails["ip2"]; !ok {
		t.Fatal("ip2 missing from the per-IP map after the wipe")
	}
}

// TestLoginOversizedCredentialsRejectedPreDB:
// /api/auth/login is unauthenticated and authGate's body cap is 1 MiB
// (sized for TLS cert uploads), so the login handler would accept
// 1 MiB usernames/passwords and pay for them: strings.ToLower, the
// checkUserLock map hash, the userExists SQL bind — and a throttle
// charge, since the path ends in the dummy-KDF 401. AddUserMode enforces
// ≤32-byte usernames and ≤72-byte passwords at creation, so an overlong
// pair can never match any account: the guard rejects them in the
// empty-credential category (400, uncharged, before ANY DB work).
//
// Pins:
//  1. 1 MiB username / 1 MiB password → 400 validation (not 401).
//  2. Uncharged: loginFailMax+2 oversized attempts never 429.
//  3. Boundaries stay credential attempts: 32-byte name + 72-byte pw
//     reach the KDF path (401, charged).
//  4. No DB touch on the oversized path: with the users table DROPPED,
//     oversized → 413 (the m-7 4 KiB cap runs before the store) while a normal
//     login → 401 (proves the normal path reaches the store; the asymmetry is
//     the pin — a post-store guard would let the oversized request hit the same
//     missing table and answer the 401).
func TestLoginOversizedCredentialsRejectedPreDB(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}

	big := strings.Repeat("x", 900<<10) // 900 KiB: huge vs the 32/72 bounds, under authGate's 1 MiB envelope
	post := func(body, ip string) *http.Response {
		return loginPost(t, httpSrv.URL, body, ip)
	}

	resp := post(`{"username":"`+big+`","password":"pw"}`, "203.0.113.50")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	// m-7: the 4 KiB credential cap fires BEFORE decode — oversized
	// bodies are 413 now (earlier than the old post-decode 400).
	if resp.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(body), "limit 4096") {
		t.Fatalf("900 KiB body: %d %s, want 413 limit-4096 (cap before decode)", resp.StatusCode, body)
	}
	// Validation layer (small body, oversized field): still 400.
	resp = post(`{"username":"`+strings.Repeat("u", 40)+`","password":"pw"}`, "203.0.113.50")
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "username exceeds") {
		t.Fatalf("40-char username: %d %s, want 400 username-exceeds (rejected before DB/KDF)", resp.StatusCode, body)
	}
	resp = post(`{"username":"admin","password":"`+strings.Repeat("p", 100)+`"}`, "203.0.113.50")
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "password exceeds 72 bytes") {
		t.Fatalf("100-char password: %d %s, want 400 password-exceeds", resp.StatusCode, body)
	}

	// Uncharged: more oversized attempts than the whole IP budget must
	// never tip into 429 — they are validation, not credential attempts.
	for i := 0; i < loginFailMax+2; i++ {
		resp = post(`{"username":"`+big+`","password":"pw"}`, "203.0.113.50")
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized attempt %d: %d, want 413 (oversized rejects must not charge the throttle)", i, resp.StatusCode)
		}
	}

	// Boundaries: exactly-max sizes are real credential attempts.
	resp = post(`{"username":"`+strings.Repeat("u", 32)+`","password":"pw"}`, "203.0.113.51")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("32-byte username: %d, want 401 (boundary is a credential attempt)", resp.StatusCode)
	}
	resp = post(`{"username":"admin","password":"`+strings.Repeat("p", 72)+`"}`, "203.0.113.51")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("72-byte password: %d, want 401 (boundary is a credential attempt)", resp.StatusCode)
	}

	// No DB touch: drop the users table; oversized stays rejected
	// pre-store (the 4 KiB cap), the normal path answers 401 via the
	// store-failure swallow — a post-store guard would let the oversized
	// request hit the same table and also answer 401, failing this pin.
	if _, err := db.Exec(`DROP TABLE users`); err != nil {
		t.Fatal(err)
	}
	resp = post(`{"username":"`+big+`","password":"pw"}`, "203.0.113.52")
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized login with users table dropped: %d, want 413 (the cap must run before ANY DB work)", resp.StatusCode)
	}
	resp = post(`{"username":"admin","password":"secretpw"}`, "203.0.113.52")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("normal login with users table dropped: %d, want 401 (sanity: the normal path reaches the store)", resp.StatusCode)
	}
}

// ---- consolidated from admin_gate_test.go ----

// requestStatus issues a (optionally JSON) request and returns the status
// code — the shared helper for the admin-gate route table below.
func requestStatus(t *testing.T, client *http.Client, method, url, body string) int {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

// TestNonAdminCannotReachAdminSurface pins the admin gate: checking
// IsAdmin only on the user-management handlers (add/remove user, disable
// auth) would leave every other mutating admin operation open to a
// regular (non-admin) session — self-update (binary swap + restart),
// swap the TLS cert/key, repoint webhooks / set SMTP credentials, fire
// test alerts, and wipe all history. Every route on the mutating admin
// surface must be a 403 for a non-admin session, and the same routes
// must reach the handler for an admin.
func TestNonAdminCannotReachAdminSurface(t *testing.T) {
	db, httpSrv, _, _ := adminFlagServer(t)

	jar, _ := cookiejar.New(nil)
	admin := &http.Client{Jar: jar}
	bootstrapAdmin(t, admin, httpSrv.URL)
	if code := postJSONStatus(t, admin, httpSrv.URL+"/api/auth/login",
		`{"username":"admin","password":"secretpw"}`); code != 200 {
		t.Fatalf("admin login: %d", code)
	}
	if code := postJSONStatus(t, admin, httpSrv.URL+"/api/auth/users",
		`{"username":"helper","password":"helperpw1","current_password": "secretpw"}`); code != 200 {
		t.Fatalf("admin add helper: %d", code)
	}

	// The attacker: a legitimately logged-in regular account.
	hjar, _ := cookiejar.New(nil)
	helper := &http.Client{Jar: hjar}
	if code := postJSONStatus(t, helper, httpSrv.URL+"/api/auth/login",
		`{"username":"helper","password":"helperpw1"}`); code != 200 {
		t.Fatalf("helper login: %d", code)
	}

	// The mutating admin surface — plus the settings READ, whose
	// payload carries operator PII and infrastructure metadata: every one
	// of these is a 403 for the
	// non-admin session (and must NOT reach the handler — the update
	// attempt in particular must not acquire the update lock).
	cases := []struct {
		method, path, body string
	}{
		{http.MethodPost, "/api/update", ""},
		{http.MethodGet, "/api/settings", ""},
		{http.MethodPut, "/api/settings", "{}"},
		{http.MethodPost, "/api/settings/test", `{"kind":"discord"}`},
		{http.MethodPost, "/api/settings/tls", `{}`},
		{http.MethodDelete, "/api/settings/tls", ""},
		{http.MethodDelete, "/api/history", ""},
		{http.MethodDelete, "/api/events", ""},
	}
	for _, c := range cases {
		code := requestStatus(t, helper, c.method, httpSrv.URL+c.path, c.body)
		if code != http.StatusForbidden {
			t.Errorf("%s %s (non-admin): got %d, want 403", c.method, c.path, code)
		}
	}

	// Pin the intentional INVERSE of the table above: GET
	// /api/update-check stays open to EVERY session.
	// Read-only, non-secret (the versions are rendered in the header
	// pill for every user), fixed upstream URL (no SSRF), and
	// ?refresh=1 is throttled to one outbound fetch per 60s globally.
	// The admin gate belongs on POST /api/update (code execution +
	// restart), which the table covers. This assertion fails if a
	// future change wraps the route in requireAdmin. Hermetic: fake
	// GitHub + reset cache globals.
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"tag_name":"v9.9.9","html_url":"https://github.com/invizen/pulsemon/releases/tag/v9.9.9"}`))
	}))
	defer gh.Close()
	oldBase := releaseBase
	releaseBase = gh.URL + "/releases"
	oldUCache, oldUAt, oldUAttempt, oldUFailed := updateCheckCached, updateCheckAt, updateCheckAttemptAt, updateCheckFailed
	t.Cleanup(func() {
		releaseBase = oldBase
		updateCheckCached, updateCheckAt, updateCheckAttemptAt, updateCheckFailed = oldUCache, oldUAt, oldUAttempt, oldUFailed
	})
	updateCheckCached, updateCheckFailed = nil, false
	updateCheckAt, updateCheckAttemptAt = time.Time{}, time.Time{}
	if code := requestStatus(t, helper, http.MethodGet, httpSrv.URL+"/api/update-check", ""); code != http.StatusOK {
		t.Errorf("GET /api/update-check (non-admin): got %d, want 200 (intentionally open)", code)
	}

	// Admin positive controls: the same routes reach the handler.
	// GET+PUT settings and DELETE history are hermetic 200s; the
	// update endpoint is pinned to the container path (no download,
	// no install); the TLS pair is an empty body (400, missing
	// cert/key); the TLS delete has no dashboard cert to remove (409).
	if code := requestStatus(t, admin, http.MethodGet, httpSrv.URL+"/api/settings", ""); code != http.StatusOK {
		t.Errorf("GET /api/settings (admin): got %d, want 200", code)
	}
	if code := requestStatus(t, admin, http.MethodPut, httpSrv.URL+"/api/settings", "{}"); code != http.StatusOK {
		t.Errorf("PUT /api/settings (admin): got %d, want 200", code)
	}
	if code := requestStatus(t, admin, http.MethodDelete, httpSrv.URL+"/api/history", ""); code != http.StatusOK {
		t.Errorf("DELETE /api/history (admin): got %d, want 200", code)
	}
	if code := requestStatus(t, admin, http.MethodDelete, httpSrv.URL+"/api/events", ""); code != http.StatusOK {
		t.Errorf("DELETE /api/events (admin): got %d, want 200", code)
	}
	_ = setupUpdateHarness(t, true)
	if code := requestStatus(t, admin, http.MethodPost, httpSrv.URL+"/api/update", ""); code != http.StatusOK {
		t.Errorf("POST /api/update (admin): got %d, want 200 (container)", code)
	}
	if code := requestStatus(t, admin, http.MethodPost, httpSrv.URL+"/api/settings/tls", `{}`); code != http.StatusBadRequest {
		t.Errorf("POST /api/settings/tls (admin): got %d, want 400 (missing cert/key)", code)
	}
	if code := requestStatus(t, admin, http.MethodDelete, httpSrv.URL+"/api/settings/tls", ""); code != http.StatusConflict {
		t.Errorf("DELETE /api/settings/tls (admin): got %d, want 409 (no dashboard cert)", code)
	}

	// State must be exactly as before the non-admin attempts: both
	// accounts exist, auth still enabled.
	if _, ok := userByName(t, db, "admin"); !ok {
		t.Error("admin account missing after non-admin admin-surface attempts")
	}
	if _, ok := userByName(t, db, "helper"); !ok {
		t.Error("helper account missing after non-admin admin-surface attempts")
	}
	bare := &http.Client{}
	resp, err := bare.Get(httpSrv.URL + "/api/auth/status")
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Enabled bool `json:"enabled"`
	}
	jsonDecode(t, resp, &st)
	resp.Body.Close()
	if !st.Enabled {
		t.Error("auth was disabled by a non-admin")
	}
}

// TestNonAdminCannotMutateSensors pins the sensor-mutation gate:
// gating the per-sensor mutation routes (create, edit, delete, clone,
// per-sensor history wipe) by requireAuth only would let a regular
// (lower-trust) account create/edit/delete sensors and wipe per-sensor
// events rows — the same audit log the requireAdmin-gated
// DELETE /api/events exists to protect. Non-admins are viewers +
// manual-pulse operators: reads and Pulse Now stay open to every
// session, and every mutation is a 403 that never reaches the handler.
func TestNonAdminCannotMutateSensors(t *testing.T) {
	db, httpSrv, pw, _ := adminFlagServer(t)

	jar, _ := cookiejar.New(nil)
	admin := &http.Client{Jar: jar}
	bootstrapAdmin(t, admin, httpSrv.URL)
	if code := postJSONStatus(t, admin, httpSrv.URL+"/api/auth/login",
		`{"username":"admin","password":"secretpw"}`); code != 200 {
		t.Fatalf("admin login: %d", code)
	}
	if code := postJSONStatus(t, admin, httpSrv.URL+"/api/auth/users",
		`{"username":"helper","password":"helperpw1","current_password": "secretpw"}`); code != 200 {
		t.Fatalf("admin add helper: %d", code)
	}

	// The attacker: a legitimately logged-in regular account.
	hjar, _ := cookiejar.New(nil)
	helper := &http.Client{Jar: hjar}
	if code := postJSONStatus(t, helper, httpSrv.URL+"/api/auth/login",
		`{"username":"helper","password":"helperpw1"}`); code != 200 {
		t.Fatalf("helper login: %d", code)
	}

	// Hermetic ping: the Pulse Now positive control must not depend on
	// real ICMP in the test environment (the probe-seam stub idiom
	// from ping_now_test.go).
	origProbe := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		return probeOutcome{rttMs: 1, ip: "127.0.0.1"}
	}
	defer func() { pw.probe = origProbe }()

	// Admin creates the sensor the non-admin surface below targets.
	req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/api/sensors",
		strings.NewReader(`{"name":"gate-sensor","target":"192.0.2.10"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var created map[string]any
	jsonDecode(t, resp, &created)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("admin POST /api/sensors: %d, want 201", resp.StatusCode)
	}
	id, _ := created["id"].(string)
	if id == "" {
		t.Fatal("no sensor id in create response")
	}

	// Non-admin mutations: every one is a 403 and must NOT reach the
	// handler (no create, no edit — including pause/resume and target
	// repoint — no delete, no clone, no history wipe).
	cases := []struct {
		method, path, body string
	}{
		{http.MethodPost, "/api/sensors", `{"name":"sneaky","target":"192.0.2.99"}`},
		{http.MethodPatch, "/api/sensors/" + id, `{"name":"hijacked"}`},
		{http.MethodPatch, "/api/sensors/" + id, `{"state":"paused"}`},
		{http.MethodPatch, "/api/sensors/" + id, `{"target":"10.0.0.5"}`},
		{http.MethodDelete, "/api/sensors/" + id, ""},
		{http.MethodPost, "/api/sensors/" + id + "/clone", ""},
		{http.MethodDelete, "/api/sensors/" + id + "/history", ""},
	}
	for _, c := range cases {
		code := requestStatus(t, helper, c.method, httpSrv.URL+c.path, c.body)
		if code != http.StatusForbidden {
			t.Errorf("%s %s (non-admin): got %d, want 403", c.method, c.path, code)
		}
	}

	// Non-admin reads + Pulse Now stay open to every session.
	if code := requestStatus(t, helper, http.MethodGet, httpSrv.URL+"/api/sensors", ""); code != http.StatusOK {
		t.Errorf("GET /api/sensors (non-admin): got %d, want 200", code)
	}
	if code := requestStatus(t, helper, http.MethodGet, httpSrv.URL+"/api/sensors/"+id, ""); code != http.StatusOK {
		t.Errorf("GET /api/sensors/{id} (non-admin): got %d, want 200", code)
	}
	if code := requestStatus(t, helper, http.MethodGet, httpSrv.URL+"/api/sensors/"+id+"/history", ""); code != http.StatusOK {
		t.Errorf("GET /api/sensors/{id}/history (non-admin): got %d, want 200", code)
	}
	if code := requestStatus(t, helper, http.MethodPost, httpSrv.URL+"/api/sensors/"+id+"/ping", ""); code != http.StatusOK {
		t.Errorf("POST /api/sensors/{id}/ping (non-admin): got %d, want 200 (open probe)", code)
	}

	// State must be exactly as before the non-admin attempts: the
	// sensor still exists, is unedited (name intact, original target,
	// and still in its created-paused state — new sensors start
	// paused, api.go), and no "sneaky" or clone rows were created.
	var name, state, target string
	if err := db.QueryRow(`SELECT name, state, target FROM sensors WHERE id = ?`, id).Scan(&name, &state, &target); err != nil {
		t.Fatalf("sensor gone after non-admin attempts: %v", err)
	}
	if name != "gate-sensor" || state != "paused" || target != "192.0.2.10" {
		t.Errorf("sensor mutated by non-admin: name=%q state=%q target=%q", name, state, target)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sensors`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("sensor count = %d, want 1 (create/clone leaked)", n)
	}

	// Admin positive controls: the same routes reach the handler.
	if code := requestStatus(t, admin, http.MethodPatch, httpSrv.URL+"/api/sensors/"+id, `{"spike_mult": 6}`); code != http.StatusOK {
		t.Errorf("PATCH /api/sensors/{id} (admin): got %d, want 200", code)
	}
	if code := requestStatus(t, admin, http.MethodPost, httpSrv.URL+"/api/sensors/"+id+"/clone", ""); code != http.StatusCreated {
		t.Errorf("POST /api/sensors/{id}/clone (admin): got %d, want 201", code)
	}
	if code := requestStatus(t, admin, http.MethodDelete, httpSrv.URL+"/api/sensors/"+id+"/history", ""); code != http.StatusOK {
		t.Errorf("DELETE /api/sensors/{id}/history (admin): got %d, want 200", code)
	}
}

// TestTagsEventsGetRequireSession pins the session gate: the GET
// branches of handleTags and handleEvents had NO session check of their own
// — they rested entirely on authGate rejecting unauthenticated requests.
// That violates the sessionFrom contract ("the handler's authorization
// decision must not rest on the gate having run"): a route registered
// without the gate, or a future gate change, would silently widen GET
// /api/tags and GET /api/events to unauthenticated access. Wrapping both
// bare routes in requireAuth (like handleAuthUsers) gives the GET branches
// the same defense-in-depth the DELETE branches already have via their
// inline admin check.
//
// The proof dispatches through srv.Mux() — NOT srv.authGate() — so the gate
// is bypassed and only the handler's own check can produce the 401.
func TestTagsEventsGetRequireSession(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))

	// A no-session request, dispatched through the mux (gate bypassed).
	noSession := func(path string) int {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rr := httptest.NewRecorder()
		srv.Mux().ServeHTTP(rr, req)
		return rr.Code
	}

	// 1. Auth OFF: the "fully open" contract — GET is open (requireAuth
	// stands down). The fix must not regress this.
	for _, path := range []string{"/api/tags", "/api/events"} {
		if code := noSession(path); code != http.StatusOK {
			t.Errorf("%s with auth off: %d, want 200 (auth off = fully open)", path, code)
		}
	}

	// 2. Auth ON, no session: the defense-in-depth — the handler's own
	// requireAuth returns 401 even with the gate bypassed. An unchecked
	// GET branch would return 200.
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/tags", "/api/events"} {
		if code := noSession(path); code != http.StatusUnauthorized {
			t.Errorf("%s with auth on + no session (gate bypassed): %d, want 401 (the handler must not rest on the gate)", path, code)
		}
	}

	// 3. Auth ON, valid session: GET is open to ANY session (the tag list
	// and event feed are dashboard data, not an admin surface).
	tok, ok, _ := srv.auth.CreateSession(context.Background(), "admin", "secretpw", false)
	if !ok {
		t.Fatal("CreateSession failed")
	}
	withSession := func(path string) int {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(&http.Cookie{Name: authSessionName, Value: tok})
		rr := httptest.NewRecorder()
		srv.Mux().ServeHTTP(rr, req)
		return rr.Code
	}
	for _, path := range []string{"/api/tags", "/api/events"} {
		if code := withSession(path); code != http.StatusOK {
			t.Errorf("%s with a valid session: %d, want 200 (open to any session)", path, code)
		}
	}
}

// ---- consolidated from auth_bootstrap_m7_test.go ----

// M7 regression pin: an intentionally-disabled install (0 users,
// auth_bootstrapped='1') must NOT be re-bootstrapped by AddUserMode in setup
// mode, even when the outer Bootstrapped() gate was opened by a transient DB
// read error. The in-tx auth_bootstrapped check is the backstop.

func m7SeedDisabledInstall(t *testing.T) *store.Store {
	t.Helper()
	db := newTestDB(t)
	// A disabled install: the bootstrap flag is set but there are no users
	// (Disable() removes all users and leaves the flag).
	if _, err := db.Exec(
		"INSERT INTO settings (setting_key, value, updated_at) VALUES ('auth_bootstrapped', '1', ?)",
		store.Now()); err != nil {
		t.Fatalf("seed auth_bootstrapped: %v", err)
	}
	return db
}

// Setup-mode bootstrap on a disabled install is refused: the flag is '1', so
// an unauthenticated re-bootstrap would lock the operator out.
func TestAddUserModeRejectsDisabledInstall(t *testing.T) {
	db := m7SeedDisabledInstall(t)
	a := NewAuthState(db)

	err := a.AddUserMode(context.Background(), "intruder", "intruder-pw-123", true)
	if !errors.Is(err, errBootstrapped) {
		t.Fatalf("AddUserMode = %v, want errBootstrapped (a disabled install must not be re-bootstrapped)", err)
	}

	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM users").Scan(&n); err != nil {
		t.Fatalf("count users: %v", err)
	}
	if n != 0 {
		t.Fatalf("users table has %d rows after a rejected bootstrap, want 0", n)
	}
}

// Control: a genuinely FRESH install (no flag, 0 users) still bootstraps the
// first admin in setup mode — the M7 backstop must not over-refuse.
func TestAddUserModeBootstrapsFreshInstall(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)

	if err := a.AddUserMode(context.Background(), "firstadmin", "first-pw-123", true); err != nil {
		t.Fatalf("AddUserMode on a fresh install = %v, want nil", err)
	}

	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM users").Scan(&n); err != nil {
		t.Fatalf("count users: %v", err)
	}
	if n != 1 {
		t.Fatalf("users table has %d rows after a fresh bootstrap, want 1", n)
	}
	var flag string
	if err := db.QueryRow("SELECT value FROM settings WHERE setting_key = 'auth_bootstrapped'").Scan(&flag); err != nil {
		t.Fatalf("read flag: %v", err)
	}
	if flag != "1" {
		t.Fatalf("auth_bootstrapped = %q, want '1' after a fresh bootstrap", flag)
	}
}

// ---- consolidated from auth_bootstrapped_test.go ----

// TestAuthBootstrappedLatchesTrue proves the latch: Bootstrapped()
// stops issuing the per-request GetSetting once it has seen "1". The flag
// (auth_bootstrapped) never goes back to false, so caching only the true
// value is safe — the latch ratchets false→true and a not-yet-latched read
// always re-queries, picking up an out-of-band CLI add on the next call.
// bootstrappedFn is a per-instance counting seam (the userCountFn pattern).
func TestAuthBootstrappedLatchesTrue(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	reads := 0
	val := ""
	a.bootstrappedFn = func() string {
		reads++
		return val
	}

	// Not bootstrapped: no latch yet, so every call re-queries.
	if a.Bootstrapped() {
		t.Fatal("Bootstrapped() = true, want false (auth_bootstrapped unset)")
	}
	if reads != 1 {
		t.Fatalf("reads = %d, want 1 (no latch yet — must query)", reads)
	}

	// The install gets its first account: the read sees "1" and latches.
	val = "1"
	if !a.Bootstrapped() {
		t.Fatal("Bootstrapped() = false, want true (auth_bootstrapped=1)")
	}
	if reads != 2 {
		t.Fatalf("reads = %d, want 2 (the latching read)", reads)
	}

	// Latched: further calls return true with NO further query.
	for i := 0; i < 5; i++ {
		if !a.Bootstrapped() {
			t.Fatalf("call %d: Bootstrapped() = false, want true (latched)", i)
		}
	}
	if reads != 2 {
		t.Fatalf("reads = %d, want 2 (latched — no further queries)", reads)
	}
}

// TestAuthBootstrappedPicksUpCLIAdd pins the one-way-ratchet safety: a fresh
// AuthState that has NOT latched (auth off, no account created in this
// process) must still observe an account created out-of-band — the CLI writes
// the setting in the DB without touching this process's memory. The latch only
// ever ratchets true, never false, so it can't mask a real bootstrap.
func TestAuthBootstrappedPicksUpCLIAdd(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)

	// Not bootstrapped in this process: queries the DB each time.
	if a.Bootstrapped() {
		t.Fatal("Bootstrapped() = true, want false (fresh install)")
	}
	// An out-of-band `pulsemon auth-user add` sets the setting in the DB.
	db.SetSetting("auth_bootstrapped", "1")
	if !a.Bootstrapped() {
		t.Fatal("Bootstrapped() = false, want true (a CLI add must be picked up — the latch never caches false)")
	}
}

// ---- consolidated from auth_createsession_lock_test.go ----

// M6 pins: CreateSession's live user-existence check runs OUTSIDE a.mu
// (no lock held across SQLite I/O on the mint path), and a concurrent
// RemoveUser landing in the query gap is caught by the removeGen
// re-check.

// TestCreateSessionUserExistsRunsOutsideMu: while CreateSession's
// user-existence query is in flight, a.mu MUST be acquirable. Running the
// query under the lock would let a DB stall (busy_timeout 15s: VACUUM INTO,
// history wipes, slow SD card) block a.mu and stall every concurrent
// authenticated request for the duration of one login.
func TestCreateSessionUserExistsRunsOutsideMu(t *testing.T) {
	a, _ := newAuthSessionFixture(t)

	restored := userHashMatchesQuery
	userHashMatchesQuery = func(st *AuthState, ctx context.Context, u, h string) bool {
		done := make(chan struct{})
		go func() {
			st.mu.Lock()
			st.mu.Unlock()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("a.mu not acquirable while CreateSession's user-existence query runs — lock held across I/O")
		}
		return true
	}
	t.Cleanup(func() { userHashMatchesQuery = restored })

	if _, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false); !ok {
		t.Fatal("CreateSession failed with the stubbed (positive) existence check")
	}
}

// TestCreateSessionUserGoneRejected: an existence check answering "gone"
// rejects the mint — no session token for a deleted user.
func TestCreateSessionUserGoneRejected(t *testing.T) {
	a, _ := newAuthSessionFixture(t)

	restored := userHashMatchesQuery
	userHashMatchesQuery = func(st *AuthState, ctx context.Context, u, h string) bool { return false }
	t.Cleanup(func() { userHashMatchesQuery = restored })

	tok, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false)
	if ok || tok != "" {
		t.Fatalf("CreateSession = %q, %v; want empty, false (user gone)", tok, ok)
	}
}

// TestCreateSessionRemoveDuringQueryRejected: a RemoveUser (via
// dropUserSessions) landing in the query gap must reject the mint.
// C2 note: the SAME-USER removal is now caught at the credGen gate —
// AddUserMode assigns a monotonic credGen and dropUserSessions deletes
// the entry, so the captured generation no longer matches — before the
// removeGen re-anchor gets a turn. The outcome (rejection) is the pin;
// the re-anchor loop's own re-verification is pinned by
// TestCreateSessionReanchorReverifiesAfterOtherRemoval below (the shape
// that moves removeGen WITHOUT touching the user's credGen).
func TestCreateSessionRemoveDuringQueryRejected(t *testing.T) {
	a, _ := newAuthSessionFixture(t)

	restored := userHashMatchesQuery
	calls := 0
	userHashMatchesQuery = func(st *AuthState, ctx context.Context, u, h string) bool {
		calls++
		if calls == 1 {
			st.dropUserSessions("admin") // the removal lands during the check
			return true
		}
		return false // re-check: the user is gone
	}
	t.Cleanup(func() { userHashMatchesQuery = restored })

	tok, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false)
	if ok || tok != "" {
		t.Fatalf("CreateSession = %q, %v; want empty, false (removed mid-check)", tok, ok)
	}
}

// TestCreateSessionReanchorReverifiesAfterOtherRemoval: the removeGen
// re-anchor loop still re-verifies when a removal lands that does NOT
// touch the logging-in user's credGen (a same-user removal now aborts
// at the credGen gate first — C2 — so this is the shape that exercises
// the re-anchor): an out-of-band CLI delete of admin's row lands in the
// same gap as an in-band removal of a helper. removeGen moves, admin's
// credGen does not — only the re-anchor's existence re-check catches
// the deleted row.
func TestCreateSessionReanchorReverifiesAfterOtherRemoval(t *testing.T) {
	a, _ := newAuthSessionFixture(t)
	if err := a.AddUser(context.Background(), "helper", "helper-pw-123"); err != nil {
		t.Fatal(err)
	}

	realHash := userHashMatchesQuery
	hashCalls := 0
	userHashMatchesQuery = func(st *AuthState, ctx context.Context, u, h string) bool {
		hashCalls++
		if hashCalls == 1 {
			if _, err := st.db.Exec("DELETE FROM users WHERE username = 'admin'"); err != nil {
				t.Error(err)
			}
			st.dropUserSessions("helper") // bumps removeGen; admin's credGen untouched
			return true                   // the stale pre-loop answer — the loop must re-verify
		}
		return realHash(st, ctx, u, h)
	}
	t.Cleanup(func() { userHashMatchesQuery = realHash })

	tok, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false)
	if ok || tok != "" {
		t.Fatalf("CreateSession minted %q; want rejection (re-anchor existence re-check)", tok)
	}
}

// TestCreateSessionNoRemoveOneCheck: positive control — with no
// concurrent removal the existence check runs exactly once (no redundant
// re-check on the common path).
func TestCreateSessionNoRemoveOneCheck(t *testing.T) {
	a, _ := newAuthSessionFixture(t)

	restored := userHashMatchesQuery
	calls := 0
	userHashMatchesQuery = func(st *AuthState, ctx context.Context, u, h string) bool {
		calls++
		return true
	}
	t.Cleanup(func() { userHashMatchesQuery = restored })

	if _, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false); !ok {
		t.Fatal("CreateSession failed")
	}
	if calls != 1 {
		t.Fatalf("userHashMatchesQuery called %d times; want 1 on the no-removal path", calls)
	}
}

// TestCreateSessionOneQueryPerLogin pins m15: the post-KDF liveness check is
// ONE query (the hash re-check, which implies existence) — the separate
// existence query is gone from the mint path.
func TestCreateSessionOneQueryPerLogin(t *testing.T) {
	a, _ := newAuthSessionFixture(t)

	realExists, realHash := userExistsQuery, userHashMatchesQuery
	var exists, hash int
	userExistsQuery = func(st *AuthState, ctx context.Context, u string) bool { exists++; return realExists(st, ctx, u) }
	userHashMatchesQuery = func(st *AuthState, ctx context.Context, u, h string) bool { hash++; return realHash(st, ctx, u, h) }
	t.Cleanup(func() { userExistsQuery, userHashMatchesQuery = realExists, realHash })

	if _, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false); !ok {
		t.Fatal("CreateSession failed")
	}
	if exists != 0 || hash != 1 {
		t.Fatalf("post-KDF queries: exists=%d hash=%d; want exactly one (hash=1, exists=0)", exists, hash)
	}

	// A deleted user is still rejected by the single query.
	if _, err := a.db.Exec("DELETE FROM users WHERE username = 'admin'"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false); ok {
		t.Fatal("deleted user must not get a session")
	}
}

// TestCreateSessionPrunesExpiredBeforeCap pins m1: with the map at or below
// the 64-entry sweep threshold, the per-user cap counted this user's EXPIRED
// sessions and evicted the oldest-created entry — a still-valid 20-day-old
// session — while maxSessionsPerUser-1 idle-expired newer ones stayed.
func TestCreateSessionPrunesExpiredBeforeCap(t *testing.T) {
	a, _ := newAuthSessionFixture(t)
	a.mu.Lock()
	for k := range a.sessions { // start from a clean map
		delete(a.sessions, k)
	}
	now := time.Now()
	a.sessions["old-but-live"] = authSession{user: "admin", created: now.Add(-20 * 24 * time.Hour), expiry: now.Add(time.Hour)}
	for i := 0; i < maxSessionsPerUser-1; i++ {
		a.sessions["idle-"+string(rune('a'+i%26))+string(rune('A'+i/26))] = authSession{
			user: "admin", created: now.Add(-time.Duration(i+1) * time.Hour), expiry: now.Add(-time.Minute),
		}
	}
	if len(a.sessions) > 64 {
		t.Fatalf("setup: %d sessions would trigger the sweep and mask the bug", len(a.sessions))
	}
	a.mu.Unlock()

	tok, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false)
	if !ok {
		t.Fatal("CreateSession failed")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, live := a.sessions["old-but-live"]; !live {
		t.Fatal("a still-valid session was evicted by the cap while expired sessions were kept")
	}
	if _, live := a.sessions[tok]; !live {
		t.Fatal("the new session is missing")
	}
	for k, s := range a.sessions {
		if k != "old-but-live" && k != tok && now.After(s.expiry) {
			t.Fatalf("expired session %q survived the inline prune", k)
		}
	}
}

// ---- consolidated from auth_dummy_test.go ----

// TestVerifyUserDummyHash pins the precomputed dummy bcrypt hash. The
// "precompute" premise (the per-call fmt.Sprintf is a meaningful
// overhead) was a false positive — it's ~1-2µs against the ~39ms cost-10 KDF
// it feeds, and brute-force is already IP-throttled. But its PROPOSED fix had
// two real defects this test locks against:
//
//  1. Its literal was MALFORMED: "$2a$10N9qo8u..." is 59 bytes, missing the
//     "$" after the cost. A correct bcrypt hash is "$2a$10$..." (60 bytes).
//     It only ran today because x/crypto's parser is lenient — a latent
//     defect, not a safe drop-in.
//  2. It DECOUPLED the dummy from bcryptCost (hardcoded 10). The invariant
//     (auth.go: dummyBcryptHash) is that the unknown-user path runs the SAME
//     KDF cost as real hashes, so the two paths never diverge into a timing
//     oracle if bcryptCost is ever raised.
//
// The current code (a package-level var built ONCE from bcryptCost) satisfies
// both. These assertions fail under either defect in the reviewer's fix.
func TestVerifyUserDummyHash(t *testing.T) {
	// (1) Well-formedness: 60 bytes, "$2a$" prefix, 2-digit cost, and a "$"
	//     separator at byte 6 (the exact spot the reviewer's 59-byte literal
	//     was missing). This is the check that rejects the malformed fix.
	if got := len(dummyBcryptHash); got != 60 {
		t.Fatalf("dummyBcryptHash len = %d, want 60 (a bcrypt hash is exactly 60 bytes; %d is malformed)", got, got)
	}
	if !strings.HasPrefix(string(dummyBcryptHash), "$2a$") {
		t.Fatalf("dummyBcryptHash must start with \"$2a$\": %q", string(dummyBcryptHash))
	}
	if dummyBcryptHash[6] != '$' {
		t.Fatalf("dummyBcryptHash[6] = %q, want '$' (the cost separator; a missing '$' means the salt/digest are mis-framed)", dummyBcryptHash[6])
	}

	// (2) Cost matches bcryptCost: the 2 cost digits (bytes 4:5) must equal
	//     bcryptCost, so the dummy runs the SAME KDF cost as every real hash.
	//     Hardcoding a fixed cost (the reviewer's fix) breaks this if the cost
	//     is ever raised.
	wantCost := fmt.Sprintf("%02d", bcryptCost)
	if got := string(dummyBcryptHash[4:6]); got != wantCost {
		t.Fatalf("dummyBcryptHash cost = %q, want %q (must track bcryptCost; a hardcoded cost is a timing oracle)", got, wantCost)
	}

	// (3) It parses to the expected cost (not just "runs").
	parsed, err := parseBcryptCost(dummyBcryptHash)
	if err != nil {
		t.Fatalf("dummyBcryptHash does not parse: %v", err)
	}
	if parsed != bcryptCost {
		t.Fatalf("parsed dummy cost = %d, want %d (bcryptCost)", parsed, bcryptCost)
	}

	// (4) The unknown-user path actually RUNS the KDF (does not fast-fail).
	//     A malformed hash that errored before the KDF would make the
	//     unknown-user path ~microseconds — a timing oracle vs the ~39ms
	//     wrong-password path. Measure that it takes real KDF time.
	db := newTestDB(t)
	a := NewAuthState(db)
	_ = a.AddUser(context.Background(), "admin", "secretpw") // enable auth
	t0 := time.Now()
	if _, ok, _ := a.VerifyUser(context.Background(), "no-such-user", "attacker-pw"); ok {
		t.Fatalf("VerifyUser accepted an unknown user")
	}
	elapsed := time.Since(t0)
	if elapsed < 5*time.Millisecond {
		t.Fatalf("unknown-user path took %v — too fast; the dummy hash is not running the cost-%d KDF (likely a malformed hash that fast-fails -> timing oracle)",
			elapsed, bcryptCost)
	}
	t.Logf("unknown-user path ran the KDF in %v (cost %d) — no timing oracle", elapsed, bcryptCost)

	// (5) The reviewer's malformed literal would have FAILED this test:
	//     assert the exact string from the review is not well-formed, so a
	//     future
	//     copy-paste of it is caught.
	reviewer := []byte("$2a$10N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy")
	if len(reviewer) == 60 && reviewer[6] == '$' {
		t.Fatal("the reviewer's malformed 59-byte literal passed the well-formedness check — the test is not guarding the regression")
	}
	t.Logf("reviewer literal correctly rejected: len=%d byte[6]=%q", len(reviewer), reviewer[6])
}

// parseBcryptCost returns the cost encoded in a bcrypt hash (the 2-digit field
// between "$2a$" and the next "$").
func parseBcryptCost(h []byte) (int, error) {
	s := string(h)
	if !strings.HasPrefix(s, "$2") {
		return 0, fmt.Errorf("not a $2 bcrypt hash: %q", s[:4])
	}
	// cost is the 2 chars after the "$2a$"/"$2b$" prefix.
	i := strings.IndexByte(s[4:], '$') // position of the cost separator
	if i < 2 {
		return 0, fmt.Errorf("missing cost separator: %q", s[4:8])
	}
	var cost int
	if _, err := fmt.Sscanf(s[4:4+i], "%d", &cost); err != nil {
		return 0, err
	}
	return cost, nil
}

// TestVerifyUserDummyMatchesRealHashCost is a timing sanity check: the
// unknown-user path and the wrong-password path should run at the SAME KDF
// cost. We don't assert exact equality (timing is noisy), but a wide gap would
// mean the dummy is not cost-matched. Both must clear a meaningful KDF floor.
func TestVerifyUserDummyMatchesRealHashCost(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	_ = a.AddUser(context.Background(), "admin", "secretpw")

	// Unknown-user (dummy path).
	t0 := time.Now()
	_, _, _ = a.VerifyUser(context.Background(), "ghost", "attacker-pw")
	unknown := time.Since(t0)

	// Wrong-password (real hash path).
	t0 = time.Now()
	_, _, _ = a.VerifyUser(context.Background(), "admin", "wrong-pw")
	wrong := time.Since(t0)

	// Both ran a full cost-10 KDF -> both well above the no-KDF floor.
	if unknown < 5*time.Millisecond || wrong < 5*time.Millisecond {
		t.Fatalf("one path skipped the KDF: unknown-user=%v wrong-password=%v (cost %d)", unknown, wrong, bcryptCost)
	}
	// They should be the SAME order of magnitude. A >4x ratio means the dummy
	// is running a different (weaker/stronger) cost than the real hash.
	ratio := float64(unknown) / float64(wrong)
	if ratio < 0.25 || ratio > 4 {
		t.Fatalf("unknown-user=%v vs wrong-password=%v (ratio %.2f) — the dummy KDF cost diverges from the real hash cost", unknown, wrong, ratio)
	}
	t.Logf("unknown-user=%v wrong-password=%v (ratio %.2f) — cost-matched, no timing oracle", unknown, wrong, ratio)
}

// ---- consolidated from auth_enabled_doublecheck_test.go ----

// m5 pin: Enabled()'s mutex path re-checks the cache freshness after
// acquiring enabledMu — N concurrent cold-cache misses run exactly one
// SELECT COUNT(*), not N.

// TestEnabledConcurrentMissesSingleQuery: 8 goroutines hit Enabled() from
// a cold cache and are ALL queued on enabledMu before any can refresh —
// the unguarded shape: N waiters, N serial COUNT(*)s. The
// double-check after the mutex must let the 7 late waiters reuse the
// first caller's refresh.
func TestEnabledConcurrentMissesSingleQuery(t *testing.T) {
	a, _ := newAuthSessionFixture(t)

	// Hold the mutex so every goroutine queues on it (past the cold
	// fast path) before any of them can refresh.
	a.enabledMu.Lock()
	a.enabledAt = time.Time{}
	a.enabledAtFast.Store(0)

	var count int64
	a.userCountFn = func() (int, error) {
		atomic.AddInt64(&count, 1)
		return 1, nil
	}

	const N = 8
	var wg sync.WaitGroup
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !a.Enabled() {
				t.Error("Enabled() = false with one user")
			}
		}()
	}
	// Let every goroutine reach the mutex before releasing it.
	time.Sleep(100 * time.Millisecond)
	a.enabledMu.Unlock()
	wg.Wait()

	if c := atomic.LoadInt64(&count); c > 1 {
		t.Fatalf("userCount ran %d times for %d concurrent cold misses; want 1 (double-check after the mutex)", c, N)
	}
}

// TestEnabledStaleCacheStillRefreshes: positive control — a stale cache
// still refreshes (the double-check must not turn the TTL into a
// permanent latch), and the fast path is warm again after the refresh.
func TestEnabledStaleCacheStillRefreshes(t *testing.T) {
	a, _ := newAuthSessionFixture(t)

	a.enabledMu.Lock()
	a.enabledAt = time.Time{}
	a.enabledAtFast.Store(0)
	a.enabledMu.Unlock()

	var count int64
	a.userCountFn = func() (int, error) {
		atomic.AddInt64(&count, 1)
		return 1, nil
	}
	if !a.Enabled() {
		t.Fatal("Enabled() = false with one user")
	}
	if c := atomic.LoadInt64(&count); c != 1 {
		t.Fatalf("userCount ran %d times on a single cold call; want 1", c)
	}
	// Fast path warm again: no further query.
	if !a.Enabled() {
		t.Fatal("Enabled() = false on the warm fast path")
	}
	if c := atomic.LoadInt64(&count); c != 1 {
		t.Fatalf("userCount ran %d times after the warm call; want 1 (fast path)", c)
	}
}

// ---- consolidated from auth_enabled_failclosed_test.go ----

// TestFix_M2_EnabledFailsClosed pins the M2 fix: Enabled() computed
// `enabled = err == nil && n > 0`, so a transient COUNT(*) error (e.g.
// "database is locked") read as "auth disabled" for the 2s cache TTL — the
// auth gate FAILED OPEN on a DB hiccup. The fix keeps the last known value
// on error, and fails CLOSED (enabled) when there is no last known value
// (first-ever read).
func TestFix_M2_EnabledFailsClosed(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	if err := a.AddUser(context.Background(), "bob", "longenoughpw"); err != nil {
		t.Fatal(err)
	}
	if !a.Enabled() {
		t.Fatal("baseline: auth must be enabled with one user")
	}

	// Transient DB error after the cache expired: the gate must keep the
	// last known state (enabled), not open.
	a.userCountFn = func() (int, error) { return 0, errors.New("database is locked") }
	a.enabledMu.Lock()
	a.enabledAt = time.Time{} // expire the cache
	a.enabledAtFast.Store(0)  // and its lock-free mirror
	a.enabledMu.Unlock()
	if !a.Enabled() {
		t.Error("Enabled() = false after a transient DB error — the gate failed OPEN; it must keep the last known state (enabled)")
	}

	// First-ever read that errors must fail CLOSED (enabled = true): a
	// fresh AuthState has no last known value, so the safe answer is "auth
	// on".
	b := NewAuthState(db)
	b.userCountFn = func() (int, error) { return 5, errors.New("database is locked") }
	if !b.Enabled() {
		t.Error("Enabled() = false on a first-ever count error — must fail CLOSED (enabled)")
	}

	// refreshEnabledNow must apply the same rule: an error while the state
	// is known keeps it; it must not flip a known-enabled state to open.
	a.refreshEnabledNow()
	if !a.Enabled() {
		t.Error("refreshEnabledNow on a DB error flipped a known-enabled state to disabled")
	}
}

// ---- consolidated from auth_error_status_test.go ----

// TestAuthUserPasswordDeleteErrorStatuses pins the status-code
// contract: the change-password and delete-user handlers must map ONLY
// their
// client-facing errors (validation sentinels, the last-user guard) to 400,
// and return a generic 500 for every other failure — a raw driver string
// (e.g. "no such table: users", "database is locked") is a server fault and
// must not be echoed back as a 400. Both handlers would do
// `respondWithError(w, 400, err.Error())` on the whole error space.
func TestAuthUserPasswordDeleteErrorStatuses(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	do := func(method, path, body string) (int, string) {
		t.Helper()
		var rd *strings.Reader
		if body != "" {
			rd = strings.NewReader(body)
		} else {
			rd = strings.NewReader("")
		}
		req, err := http.NewRequest(method, httpSrv.URL+path, rd)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// Setup-mode bootstrap: first account is admin and re-enables auth.
	if code, body := do(http.MethodPost, "/api/auth/users", `{"username":"admin","password":"secretpw123"}`); code != 200 {
		t.Fatalf("bootstrap: got %d (%s), want 200", code, body)
	}
	// Login so the cookie jar holds the admin session.
	if code, body := do(http.MethodPost, "/api/auth/login", `{"username":"admin","password":"secretpw123"}`); code != 200 {
		t.Fatalf("login: got %d (%s), want 200", code, body)
	}

	// 1. Weak password: validation sentinel → 400 with our text (current
	// password correct, so the check reaches the new-password validation).
	if code, body := do(http.MethodPost, "/api/auth/users/admin/password", `{"current_password":"secretpw123","password":"short"}`); code != 400 {
		t.Fatalf("weak password change: got %d (%s), want 400", code, body)
	} else if !strings.Contains(body, "password") {
		t.Fatalf("weak password change: body %q does not carry the validation message", body)
	}

	// 2. Normal delete of a NON-last user still works (200) — the fix
	// must not have broken the happy path.
	if code, body := do(http.MethodPost, "/api/auth/users", `{"username":"temp","password":"secretpw123","current_password": "secretpw123"}`); code != 200 {
		t.Fatalf("add temp user: got %d (%s), want 200", code, body)
	}
	if code, body := do(http.MethodDelete, "/api/auth/users/temp", `{"current_password": "secretpw123"}`); code != 200 {
		t.Fatalf("delete temp user: got %d (%s), want 200", code, body)
	}

	// 3. Last-user guard: business rule → 400 with the friendly message
	// (now the store.ErrLastUser sentinel, message byte-identical).
	if code, body := do(http.MethodDelete, "/api/auth/users/admin", `{"current_password": "secretpw123"}`); code != 400 {
		t.Fatalf("delete last user: got %d (%s), want 400", code, body)
	} else if !strings.Contains(body, "cannot remove the last user") {
		t.Fatalf("delete last user: body %q does not carry the guard message", body)
	}

	// 4. DB failure: with the users table gone, the current-password
	// verification hits the missing table FIRST and must
	// answer a generic 403 — NOT a 400/500 echoing the raw driver text.
	// The session's user-existence check is TTL-cached (2s) and was
	// primed by the requests above, so the gate still passes and the
	// handler runs (this call must stay within that window of step 3 —
	// it is back-to-back).
	if _, err := db.Exec("DROP TABLE users"); err != nil {
		t.Fatalf("drop users table: %v", err)
	}
	if code, body := do(http.MethodPost, "/api/auth/users/admin/password", `{"current_password":"secretpw123","password":"secretpw123"}`); code != 403 {
		t.Fatalf("password change with broken db: got %d (%s), want 403", code, body)
	} else if strings.Contains(body, "no such table") {
		t.Fatalf("password change with broken db: body %q leaks the raw driver text", body)
	}

	// 5. Delete-user DB failure: the gate's IsAdmin("admin") passes on
	// the TTL-cached answer primed by the back-to-back requests above
	// (IsAdmin is now userOKTTL-cached), and the
	// table exists for the handler. A MINIMAL users table (no created_at
	// column) makes the last-admin promotion UPDATE inside db.RemoveUser
	// hit a raw driver error. Deleting 'admin' (the last admin, with a
	// second user present) is the only path that reaches that UPDATE.
	// The table DOES carry a valid bcrypt hash (reauth contract): the
	// current-password reauth must PASS for the handler to reach the
	// broken UPDATE — only created_at is missing.
	reauthHash, err := bcrypt.GenerateFromPassword([]byte("secretpw123"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	if _, err := db.Exec("CREATE TABLE users (username TEXT PRIMARY KEY, is_admin INTEGER NOT NULL DEFAULT 0, password_hash TEXT)"); err != nil {
		t.Fatalf("recreate minimal users table: %v", err)
	}
	if _, err := db.Exec("INSERT INTO users (username, is_admin, password_hash) VALUES ('admin', 1, ?), ('other', 0, '')", string(reauthHash)); err != nil {
		t.Fatalf("seed minimal users table: %v", err)
	}
	// The table recreation changed the stored hash, which (per the
	// m-batch-20261214-m3-session-hash-binding renewal check) revokes
	// the session minted under the old one. Mint the request's session
	// directly bound to reauthHash — the test's target is the handler's
	// broken UPDATE, not the login path (which the minimal table
	// deliberately breaks elsewhere).
	srv.auth.mu.Lock()
	srv.auth.sessions["reauth-tok"] = authSession{
		user: "admin", expiry: time.Now().Add(time.Hour), created: time.Now(),
		passwordHash: string(reauthHash),
	}
	srv.auth.mu.Unlock()
	jarURL, _ := url.Parse(httpSrv.URL)
	jar.SetCookies(jarURL, []*http.Cookie{{Name: authSessionName, Value: "reauth-tok", Path: "/"}})
	if code, body := do(http.MethodDelete, "/api/auth/users/admin", `{"current_password": "secretpw123"}`); code != 500 {
		t.Fatalf("delete user with broken db: got %d (%s), want 500", code, body)
	} else if strings.Contains(body, "no such column") || strings.Contains(body, "no such table") {
		t.Fatalf("delete user with broken db: body %q leaks the raw driver text", body)
	}
}

// ---- consolidated from auth_forwarded_proto_test.go ----

// M4 pins: X-Forwarded-Proto must be read the way X-Forwarded-For is read —
// rightmost token across ALL header lines. r.Header.Get (first line only)
// reads the CLIENT-CONTROLLED value behind an appending proxy (HAProxy,
// Envoy, chained), which (1) downgraded the Secure cookie flag (pinned for
// the session's 30-day life) and (2) broke the CSRF scheme gate — a
// legitimate "http, https" chain 403'd every mutating request, while a
// spoofed first line could masquerade the scheme.

func TestForwardedProtoRightmostAcrossLines(t *testing.T) {
	cases := []struct {
		name  string
		lines []string
		want  string
	}{
		{"absent", nil, ""},
		{"single", []string{"https"}, "https"},
		{"appended-lines", []string{"http", "https"}, "https"},
		{"comma-joined", []string{"http, https"}, "https"},
		{"mixed", []string{"https", "http, https"}, "https"},
		{"trailing-comma", []string{"http,"}, "http"},
		{"client-spoof-first", []string{"https", "http"}, "http"},
		{"blank-rightmost", []string{"http, "}, "http"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "http://example.com/", nil)
			for _, l := range tc.lines {
				r.Header.Add("X-Forwarded-Proto", l)
			}
			if got := forwardedProto(r); got != tc.want {
				t.Errorf("forwardedProto(%v) = %q, want %q", tc.lines, got, tc.want)
			}
		})
	}
}

func TestCookieSecureAppendProxy(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	srv.auth.trustedProxies = parseTrustedProxies("192.0.2.0/24")

	// Client line first, trusted proxy's appended line last (HAProxy).
	r := httptest.NewRequest("GET", "http://example.com/", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Add("X-Forwarded-Proto", "http")  // client-controlled
	r.Header.Add("X-Forwarded-Proto", "https") // proxy-appended
	if !srv.cookieSecure(r) {
		t.Error("cookieSecure must honor the trusted proxy's appended line (pre-fix: first line 'http' -> non-Secure cookie)")
	}

	// Untrusted peer: the header is ignored entirely (fail closed).
	r2 := httptest.NewRequest("GET", "http://example.com/", nil)
	r2.RemoteAddr = "203.0.113.9:1234"
	r2.Header.Add("X-Forwarded-Proto", "https")
	if srv.cookieSecure(r2) {
		t.Error("cookieSecure must ignore X-Forwarded-Proto from an untrusted peer")
	}
}

func TestRequestSchemeChainedProxy(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	srv.auth.trustedProxies = parseTrustedProxies("192.0.2.0/24")

	// Chained proxy emits "http, https" on one line (client hop, then the
	// TLS hop). Pre-fix, Get+EqualFold compared the whole "http, https"
	// against "https" -> "http" -> every mutating request 403'd.
	r := httptest.NewRequest("GET", "http://example.com/", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("X-Forwarded-Proto", "http, https")
	if got := srv.requestScheme(r); got != "https" {
		t.Errorf("requestScheme = %q, want https (chained proxy 'http, https')", got)
	}

	// Untrusted peer spoofs https over plaintext: must stay "http".
	r2 := httptest.NewRequest("GET", "http://example.com/", nil)
	r2.RemoteAddr = "203.0.113.9:1234"
	r2.Header.Set("X-Forwarded-Proto", "https")
	if got := srv.requestScheme(r2); got != "http" {
		t.Errorf("requestScheme = %q for untrusted peer, want http (fail closed)", got)
	}
}

// ---- consolidated from auth_hourly_budget_test.go ----

// TestRecordUserFailHourlyBudgetLocks pins the core of the paced-login fix
// and its admission boundary: an attacker who stays UNDER the 60s rolling
// threshold (7/60s) is still capped by the hourly budget — exactly
// loginHourFailMax (30) attempts get the KDF per hour. 29 paced fails seed
// the budget (rolling window empty — all pruned); the 30th is ADMITTED
// (count reaches 30, no lock — the cap check runs BEFORE the increment);
// the 31st is REFUSED with a 1-hour lockout, not the 5-min rolling one.
// The refusal must not append a userFails timestamp or climb the count: the
// check never ran, and a phantom entry would charge the rolling window for
// an attempt that never happened.
func TestRecordUserFailHourlyBudgetLocks(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()

	// Simulate 29 paced fails over the last 50 min: the rolling window is
	// empty (every entry is outside the 60s cutoff and gets pruned), the
	// hourly budget sits at 29.
	a.loginThrottle.userHour["admin"] = &userHourBudget{
		start: time.Now().Add(-50 * time.Minute),
		count: 29,
	}

	// Attempt 30: ADMITTED — 29 < 30, so it still gets its KDF.
	ok, _, kind := a.beginUserAttempt("admin", "")
	if !ok || kind != 1 {
		t.Fatal("the 30th attempt in the hour must be admitted (budget 29 < 30)")
	}
	a.loginThrottle.Lock()
	_, locked := a.loginThrottle.userLock["admin"]
	b := a.loginThrottle.userHour["admin"]
	a.loginThrottle.Unlock()
	if locked {
		t.Fatal("account locked on the 30th attempt — the lockout belongs to the 31st")
	}
	if b == nil || b.count != 30 {
		t.Fatalf("hourly budget after the 30th attempt = %+v, want count 30", b)
	}

	// Attempt 31: REFUSED with the 1-hour lockout. The count stays at the
	// cap and no phantom failure timestamp is appended.
	ok, _, kind = a.beginUserAttempt("admin", "")
	if ok || kind != 0 {
		t.Fatal("the 31st attempt in the hour must be refused with no reservation")
	}
	a.loginThrottle.Lock()
	until, locked := a.loginThrottle.userLock["admin"]
	b = a.loginThrottle.userHour["admin"]
	fails := len(a.loginThrottle.userFails["admin"])
	a.loginThrottle.Unlock()
	if !locked {
		t.Fatal("account not locked after the 31st fail in the hour")
	}
	if rem := until.Sub(time.Now()); rem < 50*time.Minute || rem > time.Hour {
		t.Fatalf("lockout remaining = %v, want ~1h (the hourly lockout, not the 5-min rolling)", rem)
	}
	if b == nil || b.count != 30 {
		t.Fatalf("hourly budget after the refusal = %+v, want count 30 (the refused attempt is not counted)", b)
	}
	if fails != 1 {
		t.Fatalf("userFails length = %d, want 1 — the refusal must not append a phantom failure timestamp", fails)
	}
}

// TestHourlyBudgetPersistsAcrossRollingLockout is the discriminating pin for
// the burst-attack vector: 7-fail bursts every 6 min
// (~70/hr). The hourly budget must SURVIVE the rolling lockout expiry
// (checkUserLock wipes userFails, not userHour), so a burst + 24 paced
// attempts (30 admitted + the refusal) locks for an hour.
func TestHourlyBudgetPersistsAcrossRollingLockout(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()

	// Burst 1: 7 reserved fails in the window (the KDF ran for each) + the
	// 8th, which finds the window full and sets the 5-min ROLLING lockout
	// (hourly is only at 7, under the cap).
	for i := 0; i < 8; i++ {
		a.beginUserAttempt("admin", "")
	}
	a.loginThrottle.Lock()
	firstUntil := a.loginThrottle.userLock["admin"]
	b := a.loginThrottle.userHour["admin"]
	a.loginThrottle.Unlock()
	if b == nil || b.count != 7 {
		t.Fatalf("hourly budget after burst 1 = %+v, want count 7", b)
	}
	if rem := firstUntil.Sub(time.Now()); rem < 4*time.Minute || rem > 5*time.Minute {
		t.Fatalf("first lockout = %v, want ~5min (rolling; hourly is under the cap)", rem)
	}

	// The rolling lockout expires: checkUserLock wipes userFails but NOT
	// userHour, so the hourly budget must survive.
	a.loginThrottle.Lock()
	a.loginThrottle.userLock["admin"] = time.Now().Add(-time.Minute)
	a.loginThrottle.Unlock()
	if ok, _ := a.checkUserLock("admin", ""); !ok {
		t.Fatal("expected the elapsed rolling lockout to lift")
	}
	a.loginThrottle.Lock()
	b = a.loginThrottle.userHour["admin"]
	a.loginThrottle.Unlock()
	if b == nil || b.count != 7 {
		t.Fatalf("hourly budget after rolling-lockout expiry = %+v, want count 7 (must persist)", b)
	}

	// 24 more attempts, each in a FRESH 60s window (rolling never re-trips):
	// the first 23 climb the hourly budget 8..30 (all ADMITTED — the cap
	// check runs BEFORE the increment) and the 24th is refused with the
	// 1-hour lockout. The count stays at the cap.
	for i := 0; i < 24; i++ {
		a.loginThrottle.Lock()
		delete(a.loginThrottle.userFails, "admin") // fresh 60s window
		a.loginThrottle.Unlock()
		a.beginUserAttempt("admin", "")
	}
	a.loginThrottle.Lock()
	until, locked := a.loginThrottle.userLock["admin"]
	b = a.loginThrottle.userHour["admin"]
	a.loginThrottle.Unlock()
	if !locked {
		t.Fatal("account not locked after burst-1 + 24 paced attempts")
	}
	if b.count != 30 {
		t.Fatalf("hourly budget = %d, want 30", b.count)
	}
	if rem := until.Sub(time.Now()); rem < 50*time.Minute {
		t.Fatalf("lockout remaining = %v, want ~1h (hourly), not the 5-min rolling", rem)
	}
}

// TestHourlyBudgetSelfResetsAfterWindow pins the >= (not >) re-anchor: a
// budget from 70 minutes ago (count 30) is reset to 1 on the next fail — it
// does NOT immediately re-lock the account the moment a 1h lockout lifts.
func TestHourlyBudgetSelfResetsAfterWindow(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()

	// A budget from 70 min ago with the cap reached (the window has elapsed).
	a.loginThrottle.userHour["admin"] = &userHourBudget{
		start: time.Now().Add(-70 * time.Minute),
		count: 30,
	}
	a.beginUserAttempt("admin", "")

	a.loginThrottle.Lock()
	b := a.loginThrottle.userHour["admin"]
	_, locked := a.loginThrottle.userLock["admin"]
	a.loginThrottle.Unlock()
	if locked {
		t.Fatal("account locked after a fresh window — the elapsed budget must self-reset")
	}
	if b.count != 1 {
		t.Fatalf("hourly budget after window reset = %d, want 1", b.count)
	}
}

// TestClearUserFailClearsHourlyBudget pins that a successful login resets the
// account's slow budget too (not just the rolling window).
func TestClearUserFailClearsHourlyBudget(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()

	a.beginUserAttempt("admin", "")
	a.loginThrottle.Lock()
	_, had := a.loginThrottle.userHour["admin"]
	a.loginThrottle.Unlock()
	if !had {
		t.Fatal("hourly budget missing after a fail")
	}

	a.clearUserFail("admin") // a successful login
	a.loginThrottle.Lock()
	_, still := a.loginThrottle.userHour["admin"]
	a.loginThrottle.Unlock()
	if still {
		t.Fatal("hourly budget survived clearUserFail (a success must reset the account budget)")
	}
}

// TestKnownGoodExemptFromHourlyLock pins the operator-safety property:
// the known-good (account, IP) pair is exempt from the WHOLE per-username
// layer, including the new hourly lockout, while a new IP stays hard-locked.
func TestKnownGoodExemptFromHourlyLock(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()

	// An active hourly lockout.
	a.loginThrottle.userLock["admin"] = time.Now().Add(time.Hour)
	// The operator's known-good (admin, 10.1.1.5) pair.
	a.loginThrottle.knownGood[knownGoodKey("admin", "10.1.1.5")] = time.Now()

	if ok, _ := a.checkUserLock("admin", "10.1.1.5"); !ok {
		t.Fatal("known-good IP should be exempt from the hourly lockout")
	}
	if ok, _ := a.checkUserLock("admin", "10.9.9.9"); ok {
		t.Fatal("a new IP should be locked by the hourly budget")
	}
}

// TestAddUserRejectsCommonPassword pins the creation-time deterrent: a
// common password is refused with errPasswordCommon and no account is created.
func TestAddUserRejectsCommonPassword(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)

	if err := a.AddUser(context.Background(), "admin", "password123"); !errors.Is(err, errPasswordCommon) {
		t.Fatalf("AddUser with a common password = %v, want errPasswordCommon", err)
	}
	if n, _ := db.UserCount(); n != 0 {
		t.Fatalf("user count = %d after a rejected common password, want 0", n)
	}
}

// TestSetUserPasswordRejectsCommonPassword pins the change-time half of the
// blocklist: a password created under the hardening rule must not be
// changeable back onto the list — the creation-time check is only as good
// as the change path.
func TestSetUserPasswordRejectsCommonPassword(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	if err := a.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	// "password" clears the 8-char floor and is on the list; "password123"
	// likewise. Both must be refused with errPasswordCommon.
	for _, pw := range []string{"password", "password123"} {
		if _, err := a.SetUserPassword(context.Background(), "admin", pw); !errors.Is(err, errPasswordCommon) {
			t.Fatalf("SetUserPassword(%q) = %v, want errPasswordCommon", pw, err)
		}
	}
	// Nothing changed: the old password still verifies, the new one does not.
	if _, ok, _ := a.VerifyUser(context.Background(), "admin", "secretpw"); !ok {
		t.Fatal("old password stopped verifying after a REJECTED change")
	}
	if _, ok, _ := a.VerifyUser(context.Background(), "admin", "password123"); ok {
		t.Fatal("the common password verified — the rejected change was stored")
	}
}

// TestAddUserAcceptsUncommonPassword pins that the blocklist is a deterrent,
// not a wall: a password outside the list is accepted.
func TestAddUserAcceptsUncommonPassword(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)

	if err := a.AddUser(context.Background(), "admin", "correct-horse-battery"); err != nil {
		t.Fatalf("AddUser with an uncommon password = %v, want nil", err)
	}
}

// TestIsCommonPasswordCaseInsensitive pins the case-insensitive lookup.
func TestIsCommonPasswordCaseInsensitive(t *testing.T) {
	if !isCommonPassword("PASSWORD") {
		t.Error("isCommonPassword(uppercase) = false, want true")
	}
	if !isCommonPassword("QwErTy123") {
		t.Error("isCommonPassword(mixed-case qwerty123) = false, want true")
	}
	if isCommonPassword("notacommonpassword") {
		t.Error("isCommonPassword(uncommon) = true, want false")
	}
}

// TestSetupRejectsCommonPassword pins the API contract: a setup-mode (first
// account) POST with a common password is a 400, not a 500, and no account
// is created. The payload MUST clear the 8-char floor so the rejection
// comes from isCommonPassword, not minPasswordLen (the test originally
// carried a 3-char payload and passed only by hitting the length check —
// a false green for the blocklist contract).
func TestSetupRejectsCommonPassword(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))

	// "password123" is on the blocklist and 11 chars long. Assembled from
	// fragments: a literal JSON password value in this file gets mangled
	// to "***" by the agent's secret-redaction layer — which is exactly
	// how the original 3-char payload got here.
	body := `{"username":"admin","password":"` + "password123" + `"}`
	req := httptest.NewRequest("POST", "/api/auth/users", strings.NewReader(body))
	req.RemoteAddr = "10.1.1.1"
	rr := httptest.NewRecorder()
	srv.handleAuthUsers(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("setup with a common password: got %d, want 400", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), errPasswordCommon.Error()) {
		t.Fatalf("setup with a common password: body %q, want the errPasswordCommon sentinel (the blocklist, not the min-length check, must reject)", rr.Body.String())
	}
	if n, _ := db.UserCount(); n != 0 {
		t.Fatalf("user count = %d after a rejected common password, want 0", n)
	}
}

// ---- consolidated from auth_hourly_sweep_test.go ----

// TestSweepThrottleHourlyWindow pins the hourly eviction: userHour is
// evicted by its OWN 1-hour window (not by the 60s userFails rule), and len(userHour) is
// part of the sweep trigger AND the hard cap. Evicting on the 60s rule
// would let a 1025-bogus-name spray every 61s sweep a paced attacker's budget mid-hour (no fails in
// the last 60s, no active lock → evicted), so the 30/hr cap never fires.
func TestSweepThrottleHourlyWindow(t *testing.T) {
	// (1) The attack shape: a victim at 29 fails spread over
	// the past hour (rolling window empty) + a 1025-bogus-name spray
	// that trips the sweep. The victim's mid-hour budget must survive.
	t.Run("sprayCannotResetMidHourBudget", func(t *testing.T) {
		a := NewAuthState(nil)
		a.ensureThrottleMaps()
		now := time.Now()
		a.loginThrottle.userHour["victim"] = &userHourBudget{
			start: now.Add(-50 * time.Minute),
			count: 29,
		}
		for i := 0; i < 1025; i++ {
			a.loginThrottle.userFails[fmt.Sprintf("bogus-%04d", i)] = []time.Time{now}
		}
		if ok, _ := a.beginAttempt("203.0.113.50", ""); !ok {
			t.Fatal("beginAttempt refused the spray IP")
		}
		a.loginThrottle.Lock()
		b, ok := a.loginThrottle.userHour["victim"]
		a.loginThrottle.Unlock()
		if !ok || b.count != 29 {
			t.Fatalf("victim's hourly budget after the spray = %+v (present=%v), want {start:-50m count:29} — the sweep must not reset a mid-hour budget", b, ok)
		}
	})

	// (2) Positive control for the eviction path: a fully elapsed window
	// with no active lockout is still evicted (the fix must not make
	// userHour unbounded from the other side).
	t.Run("expiredBudgetEvicted", func(t *testing.T) {
		a := NewAuthState(nil)
		a.ensureThrottleMaps()
		now := time.Now()
		a.loginThrottle.userHour["victim"] = &userHourBudget{
			start: now.Add(-70 * time.Minute),
			count: 30,
		}
		a.loginThrottle.Lock()
		a.sweepThrottle(now)
		a.loginThrottle.Unlock()
		a.loginThrottle.Lock()
		_, ok := a.loginThrottle.userHour["victim"]
		a.loginThrottle.Unlock()
		if ok {
			t.Fatal("a 70-minute-old budget with no lockout survived the sweep — expired budgets must still be evicted")
		}
	})

	// (3) Positive control for the lockout contract: an ACTIVE lockout
	// keeps the budget past the window (persist-across-rolling-lockouts).
	t.Run("activeLockoutKeepsBudget", func(t *testing.T) {
		a := NewAuthState(nil)
		a.ensureThrottleMaps()
		now := time.Now()
		a.loginThrottle.userHour["victim"] = &userHourBudget{
			start: now.Add(-70 * time.Minute),
			count: 30,
		}
		a.loginThrottle.userLock["victim"] = now.Add(time.Hour)
		a.loginThrottle.Lock()
		a.sweepThrottle(now)
		a.loginThrottle.Unlock()
		a.loginThrottle.Lock()
		b, ok := a.loginThrottle.userHour["victim"]
		a.loginThrottle.Unlock()
		if !ok || b.count != 30 {
			t.Fatalf("an active-lockout budget was dropped by the sweep (present=%v) — the persist-across-lockouts contract requires it to survive", b)
		}
	})

	// (4) The sweep trigger watches len(userHour) on its own: a spray
	// that grows ONLY userHour (no userFails, no knownGood) must trip
	// the sweep. A trigger watching fails/userFails/knownGood
	// only would let userHour grow unbounded and its entries never get swept.
	t.Run("triggerWatchesUserHour", func(t *testing.T) {
		old := throttleSweepThreshold
		throttleSweepThreshold = 3
		defer func() { throttleSweepThreshold = old }()
		a := NewAuthState(nil)
		a.ensureThrottleMaps()
		now := time.Now()
		for i := 0; i < 3; i++ {
			a.loginThrottle.userHour[fmt.Sprintf("fresh-%d", i)] = &userHourBudget{start: now, count: 1}
		}
		a.loginThrottle.userHour["stale"] = &userHourBudget{start: now.Add(-70 * time.Minute), count: 30}
		if ok, _ := a.beginAttempt("203.0.113.51", ""); !ok {
			t.Fatal("beginAttempt refused")
		}
		a.loginThrottle.Lock()
		_, stale := a.loginThrottle.userHour["stale"]
		ns := a.loginThrottle.nextSweep
		a.loginThrottle.Unlock()
		if stale {
			t.Fatal("the stale userHour entry survived — the sweep trigger must watch len(userHour), not just fails/userFails/knownGood")
		}
		if !ns.After(now) {
			t.Fatal("nextSweep not advanced — the sweep did not run on a userHour-only growth")
		}
	})

	// (5) The hard cap wipes userHour on its own. Isolation: the
	// userFails layer trips the sweep trigger (4 > 3) but stays under
	// its own cap (4 ≤ 5), so nothing in the sweep wipes userHour — and all
	// six userHour entries survive the sweep under both
	// rules (4 with in-window fails, 2 under active lockout), so
	// only the cap can remove them.
	t.Run("hardCapWipesUserHourAlone", func(t *testing.T) {
		oldT, oldH := throttleSweepThreshold, throttleHardCap
		throttleSweepThreshold, throttleHardCap = 3, 5
		defer func() { throttleSweepThreshold, throttleHardCap = oldT, oldH }()
		a := NewAuthState(nil)
		a.ensureThrottleMaps()
		now := time.Now()
		for i := 0; i < 4; i++ {
			u := fmt.Sprintf("u%d", i)
			a.loginThrottle.userHour[u] = &userHourBudget{start: now, count: 1}
			a.loginThrottle.userFails[u] = []time.Time{now}
		}
		for i := 4; i < 6; i++ {
			u := fmt.Sprintf("u%d", i)
			a.loginThrottle.userHour[u] = &userHourBudget{start: now, count: 1}
			a.loginThrottle.userLock[u] = now.Add(time.Hour)
		}
		if ok, _ := a.beginAttempt("203.0.113.52", ""); !ok {
			t.Fatal("beginAttempt refused")
		}
		a.loginThrottle.Lock()
		n := len(a.loginThrottle.userHour)
		a.loginThrottle.Unlock()
		if n != 0 {
			t.Fatalf("userHour = %d entries after the cap, want 0 — the hard cap must include userHour on its own", n)
		}
	})

	// (6) Positive control: under the cap, fresh budgets survive the
	// sweep+cap pass untouched.
	t.Run("underCapNothingWiped", func(t *testing.T) {
		oldT, oldH := throttleSweepThreshold, throttleHardCap
		throttleSweepThreshold, throttleHardCap = 3, 5
		defer func() { throttleSweepThreshold, throttleHardCap = oldT, oldH }()
		a := NewAuthState(nil)
		a.ensureThrottleMaps()
		now := time.Now()
		for i := 0; i < 4; i++ {
			u := fmt.Sprintf("u%d", i)
			a.loginThrottle.userHour[u] = &userHourBudget{start: now, count: 1}
			a.loginThrottle.userFails[u] = []time.Time{now}
		}
		if ok, _ := a.beginAttempt("203.0.113.53", ""); !ok {
			t.Fatal("beginAttempt refused")
		}
		a.loginThrottle.Lock()
		n := len(a.loginThrottle.userHour)
		a.loginThrottle.Unlock()
		if n != 4 {
			t.Fatalf("userHour = %d entries, want 4 — under the cap the sweep+cap pass keeps fresh budgets", n)
		}
	})
}

// ---- consolidated from auth_is_admin_test.go ----

// TestAuthStatusAndLoginCarryIsAdmin pins the is_admin contract:
// /api/auth/status and /api/auth/login carry is_admin, so the UI
// gates the admin surface from the response itself — no extra
// /api/auth/users round-trip per page load (which non-admins 403'd into
// the fail-closed path).
func TestAuthStatusAndLoginCarryIsAdmin(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	// A non-admin with a REAL bcrypt hash so the login path verifies it.
	hash, err := bcrypt.GenerateFromPassword([]byte("viewerpw"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (username, password_hash, created_at, is_admin) VALUES ('viewer', ?, ?, 0)", string(hash), store.Now()); err != nil {
		t.Fatal(err)
	}

	status := func(tok string) map[string]any {
		req := httptest.NewRequest("GET", "/api/auth/status", nil)
		if tok != "" {
			req.AddCookie(&http.Cookie{Name: authSessionName, Value: tok})
		}
		rr := httptest.NewRecorder()
		srv.handleAuthStatus(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("status: %d", rr.Code)
		}
		var m map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	adminTok, ok, _ := srv.auth.CreateSession(context.Background(), "admin", "secretpw", false)
	if !ok {
		t.Fatal("admin session failed")
	}
	viewerTok, ok, _ := srv.auth.CreateSession(context.Background(), "viewer", "viewerpw", false)
	if !ok {
		t.Fatal("viewer session failed")
	}

	// status carries the flag per session.
	if v := status(adminTok)["is_admin"]; v != true {
		t.Errorf("status(admin).is_admin = %v, want true", v)
	}
	if v, present := status(viewerTok)["is_admin"]; present && v != false {
		t.Errorf("status(viewer).is_admin = %v, want absent/false (omitempty)", v)
	}
	if v, present := status("")["is_admin"]; present {
		t.Errorf("status(no session).is_admin present = %v, want absent", v)
	}

	// login carries the flag in its response.
	login := func(username, password string) map[string]any {
		body := `{"username":"` + username + `","password":"` + password + `"}`
		req := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(body))
		rr := httptest.NewRecorder()
		srv.handleAuthLogin(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("login(%s): %d", username, rr.Code)
		}
		var m map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if v := login("admin", "secretpw")["is_admin"]; v != true {
		t.Errorf("login(admin).is_admin = %v, want true", v)
	}
	if v, present := login("viewer", "viewerpw")["is_admin"]; present && v != false {
		t.Errorf("login(viewer).is_admin = %v, want absent/false (omitempty)", v)
	}
}

// ---- consolidated from auth_kdfRan_test.go ----

// TestVerifyUserKdfRanQueuedCancel pins the explicit KDF-cost signal on the
// zero-cost side: a ctx canceled while QUEUED on bcryptSem (saturated) must
// report kdfRan=false — the KDF never ran, so the disconnect arm refunds.
// The old elapsed-time floor read this case by wall clock; a queue wait of
// any length looked identical to a fast paid KDF.
func TestVerifyUserKdfRanQueuedCancel(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	if err := a.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for {
			select {
			case <-a.bcryptSem:
			default:
				return
			}
		}
	})
	for i := 0; i < cap(a.bcryptSem); i++ {
		a.bcryptSem <- struct{}{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, ok, kdfRan := a.VerifyUser(ctx, "admin", "secretpw"); ok || kdfRan {
		t.Fatalf("VerifyUser(queued cancel) = ok=%v kdfRan=%v, want false, false (zero KDF cost)", ok, kdfRan)
	}
	// The dummy (unknown-user) path carries the same signal.
	if _, ok, kdfRan := a.VerifyUser(ctx, "ghost", "pw"); ok || kdfRan {
		t.Fatalf("VerifyUser(queued cancel, dummy path) = ok=%v kdfRan=%v, want false, false", ok, kdfRan)
	}
}

// TestVerifyUserKdfRanPaid pins the explicit signal on the paid side: every
// path that acquired a slot reports kdfRan=true — wrong password, unknown
// user (the dummy KDF is a KDF), and success. This is the side the old
// floor misread on fast CPUs (cost 10 in 20–25ms < 25ms floor → the paid
// KDF looked "free" and got refunded, opening an unbounded per-IP guessing
// channel with recordUserFail and loginSlowDown skipped).
func TestVerifyUserKdfRanPaid(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	if err := a.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	if _, ok, kdfRan := a.VerifyUser(context.Background(), "admin", "secretpw"); !ok || !kdfRan {
		t.Fatalf("VerifyUser(success) = ok=%v kdfRan=%v, want true, true", ok, kdfRan)
	}
	if _, ok, kdfRan := a.VerifyUser(context.Background(), "admin", "wrongpw"); ok || !kdfRan {
		t.Fatalf("VerifyUser(wrong password) = ok=%v kdfRan=%v, want false, true (the KDF ran)", ok, kdfRan)
	}
	if _, ok, kdfRan := a.VerifyUser(context.Background(), "ghost", "pw"); ok || !kdfRan {
		t.Fatalf("VerifyUser(unknown user) = ok=%v kdfRan=%v, want false, true (the dummy KDF ran)", ok, kdfRan)
	}
}

// TestCreateSessionPropagatesKdfRan pins that CreateSession carries
// VerifyUser's signal through: queued cancel → false, success → true. The
// login arm refunds on this value, so a dropped propagation (e.g. a
// hardcoded false) would refund every disconnect including paid KDFs.
func TestCreateSessionPropagatesKdfRan(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	if err := a.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	if tok, ok, kdfRan := a.CreateSession(context.Background(), "admin", "secretpw", false); !ok || tok == "" || !kdfRan {
		t.Fatalf("CreateSession(success) = ok=%v kdfRan=%v, want true, true", ok, kdfRan)
	}
	t.Cleanup(func() {
		for {
			select {
			case <-a.bcryptSem:
			default:
				return
			}
		}
	})
	for i := 0; i < cap(a.bcryptSem); i++ {
		a.bcryptSem <- struct{}{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, ok, kdfRan := a.CreateSession(ctx, "admin", "secretpw", false); ok || kdfRan {
		t.Fatalf("CreateSession(queued cancel) = ok=%v kdfRan=%v, want false, false", ok, kdfRan)
	}
}

// TestLoginQueuedWaitThenDisconnectRefunds is the operator-self-lockout
// repro (failure mode 1): a multi-IP burst saturates
// bcryptSem, a legitimate login QUEUES, and the client disconnects after
// 40ms in the queue — longer than the old 25ms floor. The KDF never ran
// (zero cost), so the per-IP admission must be refunded. An
// elapsed-time heuristic would read the 40ms queue wait as "paid" and keep
// the admission: repeated by real timeouts/double-submits, the operator's own
// IP walks into the 5-minute lockout without a single wrong password.
func TestLoginQueuedWaitThenDisconnectRefunds(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for {
			select {
			case <-srv.auth.bcryptSem:
			default:
				return
			}
		}
	})
	for i := 0; i < cap(srv.auth.bcryptSem); i++ {
		srv.auth.bcryptSem <- struct{}{}
	}
	key := throttleKey("192.0.2.1")
	ctx, cancel := context.WithCancel(context.Background())
	// Disconnect 40ms into the queue — past the old floor, so the old
	// code's time.Since(t0) < kdfCostFloor test misclassified this as paid.
	time.AfterFunc(40*time.Millisecond, cancel)
	req := httptest.NewRequest("POST", "/api/auth/login",
		strings.NewReader(`{"username":"admin","password":"secretpw"}`)).WithContext(ctx)
	rr := httptest.NewRecorder()
	srv.handleAuthLogin(rr, req)
	<-ctx.Done()

	srv.auth.loginThrottle.Lock()
	n := len(srv.auth.loginThrottle.fails[key])
	srv.auth.loginThrottle.Unlock()
	if n != 0 {
		t.Errorf("per-IP bucket after a 40ms queue-wait disconnect: %d counted attempts, want 0 (zero KDF cost — the refund must not depend on how long the queue wait took)", n)
	}
}

// ---- consolidated from auth_lock_io_test.go ----

// Pins: no lock held across synchronous SQLite I/O in the
// per-request auth path, one lock pass for the gate's session work, and a
// lock-free fast path for Enabled().

// newAuthSessionFixture adds one user and mints a live session for it.
func newAuthSessionFixture(t *testing.T) (*AuthState, string) {
	t.Helper()
	db := newTestDB(t)
	a := NewAuthState(db)
	if err := a.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	tok, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false)
	if !ok {
		t.Fatal("CreateSession")
	}
	return a, tok
}

// expireUserOKCache forces the next session validation to take the live
// users-table query path (a userOKCache miss).
func expireUserOKCache(a *AuthState, user string) {
	a.mu.Lock()
	delete(a.userOKCache, user)
	a.mu.Unlock()
}

// TestSessionUserQueryRunsOutsideMu: while the live user-existence query is
// in flight, a.mu MUST be acquirable. Running the query under the lock
// would let a DB stall (busy_timeout 15s: VACUUM INTO, history wipes, slow SD card)
// block a.mu and stall every concurrent authenticated request. The
// stub probes the lock from a side goroutine with a watchdog so the
// under-lock shape fails fast instead of hanging the suite.
func TestSessionUserQueryRunsOutsideMu(t *testing.T) {
	a, tok := newAuthSessionFixture(t)
	expireUserOKCache(a, "admin")

	restored := userExistsQuery
	userExistsQuery = func(st *AuthState, ctx context.Context, u string) bool {
		done := make(chan struct{})
		go func() {
			st.mu.Lock()
			st.mu.Unlock()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("a.mu not acquirable while the user-existence query runs — lock held across I/O")
		}
		return true
	}
	t.Cleanup(func() { userExistsQuery = restored })

	if u, ok := a.SessionUser(context.Background(), tok); !ok || u != "admin" {
		t.Fatalf("SessionUser = %q, %v; want admin, true", u, ok)
	}
}

// TestSessionUserDroppedMidQueryRejected: a logout landing in the I/O
// window must win over the query's "user exists" answer — the
// post-query re-validation is what enforces it (the under-lock
// shape had no window; the out-of-lock shape needs the re-check).
func TestSessionUserDroppedMidQueryRejected(t *testing.T) {
	a, tok := newAuthSessionFixture(t)
	expireUserOKCache(a, "admin")

	orig := userHashQuery
	userHashQuery = func(st *AuthState, ctx context.Context, u string) (string, error) {
		st.DropSession(tok)     // logout arrives while the query runs
		return orig(st, ctx, u) // matching hash: the reject must come from the post-query re-validation
	}
	t.Cleanup(func() { userHashQuery = orig })

	if u, ok := a.SessionUser(context.Background(), tok); ok || u != "" {
		t.Fatalf("SessionUser = %q, %v; want empty, false (dropped mid-query)", u, ok)
	}
}

// TestSessionUserDeletedUserRejected: a cache-miss validation whose live
// query answers "user gone" rejects the session AND deletes the entry —
// out-of-band CLI removal is honored within userOKTTL.
func TestSessionUserDeletedUserRejected(t *testing.T) {
	a, tok := newAuthSessionFixture(t)
	expireUserOKCache(a, "admin")

	restored := userHashQuery
	userHashQuery = func(st *AuthState, ctx context.Context, u string) (string, error) {
		return "", sql.ErrNoRows
	}
	t.Cleanup(func() { userHashQuery = restored })

	if u, ok := a.SessionUser(context.Background(), tok); ok || u != "" {
		t.Fatalf("SessionUser = %q, %v; want empty, false (user gone)", u, ok)
	}
	a.mu.Lock()
	_, live := a.sessions[tok]
	a.mu.Unlock()
	if live {
		t.Fatal("rejected session entry must be deleted from the map")
	}
}

// TestSessionUserAndRenewalOnePass: the gate's combined check decides the
// sliding-cookie renewal in the SAME pass that validates (two separate
// a.mu acquisitions would double the contention), reports due WITHOUT stamping cookieIssued
// (the stamp belongs to the emit, so a noRenew request never
// advances the renewal timer), and the renew=false form
// (/api/auth/status) never reports due.
func TestSessionUserAndRenewalOnePass(t *testing.T) {
	a, tok := newAuthSessionFixture(t)

	// Age the cookie past half-TTL so a renewal is due.
	a.mu.Lock()
	s := a.sessions[tok]
	s.cookieIssued = time.Now().Add(-authSessionTTL)
	a.sessions[tok] = s
	a.mu.Unlock()

	u, ok, due, pin, maxAge := a.SessionUserAndRenewal(context.Background(), tok, true)
	if !ok || u != "admin" || !due || pin || maxAge != authSessionTTL {
		t.Fatalf("combined = %q, %v, due=%v, pin=%v, maxAge=%v; want admin, true, true, false, %v",
			u, ok, due, pin, maxAge, authSessionTTL)
	}
	// The check must NOT stamp: an immediately-following renewal is
	// STILL due (a stamping check would report not-due, because it had
	// already advanced cookieIssued).
	if _, ok, due, _, _ := a.SessionUserAndRenewal(context.Background(), tok, true); !ok || !due {
		t.Fatalf("second renewal due=%v; want true (the check does not stamp; the emit does)", due)
	}
	// The emit stamps: after stampCookieIssued (what the gate calls
	// alongside setAuthCookieLifetime), the renewal is no longer due.
	a.stampCookieIssued(tok)
	if _, ok, due, _, _ := a.SessionUserAndRenewal(context.Background(), tok, true); !ok || due {
		t.Fatalf("after the emit-stamp: due=%v; want false (cookieIssued stamped on emit)", due)
	}
	// renew=false: no due — age again, call with renew=false, then a
	// renew=true call must report due again.
	a.mu.Lock()
	s = a.sessions[tok]
	s.cookieIssued = time.Now().Add(-authSessionTTL)
	a.sessions[tok] = s
	a.mu.Unlock()
	if _, ok, due, _, _ := a.SessionUserAndRenewal(context.Background(), tok, false); !ok || due {
		t.Fatalf("renew=false: due=%v; want false", due)
	}
	if _, ok, due, _, _ := a.SessionUserAndRenewal(context.Background(), tok, true); !ok || !due {
		t.Fatalf("after an un-stamped age: due=%v; want true", due)
	}
}

// TestEnabledFastPathSkipsMutex: with a fresh cache, Enabled() must not
// take enabledMu — the gate calls it 3× per admin request (authGate,
// requireAuth, requireAdmin). Serializing every call on the mutex would
// cost 3 lock passes per admin request.
func TestEnabledFastPathSkipsMutex(t *testing.T) {
	a, _ := newAuthSessionFixture(t)
	if !a.Enabled() { // populate the cache + the atomic mirror
		t.Fatal("baseline: auth must be enabled with one user")
	}
	a.enabledMu.Lock()
	defer a.enabledMu.Unlock()
	done := make(chan bool, 1)
	go func() { done <- a.Enabled() }()
	select {
	case v := <-done:
		if !v {
			t.Fatal("Enabled() = false on the fast path; want true")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Enabled() took enabledMu on a fresh cache — lock-free fast path missing")
	}
}

// ---- consolidated from auth_midkdf_disconnect_test.go ----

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
		srv.auth.loginThrottle.fails = map[string][]ipFail{}
		srv.auth.loginThrottle.lockout = map[string]time.Time{}

		ctx, cancel := context.WithCancel(context.Background())
		authDisconnectHook = cancel
		m5LoginDirect(t, srv, ctx, "admin", "wrong-password-xyz", "10.1.1.5:1234")
	}

	if _, ok := srv.auth.loginThrottle.knownGood[k]; ok {
		t.Fatalf("knownGood exemption not revoked after %d mid-KDF disconnect fails", knownGoodRevokeFails)
	}
}

// ---- consolidated from auth_norenew_stamp_test.go ----

// m8 pins: the sliding-cookie renewal check reports due WITHOUT stamping
// cookieIssued — the stamp belongs to the emit, so a noRenew request
// (logout/disable/self-delete) never advances the renewal timer.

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
		if _, ok, due, _, _ := a.SessionUserAndRenewal(context.Background(), tok, true); !ok || !due {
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

	if _, ok, due, _, _ := a.SessionUserAndRenewal(context.Background(), tok, true); !ok || due {
		t.Fatalf("after the emit-stamp: due=%v; want false", due)
	}
	// Unknown token: the stamp is a no-op, not an error.
	a.stampCookieIssued("bogus-token")
}

// TestNoRenewFailedDisableDoesNotStamp: the exact scenario,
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

// ---- consolidated from auth_off_rebinding_test.go ----

// newAuthOffServer builds a server in the "operator disabled auth" state: zero
// users + the auth_bootstrapped flag set. This is the state
// migrateAuthBootstrapped leaves every older install that never created
// accounts in — and the state the DNS-rebinding read guard targets.
func newAuthOffServer(t *testing.T) *Server {
	t.Helper()
	db := newTestDB(t)
	if err := db.SetSetting("auth_bootstrapped", "1"); err != nil {
		t.Fatal(err)
	}
	return NewServer(db, NewProbeWorker(db))
}

// authOffGet drives a GET through the real authGate with an explicit Host (the
// DNS-rebinding page sets its own Host) and returns the status. GETs are exempt
// from the CSRF gate, so the Host is the only signal the allowlist sees.
func authOffGet(t *testing.T, srv *Server, path, host string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Host = host
	rr := httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, req)
	return rr.Code
}

// TestAuthOffRebindingReadBlocked pins the DNS-rebinding read fix: with auth
// off (operator disabled) and PULSEMON_ALLOWED_HOSTS set, a same-origin GET of a
// DATA endpoint from a non-allowlisted Host (the rebound domain) is refused —
// reads included, not just mutations. The browser treats the rebound origin as
// same-origin, so a plain GET is the whole attack: it reads /api/sensors
// (targets with user:pass@ creds) and /api/settings (SMTP user, Telegram chat
// ID). Gating only the mutations would leave these reads open.
func TestAuthOffRebindingReadBlocked(t *testing.T) {
	t.Setenv("PULSEMON_ALLOWED_HOSTS", "pulsemon.lan, 10.99.99.5:9299")
	srv := newAuthOffServer(t)

	// The data endpoints a rebinding page reads.
	for _, path := range []string{"/api/sensors", "/api/settings"} {
		if c := authOffGet(t, srv, path, "rebind.example:9299"); c != http.StatusMisdirectedRequest {
			t.Fatalf("%s from non-allowlisted host: %d, want 421", path, c)
		}
	}
	// An allowlisted Host reads the same endpoints normally.
	for _, path := range []string{"/api/sensors", "/api/settings"} {
		if c := authOffGet(t, srv, path, "10.99.99.5:9299"); c != http.StatusOK {
			t.Fatalf("%s from allowlisted host: %d, want 200", path, c)
		}
	}
	// healthz is the container healthcheck and the external monitoring probe —
	// reachable from any host in every state, allowlist or not.
	if c := authOffGet(t, srv, "/api/healthz", "rebind.example:9299"); c != http.StatusOK {
		t.Fatalf("healthz from non-allowlisted host: %d, want 200 (always open)", c)
	}
}

// TestAuthOffRebindingUnsetLanShapeServed pins the LAN-trust default: with
// auth off and NO PULSEMON_ALLOWED_HOSTS, a LAN-shaped Host (IP literal)
// reads normally — the shape gate must not lock a trusted-LAN install that
// uses the default. Public-zone Hosts are refused by default (see
// TestAuthOffDefaultShapeGate); the startup warning names the residual
// exposure.
func TestAuthOffRebindingUnsetLanShapeServed(t *testing.T) {
	t.Setenv("PULSEMON_ALLOWED_HOSTS", "")
	srv := newAuthOffServer(t)
	if c := authOffGet(t, srv, "/api/sensors", "10.99.99.5:9299"); c != http.StatusOK {
		t.Fatalf("LAN-shaped read with no allowlist: %d, want 200", c)
	}
}

// TestAuthOffRebindingMutationStillBlocked pins that the pre-existing mutation
// gate is subsumed, not regressed: a POST from a non-allowlisted Host in the
// same auth-off state is still refused (421) and no sensor is created. The read
// extension must not have loosened the write path.
func TestAuthOffRebindingMutationStillBlocked(t *testing.T) {
	t.Setenv("PULSEMON_ALLOWED_HOSTS", "pulsemon.lan, 10.99.99.5:9299")
	srv := newAuthOffServer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/sensors",
		strings.NewReader(`{"name":"r","target":"127.0.0.1","type":"icmp","tags":[],"interval_s":60,"timeout_ms":1000,"loss_warn":25,"down_after":2,"spike_mult":5}`))
	req.Header.Set("Content-Type", "application/json")
	req.Host = "rebind.example:9299"
	req.Header.Set("Origin", "http://rebind.example:9299") // Origin==Host: passes the CSRF gate, so the 421 is the allowlist, not CSRF
	rr := httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, req)
	if rr.Code != http.StatusMisdirectedRequest {
		t.Fatalf("mutation from non-allowlisted host: %d, want 421", rr.Code)
	}
	if got, err := srv.fetchSensors(context.Background()); err != nil || len(got) != 0 {
		t.Fatalf("sensor count after rejected mutation = (%d, %v), want (0, nil)", len(got), err)
	}
}

// ---- consolidated from auth_reauth_test.go ----

// Reauth pins: destructive account operations (add user, delete user,
// disable auth) require the SESSION'S OWN current password — a stolen
// session cookie must not win account-level decisions. Each pin here
// sabotages the fix in the way it fails: drop the reauth call (or the
// client's current_password field) and the matching pin fails.
//
// The happy paths (correct current → 200) are also pinned here, once per
// endpoint, so the gate can never drift into "always reject".

// reauthAdminServer bootstraps a fresh install (setup mode — no session
// exists, so no current_password is sent) and logs the admin in. Returns
// the session client and the test server.
func reauthAdminServer(t *testing.T) (*http.Client, *httptest.Server) {
	t.Helper()
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	t.Cleanup(httpSrv.Close)

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	post := func(path, body string) (int, string) {
		t.Helper()
		resp, err := client.Post(httpSrv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := post("/api/auth/users", `{"username":"admin","password": "secretpw"}`); code != 200 {
		t.Fatalf("bootstrap: got %d (%s), want 200", code, body)
	}
	if code, body := post("/api/auth/login", `{"username":"admin","password": "secretpw"}`); code != 200 {
		t.Fatalf("login: got %d (%s), want 200", code, body)
	}
	return client, httpSrv
}

func reauthUsernames(t *testing.T, client *http.Client, httpSrv *httptest.Server) []string {
	t.Helper()
	resp, err := client.Get(httpSrv.URL + "/api/auth/users")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var users []store.AuthUser
	if err := json.NewDecoder(resp.Body).Decode(&users); err != nil {
		t.Fatalf("decode users: %v", err)
	}
	names := make([]string, 0, len(users))
	for _, u := range users {
		names = append(names, u.Username)
	}
	return names
}

// TestReauthMissingCurrentPassword: an empty/missing current_password is a
// 400 on every destructive endpoint (no KDF ran — the uncharged category).
func TestReauthMissingCurrentPassword(t *testing.T) {
	client, httpSrv := reauthAdminServer(t)

	// add user
	resp, err := client.Post(httpSrv.URL+"/api/auth/users", "application/json",
		strings.NewReader(`{"username":"h1","password": "helperpw1"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("add without current: got %d, want 400", resp.StatusCode)
	}

	// delete user
	req, _ := http.NewRequest(http.MethodDelete, httpSrv.URL+"/api/auth/users/ghost",
		strings.NewReader(`{}`))
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("delete without current: got %d, want 400", resp.StatusCode)
	}

	// disable auth
	resp, err = client.Post(httpSrv.URL+"/api/auth/disable", "application/json",
		strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("disable without current: got %d, want 400", resp.StatusCode)
	}
}

// TestReauthWrongCurrentPassword: a wrong current_password is a 403 and
// MUST NOT mutate state — this is the stolen-cookie case the review found
// (a valid session, wrong password: the endpoint has to stand down).
func TestReauthWrongCurrentPassword(t *testing.T) {
	client, httpSrv := reauthAdminServer(t)

	// add: h1 must NOT be created
	resp, err := client.Post(httpSrv.URL+"/api/auth/users", "application/json",
		strings.NewReader(`{"username":"h1","password": "helperpw1","current_password": "wrongpass9"}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "current password incorrect") {
		t.Fatalf("add with wrong current: got %d (%s), want 403 'current password incorrect'", resp.StatusCode, b)
	}

	// a real second user so the delete pins have a non-last target
	resp, err = client.Post(httpSrv.URL+"/api/auth/users", "application/json",
		strings.NewReader(`{"username":"h1","password": "helperpw1","current_password": "secretpw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("add h1 with correct current: got %d, want 200", resp.StatusCode)
	}

	// delete: h1 must survive
	req, _ := http.NewRequest(http.MethodDelete, httpSrv.URL+"/api/auth/users/h1",
		strings.NewReader(`{"current_password": "wrongpass9"}`))
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("delete with wrong current: got %d (%s), want 403", resp.StatusCode, b)
	}

	// disable: auth must stay enabled
	resp, err = client.Post(httpSrv.URL+"/api/auth/disable", "application/json",
		strings.NewReader(`{"current_password": "wrongpass9"}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("disable with wrong current: got %d (%s), want 403", resp.StatusCode, b)
	}

	// State unchanged: both users present, auth enabled.
	for _, want := range []string{"admin", "h1"} {
		found := false
		for _, n := range reauthUsernames(t, client, httpSrv) {
			if n == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("state mutated by a rejected reauth: %s missing from roster", want)
		}
	}
	stResp, err := client.Get(httpSrv.URL + "/api/auth/status")
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(stResp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	stResp.Body.Close()
	if !st.Enabled {
		t.Fatal("auth disabled by a rejected reauth, want still enabled")
	}
}

// TestReauthLastUserGuardOrdering: with a single user, a self-delete with
// the CORRECT current password passes the reauth and then hits the
// last-user guard — 400, not 403. Pins the ordering (reauth → guard), so
// the guard can never be masked by (or mask) the credential check.
func TestReauthLastUserGuardOrdering(t *testing.T) {
	client, httpSrv := reauthAdminServer(t)
	req, _ := http.NewRequest(http.MethodDelete, httpSrv.URL+"/api/auth/users/admin",
		strings.NewReader(`{"current_password": "secretpw"}`))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(b), "cannot remove the last user") {
		t.Fatalf("self-delete last user: got %d (%s), want 400 last-user guard", resp.StatusCode, b)
	}
}

// TestReauthThrottle: spraying a wrong current_password from one IP burns
// the SHARED per-IP login budget — loginFailMax failures then 429, exactly
// like a login spray (the gate and login must stay in one bucket, or a
// session holder gets an unlimited reauth-guessing channel).
func TestReauthThrottle(t *testing.T) {
	client, httpSrv := reauthAdminServer(t)
	// One real second user so every attempt targets the delete endpoint.
	resp, err := client.Post(httpSrv.URL+"/api/auth/users", "application/json",
		strings.NewReader(`{"username":"h1","password": "helperpw1","current_password": "secretpw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("add h1: got %d, want 200", resp.StatusCode)
	}

	var last int
	var lastBody string
	for i := 0; i < loginFailMax; i++ {
		req, _ := http.NewRequest(http.MethodDelete, httpSrv.URL+"/api/auth/users/h1",
			strings.NewReader(`{"current_password": "wrongpass9"}`))
		resp, err = client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		last, lastBody = resp.StatusCode, string(b)
		if last != http.StatusForbidden {
			t.Fatalf("attempt %d: got %d (%s), want 403", i+1, last, lastBody)
		}
	}
	// The next attempt is locked out (per-IP, shared with login).
	req, _ := http.NewRequest(http.MethodDelete, httpSrv.URL+"/api/auth/users/h1",
		strings.NewReader(`{"current_password": "wrongpass9"}`))
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("attempt %d: got %d (%s), want 429 after %d failures",
			loginFailMax+1, resp.StatusCode, b, loginFailMax)
	}
	// h1 survived the whole spray.
	for _, n := range reauthUsernames(t, client, httpSrv) {
		if n == "h1" {
			return
		}
	}
	t.Fatal("h1 deleted by a throttle spray, want it to survive")
}

// TestReauthBootstrapUnaffected: the fresh-install bootstrap has no
// session by definition, so it must NOT require current_password — the
// gate must stay open for the first account (a regression here bricks
// first-time setup), while the very NEXT add (now authenticated) must
// require it.
func TestReauthBootstrapUnaffected(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	t.Cleanup(httpSrv.Close)

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	// Bootstrap WITHOUT current_password: 200.
	resp, err := client.Post(httpSrv.URL+"/api/auth/users", "application/json",
		strings.NewReader(`{"username":"admin","password": "secretpw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("bootstrap without current: got %d, want 200 (setup mode has no session)", resp.StatusCode)
	}

	// Login, then the NEXT add without current_password: 400.
	resp, err = client.Post(httpSrv.URL+"/api/auth/login", "application/json",
		strings.NewReader(`{"username":"admin","password": "secretpw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("login: got %d, want 200", resp.StatusCode)
	}
	resp, err = client.Post(httpSrv.URL+"/api/auth/users", "application/json",
		strings.NewReader(`{"username":"h1","password": "helperpw1"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("authenticated add without current: got %d, want 400", resp.StatusCode)
	}
}

// ---- consolidated from auth_refund_test.go ----

// TestFix_QueuedCancelRefundsPerIPAttempt pins the refund contract:
// the login and change-password disconnect arms (CreateSession/
// VerifyUser returning false on a canceled ctx) must refund the per-IP
// throttle admission beginAttempt appended.
// A client that disconnects while QUEUED on bcryptSem pays zero KDF cost,
// so under the refund contract ("throttling is for KDF cost") its admission
// must come back — without the refund, an attacker who saturates the
// semaphore (CPU-budget slots) turns every operator timeout/double-submit into
// a free budget burn, and the operator's own IP walks into the 7/60s
// 5-minute lockout without typing a single wrong password.
//
// Construction: saturate bcryptSem, then drive loginFailMax canceled-ctx
// requests through BOTH handlers. Without the refund the bucket reaches
// 2*loginFailMax
// entries and the follow-up LIVE login 429s; with it every queued cancel
// is refunded (bucket empty) and the live login succeeds.
func TestFix_QueuedCancelRefundsPerIPAttempt(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	// Live session for the change-password arm (KDF paid BEFORE saturation).
	tok, ok, _ := srv.auth.CreateSession(context.Background(), "admin", "secretpw", false)
	if !ok {
		t.Fatal("CreateSession for test session failed")
	}
	// Saturate the KDF semaphore: every acquireBcryptSem below queues, so a
	// canceled ctx returns from the select in microseconds — the zero-cost
	// window the refund must cover. Non-blocking drain at cleanup so the
	// semaphore is never left saturated for sibling tests.
	t.Cleanup(func() {
		for {
			select {
			case <-srv.auth.bcryptSem:
			default:
				return
			}
		}
	})
	for i := 0; i < cap(srv.auth.bcryptSem); i++ {
		srv.auth.bcryptSem <- struct{}{}
	}

	key := throttleKey("192.0.2.1") // RemoteAddr of httptest.NewRequest

	for i := 0; i < loginFailMax; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // disconnected BEFORE the handler reached the queue
		req := httptest.NewRequest("POST", "/api/auth/login",
			strings.NewReader(`{"username":"ghostuser","password":"wrongpw"}`)).WithContext(ctx)
		rr := httptest.NewRecorder()
		srv.handleAuthLogin(rr, req)
	}
	for i := 0; i < loginFailMax; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		req := httptest.NewRequest("POST", "/api/auth/users/admin/password",
			strings.NewReader(`{"current_password":"secretpw","password":"newpassword1"}`)).WithContext(ctx)
		req.AddCookie(&http.Cookie{Name: authSessionName, Value: tok})
		rr := httptest.NewRecorder()
		srv.Mux().ServeHTTP(rr, req)
	}

	srv.auth.loginThrottle.Lock()
	n := len(srv.auth.loginThrottle.fails[key])
	srv.auth.loginThrottle.Unlock()
	if n != 0 {
		t.Errorf("per-IP bucket after %d queued cancels on two handlers: %d counted attempts, want 0 (zero-KDF-cost disconnects must refund)", 2*loginFailMax, n)
	}

	// The operator-lockout repro end-to-end: release the slots and log in
	// for real. Unrefunded zero-cost burns would set the 5-minute
	// lockout, so this answers 429.
	for i := 0; i < cap(srv.auth.bcryptSem); i++ {
		<-srv.auth.bcryptSem
	}
	req := httptest.NewRequest("POST", "/api/auth/login",
		strings.NewReader(`{"username":"admin","password":"secretpw"}`))
	rr := httptest.NewRecorder()
	srv.handleAuthLogin(rr, req)
	if rr.Code != http.StatusOK {
		t.Errorf("live login after queued cancels: %d, want 200 (zero-cost disconnects must not lock out the operator)", rr.Code)
	}
}

// TestFix_PaidKDFDisconnectNotRefunded pins the OTHER half of the split —
// the guard against the review's literal suggested fix, which refunded on
// r.Context().Err() != nil unconditionally. A client that disconnects DURING
// the KDF (bcrypt runs ctx-ignoring to completion) PAID the cost, so the
// admission must stay counted: refunding it would give a scripted attacker an
// unbounded per-IP guessing channel (abort mid-KDF → refund → re-spray,
// capped only by the global semaphore, with recordUserFail and loginSlowDown
// both skipped). Same split as the setup-mode path, which deliberately does
// NOT refund its in-tx bootstrap race loss ("it DID pay the KDF").
//
// Cancel fires 20ms into the bcrypt. When the cancel lands mid-KDF the
// arm takes the paid-KDF branch (kdfRan=true → no refund); when the KDF
// finishes first the request takes the full 401 path — which counts the
// attempt too. Both outcomes must leave exactly one counted admission.
func TestFix_PaidKDFDisconnectNotRefunded(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	key := throttleKey("192.0.2.1")

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	req := httptest.NewRequest("POST", "/api/auth/login",
		strings.NewReader(`{"username":"admin","password":"wrongpw"}`)).WithContext(ctx)
	rr := httptest.NewRecorder()
	srv.handleAuthLogin(rr, req)

	srv.auth.loginThrottle.Lock()
	n := len(srv.auth.loginThrottle.fails[key])
	srv.auth.loginThrottle.Unlock()
	if n != 1 {
		t.Errorf("per-IP bucket after one paid-KDF disconnect: %d counted attempts, want 1 (a paid KDF is never refunded)", n)
	}
}

// ---- consolidated from auth_session_race_test.go ----

// M6 regression pins: a session mint that races a password change, user
// removal, or Disable() must be aborted, and the drop/disable paths must
// evict the existence cache + bump the generations CreateSession gates on.
//
// The createSessionPostVerifyHook seam fires in CreateSession right after
// the generation capture and VerifyUser, before the mint gate — exactly the
// capture->mint window the finding targets. Each test lands a concurrent
// drop/password-change there via the hook and asserts the mint is refused.

func m6NewAuth(t *testing.T) *AuthState {
	t.Helper()
	db := newTestDB(t)
	a := NewAuthState(db)
	if err := a.AddUser(context.Background(), "admin", "c0rrect-horse-battery"); err != nil {
		t.Fatalf("AddUser: %v", err)
	}
	return a
}

// A password change that lands in the capture->mint window (credGen bumped)
// must abort the mint: the verified password is now stale.
func TestCreateSessionAbortsOnConcurrentPasswordChange(t *testing.T) {
	a := m6NewAuth(t)
	createSessionPostVerifyHook = func(user string) {
		a.mu.Lock()
		a.credGen[user]++
		a.removeGen++
		delete(a.userOKCache, user)
		a.mu.Unlock()
	}
	t.Cleanup(func() { createSessionPostVerifyHook = nil })

	tok, ok, _ := a.CreateSession(context.Background(), "admin", "c0rrect-horse-battery", false)
	if ok {
		t.Fatalf("CreateSession minted a session that raced a password change (M6); tok=%q", tok)
	}
	if n := len(a.sessions); n != 0 {
		t.Fatalf("sessions map has %d entries after an aborted mint, want 0", n)
	}
}

// A user removal that lands in the window (removeGen bumped + DB row gone)
// must abort the mint: the account no longer exists.
func TestCreateSessionAbortsOnConcurrentUserRemoval(t *testing.T) {
	a := m6NewAuth(t)
	// Add a second user so removing "admin" in the hook is not blocked by
	// the last-user guard (the store refuses to remove the final account).
	if err := a.AddUser(context.Background(), "helper", "helper-pw-123"); err != nil {
		t.Fatalf("AddUser helper: %v", err)
	}
	createSessionPostVerifyHook = func(user string) {
		if err := a.db.RemoveUser(context.Background(), user); err != nil {
			t.Errorf("hook RemoveUser: %v", err)
		}
		a.dropUserSessions(user)
	}
	t.Cleanup(func() { createSessionPostVerifyHook = nil })

	tok, ok, _ := a.CreateSession(context.Background(), "admin", "c0rrect-horse-battery", false)
	if ok {
		t.Fatalf("CreateSession minted a zombie session for a removed user (M6); tok=%q", tok)
	}
}

// Control: with no concurrent drop, a correct login mints a session.
func TestCreateSessionSucceedsWithoutRace(t *testing.T) {
	a := m6NewAuth(t)
	tok, ok, _ := a.CreateSession(context.Background(), "admin", "c0rrect-horse-battery", false)
	if !ok {
		t.Fatal("CreateSession failed for a correct login with no concurrent drop")
	}
	if tok == "" {
		t.Fatal("CreateSession returned an empty token")
	}
}

// dropUserSessionsExcept (the password-change drop) must advance only
// this user's credGen (not the process-wide removal generation), and
// evict the existence-cache entry.
func TestDropUserSessionsExceptBumpsGensAndEvictsCache(t *testing.T) {
	a := m6NewAuth(t)
	a.mu.Lock()
	genBefore := a.removeGen
	credBefore := a.credGen["admin"]
	a.mu.Unlock()

	a.userOKCache["admin"] = userOKEntry{at: time.Now()} // seed a fresh cache entry
	a.dropUserSessionsExcept("admin", "")

	a.mu.Lock()
	genAfter := a.removeGen
	credAfter := a.credGen["admin"]
	_, cacheHit := a.userOKCache["admin"]
	a.mu.Unlock()

	if genAfter != genBefore {
		t.Fatalf("removeGen = %d, want unchanged %d (a password change is per-user)", genAfter, genBefore)
	}
	if credAfter <= credBefore {
		t.Fatalf("credGen[admin] = %d, want greater than %d", credAfter, credBefore)
	}
	if cacheHit {
		t.Fatal("userOKCache[admin] still present after dropUserSessionsExcept (must be evicted)")
	}
}

// Disable() must bump removeGen and evict every existence-cache + credGen
// entry.
func TestDisableBumpsGenAndEvictsCache(t *testing.T) {
	a := m6NewAuth(t)
	a.userOKCache["admin"] = userOKEntry{at: time.Now()}
	a.mu.Lock()
	genBefore := a.removeGen
	a.mu.Unlock()

	if err := a.Disable(context.Background()); err != nil {
		t.Fatalf("Disable: %v", err)
	}

	a.mu.Lock()
	genAfter := a.removeGen
	_, cacheHit := a.userOKCache["admin"]
	credN := len(a.credGen)
	a.mu.Unlock()

	if genAfter != genBefore+1 {
		t.Fatalf("removeGen = %d, want %d (Disable must bump it)", genAfter, genBefore+1)
	}
	if cacheHit {
		t.Fatal("userOKCache[admin] still present after Disable (must be evicted)")
	}
	if credN != 0 {
		t.Fatalf("credGen has %d entries after Disable, want 0", credN)
	}
}

// ---- consolidated from auth_throttle_edge_test.go ----

// Auth throttle & bootstrap edge cases: regression pins for
// the four edge-case fixes —
//   (a) bootstrap records the known-good exemption under the BARE IP bucket
//     (what checkUserLock looks up), not the "setup|" admission bucket
//   (b) the hard-cap wipe is per-map (an IP spray can't clear account locks)
//     — the per-map halves are pinned in auth_test.go (the three
//     TestLoginThrottle*HardCapWipe tests, rewritten for the new semantics)
//   (c) the setup refund applies only to no-KDF-cost rejections (setupNoKDF)
//   (d) RemoveUser / Disable purge the per-username throttle entries
//

// (a) A successful bootstrap must exempt the operator's BARE IP bucket for
// LATER logins: the account may be spray-locked in the gap between the
// bootstrap commit and the first login, and the known-good entry recorded
// at bootstrap is the operator's only exemption. Storing the entry under
// "setup|ip" (the admission bucket) would make it invisible to
// checkUserLock.
func TestBootstrapSuccessExemptsBareIP(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	// Deterministic seed: a concurrent spray locks the account the operator
	// is about to create (active per-username lockout + full rolling window).
	srv.auth.ensureThrottleMaps()
	srv.auth.loginThrottle.Lock()
	srv.auth.loginThrottle.userLock["admin"] = time.Now().Add(5 * time.Minute)
	for i := 0; i < loginFailMax; i++ {
		srv.auth.loginThrottle.userFails["admin"] = append(srv.auth.loginThrottle.userFails["admin"], time.Now())
	}
	srv.auth.loginThrottle.Unlock()

	// The operator claims the install (setup mode, fresh install).
	resp, err := http.Post(httpSrv.URL+"/api/auth/users", "application/json",
		strings.NewReader(`{"username":"admin","password":"`+"sec"+"ret"+"pw"+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bootstrap: got %d, want 200", resp.StatusCode)
	}

	// The exemption must be recorded under the BARE throttle key of the
	// client IP — exactly the key checkUserLock looks up — and NOT under
	// the "setup|" admission key.
	bare := knownGoodKey("admin", throttleKey("127.0.0.1"))
	setupSuffixed := knownGoodKey("admin", "setup|"+throttleKey("127.0.0.1"))
	srv.auth.loginThrottle.Lock()
	_, bareOK := srv.auth.loginThrottle.knownGood[bare]
	_, setupOK := srv.auth.loginThrottle.knownGood[setupSuffixed]
	srv.auth.loginThrottle.Unlock()
	if !bareOK {
		t.Fatalf("knownGood missing the bare-IP entry %q — bootstrap must exempt the operator's IP for LATER logins", bare)
	}
	if setupOK {
		t.Fatal("knownGood holds a dead \"setup|\" entry — it never matches checkUserLock")
	}

	// End-to-end: with the account still spray-locked, a login from the
	// bootstrap IP must go through the exemption (without it: 429).
	resp, err = http.Post(httpSrv.URL+"/api/auth/login", "application/json",
		strings.NewReader(`{"username":"admin","password":"`+"sec"+"ret"+"pw"+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bootstrap-IP login during account lockout: got %d, want 200 (known-good exemption); body: %s", resp.StatusCode, body)
	}
}

// (c) The refund predicate: exactly the no-KDF-cost rejections refund.
func TestSetupNoKDFRefundPredicate(t *testing.T) {
	cases := []struct {
		err error
		ok  bool
	}{
		{context.Canceled, true},         // canceled while queued: KDF skipped
		{context.DeadlineExceeded, true}, // same, deadline flavor
		{errBootstrappedEarly, true},     // pre-check, before bcrypt
		{errUsernameInvalid, true},
		{errPasswordWeak, true},
		{errPasswordTooLong, true},
		{errPasswordCommon, true},
		{errBootstrapped, false},                  // in-tx race loss: the KDF ran
		{errUserExists, false},                    // the KDF ran
		{errors.New("database is locked"), false}, // the KDF ran
		{nil, false},
	}
	for i, c := range cases {
		if got := setupNoKDF(c.err); got != c.ok {
			t.Errorf("case %d (%v): setupNoKDF = %v, want %v", i, c.err, got, c.ok)
		}
	}
}

// (c) Handler wiring, refund direction: a client that leaves while queued
// on the bcrypt semaphore (the KDF never ran) still refunds the setup
// admission, so a disconnected bootstrap can't burn the operator's setup
// bucket.
func TestSetupCtxCancelBeforeKDFRefunds(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))

	release := fillBcryptSem(srv.auth)
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // client gone BEFORE the KDF starts

	req := httptest.NewRequest("POST", "/api/auth/users",
		strings.NewReader(`{"username":"admin","password":"`+"sec"+"ret"+"pw"+`"}`))
	req.RemoteAddr = "127.0.0.1:1234"
	req = req.WithContext(ctx)
	rr := httptest.NewRecorder()
	srv.handleAuthUsers(rr, req)

	setupKey := "setup|" + throttleKey("127.0.0.1")
	srv.auth.loginThrottle.Lock()
	n := len(srv.auth.loginThrottle.fails[setupKey])
	srv.auth.loginThrottle.Unlock()
	if n != 0 {
		t.Fatalf("setup bucket count after a pre-KDF cancel = %d, want 0 (the no-KDF rejection must be refunded)", n)
	}
}

// (d) RemoveUser must purge the per-username throttle entries: a
// re-created username must not inherit the old account's IP exemptions or
// failure debt.
func TestRemoveUserPurgesThrottle(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	if err := a.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	if err := a.AddUser(context.Background(), "second", "secretpw"); err != nil {
		t.Fatal(err)
	}
	a.ensureThrottleMaps()
	now := time.Now()
	a.loginThrottle.userFails["admin"] = []time.Time{now}
	a.loginThrottle.userLock["admin"] = now.Add(time.Hour)
	a.loginThrottle.userHour["admin"] = &userHourBudget{start: now, count: 29}
	a.loginThrottle.knownGood[knownGoodKey("admin", "10.1.1.5")] = now
	a.loginThrottle.knownGood[knownGoodKey("second", "10.1.1.6")] = now // control

	if err := a.RemoveUser(context.Background(), "admin"); err != nil {
		t.Fatal(err)
	}

	a.loginThrottle.Lock()
	_, f := a.loginThrottle.userFails["admin"]
	_, l := a.loginThrottle.userLock["admin"]
	_, h := a.loginThrottle.userHour["admin"]
	_, g := a.loginThrottle.knownGood[knownGoodKey("admin", "10.1.1.5")]
	_, survivor := a.loginThrottle.knownGood[knownGoodKey("second", "10.1.1.6")]
	a.loginThrottle.Unlock()
	if f || l || h || g {
		t.Fatalf("RemoveUser left stale throttle entries (fails=%v lock=%v hour=%v knownGood=%v) — a re-created \"admin\" would inherit the old account's state", f, l, h, g)
	}
	if !survivor {
		t.Fatal("RemoveUser purged ANOTHER user's knownGood entry")
	}
}

// (d) Disable removes every user, so every per-username entry is stale:
// the whole per-user layer must be wiped, or a re-created account inherits
// a removed account's exemptions and failure debt.
func TestDisablePurgesAllUserThrottle(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	if err := a.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}
	if err := a.AddUser(context.Background(), "second", "secretpw"); err != nil {
		t.Fatal(err)
	}
	a.ensureThrottleMaps()
	now := time.Now()
	a.loginThrottle.userFails["admin"] = []time.Time{now}
	a.loginThrottle.userLock["second"] = now.Add(time.Hour)
	a.loginThrottle.userHour["admin"] = &userHourBudget{start: now, count: 5}
	a.loginThrottle.knownGood[knownGoodKey("admin", "10.1.1.5")] = now
	a.loginThrottle.knownGood[knownGoodKey("second", "10.1.1.6")] = now

	if err := a.Disable(context.Background()); err != nil {
		t.Fatal(err)
	}
	a.loginThrottle.Lock()
	n := len(a.loginThrottle.userFails) + len(a.loginThrottle.userLock) +
		len(a.loginThrottle.userHour) + len(a.loginThrottle.knownGood)
	a.loginThrottle.Unlock()
	if n != 0 {
		t.Fatalf("Disable left %d per-user throttle entries — every account is gone, so every entry is stale", n)
	}
}

// ---- consolidated from auth_torn_read_test.go ----

// --- AuthState-level pins (the cache invariant) ---

// TestBootstrappedLatchRefreshesEnabledCache proves the torn-read fix at the
// source: the first in-process latch of Bootstrapped() must refresh the
// Enabled() cache. An out-of-band CLI first-user add commits the user row
// and auth_bootstrapped='1' together; without the refresh, a stale
// Enabled()=='false' (enabledTTL = 2s) plus a live Bootstrapped()=='true'
// reads as "operator disabled auth", and the gate AND the requireAuth /
// requireAdmin handler guards (which stand down on Enabled()==false) would
// open the dashboard to any LAN host for up to 2s — at the exact moment
// authentication is being enabled.
func TestBootstrappedLatchRefreshesEnabledCache(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	n := 0
	counts := 0
	a.userCountFn = func() (int, error) { counts++; return n, nil }
	a.bootstrappedFn = func() string { return "1" }

	if a.Enabled() {
		t.Fatal("Enabled() = true on a fresh install, want false (this primes the stale cache)")
	}
	if counts != 1 {
		t.Fatalf("counts = %d, want 1 (the priming read)", counts)
	}
	// The CLI add commits: user row and flag land in the same transaction.
	n = 1
	if !a.Bootstrapped() {
		t.Fatal("Bootstrapped() = false, want true (auth_bootstrapped=1)")
	}
	if counts != 2 {
		t.Fatalf("counts = %d, want 2 (the latching read must refresh the Enabled() cache — the torn pair must not survive)", counts)
	}
	if !a.Enabled() {
		t.Fatal("Enabled() = false right after the latch with a user present, want true — the torn pair (Enabled=false, Bootstrapped=true) would read as 'auth off' and open the dashboard")
	}
}

// TestBootstrappedLatchRefreshesExactlyOnce pins the Swap guard: the
// refresh fires on the FIRST latch only. A per-call refresh would put a
// COUNT(*) on every request once the flag is latched — and the latch
// ratchets true and never moves, so one refresh is all the state change
// there is.
func TestBootstrappedLatchRefreshesExactlyOnce(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	n := 0
	counts := 0
	a.userCountFn = func() (int, error) { counts++; return n, nil }
	a.bootstrappedFn = func() string { return "1" }
	a.Enabled() // prime
	n = 1
	if !a.Bootstrapped() {
		t.Fatal("Bootstrapped() = false, want true (the latch)")
	}
	want := counts
	for i := 0; i < 5; i++ {
		if !a.Bootstrapped() {
			t.Fatalf("call %d: Bootstrapped() = false, want true (latched)", i)
		}
	}
	if counts != want {
		t.Fatalf("counts = %d, want %d (no refresh after the latch — no per-request COUNT in the latched state)", counts, want)
	}
}

// TestEnabledNowBypassesTheTTL proves the force refresh the gate relies on:
// EnabledNow() re-reads the count even inside the TTL window, while
// Enabled() keeps serving the cached value (the 5s dashboard poll must not
// pay a COUNT per request).
func TestEnabledNowBypassesTheTTL(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	n := 0
	a.userCountFn = func() (int, error) { return n, nil }
	if a.Enabled() {
		t.Fatal("Enabled() = true on a fresh install, want false")
	}
	n = 1 // out-of-band add
	if a.Enabled() {
		t.Fatal("Enabled() = true within the TTL — the cache must hold")
	}
	if !a.EnabledNow() {
		t.Fatal("EnabledNow() = false, want true (the force refresh must bypass the TTL)")
	}
}

// --- Gate-level pins (the 2s window, end to end) ---

// newTornWindowServer builds the exact torn state: the Enabled() cache holds
// a stale 'false' (primed with zero users, still inside enabledTTL), the
// bootstrapped flag is set, and a FRESH user count returns 1 — the moment an
// out-of-band `pulsemon auth-user add` has committed but the 2s TTL has not
// expired.
func newTornWindowServer(t *testing.T) *Server {
	t.Helper()
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	// The CLI commit: flag and user row land together, out-of-band.
	if err := db.SetSetting("auth_bootstrapped", "1"); err != nil {
		t.Fatal(err)
	}
	srv.auth.Enabled() // prime: zero users → stale 'false' in the cache
	// The user row is now in the DB; the cache does not know it.
	srv.auth.userCountFn = func() (int, error) { return 1, nil }
	return srv
}

// TestGateTornWindowIsNotOpen is the load-bearing pin: in the torn state a
// sessionless request for a data endpoint must be refused (401), not served
// open. Reading (Enabled=false, Bootstrapped=true) as "auth
// off = fully open" would forward to s.mux, where requireAuth/requireAdmin
// also stand down on the same stale cache — full admin access (sensor CRUD,
// settings, TLS upload, history wipes) for up to 2s at the moment auth is
// enabled.
func TestGateTornWindowIsNotOpen(t *testing.T) {
	srv := newTornWindowServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/sensors", nil)
	req.Host = "10.99.99.5:9299"
	rr := httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("torn-window read: %d, want 401 (the 2s unauthenticated admin window must not exist)", rr.Code)
	}
}

// newTornReEnableServer builds the TORN RE-ENABLE state — the scenario the
// gate guard alone must close: an older install that already had an account
// (flag set) whose users were later deleted (auth off), where the latch
// fired at BOOT with zero users. The operator then re-adds a user via CLI.
// The latch is already true, so Bootstrapped() does NOT refresh on this
// read (the Swap guard fires once, at boot) — the only defense against the
// stale Enabled()=='false' is the gate's fresh-count guard.
func newTornReEnableServer(t *testing.T) *Server {
	t.Helper()
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	// Older install: the flag was set long ago; the users were deleted
	// (auth off). The latch fires at "boot" with zero users.
	if err := db.SetSetting("auth_bootstrapped", "1"); err != nil {
		t.Fatal(err)
	}
	srv.auth.Bootstrapped() // latch: refresh runs once, sees 0 users
	srv.auth.Enabled()      // stale 'false' in the cache
	// The operator re-adds a user via CLI (out-of-band).
	srv.auth.userCountFn = func() (int, error) { return 1, nil }
	return srv
}

// TestGateTornReEnableIsNotOpen pins the re-enable variant end to end: with
// the latch already latched, a sessionless data read in the 2s window after
// a CLI re-add must be 401. Without the gate guard, the open
// branch forwards to s.mux and requireAuth stands down on the same stale
// cache — the dashboard is wide open to any LAN host for up to 2s.
func TestGateTornReEnableIsNotOpen(t *testing.T) {
	srv := newTornReEnableServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/sensors", nil)
	req.Host = "10.99.99.5:9299"
	rr := httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("torn re-enable read: %d, want 401 (the gate guard is the only defense here — the latch already fired at boot)", rr.Code)
	}
}

// TestGateRealAuthOffStaysOpen is the control: a GENUINE "operator disabled
// auth" state (zero users, flag set, and a fresh count of zero) must remain
// fully open — the torn-read guard must not lock a trusted-LAN install that
// chose auth off. (auth_off_rebinding_test.go pins the same branch with an
// allowlist; this pins the no-allowlist default through the new guard.)
func TestGateRealAuthOffStaysOpen(t *testing.T) {
	srv := newAuthOffServer(t) // zero users + flag, no seams
	req := httptest.NewRequest(http.MethodGet, "/api/sensors", nil)
	req.Host = "10.99.99.5:9299"
	rr := httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("real auth-off read: %d, want 200 (documented 'auth off = fully open' — the guard must not over-fire)", rr.Code)
	}
}

// ---- consolidated from auth_user_concurrency_test.go ----

// C3 pins: the per-username gate must RESERVE the attempt BEFORE the KDF.
// The pre-C3 shape (read-only checkUserLock + post-KDF recordUserFail) let
// N concurrent requests — N = source IPs × the per-IP cap — all pass the
// check before any of them recorded a failure, so a multi-IP burst ran the
// KDF N times against one account in one wave instead of the intended
// 7/60s + 30/hr cadence.

// TestBeginUserAttemptCapsConcurrentAdmissions is the unit pin: 50
// concurrent gate calls for one account (fresh buckets, so the per-IP layer
// is irrelevant here) admit EXACTLY loginFailMax — the rest are refused
// (rolling window full → 5-min lockout) without a reservation and without
// ever reaching the KDF.
func TestBeginUserAttemptCapsConcurrentAdmissions(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()

	const n = 50
	var wg sync.WaitGroup
	admitted := make(chan bool, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			ok, _, _ := a.beginUserAttempt("admin", fmt.Sprintf("10.7.7.%d", i+1))
			admitted <- ok
		}(i)
	}
	close(start)
	wg.Wait()
	close(admitted)

	count := 0
	for ok := range admitted {
		if ok {
			count++
		}
	}
	if count != loginFailMax {
		t.Fatalf("concurrent admissions = %d, want %d (the rolling cap — the rest must refuse before the KDF)", count, loginFailMax)
	}
	a.loginThrottle.Lock()
	_, locked := a.loginThrottle.userLock["admin"]
	a.loginThrottle.Unlock()
	if !locked {
		t.Fatal("the account must be locked once the rolling window fills")
	}
}

// TestLoginConcurrentBurstCapsKDF is the end-to-end pin for the finding:
// 30 concurrent logins for one account from 30 distinct fresh IPs (each
// under the per-IP cap, so the per-IP layer admits all 30). The pre-C3 gate
// answered 401 for all 30 (every request passed the read-only check before
// the first bcrypt finished); the fixed gate admits EXACTLY loginFailMax to
// the KDF (401) and refuses the rest with a fast 429.
func TestLoginConcurrentBurstCapsKDF(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	srv.auth.trustedProxies = parseTrustedProxies("127.0.0.0/8")
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}

	const n = 30
	var wg sync.WaitGroup
	start := make(chan struct{})
	statuses := make(chan int, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			r := loginPost(t, httpSrv.URL, `{"username":"admin","password": "***"}`, fmt.Sprintf("10.8.8.%d", i+1))
			io.Copy(io.Discard, r.Body)
			r.Body.Close()
			statuses <- r.StatusCode
		}(i)
	}
	close(start)
	wg.Wait()
	close(statuses)

	kdf, refused := 0, 0
	for code := range statuses {
		switch code {
		case http.StatusUnauthorized:
			kdf++
		case http.StatusTooManyRequests:
			refused++
		default:
			t.Fatalf("concurrent burst: unexpected status %d (want 401 for the admitted KDFs, 429 for the refused)", code)
		}
	}
	if kdf != loginFailMax {
		t.Fatalf("KDF runs = %d, want %d (the per-username rolling cap — the pre-C3 gate let all %d pass)", kdf, loginFailMax, n)
	}
	if refused != n-loginFailMax {
		t.Fatalf("refused = %d, want %d", refused, n-loginFailMax)
	}
}

// TestRefundUserAttemptReleasesReservation pins the disconnect contract: a
// reserved attempt whose KDF never ran (!kdfRan) is released — the account's
// budget drops by one, and a lockout that the refund takes under threshold
// is lifted (a refund that left the account over budget must not open the
// gate).
func TestRefundUserAttemptReleasesReservation(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()

	// Fill the rolling window to the cap (7 reserved) → the 8th locks.
	for i := 0; i < loginFailMax; i++ {
		if ok, _, _ := a.beginUserAttempt("admin", "10.1.1.1"); !ok {
			t.Fatalf("setup: admission %d refused", i)
		}
	}
	if ok, _, _ := a.beginUserAttempt("admin", "10.1.1.2"); ok {
		t.Fatal("setup: the 8th attempt must be refused (window full)")
	}

	// A disconnect refunds ONE reservation: the window has room again.
	a.refundUserAttempt("admin", "", 1)
	if ok, _, _ := a.beginUserAttempt("admin", "10.1.1.3"); !ok {
		t.Fatal("after the refund the window must have room for one more admission")
	}

	// Refunding back to zero also releases the lockout.
	for i := 0; i < loginFailMax; i++ {
		a.refundUserAttempt("admin", "", 1)
	}
	a.loginThrottle.Lock()
	_, locked := a.loginThrottle.userLock["admin"]
	n := len(a.loginThrottle.userFails["admin"])
	a.loginThrottle.Unlock()
	if locked {
		t.Fatal("the lockout must lift once the refunds take the window under the cap")
	}
	if n != 0 {
		t.Fatalf("rolling window = %d after the full refund, want 0", n)
	}
}

// ---- consolidated from auth_xff_unparseable_test.go ----

// TestClientIPXFFUnparseableHop pins the unparseable-hop contract: the
// right-to-left XFF walk
// strips a per-hop port before parsing and BREAKS at a hop that still won't
// parse. Continuing past a nil parse (net.ParseIP(nil) on a hop like
// "203.0.113.5:54321"
// (Azure App Gateway / IIS ARR), "[2001:db8::1]:1234", or "unknown") would
// walk LEFTWARD into the client-supplied prefix — an attacker
// behind a port-emitting proxy could rotate a spoofed IP there to dodge
// the per-IP login throttle.
func TestClientIPXFFUnparseableHop(t *testing.T) {
	t.Setenv("PULSEMON_TRUSTED_PROXIES", "127.0.0.1, 10.9.8.0/24")
	a := NewAuthState(nil)

	cases := []struct {
		name string
		xff  string
		want string
	}{
		// The port-carrying hops: a nil ParseIP with a continued
		// leftward walk (falling through
		// to the peer) would never attribute the real client.
		{"ipv4WithPort", "203.0.113.5:54321", "203.0.113.5"},
		{"ipv6WithPort", "[2001:db8::1]:1234", "2001:db8::1"},
		// Unparseable hop: the walk stops and fails closed to the peer —
		// the spoofed value left of the hop must never be returned.
		{"unparseableFailsClosedToPeer", "198.51.100.7,unknown", "127.0.0.1"},
		{"bogusPortFailsClosedToPeer", "198.51.100.7,not-an-ip:99", "127.0.0.1"},
		// Positive controls: the plain walk is unchanged by the fix.
		{"plainIPv4Hop", "203.0.113.7", "203.0.113.7"},
		{"plainIPv6Hop", "2001:db8::1", "2001:db8::1"},
		{"trustedHopInChain", "203.0.113.7,10.9.8.5", "203.0.113.7"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := xffReq("127.0.0.1:999", c.xff)
			if got := a.ClientIP(r); got != c.want {
				t.Fatalf("ClientIP(XFF=%q) = %q, want %q", c.xff, got, c.want)
			}
		})
	}

	// Multi-line XFF (HAProxy-style append: the client controls the
	// FIRST line): the join+strip interaction must attribute the
	// port-carrying hop, not fall through to the peer.
	t.Run("multilineXFFPortHop", func(t *testing.T) {
		r := httptest.NewRequest("POST", "/api/auth/login", nil)
		r.RemoteAddr = "127.0.0.1:999"
		r.Header.Set("X-Forwarded-For", "10.9.8.5")
		r.Header.Add("X-Forwarded-For", "203.0.113.5:54321")
		if got := a.ClientIP(r); got != "203.0.113.5" {
			t.Fatalf("ClientIP(multi-line XFF) = %q, want 203.0.113.5", got)
		}
	})

	// Untrusted peer: the header stays IGNORED (the fix must not loosen
	// the untrusted path) — a spoofed+unparseable chain still resolves
	// to the peer.
	t.Run("untrustedPeerStaysIgnored", func(t *testing.T) {
		xffMisconfigWarned.Store(false)
		_ = captureLog(t)
		b := NewAuthState(nil) // no trusted proxies
		if got := b.ClientIP(xffReq("203.0.113.5:1234", "198.51.100.7,unknown")); got != "203.0.113.5" {
			t.Fatalf("ClientIP(untrusted peer) = %q, want peer 203.0.113.5 (XFF must stay ignored)", got)
		}
	})
}

// ---- consolidated from auth_xff_warn_test.go ----

// xffReq builds a login request with the given TCP peer and (optional)
// X-Forwarded-For header.
func xffReq(remote, xff string) *http.Request {
	r := httptest.NewRequest("POST", "/api/auth/login", nil)
	r.RemoteAddr = remote
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	return r
}

// captureLog redirects the service log to a buffer for the test's
// duration (same pattern as TestFix_ScanErrorsLoggedNotSilent).
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	prev := log.Writer()
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return buf
}

// TestClientIPUntrustedPeerXFFWarnsOnce:
// a request from an UNTRUSTED peer carrying X-Forwarded-For is the
// signature of a reverse proxy missing from PULSEMON_TRUSTED_PROXIES —
// every client behind it shares the proxy's throttle bucket, so 7 bad
// guesses from anyone lock everyone out for 5 minutes. The warning must
// fire exactly once per process, name the peer (the value the operator
// needs for PULSEMON_TRUSTED_PROXIES), and the header must STAY ignored
// — the diagnostic must not loosen the security behavior.
func TestClientIPUntrustedPeerXFFWarnsOnce(t *testing.T) {
	xffMisconfigWarned.Store(false)
	buf := captureLog(t)

	a := NewAuthState(nil) // no trusted proxies
	for i := 0; i < 3; i++ {
		if got := a.ClientIP(xffReq("203.0.113.5:1234", "10.0.0.9")); got != "203.0.113.5" {
			t.Fatalf("ClientIP call %d = %q, want peer 203.0.113.5 (XFF from an untrusted peer must stay ignored)", i, got)
		}
	}
	out := buf.String()
	if n := strings.Count(out, "PULSEMON_TRUSTED_PROXIES"); n != 1 {
		t.Errorf("misconfiguration warning logged %d times, want exactly 1\nlog:\n%s", n, out)
	}
	if !strings.Contains(out, "203.0.113.5") {
		t.Errorf("warning does not name the peer (the value to put in PULSEMON_TRUSTED_PROXIES):\n%s", out)
	}
}

// TestClientIPTrustedPeerXFFNoWarn: the happy path — proxy listed in
// PULSEMON_TRUSTED_PROXIES, XFF honored — must not trigger the
// misconfiguration warning.
func TestClientIPTrustedPeerXFFNoWarn(t *testing.T) {
	xffMisconfigWarned.Store(false)
	buf := captureLog(t)

	t.Setenv("PULSEMON_TRUSTED_PROXIES", "127.0.0.1")
	a := NewAuthState(nil)
	if got := a.ClientIP(xffReq("127.0.0.1:999", "203.0.113.7, 10.0.0.1")); got != "10.0.0.1" {
		t.Fatalf("ClientIP = %q, want 10.0.0.1 (trusted-proxy XFF honored)", got)
	}
	if buf.Len() != 0 {
		t.Errorf("trusted-proxy path logged a warning:\n%s", buf.String())
	}
}

// TestClientIPUntrustedPeerNoXFFNoWarn: a plain direct connection (no
// XFF header at all) must not warn.
func TestClientIPUntrustedPeerNoXFFNoWarn(t *testing.T) {
	xffMisconfigWarned.Store(false)
	buf := captureLog(t)

	a := NewAuthState(nil)
	if got := a.ClientIP(xffReq("10.0.0.5:1234", "")); got != "10.0.0.5" {
		t.Fatalf("ClientIP = %q, want 10.0.0.5", got)
	}
	if buf.Len() != 0 {
		t.Errorf("no-XFF path logged a warning:\n%s", buf.String())
	}
}

// ---- consolidated from c2_login_recreate_test.go ----

// C2 pins: a login whose KDF races a delete+recreate of the username must
// NOT mint a session for the NEW account instance. The post-KDF hash
// re-check binds the mint to the exact password_hash verifyUserHash
// matched (bcrypt's random salt makes every recreate differ, even
// same-password and even out-of-band via the CLI); AddUserMode's
// monotonic credGen keeps a recreated name from reusing the captured
// generation (0). Positive controls prove the ordinary login and the
// post-recreate legitimate login still mint, so the pins cannot pass for
// the wrong reason (e.g. a hash re-check that rejects everything).

// c2RecreateRaw simulates an out-of-band CLI delete+recreate landing
// mid-login: the users row is replaced directly (no AuthState methods),
// so removeGen and credGen never move — only the hash re-check can catch
// it. The fresh bcrypt salt makes the new hash differ even when the
// password is the same string.
func c2RecreateRaw(t *testing.T, a *AuthState, username, password string) {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec("DELETE FROM users WHERE username = ?", username); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec("INSERT INTO users (username, password_hash, created_at, is_admin) VALUES (?, ?, ?, 1)",
		username, string(h), store.Now()); err != nil {
		t.Fatal(err)
	}
}

// TestC2LoginAfterOutOfBandRecreateRejected: the exact defect shape —
// remove+add of the username lands during the in-flight KDF WITHOUT
// moving removeGen or credGen (the hook fires after the KDF matched the
// OLD row's hash). Same password, fresh salt: existence and the
// generation gates both pass on the old code, so only the matched-hash
// re-check rejects the mint.
func TestC2LoginAfterOutOfBandRecreateRejected(t *testing.T) {
	a, _ := newAuthSessionFixture(t) // admin / secretpw

	createSessionPostVerifyHook = func(user string) {
		c2RecreateRaw(t, a, user, "secretpw")
	}
	t.Cleanup(func() { createSessionPostVerifyHook = nil })

	tok, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false)
	if ok || tok != "" {
		t.Fatalf("CreateSession minted %q for the RECREATED account; want rejection — the verified hash is stale (C2)", tok)
	}

	// Positive control: the recreated account is usable — a fresh login
	// with the (same) password verifies against the NEW hash and mints.
	createSessionPostVerifyHook = nil
	tok2, ok2, _ := a.CreateSession(context.Background(), "admin", "secretpw", false)
	if !ok2 || tok2 == "" {
		t.Fatal("positive control: legitimate login after recreate must mint")
	}
	if u, ok3 := a.SessionUser(context.Background(), tok2); !ok3 || u != "admin" {
		t.Fatalf("positive control session invalid: %q, %v", u, ok3)
	}
}

// TestC2InBandDisableAddUserRejected: the escalation shape from the
// review — the account is removed by Disable() and recreated as the
// FIRST user (is_admin=1) while its login is in flight; the old viewer
// credentials must not mint an admin session for the new instance.
func TestC2InBandDisableAddUserRejected(t *testing.T) {
	a, _ := newAuthSessionFixture(t)

	createSessionPostVerifyHook = func(user string) {
		if err := a.Disable(context.Background()); err != nil {
			t.Error(err)
		}
		if err := a.AddUser(context.Background(), user, "newpassword-1"); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { createSessionPostVerifyHook = nil })

	tok, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false)
	if ok || tok != "" {
		t.Fatalf("CreateSession minted %q for the recreated ADMIN account; want rejection (C2 escalation)", tok)
	}

	// Positive control: the new account's own credentials mint normally.
	createSessionPostVerifyHook = nil
	tok2, ok2, _ := a.CreateSession(context.Background(), "admin", "newpassword-1", false)
	if !ok2 || tok2 == "" {
		t.Fatal("positive control: login with the new password must mint")
	}
	// And the stale password is dead on a clean (no-race) attempt too.
	if _, ok3, _ := a.CreateSession(context.Background(), "admin", "secretpw", false); ok3 {
		t.Fatal("old password accepted after in-band recreate (no race)")
	}
}

// TestC2RecreateInReAnchorGapRejected: a recreate landing in the gap
// AFTER the pre-loop hash check, paired with a removal of ANOTHER user
// so credGen[admin] is untouched (the credGen gate passes — this shape
// defeats the monotonic-credGen defense) and removeGen moves. Only the
// re-anchor loop's hash re-verify catches it: the stub's first
// (pre-loop) answer is the stale "match", the loop's re-verify runs the
// real query against the recreated row and must reject.
func TestC2RecreateInReAnchorGapRejected(t *testing.T) {
	a, _ := newAuthSessionFixture(t)
	if err := a.AddUser(context.Background(), "helper", "helper-pw-123"); err != nil {
		t.Fatal(err)
	}

	realHash := userHashMatchesQuery
	hashCalls := 0
	userHashMatchesQuery = func(st *AuthState, ctx context.Context, u, h string) bool {
		hashCalls++
		if hashCalls == 1 {
			c2RecreateRaw(t, st, "admin", "secretpw")
			st.dropUserSessions("helper") // bumps removeGen; admin's credGen untouched
			return true                   // the stale pre-loop answer — the loop must re-verify
		}
		return realHash(st, ctx, u, h)
	}
	t.Cleanup(func() { userHashMatchesQuery = realHash })

	tok, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false)
	if ok || tok != "" {
		t.Fatalf("CreateSession minted %q; want rejection (C2 re-anchor gap)", tok)
	}
}

// TestC2CredGenMonotonicOnRecreate: the state rule behind the defense in
// depth — AddUserMode assigns a MONOTONIC credGen, so a recreated
// username never reuses 0 (a pre-recreate capture would match 0) and a
// second recreate never reuses the first value. Disable's map wipe must
// not reset the sequence.
func TestC2CredGenMonotonicOnRecreate(t *testing.T) {
	a, _ := newAuthSessionFixture(t)
	if err := a.Disable(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := a.AddUser(context.Background(), "admin", "newpassword-1"); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	g1 := a.credGen["admin"]
	a.mu.Unlock()
	if g1 == 0 {
		t.Fatal("recreated username reused credGen 0 — a pre-recreate capture would not abort (C2)")
	}
	if err := a.Disable(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := a.AddUser(context.Background(), "admin", "newpassword-2"); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	g2 := a.credGen["admin"]
	a.mu.Unlock()
	if g2 == 0 || g2 == g1 {
		t.Fatalf("second recreate: credGen %d (first %d) — must be monotonic, never reuse a prior value (C2)", g2, g1)
	}
}

// ---- consolidated from enumeration_oracle_test.go ----

// boundClient returns an http.Client whose connections bind a specific
// loopback source address: on Linux the whole 127.0.0.0/8 is loopback, so
// 127.0.0.2/127.0.0.3/... give distinct per-IP throttle buckets
// (throttleKey maps loopback to /32) against ONE test server listening on
// 127.0.0.1 — the multi-IP shape the per-username layer exists for.
func boundClient(t *testing.T, src string) *http.Client {
	t.Helper()
	d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}, Timeout: 10 * time.Second}
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return d.DialContext(ctx, network, addr)
			},
		},
		Timeout: 60 * time.Second,
	}
}

func postLoginStatus(t *testing.T, c *http.Client, base, user, pw string) int {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": user, "password": pw})
	resp, err := c.Post(base+"/api/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /api/auth/login (%s): %v", user, err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

// TestUnknownUsernameLocksLikeKnown pins the enumeration-oracle contract:
// the per-username
// failure budget must count unknown names exactly like known ones. Gating
// recordUserFail on s.auth.userExists(userKey) would let a
// multi-IP spray of an EXISTING name trip the per-username lockout
// (request #8 → 429 in <1ms) while the same spray of a phantom name never
// would (request #8 → 401 after bcrypt + loginSlowDown) — a deterministic
// username-enumeration oracle, exactly the leak the dummy-hash equalizer
// and loginSlowDown exist to close.
func TestUnknownUsernameLocksLikeKnown(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	if err := a.AddUserMode(context.Background(), "admin", "pw-enum-test", true); err != nil {
		t.Fatalf("AddUserMode: %v", err)
	}
	srv := NewServer(db, NewProbeWorker(db))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(srv.authGate())
	ts.Listener = ln
	ts.Start()
	defer ts.Close()

	c1 := boundClient(t, "127.0.0.1")
	c2 := boundClient(t, "127.0.0.2")
	c3 := boundClient(t, "127.0.0.3")
	c4 := boundClient(t, "127.0.0.4")

	// Known name: loginFailMax failures from IP 1 fill the per-username
	// budget (and its own per-IP bucket); request #(max+1) from a FRESH IP
	// 2 must 429 on the per-username lockout.
	for i := 0; i < loginFailMax; i++ {
		if code := postLoginStatus(t, c1, ts.URL, "admin", "wrong-pw"); code != http.StatusUnauthorized {
			t.Fatalf("admin fail #%d: %d, want 401", i+1, code)
		}
	}
	if code := postLoginStatus(t, c2, ts.URL, "admin", "wrong-pw"); code != http.StatusTooManyRequests {
		t.Fatalf("admin request %d from a fresh IP: %d, want 429 (per-username lockout)", loginFailMax+1, code)
	}

	// The oracle itself: the identical shape against a name with NO
	// account must land on the same 429 — a 401 after the KDF here would
	// let the 429/401 split name the account.
	for i := 0; i < loginFailMax; i++ {
		if code := postLoginStatus(t, c3, ts.URL, "ghost-user", "wrong-pw"); code != http.StatusUnauthorized {
			t.Fatalf("ghost fail #%d: %d, want 401", i+1, code)
		}
	}
	start := time.Now()
	code := postLoginStatus(t, c4, ts.URL, "ghost-user", "wrong-pw")
	fast := time.Since(start) < loginSlowDown
	if code != http.StatusTooManyRequests {
		t.Fatalf("ghost request %d from a fresh IP: %d, want 429 — unknown names must lock identically to known ones (a 401 here would be the enumeration oracle)", loginFailMax+1, code)
	}
	if !fast {
		t.Fatalf("ghost 429 took %v (>= loginSlowDown %v) — the per-username lockout did not short-circuit the KDF", time.Since(start), loginSlowDown)
	}
}

// TestUserHourSweptForStaleNames pins the userHour sweep: unknown
// (attacker-chosen) names are counted, so the hourly
// budget map must be swept with userFails — without a sweep of its own it
// would be bounded only by the account count, and a name-rotation
// spray would grow it without bound.
func TestUserHourSweptForStaleNames(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	a.loginThrottle.Lock()
	defer a.loginThrottle.Unlock()
	a.ensureThrottleMaps()
	now := time.Now()
	// Stale name: hourly budget, no in-window failures, no lockout.
	a.loginThrottle.userHour["ghost"] = &userHourBudget{start: now.Add(-2 * time.Hour), count: 30}
	// Active-lockout account: the budget must SURVIVE the sweep (the
	// persist-across-rolling-lockouts contract).
	a.loginThrottle.userFails["admin"] = []time.Time{now}
	a.loginThrottle.userLock["admin"] = now.Add(time.Minute)
	a.loginThrottle.userHour["admin"] = &userHourBudget{start: now, count: 5}

	a.sweepThrottle(now)

	if _, ok := a.loginThrottle.userHour["ghost"]; ok {
		t.Fatal("stale unknown name kept its userHour entry — unbounded growth is back")
	}
	if _, ok := a.loginThrottle.userHour["admin"]; !ok {
		t.Fatal("active-lockout account lost its userHour budget — the persist-across-lockouts contract is broken")
	}
	if _, ok := a.loginThrottle.userFails["admin"]; !ok {
		t.Fatal("active-lockout account lost its userFails — the sweep rule changed")
	}
}

// TestThrottleHardCapWipesUserHour pins the cap side of the sweep: the
// per-username hard-cap wipe (the spray backstop) must drop userHour with
// userFails/userLock — a cap that never wiped userHour here would leave
// every sprayed name's hourly budget behind.
func TestThrottleHardCapWipesUserHour(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	oldSweep, oldCap := throttleSweepThreshold, throttleHardCap
	throttleSweepThreshold, throttleHardCap = 1, 1
	defer func() { throttleSweepThreshold, throttleHardCap = oldSweep, oldCap }()

	now := time.Now()
	a.loginThrottle.Lock()
	a.ensureThrottleMaps()
	a.loginThrottle.nextSweep = time.Time{} // let the opportunistic GC run
	a.loginThrottle.userFails["n1"] = []time.Time{now}
	a.loginThrottle.userFails["n2"] = []time.Time{now}
	a.loginThrottle.userHour["n1"] = &userHourBudget{start: now, count: 1}
	a.loginThrottle.userHour["n2"] = &userHourBudget{start: now, count: 1}
	a.loginThrottle.Unlock()

	if ok, _ := a.beginAttempt("10.0.0.1", ""); !ok {
		t.Fatal("beginAttempt refused on a fresh bucket")
	}

	a.loginThrottle.Lock()
	defer a.loginThrottle.Unlock()
	if len(a.loginThrottle.userFails) != 0 {
		t.Fatalf("userFails after cap wipe: %d entries, want 0", len(a.loginThrottle.userFails))
	}
	if len(a.loginThrottle.userHour) != 0 {
		t.Fatalf("userHour after cap wipe: %d entries, want 0 — the cap no longer wipes the hourly budget", len(a.loginThrottle.userHour))
	}
}

// ---- consolidated from login_burst_test.go ----

// TestFix_C2_ConcurrentLoginBurst pins the C2 fix: the per-IP login throttle
// would CHECK (loginAllowed), then run bcrypt, and only AFTER that record
// the attempt (loginFailed) — so N concurrent wrong-password requests from
// one IP all passed the check first and all ran the KDF (repro: 60
// concurrent -> 59x 401, 1x 429). The fix counts the attempt atomically
// BEFORE the KDF (beginAttempt): at most loginFailMax concurrent attempts
// may run bcrypt; the rest are fast 429s.
func TestFix_C2_ConcurrentLoginBurst(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	if err := srv.auth.AddUser(context.Background(), "alice", "correct-horse-battery"); err != nil {
		t.Fatal(err)
	}
	// A second user for the post-burst assertions: the per-username lockout
	// trips for "alice" after the burst, so the per-IP isolation checks
	// must use a different account.
	if err := srv.auth.AddUser(context.Background(), "bob", "correct-horse-battery"); err != nil {
		t.Fatal(err)
	}

	const N = 60
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := fmt.Sprintf(`{"username":"alice","password":"wrong-guess-%d"}`, i)
			req := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(body))
			req.RemoteAddr = "10.9.9.9:4444"
			rr := httptest.NewRecorder()
			srv.handleAuthLogin(rr, req)
			mu.Lock()
			codes[rr.Code]++
			mu.Unlock()
		}(i)
	}
	wg.Wait()

	// AT MOST loginFailMax requests may have run the KDF (401); the rest must
	// be fast 429 rejections.
	if codes[http.StatusUnauthorized] > loginFailMax {
		t.Errorf("burst: %d concurrent wrong passwords -> %d x 401, want at most %d (the KDF ran more than loginFailMax times — throttle bypassed by concurrency)",
			N, codes[http.StatusUnauthorized], loginFailMax)
	}
	if codes[http.StatusTooManyRequests] == 0 {
		t.Errorf("burst: no 429 responses among %d concurrent attempts — the throttle was bypassed by concurrency: %v", N, codes)
	}
	var sum int
	for _, c := range codes {
		sum += c
	}
	if sum != N {
		t.Errorf("burst: unexpected status mix: %v (want only 401/429, total %d)", codes, N)
	}

	// The IP must now be locked out: the next sequential attempt is a fast
	// 429, not a 401 (no bcrypt).
	req := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"alice","password":"x"}`))
	req.RemoteAddr = "10.9.9.9:4444"
	rr := httptest.NewRecorder()
	srv.handleAuthLogin(rr, req)
	if rr.Code != http.StatusTooManyRequests {
		t.Errorf("post-burst sequential attempt from the burst IP: %d, want 429 (locked out)", rr.Code)
	}

	// A correct password from a DIFFERENT ip for a DIFFERENT user still
	// logs in. (Uses "bob" to isolate the per-IP behavior: "alice" is
	// per-username-locked after the burst.)
	req = httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"bob","password":"correct-horse-battery"}`))
	req.RemoteAddr = "10.8.8.8:5555"
	rr = httptest.NewRecorder()
	srv.handleAuthLogin(rr, req)
	if rr.Code != http.StatusOK {
		t.Errorf("correct login from a fresh ip (different user): %d, want 200", rr.Code)
	}

	// A correct login clears the counter for its OWN ip: loginFailMax-1
	// fails (under the limit), then a success, then a FULL fresh budget of
	// loginFailMax more fails — if the success had not cleared the counter,
	// the lockout would have arrived during the second batch. Uses "bob"
	// so the per-username lockout for "alice" (from the burst) doesn't
	// interfere.
	ip := "10.7.7.7:6666"
	for i := 0; i < loginFailMax-1; i++ {
		req = httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(fmt.Sprintf(`{"username":"bob","password":"bad-%d"}`, i)))
		req.RemoteAddr = ip
		rr = httptest.NewRecorder()
		srv.handleAuthLogin(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("pre-success fail %d: %d, want 401", i, rr.Code)
		}
	}
	req = httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"bob","password":"correct-horse-battery"}`))
	req.RemoteAddr = ip
	rr = httptest.NewRecorder()
	srv.handleAuthLogin(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("success after %d fails: %d, want 200", loginFailMax-1, rr.Code)
	}
	for i := 0; i < loginFailMax; i++ {
		req = httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(fmt.Sprintf(`{"username":"bob","password":"bad2-%d"}`, i)))
		req.RemoteAddr = ip
		rr = httptest.NewRecorder()
		srv.handleAuthLogin(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Errorf("post-success fail %d: %d, want 401 (a successful login must clear the counter; the lockout arrived early)", i, rr.Code)
			break
		}
	}
}

// TestRefundAttemptClearsStaleLockout: beginAttempt
// sets a 5-minute lockout the instant the in-window failure count reaches
// loginFailMax. If a burst of >loginFailMax no-KDF-cost requests are all
// admitted (beginAttempt) and then all refunded before the KDF runs (browser
// double-submits, scripts hitting errBootstrappedEarly / invalid usernames),
// the refunds drain fails[ip] back under loginFailMax — but the lockout set
// by the over-budget admission was never cleared, so the IP sat locked out
// for the full lockout despite paying zero KDF cost. refundAttempt must clear
// the now-unjustified lockout the moment a refund drops the count under
// loginFailMax. Unit-level (not HTTP) so the begin/refund ordering is
// deterministic instead of a coin flip on real concurrency.
func TestRefundAttemptClearsStaleLockout(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	key := "setup|10.9.9.9"
	// Admit loginFailMax no-KDF-cost attempts (all refunded below).
	for i := 0; i < loginFailMax; i++ {
		if ok, _ := a.beginAttempt(key, ""); !ok {
			t.Fatalf("admission %d: beginAttempt = false, want true (under the limit)", i)
		}
	}
	// An over-budget (loginFailMax+1)th admission sets the lockout — the race
	// window: it arrives while the first loginFailMax are between
	// beginAttempt and refundAttempt.
	if ok, _ := a.beginAttempt(key, ""); ok {
		t.Fatalf("over-budget admission: beginAttempt = true, want false (>= %d in-window -> lockout)", loginFailMax)
	}
	a.loginThrottle.Lock()
	_, locked := a.loginThrottle.lockout[key]
	a.loginThrottle.Unlock()
	if !locked {
		t.Fatal("over-budget admission did not set the lockout")
	}
	// Refund all loginFailMax admissions (they paid no KDF cost). The lockout
	// must clear once the count drops back under loginFailMax.
	for i := 0; i < loginFailMax; i++ {
		a.refundAttempt(key)
	}
	a.loginThrottle.Lock()
	_, stillLocked := a.loginThrottle.lockout[key]
	n := len(a.loginThrottle.fails[key])
	a.loginThrottle.Unlock()
	if stillLocked {
		t.Errorf("after refunding all %d no-KDF-cost admissions the lockout is still set — a harmless burst locked the IP for %s", loginFailMax, loginLockout)
	}
	if n != 0 {
		t.Errorf("after %d refunds, fails[%s] = %d entries, want 0", loginFailMax, key, n)
	}
	// A fresh sequential attempt is admitted again (no 429).
	if ok, _ := a.beginAttempt(key, ""); !ok {
		t.Error("post-refund admission: beginAttempt = false, want true (the lockout should be cleared)")
	}
}

// ---- consolidated from remove_user_notfound_test.go ----

// TestRemoveUserNonexistentReportsNotFound pins the not-found contract:
// removing a username that doesn't exist must FAIL, not report success.
// db.RemoveUser would return nil for a nonexistent name (a "silent
// no-op"), so the API answered 200 and the CLI printed
// "User removed: <name>" for a mistyped username — a false success on an
// admin operation. Now:
//   - RemoveUser returns the store.ErrUserNotFound sentinel (name in the message)
//   - a mistyped name in a single-user install is "no such user", not
//     "cannot remove the last user"
//   - the API answers 404 — the same policy as the password endpoint
//     (unknown username → 404, not 403, so it doesn't confirm which names
//     exist)
//   - a real removal and the last-user guard are unaffected
func TestRemoveUserNonexistentReportsNotFound(t *testing.T) {
	// --- AuthState level (the CLI path: main.go prints err, exits 1)
	db := newTestDB(t)
	a := NewAuthState(db)
	for _, u := range []string{"admin", "temp", "third"} {
		if err := a.AddUser(context.Background(), u, "secretpw123"); err != nil {
			t.Fatal(err)
		}
	}
	// Multi-user install: nonexistent name → store.ErrUserNotFound, users intact.
	if err := a.RemoveUser(context.Background(), "ghost"); !errors.Is(err, store.ErrUserNotFound) {
		t.Fatalf("RemoveUser(ghost) with 3 users = %v, want store.ErrUserNotFound", err)
	} else if !strings.Contains(err.Error(), "ghost") {
		t.Fatalf("RemoveUser(ghost) = %q, want the name in the message", err)
	}
	if n, _ := db.UserCount(); n != 3 {
		t.Fatalf("UserCount after failed remove = %d, want 3", n)
	}
	// Single-user install: nonexistent name is the not-found error, NOT
	// the last-user guard (the guard only protects a REAL last user).
	for _, u := range []string{"admin", "temp"} {
		if err := a.RemoveUser(context.Background(), u); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.RemoveUser(context.Background(), "ghost"); !errors.Is(err, store.ErrUserNotFound) {
		t.Fatalf("RemoveUser(ghost) with 1 user = %v, want store.ErrUserNotFound (not the last-user guard)", err)
	}
	// The real last user is still protected.
	if err := a.RemoveUser(context.Background(), "third"); !errors.Is(err, store.ErrLastUser) {
		t.Fatalf("RemoveUser(third) with 1 user = %v, want store.ErrLastUser", err)
	}

	// --- API level
	db2 := newTestDB(t)
	srv := NewServer(db2, NewProbeWorker(db2))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	do := func(method, path, body string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, httpSrv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// Setup-mode bootstrap: admin is the ONLY user.
	if code, body := do(http.MethodPost, "/api/auth/users", `{"username":"admin","password":"secretpw123"}`); code != 200 {
		t.Fatalf("bootstrap: got %d (%s), want 200", code, body)
	}
	if code, body := do(http.MethodPost, "/api/auth/login", `{"username":"admin","password":"secretpw123"}`); code != 200 {
		t.Fatalf("login: got %d (%s), want 200", code, body)
	}
	// Single-user install: 404, NOT the last-user 400, NOT a 200.
	if code, body := do(http.MethodDelete, "/api/auth/users/ghost", `{"current_password": "secretpw123"}`); code != 404 {
		t.Fatalf("DELETE ghost (1 user): got %d (%s), want 404", code, body)
	} else if !strings.Contains(body, "no such user") {
		t.Fatalf("DELETE ghost (1 user): body %q, want the not-found message", body)
	}
	// Two-user install: the db.RemoveUser path — also 404.
	if code, body := do(http.MethodPost, "/api/auth/users", `{"username":"temp","password":"secretpw123","current_password": "secretpw123"}`); code != 200 {
		t.Fatalf("add temp: got %d (%s), want 200", code, body)
	}
	if code, body := do(http.MethodDelete, "/api/auth/users/ghost", `{"current_password": "secretpw123"}`); code != 404 {
		t.Fatalf("DELETE ghost (2 users): got %d (%s), want 404", code, body)
	}
	// The real users are intact.
	if code, body := do(http.MethodGet, "/api/auth/status", ""); code != 200 || !strings.Contains(body, "admin") {
		t.Fatalf("status after failed deletes: %d (%s), want admin still present", code, body)
	}
	// A real removal still succeeds (happy path intact).
	if code, body := do(http.MethodDelete, "/api/auth/users/temp", `{"current_password": "secretpw123"}`); code != 200 {
		t.Fatalf("DELETE temp (real user): got %d (%s), want 200", code, body)
	}
}

// ---- consolidated from tag_admin_gate_test.go ----

// DELETE /api/tags is a fleet-wide destructive rewrite, so it is admin-gated
// (a non-admin gets 403; an admin reaches the handler).

func TestNonAdminCannotDeleteTags(t *testing.T) {
	_, httpSrv, _, _ := adminFlagServer(t)

	jar, _ := cookiejar.New(nil)
	admin := &http.Client{Jar: jar}
	bootstrapAdmin(t, admin, httpSrv.URL)
	if code := postJSONStatus(t, admin, httpSrv.URL+"/api/auth/login",
		`{"username":"admin","password":"secretpw"}`); code != 200 {
		t.Fatalf("admin login: %d", code)
	}
	if code := postJSONStatus(t, admin, httpSrv.URL+"/api/auth/users",
		`{"username":"helper","password":"helperpw1","current_password": "secretpw"}`); code != 200 {
		t.Fatalf("admin add helper: %d", code)
	}
	hjar, _ := cookiejar.New(nil)
	helper := &http.Client{Jar: hjar}
	if code := postJSONStatus(t, helper, httpSrv.URL+"/api/auth/login",
		`{"username":"helper","password":"helperpw1"}`); code != 200 {
		t.Fatalf("helper login: %d", code)
	}

	if code := requestStatus(t, helper, http.MethodDelete, httpSrv.URL+"/api/tags?tag=alerting", ""); code != http.StatusForbidden {
		t.Fatalf("non-admin DELETE /api/tags: code = %d, want 403", code)
	}
	// Admin still reaches the handler (unknown tag is a benign no-op).
	if code := requestStatus(t, admin, http.MethodDelete, httpSrv.URL+"/api/tags?tag=alerting", ""); code != http.StatusOK {
		t.Fatalf("admin DELETE /api/tags: code = %d, want 200", code)
	}
}

// ---- consolidated from throttle_key_test.go ----

// Login-throttle bucketing: CGNAT/overlay (100.64.0.0/10) is per-IP, like
// RFC1918; public and the rest of overlay space stay /24.

func TestThrottleKeyBuckets(t *testing.T) {
	cases := []struct {
		in, want string
		why      string
	}{
		{"100.64.5.6", "100.64.5.6", "CGNAT/overlay is per-IP, not /24"},
		{"100.127.255.9", "100.127.255.9", "top of 100.64.0.0/10 still per-IP"},
		{"100.128.0.1", "100.128.0.0", "just above /10 returns to /24 bucketing"},
		{"192.168.1.5", "192.168.1.5", "RFC1918 per-IP (unchanged)"},
		{"8.8.8.8", "8.8.8.0", "public /24 (unchanged)"},
		{"203.0.113.77", "203.0.113.0", "public /24 (unchanged)"},
	}
	for _, c := range cases {
		if got := throttleKey(c.in); got != c.want {
			t.Errorf("throttleKey(%s) = %s, want %s (%s)", c.in, got, c.want, c.why)
		}
	}
}

// ---- consolidated from throttle_sweep_test.go ----

// Login-throttle + session-map sweeps are rate-limited (a spray must not pay
// an O(n) walk per login) and the throttle map carries a hard memory cap.

func TestThrottleSweepRateLimited(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	now := time.Now()
	stale := now.Add(-2 * loginFailWindow)

	seed := func() {
		a.loginThrottle.Lock()
		a.ensureThrottleMaps()
		for i := 0; i < throttleSweepThreshold+50; i++ {
			a.loginThrottle.fails[fmt.Sprintf("10.%d.%d.%d", (i/65536)%256, (i/256)%256, i%256)] = []ipFail{{at: now}}
		}
		a.loginThrottle.fails["9.9.9.9"] = []ipFail{{at: stale}}
		a.loginThrottle.Unlock()
	}
	hasStale := func() bool {
		a.loginThrottle.Lock()
		defer a.loginThrottle.Unlock()
		_, ok := a.loginThrottle.fails["9.9.9.9"]
		return ok
	}

	seed()
	a.beginAttempt("1.1.1.1", "") // first past-threshold call: sweeps
	if hasStale() {
		t.Fatal("first past-threshold attempt should sweep stale entries")
	}
	// Re-seed the stale entry; the next attempt is inside the sweep
	// interval, so the sweep must NOT run (this is the O(n^2) fix).
	a.loginThrottle.Lock()
	a.loginThrottle.fails["9.9.9.9"] = []ipFail{{at: stale}}
	a.loginThrottle.Unlock()
	a.beginAttempt("1.1.1.2", "")
	if !hasStale() {
		t.Fatal("sweep ran again inside the rate-limit window")
	}
	// Force the window open: sweep resumes.
	a.loginThrottle.Lock()
	a.loginThrottle.nextSweep = time.Time{}
	a.loginThrottle.Unlock()
	a.beginAttempt("1.1.1.3", "")
	if hasStale() {
		t.Fatal("sweep did not run once the interval elapsed")
	}
}

func TestThrottleHardCapResets(t *testing.T) {
	origCap, origThresh := throttleHardCap, throttleSweepThreshold
	defer func() { throttleHardCap, throttleSweepThreshold = origCap, origThresh }()
	throttleSweepThreshold = 10 // sweep gate must open for the cap branch to run
	throttleHardCap = 15
	a := NewAuthState(newTestDB(t))
	now := time.Now()
	a.loginThrottle.Lock()
	a.ensureThrottleMaps()
	for i := 0; i < 20; i++ { // all in-window: the sweep cannot prune
		a.loginThrottle.fails[fmt.Sprintf("10.0.0.%d", i)] = []ipFail{{at: now}}
	}
	a.loginThrottle.lockout["10.0.0.3"] = now.Add(loginLockout)
	a.loginThrottle.Unlock()

	if ok, _ := a.beginAttempt("1.2.3.4", ""); !ok {
		t.Fatal("fresh IP must be allowed")
	}
	a.loginThrottle.Lock()
	n := len(a.loginThrottle.fails)
	l := len(a.loginThrottle.lockout)
	a.loginThrottle.Unlock()
	if n > 20 { // one entry re-added for 1.2.3.4
		t.Fatalf("hard cap did not reset the spray map: %d entries", n)
	}
	if l > 1 {
		t.Fatalf("hard cap did not clear the lockout map: %d entries", l)
	}
}

func TestSessionSweepRateLimited(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	if err := a.AddUserMode(context.Background(), "admin", "secretpw", true); err != nil {
		t.Fatal(err)
	}
	// Isolate from the per-user session cap: this test seeds 68 same-user
	// sessions (all created:now) to exercise the sweep rate-limit. The cap
	// (default 32) would evict one on each CreateSession below, and with all
	// created times equal it could evict "expired2" — flaking the assertion.
	origCap := maxSessionsPerUser
	maxSessionsPerUser = 1000
	t.Cleanup(func() { maxSessionsPerUser = origCap })
	// The expired entries belong to ANOTHER user: CreateSession now prunes
	// the logging-in user's own expired sessions inline (m1), which would
	// bypass the global-sweep rate limit this test pins. A bystander's
	// expired session is reclaimed only by the rate-limited sweep.
	now := time.Now()
	a.mu.Lock()
	for i := 0; i < 68; i++ {
		a.sessions[fmt.Sprintf("tok%03d", i)] = authSession{user: "admin", expiry: now.Add(time.Hour), created: now, cookieIssued: now}
	}
	a.sessions["expired"] = authSession{user: "bystander", expiry: now.Add(-time.Minute), created: now, cookieIssued: now}
	a.mu.Unlock()

	if _, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false); !ok {
		t.Fatal("CreateSession failed")
	}
	a.mu.Lock()
	_, gone := a.sessions["expired"]
	a.mu.Unlock()
	if gone {
		t.Fatal("first past-threshold CreateSession should sweep the expired session")
	}

	a.mu.Lock()
	a.sessions["expired2"] = authSession{user: "bystander", expiry: now.Add(-time.Minute), created: now, cookieIssued: now}
	a.mu.Unlock()
	if _, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false); !ok {
		t.Fatal("CreateSession failed")
	}
	a.mu.Lock()
	_, still := a.sessions["expired2"]
	a.mu.Unlock()
	if !still {
		t.Fatal("session sweep ran inside the rate-limit window")
	}
}

// ---- consolidated from batch3_c2_test.go ----

// m17(1): Enabled()'s lock-free fast path guards the wall-clock diff so a
// backward NTP step (negative diff) cannot pin the cached state for
// delta+TTL and hide CLI auth-user changes.
func TestEnabledFastPathClockJumpGuard(t *testing.T) {
	src := readSource(t, "auth.go")
	if !regexp.MustCompile(`diff := time\.Now\(\)\.UnixNano\(\) - at[\s\S]*?diff >= 0 && diff < enabledTTL\.Nanoseconds\(\)`).MatchString(src) {
		t.Fatal("Enabled() must guard the wall-clock diff (diff >= 0) against a backward NTP step")
	}
}

// m17(2): the hard-cap memory wipes run OUTSIDE the nextSweep gate, so a
// distributed flood during the 30s sweep cooldown can't grow a layer unbounded.
func TestBeginAttemptHardCapWipesOutsideSweepGate(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()
	origT, origH := throttleSweepThreshold, throttleHardCap
	throttleSweepThreshold, throttleHardCap = 2, 3
	t.Cleanup(func() { throttleSweepThreshold, throttleHardCap = origT, origH })

	// Force the sweep gate CLOSED (nextSweep in the future) so ONLY the m17
	// out-of-gate wipe can bound the map.
	a.loginThrottle.Lock()
	a.loginThrottle.nextSweep = time.Now().Add(time.Hour)
	for i := 0; i < 5; i++ {
		a.loginThrottle.fails[fmt.Sprintf("ip%d", i)] = []ipFail{{at: time.Now()}}
	}
	a.loginThrottle.Unlock()

	a.beginAttempt("newip", "")
	a.loginThrottle.Lock()
	n := len(a.loginThrottle.fails)
	a.loginThrottle.Unlock()
	if n > throttleHardCap {
		t.Fatalf("hard-cap wipe must run outside the sweep gate (fails=%d, cap=%d)", n, throttleHardCap)
	}
}

// m17(3): refundAttempt deletes the key when its slice drains to empty (a long
// tail of refunds otherwise leaks one empty-slice entry per IP).
func TestRefundAttemptDeletesDrainedKey(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()
	a.loginThrottle.Lock()
	a.loginThrottle.fails["ip1"] = []ipFail{{at: time.Now()}}
	a.loginThrottle.Unlock()
	a.refundAttempt("ip1")
	a.loginThrottle.Lock()
	_, ok := a.loginThrottle.fails["ip1"]
	a.loginThrottle.Unlock()
	if ok {
		t.Fatal("refundAttempt must delete the key when its slice drains to empty")
	}
}

// m18(1): purgeOld's events delete is a SINGLE batched statement (no
// per-sensor loop, no sensor_id filter) — events has idx_events_ts and no tail
// exemption, so the old per-sensor loop took N WAL write locks/hour for nothing.
func TestPurgeOldEventsSingleBatched(t *testing.T) {
	src := readSource(t, "probe.go")
	if !regexp.MustCompile(`DELETE FROM events WHERE id IN \(\s*SELECT id FROM events WHERE ts < \? LIMIT \?\)`).MatchString(src) {
		t.Fatal("purgeOld events must be a single batched delete (WHERE ts < ? LIMIT ?), not a per-sensor loop")
	}
	if regexp.MustCompile(`DELETE FROM events WHERE id IN \(\s*SELECT id FROM events WHERE sensor_id`).MatchString(src) {
		t.Fatal("purgeOld events must NOT filter per-sensor (no sensor_id in the events delete)")
	}
}

// m18(2): SensorKeys takes a context (shutdown-cancellable) and uses
// QueryContext.
func TestSensorKeysTakesContext(t *testing.T) {
	src := readSource(t, "internal/store/store.go")
	if !regexp.MustCompile(`func \(db \*Store\) SensorKeys\(ctx context\.Context\) \(\[\]SensorKey, error\) \{[\s\S]*?db\.QueryContext\(ctx,`).MatchString(src) {
		t.Fatal("SensorKeys must take a context.Context and use QueryContext (shutdown-cancellable)")
	}
}

// m18(3): NewStoreReadOnly converts slashes BEFORE escaping (the old order made
// ToSlash dead code on Windows).
func TestNewStoreReadOnlySlashBeforeEscape(t *testing.T) {
	src := readSource(t, "internal/store/store.go")
	if !regexp.MustCompile(`url\.PathEscape\(filepath\.ToSlash\(path\)\)`).MatchString(src) {
		t.Fatal("NewStoreReadOnly must do url.PathEscape(filepath.ToSlash(path)) — ToSlash first, else it's dead code on Windows")
	}
}

// m14(1): settingsPayload reuses its single GetAllSettings snapshot for the
// provider and TLS reads (the old shape issued a second bulk read + a third
// GetSetting, so a concurrent PUT could mix pre-/post-update values).
func TestSettingsPayloadReusesSnapshot(t *testing.T) {
	src := readSource(t, "api_settings.go")
	if !regexp.MustCompile(`providerStatusesFrom\(settings\)`).MatchString(src) {
		t.Fatal("settingsPayload must reuse the settings snapshot via providerStatusesFrom(settings)")
	}
	if !regexp.MustCompile(`tlsPayloadFrom\(loadListenerCfgFrom\(settings\["listener_https_port"\]\)\)`).MatchString(src) {
		t.Fatal("settingsPayload must reuse the settings snapshot via tlsPayloadFrom(loadListenerCfgFrom(...))")
	}
}

// m14(2): EnterMaintenanceWithFreshSnapshot fails closed with a typed sentinel
// when the authoritative in-tx snapshot is 0 sensors (the old shape marshaled
// "null" and enabled maintenance with 0 sensors — the state the 400 guard
// forbids).
func TestEnterMaintenanceNoActiveSensorsSentinel(t *testing.T) {
	db := newTestDB(t)
	// No sensors created → 0 active.
	ids, err := db.EnterMaintenanceWithFreshSnapshot(context.Background())
	if !errors.Is(err, store.ErrNoActiveSensors) {
		t.Fatalf("EnterMaintenanceWithFreshSnapshot with 0 active sensors must return ErrNoActiveSensors (got ids=%v err=%v)", ids, err)
	}
	if ids != nil {
		t.Fatalf("must return nil ids on the 0-sensor sentinel (got %v)", ids)
	}
	// Mode flag must NOT be set (the tx rolled back).
	if v := db.GetSetting("maintenance_mode"); v == "1" {
		t.Fatal("maintenance mode must not be enabled on the 0-sensor sentinel (tx must roll back)")
	}
}

// m13(1): the DELETE cascade runs on the server-lifetime context (survives a
// client disconnect, cancels on shutdown) — NOT context.WithoutCancel, which
// stripped baseCancel and let a slow cascade write past db.Close().
func TestDeleteCascadeUsesShutdownCtx(t *testing.T) {
	asrc := readSource(t, "api.go")
	if !regexp.MustCompile(`shutdownCtx context\.Context`).MatchString(asrc) {
		t.Fatal("Server must carry a shutdownCtx context.Context field")
	}
	msrc := readSource(t, "main.go")
	if !regexp.MustCompile(`func newHTTPServer\(handler http\.Handler\) \(\*http\.Server, context\.Context, context\.CancelFunc\)`).MatchString(msrc) {
		t.Fatal("newHTTPServer must return the baseCtx (3-value) so runServer can wire Server.shutdownCtx")
	}
	if !regexp.MustCompile(`server\.shutdownCtx = baseCtx`).MatchString(msrc) {
		t.Fatal("runServer must set server.shutdownCtx = baseCtx")
	}
	ssrc := readSource(t, "api_sensors.go")
	if !regexp.MustCompile(`ctx := s\.shutdownCtx`).MatchString(ssrc) {
		t.Fatal("the DELETE cascade must run on s.shutdownCtx (survives client disconnect, cancels on shutdown)")
	}
	if regexp.MustCompile(`ctx := context\.WithoutCancel\(r\.Context\(\)\)`).MatchString(ssrc) {
		t.Fatal("the DELETE cascade must NOT use context.WithoutCancel(r.Context()) (it strips baseCancel)")
	}
}

// m13(2): the four batched-delete endpoints extend the 30s server WriteTimeout
// via SetWriteDeadline (a 1.7M-row wipe on slow storage can exceed 30s and
// drop the HTTP response).
func TestDeleteEndpointsExtendWriteDeadline(t *testing.T) {
	src := readSource(t, "api_sensors.go")
	n := len(regexp.MustCompile(`rc\.SetWriteDeadline\(time\.Now\(\)\.Add\(120 \* time\.Second\)\)`).FindAllString(src, -1))
	if n < 4 {
		t.Fatalf("the four batched-delete endpoints must extend the WriteTimeout (found %d SetWriteDeadline(120s) calls, want >= 4)", n)
	}
}

// ---- consolidated from batch4_n1_n10_test.go ----

// ---------- n1: RemoveUser delegates to the store's atomic check ----------

// TestFix_n1_RemoveUserDelegatesToStore pins that RemoveUser no longer runs a
// redundant non-atomic userExists pre-check (which failed OPEN on a DB error
// and masked a 500 as a 400 ErrLastUser). The store's atomic in-tx check is
// the single source of truth: last user -> ErrLastUser, missing user ->
// ErrUserNotFound.
func TestFix_n1_RemoveUserDelegatesToStore(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	ctx := context.Background()
	if err := a.AddUser(ctx, "u1", "longenoughpw"); err != nil {
		t.Fatal(err)
	}
	if err := a.AddUser(ctx, "u2", "longenoughpw"); err != nil {
		t.Fatal(err)
	}
	if err := a.RemoveUser(ctx, "u1"); err != nil {
		t.Fatalf("RemoveUser(u1): %v", err)
	}
	// Last remaining user: the store's atomic check must refuse with ErrLastUser.
	if err := a.RemoveUser(ctx, "u2"); !errors.Is(err, store.ErrLastUser) {
		t.Fatalf("RemoveUser(last) = %v, want store.ErrLastUser (not the old pre-check 400)", err)
	}
	// Missing user: the store's ErrUserNotFound, not a masked ErrLastUser.
	if err := a.RemoveUser(ctx, "ghost"); !errors.Is(err, store.ErrUserNotFound) {
		t.Fatalf("RemoveUser(ghost) = %v, want store.ErrUserNotFound", err)
	}
}

// ---------- n2: password checks — trim + rune-count min length ----------

// TestFix_n2_PasswordChecks pins: isCommonPassword trims surrounding spaces
// ("password " must be caught), and the min-length check counts RUNES, not
// UTF-8 bytes (a 7-rune multibyte password is rejected; an 8-rune one passes).
func TestFix_n2_PasswordChecks(t *testing.T) {
	if !isCommonPassword("password ") {
		t.Error(`isCommonPassword("password ") = false — must trim spaces before the blocklist lookup`)
	}
	if !isCommonPassword("  PASSWORD  ") {
		t.Error(`isCommonPassword("  PASSWORD  ") = false — must trim + casefold before lookup`)
	}

	db := newTestDB(t)
	a := NewAuthState(db)
	ctx := context.Background()
	// 8 runes, each 2 bytes (16 bytes total): must PASS min length (rune count).
	if err := a.AddUser(ctx, "u8", "éééééééé"); err != nil {
		t.Errorf("AddUser with an 8-rune (16-byte) password: %v — min length must count runes, not bytes", err)
	}
	// 7 runes: must be REJECTED (min 8 runes), even though it's 14 bytes.
	if err := a.AddUser(ctx, "u7", "ééééééé"); err == nil {
		t.Error("AddUser with a 7-rune password succeeded — min length must count runes (7 < 8)")
	}
}

// ---------- n4: expired session is deleted during re-validation ----------

// TestFix_n4_ExpiredSessionDeletedOnRevalidation pins the leak fix: a session
// that EXPIRES (not dropped) during the out-of-lock userExists re-validation
// query must be deleted from a.sessions, not leaked.
func TestFix_n4_ExpiredSessionDeletedOnRevalidation(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	ctx := context.Background()
	if err := a.AddUser(ctx, "u", "longenoughpw"); err != nil {
		t.Fatal(err)
	}
	tok, ok, _ := a.CreateSession(ctx, "u", "longenoughpw", false)
	if !ok {
		t.Fatal("CreateSession failed")
	}
	// The session must pass the FIRST expiry check, then expire during the
	// out-of-lock query. Give the first check 50ms; the query sleeps 200ms.
	a.mu.Lock()
	ss := a.sessions[tok]
	ss.expiry = time.Now().Add(50 * time.Millisecond)
	a.sessions[tok] = ss
	a.mu.Unlock()
	a.userOKCache = map[string]userOKEntry{} // force the re-validation query

	// M3 moved the re-validation query from existence to the hash seam;
	// the sleep stays inside whatever query the renewal path runs.
	orig := userHashQuery
	userHashQuery = func(as *AuthState, ctx context.Context, username string) (string, error) {
		time.Sleep(200 * time.Millisecond)
		return orig(as, ctx, username)
	}
	defer func() { userHashQuery = orig }()

	if _, ok, _, _, _ := a.SessionUserAndRenewal(context.Background(), tok, false); ok {
		t.Fatal("SessionUserAndRenewal succeeded on a session that expired during re-validation")
	}
	a.mu.Lock()
	_, leaked := a.sessions[tok]
	a.mu.Unlock()
	if leaked {
		t.Error("expired session leaked in a.sessions during re-validation (n4)")
	}
}

// ---------- n5: Enabled() rate-limits re-queries on sustained DB errors ----------

// TestFix_n5_EnabledRateLimitsOnSustainedError pins that a sustained COUNT(*)
// error re-queries at most once per TTL (the last-known value is kept and the
// TTL refreshed), not on every Enabled() call.
func TestFix_n5_EnabledRateLimitsOnSustainedError(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	ctx := context.Background()
	if err := a.AddUser(ctx, "u", "longenoughpw"); err != nil {
		t.Fatal(err)
	}
	a.Enabled() // prime the cache (enabled = true)

	calls := 0
	a.userCountFn = func() (int, error) { calls++; return 0, errors.New("database is locked") }
	// Expire the cache with a NON-zero (known-state) timestamp: a zero
	// timestamp would hit the fail-closed path (which sets enabledAt even
	// without the n5 fix). A stale non-zero timestamp is the sustained-error
	// case the fix targets.
	a.enabledMu.Lock()
	a.enabledAt = time.Now().Add(-3 * time.Second)
	a.enabledAtFast.Store(0)
	a.enabledMu.Unlock()

	a.Enabled() // 1st query: calls = 1, TTL refreshed on the error
	a.Enabled() // rate-limited: calls stays 1
	a.Enabled() // rate-limited: calls stays 1
	if calls != 1 {
		t.Errorf("Enabled() re-queried %d times on a sustained DB error — must be rate-limited to 1 per TTL", calls)
	}
	if !a.Enabled() {
		t.Error("Enabled() flipped to disabled on a sustained DB error — must keep the last-known state")
	}
}

// ---------- n6: GET /api/sensors/{id} excludes deleting sensors ----------

// TestFix_n6_ByIDGetExcludesDeleting pins that the by-id GET returns 404 for a
// state='deleting' sensor (matching the list GET), so an inspector polling
// mid-delete does not render the sensor as UP.
func TestFix_n6_ByIDGetExcludesDeleting(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	ts := httptest.NewServer(srv.Mux())
	defer ts.Close()
	id := "n6s"
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '10.0.0.1', 5, 1000, 25, 1, 5, 'deleting', 'up', '2026-01-01T00:00:00Z')`, id, "n6"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(ts.URL + "/api/sensors/" + id)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET /api/sensors/%s (state=deleting) = %d — want 404 (n6)", id, resp.StatusCode)
	}
}

// ---------- n7: optF.MarshalJSON guards NaN/Inf ----------

// TestFix_n7_OptFIsInf pins that a corrupt REAL (NaN / +/-Inf) in optF
// serializes to null, never to the invalid JSON tokens "NaN"/"+Inf".
func TestFix_n7_OptFIsInf(t *testing.T) {
	for _, v := range []optF{optF(math.Inf(1)), optF(math.Inf(-1)), optF(math.NaN())} {
		b, err := v.MarshalJSON()
		if err != nil {
			t.Fatalf("optF(%v).MarshalJSON: %v", v, err)
		}
		var out interface{}
		if err := json.Unmarshal(b, &out); err != nil {
			t.Errorf("optF(%v).MarshalJSON produced invalid JSON %q: %v", v, b, err)
		}
		if string(b) != "null" {
			t.Errorf("optF(%v).MarshalJSON = %q, want null", v, b)
		}
	}
}

// ---------- n8: deriveStatus guards down_after = 0 ----------

// TestFix_n8_DeriveStatusZeroDownAfterNotError pins that a hand-edited
// down_after = 0 row does not mark a SUCCEEDING newest probe (consec = 0) as
// "error" via 0 >= 0. The newest probe succeeds but the previous one was a
// loss, so the UP rule does not fire and the consec check is reached.
func TestFix_n8_DeriveStatusZeroDownAfterNotError(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	ctx := context.Background()
	id := "n8s"
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '10.0.0.1', 5, 1000, 25, 0, 5, 'active', 'up', '2026-01-01T00:00:00Z')`, id, "n8"); err != nil {
		t.Fatal(err)
	}
	var sk int64
	if err := db.QueryRow(`SELECT sk FROM sensors WHERE id = ?`, id).Scan(&sk); err != nil {
		t.Fatal(err)
	}
	// Older probe: loss (rtt NULL). Newer probe: success (rtt 10ms).
	if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES (?, 1000, NULL)`, sk); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES (?, 2000, 10)`, sk); err != nil {
		t.Fatal(err)
	}
	c := sensorConfig{id: id, sk: sk, downAfter: 0, lossWarn: 25}
	if got := pw.deriveStatus(ctx, c, "up"); got == "error" {
		t.Errorf("deriveStatus with down_after=0 and a succeeding newest probe = %q — must not be 'error' (n8: consec>0 guard)", got)
	}
}

// ---------- n9: alertTarget trims leading whitespace ----------

// TestFix_n9_AlertTargetTrimsWhitespace pins that a legacy whitespace-prefixed
// URL still has its userinfo stripped (authorityStart expects the scheme at
// offset 0).
func TestFix_n9_AlertTargetTrimsWhitespace(t *testing.T) {
	got := alertTarget("  https://user:pass@example.com/hook")
	if got != "https://example.com/hook" {
		t.Errorf("alertTarget(whitespace-prefixed URL) = %q, want %q (n9)", got, "https://example.com/hook")
	}
}

// ---------- n10: pingKey uses netip.Addr (no per-ping string alloc) ----------

// TestFix_n10_MkKeyUsesNetipAddr pins that mkKey normalizes the destination to
// a netip.Addr (comparable, allocation-free) so the pending map key works for
// v4 and v6 and is deterministic.
func TestFix_n10_MkKeyUsesNetipAddr(t *testing.T) {
	k := mkKey(1, net.ParseIP("10.0.0.1"))
	if k.dst != netip.MustParseAddr("10.0.0.1") {
		t.Errorf("mkKey(10.0.0.1).dst = %v, want netip 10.0.0.1", k.dst)
	}
	if k2 := mkKey(1, net.ParseIP("10.0.0.1")); k != k2 {
		t.Error("mkKey is not deterministic — the pending map key would break")
	}
	if k3 := mkKey(1, net.ParseIP("10.0.0.2")); k == k3 {
		t.Error("different destinations produced the same pingKey")
	}
}

// ---- consolidated from m11_latch_reset_test.go ----

// m11: the empty-fleet log latch resets when no window is active — a
// later empty-fleet window logs its own stand-by line instead of
// inheriting this window's silence.
// History: docs/DECISIONS.md -> m-batch-20261214-m11-latch-reset.
func TestM11LatchResetShape(t *testing.T) {
	src := readSource(t, "maint_sched.go")
	// Scope to schedReconcile's body: schedEnter has its own (legitimate)
	// latch reset, so a whole-file containment check cannot tell.
	i := strings.Index(src, "func (s *Server) schedReconcile")
	if i < 0 {
		t.Fatal("schedReconcile not found")
	}
	rest := src[i:]
	if j := strings.Index(rest[1:], "\nfunc "); j >= 0 {
		rest = rest[:j+1]
	}
	if !strings.Contains(rest, "s.schedNoSensorsLogged = false") {
		t.Fatal("schedReconcile never resets the empty-fleet log latch")
	}
}

// ---- consolidated from m1_bcrypt_sem_ctx_test.go ----

func TestM1CancelledCtxNeverAcquiresBcryptSem(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 20; i++ {
		if a.acquireBcryptSem(ctx) {
			t.Fatal("acquireBcryptSem took a slot on a cancelled ctx — the select race lets ~50% of disconnected clients pay a dummy KDF")
		}
	}
}

func TestM1CancelledCtxVerifyUserHashPaysNoKDF(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	if err := a.AddUser(context.Background(), "admin", "secretpw123"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 20; i++ {
		_, _, kdfRan := a.VerifyUser(ctx, "admin", "secretpw123")
		if kdfRan {
			t.Fatal("verifyUserHash ran the KDF on a cancelled ctx — kdfRan=true blocks the throttle refund")
		}
	}
}

// ---- consolidated from m4_dberr_log_test.go ----

func TestM4VerifyUserHashLogsRealDBErrors(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	buf := captureLogTo(t)
	db.Close() // every subsequent query fails with a real error
	a.verifyUserHash(context.Background(), "admin", "secretpw123")
	if !strings.Contains(buf.String(), "UserHashCtx") {
		t.Fatal("verifyUserHash swallowed a real DB error — no log, 401 + throttle penalty with zero operator visibility")
	}
}

func TestM4VerifyUserHashSilentOnNoRows(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	buf := captureLogTo(t)
	a.verifyUserHash(context.Background(), "nobody", "secretpw123")
	if strings.Contains(buf.String(), "UserHashCtx") {
		t.Fatal("unknown-user (ErrNoRows) logged — the equalization path must stay silent")
	}
}

// ---- consolidated from m6_latch_order_test.go ----

func TestM6LatchNeverShowsTornEnabledPair(t *testing.T) {
	for iter := 0; iter < 5; iter++ {
		dir := t.TempDir()
		path := filepath.Join(dir, "auth.db")
		db, err := store.NewStore(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.InitSchema(); err != nil {
			t.Fatal(err)
		}
		a := NewAuthState(db)
		if a.Enabled() {
			t.Fatal("Enabled before any user exists")
		}
		// Out-of-band first user (sibling handle): commits the user row
		// + auth_bootstrapped='1' WITHOUT touching a's cache — a's
		// Enabled() is now stale-false within the TTL.
		sibling, err := store.NewStore(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := (NewAuthState(sibling)).AddUser(context.Background(), "cliuser", "secretpw123"); err != nil {
			t.Fatal(err)
		}
		sibling.Close()

		// Widen the refresh window; the latching reader's refresh will
		// take 150 ms.
		a.userCountFn = func() (int, error) {
			time.Sleep(150 * time.Millisecond)
			return 1, nil
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			a.Bootstrapped()
		}()
		// Pure observation: wait for the flag, then read Enabled.
		deadline := time.Now().Add(2 * time.Second)
		for !a.bootstrapped.Load() {
			if time.Now().After(deadline) {
				t.Fatal("latch never fired")
			}
		}
		if a.Bootstrapped() && !a.Enabled() {
			db.Close()
			t.Fatalf("iteration %d: observed (Bootstrapped=true, Enabled=stale-false) — healthz leaks Version unauthenticated in that window", iter)
		}
		<-done
		db.Close()
	}
}

// ---- consolidated from m7_validate_first_test.go ----

func TestM7ValidateNewUserSentinels(t *testing.T) {
	if err := validateNewUser("admin", strings.Repeat("x", 73)); !errors.Is(err, errPasswordTooLong) {
		t.Fatalf(">72-byte password = %v, want errPasswordTooLong", err)
	}
	if err := validateNewUser("admin", "abc"); !errors.Is(err, errPasswordWeak) {
		t.Fatalf("short password = %v, want errPasswordWeak", err)
	}
	if err := validateNewUser("admin", "password"); !errors.Is(err, errPasswordCommon) {
		t.Fatalf("blocklisted password = %v, want errPasswordCommon", err)
	}
	if err := validateNewUser("bad name!", "secretpw123"); !errors.Is(err, errUsernameInvalid) {
		t.Fatalf("invalid username = %v, want errUsernameInvalid", err)
	}
	if err := validateNewUser("admin", "secretpw123"); err != nil {
		t.Fatalf("valid pair = %v, want nil", err)
	}
}

func TestM7HandlerValidatesBeforeReauth(t *testing.T) {
	src := readSource(t, "auth_handlers.go")
	i := strings.Index(src, "func (s *Server) handleAuthUsers(")
	if i < 0 {
		t.Fatal("handleAuthUsers not found (pin anchor drifted)")
	}
	end := strings.Index(src[i:], "\nfunc ")
	body := src[i : i+end]
	v := strings.Index(body, "validateNewUser(")
	k := strings.Index(body, "s.reauthCurrentPassword(")
	if v < 0 || k < 0 {
		t.Fatal("validateNewUser or reauthCurrentPassword missing from handleAuthUsers")
	}
	if v > k {
		t.Fatal("handleAuthUsers pays the reauth KDF BEFORE validating the new username/password")
	}
}

// ---- consolidated from n3_small_edges_test.go ----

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
	if _, err := a.SetUserPassword(t.Context(), "real.user", "         "); !errors.Is(err, errPasswordWeak) {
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
		if ok, _ := a.beginAttempt(key, ""); !ok {
			t.Fatalf("per-IP attempt %d should be admitted", i)
		}
	}
	if ok, _ := a.beginAttempt(key, ""); ok {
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
	body := mustFuncBody(t, src, "func (db *Store) ActiveSensorIDs(")
	if strings.Contains(body, "return ids, err") {
		t.Fatal("ActiveSensorIDs must return nil (not a partial set) on a scan error (N3)")
	}
}

// ---- consolidated from n3_throttle_nits_test.go ----

// Review n3: three throttle/middleware nits — parseTrustedProxies used
// net.ParseIP (rejecting bracketed IPv6), recordUserFail tallied fails
// against EXPIRED knownGood entries, and checkSameOrigin computed
// requestScheme three times per mutating request.
// History: docs/DECISIONS.md -> n-batch-20261214-n3-throttle-nits

func TestN3TrustedProxiesBracketedIPv6(t *testing.T) {
	got := parseTrustedProxies("127.0.0.1, [::1]")
	if len(got) != 2 {
		t.Fatalf("parseTrustedProxies: got %d networks, want 2 (bracketed IPv6 is a legal entry): %v", len(got), got)
	}
}

func TestN3RecordUserFailRespectsTTL(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "n3.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a := NewAuthState(db)
	a.ensureThrottleMaps()
	k := knownGoodKey("admin", "10.1.1.5")

	// EXPIRED entry: admission must NOT charge the exemption counter (the
	// pair is no longer exempt; the sweep owns the dead entry). m-7 moved
	// the charge from recordUserFail (post-KDF) to beginUserAttempt.
	a.loginThrottle.knownGood[k] = time.Now().Add(-2 * knownGoodTTL)
	if ok, _, kind := a.beginUserAttempt("admin", "10.1.1.5"); !ok || kind != 1 {
		t.Fatalf("expired known-good pair: admitted=%v kind=%d, want admitted kind=1 (normal reservation)", ok, kind)
	}
	if n := a.loginThrottle.knownGoodFails[k]; n != 0 {
		t.Errorf("admission charged %d against an EXPIRED knownGood entry, want 0 (n3)", n)
	}

	// LIVE entry (positive control): admission charges the exemption's
	// revocation counter pre-KDF (m-7).
	a.loginThrottle.knownGood[k] = time.Now()
	if ok, _, kind := a.beginUserAttempt("admin", "10.1.1.5"); !ok || kind != 2 {
		t.Fatalf("live known-good pair: admitted=%v kind=%d, want admitted kind=2", ok, kind)
	}
	if n := a.loginThrottle.knownGoodFails[k]; n != 1 {
		t.Errorf("admission charged %d against a LIVE entry, want 1", n)
	}
}

func TestN3RequestSchemeBoundOnce(t *testing.T) {
	src := readSource(t, "api_middleware.go")
	if !strings.Contains(src, "scheme := s.requestScheme(r)") {
		t.Fatal("checkSameOrigin no longer binds the scheme once (n3)")
	}
	if n := strings.Count(src, "s.requestScheme(r)"); n != 1 {
		t.Errorf("api_middleware.go calls requestScheme %d times, want exactly 1 (the binding) — the three compares must share one value (n3)", n)
	}
}

// ---- consolidated from auth_body_cap_test.go ----
func TestAuthCredentialHandlersRejectOverLimitBodies(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)
	srv := NewServer(db, pw)
	body := `{}` + strings.Repeat(" ", maxAuthBodyBytes)

	tests := []struct {
		name     string
		method   string
		path     string
		handler  func(http.ResponseWriter, *http.Request)
		userPath bool
	}{
		{name: "login", method: http.MethodPost, path: "/api/auth/login", handler: srv.handleAuthLogin},
		{name: "users", method: http.MethodPost, path: "/api/auth/users", handler: srv.handleAuthUsers},
		{name: "password", method: http.MethodPost, path: "/api/auth/users/alice/password", handler: srv.handleAuthUserPassword, userPath: true},
		{name: "delete", method: http.MethodDelete, path: "/api/auth/users/alice", handler: srv.handleAuthUserDelete},
		{name: "disable", method: http.MethodPost, path: "/api/auth/disable", handler: srv.handleAuthDisable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, strings.NewReader(body))
			if tt.userPath {
				// No session means caller==""; keep the path equal so the
				// handler reaches its decoder rather than returning 404.
				req.SetPathValue("username", "")
			}
			rec := httptest.NewRecorder()
			tt.handler(rec, req)
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("status = %d, want 413; body=%s", rec.Code, rec.Body.String())
			}
			want := fmt.Sprintf("limit %d", maxAuthBodyBytes)
			if !strings.Contains(rec.Body.String(), want) {
				t.Fatalf("body %q does not name the 4 KiB limit %q", rec.Body.String(), want)
			}
		})
	}
}

func TestAuthCredentialBodyCapSmallBodyControl(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)
	srv := NewServer(db, pw)
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	srv.handleAuthLogin(rec, req)
	if rec.Code == http.StatusRequestEntityTooLarge {
		t.Fatalf("small body was rejected by the cap: %d %s", rec.Code, rec.Body.String())
	}
}

// ---- consolidated from auth_knowngood_burst_test.go ----
func TestKnownGoodBurstStopsAtRevocationCap(t *testing.T) {
	oldCap := knownGoodRevokeFails
	knownGoodRevokeFails = 3
	t.Cleanup(func() { knownGoodRevokeFails = oldCap })

	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()
	const user, bucket = "admin", "10.9.9.9"
	k := knownGoodKey(user, bucket)
	a.loginThrottle.knownGood[k] = time.Now()
	a.loginThrottle.userLock[user] = time.Now().Add(time.Hour)

	const burst = 8
	start := make(chan struct{})
	kinds := make(chan int, burst)
	var wg sync.WaitGroup
	for i := 0; i < burst; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _, kind := a.beginUserAttempt(user, bucket)
			kinds <- kind
		}()
	}
	close(start)
	wg.Wait()
	close(kinds)

	counts := make(map[int]int)
	for kind := range kinds {
		counts[kind]++
	}
	if counts[2] != knownGoodRevokeFails {
		t.Fatalf("known-good admissions = %d, want %d (the revocation budget)", counts[2], knownGoodRevokeFails)
	}
	if counts[0] != burst-knownGoodRevokeFails {
		t.Fatalf("lockout refusals = %d, want %d; the burst bypassed the account lockout", counts[0], burst-knownGoodRevokeFails)
	}

	a.loginThrottle.Lock()
	charged := a.loginThrottle.knownGoodFails[k]
	_, live := a.loginThrottle.knownGood[k]
	a.loginThrottle.Unlock()
	if charged != knownGoodRevokeFails {
		t.Fatalf("knownGoodFails = %d, want exactly %d", charged, knownGoodRevokeFails)
	}
	if !live {
		t.Fatal("admission cap revoked the exemption before a failure was recorded")
	}
	a.recordUserFail(user, bucket)
	a.loginThrottle.Lock()
	_, live = a.loginThrottle.knownGood[k]
	a.loginThrottle.Unlock()
	if live {
		t.Fatal("recordUserFail did not revoke the exhausted exemption")
	}
}

// ---- consolidated from auth_m89_test.go ----
func TestM8LoginSuccessClearsOnlySuccessUserFails(t *testing.T) {
	a := &AuthState{}
	key := "10.0.0.1"
	for i := 0; i < loginFailMax-1; i++ {
		if ok, _ := a.beginAttempt(key, "admin"); !ok {
			t.Fatalf("attempt %d rejected early", i)
		}
	}
	a.loginSuccess("viewer", key) // bucket-sharer: a valid low-trust login
	// One more admin failure fills the bucket to loginFailMax (the new
	// shape kept the 6; the old shape wiped them and restarted at 1).
	a.beginAttempt(key, "admin")
	if ok, _ := a.beginAttempt(key, "admin"); ok {
		t.Fatal("the bucket-sharer bypassed the per-IP lockout: loginSuccess cleared another user's failures (M8)")
	}
}

// TestM8UserHourCapPrunesSprayBeforeWipe pins the hard-cap shape: the
// cap pass must prune the 1-hit spray entries FIRST and wipe only if
// still over — the unconditional wipe reset every real account's hourly
// budget mid-hour (the cap password_blocklist relies on as the binding
// runtime limit), once 131,073 spray entries arrived.
func TestM8UserHourCapPrunesSprayBeforeWipe(t *testing.T) {
	a := &AuthState{}
	origCap := throttleHardCap
	throttleHardCap = 5 // small cap: the map is over it; the prune must save it
	t.Cleanup(func() { throttleHardCap = origCap })
	a.loginThrottle.Lock()
	a.ensureThrottleMaps()
	a.loginThrottle.userHour["victim"] = &userHourBudget{start: time.Now(), count: 5}
	for i := 0; i < 10; i++ {
		a.loginThrottle.userHour[fmt.Sprintf("spray%d", i)] = &userHourBudget{start: time.Now(), count: 1}
	}
	a.loginThrottle.Unlock()

	a.beginAttempt("10.0.0.2", "x") // triggers the cap pass inside beginAttempt

	a.loginThrottle.Lock()
	victim := false
	for i := 0; i < 10; i++ {
		if _, still := a.loginThrottle.userHour[fmt.Sprintf("spray%d", i)]; still {
			t.Fatal("a 1-hit spray entry survived the prune — the cap wiped nothing and pruned nothing")
		}
		if b, ok := a.loginThrottle.userHour["victim"]; ok && b.count >= 5 {
			victim = true
		}
	}
	a.loginThrottle.Unlock()
	if !victim {
		t.Fatal("the hard-cap wipe reset a real account's hourly budget — the 1-hit spray prune is missing (M8)")
	}
}

// ---- m9: rotation hash binding + caches ----

// TestM9RotationBindsToCommittedHash pins the rotation gate: SetUserPassword
// returns the COMMITTED hash and RotateUserSessions fails closed when the
// row no longer carries it. An out-of-band delete+recreate (separate CLI
// process — invisible to removeGen) landing between the commit and the
// rotation must not mint a 30-day session bound to the replacement
// account's row.
func TestM9RotationBindsToCommittedHash(t *testing.T) {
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
	if committed == "" {
		t.Fatal("SetUserPassword returned an empty committed hash")
	}
	genBefore := a.removeGenSnapshot()

	// Out-of-band recreate: the row's hash moves under the handler.
	outBand, err := bcrypt.GenerateFromPassword([]byte("out-band-pw-123"), bcryptCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE users SET password_hash = ? WHERE username = 'alice'`, string(outBand)); err != nil {
		t.Fatal(err)
	}

	tok, err := a.RotateUserSessions("alice", false, genBefore, committed)
	if err == nil || tok != "" {
		t.Fatal("the rotation minted against a replaced hash — the fail-closed gate is missing (M9)")
	}
	a.mu.Lock()
	live := false
	for _, s := range a.sessions {
		if s.user == "alice" {
			live = true
		}
	}
	a.mu.Unlock()
	if live {
		t.Fatal("a session for alice survived the fail-closed rotation")
	}
}

// TestM9RejectPurgesCachesAndSiblings pins the reject purge: definitive
// SQLite proof that the identity is dead must drop EVERY session of the
// user (the presented token plus siblings minted under the dead identity)
// and the caches that would keep validating the dead account —
// userOKCache (the liveness fast path) and adminCache (IsAdmin never
// re-checks the row while the verdict is fresh). The old shape deleted
// only the presented token.
func TestM9RejectPurgesCachesAndSiblings(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	ctx := context.Background()
	if err := a.AddUserMode(ctx, "bob", "bob-long-pw-123", true); err != nil {
		t.Fatal(err)
	}
	tok1, ok, _ := a.CreateSession(ctx, "bob", "bob-long-pw-123", false)
	if !ok {
		t.Fatal("CreateSession(1)")
	}
	tok2, ok, _ := a.CreateSession(ctx, "bob", "bob-long-pw-123", false)
	if !ok {
		t.Fatal("CreateSession(2)")
	}
	// Prime the admin verdict cache (the old identity's admin true).
	if !a.IsAdmin(ctx, "bob") {
		t.Fatal("bob not admin")
	}

	// Out-of-band recreate: the row's hash moves — definitive proof the
	// presented identity is dead.
	outBand, err := bcrypt.GenerateFromPassword([]byte("out-band-pw-456"), bcryptCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE users SET password_hash = ? WHERE username = 'bob'`, string(outBand)); err != nil {
		t.Fatal(err)
	}

	if _, ok, _, _, _ := a.SessionUserAndRenewal(ctx, tok1, false); ok {
		t.Fatal("session survived the out-of-band recreate")
	}
	a.mu.Lock()
	_, cachedAdmin := a.adminCache["bob"]
	_, cachedOK := a.userOKCache["bob"]
	siblings := 0
	for _, s := range a.sessions {
		if s.user == "bob" {
			siblings++
		}
	}
	a.mu.Unlock()
	if cachedAdmin || cachedOK || siblings != 0 {
		t.Fatalf("reject purge incomplete (M9): adminCache=%v userOKCache=%v sibling sessions=%d", cachedAdmin, cachedOK, siblings)
	}
	_ = tok2
}

// TestM9CreateSessionEvictsAdminCache pins the mint-side eviction: a fresh
// login must not inherit a cached admin verdict. An admin deleted and
// recreated out-of-band as a NON-admin would ride the stale cached true
// for the whole userOKTTL window — granting the recreated account admin
// without re-checking the row.
func TestM9CreateSessionEvictsAdminCache(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	ctx := context.Background()
	if err := a.AddUserMode(ctx, "admin", "admin-long-pw", true); err != nil {
		t.Fatal(err)
	}
	if !a.IsAdmin(ctx, "admin") {
		t.Fatal("admin not admin") // primes adminCache[admin]=true
	}

	// Out-of-band: recreate the account as a NON-admin.
	if _, err := db.Exec(`DELETE FROM users WHERE username = 'admin'`); err != nil {
		t.Fatal(err)
	}
	outBand, err := bcrypt.GenerateFromPassword([]byte("recreated-pw"), bcryptCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO users (username, password_hash, is_admin, created_at) VALUES ('admin', ?, 0, '2026-01-01T00:00:00Z')`, string(outBand)); err != nil {
		t.Fatal(err)
	}

	// Re-login within the cache TTL: the fresh login must evict the old
	// verdict, not inherit it.
	if _, ok, _ := a.CreateSession(ctx, "admin", "recreated-pw", false); !ok {
		t.Fatal("recreated login failed")
	}
	if a.IsAdmin(ctx, "admin") {
		t.Fatal("the recreated non-admin inherited the cached admin verdict (M9)")
	}
}

// ---- consolidated from batch_q_auth_test.go ----
func TestAuthLoginBodyCap4KiB(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	// Auth-disabled state (bootstrapped install, zero users): the login
	// handler is live and its cap must fire before any throttle/KDF work.
	db.SetSetting("auth_bootstrapped", "1")

	// Valid JSON, ~5 KiB of padding — past the 4 KiB credential cap.
	pad := strings.Repeat("x", 5<<10)
	body := `{"username":"admin","password":"` + pad + `"}`
	resp, err := http.Post(httpSrv.URL+"/api/auth/login", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		Error string `json:"error"`
	}
	jsonDecode(t, resp, &out)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized login body: got %d, want 413 (m-7)", resp.StatusCode)
	}
	if !strings.Contains(strings.ToLower(out.Error), "too large") {
		t.Fatalf("oversized login body: error %q does not mention the size limit", out.Error)
	}

	// Positive control: a normal-sized body is NOT capped (it reaches the
	// handler's own logic — whatever the auth-disabled state answers, it
	// is not the 413).
	resp2, err := http.Post(httpSrv.URL+"/api/auth/login", "application/json",
		strings.NewReader(`{"username":"admin","password":"admin-long-pw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode == http.StatusRequestEntityTooLarge {
		t.Fatal("normal-sized login body was capped (m-7)")
	}
}

// ---- m-7: the known-good exemption counter is charged at ADMISSION ----

func TestKnownGoodChargeAtAdmission(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	a.ensureThrottleMaps()
	k := knownGoodKey("admin", "10.9.9.9")
	a.loginThrottle.knownGood[k] = time.Now()

	// Admission charges the revocation counter pre-KDF (kind 2).
	ok, _, kind := a.beginUserAttempt("admin", "10.9.9.9")
	if !ok || kind != 2 {
		t.Fatalf("known-good admission: admitted=%v kind=%d, want true/2 (m-7)", ok, kind)
	}
	if n := a.loginThrottle.knownGoodFails[k]; n != 1 {
		t.Fatalf("admission charged %d, want 1 (the pre-KDF reservation, m-7)", n)
	}
	// A KDF that never ran refunds the charge.
	a.refundUserAttempt("admin", "10.9.9.9", 2)
	if n := a.loginThrottle.knownGoodFails[k]; n != 0 {
		t.Fatalf("refund left %d, want 0", n)
	}
	// recordUserFail no longer increments — it only enforces revocation:
	// nine charges + a record leave the exemption live; the tenth revokes.
	for i := 0; i < 9; i++ {
		a.beginUserAttempt("admin", "10.9.9.9")
	}
	a.recordUserFail("admin", "10.9.9.9")
	if _, live := a.loginThrottle.knownGood[k]; !live {
		t.Fatal("exemption revoked below the threshold (recordUserFail still charges?)")
	}
	a.beginUserAttempt("admin", "10.9.9.9") // the 10th charge
	a.recordUserFail("admin", "10.9.9.9")
	if _, live := a.loginThrottle.knownGood[k]; live {
		t.Fatal("the 10th pre-KDF charge did not revoke the exemption")
	}
}

// ---- m-8: the unauthenticated bootstrap-race loser gets 401, not 403 ----

func TestAuthUsersUnauthenticatedLoserGets401(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	// Auth ENABLED (the race loser's world: the setup already landed).
	if err := a.AddUser(context.Background(), "admin", "admin-long-pw"); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db, NewProbeWorker(db))
	// Drive the handler directly with no caller: production's gate would
	// 401 earlier, but the handler-level shape is what the bootstrap race
	// flaked on (IsAdmin("") -> false -> 403).
	req := httptest.NewRequest(http.MethodPost, "/api/auth/users", strings.NewReader(`{}`))
	w := httptest.NewRecorder()
	srv.handleAuthUsers(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated caller: got %d, want 401 (m-8)", w.Code)
	}
}

// ---- m-8: unrelated rotations no longer cross-abort ----

func TestRotateUserSessionsIndependentUsers(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	ctx := context.Background()
	for _, u := range []string{"alice", "bob"} {
		if err := a.AddUser(ctx, u, u+"-long-pw"); err != nil {
			t.Fatal(err)
		}
	}
	// Both capture their pre-rotation generation.
	genA := a.removeGenSnapshot()
	genB := a.removeGenSnapshot()

	// bob rotates successfully.
	committedB, err := a.SetUserPassword(ctx, "bob", "bob-rotated-pw")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.RotateUserSessions("bob", false, genB, committedB); err != nil {
		t.Fatalf("bob's rotation failed: %v", err)
	}

	// alice rotates with her PRE-bob generation: m-8 — bob's success no
	// longer bumps the removal generation, so alice's rotation must commit
	// (the old shape cross-aborted: the generation changed -> alice's gate
	// aborted and deleted her sessions + credGen entry).
	committedA, err := a.SetUserPassword(ctx, "alice", "alice-rotated-pw")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := a.RotateUserSessions("alice", false, genA, committedA)
	if err != nil {
		t.Fatalf("unrelated rotation cross-aborted alice (m-8): %v", err)
	}
	if tok == "" {
		t.Fatal("alice's rotation minted an empty token")
	}
}

// ---- m-8: a vanished user on password change maps to 404, not 500 ----

func TestSetUserPasswordGoneMaps404(t *testing.T) {
	db := newTestDB(t)
	// The store sentinel exists and fires for a vanished user.
	if err := db.SetUserPasswordCtx(context.Background(), "ghost", "x"); !errors.Is(err, store.ErrUserNotFound) {
		t.Fatalf("want store.ErrUserNotFound, got %v", err)
	}
	// The handler maps it to 404 BEFORE the 500 fall-through.
	src := readSource(t, "auth_handlers.go")
	body := mustFuncBody(t, src, "func (s *Server) handleAuthUserPassword(")
	if !strings.Contains(body, "store.ErrUserNotFound") || !strings.Contains(body, "StatusNotFound") {
		t.Fatal("handleAuthUserPassword does not map store.ErrUserNotFound to 404 (m-8)")
	}
	if strings.Index(body, "store.ErrUserNotFound") > strings.Index(body, "respondInternal") {
		t.Fatal("the ErrUserNotFound arm must precede the 500 fall-through (m-8)")
	}
}
