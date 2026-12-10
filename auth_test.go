package main

import (
	"context"

	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
	"pulsemon/internal/store"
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
	a.loginThrottle.fails["stale"] = []time.Time{now.Add(-2 * loginFailWindow)}
	// recent: a failure within the window → kept.
	a.loginThrottle.fails["recent"] = []time.Time{now.Add(-time.Second)}
	// locked: stale failures but an active (unexpired) lockout → kept.
	a.loginThrottle.fails["locked"] = []time.Time{now.Add(-2 * loginFailWindow)}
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
		a.loginThrottle.fails[fmt.Sprintf("ip%d", i)] = []time.Time{now.Add(-time.Second)}
	}
	// Seed the per-username maps with ACTIVE state (an in-flight attack).
	a.loginThrottle.userFails["admin"] = []time.Time{now.Add(-time.Second)}
	a.loginThrottle.userLock["admin"] = now.Add(loginLockout)
	a.loginThrottle.userHour["admin"] = &userHourBudget{start: now, count: 29}
	a.loginThrottle.knownGood[knownGoodKey("admin", "10.1.1.5")] = now

	// Force the sweep to run on the next beginAttempt.
	a.loginThrottle.nextSweep = time.Time{}

	// beginAttempt triggers the sweep + hard-cap wipe, then counts the new IP.
	ok, _ := a.beginAttempt("newip")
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
	a.loginThrottle.fails["ip1"] = []time.Time{now.Add(-time.Second)}
	// …and a userFails map past it, holding STALE entries (outside the
	// 60s window, no lockout) that only a sweep can prune.
	for i := 0; i < 4; i++ {
		a.loginThrottle.userFails[fmt.Sprintf("u%d", i)] = []time.Time{now.Add(-2 * loginFailWindow)}
	}
	a.loginThrottle.nextSweep = time.Time{}

	if ok, _ := a.beginAttempt("ip2"); !ok {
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
	a.loginThrottle.fails["ip1"] = []time.Time{now.Add(-time.Second)}
	// 5 userFails entries past the cap (3), all IN-WINDOW: a sweep prunes
	// nothing, only the wipe can bound this.
	for i := 0; i < 5; i++ {
		a.loginThrottle.userFails[fmt.Sprintf("u%d", i)] = []time.Time{now.Add(-time.Second)}
	}
	a.loginThrottle.nextSweep = time.Time{}

	if ok, _ := a.beginAttempt("ip2"); !ok {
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
	if err := a.SetUserPassword(context.Background(), "semuser", "newpassword-1"); err != nil {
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
	if err := a.SetUserPassword(ctx, "semuser", "newpassword-2"); !errors.Is(err, context.Canceled) {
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
	if err := srv.auth.SetUserPassword(context.Background(), "admin", long); !errors.Is(err, errPasswordTooLong) {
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
	a.loginThrottle.fails["ip1"] = []time.Time{now.Add(-time.Second)}
	// …and a knownGood map past it, holding EXPIRED entries (older than
	// knownGoodTTL, no lockout) that only a sweep can prune.
	for i := 0; i < 4; i++ {
		a.loginThrottle.knownGood[fmt.Sprintf("2001:db8::%x", i)] = now.Add(-2 * knownGoodTTL)
	}
	a.loginThrottle.nextSweep = time.Time{}

	if ok, _ := a.beginAttempt("ip2"); !ok {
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
	a.loginThrottle.fails["ip1"] = []time.Time{now.Add(-time.Second)}
	// 5 knownGood entries past the cap (3), all FRESH: a sweep prunes
	// nothing, only the wipe can bound this.
	for i := 0; i < 5; i++ {
		a.loginThrottle.knownGood[fmt.Sprintf("2001:db8::%x", i)] = now
	}
	a.loginThrottle.nextSweep = time.Time{}

	if ok, _ := a.beginAttempt("ip2"); !ok {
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
//     oversized → 400 (guard runs before the store) while a normal login
//     → 401 (proves the normal path reaches the store; the asymmetry is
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
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "username exceeds") {
		t.Fatalf("1 MiB username: %d %s, want 400 username-exceeds (rejected before DB/KDF)", resp.StatusCode, body)
	}
	resp = post(`{"username":"admin","password":"`+big+`"}`, "203.0.113.50")
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "password exceeds 72 bytes") {
		t.Fatalf("1 MiB password: %d %s, want 400 password-exceeds", resp.StatusCode, body)
	}

	// Uncharged: more oversized attempts than the whole IP budget must
	// never tip into 429 — they are validation, not credential attempts.
	for i := 0; i < loginFailMax+2; i++ {
		resp = post(`{"username":"`+big+`","password":"pw"}`, "203.0.113.50")
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("oversized attempt %d: %d, want 400 (oversized rejects must not charge the throttle)", i, resp.StatusCode)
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

	// No DB touch: drop the users table; oversized stays 400 (guard runs
	// before the store), the normal path answers 401 via the store-failure
	// swallow — a post-store guard would let the oversized request hit the same
	// table and also answer 401, failing this pin.
	if _, err := db.Exec(`DROP TABLE users`); err != nil {
		t.Fatal(err)
	}
	resp = post(`{"username":"`+big+`","password":"pw"}`, "203.0.113.52")
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized login with users table dropped: %d, want 400 (the guard must run before ANY DB work)", resp.StatusCode)
	}
	resp = post(`{"username":"admin","password":"secretpw"}`, "203.0.113.52")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("normal login with users table dropped: %d, want 401 (sanity: the normal path reaches the store)", resp.StatusCode)
	}
}
