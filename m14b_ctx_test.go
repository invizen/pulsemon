package main

// m14b regression pins: request-context threading (external review [m14]
// item 5). The store grew *Ctx twins (the no-ctx forms delegate with a
// Background ctx for CLI/startup callers), and the request-path call
// chains thread r.Context() down to the DB: settingsPayload /
// validateSettingsPut (settings reads), SessionUser/SessionUserAndRenewal
// (session validation), IsAdmin (admin check), Disable (bulk user
// removal). A disconnecting client's context must abort that work — not
// silently continue on a hidden Background ctx.
//
// Probe-verified on the gate box (go1.27.4 + modernc): a PRE-cancelled
// ctx makes ExecContext/QueryContext/QueryRowContext return "context
// canceled" WITHOUT executing the statement; a racing cancel on a fast
// statement can complete with a nil error — so every pin below uses a
// pre-cancelled ctx.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestM14bSettingsPUTCancelledCtxFailsLoud: end-to-end contract — a PUT
// whose request ctx is already cancelled answers 500 and leaves the store
// untouched; the live-ctx control lands the save.
func TestM14bSettingsPUTCancelledCtxFailsLoud(t *testing.T) {
	srv, db := fixServerWithDB(t)
	if err := db.SetSetting("maintenance_mode", "false"); err != nil {
		t.Fatal(err)
	}
	seedActiveSensor(t, db, "edge", "edge-1") // the maintenance pre-check needs an active sensor

	rr := putSettingsCancelledCtx(t, srv, `{"maintenance_mode": true}`)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("PUT with cancelled request ctx: %d, want 500 (fail-loud): %s", rr.Code, rr.Body.String())
	}
	if got := db.GetSetting("maintenance_mode"); got != "false" {
		t.Errorf("maintenance_mode = %q after a cancelled PUT; want the seeded false — the save must not run on a hidden Background ctx", got)
	}

	if rr := putSettings(t, srv, `{"maintenance_mode": true}`); rr.Code != http.StatusOK {
		t.Fatalf("live-ctx PUT: %d, want 200: %s", rr.Code, rr.Body.String())
	}
	if got := db.GetSetting("maintenance_mode"); got == "false" {
		t.Error("maintenance_mode still false after a live PUT; want the save to land")
	}
}

// TestM14bValidateSettingsPutCancelledCtxFailsLoud: the pre-flight read
// itself is request-scoped — a cancelled ctx must fail the validation
// (ok=false), not silently validate against a Background read and hand a
// write to the (also-cancelled) transaction. This is the discriminator
// for the preflight thread vs the tx backstop: respondInternal's body is
// the same generic 500 for both failure sites, so the HTTP-level code
// cannot tell them apart — the ok return can.
func TestM14bValidateSettingsPutCancelledCtxFailsLoud(t *testing.T) {
	srv, db := fixServerWithDB(t)
	if err := db.SetSetting("maintenance_mode", "false"); err != nil {
		t.Fatal(err)
	}
	seedActiveSensor(t, db, "edge", "edge-2")

	var req settingsPutReq
	if err := json.Unmarshal([]byte(`{"maintenance_mode": true}`), &req); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reqCtx := httptest.NewRequest(http.MethodPut, "/api/settings", nil).WithContext(ctx)
	w := httptest.NewRecorder()
	if _, _, ok := srv.validateSettingsPut(w, reqCtx, &req); ok {
		t.Error("validateSettingsPut with a cancelled request ctx: ok=true; want fail-loud false — the pre-flight settings read must run under the request ctx")
	}
	if got := db.GetSetting("maintenance_mode"); got != "false" {
		t.Errorf("maintenance_mode = %q; want untouched false", got)
	}

	reqLive := httptest.NewRequest(http.MethodPut, "/api/settings", nil)
	wl := httptest.NewRecorder()
	if _, _, ok := srv.validateSettingsPut(wl, reqLive, &req); !ok {
		t.Errorf("live-ctx validateSettingsPut: ok=false (code %d: %s); want ok", wl.Code, wl.Body.String())
	}
}

// TestM14bStoreCtxTwinsAbortOnCancelledCtx: the store-level contract —
// the *Ctx twins abort on a cancelled ctx (no statement executes); the
// live ctx works; the no-ctx forms still delegate (CLI/startup callers).
func TestM14bStoreCtxTwinsAbortOnCancelledCtx(t *testing.T) {
	db := newTestDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := db.GetAllSettingsCtx(ctx); err == nil {
		t.Error("GetAllSettingsCtx with a cancelled ctx: nil error; want the read to abort")
	}
	if err := db.SetSettingCtx(ctx, "m14b_probe", "1"); err == nil {
		t.Error("SetSettingCtx with a cancelled ctx: nil error; want the write to abort")
	}
	if got := db.GetSetting("m14b_probe"); got != "" {
		t.Errorf("m14b_probe = %q — the cancelled write must not land", got)
	}

	if _, err := db.GetAllSettingsCtx(context.Background()); err != nil {
		t.Errorf("GetAllSettingsCtx(live): %v", err)
	}
	if err := db.SetSettingCtx(context.Background(), "m14b_probe", "1"); err != nil {
		t.Errorf("SetSettingCtx(live): %v", err)
	}
	if err := db.SetSetting("m14b_probe_delegated", "1"); err != nil {
		t.Errorf("SetSetting (no-ctx delegation): %v", err)
	}
	if got := db.GetSetting("m14b_probe_delegated"); got != "1" {
		t.Errorf("m14b_probe_delegated = %q; want 1 — the delegated no-ctx write must still land", got)
	}
}

// TestM14bSessionUserThreadsRequestCtx: the session-validation seam
// receives the CALLER's ctx (a cancelled one), not a hidden Background —
// the counting stub sees ctx.Err() == context.Canceled; the live control
// sees nil.
func TestM14bSessionUserThreadsRequestCtx(t *testing.T) {
	a, tok := newAuthSessionFixture(t)

	var seenErr error
	var seenCalls int
	orig := userExistsQuery
	userExistsQuery = func(as *AuthState, ctx context.Context, username string) bool {
		seenCalls++
		seenErr = ctx.Err()
		return true
	}
	t.Cleanup(func() { userExistsQuery = orig })

	expireUserOKCache(a, "admin")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.SessionUser(ctx, tok)
	if seenCalls == 0 {
		t.Fatal("userExistsQuery seam never reached — the cache-expiry fixture is stale")
	}
	if seenErr != context.Canceled {
		t.Errorf("userExistsQuery saw ctx.Err() = %v; want context.Canceled — SessionUser must thread the caller's ctx to the DB seam", seenErr)
	}

	// Live control: re-expire, run with a live ctx — the seam must see nil.
	expireUserOKCache(a, "admin")
	seenErr = nil
	seenCalls = 0
	a.SessionUser(context.Background(), tok)
	if seenCalls == 0 {
		t.Fatal("live-ctx arm never reached the seam")
	}
	if seenErr != nil {
		t.Errorf("live-ctx arm: seam saw ctx.Err() = %v; want nil", seenErr)
	}
}

// TestM14bIsAdminCancelledCtxFailsClosed: the admin check runs under the
// caller's ctx and fails CLOSED on a cancelled (or otherwise errored)
// read — a disconnected client must never be served an admin answer from
// a dead connection.
func TestM14bIsAdminCancelledCtxFailsClosed(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`INSERT INTO users (username, password_hash, created_at, is_admin) VALUES ('alice', 'x', '2026-01-01T00:00:00Z', 1)`); err != nil {
		t.Fatalf("seed alice: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a := NewAuthState(db)
	if a.IsAdmin(ctx, "alice") {
		t.Error("IsAdmin with a cancelled ctx = true; want false (fail closed on the cancelled read)")
	}
	// Positive control: a fresh state (no cached answer) with a live ctx.
	b := NewAuthState(db)
	if !b.IsAdmin(context.Background(), "alice") {
		t.Error("IsAdmin(live) = false for a seeded admin; want true")
	}
}

// TestM14bDisableCancelledCtxFailsLoud: bulk user removal runs under the
// caller's ctx — a cancelled ctx errors out and leaves the users in
// place; the live control removes them.
func TestM14bDisableCancelledCtxFailsLoud(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`INSERT INTO users (username, password_hash, created_at, is_admin) VALUES ('admin', 'x', '2026-01-01T00:00:00Z', 1)`); err != nil {
		t.Fatalf("seed admin: %v", err)
	}
	a := NewAuthState(db)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := a.Disable(ctx); err == nil {
		t.Error("Disable with a cancelled ctx: nil error; want the cancelled removal to fail")
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("users = %d after a cancelled Disable; want 1 — the removal must not run on a hidden Background ctx", n)
	}

	if err := a.Disable(context.Background()); err != nil {
		t.Fatalf("live-ctx Disable: %v", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("users = %d after live Disable; want 0", n)
	}
}

// TestM14bSessionValidationCancelledCtxDoesNotStampCache: R1-followup2
// concern 7 — userExists FAILS OPEN on a cancelled-ctx read error, and
// that fail-open must not become a cache verdict: a pre-cancelled (or
// mid-query-cancelled) request ctx gets not-ok WITHOUT stamping
// userOKCache, WITHOUT sliding the session, and WITHOUT dropping the
// session (a disconnect is not an account deletion). The live control
// validates and stamps.
func TestM14bSessionValidationCancelledCtxDoesNotStampCache(t *testing.T) {
	a, tok := newAuthSessionFixture(t)
	expireUserOKCache(a, "admin") // force the live re-query path

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if u, ok := a.SessionUser(ctx, tok); ok {
		t.Errorf("SessionUser with a pre-cancelled ctx = (%q, true); want not-ok — a dead request ctx must not ride userExists' fail-open", u)
	}
	a.mu.Lock()
	_, stamped := a.userOKCache["admin"]
	_, live := a.sessions[tok]
	a.mu.Unlock()
	if stamped {
		t.Error("userOKCache[admin] was stamped on a cancelled-ctx validation; want untouched — fail-open on a dead ctx is not a verdict")
	}
	if !live {
		t.Error("session dropped on a cancelled-ctx validation; want alive — a client disconnect must not kill the session")
	}

	// Live control: the same session validates and stamps the cache.
	if _, ok := a.SessionUser(context.Background(), tok); !ok {
		t.Fatal("live-ctx SessionUser = not-ok; want ok")
	}
	a.mu.Lock()
	_, stamped = a.userOKCache["admin"]
	a.mu.Unlock()
	if !stamped {
		t.Error("userOKCache[admin] not stamped after a live-ctx validation; want stamped")
	}
}

// TestM14bUserHashMatchesCancelledCtxFailsClosed: the post-KDF hash
// re-check runs under the caller's ctx and fails CLOSED on a cancelled
// read — minting on an unverifiable row is the escalation this prevents.
// Sabotage-extension vector (R1-followup2 concern 7): reverting
// userHashMatches to a Background QueryRow keeps the query succeeding on
// a dead ctx — this pin catches it.
func TestM14bUserHashMatchesCancelledCtxFailsClosed(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`INSERT INTO users (username, password_hash, created_at, is_admin) VALUES ('alice', 'hash-1', '2026-01-01T00:00:00Z', 0)`); err != nil {
		t.Fatalf("seed alice: %v", err)
	}
	a := NewAuthState(db)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if a.userHashMatches(ctx, "alice", "hash-1") {
		t.Error("userHashMatches with a cancelled ctx = true for a MATCHING hash; want false (fail closed — the re-check must run under the request ctx)")
	}
	if !a.userHashMatches(context.Background(), "alice", "hash-1") {
		t.Error("live-ctx userHashMatches = false for a matching hash; want true")
	}
}

// TestM14bSetUserPasswordCtxCancelledCtxFailsLoud: the password write
// runs under the caller's ctx — a cancelled ctx errors and leaves the
// stored hash untouched; the live control lands. Sabotage-extension
// vector (R1-followup2 concern 7): reverting the twin to a Background
// Exec lets the cancelled write land.
func TestM14bSetUserPasswordCtxCancelledCtxFailsLoud(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`INSERT INTO users (username, password_hash, created_at, is_admin) VALUES ('alice', 'hash-old', '2026-01-01T00:00:00Z', 0)`); err != nil {
		t.Fatalf("seed alice: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := db.SetUserPasswordCtx(ctx, "alice", "hash-new"); err == nil {
		t.Error("SetUserPasswordCtx with a cancelled ctx: nil error; want the write to abort")
	}
	if got, _ := db.UserHash("alice"); got != "hash-old" {
		t.Errorf("password_hash = %q after a cancelled SetUserPasswordCtx; want hash-old — the write must not run on a hidden Background ctx", got)
	}
	if err := db.SetUserPasswordCtx(context.Background(), "alice", "hash-new"); err != nil {
		t.Fatalf("live SetUserPasswordCtx: %v", err)
	}
	if got, _ := db.UserHash("alice"); got != "hash-new" {
		t.Errorf("password_hash = %q after a live SetUserPasswordCtx; want hash-new", got)
	}
}

// TestM14bUserHashCtxCancelledCtxAborts: the login-path hash read runs
// under the caller's ctx — a cancelled ctx errors with an empty hash.
// Sabotage-extension vector (R1-followup2 concern 7): reverting the
// twin to a Background QueryRow returns the hash on a dead ctx.
func TestM14bUserHashCtxCancelledCtxAborts(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`INSERT INTO users (username, password_hash, created_at, is_admin) VALUES ('alice', 'hash-1', '2026-01-01T00:00:00Z', 0)`); err != nil {
		t.Fatalf("seed alice: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h, err := db.UserHashCtx(ctx, "alice")
	if err == nil {
		t.Errorf("UserHashCtx with a cancelled ctx: nil error (hash %q); want the read to abort", h)
	}
	if h != "" {
		t.Errorf("UserHashCtx returned %q on a cancelled ctx; want empty", h)
	}
	h2, err := db.UserHashCtx(context.Background(), "alice")
	if err != nil || h2 != "hash-1" {
		t.Errorf("live UserHashCtx = (%q, %v); want (hash-1, nil)", h2, err)
	}
}
