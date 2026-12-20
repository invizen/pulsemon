package main

// Batch-Q auth pins (m7, m8): the 4 KiB credential-body cap, the pre-KDF
// known-good charge, the bootstrap-race 401, rotation independence, and
// the vanished-user 404. Each pin reds on its own assertion when the fix
// is reverted.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pulsemon/internal/store"
)

// ---- m-7: credential endpoints cap the body at 4 KiB before decoding ----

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
