// M6 regression pins: a session mint that races a password change, user
// removal, or Disable() must be aborted, and the drop/disable paths must
// evict the existence cache + bump the generations CreateSession gates on.
//
// The createSessionPostVerifyHook seam fires in CreateSession right after
// the generation capture and VerifyUser, before the mint gate — exactly the
// capture->mint window the finding targets. Each test lands a concurrent
// drop/password-change there via the hook and asserts the mint is refused.
package main

import (
	"context"
	"testing"
	"time"
)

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

// dropUserSessionsExcept (the password-change drop) must bump removeGen AND
// this user's credGen, and evict the existence-cache entry.
func TestDropUserSessionsExceptBumpsGensAndEvictsCache(t *testing.T) {
	a := m6NewAuth(t)
	a.mu.Lock()
	genBefore := a.removeGen
	credBefore := a.credGen["admin"]
	a.mu.Unlock()

	a.userOKCache["admin"] = time.Now() // seed a fresh cache entry
	a.dropUserSessionsExcept("admin", "")

	a.mu.Lock()
	genAfter := a.removeGen
	credAfter := a.credGen["admin"]
	_, cacheHit := a.userOKCache["admin"]
	a.mu.Unlock()

	if genAfter != genBefore+1 {
		t.Fatalf("removeGen = %d, want %d (a password change must bump it)", genAfter, genBefore+1)
	}
	if credAfter != credBefore+1 {
		t.Fatalf("credGen[admin] = %d, want %d (a password change must bump it)", credAfter, credBefore+1)
	}
	if cacheHit {
		t.Fatal("userOKCache[admin] still present after dropUserSessionsExcept (must be evicted)")
	}
}

// Disable() must bump removeGen and evict every existence-cache + credGen
// entry.
func TestDisableBumpsGenAndEvictsCache(t *testing.T) {
	a := m6NewAuth(t)
	a.userOKCache["admin"] = time.Now()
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
