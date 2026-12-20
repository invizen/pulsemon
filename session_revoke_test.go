package main

// session_revoke_test.go — session-revocation pins: M3 (validation binds
// to the MINT-TIME password hash) and M4 (the rotation aborts when the
// account changes mid-flight).

import (
	"context"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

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
