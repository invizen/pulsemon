package main

// session_revoke_test.go — M3 pin: session validation binds to the
// MINT-TIME password hash, so an out-of-band delete+recreate (or CLI
// password change) revokes live sessions instead of riding the old
// existence-only COUNT(*) re-check.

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
