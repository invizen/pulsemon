package main

// C2 pins: a login whose KDF races a delete+recreate of the username must
// NOT mint a session for the NEW account instance. The post-KDF hash
// re-check binds the mint to the exact password_hash verifyUserHash
// matched (bcrypt's random salt makes every recreate differ, even
// same-password and even out-of-band via the CLI); AddUserMode's
// monotonic credGen keeps a recreated name from reusing the captured
// generation (0). Positive controls prove the ordinary login and the
// post-recreate legitimate login still mint, so the pins cannot pass for
// the wrong reason (e.g. a hash re-check that rejects everything).

import (
	"context"
	"testing"

	"golang.org/x/crypto/bcrypt"
	"pulsemon/internal/store"
)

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
