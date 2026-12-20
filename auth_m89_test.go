package main

import (
	"context"
	"fmt"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// ---- m8: throttle scope ----

// TestM8LoginSuccessClearsOnlySuccessUserFails pins the bucket-sharer
// bypass: a valid low-trust login on a shared IP bucket (NAT / bridge /
// VPN collapse) must NOT clear ANOTHER account's failure debt. The old
// whole-bucket wipe let an attacker interleave guesses against a
// high-value account with a valid viewer login and reset the per-IP
// lockout counter every cycle — the bucket never reached the cap.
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
