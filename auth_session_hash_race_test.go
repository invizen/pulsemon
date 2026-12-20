package main

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

func newSessionHashRaceFixture(t *testing.T) (*AuthState, string, string) {
	t.Helper()
	a := NewAuthState(newTestDB(t))
	now := time.Now()
	a.sessions["stale-token"] = authSession{user: "alice", expiry: now.Add(time.Hour), created: now, cookieIssued: now, passwordHash: "hash-old"}
	a.sessions["current-token"] = authSession{user: "alice", expiry: now.Add(time.Hour), created: now, cookieIssued: now, passwordHash: "hash-new"}
	a.userOKCache["alice"] = userOKEntry{at: now.Add(-userOKTTL), hash: "hash-old"}
	a.adminCache["alice"] = adminEntry{at: now, admin: true}
	a.removeGen = 7
	a.credGen["alice"] = 4
	a.adminCacheGen = 2
	return a, "stale-token", "current-token"
}

// TestSessionHashMismatchPreservesCurrentSessions pins the scoped side of
// the hash-binding revocation: a stale poll must not delete sessions minted
// under the current hash or cross-abort rotation state.
func TestSessionHashMismatchPreservesCurrentSessions(t *testing.T) {
	a, stale, current := newSessionHashRaceFixture(t)
	oldQuery := userHashQuery
	userHashQuery = func(*AuthState, context.Context, string) (string, error) {
		return "hash-new", nil
	}
	t.Cleanup(func() { userHashQuery = oldQuery })

	if user, ok, _, _, _ := a.SessionUserAndRenewal(context.Background(), stale, false); ok || user != "" {
		t.Fatalf("stale session validated: user=%q ok=%v", user, ok)
	}

	a.mu.Lock()
	_, staleLive := a.sessions[stale]
	currentSession, currentLive := a.sessions[current]
	removeGen := a.removeGen
	credGen := a.credGen["alice"]
	_, userOKLive := a.userOKCache["alice"]
	_, adminLive := a.adminCache["alice"]
	adminGen := a.adminCacheGen
	a.mu.Unlock()
	if staleLive {
		t.Fatal("stale-hash session survived its mismatch")
	}
	if !currentLive || currentSession.passwordHash != "hash-new" {
		t.Fatal("hash mismatch deleted the newly minted current-hash session")
	}
	if removeGen != 7 || credGen != 4 {
		t.Fatalf("hash mismatch changed rotation generations: removeGen=%d credGen=%d", removeGen, credGen)
	}
	if userOKLive || adminLive || adminGen != 3 {
		t.Fatal("hash mismatch did not invalidate only the stale caches")
	}

	if user, ok, _, _, _ := a.SessionUserAndRenewal(context.Background(), current, false); !ok || user != "alice" {
		t.Fatalf("current-hash session is no longer valid: user=%q ok=%v", user, ok)
	}
}

// TestSessionAccountGoneStillWipesUserSessions is the positive control for
// the blanket revocation: only a missing account gets removeGen/credGen
// semantics and deletion of every session belonging to that user.
func TestSessionAccountGoneStillWipesUserSessions(t *testing.T) {
	a, stale, current := newSessionHashRaceFixture(t)
	now := time.Now()
	a.sessions["other-user"] = authSession{user: "bob", expiry: now.Add(time.Hour), created: now, cookieIssued: now, passwordHash: "hash-new"}
	oldQuery := userHashQuery
	userHashQuery = func(*AuthState, context.Context, string) (string, error) {
		return "", sql.ErrNoRows
	}
	t.Cleanup(func() { userHashQuery = oldQuery })

	if user, ok, _, _, _ := a.SessionUserAndRenewal(context.Background(), stale, false); ok || user != "" {
		t.Fatalf("missing-account session validated: user=%q ok=%v", user, ok)
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	for _, tok := range []string{stale, current} {
		if _, live := a.sessions[tok]; live {
			t.Fatalf("missing account left session %s live", tok)
		}
	}
	if _, live := a.sessions["other-user"]; !live {
		t.Fatal("missing account deleted another user's session")
	}
	if a.removeGen != 8 {
		t.Fatalf("missing-account removeGen = %d, want 8", a.removeGen)
	}
	if _, ok := a.credGen["alice"]; ok {
		t.Fatal("missing account left credGen behind")
	}
	if _, ok := a.userOKCache["alice"]; ok {
		t.Fatal("missing account left userOKCache behind")
	}
	if _, ok := a.adminCache["alice"]; ok || a.adminCacheGen != 3 {
		t.Fatal("missing account did not invalidate the admin cache")
	}
}
