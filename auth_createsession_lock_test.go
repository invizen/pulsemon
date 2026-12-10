package main

import (
	"context"
	"testing"
	"time"
)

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
			t.Error("a.mu not acquirable while CreateSession's user-existence query runs — lock held across I/O")
		}
		return true
	}
	t.Cleanup(func() { userExistsQuery = restored })

	if _, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false); !ok {
		t.Fatal("CreateSession failed with the stubbed (positive) existence check")
	}
}

// TestCreateSessionUserGoneRejected: an existence check answering "gone"
// rejects the mint — no session token for a deleted user.
func TestCreateSessionUserGoneRejected(t *testing.T) {
	a, _ := newAuthSessionFixture(t)

	restored := userExistsQuery
	userExistsQuery = func(st *AuthState, ctx context.Context, u string) bool { return false }
	t.Cleanup(func() { userExistsQuery = restored })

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

	restored := userExistsQuery
	calls := 0
	userExistsQuery = func(st *AuthState, ctx context.Context, u string) bool {
		calls++
		if calls == 1 {
			st.dropUserSessions("admin") // the removal lands during the check
			return true
		}
		return false // re-check: the user is gone
	}
	t.Cleanup(func() { userExistsQuery = restored })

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

	restored := userExistsQuery
	calls := 0
	userExistsQuery = func(st *AuthState, ctx context.Context, u string) bool {
		calls++
		return true
	}
	t.Cleanup(func() { userExistsQuery = restored })

	if _, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false); !ok {
		t.Fatal("CreateSession failed")
	}
	if calls != 1 {
		t.Fatalf("userExistsQuery called %d times; want 1 on the no-removal path", calls)
	}
}
