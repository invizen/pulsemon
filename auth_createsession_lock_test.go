package main

import (
	"context"
	"testing"
	"time"
)

// M6 pins: CreateSession's live user-existence check runs OUTSIDE a.mu
// (no lock held across SQLite I/O on the mint path), and a concurrent
// RemoveUser landing in the query gap is caught by the removeGen
// re-check. History: docs/DECISIONS.md → createsession-userexists-out-of-lock.

// TestCreateSessionUserExistsRunsOutsideMu: while CreateSession's
// user-existence query is in flight, a.mu MUST be acquirable. Pre-fix the
// query ran under the lock, so a DB stall (busy_timeout 15s: VACUUM INTO,
// history wipes, slow SD card) blocked a.mu and stalled every concurrent
// authenticated request for the duration of one login.
func TestCreateSessionUserExistsRunsOutsideMu(t *testing.T) {
	a, _ := newAuthSessionFixture(t)

	restored := userExistsQuery
	userExistsQuery = func(st *AuthState, u string) bool {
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
	userExistsQuery = func(st *AuthState, u string) bool { return false }
	t.Cleanup(func() { userExistsQuery = restored })

	tok, ok, _ := a.CreateSession(context.Background(), "admin", "secretpw", false)
	if ok || tok != "" {
		t.Fatalf("CreateSession = %q, %v; want empty, false (user gone)", tok, ok)
	}
}

// TestCreateSessionRemoveDuringQueryRejected: a RemoveUser (via
// dropUserSessions) landing in the query gap bumps removeGen; the
// re-check must catch it. Pre-fix the single under-lock check had no gap
// to land in — and no re-check at all.
func TestCreateSessionRemoveDuringQueryRejected(t *testing.T) {
	a, _ := newAuthSessionFixture(t)

	restored := userExistsQuery
	calls := 0
	userExistsQuery = func(st *AuthState, u string) bool {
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
	if calls < 2 {
		t.Fatalf("userExistsQuery called %d times; want 2 (the removeGen re-check must fire)", calls)
	}
}

// TestCreateSessionNoRemoveOneCheck: positive control — with no
// concurrent removal the existence check runs exactly once (no redundant
// re-check on the common path).
func TestCreateSessionNoRemoveOneCheck(t *testing.T) {
	a, _ := newAuthSessionFixture(t)

	restored := userExistsQuery
	calls := 0
	userExistsQuery = func(st *AuthState, u string) bool {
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
