package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

type rotationResult struct {
	tok string
	err error
}

func TestRotateUserSessionsUnrelatedRemovalDoesNotAbort(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	ctx := context.Background()
	for _, u := range []string{"alice", "bob"} {
		if err := a.AddUser(ctx, u, u+"-long-pw"); err != nil {
			t.Fatal(err)
		}
	}
	committed, err := a.SetUserPassword(ctx, "alice", "alice-rotated-pw")
	if err != nil {
		t.Fatal(err)
	}

	oldMint := newSessionTokenFn
	started := make(chan struct{})
	release := make(chan struct{})
	newSessionTokenFn = func() (string, error) {
		close(started)
		<-release
		return oldMint()
	}
	t.Cleanup(func() { newSessionTokenFn = oldMint })

	result := make(chan rotationResult, 1)
	go func() {
		tok, err := a.RotateUserSessions("alice", false, 0, committed)
		result <- rotationResult{tok: tok, err: err}
	}()
	<-started
	if err := a.RemoveUser(ctx, "bob"); err != nil {
		t.Fatal(err)
	}
	close(release)

	select {
	case got := <-result:
		if got.err != nil || got.tok == "" {
			t.Fatalf("unrelated removal aborted alice rotation: tok=%q err=%v", got.tok, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("rotation did not finish after token release")
	}
	a.mu.Lock()
	rotations := len(a.rotations)
	a.mu.Unlock()
	if rotations != 0 {
		t.Fatalf("rotation state leaked after completion: %d entries", rotations)
	}
}

func TestRotateUserSessionsTargetRemovalAbortsWithoutExtraBump(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	ctx := context.Background()
	for _, u := range []string{"alice", "bob"} {
		if err := a.AddUser(ctx, u, u+"-long-pw"); err != nil {
			t.Fatal(err)
		}
	}
	committed, err := a.SetUserPassword(ctx, "alice", "alice-rotated-pw")
	if err != nil {
		t.Fatal(err)
	}

	oldMint := newSessionTokenFn
	started := make(chan struct{})
	release := make(chan struct{})
	newSessionTokenFn = func() (string, error) {
		close(started)
		<-release
		return oldMint()
	}
	t.Cleanup(func() { newSessionTokenFn = oldMint })

	result := make(chan rotationResult, 1)
	go func() {
		tok, err := a.RotateUserSessions("alice", false, 0, committed)
		result <- rotationResult{tok: tok, err: err}
	}()
	<-started
	if err := a.RemoveUser(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	removeBeforeAbort := a.removeGen
	a.mu.Unlock()
	close(release)

	select {
	case got := <-result:
		if !errors.Is(got.err, errUserChangedMidRotation) || got.tok != "" {
			t.Fatalf("target removal rotation = tok %q err %v, want errUserChangedMidRotation", got.tok, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("rotation did not finish after target removal")
	}
	a.mu.Lock()
	removeAfterAbort := a.removeGen
	_, rotations := a.rotations["alice"]
	_, credLeaked := a.credGen["alice"]
	a.mu.Unlock()
	if removeAfterAbort != removeBeforeAbort {
		t.Fatalf("abort bumped removeGen: before=%d after=%d", removeBeforeAbort, removeAfterAbort)
	}
	if rotations {
		t.Fatal("target rotation state was not cleaned up")
	}
	if credLeaked {
		t.Fatal("aborted rotation resurrected the removed user's credGen")
	}
}

func TestRotateHashMismatchPreservesCredentialGeneration(t *testing.T) {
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
	a.mu.Lock()
	credBefore := a.credGen["alice"]
	removeBefore := a.removeGen
	a.mu.Unlock()
	if _, err := a.SetUserPassword(ctx, "alice", "alice-new-pw"); err != nil {
		t.Fatal(err)
	}

	tok, err := a.RotateUserSessions("alice", false, 0, committed)
	if !errors.Is(err, errUserChangedMidRotation) || tok != "" {
		t.Fatalf("hash-mismatch rotation = tok %q err %v, want fail-closed error", tok, err)
	}
	a.mu.Lock()
	credAfter := a.credGen["alice"]
	removeAfter := a.removeGen
	a.mu.Unlock()
	if credAfter != credBefore {
		t.Fatalf("hash-mismatch abort changed credGen: before=%d after=%d", credBefore, credAfter)
	}
	if removeAfter != removeBefore {
		t.Fatalf("hash-mismatch abort changed removeGen: before=%d after=%d", removeBefore, removeAfter)
	}
}
