package main

// R1 follow-up nit (on 8090b4f): the Windows rollbackSelf shape (set
// aside -> prev->exe -> put-back-on-failure) was source-shape-only —
// the pure os.Rename body could not execute on the Linux gate box. The
// renameFn seam (rollbackSelfSetAside, update_rollback_putback.go) lets
// these tests drive the path BEHAVIORALLY: a failed prev->exe rename
// must put the set-aside image back so the rollback failure never
// leaves the exe path missing.

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestR1RollbackSelfSetAsidePutsBackWhenPrevRenameFails(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pulsemon")
	prev := exe + ".prev"
	if err := os.WriteFile(exe, []byte("CURRENT"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prev, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}

	var calls [][2]string
	renameFn := func(from, to string) error {
		calls = append(calls, [2]string{from, to})
		if from == prev { // the mapped-image shape: prev->exe fails
			return errors.New("ERROR_USER_MAPPED_FILE")
		}
		return os.Rename(from, to)
	}
	err := rollbackSelfSetAside(exe, renameFn)
	if err == nil {
		t.Fatal("a prev->exe failure must fail the rollback")
	}
	// Call order: set aside, prev->exe (fails), put-back.
	want := [][2]string{{exe, exe + ".old"}, {prev, exe}, {exe + ".old", exe}}
	if len(calls) != 3 || calls[0] != want[0] || calls[1] != want[1] || calls[2] != want[2] {
		t.Fatalf("rename calls = %v, want %v (set aside, prev->exe, put-back)", calls, want)
	}
	b, _ := os.ReadFile(exe)
	if string(b) != "CURRENT" {
		t.Errorf("exe = %q, want CURRENT — the set-aside image must be put back (a failed rollback never leaves the exe path missing or holding the wrong binary)", b)
	}
}

func TestR1RollbackSelfSetAsideSucceeds(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pulsemon")
	prev := exe + ".prev"
	if err := os.WriteFile(exe, []byte("CURRENT"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prev, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := rollbackSelfSetAside(exe, os.Rename); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(exe)
	if string(b) != "OLD" {
		t.Errorf("exe = %q, want OLD (rolled back)", b)
	}
	if _, err := os.Stat(exe + ".old"); err != nil {
		t.Errorf("the set-aside image must remain at %s.old for cleanupStaleBinary (stat: %v)", exe, err)
	}
}
