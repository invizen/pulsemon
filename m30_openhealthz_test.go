package main

// Batch-7 m30: openHealthzDB collapsed EVERY open failure to nil — the
// CLI downgrade guard could not tell a missing DB (first-run shape,
// empty floor) from EACCES/SQLITE_BUSY/corruption, so a real error
// silently bypassed the anti-downgrade floor. The constructor now
// returns (db, error): only a genuinely missing file is (nil, nil);
// every other open error is (nil, err) and the guard fails closed.
// Probe-verified: modernc reports a missing DB as SQLITE_CANTOPEN, NOT
// os.ErrNotExist, so the missing case is decided by os.Stat on the path.
// History: docs/DECISIONS.md -> m-batch-20261214-m30-guardclosed.

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestM30MissingDBIsNilNil(t *testing.T) {
	t.Setenv("PULSEMON_DB", filepath.Join(t.TempDir(), "nope", "pulsemon.db"))
	db, err := openHealthzDB()
	if db != nil {
		t.Error("openHealthzDB returned a store for a missing DB — mode=ro must refuse to open (and create) it")
	}
	if err != nil {
		t.Errorf("openHealthzDB(missing) err = %v, want nil — the first-run shape is (nil, nil)", err)
	}
}

func TestM30RealOpenErrorFailsClosed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod-based EACCES fixture is POSIX-only (Windows CI leg)")
	}
	dir := t.TempDir()
	locked := filepath.Join(dir, "locked")
	if err := os.Mkdir(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	t.Setenv("PULSEMON_DB", filepath.Join(locked, "pulsemon.db"))
	db, err := openHealthzDB()
	if db != nil {
		t.Error("openHealthzDB returned a store against an unreadable dir")
	}
	if err == nil {
		t.Error("fail-open: a real open error (unreadable dir) collapsed to (nil, nil) — the downgrade guard would bypass the floor (m30)")
	}
}

func TestM30GuardFailsClosedInCLI(t *testing.T) {
	src := readSource(t, "update.go")
	if !strings.Contains(src, "dbErr != nil") || !strings.Contains(src, `uErr("downgrade guard: "`) {
		t.Error("the CLI downgrade guard no longer fails closed on a real openHealthzDB error (m30)")
	}
}
