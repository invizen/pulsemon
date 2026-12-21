package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"pulsemon/internal/store"
)

// TestAuthUserRejectsInvalidArgsBeforeDBOpen pins M10's validation boundary:
// every malformed invocation returns usage without creating a DB or sidecars.
func TestAuthUserRejectsInvalidArgsBeforeDBOpen(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{name: "unknown action", args: []string{"bogus"}},
		{name: "add missing user", args: []string{"add"}},
		{name: "add ambiguous password", args: []string{"add", "alice", "secret", "--password-stdin"}},
		{name: "remove missing user", args: []string{"remove"}},
		{name: "remove extra arg", args: []string{"remove", "alice", "extra"}},
		{name: "list extra arg", args: []string{"list", "extra"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "auth.db")
			t.Setenv("PULSEMON_DB", path)
			stubUnitEnvBus(t, "")
			if k := dispatch(append([]string{"pulsemon", "auth-user"}, tc.args...)); k != dExit2 {
				t.Fatalf("dispatch(%v) = %v, want dExit2", tc.args, k)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("invalid invocation created DB %s (stat err = %v)", path, err)
			}
			for _, suffix := range []string{"-wal", "-shm"} {
				if _, err := os.Stat(path + suffix); !os.IsNotExist(err) {
					t.Fatalf("invalid invocation created sidecar %s (stat err = %v)", path+suffix, err)
				}
			}
		})
	}
}

// TestAuthUserListMissingDBIsZeroUsers pins the read-only missing-file path:
// list reports an empty user set and does not create the database.
func TestAuthUserListMissingDBIsZeroUsers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")
	t.Setenv("PULSEMON_DB", path)
	stubUnitEnvBus(t, "")
	if k := dispatch([]string{"pulsemon", "auth-user", "list"}); k != dExit0 {
		t.Fatalf("auth-user list on missing DB = %v, want dExit0", k)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("auth-user list created missing DB %s (stat err = %v)", path, err)
	}
}

// TestAuthUserListDoesNotWriteDB pins M10's read-only list invariant on an
// existing store: the file bytes stay identical and no WAL/SHM sidecars appear.
func TestAuthUserListDoesNotWriteDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing.db")
	db, err := store.NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.InitSchema(); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := NewAuthState(db).AddUser(t.Context(), "alice", "secret-password"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	// Start from a clean standalone DB so the assertion covers sidecar creation,
	// not pre-existing files from the seeding connection.
	for _, suffix := range []string{"-wal", "-shm"} {
		_ = os.Remove(path + suffix)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("PULSEMON_DB", path)
	stubUnitEnvBus(t, "")
	if k := dispatch([]string{"pulsemon", "auth-user", "list"}); k != dExit0 {
		t.Fatalf("auth-user list on existing DB = %v, want dExit0", k)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("auth-user list changed the database bytes")
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(path + suffix); !os.IsNotExist(err) {
			t.Fatalf("auth-user list created sidecar %s (stat err = %v)", path+suffix, err)
		}
	}
}

// TestAuthUserListEscapedPathDoesNotUseRWConstructor distinguishes the two
// constructors behaviorally: NewStore rejects '?' in a DB path, while the
// read-only URI constructor must escape it and still list the existing DB.
func TestAuthUserListEscapedPathDoesNotUseRWConstructor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows filenames cannot contain '?', the discriminator used by this escaped-path fixture")
	}
	dir := t.TempDir()
	plain := filepath.Join(dir, "auth.db")
	db, err := store.NewStore(plain)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.InitSchema(); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := NewAuthState(db).AddUser(t.Context(), "alice", "secret-password"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	weird := filepath.Join(dir, "auth?db")
	if err := os.Rename(plain, weird); err != nil {
		t.Fatal(err)
	}
	for _, base := range []string{plain, weird} {
		for _, suffix := range []string{"-wal", "-shm"} {
			_ = os.Remove(base + suffix)
		}
	}

	t.Setenv("PULSEMON_DB", weird)
	stubUnitEnvBus(t, "")
	if k := dispatch([]string{"pulsemon", "auth-user", "list"}); k != dExit0 {
		t.Fatalf("auth-user list on escaped DB path = %v, want dExit0 (RW constructor must not be used)", k)
	}
}
