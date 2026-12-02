// M7 regression pin: an intentionally-disabled install (0 users,
// auth_bootstrapped='1') must NOT be re-bootstrapped by AddUserMode in setup
// mode, even when the outer Bootstrapped() gate was opened by a transient DB
// read error. The in-tx auth_bootstrapped check is the backstop.
package main

import (
	"context"
	"errors"
	"testing"

	"pulsemon/internal/store"
)

func m7SeedDisabledInstall(t *testing.T) *store.Store {
	t.Helper()
	db := newTestDB(t)
	// A disabled install: the bootstrap flag is set but there are no users
	// (Disable() removes all users and leaves the flag).
	if _, err := db.Exec(
		"INSERT INTO settings (setting_key, value, updated_at) VALUES ('auth_bootstrapped', '1', ?)",
		store.Now()); err != nil {
		t.Fatalf("seed auth_bootstrapped: %v", err)
	}
	return db
}

// Setup-mode bootstrap on a disabled install is refused: the flag is '1', so
// an unauthenticated re-bootstrap would lock the operator out.
func TestAddUserModeRejectsDisabledInstall(t *testing.T) {
	db := m7SeedDisabledInstall(t)
	a := NewAuthState(db)

	err := a.AddUserMode(context.Background(), "intruder", "intruder-pw-123", true)
	if !errors.Is(err, errBootstrapped) {
		t.Fatalf("AddUserMode = %v, want errBootstrapped (a disabled install must not be re-bootstrapped)", err)
	}

	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM users").Scan(&n); err != nil {
		t.Fatalf("count users: %v", err)
	}
	if n != 0 {
		t.Fatalf("users table has %d rows after a rejected bootstrap, want 0", n)
	}
}

// Control: a genuinely FRESH install (no flag, 0 users) still bootstraps the
// first admin in setup mode — the M7 backstop must not over-refuse.
func TestAddUserModeBootstrapsFreshInstall(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)

	if err := a.AddUserMode(context.Background(), "firstadmin", "first-pw-123", true); err != nil {
		t.Fatalf("AddUserMode on a fresh install = %v, want nil", err)
	}

	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM users").Scan(&n); err != nil {
		t.Fatalf("count users: %v", err)
	}
	if n != 1 {
		t.Fatalf("users table has %d rows after a fresh bootstrap, want 1", n)
	}
	var flag string
	if err := db.QueryRow("SELECT value FROM settings WHERE setting_key = 'auth_bootstrapped'").Scan(&flag); err != nil {
		t.Fatalf("read flag: %v", err)
	}
	if flag != "1" {
		t.Fatalf("auth_bootstrapped = %q, want '1' after a fresh bootstrap", flag)
	}
}
