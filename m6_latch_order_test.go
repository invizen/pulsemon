// m6_latch_order_test.go — M6 pin: the bootstrapped latch must never be
// visible while the Enabled() cache is still stale — pre-fix
// Swap-then-refresh let a concurrent healthz read
// (Bootstrapped=true, Enabled=stale-false) and leak Version
// unauthenticated.
//
// Deterministic shape: a slow userCountFn seam widens the refresh window
// to 150 ms; main observes the flag with a pure Load() (no latch attempt)
// and reads Enabled() the instant it flips. Pre-fix the flag flips at the
// Swap (refresh still running) → stale fast cache → torn pair. Post-fix
// Store(true) happens only AFTER the refresh → never torn.
package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"pulsemon/internal/store"
)

func TestM6LatchNeverShowsTornEnabledPair(t *testing.T) {
	for iter := 0; iter < 5; iter++ {
		dir := t.TempDir()
		path := filepath.Join(dir, "auth.db")
		db, err := store.NewStore(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.InitSchema(); err != nil {
			t.Fatal(err)
		}
		a := NewAuthState(db)
		if a.Enabled() {
			t.Fatal("Enabled before any user exists")
		}
		// Out-of-band first user (sibling handle): commits the user row
		// + auth_bootstrapped='1' WITHOUT touching a's cache — a's
		// Enabled() is now stale-false within the TTL.
		sibling, err := store.NewStore(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := (NewAuthState(sibling)).AddUser(context.Background(), "cliuser", "secretpw123"); err != nil {
			t.Fatal(err)
		}
		sibling.Close()

		// Widen the refresh window; the latching reader's refresh will
		// take 150 ms.
		a.userCountFn = func() (int, error) {
			time.Sleep(150 * time.Millisecond)
			return 1, nil
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			a.Bootstrapped()
		}()
		// Pure observation: wait for the flag, then read Enabled.
		deadline := time.Now().Add(2 * time.Second)
		for !a.bootstrapped.Load() {
			if time.Now().After(deadline) {
				t.Fatal("latch never fired")
			}
		}
		if a.Bootstrapped() && !a.Enabled() {
			db.Close()
			t.Fatalf("iteration %d: observed (Bootstrapped=true, Enabled=stale-false) — healthz leaks Version unauthenticated in that window", iter)
		}
		<-done
		db.Close()
	}
}
