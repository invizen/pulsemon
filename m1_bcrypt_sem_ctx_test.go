// m1_bcrypt_sem_ctx_test.go — M1 pin: an already-cancelled context must
// NEVER take a free bcryptSem slot (Go's select picks pseudo-randomly when
// both cases are ready — ~50% of disconnected clients paid a full dummy
// KDF, kdfRan=true, no throttle refund).
package main

import (
	"context"
	"testing"
)

func TestM1CancelledCtxNeverAcquiresBcryptSem(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 20; i++ {
		if a.acquireBcryptSem(ctx) {
			t.Fatal("acquireBcryptSem took a slot on a cancelled ctx — the select race lets ~50% of disconnected clients pay a dummy KDF")
		}
	}
}

func TestM1CancelledCtxVerifyUserHashPaysNoKDF(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	if err := a.AddUser(context.Background(), "admin", "secretpw123"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 20; i++ {
		_, _, kdfRan := a.VerifyUser(ctx, "admin", "secretpw123")
		if kdfRan {
			t.Fatal("verifyUserHash ran the KDF on a cancelled ctx — kdfRan=true blocks the throttle refund")
		}
	}
}
