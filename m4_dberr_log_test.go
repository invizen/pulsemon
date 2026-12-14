// m4_dberr_log_test.go — M4 pin: a REAL DB failure in verifyUserHash
// (not ErrNoRows, not a cancelled ctx) is logged — it must not vanish
// silently into the dummy-KDF branch that 401s legitimate operators.
package main

import (
	"context"
	"strings"
	"testing"
)

func TestM4VerifyUserHashLogsRealDBErrors(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	buf := captureLogTo(t)
	db.Close() // every subsequent query fails with a real error
	a.verifyUserHash(context.Background(), "admin", "secretpw123")
	if !strings.Contains(buf.String(), "UserHashCtx") {
		t.Fatal("verifyUserHash swallowed a real DB error — no log, 401 + throttle penalty with zero operator visibility")
	}
}

func TestM4VerifyUserHashSilentOnNoRows(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	buf := captureLogTo(t)
	a.verifyUserHash(context.Background(), "nobody", "secretpw123")
	if strings.Contains(buf.String(), "UserHashCtx") {
		t.Fatal("unknown-user (ErrNoRows) logged — the equalization path must stay silent")
	}
}
