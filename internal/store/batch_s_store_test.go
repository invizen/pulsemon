// batch_s_store_test.go — batch-S (NIT batch) regression pins for internal/store.
package store

import (
	"context"
	"database/sql"
	"runtime"
	"strings"
	"testing"
	"time"
)

// ---- s-immediatetx-goexit: a Goexit inside fn must not wedge the pool ----

// TestImmediateTxGoexitRollsBack: runtime.Goexit unwinds fn WITHOUT an
// error and past recover() (recover returns nil during Goexit) — the tx
// would ride back to the pool OPEN and wedge every later BEGIN IMMEDIATE
// on it ("cannot start a transaction within a transaction"). The
// committed-flag defer must rescue-rollback that exit too.
func TestImmediateTxGoexitRollsBack(t *testing.T) {
	db := openTestStore(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = db.ImmediateTx(context.Background(), func(c *sql.Conn) error {
			runtime.Goexit()
			return nil // unreachable: Goexit unwinds the goroutine
		})
	}()
	<-done // the goroutine died; immediateTx's defers ran before close(done)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.ImmediateTx(ctx, func(c *sql.Conn) error {
		_, err := c.ExecContext(ctx, `INSERT INTO settings (setting_key, value, updated_at) VALUES ('goexit-probe', '1', datetime('now'))`)
		return err
	}); err != nil {
		t.Fatalf("second ImmediateTx after a Goexit wedged: %v", err)
	}
}

// ---- s-maintwin-id-purpose: the store generates the ID and validates purpose ----

// TestInsertMaintWindowIdPurpose: the doc contract promises a caller can
// never collide or backdate an ID — a caller-supplied ID must not be
// honored — and the "validated window" claim must hold at the store
// boundary (the API 400s first; this keeps every caller honest).
func TestInsertMaintWindowIdPurpose(t *testing.T) {
	db := openTestStore(t)
	_, err := db.InsertMaintWindow(context.Background(), MaintWindow{
		ID: "caller-supplied", Label: "x", Repeat: "daily",
		StartMin: 0, DurMin: 30, Purpose: "nonsense",
	})
	if err == nil {
		t.Fatal("bogus purpose accepted at the store boundary")
	}
	if !strings.Contains(err.Error(), "purpose") {
		t.Fatalf("error does not name the purpose gate: %v", err)
	}
	w, err := db.InsertMaintWindow(context.Background(), MaintWindow{
		ID: "caller-supplied", Label: "x", Repeat: "daily", StartMin: 0, DurMin: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	if w.ID == "caller-supplied" {
		t.Fatal("caller-supplied ID honored — the store must generate it")
	}
	if w.Purpose != PurposeMaintenance {
		t.Fatalf("purpose = %q, want the default", w.Purpose)
	}
}
