package store

import (
	"context"
	"testing"
)

// TestLeaveMaintenanceDoesNotReviveDeletingSensor pins M2: a sensor that
// entered the maintenance snapshot as 'active' and was DELETEd (state
// 'deleting', batched cascade in flight) while maintenance was on must NOT
// be flipped back to 'active' by LeaveMaintenanceFromSnapshot — reviving it
// mid-cascade lets syncSensors respawn a zombie loop that writes probes
// into a row about to be deleted (FK errors, alerts, statsCache churn).
// The resume UPDATE must skip state='deleting' rows.
func TestLeaveMaintenanceDoesNotReviveDeletingSensor(t *testing.T) {
	db := openTestStore(t)
	seed := func(id string) {
		if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, state, status)
			VALUES (?, ?, 'http://127.0.0.1:1', 'http', 10, 1000, 10, 2, 'active', 'up')`, id, id); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	seed("keep")
	seed("doomed")

	// Enter maintenance: snapshot = both active sensors.
	if _, err := db.EnterMaintenanceWithFreshSnapshot(context.Background()); err != nil {
		t.Fatalf("enter maintenance: %v", err)
	}

	// DELETE /api/sensors/doomed lands mid-maintenance: the handler marks
	// 'deleting' before the batched cascade tears the rows down.
	if _, err := db.Exec(`UPDATE sensors SET state = 'deleting' WHERE id = 'doomed'`); err != nil {
		t.Fatalf("mark deleting: %v", err)
	}

	ids, _, err := db.LeaveMaintenanceFromSnapshot(context.Background())
	if err != nil {
		t.Fatalf("leave maintenance: %v", err)
	}
	// r-maintenance-returning: the return is the RETURNING set — the ids
	// the UPDATE actually touched — not the raw snapshot. 'doomed' is
	// filtered by the state <> 'deleting' guard, so it must NOT appear
	// here (the old raw-snapshot return fed dead ids to the caller's
	// SetPaused fast path, re-creating wasPaused/gens entries for a row
	// that is gone). The M2 contract this pin was written for — doomed
	// must not be REVIVED — is the state assert below, untouched.
	// History: docs/DECISIONS.md -> maintenance-resume-skips-deleting,
	// r-maintenance-returning.
	if len(ids) != 1 || ids[0] != "keep" {
		t.Fatalf("leave returned %v, want exactly [keep] (the RETURNING set, dead ids excluded)", ids)
	}

	var keepState, doomedState string
	if err := db.QueryRow(`SELECT state FROM sensors WHERE id = 'keep'`).Scan(&keepState); err != nil {
		t.Fatalf("read keep state: %v", err)
	}
	if err := db.QueryRow(`SELECT state FROM sensors WHERE id = 'doomed'`).Scan(&doomedState); err != nil {
		t.Fatalf("read doomed state: %v", err)
	}
	if keepState != "active" {
		t.Errorf("snapshot sensor 'keep' should resume to 'active', got %q", keepState)
	}
	if doomedState != "deleting" {
		t.Errorf("a deleting sensor must NOT be revived by leave-maintenance, got state=%q", doomedState)
	}

	// Mode must be off after a clean leave.
	var mode string
	if err := db.QueryRow(`SELECT value FROM settings WHERE setting_key = 'maintenance_mode'`).Scan(&mode); err != nil {
		t.Fatalf("read mode: %v", err)
	}
	if mode != "0" {
		t.Errorf("maintenance_mode should be '0' after leave, got %q", mode)
	}
}
