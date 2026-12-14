// maint_dispatch_test.go — M13 pin: the maintenance transition
// dispatches on req.MaintMode unconditionally; a stale pre-flight read
// can never skip a legitimate transition (the in-tx re-checks are the
// authoritative gate).
package main

import (
	"net/http/httptest"
	"testing"
)

func TestApplySettingsTxMaintenanceDispatchIsUnconditional(t *testing.T) {
	srv, db := fixServerWithDB(t)
	fcSensor(t, db, "m13a", "m13a", "active")

	// Enter: mode OFF -> ON (snapshot captured by the in-tx transition).
	yes := true
	req1 := &settingsPutReq{MaintMode: &yes}
	srv.applySettingsTx(httptest.NewRecorder(), httptest.NewRequest("PUT", "/api/settings", nil), req1, nil)
	if got := db.GetSetting("maintenance_mode"); got != "1" {
		t.Fatalf("enter: maintenance_mode = %q, want 1", got)
	}

	// Leave: a STALE pre-read (mode OFF) would have skipped this branch
	// and returned 200 with the mode still ON. The unconditional
	// dispatch leaves it to the in-tx re-check, which sees ON and
	// runs the transition.
	no := false
	req2 := &settingsPutReq{MaintMode: &no}
	srv.applySettingsTx(httptest.NewRecorder(), httptest.NewRequest("PUT", "/api/settings", nil), req2, nil)
	if got := db.GetSetting("maintenance_mode"); got != "0" {
		t.Fatalf("leave: maintenance_mode = %q, want 0 — dispatch still gated on a stale pre-read", got)
	}
}
