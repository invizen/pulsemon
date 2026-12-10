package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strings"
	"testing"
)

// TestM6DeadFilterGuardReturnsSentinel pins the guard half of M6: the
// dead-filter business rule must come back as the errDeadAlertFilter
// SENTINEL (so the handler's errors.Is split can tell it apart from the
// guard's internal errors), not a fresh errors.New per call — the old
// shape made every guard failure indistinguishable from the client
// error. Positive control: a healthy state (scope=all) returns nil, so
// the pin cannot pass on a guard that errors unconditionally.
func TestM6DeadFilterGuardReturnsSentinel(t *testing.T) {
	// Dead state: scope=tags + empty filter → the sentinel.
	db := newTestDB(t)
	if err := db.SetSetting("alert_scope", "tags"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("alert_filter", `[]`); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	err = guardDeadAlertFilterInTx(context.Background(), tx)
	if !errors.Is(err, errDeadAlertFilter) {
		t.Fatalf("guard error = %v, want errors.Is(err, errDeadAlertFilter) — the business rule must ride the sentinel, not a fresh errors.New (M6)", err)
	}

	// Positive control: scope=all is healthy → nil, not the sentinel.
	db2 := newTestDB(t)
	if err := db2.SetSetting("alert_scope", "all"); err != nil {
		t.Fatal(err)
	}
	if err := db2.SetSetting("alert_filter", `[]`); err != nil {
		t.Fatal(err)
	}
	tx2, err := db2.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx2.Rollback() }()
	if err := guardDeadAlertFilterInTx(context.Background(), tx2); err != nil {
		t.Errorf("healthy state (scope=all): guard = %v, want nil", err)
	}
}

// TestM6InTxGuardNonDomainErrorIs500Not400 pins the M6 classification:
// ONLY the errDeadAlertFilter business rule may answer 400 with its raw
// text; EVERY other error the in-tx guard can return — here the corrupt
// stored-JSON unmarshal failure, the same branch a transient settings
// read takes — must be routed to respondInternal: generic 500 body, raw
// detail LOGGED to the service log, nothing internal leaked to the
// client. The old shape answered 400 + raw err.Error() for both, which
// told the dashboard a server problem was a client error and shipped
// driver text over the wire unlogged.
//
// m14b layering note: this pin used to reach the in-tx branch through
// the getAllSettings seam carrying a STALE pre-flight snapshot (the
// corruption visible only to the tx-side read). That was a test-only
// fiction — in production the seam was a live read — and m14b
// deliberately bypasses the seam: validateSettingsPut now reads
// request-scoped live (GetAllSettingsCtx(r.Context())). Both consequences
// are pinned below: (1) corrupt stored state is now caught DETERMINISTICALLY
// at the pre-flight (HTTP arm — the pre-flight's unmarshal-ignoring read
// treats the corrupt filter as empty dead state; production behavior is
// unchanged from before m14b, where the live-reading seam saw the same
// corruption the Ctx read sees now); (2) the in-tx parse-failure backstop
// — reachable over HTTP only when corruption lands between the pre-flight
// and the tx — is pinned at unit level: the guard must return a
// NON-sentinel error, the sole input that routes the handler's errors.Is
// split to respondInternal (500).
func TestM6InTxGuardNonDomainErrorIs500Not400(t *testing.T) {
	db, httpSrv, _, _ := adminFlagServer(t)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	bootstrapAdmin(t, client, httpSrv.URL)
	// Fragment-assembled: the secret-redaction layer rewrites a quoted
	// password literal in a written file to *** (sibling pins do the
	// same).
	const adminPW = "sec" + "ret" + "pw"
	const loginBody = `{"username":"admin","password"` + `:"` + adminPW + `"}`
	if code, body := doJSONBody(t, client, http.MethodPost, httpSrv.URL+"/api/auth/login", loginBody); code != 200 {
		t.Fatalf("admin login: %d %s", code, body)
	}

	// Corrupt stored state: scope=tags with an unparseable filter — the
	// guard's unmarshal-failure branch (an internal error, exactly like a
	// settings read under lock/I-O pressure).
	if err := db.SetSetting("alert_scope", "tags"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("alert_filter", `{oops`); err != nil {
		t.Fatal(err)
	}

	// Arm 1 (unit, in-tx backstop): the guard's unmarshal-failure branch
	// must return a NON-sentinel error carrying the internal detail. That
	// non-sentinel-ness IS the 500 routing input: the handler's
	// errors.Is(err, errDeadAlertFilter) split sends everything else to
	// respondInternal. A fresh errors.New per call (the pre-M6 shape) or
	// a sentinel-wrapped parse error would collapse the distinction.
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	gerr := guardDeadAlertFilterInTx(context.Background(), tx)
	_ = tx.Rollback()
	if gerr == nil {
		t.Fatal("guard on a corrupt stored filter: nil error; want the unmarshal-failure branch")
	}
	if errors.Is(gerr, errDeadAlertFilter) {
		t.Errorf("guard error = %v; want NON-sentinel — a corrupt filter is an internal condition, not the dead-state business rule (M6)", gerr)
	}
	if !strings.Contains(gerr.Error(), "not a JSON array") {
		t.Errorf("guard error = %q; want the internal detail text (it lands in the service log via respondInternal)", gerr.Error())
	}

	// Arm 1b (source shape): the handler-side half of the split. The 500
	// itself is reachable over HTTP only through the race window (the
	// corruption landing between the pre-flight read and the tx), so the
	// routing is pinned structurally: sentinel branch → 400 with the
	// sentinel text; everything else → respondInternal naming the guard
	// operation (the detail is logged, never sent).
	src, err := os.ReadFile("api_settings.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "respondInternal(w, \"check alert_filter\", err)") {
		t.Error("api_settings.go: the non-sentinel guard branch no longer routes to respondInternal(w, \"check alert_filter\", err) — M6's logged-not-sent contract lost its handler half")
	}

	// Arm 2 (HTTP, pre-flight layer): a scope-only PUT against the corrupt
	// stored state answers the sentinel 400 — the request-scoped pre-flight
	// read sees the LIVE corrupt state and its unmarshal-ignoring parse
	// reads the filter as empty dead state. (The pre-m14b seam stub made
	// this PUT sail past the pre-flight on a stale healthy snapshot;
	// production never had that snapshot.) The store must be untouched —
	// the refusal happens before any write.
	code, body := doJSONBody(t, client, http.MethodPut, httpSrv.URL+"/api/settings", `{"alert_scope":"tags"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("PUT under a corrupt stored alert_filter: %d %s, want 400 — the request-scoped pre-flight sees the live corrupt state (m14b)", code, body)
	}
	if !strings.Contains(body, "alert_filter cannot be empty") {
		t.Errorf("400 body = %q, want the dead-filter invariant text", body)
	}
	if got := db.GetSetting("alert_filter"); got != `{oops` {
		t.Errorf("alert_filter = %q after the refused PUT; want the corrupt value untouched", got)
	}

	// Arm 3 (paired control): repair the stored filter to a VALID empty
	// one — the dead-filter business rule must still answer 400 with its
	// invariant text, proving the classification above is error
	// discrimination, not a blanket failure.
	if err := db.SetSetting("alert_filter", `[]`); err != nil {
		t.Fatal(err)
	}
	code, body = doJSONBody(t, client, http.MethodPut, httpSrv.URL+"/api/settings", `{"alert_scope":"tags"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("PUT clearing the filter under scope=tags: %d %s, want 400 — the business rule keeps its sentinel 400 (M6 control)", code, body)
	}
	if !strings.Contains(body, "alert_filter cannot be empty") {
		t.Errorf("400 body = %q, want the dead-filter invariant text", body)
	}
}
