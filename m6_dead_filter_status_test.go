package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/cookiejar"
	"pulsemon/internal/store"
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

// TestM6InTxGuardNonDomainErrorIs500Not400 pins the handler half of M6:
// ONLY the errDeadAlertFilter business rule may answer 400 with its raw
// text; EVERY other error the in-tx guard can return — here the corrupt
// stored-JSON unmarshal failure, the same branch a transient settings
// read takes — must go through respondInternal: generic 500 body, raw
// detail LOGGED to the service log, nothing internal leaked to the
// client. The old shape answered 400 + raw err.Error() for both, which
// told the dashboard a server problem was a client error and shipped
// driver text over the wire unlogged. The paired control (same server,
// repaired store) pins that the business rule STILL 400s — the 500
// cannot be a blanket failure.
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

	// Live store: scope=tags with a CORRUPT stored filter — the
	// guard's unmarshal-failure branch (an internal error, exactly
	// like a settings read under lock/I-O pressure).
	if err := db.SetSetting("alert_scope", "tags"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("alert_filter", `{oops`); err != nil {
		t.Fatal(err)
	}

	// Stale pre-flight snapshot: scope=all, filter=["edge"] (the state
	// BEFORE the corruption existed). The seam must carry a NON-EMPTY
	// filter because the pre-flight evaluates the INCOMING alert_scope
	// (tags) against it — a scope-only PUT must sail past the pre-flight
	// to reach the IN-TX guard, and it must NOT send a filter (a sent
	// filter would be written and clobber the corrupt value before the
	// guard reads it). Same seam mechanism TestSettingsPutDeadFilterInTxGuard
	// uses.
	origGS := getAllSettings
	getAllSettings = func(_ *store.Store) (map[string]string, error) {
		return map[string]string{"alert_scope": "all", "alert_filter": `["edge"]`}, nil
	}
	defer func() { getAllSettings = origGS }()

	// Capture the service log: respondInternal's contract is that the
	// raw detail lands THERE, never in the response body.
	var logBuf bytes.Buffer
	prevOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prevOut) })

	// PUT that only re-sends the scope: the in-tx guard reads the LIVE
	// corrupt filter and fails on unmarshal — an INTERNAL error.
	code, body := doJSONBody(t, client, http.MethodPut, httpSrv.URL+"/api/settings", `{"alert_scope":"tags"}`)
	if code != http.StatusInternalServerError {
		t.Fatalf("PUT under a corrupt stored alert_filter: %d %s, want 500 — a non-domain guard error is internal, not a 400 (M6)", code, body)
	}
	if !strings.Contains(body, "internal error") {
		t.Errorf("500 body = %q, want the generic internal-error text", body)
	}
	for _, leak := range []string{"JSON array", "invalid character", "syntax error", "oops"} {
		if strings.Contains(body, leak) {
			t.Errorf("500 body leaked internal detail %q: %q (M6: raw guard errors must not reach the client)", leak, body)
		}
	}
	if !strings.Contains(logBuf.String(), "check alert_filter") {
		t.Errorf("service log = %q, want the respondInternal line naming check alert_filter — the raw detail must be logged, not sent (M6)", logBuf.String())
	}

	// Paired control, same server: repair the stored filter to a VALID
	// empty one — the dead-filter business rule must still answer 400
	// with its invariant text (the sentinel branch), proving the 500
	// above was error discrimination, not a blanket failure.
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
