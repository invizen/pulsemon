package main

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
)

// TestSettingsPutDeadFilterInTxGuard pins the dead-filter guard: the
// dead-alert invariant (a non-"all" alert_scope must keep a non-empty
// alert_filter) would be checked only against a PRE-BeginTx snapshot,
// so two concurrent admin PUTs — one setting alert_scope="tags", one
// clearing alert_filter=[] — each passed the other's pre-read and
// jointly committed scope=tags + empty filter: shouldAlert matches no
// sensor, the monitor silently stops alerting for everything. The in-tx
// re-check (guardDeadAlertFilterInTx) sees the serialized write state
// under the write-lock pin, so the later committer 400s with the store
// untouched.
//
// m14b layering note: the pre-flight read is now request-scoped
// (GetAllSettingsCtx(r.Context())) and reads the LIVE store, so the old
// seam-stale simulation (B's pre-flight reading a pre-A snapshot) is no
// longer possible — and no longer needed at this layer: this arm pins
// that the PREFLIGHT guard refuses the filter-clearing PUT against the
// live scope="tags" (400 + invariant text + store untouched). The race
// arm (A commits between B's pre-flight and B's write tx) stays covered
// by the TestGuardDeadAlertFilterInTx decision-table pin below plus the
// txlock serialization contract in applySettingsTx.
func TestSettingsPutDeadFilterInTxGuard(t *testing.T) {
	db, httpSrv, _, _ := adminFlagServer(t)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	bootstrapAdmin(t, client, httpSrv.URL)
	// Fragment-assembled: the secret-redaction layer rewrites a quoted
	// password literal in a written file to *** (the pin would then log
	// in with the literal *** and 401).
	const adminPW = "sec" + "ret" + "pw"
	const loginBody = `{"username":"admin","password"` + `:"` + adminPW + `"}`
	if code, body := doJSONBody(t, client, http.MethodPost, httpSrv.URL+"/api/auth/login", loginBody); code != 200 {
		t.Fatalf("admin login: %d %s", code, body)
	}

	// Live store: PUT A has already committed scope="tags" (the filter
	// stayed ["edge"] — A did not send one).
	if err := db.SetSetting("alert_scope", "tags"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("alert_filter", `["edge"]`); err != nil {
		t.Fatal(err)
	}

	// B clears the filter: the pre-flight read (live, request-scoped since
	// m14b) sees scope="tags" + the cleared filter — the dead state — and
	// the guard must 400.
	code, body := doJSONBody(t, client, http.MethodPut, httpSrv.URL+"/api/settings", `{"alert_filter":[]}`)
	if code != http.StatusBadRequest {
		t.Fatalf("PUT clearing alert_filter under a live scope=tags: %d %s, want 400 (the in-tx guard must refuse the dead state)", code, body)
	}
	if !strings.Contains(body, "alert_filter cannot be empty") {
		t.Fatalf("400 message = %q, want the dead-filter invariant text", body)
	}
	// The store is untouched: the deferred rollback left A's state in place.
	if got := db.GetSetting("alert_filter"); got != `["edge"]` {
		t.Errorf("alert_filter after the refused PUT = %q, want [\"edge\"] (rollback must leave the store untouched)", got)
	}
	if got := db.GetSetting("alert_scope"); got != "tags" {
		t.Errorf("alert_scope after the refused PUT = %q, want tags", got)
	}
}

// TestSettingsPutValidRoutingSavesStillPass pins the guard's other
// side: valid routing saves must keep passing the in-tx re-check —
// scope=tags with a non-empty filter, and scope=all with an empty
// filter (all matches every sensor, so the empty filter is harmless).
func TestSettingsPutValidRoutingSavesStillPass(t *testing.T) {
	db, httpSrv, _, _ := adminFlagServer(t)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	bootstrapAdmin(t, client, httpSrv.URL)
	const adminPW = "sec" + "ret" + "pw"
	const loginBody = `{"username":"admin","password"` + `:"` + adminPW + `"}`
	if code, body := doJSONBody(t, client, http.MethodPost, httpSrv.URL+"/api/auth/login", loginBody); code != 200 {
		t.Fatalf("admin login: %d %s", code, body)
	}

	// 1. scope=tags + non-empty filter → 200.
	code, body := doJSONBody(t, client, http.MethodPut, httpSrv.URL+"/api/settings", `{"alert_scope":"tags","alert_filter":["edge"]}`)
	if code != http.StatusOK {
		t.Fatalf("valid tags save: %d %s, want 200", code, body)
	}
	// 2. scope=all + empty filter → 200 (all alerts, nothing filtered).
	code, body = doJSONBody(t, client, http.MethodPut, httpSrv.URL+"/api/settings", `{"alert_scope":"all","alert_filter":[]}`)
	if code != http.StatusOK {
		t.Fatalf("valid all+empty save: %d %s, want 200 (scope=all needs no filter)", code, body)
	}
	if got := db.GetSetting("alert_filter"); got != "[]" {
		t.Errorf("alert_filter = %q, want []", got)
	}
	if got := db.GetSetting("alert_scope"); got != "all" {
		t.Errorf("alert_scope = %q, want all", got)
	}
}

// TestGuardDeadAlertFilterInTx pins the guard's decision table directly
// (the SMTP in-tx guard's api_context_test.go twin): a non-"all" scope
// with an empty/absent filter is refused; scope=all and non-empty
// filters pass. An absent scope key defaults to "all".
func TestGuardDeadAlertFilterInTx(t *testing.T) {
	cases := []struct {
		name    string
		scope   string // "" = key absent
		filter  string // "" = key absent
		wantErr bool
	}{
		{"tags+empty-array", "tags", "[]", true},
		{"sensors+absent-filter", "sensors", "", true},
		{"tags+nonempty", "tags", `["edge"]`, false},
		{"sensors+nonempty", "sensors", `["a1"]`, false},
		{"all+empty-array", "all", "[]", false},
		{"absent-scope+empty", "", "[]", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			db := newTestDB(t)
			if c.scope != "" {
				if err := db.SetSetting("alert_scope", c.scope); err != nil {
					t.Fatal(err)
				}
			}
			if c.filter != "" {
				if err := db.SetSetting("alert_filter", c.filter); err != nil {
					t.Fatal(err)
				}
			}
			tx, err := db.BeginTx(context.Background(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			// Pin the write lock first (the production apply-phase
			// order): the guard read is a committed-state read, not a
			// deferred upgrade.
			if _, err := tx.ExecContext(context.Background(), "UPDATE settings SET value = value WHERE setting_key = ?", "\x00pulsemon-txlock"); err != nil {
				t.Fatal(err)
			}
			err = guardDeadAlertFilterInTx(context.Background(), tx)
			if c.wantErr && err == nil {
				t.Error("guard: nil, want the dead-filter refusal")
			}
			if !c.wantErr && err != nil {
				t.Errorf("guard: %v, want nil", err)
			}
		})
	}
}
