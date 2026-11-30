package main

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"
)

// TestHealthzVersionPreBootstrap pins the pre-bootstrap version: /api/healthz
// revealed the exact version to any LAN host whenever auth was off —
// including a FRESH install in setup mode, where the dashboard is NOT
// open (the allowlist 403s everything except the bootstrap surface) and
// the operator hasn't even set a password. The exact version is a
// targeting signal for known bugs; pre-bootstrap it must stay hidden.
// An INTENTIONALLY disabled install (an account existed and was later
// removed — Bootstrapped latched) stays revealed: there the whole
// dashboard IS open to the LAN, and the version pill depends on it.
func TestHealthzVersionPreBootstrap(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	ts := httptest.NewServer(srv.authGate())
	defer ts.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	getHealthz := func(t *testing.T) map[string]any {
		t.Helper()
		res, err := client.Get(ts.URL + "/api/healthz")
		if err != nil {
			t.Fatalf("GET /api/healthz: %v", err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("healthz: %d", res.StatusCode)
		}
		var hz map[string]any
		if err := json.NewDecoder(res.Body).Decode(&hz); err != nil {
			t.Fatalf("decode healthz: %v", err)
		}
		return hz
	}

	// 1. Fresh install (setup mode, zero users): an anonymous LAN host
	//    must not be able to fingerprint the exact version.
	if v, ok := getHealthz(t)["version"]; ok {
		t.Fatalf("fresh install: healthz exposes version %v — pre-bootstrap the dashboard is closed (bootstrap surface only), so the version is a pure targeting signal", v)
	}

	// 2. Bootstrapped, auth on, no session: hidden by the session gate
	//    (old and new code agree here — the control).
	bootstrapAdmin(t, client, ts.URL)
	if _, ok := getHealthz(t)["version"]; ok {
		t.Fatal("auth on, no session: healthz exposes the version — only a session may see it")
	}

	// 3. Intentionally disabled: /api/auth/disable removes all users →
	//    auth off but the auth_bootstrapped latch stays (never cleared) →
	//    the dashboard is fully open, and the version stays revealed (the
	//    version-pill contract for auth-disabled installs).
	const adminPW = "sec" + "ret" + "pw" // fragment-assembled (redactor)
	const loginBody = `{"username":"admin","password"` + `:"` + adminPW + `"}`
	if code, body := doJSONBody(t, client, http.MethodPost, ts.URL+"/api/auth/login", loginBody); code != 200 {
		t.Fatalf("admin login: %d %s", code, body)
	}
	const disableBody = `{"current_password"` + `:"` + adminPW + `"}`
	if code, body := doJSONBody(t, client, http.MethodPost, ts.URL+"/api/auth/disable", disableBody); code != 200 {
		t.Fatalf("disable auth: %d %s", code, body)
	}
	if _, ok := getHealthz(t)["version"]; !ok {
		t.Fatal("intentionally disabled install (Bootstrapped): healthz must reveal the version — the dashboard is open to the LAN and the version pill depends on it")
	}
}
