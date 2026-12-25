package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"pulsemon/internal/store"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFix_FirstUserConcurrentSingleAdmin(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	const N = 8
	var wg sync.WaitGroup
	codes := make([]int, N)
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := fmt.Sprintf(`{"username":"user%d","password":"secretpw%d"}`, i, i)
			resp, err := httpSrv.Client().Post(httpSrv.URL+"/api/auth/users", "application/json", strings.NewReader(body))
			if err != nil {
				t.Errorf("bootstrap POST %d: %v", i, err)
				return
			}
			resp.Body.Close()
			codes[i] = resp.StatusCode
		}(i)
	}
	wg.Wait()

	var ok, conflict, unauthorized, throttled int
	for i, c := range codes {
		switch c {
		case http.StatusOK:
			ok++
		case http.StatusConflict:
			conflict++
		case http.StatusTooManyRequests:
			// The setup path is per-IP throttled:
			// N simultaneous KDF-paying attempts from one address can
			// exceed the window, so a latecomer may be refused BEFORE
			// bcrypt. Same single-admin invariant — still a rejection,
			// just an earlier door.
			throttled++
		case http.StatusUnauthorized:
			// Latecomer: the winner's commit has already flipped
			// Enabled() (user_count > 0), so the auth gate rejects
			// the anonymous POST before it reaches the handler.
			// Same single-admin invariant, just a later door.
			unauthorized++
		default:
			t.Errorf("bootstrap POST %d: status %d, want 200, 409, or 401", i, c)
		}
	}
	if ok != 1 {
		t.Errorf("concurrent bootstraps: %d x 200 (%d x 409), want exactly 1 x 200 (the first-admin invariant): codes=%v", ok, conflict, codes)
	}
	if n, err := db.UserCount(); err != nil || n != 1 {
		t.Fatalf("user count = %d (err %v), want 1 (one and only one first account)", n, err)
	}
	var isAdmin int
	if err := db.QueryRow("SELECT COUNT(*) FROM users WHERE is_admin = 1").Scan(&isAdmin); err != nil {
		t.Fatal(err)
	}
	if isAdmin != 1 {
		t.Errorf("admin count = %d, want 1 (the single first account is the admin)", isAdmin)
	}
	if db.GetSetting("auth_bootstrapped") != "1" {
		t.Error("auth_bootstrapped not set with the first account (must commit atomically with it)")
	}
}

// ---- consolidated from main_server_test.go ----

// Pin the production server timeouts — slowloris protection
// (read/idle/header caps) plus a server-level WriteTimeout that bounds a
// client that never reads its response. The slow writers (the ~60s POST
// /api/update, a max-timeout 30s sensor ping, a settings test on a hanging
// relay) each extend their own deadline (see handleUpdate), so the 30s
// server default does not cut them off.
func TestNewHTTPServerTimeouts(t *testing.T) {
	h := http.NewServeMux()
	srv, _, _ := newHTTPServer(h)

	if srv.Handler != h {
		t.Fatalf("Handler = %v, want the given handler", h)
	}
	if srv.ReadHeaderTimeout != 5*time.Second {
		t.Errorf("ReadHeaderTimeout = %v, want 5s", srv.ReadHeaderTimeout)
	}
	if srv.ReadTimeout != 30*time.Second {
		t.Errorf("ReadTimeout = %v, want 30s", srv.ReadTimeout)
	}
	if srv.IdleTimeout != 120*time.Second {
		t.Errorf("IdleTimeout = %v, want 120s", srv.IdleTimeout)
	}
	if srv.MaxHeaderBytes != 64<<10 {
		t.Errorf("MaxHeaderBytes = %d, want %d", srv.MaxHeaderBytes, 64<<10)
	}
	if srv.WriteTimeout != 30*time.Second {
		t.Errorf("WriteTimeout = %v, want 30s (the slow handlers extend their own deadlines)", srv.WriteTimeout)
	}
}

// ---- consolidated from open_mode_host_shape_test.go ----

// TestSetupHostSafeTable pins the default (PULSEMON_ALLOWED_HOSTS unset)
// shape heuristic for the unauthenticated open surfaces: LAN-shaped Hosts
// (IP literals, localhost, single-label names, reserved-suffix names) are
// served, while public multi-label DNS names — the only shape a remote
// DNS-rebinding page can present in Host — are refused.
func TestSetupHostSafeTable(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		// IP literals (the direct-LAN access shape).
		{"192.168.1.50", true},
		{"192.168.1.50:9299", true},
		{"10.0.0.1:8080", true},
		{"[::1]", true},
		{"[2001:db8::5]:9299", true},
		// localhost.
		{"localhost", true},
		{"localhost:9299", true},
		{"LOCALHOST", true}, // case-insensitive (splitHostPortLenient lowers)
		// Single-label LAN names (search domain / mDNS).
		{"zentest", true},
		{"zentest:9299", true},
		// Reserved suffixes (not registrable on the public Internet).
		{"pulsemon.local", true},
		{"pulsemon.local:9299", true},
		{"pulsemon.local.", true}, // trailing dot
		{"node.lan", true},
		{"host.home.arpa", true},
		{"svc.internal", true},
		{"box.localdomain", true},
		// Public multi-label names: a rebinding page's only shape.
		{"evil.example", false},
		{"rebind.example:9299", false},
		{"sub.evil.example", false},
		{"pulsemon.invizen.com", false}, // reverse-proxy public hostname
		// Suffix matching is anchored to the tail.
		{"notlocal.com", false},
		{"evil.local.evil.com", false},
		// Degenerate Host-less (HTTP/1.0) case: REFUSED — the original
		// "stays open" rationale covered browsers only; a crafted raw
		// HTTP/1.0 request (curl --http1.0, a socket) is exactly the
		// unauthenticated caller the gate exists to bound. Operators
		// with a non-browser client set PULSEMON_ALLOWED_HOSTS.
		// History: docs/DECISIONS.md -> open-mode-host-shape (the
		// empty-Host arm is superseded), r-host-empty-refuse.
		{"", false},
	} {
		if got := setupHostSafe(tc.in); got != tc.want {
			t.Errorf("setupHostSafe(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

// TestSetupModeDefaultShapeGate pins the default (no PULSEMON_ALLOWED_HOSTS)
// bootstrap gate end-to-end: a rebinding-style public-zone Host is refused
// with 421 and no account is created, while LAN-shaped Hosts bootstrap
// normally.
func TestSetupModeDefaultShapeGate(t *testing.T) {
	t.Setenv("PULSEMON_ALLOWED_HOSTS", "")

	// Public-zone Host (the rebinding page's shape): refused, no account.
	{
		db := newTestDB(t)
		srv := NewServer(db, NewProbeWorker(db))
		if c := setupBootstrapPost(t, srv, "rebind.example:9299"); c != http.StatusMisdirectedRequest {
			t.Fatalf("rebind bootstrap (default): %d, want 421", c)
		}
		if n, err := db.UserCount(); err != nil || n != 0 {
			t.Fatalf("user count after rejected bootstrap = %d (err %v), want 0", n, err)
		}
	}

	// LAN-shaped Hosts: bootstrap normally.
	for _, host := range []string{"192.168.1.50:9299", "pulsemon.local:9299", "zentest:9299"} {
		db := newTestDB(t)
		srv := NewServer(db, NewProbeWorker(db))
		if c := setupBootstrapPost(t, srv, host); c != http.StatusOK {
			t.Fatalf("LAN-shaped bootstrap (Host %s): %d, want 200", host, c)
		}
	}
}

// TestAuthOffDefaultShapeGate pins the default (no PULSEMON_ALLOWED_HOSTS)
// auth-off gate end-to-end: /api/ reads AND writes from a public-zone Host
// are refused with 421 (nothing is persisted), while LAN-shaped Hosts are
// served; healthz and the static UI stay open to every host in every state.
func TestAuthOffDefaultShapeGate(t *testing.T) {
	t.Setenv("PULSEMON_ALLOWED_HOSTS", "")
	srv := newAuthOffServer(t)

	// The data endpoints a rebinding page reads: refused by default.
	for _, path := range []string{"/api/sensors", "/api/settings"} {
		if c := authOffGet(t, srv, path, "rebind.example:9299"); c != http.StatusMisdirectedRequest {
			t.Fatalf("%s from public-zone host: %d, want 421", path, c)
		}
	}
	// A reverse proxy's public hostname is the same shape: refused.
	if c := authOffGet(t, srv, "/api/sensors", "pulsemon.invizen.com:9299"); c != http.StatusMisdirectedRequest {
		t.Fatalf("proxy-hostname read: %d, want 421", c)
	}

	// LAN-shaped Hosts: served.
	for _, host := range []string{"192.168.1.206:9299", "zentest:9299"} {
		if c := authOffGet(t, srv, "/api/sensors", host); c != http.StatusOK {
			t.Fatalf("GET /api/sensors from %s: %d, want 200", host, c)
		}
	}

	// healthz (container healthcheck) and the static UI: open to every
	// host in every state.
	if c := authOffGet(t, srv, "/api/healthz", "rebind.example:9299"); c != http.StatusOK {
		t.Fatalf("healthz from public-zone host: %d, want 200 (always open)", c)
	}
	if c := authOffGet(t, srv, "/", "rebind.example:9299"); c != http.StatusOK {
		t.Fatalf("static UI from public-zone host: %d, want 200 (always open)", c)
	}

	// A mutation from a public-zone Host is refused too, and nothing is
	// written.
	req := httptest.NewRequest(http.MethodPost, "/api/sensors",
		strings.NewReader(`{"name":"r","target":"127.0.0.1","type":"icmp","tags":[],"interval_s":60,"timeout_ms":1000,"loss_warn":25,"down_after":2,"spike_mult":5}`))
	req.Header.Set("Content-Type", "application/json")
	req.Host = "rebind.example:9299"
	req.Header.Set("Origin", "http://rebind.example:9299") // Origin==Host: passes the CSRF gate, so the 421 is the shape gate, not CSRF
	rr := httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, req)
	if rr.Code != http.StatusMisdirectedRequest {
		t.Fatalf("mutation from public-zone host: %d, want 421", rr.Code)
	}
	if got, err := srv.fetchSensors(context.Background()); err != nil || len(got) != 0 {
		t.Fatalf("sensor count after rejected mutation = (%d, %v), want (0, nil)", len(got), err)
	}
}

// TestAuthOnNotHostGated pins the invariant that the open-mode Host gate
// applies ONLY to unauthenticated surfaces: once an account exists,
// session-authenticated traffic is served from any Host — the session
// cookie is the credential, and r.Host is client-controlled, so a gate
// here would lock out legitimate use while protecting no one.
func TestAuthOnNotHostGated(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	client := &http.Client{}
	// bootstrapAdmin posts to the httptest server's own Host (a loopback
	// IP literal — LAN-shaped), so it passes the default gate.
	bootstrapAdmin(t, client, httpSrv.URL)

	resp, err := client.Post(httpSrv.URL+"/api/auth/login", "application/json",
		strings.NewReader(`{"username":"admin","password":"secretpw"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == authSessionName {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatalf("no session cookie on login: %v", resp.Cookies())
	}

	// Authenticated read from a public-zone Host: served, not 421.
	req, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/api/sensors", nil)
	req.Host = "evil.example:9299"
	req.AddCookie(cookie)
	r2, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("authenticated read from public-zone Host: %d, want 200 (no host gate when authed)", r2.StatusCode)
	}
}

// ---- consolidated from setup_mode_test.go ----

// TestSetupModeBootstrapOnly locks the pre-bootstrap gate: with zero users in
// the DB, only the bootstrap surface is reachable — static UI assets,
// /api/healthz, /api/auth/status, and POST /api/auth/users (the first
// account). Sensor create/list, settings, and the user list are 403, so an
// unauthenticated LAN host can't use the fresh-install window for SSRF or
// internal port scanning. Once the first account exists, the normal session
// gate takes over (401, not 403) and healthz stays open.
func TestSetupModeBootstrapOnly(t *testing.T) {
	db := newTestDB(t) // fresh DB, zero users
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	code := func(method, path, body string) int {
		var req *http.Request
		var err error
		if body != "" {
			req, err = http.NewRequest(method, httpSrv.URL+path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
		} else {
			req, err = http.NewRequest(method, httpSrv.URL+path, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		r, err := httpSrv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}

	// Bootstrap surface: reachable in setup mode.
	if c := code(http.MethodGet, "/api/healthz", ""); c != http.StatusOK {
		t.Errorf("healthz in setup mode: %d, want 200", c)
	}
	if c := code(http.MethodGet, "/api/auth/status", ""); c != http.StatusOK {
		t.Errorf("auth/status in setup mode: %d, want 200", c)
	}
	if c := code(http.MethodGet, "/", ""); c != http.StatusOK {
		t.Errorf("static UI in setup mode: %d, want 200", c)
	}

	// Everything else: 403 in setup mode.
	if c := code(http.MethodPost, "/api/sensors", `{"name":"x","target":"10.99.99.1"}`); c != http.StatusForbidden {
		t.Errorf("sensor create in setup mode: %d, want 403", c)
	}
	if c := code(http.MethodGet, "/api/sensors", ""); c != http.StatusForbidden {
		t.Errorf("sensor list in setup mode: %d, want 403", c)
	}
	if c := code(http.MethodGet, "/api/settings", ""); c != http.StatusForbidden {
		t.Errorf("settings in setup mode: %d, want 403", c)
	}
	if c := code(http.MethodGet, "/api/auth/users", ""); c != http.StatusForbidden {
		t.Errorf("user list in setup mode: %d, want 403", c)
	}

	// First account: allowed — this is the bootstrap.
	if c := code(http.MethodPost, "/api/auth/users", `{"username":"admin","password":"secretpw"}`); c != http.StatusOK {
		t.Fatalf("first user create in setup mode: %d, want 200", c)
	}

	// Post-bootstrap: the same unauthenticated calls are now 401 (session
	// required) — the normal session gate took over, not the setup gate.
	if c := code(http.MethodGet, "/api/sensors", ""); c != http.StatusUnauthorized {
		t.Errorf("sensor list post-bootstrap: %d, want 401", c)
	}
	if c := code(http.MethodGet, "/api/healthz", ""); c != http.StatusOK {
		t.Errorf("healthz post-bootstrap: %d, want 200", c)
	}
}

// TestMigrateAuthBootstrappedLegacyInstall: regression test for the v0.3.10
// incident. A legacy install — probe history, zero users, no
// auth_bootstrapped flag (it predates the setup-mode gate and ran with auth
// off) — must be marked bootstrapped at startup so the setup-mode gate does
// NOT lock it to the bootstrap surface. The documented "auth off = fully
// open" behavior is preserved. A genuinely fresh install (no probe rows)
// must stay in setup mode.
func TestMigrateAuthBootstrappedLegacyInstall(t *testing.T) {
	seedLegacy := func(t *testing.T) *store.Store {
		t.Helper()
		db := newTestDB(t)
		if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES ('s1', 'legacy', '10.0.0.1', 'icmp', 60, 1000, 25, 2, 3, 'active', 'up', '2026-01-01T00:00:00Z')`); err != nil {
			t.Fatalf("seed sensor: %v", err)
		}
		if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = 's1'), 1791867600000, 1.5)`); err != nil {
			t.Fatalf("seed probe: %v", err)
		}
		return db
	}

	// Legacy install (probe history, zero users, no flag) -> bootstrapped.
	db := seedLegacy(t)
	migrateAuthBootstrapped(db)
	if db.GetSetting("auth_bootstrapped") != "1" {
		t.Error("legacy install (probe history) not marked bootstrapped — dashboard would be locked to setup mode")
	}

	// Fresh install (no probe rows, zero users) -> stays in setup mode.
	fresh := newTestDB(t)
	migrateAuthBootstrapped(fresh)
	if fresh.GetSetting("auth_bootstrapped") == "1" {
		t.Error("fresh install (no probe history) marked bootstrapped — setup mode would be skipped")
	}

	// Idempotent: a second run changes nothing.
	migrateAuthBootstrapped(db)
	if db.GetSetting("auth_bootstrapped") != "1" {
		t.Error("migration not idempotent")
	}
}

// TestMigrateAuthBootstrappedLegacyInstallEndToEnd: the exact zenweb
// scenario, driven through the real gate. A legacy install (probe history,
// zero users) that has run the startup migration must serve the dashboard
// fully open (GET /api/sensors = 200), NOT locked to the bootstrap surface
// (403).
func TestMigrateAuthBootstrappedLegacyInstallEndToEnd(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('s1', 'legacy', '10.0.0.1', 'icmp', 60, 1000, 25, 2, 3, 'active', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed sensor: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = 's1'), 1791867600000, 1.5)`); err != nil {
		t.Fatalf("seed probe: %v", err)
	}
	migrateAuthBootstrapped(db) // what runServer does at startup

	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	r, err := httpSrv.Client().Get(httpSrv.URL + "/api/sensors")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Errorf("legacy install sensor list after migration: %d, want 200 (fully open)", r.StatusCode)
	}
}

// setupBootstrapPost POSTs the first-account bootstrap through the auth gate
// with Host and Origin both set to host — the shape a DNS-rebinding page
// produces (Origin==Host passes the CSRF gate) — and returns the status.
func setupBootstrapPost(t *testing.T, srv *Server, host string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/users",
		strings.NewReader(`{"username":"admin","password":"secretpw"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Host = host
	req.Header.Set("Origin", "http://"+host)
	rr := httptest.NewRecorder()
	srv.authGate().ServeHTTP(rr, req)
	return rr.Code
}

// TestSetupModeAllowedHostsRejectsRebind: with PULSEMON_ALLOWED_HOSTS set, a
// bootstrap POST whose Host is not allowlisted (a rebinding page, where
// Origin==Host==rebind.example) is 421 and no account is created.
func TestSetupModeAllowedHostsRejectsRebind(t *testing.T) {
	t.Setenv("PULSEMON_ALLOWED_HOSTS", "pulsemon.lan, 10.99.99.5:9299")
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	if c := setupBootstrapPost(t, srv, "rebind.example:9299"); c != http.StatusMisdirectedRequest {
		t.Fatalf("rebind bootstrap: %d, want 421", c)
	}
	if n, err := db.UserCount(); err != nil || n != 0 {
		t.Fatalf("user count after rejected bootstrap = %d (err %v), want 0", n, err)
	}
	// Port-qualified entry must match the port exactly.
	if c := setupBootstrapPost(t, srv, "10.99.99.5:8080"); c != http.StatusMisdirectedRequest {
		t.Fatalf("wrong-port bootstrap: %d, want 421", c)
	}
}

// TestSetupModeAllowedHostsAccepts: an allowlisted Host (case-insensitive;
// a port-less entry matches any port) bootstraps normally.
func TestSetupModeAllowedHostsAccepts(t *testing.T) {
	t.Setenv("PULSEMON_ALLOWED_HOSTS", "pulsemon.lan, 10.99.99.5:9299")
	for _, host := range []string{"PulseMon.LAN:9299", "10.99.99.5:9299"} {
		db := newTestDB(t)
		srv := NewServer(db, NewProbeWorker(db))
		if c := setupBootstrapPost(t, srv, host); c != http.StatusOK {
			t.Fatalf("allowlisted bootstrap (Host %s): %d, want 200", host, c)
		}
	}
}

// TestSetupModeUnsetLanShapeBootstraps: no allowlist = the documented
// LAN-trust default — a LAN-shaped Host (IP literal) bootstraps normally.
// Public-zone Hosts are refused by the default shape check (see
// TestSetupModeDefaultShapeGate).
func TestSetupModeUnsetLanShapeBootstraps(t *testing.T) {
	t.Setenv("PULSEMON_ALLOWED_HOSTS", "")
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	if c := setupBootstrapPost(t, srv, "10.99.99.5:9299"); c != http.StatusOK {
		t.Fatalf("LAN-shaped bootstrap with no allowlist: %d, want 200", c)
	}
}

// TestSetupModeRejectsBeforeBcrypt: setup-mode account creation rejects with
// errBootstrapped BEFORE paying bcrypt once any user exists (a cheap pre-count;
// the authoritative in-tx check stays). Without it, unauthenticated setup mode
// is an unlimited bcrypt-CPU endpoint once a user exists.
func TestSetupModeRejectsBeforeBcrypt(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	if err := a.AddUserMode(context.Background(), "first", "bootstrap-pw-1", true); err != nil {
		t.Fatalf("bootstrap AddUserMode: %v", err)
	}
	// With a user present, setup mode is guaranteed to lose the in-tx
	// race — the pre-check must return the same errBootstrapped verdict
	// WITHOUT hashing, and must not add the account.
	// errBootstrappedEarly (setup throttle) WRAPS errBootstrapped so the
	// handler can refund a never-paid KDF attempt; the verdict identity is
	// errors.Is, not ==.
	if err := a.AddUserMode(context.Background(), "second", "another-pw-2", true); !errors.Is(err, errBootstrapped) {
		t.Fatalf("setup-mode with existing user: err = %v, want errBootstrapped", err)
	}
	if n, err := a.db.UserCount(); err != nil || n != 1 {
		t.Fatalf("user count = %d (err %v), want 1 — loser must not be created", n, err)
	}
	// Non-setup path unaffected: a normal admin add still works.
	if err := a.AddUserMode(context.Background(), "helper", "helper-pw-3", false); err != nil {
		t.Fatalf("non-setup AddUserMode: %v", err)
	}
}

// TestAuthBootstrappedBailsOnPendingToken pins the latch bail: a
// token-protected legacy install whose token migration is still pending
// (0 users, token set, probe history) must NOT have auth_bootstrapped
// stamped — stamping it opens the dashboard (0 users = auth off) on top of
// the install, and the latch is monotonic. The bail is what keeps a
// deferred migration from turning "token pending" into "fully open".
func TestAuthBootstrappedBailsOnPendingToken(t *testing.T) {
	db := newTestDB(t)
	if err := db.SetSetting("auth_token", "$2a$10$dummybchashvalue"); err != nil {
		t.Fatalf("set token: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('s1', 'legacy', '10.0.0.1', 'icmp', 60, 1000, 25, 2, 3, 'active', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed sensor: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = 's1'), 1791867600000, 1.5)`); err != nil {
		t.Fatalf("seed probe: %v", err)
	}
	migrateAuthBootstrapped(db)
	if db.GetSetting("auth_bootstrapped") == "1" {
		t.Fatal("bootstrapped latched on a token-pending install — a 0-user install is fully open (auth off), and the latch is monotonic")
	}
}

// TestStartupAuthMigrationsCompletesPendingToken pins the boot sequence:
// the startup step migrates a pending legacy token to the (admin) 'admin'
// user, clears the token, and stamps auth_bootstrapped — and does so on
// EVERY boot (idempotent), which is what makes a deferral retryable
// instead of a version stamp making it permanent.
func TestStartupAuthMigrationsCompletesPendingToken(t *testing.T) {
	db := newTestDB(t)
	const tok = "$2a$10$dummybchashvalue"
	if err := db.SetSetting("auth_token", tok); err != nil {
		t.Fatalf("set token: %v", err)
	}
	startupAuthMigrations(db)
	if got := db.GetSetting("auth_token"); got != "" {
		t.Fatalf("token not cleared after the startup step (got %q)", got)
	}
	var admin int
	if err := db.QueryRow("SELECT COUNT(*) FROM users WHERE username = 'admin' AND is_admin = 1").Scan(&admin); err != nil {
		t.Fatalf("count: %v", err)
	}
	if admin != 1 {
		t.Fatalf("migrated admin (is_admin=1) missing: count=%d", admin)
	}
	if db.GetSetting("auth_bootstrapped") != "1" {
		t.Fatal("auth_bootstrapped not set after a successful token migration")
	}
	// Idempotent: a second boot is a no-op (no duplicate admin).
	startupAuthMigrations(db)
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM users").Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Fatalf("user count after a second boot = %d, want 1 (no duplicate admin)", n)
	}
}

// ---- consolidated from m29_validate_before_workers_test.go ----

func TestM29ValidateBeforeWorkers(t *testing.T) {
	src := readSource(t, "main.go")
	iCheck := strings.Index(src, "tlsPairFatalMsg(db)")
	iSweep := strings.Index(src, "sweepInterruptedDeletes")
	iRun := strings.Index(src, "pw.Run(ctx)")
	if iCheck < 0 {
		t.Fatal("tlsPairFatalMsg pre-check not found in runServer — the hoisted validation is gone (m29)")
	}
	if iSweep < 0 || iRun < 0 {
		t.Fatal("worker anchors not found — update this pin")
	}
	if !(iCheck < iSweep && iSweep < iRun) {
		t.Errorf("ordering broken: tlsPairFatalMsg@%d sweep@%d pw.Run@%d — TLS validation must run before any worker starts (m29)", iCheck, iSweep, iRun)
	}
}

func TestM29PairFatalMsgEmptyConfig(t *testing.T) {
	db := newTestDB(t)
	// No listener settings: TLS is off — nothing is fatal.
	if msg := tlsPairFatalMsg(db); msg != "" {
		t.Errorf("tlsPairFatalMsg on an empty config = %q, want \"\" — the pre-check must not fire when TLS is off (m29)", msg)
	}
}

// ---- consolidated from boot_sweep_test.go ----
// boot_sweep_test.go — startup ordering: the listener socket is bound before
// the interrupted-delete sweep and workers, while HTTP serving remains after
// the sweep so a live delete cannot race the unbatched FK-cascade DELETE.
// History: docs/DECISIONS.md → m-batch-20261214-m11-sweep-before-listener,
// bind-before-workers.
func TestSweepRunsBeforeHTTPServe(t *testing.T) {
	src := readSource(t, "main.go")
	start := strings.Index(src, "func runServer(")
	if start < 0 {
		t.Fatal("main.go: runServer not found")
	}
	body := src[start:]
	bind := strings.Index(body, "ln, err := bindListenerWithRetry(")
	sweep := strings.Index(body, "pw.sweepInterruptedDeletes(")
	worker := strings.Index(body, "pw.Run(ctx)")
	serve := strings.Index(body, "bound := startBoundListener(")
	if bind < 0 || sweep < 0 || worker < 0 || serve < 0 {
		t.Fatalf("missing startup marker: bind=%d sweep=%d worker=%d serve=%d", bind, sweep, worker, serve)
	}
	if bind > sweep {
		t.Fatal("runServer must bind the listener BEFORE the interrupted-delete sweep")
	}
	if bind > worker {
		t.Fatal("runServer must bind the listener BEFORE the probe worker starts")
	}
	if sweep > serve || worker > serve {
		t.Fatal("runServer must finish the sweep and worker startup BEFORE serving HTTP")
	}

	// Negative control: removing the sweep must not leave a false-positive
	// ordering assertion.
	negative := strings.Replace(body, "pw.sweepInterruptedDeletes(", "pw.Run(", 1)
	if strings.Contains(negative, "pw.sweepInterruptedDeletes(") {
		t.Fatal("negative control still contains the sweep")
	}

	// The sweep must also remain outside ProbeWorker.Run itself.
	probe := readSource(t, "probe.go")
	runAt := strings.Index(probe, "func (pw *ProbeWorker) Run(")
	sweepAt := strings.Index(probe, "func (pw *ProbeWorker) sweepInterruptedDeletes(")
	if runAt < 0 || sweepAt < 0 {
		t.Fatal("probe.go: Run or sweepInterruptedDeletes not found")
	}
	runBody := probe[runAt:]
	if end := strings.Index(runBody, "\nfunc "); end > 0 {
		runBody = runBody[:end]
	}
	if strings.Contains(runBody, "DELETE FROM sensors WHERE state = 'deleting'") {
		t.Fatal("pw.Run still carries the interrupted-delete sweep")
	}
}
