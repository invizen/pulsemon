package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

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
		// Degenerate Host-less (HTTP/1.0) case: non-browser, stays open
		// (matches the pre-gate behavior; no browser sends it).
		{"", true},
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
	if got := len(srv.fetchSensors(context.Background())); got != 0 {
		t.Fatalf("sensor count after rejected mutation = %d, want 0", got)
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
