package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"pulsemon/internal/store"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestWebhookMasked(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"google chat query key",
			"https://chat.googleapis.com/v1/spaces/abc/messages?key=SECRET&token=TOK",
			"https://chat.googleapis.com/***"},
		{"discord path token",
			"https://discord.com/api/webhooks/12345/abcdef-ghijkl-mnopq",
			"https://discord.com/***"},
		{"plain no secret", "https://example.com/hook", "https://example.com/***"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := webhookMasked(c.in); got != c.want {
				t.Errorf("webhookMasked(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
	// The mask must never expose the original secret substring.
	for _, secret := range []string{"SECRET", "TOK", "abcdef-ghijkl-mnopq"} {
		m := webhookMasked("https://chat.googleapis.com/v1/spaces/a/messages?key=SECRET&token=TOK")
		if contains(m, secret) {
			t.Errorf("masked URL still contains secret %q: %q", secret, m)
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (index(s, sub) >= 0)
}

func index(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// TestChatEnabledLegacyDefault locks the upgrade path for the legacy
// google_chat provider: with no explicit flag, a present URL keeps it active
// (existing installs keep alerting with zero config); no URL → off (fresh
// installs stay clean). An explicit flag always wins.
func TestChatEnabledLegacyDefault(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "prov.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	// No URL, no flag → off (fresh install).
	if chatEnabled(db) {
		t.Error("no URL, no flag: chatEnabled should be false (fresh install)")
	}
	// URL present, no flag → on (legacy default).
	if err := db.SetSetting("google_chat_url", "https://chat.googleapis.com/v1/spaces/a/messages?key=x"); err != nil {
		t.Fatal(err)
	}
	if !chatEnabled(db) {
		t.Error("URL present, no flag: chatEnabled should be true (legacy default)")
	}
	// Explicit off beats a present URL.
	if err := db.SetSetting("google_chat_enabled", "0"); err != nil {
		t.Fatal(err)
	}
	if chatEnabled(db) {
		t.Error("explicit off should win over a present URL")
	}
	// Explicit on with no URL still reports enabled (but
	// resolveDestinationsFromDB separately requires a URL to actually send).
	if err := db.SetSetting("google_chat_enabled", "1"); err != nil {
		t.Fatal(err)
	}
	if !chatEnabled(db) {
		t.Error("explicit on should win regardless of URL")
	}
}

// TestFlagEnabledGeneric locks the generic provider (discord): it needs an
// explicit "1" flag AND a URL to be active; no legacy default.
func TestFlagEnabledGeneric(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "prov2.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	// discord: no flag → off even if a URL exists (must be explicitly enabled).
	if err := db.SetSetting("discord_url", "https://discord.com/api/webhooks/1/tok"); err != nil {
		t.Fatal(err)
	}
	if flagEnabled("discord")(db) {
		t.Error("discord with URL but no flag should be off (no legacy default)")
	}
	if err := db.SetSetting("discord_enabled", "1"); err != nil {
		t.Fatal(err)
	}
	if !flagEnabled("discord")(db) {
		t.Error("discord with URL + flag should be on")
	}
	// flagHasURL: non-empty URL.
	if !flagHasURL("discord")(db) {
		t.Error("discord has a URL — flagHasURL should be true")
	}
}

// TestLegacyWebhookMigration locks the v0.1.14 upgrade migration: a pre-
// multi-provider install stores its Google Chat URL in settings.webhook_url.
// After InitSchema, that must land in google_chat_url (idempotent — running
// InitSchema twice must not duplicate or clobber), and a fresh install with
// no legacy row must have neither key.
func TestLegacyWebhookMigration(t *testing.T) {
	// Case A: fresh install — no legacy row → no google_chat_url, no flag.
	fresh, err := store.NewStore(filepath.Join(t.TempDir(), "fresh.db"))
	if err != nil {
		t.Fatalf("store.NewStore fresh: %v", err)
	}
	if err := fresh.InitSchema(); err != nil {
		t.Fatalf("InitSchema fresh: %v", err)
	}
	if v := fresh.GetSetting("google_chat_url"); v != "" {
		t.Errorf("fresh install should have no google_chat_url, got %q", v)
	}
	if v := fresh.GetSetting("google_chat_enabled"); v != "" {
		t.Errorf("fresh install should have no google_chat_enabled, got %q", v)
	}
	fresh.Close()

	// Case B: legacy install — pre-seed webhook_url, then InitSchema migrates.
	// We open the DB and write the legacy key directly (simulating a pre-
	// v0.1.14 database file), then re-run InitSchema.
	path := filepath.Join(t.TempDir(), "legacy.db")
	legacy, err := store.NewStore(path)
	if err != nil {
		t.Fatalf("store.NewStore legacy: %v", err)
	}
	if err := legacy.InitSchema(); err != nil {
		t.Fatalf("InitSchema legacy: %v", err)
	}
	// Simulate the old schema's stored webhook.
	if _, err := legacy.Exec(`INSERT INTO settings (setting_key, value) VALUES ('webhook_url', 'https://chat.googleapis.com/v1/spaces/a/messages?key=SECRET')`); err != nil {
		t.Fatalf("seed legacy webhook_url: %v", err)
	}
	legacy.Close()

	// Re-open and re-run InitSchema — the migration should fire.
	db2, err := store.NewStore(path)
	if err != nil {
		t.Fatalf("reopen legacy: %v", err)
	}
	defer db2.Close()
	// Versioned regime: the reopen is the first boot of the
	// new binary on a pre-versioning DB (user_version 0 → full replay).
	if _, err := db2.Exec(`PRAGMA user_version = 0`); err != nil {
		t.Fatalf("reset user_version: %v", err)
	}
	if err := db2.InitSchema(); err != nil {
		t.Fatalf("re-InitSchema: %v", err)
	}
	if v := db2.GetSetting("google_chat_url"); v != "https://chat.googleapis.com/v1/spaces/a/messages?key=SECRET" {
		t.Errorf("migration did not copy webhook_url → google_chat_url, got %q", v)
	}
	if v := db2.GetSetting("google_chat_enabled"); v != "1" {
		t.Errorf("migrated install should have google_chat_enabled=1, got %q", v)
	}
	// Idempotency: a second InitSchema must not duplicate the setting row.
	if err := db2.InitSchema(); err != nil {
		t.Fatalf("third InitSchema: %v", err)
	}
	var n int
	if err := db2.QueryRow(`SELECT COUNT(*) FROM settings WHERE setting_key = 'google_chat_url'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("google_chat_url row count after repeated InitSchema = %d, want 1", n)
	}
}

// TestCheckWebhookIPDelta pins the exact property a DNS-rebinding attack
// exploits: a public IP is ALLOWED at save time, while the forbidden
// loopback / cloud-metadata address is BLOCKED. If checkWebhookIP ever
// starts passing a blocked address (or rejecting a public one), the
// rebinding defense below loses its meaning.
func TestCheckWebhookIPDelta(t *testing.T) {
	if err := checkWebhookIP(net.ParseIP("8.8.8.8"), "public.example"); err != nil {
		t.Errorf("public IP 8.8.8.8 must be allowed, got: %v", err)
	}
	if err := checkWebhookIP(net.ParseIP("10.99.99.10"), "ntfy.lan"); err != nil {
		t.Errorf("RFC1918 10.99.99.10 must be allowed (homelab relay), got: %v", err)
	}
	for _, blocked := range []string{"127.0.0.1", "169.254.169.254", "0.0.0.0", "::1"} {
		if err := checkWebhookIP(net.ParseIP(blocked), "rebind.example"); err == nil {
			t.Errorf("blocked address %s must be rejected", blocked)
		}
	}
	// IPv4-mapped IPv6 forms must not slip past the IPv6 checks.
	if err := checkWebhookIP(net.ParseIP("::ffff:127.0.0.1"), "rebind.example"); err == nil {
		t.Error("IPv4-mapped ::ffff:127.0.0.1 must be rejected")
	}
}

// TestDialCheckedBlocksLiteralIP proves the blocklist is enforced on the
// exact address at dial time, not just on a stale save-time lookup. A URL
// whose host is a literal loopback / metadata IP must be refused before any
// connection is made.
func TestDialCheckedBlocksLiteralIP(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1:8443":          "loopback",
		"169.254.169.254:8443":    "link-local",
		"0.0.0.0:8443":            "unspecified",
		"[::1]:8443":              "loopback",
		"[::ffff:127.0.0.1]:8443": "loopback (IPv4-mapped)",
	}
	for addr, why := range cases {
		_, err := dialChecked(context.Background(), "tcp", addr)
		if err == nil {
			t.Errorf("dialChecked(%q) connected to a %s address, want refusal", addr, why)
			continue
		}
		if !strings.Contains(err.Error(), "blocked address") {
			t.Errorf("dialChecked(%q) error = %q, want a 'blocked address' refusal", addr, err.Error())
		}
	}
}

// TestDialCheckedRebinding pins the actual TOCTOU fix: a hostname that a
// save-time check would accept (public IP) but that the resolver returns as
// a forbidden IP at dial time must be refused by dialChecked. We stand up a
// tiny UDP DNS responder that answers every A query with 127.0.0.1 and point
// net.DefaultResolver at it for the duration of the test — simulating a
// rebinding domain that flips from a public IP to loopback between save and
// dial.
func TestDialCheckedRebinding(t *testing.T) {
	// Minimal DNS-over-UDP responder: echo the query id + name, answer the
	// A question with 127.0.0.1.
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot bind UDP for DNS responder: %v", err)
	}
	defer udpConn.Close()
	addr := udpConn.LocalAddr().(*net.UDPAddr)
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := udpConn.ReadFrom(buf)
			if err != nil {
				return // listener closed
			}
			// Walk the question's name labels (each: 1 length byte + label,
			// terminated by a 0 byte) to find where the question section ends
			// (name + 2-byte qtype + 2-byte qclass).
			i := 12
			questionEnd := -1
			for i+3 < n && buf[i] != 0 {
				l := int(buf[i])
				if i+l+1 > n {
					break // malformed: no root terminator in packet
				}
				i += l + 1
			}
			// Normal termination means buf[i] == 0 (the root label) and the
			// qtype/qclass (4 bytes) still fit.
			if i < n && buf[i] == 0 && i+5 <= n {
				questionEnd = i + 1 + 4 // root label + qtype + qclass
			}
			if questionEnd < 0 {
				continue
			}
			// Response: header (response, RD|RA, 1 question, 1 answer) +
			// the original question bytes + an A answer naming the root.
			resp := append([]byte(nil), buf[0:2]...)
			resp = append(resp, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
			resp = append(resp, buf[12:questionEnd]...)
			resp = append(resp,
				0x00,                   // answer name = root
				0x00, 0x01, 0x00, 0x01, // type A, class IN
				0x00, 0x00, 0x00, 0x00, // ttl 0
				0x00, 0x04, // rdlength 4
				127, 0, 0, 1, // 127.0.0.1
			)
			udpConn.WriteTo(resp, from)
		}
	}()

	oldResolver := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if network == "tcp" {
				return nil, fmt.Errorf("resolver: no TCP DNS in this test")
			}
			d := &net.Dialer{}
			c, err := d.DialContext(ctx, "udp4", addr.String())
			if err != nil {
				return nil, err
			}
			// Wrap so the resolver's read/write sizes stay valid.
			return c, nil
		},
	}
	defer func() { net.DefaultResolver = oldResolver }()

	// Sanity: the fake resolver actually hands back 127.0.0.1 for our host.
	ips, err := net.LookupIP("rebind.zm")
	if err != nil {
		t.Fatalf("fake resolver did not answer: %v", err)
	}
	if len(ips) == 0 || !ips[0].IsLoopback() {
		t.Fatalf("fake resolver returned %v, want 127.0.0.1", ips)
	}

	// The rebinding attack: at dial time the host resolves to loopback.
	// dialChecked must refuse to connect to it.
	_, err = dialChecked(context.Background(), "tcp", "rebind.zm:8443")
	if err == nil {
		t.Fatalf("dialChecked connected to a rebound loopback address — TOCTOU not closed")
	}
	if !strings.Contains(err.Error(), "blocked address") {
		t.Errorf("dialChecked error = %q, want a 'blocked address' refusal", err.Error())
	}
}

// TestWebhookClientRefusesLoopbackEndToEnd proves the hardened client (not
// just dialChecked in isolation) will not deliver an alert to a loopback or
// metadata endpoint, even though the default http.Client happily would. A
// plain client POST to the same address succeeds; webhookClient's POST must
// fail with a blocked-address refusal.
func TestWebhookClientRefusesLoopbackEndToEnd(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	// srv.URL is http://127.0.0.1:PORT — a loopback literal IP host: a
	// destination the save-time check would reject, and one the stock
	// client would happily reach if pointed at directly.
	u := "http://" + srv.Listener.Addr().String()

	if _, err := webhookClient.Post(u, "application/json", strings.NewReader("{}")); err == nil {
		t.Fatalf("webhookClient delivered to loopback %s, want a blocked-address refusal", u)
	} else if !strings.Contains(err.Error(), "blocked address") {
		t.Errorf("webhookClient error = %q, want a 'blocked address' refusal", err.Error())
	}
	// Control: the stock default client has no such guard and WOULD reach it.
	if _, err := http.DefaultClient.Post(u, "application/json", strings.NewReader("{}")); err != nil {
		t.Logf("default client unexpectedly failed (expected it to connect): %v", err)
	}
}

// TestValidateWebhookURLIPv6 pins the bracketed-IPv6 host handling.
// u.Hostname() already strips brackets and the port, so these all land in
// validateWebhookURL as bare addresses that net.ParseIP handles directly —
// the regression risk is in the verdicts and the reported reason, not in
// parsing. The two security-relevant pins: a BLOCKED literal (loopback,
// link-local, IPv4-mapped) must be refused with an accurate "blocked
// address" reason for EVERY scheme (a string match would misreport
// http://[::1] as "not RFC1918"), and a public IPv6 literal over http must still require
// https.
func TestValidateWebhookURLIPv6(t *testing.T) {
	cases := []struct {
		name    string
		url     string
		ok      bool
		wantErr string // non-empty: error must contain this
	}{
		{"loopback bracketed http", "http://[::1]:8080/hook", false, "blocked address"},
		{"loopback bracketed https", "https://[::1]:8080/hook", false, "blocked address"},
		{"link-local bracketed http", "http://[fe80::1]:8080/hook", false, "blocked address"},
		{"link-local bracketed https", "https://[fe80::1]:8080/hook", false, "blocked address"},
		{"IPv4-mapped loopback http", "http://[::ffff:127.0.0.1]:8080/hook", false, "blocked address"},
		{"IPv4-mapped loopback https", "https://[::ffff:127.0.0.1]:8080/hook", false, "blocked address"},
		{"public IPv6 http requires https", "http://[2001:db8::1]:8080/hook", false, "private RFC1918"},
		{"public IPv6 https allowed", "https://[2001:db8::1]:8080/hook", true, ""},
		{"ULA http allowed", "http://[fc00::1]:8080/hook", true, ""},
		{"ULA https allowed", "https://[fc00::1]:8080/hook", true, ""},
		// Zone identifiers are rejected at URL-parse: safe direction.
		{"zone id http", "http://[::1%eth0]:8080/hook", false, "not a valid URL"},
		{"zone id https", "https://[::1%eth0]:8080/hook", false, "not a valid URL"},
		// Unbracketed bare IPv6 host is not a valid URI to begin with.
		{"unbracketed loopback", "http://::1/hook", false, "not a valid URL"},
		// mDNS / dev domains are rejected regardless of scheme (the suffix
		// check is NOT redundant with the blocklist: a .local name that
		// resolves to RFC1918 passes checkWebhookIP).
		{"localhost http", "http://localhost/hook", false, "cannot be used for alerts"},
		{"localhost https", "https://localhost/hook", false, "cannot be used for alerts"},
		{".local http", "http://myhost.local/hook", false, "cannot be used for alerts"},
		{".local https", "https://myhost.local/hook", false, "cannot be used for alerts"},
		{".localhost http", "http://myhost.localhost/hook", false, "cannot be used for alerts"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := validateWebhookURL(context.Background(), c.url)
			if c.ok {
				if err != nil {
					t.Errorf("validateWebhookURL(context.Background(), %q) = %v, want nil", c.url, err)
				}
				return
			}
			if err == nil {
				t.Errorf("validateWebhookURL(context.Background(), %q) = nil, want refusal", c.url)
				return
			}
			if c.wantErr != "" && !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("validateWebhookURL(context.Background(), %q) error = %q, want it to contain %q", c.url, err.Error(), c.wantErr)
			}
		})
	}
}

// startFakeDNS stands up a UDP DNS responder that answers every A query with
// the given IPv4 address and points net.DefaultResolver at it. The original
// resolver is restored and the listener closed when the test ends.
func startFakeDNS(t *testing.T, respondIP string) {
	t.Helper()
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot bind UDP for DNS responder: %v", err)
	}
	addr := udpConn.LocalAddr().(*net.UDPAddr)
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := udpConn.ReadFrom(buf)
			if err != nil {
				return // listener closed
			}
			// Walk the question's name labels to find where the question
			// section ends (name + 2-byte qtype + 2-byte qclass).
			i := 12
			questionEnd := -1
			for i+3 < n && buf[i] != 0 {
				l := int(buf[i])
				if i+l+1 > n {
					break // malformed: no root terminator in packet
				}
				i += l + 1
			}
			if i < n && buf[i] == 0 && i+5 <= n {
				questionEnd = i + 1 + 4 // root label + qtype + qclass
			}
			if questionEnd < 0 {
				continue
			}
			resp := append([]byte(nil), buf[0:2]...)
			resp = append(resp, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
			resp = append(resp, buf[12:questionEnd]...)
			resp = append(resp,
				0x00,                   // answer name = root
				0x00, 0x01, 0x00, 0x01, // type A, class IN
				0x00, 0x00, 0x00, 0x00, // ttl 0
				0x00, 0x04, // rdlength 4
			)
			resp = append(resp, net.ParseIP(respondIP).To4()...)
			udpConn.WriteTo(resp, from)
		}
	}()
	oldResolver := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if network == "tcp" {
				return nil, fmt.Errorf("resolver: no TCP DNS in this test")
			}
			d := &net.Dialer{}
			c, err := d.DialContext(ctx, "udp4", addr.String())
			if err != nil {
				return nil, err
			}
			return c, nil
		},
	}
	t.Cleanup(func() {
		net.DefaultResolver = oldResolver
		udpConn.Close()
	})
}

// TestValidateWebhookURLScheme pins the scheme policy: https:// anywhere,
// http:// only when the host is a private RFC1918 / ULA address (the homelab
// relay case). Public destinations over http are rejected, and the IP
// blocklist (loopback, link-local, ...) still applies regardless of scheme.
func TestValidateWebhookURLScheme(t *testing.T) {
	cases := []struct {
		name string
		url  string
		ok   bool
	}{
		// https is always fine (these are clean addresses).
		{"https public IP", "https://8.8.8.8/hook", true},
		{"https private IP", "https://10.99.99.50:8080/hook", true},
		// http to a private RFC1918 IP is allowed (the internal-relay case).
		{"http 192.168/16", "http://10.99.99.50:8080/hook", true},
		{"http 10/8", "http://10.0.0.5/hook", true},
		{"http 172.16/12 low", "http://172.16.0.5/hook", true},
		{"http 172.16/12 high", "http://172.31.255.255/hook", true},
		// http to a public IP is rejected.
		{"http public IP", "http://8.8.8.8:8080/hook", false},
		// 172.32/8 is NOT in 172.16/12, so it is not private: rejected.
		{"http 172.32 not private", "http://172.32.0.1/hook", false},
		// The blocklist still applies regardless of scheme.
		{"http loopback", "http://127.0.0.1:8080/hook", false},
		{"http link-local metadata", "http://169.254.169.254/hook", false},
		{"http unspecified", "http://0.0.0.0/hook", false},
		{"http loopback v6", "http://[::1]:8080/hook", false},
		// Non-http/https schemes are rejected outright.
		{"ftp scheme", "ftp://10.99.99.50/hook", false},
		{"no host", "http://", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := validateWebhookURL(context.Background(), c.url)
			if c.ok {
				if err != nil {
					t.Errorf("validateWebhookURL(context.Background(), %q) = %v, want nil", c.url, err)
				}
			} else {
				if err == nil {
					t.Errorf("validateWebhookURL(context.Background(), %q) = nil, want refusal", c.url)
				}
			}
		})
	}
}

// TestValidateWebhookURLHTTPPrivateHostname pins the hostname branch of the
// http relaxation: a host that is not a literal IP but RESOLVES to a private
// RFC1918 address is allowed over http (the user's http://bridge.lan/hook
// case). The fake DNS responder answers every A query with 10.99.99.50 (a neutral RFC1918 placeholder).
func TestValidateWebhookURLHTTPPrivateHostname(t *testing.T) {
	startFakeDNS(t, "10.99.99.50")
	ips, err := net.LookupIP("bridge.lan")
	if err != nil {
		t.Fatalf("fake resolver did not answer: %v", err)
	}
	if len(ips) == 0 || !ips[0].IsPrivate() {
		t.Fatalf("fake resolver returned %v, want a private IP", ips)
	}
	if err := validateWebhookURL(context.Background(), "http://bridge.lan/hook"); err != nil {
		t.Errorf("validateWebhookURL(context.Background(), http://bridge.lan/hook) = %v, want nil (private RFC1918 host)", err)
	}
	if err := validateWebhookURL(context.Background(), "https://bridge.lan/hook"); err != nil {
		t.Errorf("validateWebhookURL(context.Background(), https://bridge.lan/hook) = %v, want nil", err)
	}
}

// TestValidateWebhookURLHTTPPublicHostname is the security-critical mirror: a
// hostname that resolves to a PUBLIC address must NOT be allowed over http.
// The fake DNS responder answers every A query with 8.8.8.8.
func TestValidateWebhookURLHTTPPublicHostname(t *testing.T) {
	startFakeDNS(t, "8.8.8.8")
	ips, err := net.LookupIP("public.example")
	if err != nil {
		t.Fatalf("fake resolver did not answer: %v", err)
	}
	if len(ips) == 0 || ips[0].IsPrivate() {
		t.Fatalf("fake resolver returned %v, want a public IP", ips)
	}
	if err := validateWebhookURL(context.Background(), "http://public.example/hook"); err == nil {
		t.Error("validateWebhookURL(context.Background(), http://public.example/hook) = nil, want refusal (public host over http)")
	}
	if err := validateWebhookURL(context.Background(), "https://public.example/hook"); err != nil {
		t.Errorf("validateWebhookURL(context.Background(), https://public.example/hook) = %v, want nil", err)
	}
}

// TestWebhookTransportHasBoundedIdleLifetime pins the transport clone: a bare
// &http.Transport{} leaves IdleConnTimeout and MaxIdleConns at 0 (unbounded
// idle conns, no handshake timeout). The transport must now inherit
// http.DefaultTransport's sane limits while keeping the no-proxy + dialChecked
// security contract.
func TestWebhookTransportHasBoundedIdleLifetime(t *testing.T) {
	tt := webhookTransport
	if tt.IdleConnTimeout == 0 {
		t.Fatal("webhookTransport.IdleConnTimeout is 0 (unbounded idle conns) — it must inherit http.DefaultTransport's 90s limit")
	}
	if tt.MaxIdleConns == 0 {
		t.Fatal("webhookTransport.MaxIdleConns is 0 (unbounded) — it must inherit http.DefaultTransport's 100")
	}
	if tt.Proxy != nil {
		t.Fatal("webhookTransport.Proxy is not nil — webhook egress must never route through an ambient proxy")
	}
	if tt.DialContext == nil {
		t.Fatal("webhookTransport.DialContext is nil — the dial-time blocklist check is gone")
	}
}

// ---- consolidated from sendwebhook_panic_test.go ----

// The alert consumer recovers a panicking job
// (sacrifice the delivery, keep the loop alive), but sendWebhook's `done`
// channel is written by the job closure itself — a panic skips the write,
// and the goroutine calling sendWebhook blocks on `<-done` forever (leaking
// the goroutine AND its alertWG count, so DrainAlerts burns the full
// backstop at every shutdown). The job must guarantee a `done` value.

// TestSendWebhookReturnsOnPanickedJob pins the panic-recovery contract: a panicking job
// still writes its `done` value (the delivery is sacrificed, the loop and
// the caller's `<-done` wait survive). The panic is forced through the
// deliverDestinations seam — destination resolution is the FIRST step of
// sendWebhookDeliver, so a panic there stands in for any future panic in
// the delivery path, independent of the per-provider recovers. (Pre-snapshot
// the same role was played by a nil DB: activeProviders derefed pw.db.Ping()
// first. The settings snapshot removed that DB read from the hot path, so the
// seam is the deterministic panic source now.)
func TestSendWebhookReturnsOnPanickedJob(t *testing.T) {
	pw := NewProbeWorker(newTestDB(t))
	origDeliver := deliverDestinations
	deliverDestinations = func(pw *ProbeWorker) ([]dest, bool) {
		panic("simulated job-level panic in the delivery path")
	}
	defer func() { deliverDestinations = origDeliver }()

	done := make(chan deliveryOutcome, 1)
	go func() {
		done <- pw.sendWebhook("panic-sensor", "panic", "127.0.0.1", "up", "error", 0, false)
	}()
	select {
	case ok := <-done:
		if ok != deliveryRetryable {
			t.Errorf("panicked delivery reported %v, want retryable", ok)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("sendWebhook blocked forever after a panicked job (done channel never written)")
	}
}

// ---- consolidated from testwebhook_status_test.go ----

// TestTestWebhookStatusHandling pins TestWebhook's response handling: a 2xx
// is a success, a redirect (3xx < 400) is refused, and any other 3xx/4xx/5xx
// is a failure with the status in the detail. Each case sends a non-trivial
// body so the capped drain (io.LimitReader — the change that makes
// TestWebhook consistent with postJSON) has real bytes to read.
//
// This is a behavior-preserving pin: it passes WITH and WITHOUT the drain
// (the drain's connection-reuse benefit is not externally observable in a
// test, so it is verified by inspection — it is the exact same idiom as
// postJSON, which is proven working). What it locks is the status contract,
// which had no dedicated test: a future edit to the drain or the status
// branches can't silently change what TestWebhook reports.
func TestTestWebhookStatusHandling(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "testwebhook_status.db")
	db, err := store.NewStore(dbPath)
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	withPlainTransport(t, func() {
		cases := []struct {
			name       string
			status     int
			wantOK     bool
			wantSubstr string
		}{
			{"2xx success", http.StatusOK, true, "HTTP OK"},
			{"redirect refused", http.StatusMovedPermanently, false, "redirected"},
			{"server error", http.StatusInternalServerError, false, "HTTP 500"},
		}
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(c.status)
					// Non-trivial body so the drain reads real bytes.
					_, _ = w.Write([]byte(strings.Repeat("x", 4096)))
				}))
				defer srv.Close()
				if err := db.SetSetting("google_chat_url", srv.URL); err != nil {
					t.Fatalf("SetSetting: %v", err)
				}
				pw := NewProbeWorker(db)
				ok, detail := pw.TestWebhook(context.Background(), "google_chat")
				if ok != c.wantOK {
					t.Errorf("status %d: ok = %v, want %v (detail %q)", c.status, ok, c.wantOK, detail)
				}
				if !strings.Contains(detail, c.wantSubstr) {
					t.Errorf("status %d: detail %q, want substring %q", c.status, detail, c.wantSubstr)
				}
			})
		}
	})
}

// TestTestWebhookSurfacesURLReadError: a transient
// settings-read failure must surface as a database error
// to the operator testing their config — not masquerade as "no <provider>
// webhook URL configured". Since m19 the Test button reads ONE
// ctx-carrying snapshot (getAllSettingsCtx seam), so a locked DB fails
// the snapshot and the test reports the database error before any
// swallow-to-"" "not configured" path can fire.
func TestTestWebhookSurfacesURLReadError(t *testing.T) {
	db := newTestDB(t)
	_ = db.SetSetting("discord_enabled", "1")
	_ = db.SetSetting("discord_url", "http://10.99.99.1/hook")
	pw := NewProbeWorker(db)

	orig := getAllSettingsCtx
	getAllSettingsCtx = func(db *store.Store, ctx context.Context) (map[string]string, error) {
		return nil, errors.New("simulated transient DB lock")
	}
	defer func() { getAllSettingsCtx = orig }()

	ok, msg := pw.TestWebhook(t.Context(), "discord")
	if ok {
		t.Fatalf("TestWebhook ok=true with a failing URL read (msg %q)", msg)
	}
	if msg != "database error reading provider settings" {
		t.Fatalf("TestWebhook msg = %q, want the database error (the swallow-to-empty 'no URL configured' path would report this)", msg)
	}
}

// TestTestWebhookSurfacesChatIDReadError: a transient
// settings-read failure must surface as a database error
// — not post an empty chat_id to Telegram (HTTP 400). Since m19 the
// chat_id comes from the same ctx-carrying snapshot as the URL, so the
// seam failure aborts before any POST. The test must fail BEFORE any POST.
func TestTestWebhookSurfacesChatIDReadError(t *testing.T) {
	withPlainTransport(t, func() {
		db := newTestDB(t)
		_ = db.SetSetting("telegram_enabled", "1")
		var reqCount int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&reqCount, 1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		_ = db.SetSetting("telegram_url", srv.URL)
		_ = db.SetSetting("telegram_chat_id", "111222")
		pw := NewProbeWorker(db)

		orig := getAllSettingsCtx
		getAllSettingsCtx = func(db *store.Store, ctx context.Context) (map[string]string, error) {
			return nil, errors.New("simulated transient DB lock")
		}
		defer func() { getAllSettingsCtx = orig }()

		ok, msg := pw.TestWebhook(t.Context(), "telegram")
		if ok {
			t.Fatalf("TestWebhook ok=true with a failing chat_id read (msg %q)", msg)
		}
		if msg != "database error reading provider settings" {
			t.Fatalf("TestWebhook msg = %q, want the database error", msg)
		}
		if n := atomic.LoadInt32(&reqCount); n != 0 {
			t.Fatalf("endpoint received %d request(s); want 0 (the test must fail before any POST)", n)
		}
	})
}

// TestTestWebhookDiscordPayloadMatchesDelivery: the
// discord test-alert payload must be structurally identical to the
// production delivery payloads — deliverOne and deliverStormSummary both
// send {"content", "allowed_mentions": {"parse": []}}. A test button
// sending map[string]string{"content": ...} with no allowed_mentions has
// no mention-injection risk (hardcoded text), but the test button is where
// an operator verifies their webhook config, and a payload shape the
// production path never sends is a weaker verification — a bridge that
// chokes on allowed_mentions would pass the test and fail real alerts.
func TestTestWebhookDiscordPayloadMatchesDelivery(t *testing.T) {
	withPlainTransport(t, func() {
		db := newTestDB(t)
		_ = db.SetSetting("discord_enabled", "1")
		var (
			mu       sync.Mutex
			captured []byte
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			captured = b
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		_ = db.SetSetting("discord_url", srv.URL)
		pw := NewProbeWorker(db)

		ok, msg := pw.TestWebhook(t.Context(), "discord")
		if !ok {
			t.Fatalf("TestWebhook discord: ok=false (%s)", msg)
		}
		mu.Lock()
		body := captured
		mu.Unlock()
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("captured body is not a JSON object: %v (%q)", err, body)
		}
		if _, ok := payload["content"]; !ok {
			t.Errorf("discord test payload missing 'content': %q", body)
		}
		am, ok := payload["allowed_mentions"].(map[string]any)
		if !ok {
			t.Fatalf("discord test payload missing the 'allowed_mentions' object (deliverOne and deliverStormSummary both send it): %q", body)
		}
		parse, ok := am["parse"].([]any)
		if !ok || len(parse) != 0 {
			t.Errorf("allowed_mentions.parse = %v, want an empty array (the production shape): %q", am["parse"], body)
		}
	})
}

// ---- consolidated from webhook_cleartext_test.go ----

// Cleartext webhook dial hardening.
// validateWebhookURL allows http:// when the host resolves into private
// RFC1918 space (homelab relays). The shared dialer (dialChecked) re-ran the
// BLOCKLIST per dialed IP but not the privacy requirement — so a host with
// MIXED A records (one private, one public), or DNS rebinding between the
// validation lookup and the dial, could deliver the alert body in cleartext
// to a PUBLIC address. http:// deliveries now go through
// webhookClientCleartext whose dialer requires every resolved address to be
// private; https keeps the existing client untouched.

type fakeIPResolver struct {
	m map[string][]net.IP
}

func (f fakeIPResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	if ips, ok := f.m[host]; ok {
		return ips, nil
	}
	return nil, errors.New("no such host (fake): " + host)
}

func withFakeResolver(t *testing.T, m map[string][]net.IP) {
	t.Helper()
	orig := webhookResolver
	webhookResolver = fakeIPResolver{m: m}
	t.Cleanup(func() { webhookResolver = orig })
}

func TestDialCheckedCleartextRejectsPublic(t *testing.T) {
	withFakeResolver(t, map[string][]net.IP{
		"pub.example": {net.ParseIP("8.8.8.8")},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := dialCheckedCleartext(ctx, "tcp", "pub.example:80")
	if err == nil || !strings.Contains(err.Error(), "public") {
		t.Fatalf("pure public target: err = %v, want cleartext/public refusal", err)
	}
}

func TestDialCheckedCleartextRejectsMixedRecords(t *testing.T) {
	// The rebind/mixed-A shape: one private + one public address. The
	// private one would pass the old dialer; strict mode refuses the
	// ambiguous name outright — an operator-controlled name that answers
	// both ways cannot be trusted for cleartext.
	withFakeResolver(t, map[string][]net.IP{
		"mixed.example": {net.ParseIP("10.0.0.5"), net.ParseIP("93.184.216.34")},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := dialCheckedCleartext(ctx, "tcp", "mixed.example:80")
	if err == nil || !strings.Contains(err.Error(), "public") {
		t.Fatalf("mixed A records: err = %v, want cleartext/public refusal", err)
	}
}

func TestDialCheckedCleartextStillBlocksLoopback(t *testing.T) {
	withFakeResolver(t, map[string][]net.IP{
		"lb.example": {net.ParseIP("127.0.0.1")},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := dialCheckedCleartext(ctx, "tcp", "lb.example:80")
	if err == nil {
		t.Fatal("loopback target accepted by cleartext dialer")
	}
	// Blocklisted before dial: the error must be the policy error, not a
	// connection error.
	if strings.Contains(err.Error(), "refused") || strings.Contains(err.Error(), "deadline") {
		t.Fatalf("loopback should be refused by policy pre-dial, got: %v", err)
	}
}

// recordingDialer builds a tcpDialer seam that records the context it
// dials with, so a test can prove dialCheckedCleartext dials on a LIVE
// context.
func recordingDialer(conn net.Conn) *recordedDial {
	return &recordedDial{conn: conn}
}

type recordedDial struct {
	conn   net.Conn
	ctxErr error // ctx.Err() observed at dial time
	called bool
}

func (d *recordedDial) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	d.called = true
	d.ctxErr = ctx.Err()
	return d.conn, nil
}

// TestDialCheckedCleartextDialsOnLiveContext pins the live-context
// contract: the 5s lookup bound must cover ONLY the lookup — the old
// code cancelled the derived context and then handed that dead child to
// DialContext, so every cleartext delivery died with "context canceled"
// before a SYN left the box. The suite stayed green because every
// cleartext test asserts a REFUSAL, and the one "dial" test expected a
// connection error anyway — the success path is only observable through
// the dialer seam.
func TestDialCheckedCleartextDialsOnLiveContext(t *testing.T) {
	withFakeResolver(t, map[string][]net.IP{
		"lan.example": {net.ParseIP("10.0.0.5")},
	})
	c1, c2 := net.Pipe()
	defer c2.Close()
	d := recordingDialer(c1)
	orig := webhookDialer
	webhookDialer = d
	t.Cleanup(func() { webhookDialer = orig })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := dialCheckedCleartext(ctx, "tcp", "lan.example:8080")
	if err != nil {
		t.Fatalf("private cleartext dial failed: %v", err)
	}
	if conn != c1 {
		t.Fatal("dialer result not plumbed through")
	}
	if !d.called {
		t.Fatal("dialer was never called")
	}
	if d.ctxErr != nil {
		t.Fatalf("dial ran on a dead context: %v", d.ctxErr)
	}
}

func TestDialCheckedCleartextPrivateDials(t *testing.T) {
	// All-private resolution passes the policy; the dial itself goes to an
	// unroutable TEST-NET address and fails on connectivity (NOT on a
	// policy error) — proving the guard allows legitimate LAN relays.
	withFakeResolver(t, map[string][]net.IP{
		"lan.example": {net.ParseIP("10.255.255.1")},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, err := dialCheckedCleartext(ctx, "tcp", "lan.example:80")
	if err == nil {
		t.Skip("unexpectedly connected to TEST-NET address; environment oddity")
	}
	if strings.Contains(err.Error(), "public") || strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("private-only target refused by policy: %v", err)
	}
}

func TestWebhookClientForScheme(t *testing.T) {
	if c := webhookClientFor(&url.URL{Scheme: "http"}); c != webhookClientCleartext {
		t.Error("http:// must use the strict cleartext client")
	}
	if c := webhookClientFor(&url.URL{Scheme: "https"}); c != webhookClient {
		t.Error("https:// must use the standard webhook client")
	}
}

// ---- consolidated from webhook_error_body_test.go ----

// TestWebhookBodyDiag pins the Telegram-style error-envelope
// extraction: parameters.retry_after plus a truncated description, and
// (0, "") for empty / non-JSON / foreign shapes.
func TestWebhookBodyDiag(t *testing.T) {
	secs, desc := webhookBodyDiag([]byte(`{"ok":false,"error_code":429,"description":"Too Many Requests: retry later","parameters":{"retry_after":35}}`))
	if secs != 35 || desc != "Too Many Requests: retry later" {
		t.Fatalf("webhookBodyDiag = (%d, %q), want (35, %q)", secs, desc, "Too Many Requests: retry later")
	}
	if secs, desc = webhookBodyDiag(nil); secs != 0 || desc != "" {
		t.Fatalf("webhookBodyDiag(nil) = (%d, %q), want (0, %q)", secs, desc, "")
	}
	if secs, desc = webhookBodyDiag([]byte(`not json`)); secs != 0 || desc != "" {
		t.Fatalf("webhookBodyDiag(non-JSON) = (%d, %q), want (0, %q)", secs, desc, "")
	}
	if secs, desc = webhookBodyDiag([]byte(`{"text":"plain"}`)); secs != 0 || desc != "" {
		t.Fatalf("webhookBodyDiag(foreign shape) = (%d, %q), want (0, %q)", secs, desc, "")
	}
	long := strings.Repeat("a", 300)
	if _, desc = webhookBodyDiag([]byte(`{"description":"` + long + `"}`)); len([]rune(desc)) != 201 {
		t.Fatalf("long description = %d runes, want 201 (200 cap + ellipsis)", len([]rune(desc)))
	}
}

// TestPostJSONHonorsBodyRetryAfter pins the body retry-after: a 429
// carrying parameters.retry_after ONLY in the JSON body (no Retry-After
// header — Telegram's shape) must delay the in-band retry by that long.
// Draining the body to io.Discard and parsing the header only would
// fall back to the fixed schedule (5ms here), re-hitting the provider
// outside its flood window.
func TestPostJSONHonorsBodyRetryAfter(t *testing.T) {
	withPlainTransport(t, func() {
		old := alertRetryDelays
		alertRetryDelays = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond}
		defer func() { alertRetryDelays = old }()
		pw := NewProbeWorker(nil)

		var mu sync.Mutex
		var hits []time.Time
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits = append(hits, time.Now())
			n := len(hits)
			mu.Unlock()
			if n == 1 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				w.Write([]byte(`{"ok":false,"error_code":429,"description":"Too Many Requests: retry later","parameters":{"retry_after":1}}`))
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		if err := pw.postJSON(srv.URL, map[string]any{"text": "x"}); err != nil {
			t.Fatalf("429 (body retry_after) then 200 should succeed: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(hits) != 2 {
			t.Fatalf("hits = %d, want 2", len(hits))
		}
		if gap := hits[1].Sub(hits[0]); gap < 950*time.Millisecond {
			t.Fatalf("retry after 429 came %v later, want >= ~1s (body parameters.retry_after: 1 — a discarded body would not delay)", gap)
		}
	})
}

// TestPostJSON429HeaderBeatsBody pins the precedence: when the provider
// sends BOTH a Retry-After header and a body retry_after, the header (the
// standard mechanism) wins — the body is a fallback, not an override.
func TestPostJSON429HeaderBeatsBody(t *testing.T) {
	withPlainTransport(t, func() {
		old := alertRetryDelays
		alertRetryDelays = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond}
		defer func() { alertRetryDelays = old }()
		pw := NewProbeWorker(nil)

		var mu sync.Mutex
		var hits []time.Time
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits = append(hits, time.Now())
			n := len(hits)
			mu.Unlock()
			if n == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				w.Write([]byte(`{"ok":false,"error_code":429,"description":"Too Many Requests","parameters":{"retry_after":3}}`))
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		if err := pw.postJSON(srv.URL, map[string]any{"text": "x"}); err != nil {
			t.Fatalf("429 then 200 should succeed: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(hits) != 2 {
			t.Fatalf("hits = %d, want 2", len(hits))
		}
		gap := hits[1].Sub(hits[0])
		if gap < 950*time.Millisecond || gap >= 1900*time.Millisecond {
			t.Fatalf("retry gap = %v, want ~1s (header Retry-After: 1 beats body retry_after: 3)", gap)
		}
	})
}

// TestPostJSON400SurfacesBodyDescription pins the 4xx diagnostics: a
// non-retryable 400 must carry the provider's description (a
// misconfigured Telegram chat: "chat not found") in the returned error —
// a header-only report would say only "endpoint returned 400".
func TestPostJSON400SurfacesBodyDescription(t *testing.T) {
	withPlainTransport(t, func() {
		pw := NewProbeWorker(nil)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`))
		}))
		defer srv.Close()
		err := pw.postJSON(srv.URL, map[string]any{"text": "x"})
		if err == nil {
			t.Fatal("400 must not succeed")
		}
		if !strings.Contains(err.Error(), "endpoint returned 400") || !strings.Contains(err.Error(), "chat not found") {
			t.Fatalf("postJSON 400 error = %q, want it to carry the body description", err)
		}
	})
}

// TestWebhookDetailSurfacesBodyDescription pins the test-button side:
// TestWebhook's failure detail for a 400 must include the provider's
// description, so the operator sees what to fix.
func TestWebhookDetailSurfacesBodyDescription(t *testing.T) {
	withPlainTransport(t, func() {
		db := newTestDB(t)
		pw := NewProbeWorker(db)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`))
		}))
		defer srv.Close()
		if _, err := db.Exec(`INSERT INTO settings (setting_key, value) VALUES ('google_chat_url', ?)`, srv.URL); err != nil {
			t.Fatalf("seed settings: %v", err)
		}
		ok, detail := pw.TestWebhook(context.Background(), "google_chat")
		if ok {
			t.Fatal("400 must report failure")
		}
		if !strings.Contains(detail, "endpoint returned HTTP 400") || !strings.Contains(detail, "chat not found") {
			t.Fatalf("TestWebhook detail = %q, want it to carry the body description", detail)
		}
	})
}

// TestDoWebhookPostBodyOnlyOn400 pins the capture scope: the body is
// kept only on 400+ responses; a 2xx body is drained as before (nil
// returned), so successful responses cost nothing extra.
func TestDoWebhookPostBodyOnlyOn400(t *testing.T) {
	withPlainTransport(t, func() {
		pw := NewProbeWorker(nil)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()
		code, _, body, err := pw.doWebhookPost(context.Background(), srv.URL, []byte(`{}`))
		if err != nil || code != 200 {
			t.Fatalf("doWebhookPost = (%d, %v), want (200, nil)", code, err)
		}
		if body != nil {
			t.Fatalf("2xx body = %q, want nil (only 400+ bodies are captured)", body)
		}
	})
}

// ---- consolidated from webhook_ip_test.go ----

// Webhook SSRF guard: 0.0.0.0/8 is blocked wholesale (on Linux the whole block
// routes locally, not just 0.0.0.0), incl. IPv4-mapped IPv6 forms.

// TestCheckWebhookIPBlocksZeroEight locks the 0.0.0.0/8 addition: on Linux
// the whole block routes locally (not just 0.0.0.0), so IsUnspecified()
// alone left http://0.1.2.3 reaching local services.
func TestCheckWebhookIPBlocksZeroEight(t *testing.T) {
	for _, s := range []string{"0.0.0.0", "0.1.2.3", "0.255.255.255"} {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("bad test IP %q", s)
		}
		if err := checkWebhookIP(ip, s); err == nil {
			t.Errorf("checkWebhookIP(%q) = nil, want blocked (0.0.0.0/8 routes local on Linux)", s)
		}
	}
	// IPv4-mapped IPv6 form must be judged as IPv4 too.
	if err := checkWebhookIP(net.ParseIP("::ffff:0.1.2.3"), "::ffff:0.1.2.3"); err == nil {
		t.Error("IPv4-mapped ::ffff:0.1.2.3 not blocked")
	}
}

// TestRedirectTargetAllowed locks the probe redirect guard: same-host hops
// pass (router.local/ -> /login shape), cross-host pivots into loopback /
// link-local metadata are refused, and LAN cross-host hops stay allowed.

// ---- consolidated from webhook_m10_test.go ----

func TestValidateWebhookURLCapsLengthAndPort(t *testing.T) {
	ok := "https://example.com/" + strings.Repeat("a", 2048-len("https://example.com/"))
	if _, _, err := validateWebhookURLNoDNS(ok); err != nil {
		t.Fatalf("2048-byte URL rejected: %v", err)
	}
	if _, _, err := validateWebhookURLNoDNS(ok + "a"); err == nil {
		t.Fatal("2049-byte URL accepted; want a length-cap rejection")
	}
	for _, u := range []string{"https://example.com:0/x", "https://example.com:99999/x", "https://203.0.113.9:70000/"} {
		if _, _, err := validateWebhookURLNoDNS(u); err == nil {
			t.Errorf("%s accepted; a port outside 1-65535 fails every delivery", u)
		}
	}
	for _, u := range []string{"https://example.com:443/x", "https://example.com:65535/", "https://example.com/"} {
		if _, _, err := validateWebhookURLNoDNS(u); err != nil {
			t.Errorf("%s rejected: %v", u, err)
		}
	}
}

// C3 pin: save-time validation must not disagree with the delivery-time
// parser about the host. validateWebhookURLNoDNS once used url.ParseRequestURI
// (no fragment split) while delivery (http.NewRequestWithContext) uses url.Parse
// (splits '#'), so one string could read as different hosts at save vs delivery
// — an SSRF differential. The fix refuses fragments and parses with url.Parse.
// "http://example.com/#x" is ACCEPTED by ParseRequestURI (host example.com) and
// refused here, so it is the discriminator. The finding's userinfo+fragment
// shape is one instance of the same rule: ANY '#' is refused.
// History: docs/DECISIONS.md -> c3-webhook-parser-differential
func TestWebhookURLRejectsFragment(t *testing.T) {
	if _, _, err := validateWebhookURLNoDNS("http://example.com/#x"); err == nil {
		t.Error(`validateWebhookURLNoDNS("http://example.com/#x") = nil, want the fragment refusal`)
	}
	if _, _, err := validateWebhookURLNoDNS("https://relay.example.com/hook#frag"); err == nil {
		t.Error(`validateWebhookURLNoDNS("https://relay.example.com/hook#frag") = nil, want the fragment refusal`)
	}
	if _, _, err := validateWebhookURLNoDNS("https://example.com/hook"); err != nil {
		t.Errorf("validateWebhookURLNoDNS(https://example.com/hook) = %v, want nil (no over-reach)", err)
	}
}

func TestProviderExtraFieldCaps(t *testing.T) {
	long := strings.Repeat("x", 257)
	fine := strings.Repeat("x", 256)
	cases := []struct {
		kind, key string
	}{{"telegram", "chat_id"}, {"smtp", "username"}, {"smtp", "password"}}
	for _, c := range cases {
		if err := validateProviderUpdateNoDNS(c.kind, nil, nil, map[string]string{c.key: fine}, nil); err != nil {
			t.Errorf("%s.%s at the 256B cap rejected: %v", c.kind, c.key, err)
		}
		if err := validateProviderUpdateNoDNS(c.kind, nil, nil, map[string]string{c.key: long}, nil); err == nil {
			t.Errorf("%s.%s of 257 bytes accepted; want a length-cap rejection", c.kind, c.key)
		}
	}
}

type m10CountingResolver struct {
	n   atomic.Int32
	ips []net.IP
}

func (r *m10CountingResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	r.n.Add(1)
	if r.ips != nil {
		return r.ips, nil
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

// dialChecked's lookup is bounded (webhookLookupTimeout) even when the
// caller's ctx has no deadline: a hung resolver must not pin the delivery.
func TestDialCheckedLookupBounded(t *testing.T) {
	origR, origT := webhookResolver, webhookLookupTimeout
	webhookResolver, webhookLookupTimeout = &m10CountingResolver{}, 100*time.Millisecond
	t.Cleanup(func() { webhookResolver, webhookLookupTimeout = origR, origT })
	done := make(chan error, 1)
	go func() {
		_, err := dialChecked(context.Background(), "tcp", "hang.test:443")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("dialChecked returned nil error from a hung resolver")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dialChecked lookup is unbounded: still blocked 2s past a 100ms lookup timeout")
	}
}

// dialCheckedCleartext must not hit DNS for an IP literal (parity with
// dialChecked's net.ParseIP fast path).
func TestDialCheckedCleartextIPLiteralSkipsDNS(t *testing.T) {
	r := &m10CountingResolver{ips: []net.IP{net.ParseIP("10.0.0.9")}}
	orig := webhookResolver
	webhookResolver = r
	t.Cleanup(func() { webhookResolver = orig })
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, _ = dialCheckedCleartext(ctx, "tcp", "10.0.0.9:9")
	if n := r.n.Load(); n != 0 {
		t.Fatalf("resolver called %d times for an IP literal", n)
	}
}

// ---- consolidated from webhook_probe_test.go ----

// Diagnostic probe (temporary): for a battery of IPv6/localhost spellings,
// print Hostname(), ParseIP result, and the real validateWebhookURL verdict.
// Deleted after inspection.
func TestProbeIPv6EdgeCases(t *testing.T) {
	cases := []string{
		"http://[::1]:8080/hook",
		"https://[::1]:8080/hook",
		"http://[::1%eth0]:8080/hook",
		"https://[::1%eth0]:8080/hook",
		"http://[fe80::1]:8080/hook",
		"https://[fe80::1]:8080/hook",
		"http://[fe80::1%eth0]:8080/hook",
		"https://[fe80::1%eth0]:8080/hook",
		"http://[::ffff:127.0.0.1]:8080/hook",
		"https://[::ffff:127.0.0.1]:8080/hook",
		"http://[2001:db8::1]:8080/hook",
		"https://[2001:db8::1]:8080/hook",
		"http://[fc00::1]:8080/hook",
		"https://[fc00::1]:8080/hook",
		"http://localhost/hook",
		"https://localhost/hook",
		"http://myhost.localhost/hook",
		"http://myhost.local/hook",
		"http://::1/hook", // no brackets, no port
	}
	for _, raw := range cases {
		u, perr := url.ParseRequestURI(raw)
		host := ""
		if perr == nil {
			host = u.Hostname()
		}
		ip := net.ParseIP(host)
		ipStr := "<nil>"
		if ip != nil {
			ipStr = ip.String() + " loop=" + strconv.FormatBool(ip.IsLoopback()) + " linkloc=" + strconv.FormatBool(ip.IsLinkLocalUnicast()) + " priv=" + strconv.FormatBool(ip.IsPrivate())
		}
		err := validateWebhookURL(context.Background(), raw)
		verdict := "ALLOWED"
		if err != nil {
			verdict = "REFUSED: " + err.Error()
		}
		t.Logf("raw=%-34s host=%-16s parseIP=%-40s => %s", raw, host, ipStr, verdict)
	}
}

// ---- consolidated from webhook_redaction_test.go ----

// ---------------------------------------------------------------- M8

func TestFix_M8_RedactErrDropsURL(t *testing.T) {
	secret := "bot123456:SECRETTOKEN"
	_, err := http.NewRequest("POST", "http://x/"+secret, nil)
	_ = err
	ue := &url.Error{Op: "Post", URL: "https://api.telegram.org/" + secret + "/sendMessage", Err: errors.New("connection refused")}
	r := redactErr(fmt.Errorf("wrapped: %w", ue))
	if strings.Contains(r.Error(), "SECRETTOKEN") || strings.Contains(r.Error(), "telegram") {
		t.Fatalf("redacted error still leaks the URL: %q", r.Error())
	}
	if !strings.Contains(r.Error(), "connection refused") {
		t.Fatalf("redacted error lost the cause: %q", r.Error())
	}
	plain := errors.New("plain")
	if redactErr(plain) != plain {
		t.Fatal("non-url errors must pass through unchanged")
	}
}

func TestFix_M8_PostJSONErrorDoesNotLeakToken(t *testing.T) {
	withPlainTransport(t, func() {
		old := alertRetryDelays
		alertRetryDelays = nil
		defer func() { alertRetryDelays = old }()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
		srv.Close() // refuse connections
		pw := NewProbeWorker(nil)
		err := pw.postJSON(srv.URL+"/bot123:SECRETTOKEN/sendMessage", map[string]any{"text": "x"})
		if err == nil {
			t.Fatal("expected an error")
		}
		if strings.Contains(err.Error(), "SECRETTOKEN") {
			t.Fatalf("postJSON error leaks the token: %q", err.Error())
		}
	})
}

// ---- consolidated from webhook_reserved_test.go ----

// TestCheckWebhookIPReservedRanges pins the CGNAT / benchmark blocklist:
// Go's net.IP.IsPrivate() covers ONLY RFC1918 + ULA, so
// IETF-reserved-for-testing (198.18.0.0/15) and Carrier-Grade NAT
// (100.64.0.0/10) were passing checkWebhookIP — a webhook pointed at them
// would silently never be delivered. This test locks those ranges as blocked
// AND locks the design boundary: RFC1918 (the homelab relay) stays ALLOWED.
func TestCheckWebhookIPReservedRanges(t *testing.T) {
	// Reserved-for-testing + CGNAT: must be blocked.
	blocked := []string{
		"198.18.0.1",      // 198.18.0.0/15 bottom
		"198.19.255.254",  // 198.18.0.0/15 top
		"100.64.0.1",      // CGNAT 100.64.0.0/10 bottom
		"100.127.255.254", // CGNAT 100.64.0.0/10 top
	}
	for _, s := range blocked {
		if err := checkWebhookIP(net.ParseIP(s), "rebind.example"); err == nil {
			t.Errorf("checkWebhookIP(%s) = nil, want refusal (reserved-for-testing / CGNAT must be blocked)", s)
		} else if !strings.Contains(err.Error(), "reserved or carrier-NAT") {
			t.Errorf("checkWebhookIP(%s) error = %q, want the reserved/CGNAT refusal", s, err.Error())
		}
	}

	// Just OUTSIDE the blocked ranges: must still be allowed (we don't over-
	// block the public space).
	for _, s := range []string{"198.17.255.254", "198.20.0.1", "100.63.255.254", "100.128.0.1"} {
		if err := checkWebhookIP(net.ParseIP(s), "public.example"); err != nil {
			t.Errorf("checkWebhookIP(%s) = %v, want allow (just outside the blocked ranges)", s, err)
		}
	}

	// The design boundary: RFC1918 is the homelab-relay category and stays
	// ALLOWED. (10.99.99.10 is also asserted in TestCheckWebhookIPDelta;
	// re-assert the full RFC1918 triad here so a future "tighten everything"
	// edit can't silently break the documented use case.)
	for _, s := range []string{"10.0.0.1", "172.16.0.1", "10.99.99.1"} {
		if err := checkWebhookIP(net.ParseIP(s), "ntfy.lan"); err != nil {
			t.Errorf("checkWebhookIP(%s) = %v, want allow (RFC1918 homelab relay must stay allowed)", s, err)
		}
	}
}

// ---- consolidated from webhook_retry_test.go ----

// ---------------------------------------------------------------- M9

func TestFix_M9_RetriesTransientFailuresOnly(t *testing.T) {
	withPlainTransport(t, func() {
		old := alertRetryDelays
		alertRetryDelays = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond}
		defer func() { alertRetryDelays = old }()
		pw := NewProbeWorker(nil)

		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hits.Add(1) < 3 {
				w.WriteHeader(503)
				return
			}
			w.WriteHeader(200)
		}))
		defer srv.Close()
		if err := pw.postJSON(srv.URL, map[string]any{"text": "x"}); err != nil {
			t.Fatalf("503,503,200 should succeed after retries: %v", err)
		}
		if hits.Load() != 3 {
			t.Fatalf("hits = %d, want 3", hits.Load())
		}

		var h400 atomic.Int32
		bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h400.Add(1); w.WriteHeader(400) }))
		defer bad.Close()
		if err := pw.postJSON(bad.URL, map[string]any{"text": "x"}); err == nil {
			t.Fatal("400 must be an error")
		}
		if h400.Load() != 1 {
			t.Fatalf("400 was retried %d times, want 1 attempt", h400.Load())
		}

		var h500 atomic.Int32
		down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h500.Add(1); w.WriteHeader(500) }))
		defer down.Close()
		if err := pw.postJSON(down.URL, map[string]any{"text": "x"}); err == nil {
			t.Fatal("persistent 500 must be an error")
		}
		if h500.Load() != 3 {
			t.Fatalf("persistent 500 attempts = %d, want 3", h500.Load())
		}
	})
}

func TestFix_M9_RetryStopsOnShutdown(t *testing.T) {
	withPlainTransport(t, func() {
		old := alertRetryDelays
		alertRetryDelays = []time.Duration{time.Hour}
		defer func() { alertRetryDelays = old }()
		pw := NewProbeWorker(nil)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
		defer srv.Close()
		done := make(chan struct{})
		go func() { pw.postJSON(srv.URL, map[string]any{"text": "x"}); close(done) }()
		time.Sleep(100 * time.Millisecond)
		pw.StopAlerts()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("postJSON kept sleeping through StopAlerts")
		}
	})
}

func fcProviders(t *testing.T, db *store.Store, urls map[string]string) {
	t.Helper()
	for kind, u := range urls {
		if err := db.SetSetting(kind+"_url", u); err != nil {
			t.Fatal(err)
		}
		if err := db.SetSetting(kind+"_enabled", "1"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFix_M9_ProvidersAreIndependentAndParallel(t *testing.T) {
	withPlainTransport(t, func() {
		old := alertRetryDelays
		alertRetryDelays = nil
		defer func() { alertRetryDelays = old }()
		db := fcDB(t)
		var slowHits, fastHits atomic.Int32
		slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			slowHits.Add(1)
			time.Sleep(600 * time.Millisecond)
		}))
		defer slow.Close()
		fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fastHits.Add(1) }))
		defer fast.Close()
		fcProviders(t, db, map[string]string{"google_chat": slow.URL, "discord": fast.URL})
		pw := NewProbeWorker(db)
		start := time.Now()
		ok := pw.sendWebhook("id", "n", "10.0.0.1", "up", "error", 0, false)
		if ok != deliveryOK || slowHits.Load() != 1 || fastHits.Load() != 1 {
			t.Fatalf("ok=%v slow=%d fast=%d", ok, slowHits.Load(), fastHits.Load())
		}
		// Parallel: fast one must not have waited behind the slow one, so total ~600ms not ~1.2s.
		if el := time.Since(start); el > 1100*time.Millisecond {
			t.Errorf("providers look sequential: %v", el)
		}
	})
}

func TestFix_M9_SendWebhookReportsTotalFailure(t *testing.T) {
	withPlainTransport(t, func() {
		old := alertRetryDelays
		alertRetryDelays = nil
		defer func() { alertRetryDelays = old }()
		db := fcDB(t)
		bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
		defer bad.Close()
		fcProviders(t, db, map[string]string{"discord": bad.URL})
		pw := NewProbeWorker(db)
		if pw.sendWebhook("id", "n", "t", "up", "error", 0, false) != deliveryRetryable {
			t.Fatal("all providers failed transiently (500) but sendWebhook did not report retryable")
		}
		// no providers configured => nothing to retry => reported as delivered
		db2 := fcDB(t)
		if NewProbeWorker(db2).sendWebhook("id", "n", "t", "up", "error", 0, false) != deliveryOK {
			t.Fatal("no providers configured must not be treated as a failure")
		}
	})
}

func TestFix_M9_FailedErrorAlertSchedulesRetry(t *testing.T) {
	withPlainTransport(t, func() {
		old := alertRetryDelays
		alertRetryDelays = nil
		defer func() { alertRetryDelays = old }()
		db := fcDB(t)
		fcSensor(t, db, "s", "s", "active")
		bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
		defer bad.Close()
		fcProviders(t, db, map[string]string{"discord": bad.URL})
		pw := NewProbeWorker(db)
		retryTS := time.Now().UTC()
		pw.setAlertState(context.Background(), "s", "error", retryTS)
		pw.launchAlert(func() {
			if pw.sendAlert("s", "s", "t", "up", "error", 0) != deliveryOK {
				pw.scheduleAlertRetry("s", "error", retryTS)
			}
		})
		pw.DrainAlerts(5 * time.Second)
		var st, ts string
		if err := db.QueryRow(`SELECT status,last_ts FROM alert_state WHERE sensor_id='s'`).Scan(&st, &ts); err != nil {
			t.Fatal(err)
		}
		last, err := parseTSForRealert(ts)
		if err != nil {
			t.Fatal(err)
		}
		// default re-alert interval is 30m; retry is scheduled ~1m out => last_ts ~29m in the past
		if age := time.Since(last); age < 25*time.Minute {
			t.Fatalf("alert_state.last_ts only %v old; a failed delivery must backdate it so the next tick retries", age)
		}
		// realert_min=0 means "alert once only": never schedule a retry.
		// The gate reads the settings SNAPSHOT, so reload it after the change
		// (the production path does this in handleSettingsPut after the
		// settings commit).
		db.SetSetting("realert_min", "0")
		pw.reloadAlertSettings()
		retryTS2 := time.Now().UTC()
		pw.setAlertState(context.Background(), "s", "error", retryTS2)
		pw.scheduleAlertRetry("s", "error", retryTS2)
		db.QueryRow(`SELECT last_ts FROM alert_state WHERE sensor_id='s'`).Scan(&ts)
		last, _ = parseTSForRealert(ts)
		if time.Since(last) > time.Minute {
			t.Fatal("realert_min=0 must not backdate")
		}
	})
}

// TestScheduleAlertRetryBackdatesMemCopy pins the write-through: the
// in-memory alert-state copy is backdated WITH the alert_state row.
// maybeRealert reads alertMem first and the entry is ALWAYS present on the
// sustained-error path (the initial alert seeded it), so a DB-only backdate
// is invisible and the ~1-minute all-providers-failed retry never fires.
func TestScheduleAlertRetryBackdatesMemCopy(t *testing.T) {
	withPlainTransport(t, func() {
		old := alertRetryDelays
		alertRetryDelays = nil
		defer func() { alertRetryDelays = old }()
		oldAfter := alertRetryAfter
		alertRetryAfter = 50 * time.Millisecond
		defer func() { alertRetryAfter = oldAfter }()
		db := fcDB(t)
		fcSensor(t, db, "s", "s", "active")
		var hits atomic.Int32
		bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(500)
		}))
		defer bad.Close()
		fcProviders(t, db, map[string]string{"discord": bad.URL})
		pw := NewProbeWorker(db)

		// Initial alert fails (provider 500) -> retry scheduled.
		retryTS3 := time.Now().UTC()
		pw.setAlertState(context.Background(), "s", "error", retryTS3)
		if pw.sendAlert("s", "s", "t", "up", "error", 0) == deliveryOK {
			t.Fatal("delivery must fail")
		}
		pw.scheduleAlertRetry("s", "error", retryTS3)

		// Direct pin: the mem copy is backdated, not just the DB row.
		pw.alertMemMu.Lock()
		mem, ok := pw.alertMem["s"]
		pw.alertMemMu.Unlock()
		if !ok {
			t.Fatal("alertMem entry missing after setAlertState")
		}
		if age := time.Since(mem.ts); age < 25*time.Minute {
			t.Fatalf("alertMem ts only %v old; the mem copy must be backdated with the DB row", age)
		}

		// End-to-end pin: once ~alertRetryAfter has elapsed, the sustained
		// error tick retries. (Old shape: mem ts un-backdated -> no retry
		// delivery.)
		base := hits.Load()
		time.Sleep(100 * time.Millisecond)
		c := sensorConfig{id: "s", name: "s", target: "t"}
		pw.maybeRealert(context.Background(), c, "error", 0)
		pw.DrainAlerts(5 * time.Second)
		if hits.Load() != base+1 {
			t.Fatalf("sustained-error tick after failed delivery: %d provider hits, want %d (the ~1m retry)", hits.Load(), base+1)
		}

		// Status guard: a recovered sensor's mem entry is not backdated.
		upTS := time.Now().UTC()
		pw.setAlertState(context.Background(), "s", "up", upTS)
		pw.scheduleAlertRetry("s", "error", upTS)
		pw.alertMemMu.Lock()
		memUp, _ := pw.alertMem["s"]
		pw.alertMemMu.Unlock()
		if time.Since(memUp.ts) > time.Minute {
			t.Fatal("scheduleAlertRetry backdated a mem entry whose status no longer matches")
		}
	})
}

// TestResetAlertStatesStampsMemCopy pins the maintenance-exit suppression
// contract: ResetAlertStates stamps the in-memory alert-state copies WITH
// the alert_state rows. Maintenance pauses every sensor (no probe ticks, no
// setAlertState refresh), so a sensor in error longer than the re-alert
// interval keeps a stale mem.ts through the window; without the
// write-through the first post-maintenance tick re-alerts immediately.
func TestResetAlertStatesStampsMemCopy(t *testing.T) {
	withPlainTransport(t, func() {
		old := alertRetryDelays
		alertRetryDelays = nil
		defer func() { alertRetryDelays = old }()
		db := fcDB(t)
		fcSensor(t, db, "s", "s", "active")
		var hits atomic.Int32
		bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(500)
		}))
		defer bad.Close()
		fcProviders(t, db, map[string]string{"discord": bad.URL})
		pw := NewProbeWorker(db)

		// In error 45m (past the 30-min interval), then maintenance
		// pauses it — no ticks to refresh the mem copy.
		pw.setAlertState(context.Background(), "s", "error", time.Now().UTC().Add(-45*time.Minute))
		pw.ResetAlertStates()

		// Direct pin: the mem copy is stamped to now, not 45m stale.
		pw.alertMemMu.Lock()
		mem, ok := pw.alertMem["s"]
		pw.alertMemMu.Unlock()
		if !ok {
			t.Fatal("alertMem entry missing after setAlertState")
		}
		if age := time.Since(mem.ts); age > time.Minute {
			t.Fatalf("alertMem ts %v old after ResetAlertStates; the mem copy must be stamped with the DB row", age)
		}

		// End-to-end pin: the first sustained-error tick after leaving
		// maintenance must NOT re-alert. (Old shape: stale mem ts ->
		// immediate re-alert.)
		base := hits.Load()
		c := sensorConfig{id: "s", name: "s", target: "t"}
		pw.maybeRealert(context.Background(), c, "error", 0)
		pw.DrainAlerts(5 * time.Second)
		if hits.Load() != base {
			t.Fatalf("first tick after maintenance: %d provider hits, want 0 (ResetAlertStates must suppress the immediate re-alert)", hits.Load()-base)
		}
	})
}

// ---- consolidated from webhook_ssrf_dial_test.go ----

// --- Webhook/SMTP SSRF & dialer pins ---
//
// Four defects: (1) dialChecked returned (nil, nil) on an empty-but-
// successful resolver result — a nil-conn panic in smtp.go's
// conn.SetDeadline and inside net/http; (2) the .local/.localhost suffix
// checks did not strip trailing dots, so "printer.local." / "localhost."
// bypassed the only thing keeping mDNS names out of the http-relay path;
// (3) the save-time http gate accepted ANY-private resolution while the
// dial-time rule (dialCheckedCleartext) requires ALL-private — a host with
// mixed A records saved clean and then failed EVERY delivery; (4)
// embeddedIPv4 matched ff ff 00 00 in bytes 8-11 without requiring the
// first 8 bytes to be zero, misclassifying genuine IPv6 addresses (and
// false-blocking a literal whose trailing quad sat in a blocked IPv4
// range).

// TestDialCheckedEmptyResolverResult: a resolver that SUCCEEDS with an
// empty answer must yield a dial ERROR, not (nil, nil) — (nil, nil)
// would panic at the first dereference of the conn (smtp.go's
// conn.SetDeadline, net/http inside the transport).
func TestDialCheckedEmptyResolverResult(t *testing.T) {
	withFakeResolver(t, map[string][]net.IP{
		"empty.example": {}, // present key, empty answer: ([]net.IP)(nil-free) + nil error
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := dialChecked(ctx, "tcp", "empty.example:80")
	if err == nil {
		t.Fatal("empty resolver result: err = nil, want an explicit no-IP error (the old (nil, nil) panics the caller)")
	}
	if conn != nil {
		t.Errorf("empty resolver result: conn = %v, want nil", conn)
	}
	if !strings.Contains(err.Error(), "no IP address") {
		t.Errorf("empty resolver result: err = %v, want the no-IP diagnostic", err)
	}
}

// TestValidateWebhookURLTrailingDot: the FQDN form (trailing dot) must not
// bypass the .local/.localhost suffix rejection — DNS treats the dotted
// name as the same name, so the bypass is a pure save-time filter hole.
func TestValidateWebhookURLTrailingDot(t *testing.T) {
	cases := []struct {
		raw  string
		want bool // true = must be rejected
	}{
		{"http://printer.local.", true},               // the reported bypass: mDNS + cleartext
		{"https://localhost.", true},                  // the reported bypass: loopback
		{"http://localhost.", true},                   // cleartext loopback, dotted
		{"https://printer.local", true},               // control: undotted .local still blocked
		{"http://printer.local", true},                // control: undotted .local still blocked
		{"https://printer.local..", true},             // multiple trailing dots
		{"https://relay.example.com", false},          // positive control: normal host
		{"https://my.local.relay.example.com", false}, // ".local" inside the name is fine
	}
	for _, c := range cases {
		_, _, err := validateWebhookURLNoDNS(c.raw)
		if c.want && err == nil {
			t.Errorf("%s: accepted, want the mDNS/localhost suffix rejection (trailing-dot bypass)", c.raw)
		}
		if !c.want && err != nil {
			t.Errorf("%s: rejected (%v), want accepted", c.raw, err)
		}
	}
}

// TestValidateWebhookURLCleartextAllPrivate: the save-time http gate must
// be at least as strict as the dial-time rule (dialCheckedCleartext
// requires EVERY answer private). A host with mixed A records (one
// private, one public) would save clean and then fail EVERY delivery
// with "resolved to a public address" — a URL that can never deliver.
func TestValidateWebhookURLCleartextAllPrivate(t *testing.T) {
	withFakeResolver(t, map[string][]net.IP{
		"mixed.example": {net.ParseIP("10.0.0.5"), net.ParseIP("93.184.216.34")},
		"lan.example":   {net.ParseIP("10.0.0.5"), net.ParseIP("192.168.1.10")},
	})
	// Mixed records over http: the dial rule would refuse this on every
	// delivery, so save must refuse it too.
	if err := validateWebhookURL(context.Background(), "http://mixed.example/hook"); err == nil {
		t.Error("mixed A records over http://: accepted at save, but dialCheckedCleartext refuses it on every delivery")
	} else if !strings.Contains(err.Error(), "https://") {
		t.Errorf("mixed A records over http://: err = %v, want the https-required message", err)
	}
	// All-private over http: a legitimate LAN relay — must save.
	if err := validateWebhookURL(context.Background(), "http://lan.example/hook"); err != nil {
		t.Errorf("all-private over http://: rejected (%v), want accepted (LAN relay)", err)
	}
	// The gate is scheme-scoped: the same mixed name over https is fine
	// (TLS to a public address is the normal case).
	if err := validateWebhookURL(context.Background(), "https://mixed.example/hook"); err != nil {
		t.Errorf("mixed A records over https://: rejected (%v), want accepted", err)
	}
}

// TestEmbeddedIPv4ZeroPrefixRequired: the ff ff 00 00 layout is an
// embedded form ONLY with a zero leading 8 bytes (what the :: in
// ::ffff:0:a.b.c.d expands to). A genuine ULA/GUA with ffff:0000 in
// bytes 8-11 must not have its trailing 32 bits judged as IPv4 —
// judging them would false-block fd12:3456::ffff:0:a9fe:1 (a perfectly
// legitimate ULA) as 169.254.0.1.
func TestEmbeddedIPv4ZeroPrefixRequired(t *testing.T) {
	// The recognized layout is still recognized (zero prefix + ff ff 00 00).
	if v4 := embeddedIPv4(net.ParseIP("::ffff:0:127.0.0.1")); v4 == nil || v4.String() != "127.0.0.1" {
		t.Errorf("embeddedIPv4(::ffff:0:127.0.0.1) = %v, want 127.0.0.1", v4)
	}
	// The all-zeros-12 layout is still recognized.
	if v4 := embeddedIPv4(net.ParseIP("::127.0.0.1")); v4 == nil || v4.String() != "127.0.0.1" {
		t.Errorf("embeddedIPv4(::127.0.0.1) = %v, want 127.0.0.1", v4)
	}
	// A genuine ULA with ffff:0000 in bytes 8-11 and a NON-ZERO prefix is
	// not an embedded form — no IPv4 view at all.
	ula := net.ParseIP("fd12:3456::ffff:0:a9fe:1")
	if v4 := embeddedIPv4(ula); v4 != nil {
		t.Errorf("embeddedIPv4(fd12:3456::ffff:0:a9fe:1) = %v, want nil (genuine IPv6)", v4)
	}
	// End-to-end: the ULA above carries a trailing quad in 169.254/16, so
	// a trailing-quad-as-IPv4 view would false-block it. The embedded-aware
	// check passes.
	if err := checkWebhookIP(ula, "ula.example"); err != nil {
		t.Errorf("checkWebhookIP(fd12:3456::ffff:0:a9fe:1) = %v, want nil (the embedded view was a false positive)", err)
	}
	// Same shape, a GUA (non-ULA) prefix: also legitimate.
	gua := net.ParseIP("2606:4700::ffff:0:a9fe:1")
	if err := checkWebhookIP(gua, "gua.example"); err != nil {
		t.Errorf("checkWebhookIP(2606:4700::ffff:0:a9fe:1) = %v, want nil", err)
	}
	// Controls: the embedded forms with a BLOCKED trailing quad are still
	// blocked (the fix must not weaken the real detections).
	if err := checkWebhookIP(net.ParseIP("::ffff:0:169.254.0.1"), "meta.example"); err == nil {
		t.Error("::ffff:0:169.254.0.1 accepted, want blocked (embedded metadata address)")
	}
	if err := checkWebhookIP(net.ParseIP("::169.254.0.1"), "meta2.example"); err == nil {
		t.Error("::169.254.0.1 accepted, want blocked (IPv4-compatible metadata address)")
	}
	if err := checkWebhookIP(net.ParseIP("::ffff:0:127.0.0.1"), "lb.example"); err == nil {
		t.Error("::ffff:0:127.0.0.1 accepted, want blocked (embedded loopback)")
	}
}

// ---- consolidated from m13_imds_v4_test.go ----

// m13: the AWS/GCP/Azure IPv4 metadata address is PUBLIC before the
// link-local check — otherwise 169.254.169.254 classifies private and a
// self-signed cert from the metadata endpoint is accepted.
// History: docs/DECISIONS.md -> m-batch-20261214-m13-imds-v4-public.
func TestM13ImdsV4Public(t *testing.T) {
	if !isPublicProbeIP("169.254.169.254") {
		t.Fatal("IPv4 IMDS classified private — self-signed cert would be accepted")
	}
	// A non-IMDS link-local address stays private (exact entry, not the range).
	if isPublicProbeIP("169.254.99.99") {
		t.Fatal("non-IMDS link-local wrongly classified public")
	}
	// Regression: the pre-existing IMDS entries still public.
	if !isPublicProbeIP("100.100.100.200") || !isPublicProbeIP("fd00:ec2::254") {
		t.Fatal("regression: existing IMDS entries no longer public")
	}
}

// ---- consolidated from m19_testwebhook_snapshot_test.go ----

// m19: TestWebhook reads ONE context-carrying settings snapshot — no
// per-key context-less reads (torn pairs against a concurrent
// PUT /api/settings), no discarded smtp_host query.
// History: docs/DECISIONS.md -> m-batch-20261214-m19-testwebhook-snapshot.
func TestM19TestWebhookSnapshot(t *testing.T) {
	src := readSource(t, "alerts_transport.go")
	i := strings.Index(src, "func (pw *ProbeWorker) TestWebhook")
	if i < 0 {
		t.Fatal("TestWebhook not found")
	}
	rest := src[i:]
	if j := strings.Index(rest[1:], "\nfunc "); j >= 0 {
		rest = rest[:j+1]
	}
	if !strings.Contains(rest, "getAllSettingsCtx(pw.db, ctx)") {
		t.Fatal("TestWebhook does not read a ctx-carrying snapshot")
	}
	if strings.Contains(rest, "getSettingErr(pw.db") {
		t.Fatal("per-key context-less read still present in TestWebhook")
	}
	if strings.Contains(rest, "getAllSettings(pw.db)") {
		t.Fatal("redundant context-less bulk read still present in TestWebhook")
	}
}

// ---- consolidated from webhook_dial_budget_test.go ----
func TestDialAttemptSliceFloor(t *testing.T) {
	if got := dialAttemptSlice(2*time.Second, 8, 0); got != time.Second {
		t.Fatalf("dialAttemptSlice floor = %v, want 1s", got)
	}
}

func TestDialAttemptSliceClamp(t *testing.T) {
	if got := dialAttemptSlice(400*time.Millisecond, 8, 0); got != 200*time.Millisecond {
		t.Fatalf("dialAttemptSlice clamp/reserve = %v, want 200ms (half-budget fallback reserve)", got)
	}
}

func TestDialAttemptSliceCap(t *testing.T) {
	if got := dialAttemptSlice(10*time.Second, 2, 0); got != 3*time.Second {
		t.Fatalf("dialAttemptSlice cap = %v, want 3s", got)
	}
}

func TestDialAttemptSliceFinalRemainder(t *testing.T) {
	if got := dialAttemptSlice(10*time.Second, 2, 1); got != 10*time.Second {
		t.Fatalf("final attempt remainder = %v, want 10s", got)
	}
}

type budgetDialRecorder struct {
	calls     int
	deadlines []time.Duration
}

func (r *budgetDialRecorder) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	r.calls++
	if dl, ok := ctx.Deadline(); ok {
		r.deadlines = append(r.deadlines, time.Until(dl))
	} else {
		r.deadlines = append(r.deadlines, -1)
	}
	return nil, errors.New("dial budget probe")
}

func TestDialIPsSlicedWithCapsAddressList(t *testing.T) {
	ips := make([]net.IP, 12)
	for i := range ips {
		ips[i] = net.IPv4(192, 0, 2, byte(i+1))
	}
	recorder := &budgetDialRecorder{}
	_, err := dialIPsSlicedWith(context.Background(), recorder, "tcp", "80", ips)
	if err == nil {
		t.Fatal("fake dialer unexpectedly succeeded")
	}
	if recorder.calls != 8 {
		t.Fatalf("dial attempts = %d, want 8 (first eight checked addresses only)", recorder.calls)
	}
	for i, deadline := range recorder.deadlines {
		if deadline != -1 {
			t.Fatalf("attempt %d gained a deadline without a parent deadline: %v", i, deadline)
		}
	}
}
