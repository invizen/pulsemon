package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"pulsemon/internal/store"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSmtpBody(t *testing.T) {
	b := smtpBody("up", "error", "zenkub1", "192.168.1.10", 0)
	for _, want := range []string{
		"❌", "pulsemon: error", "Sensor: zenkub1",
		"Target: 192.168.1.10", "State: error",
	} {
		if !strings.Contains(b, want) {
			t.Fatalf("smtpBody missing %q in:\n%s", want, b)
		}
	}
	// No RTT for a down ICMP sensor: no Ping line.
	if strings.Contains(b, "Ping:") {
		t.Fatalf("unexpected Ping line in down body:\n%s", b)
	}
}

func TestSmtpBodyWithRTT(t *testing.T) {
	b := smtpBody("up", "warning", "nas", "10.0.0.5", 120.4)
	if !strings.Contains(b, "Ping: 120 ms") {
		t.Fatalf("expected Ping line, got:\n%s", b)
	}
}

func TestSmtpBodyRe(t *testing.T) {
	b := smtpBodyRe("error", "zenkub1", "192.168.1.10", 0)
	for _, want := range []string{"❌", "re-alert", "State: error"} {
		if !strings.Contains(b, want) {
			t.Fatalf("smtpBodyRe missing %q in:\n%s", want, b)
		}
	}
}

func TestSmtpSubject(t *testing.T) {
	if got := smtpSubject("error", "up"); got != "✅ pulsemon: recovered" {
		t.Fatalf("recovery subject = %q", got)
	}
	if got := smtpSubject("error", "warning"); got != "⚠️ pulsemon: partial recovery" {
		t.Fatalf("partial-recovery subject = %q", got)
	}
	if got := smtpSubject("up", "error"); got != "pulsemon: error" {
		t.Fatalf("error subject = %q", got)
	}
}

func TestSmtpPort(t *testing.T) {
	cases := []struct {
		in      string
		want    int
		wantErr bool
	}{
		{"587", 587, false},
		{"465", 465, false},
		{"25", 25, false},
		{"  993  ", 993, false}, // trimmed
		{"0", 0, true},          // out of range
		{"65536", 0, true},      // out of range
		{"abc", 0, true},        // not a number
		{"", 0, true},           // empty
	}
	for _, c := range cases {
		got, err := smtpPort(c.in)
		if c.wantErr && err == nil {
			t.Fatalf("smtpPort(%q): expected error, got %d", c.in, got)
		}
		if !c.wantErr && err != nil {
			t.Fatalf("smtpPort(%q): unexpected error %v", c.in, err)
		}
		if !c.wantErr && got != c.want {
			t.Fatalf("smtpPort(%q) = %d, want %d", c.in, got, c.want)
		}
	}
}

func TestSmtpHasURL(t *testing.T) {
	db := newTestDB(t)
	// No host, no to → false.
	if smtpHasURL(db) {
		t.Fatal("expected false with no config")
	}
	// Host only (no recipient) → false: a host alone can't deliver.
	db.SetSetting("smtp_host", "smtp.example.com")
	if smtpHasURL(db) {
		t.Fatal("expected false with host but no recipient")
	}
	// Host + recipient, no sender → false: a missing sender produces
	// MAIL FROM:<> (a null reverse path submission servers reject with 501).
	db.SetSetting("smtp_to", "ops@example.com")
	if smtpHasURL(db) {
		t.Fatal("expected false with host and recipient but no sender")
	}
	// All three → true.
	db.SetSetting("smtp_from", "alerts@example.com")
	if !smtpHasURL(db) {
		t.Fatal("expected true with host, sender, and recipient")
	}
}

func TestSmtpAddr(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"alerts@home.lan", "alerts@home.lan", false},
		{"  ops@example.com  ", "ops@example.com", false},        // trimmed
		{`PulseMon <alerts@home.lan>`, "alerts@home.lan", false}, // display name → bare
		{`"Invizen Ops" <ops@home.lan>`, "ops@home.lan", false},
		{"", "", true},                         // empty
		{"a@x.com, b@y.com", "", true},         // recipient list
		{"a@x.com\r\nX-Injected: 1", "", true}, // CR/LF injection
		{"a@x.com\nBcc: evil@x.com", "", true}, // LF injection
		{"not an address", "", true},           // garbage
		{"Display <a@b>", "a@b", false},        // unquoted display name
	}
	for _, c := range cases {
		got, err := smtpAddr(c.in)
		if c.wantErr && err == nil {
			t.Fatalf("smtpAddr(%q): expected error, got %q", c.in, got)
		}
		if !c.wantErr && err != nil {
			t.Fatalf("smtpAddr(%q): unexpected error %v", c.in, err)
		}
		if !c.wantErr && got != c.want {
			t.Fatalf("smtpAddr(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestSmtpConfigDefaults(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	cfg, err := pw.smtpConfig()
	if err != nil {
		t.Fatalf("smtpConfig: %v", err)
	}
	// No port set → default 587.
	if cfg.Port != 587 {
		t.Fatalf("default port = %d, want 587", cfg.Port)
	}
	// No tls_mode set → default auto.
	if cfg.TLS != "auto" {
		t.Fatalf("default tls = %q, want auto", cfg.TLS)
	}
	// Explicit values are honored.
	db.SetSetting("smtp_host", "mail.local")
	db.SetSetting("smtp_port", "25")
	db.SetSetting("smtp_tls_mode", "none")
	db.SetSetting("smtp_from", "a@b.c")
	db.SetSetting("smtp_to", "x@y.z")
	cfg, err = pw.smtpConfig()
	if err != nil {
		t.Fatalf("smtpConfig: %v", err)
	}
	if cfg.Host != "mail.local" || cfg.Port != 25 || cfg.TLS != "none" || cfg.From != "a@b.c" || cfg.To != "x@y.z" {
		t.Fatalf("smtpConfig did not honor explicit values: %+v", cfg)
	}
}

// --- settings persistence (mirrors the Telegram settings test) ---

func TestApplyProviderUpdateSMTP(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))

	extra := map[string]string{
		"port": "587", "from": "pulsemon@home.lan", "to": "ops@home.lan",
		"username": "pulsemon", "tls_mode": "starttls",
	}
	if err := srv.applyProviderUpdate("smtp", strPtr("10.0.0.25"), boolPtr(true), extra); err != nil {
		t.Fatalf("applyProviderUpdate smtp: %v", err)
	}
	// Host is stored under smtp_host (the URL field is repurposed as host).
	if got := db.GetSetting("smtp_host"); got != "10.0.0.25" {
		t.Fatalf("smtp_host = %q, want 10.0.0.25", got)
	}
	if got := db.GetSetting("smtp_port"); got != "587" {
		t.Fatalf("smtp_port = %q, want 587", got)
	}
	if got := db.GetSetting("smtp_to"); got != "ops@home.lan" {
		t.Fatalf("smtp_to = %q, want ops@home.lan", got)
	}
	if got := db.GetSetting("smtp_enabled"); got != "1" {
		t.Fatalf("smtp_enabled = %q, want 1", got)
	}
}

func TestApplyProviderUpdateSMTPRejectsBadPort(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	if err := srv.applyProviderUpdate("smtp", strPtr("10.0.0.25"), nil, map[string]string{"port": "notanumber"}); err == nil {
		t.Fatal("expected bad port to be rejected, got nil")
	}
}

func TestApplyProviderUpdateSMTPRejectsBadTLSMode(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	if err := srv.applyProviderUpdate("smtp", strPtr("10.0.0.25"), nil, map[string]string{"tls_mode": "weird"}); err == nil {
		t.Fatal("expected bad tls_mode to be rejected, got nil")
	}
}

// TestApplyProviderUpdateSMTPRejectsBlockedHost pins the M1 wiring: the
// reserved-range blocklist runs on the SAVE PATH (the url field is
// repurposed as the mailer host for smtp), so a reserved-range IP — the
// cloud-metadata address being the canonical SSRF target — is refused
// before anything persists. The original bypass slipped through because
// validation existed in a helper the save path never called; this test
// locks the wiring itself (unit coverage of validateSMTPHost lives in
// smtp_host_test.go).
func TestApplyProviderUpdateSMTPRejectsBlockedHost(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))

	// A working baseline first, so we can prove a rejected update leaves
	// the previous config untouched (no partial save).
	extra := map[string]string{"port": "587", "from": "pulsemon@home.lan", "to": "ops@home.lan"}
	if err := srv.applyProviderUpdate("smtp", strPtr("10.0.0.25"), boolPtr(true), extra); err != nil {
		t.Fatalf("baseline save: %v", err)
	}

	for _, blocked := range []string{"169.254.169.254", "127.0.0.1", "0.0.0.0", "100.64.0.1"} {
		if err := srv.applyProviderUpdate("smtp", strPtr(blocked), nil, nil); err == nil {
			t.Fatalf("applyProviderUpdate smtp host %s: accepted, want rejected", blocked)
		}
	}

	// Rejected updates persisted nothing: the baseline config survives intact.
	if got := db.GetSetting("smtp_host"); got != "10.0.0.25" {
		t.Fatalf("smtp_host = %q after rejected updates, want 10.0.0.25 (no partial save)", got)
	}
	if got := db.GetSetting("smtp_enabled"); got != "1" {
		t.Fatalf("smtp_enabled = %q after rejected updates, want 1", got)
	}
}

// TestApplyProviderUpdateSMTPAddressValidation locks the address-validation contract:
// smtp_from / smtp_to are validated as single RFC 5322 addresses on save and
// stored in BARE form (net/smtp wraps MAIL/RCPT arguments in <...>, so a
// display name or a recipient list would 501 at send time), and CR/LF is
// refused (the raw headers are built by concatenation). Fails on the old
// code, which stored the raw string and blew up at send time.
func TestApplyProviderUpdateSMTPAddressValidation(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))

	// Display name accepted and stored bare.
	extra := map[string]string{
		"from": `PulseMon <alerts@home.lan>`,
		"to":   "ops@home.lan",
	}
	if err := srv.applyProviderUpdate("smtp", strPtr("10.0.0.25"), nil, extra); err != nil {
		t.Fatalf("display-name from should be accepted: %v", err)
	}
	if got := db.GetSetting("smtp_from"); got != "alerts@home.lan" {
		t.Fatalf("smtp_from = %q, want bare alerts@home.lan (display name normalized on save)", got)
	}
	if got := db.GetSetting("smtp_to"); got != "ops@home.lan" {
		t.Fatalf("smtp_to = %q, want ops@home.lan", got)
	}

	// Recipient list rejected.
	db2 := newTestDB(t)
	srv2 := NewServer(db2, NewProbeWorker(db2))
	if err := srv2.applyProviderUpdate("smtp", strPtr("10.0.0.25"), nil, map[string]string{"from": "a@x.com", "to": "a@x.com, b@y.com"}); err == nil {
		t.Fatal("comma-separated recipients should be rejected, got nil")
	}
	if got := db2.GetSetting("smtp_to"); got != "" {
		t.Fatalf("smtp_to = %q, want empty (rejected value must not persist)", got)
	}

	// CR/LF injection rejected.
	if err := srv2.applyProviderUpdate("smtp", strPtr("10.0.0.25"), nil, map[string]string{"from": "a@x.com", "to": "a@x.com\r\nBcc: evil@x.com"}); err == nil {
		t.Fatal("CR/LF in to should be rejected, got nil")
	}
	if got := db2.GetSetting("smtp_to"); got != "" {
		t.Fatalf("smtp_to = %q, want empty (injection attempt must not persist)", got)
	}

	// Empty from CLEARS the stored sender — deliberate contract change at
	// m14 (port/tls_mode already skip validation on empty; the send layer
	// refuses a missing sender via smtpAddr("") = "required", so API
	// validation must not). History: docs/DECISIONS.md →
	// m14-maintenance-noop-and-smtp-clear.
	if err := srv2.applyProviderUpdate("smtp", strPtr("10.0.0.25"), nil, map[string]string{"from": "a@x.com", "to": "a@x.com"}); err != nil {
		t.Fatalf("valid from/to should be accepted: %v", err)
	}
	if err := srv2.applyProviderUpdate("smtp", strPtr("10.0.0.25"), nil, map[string]string{"from": "", "to": "a@x.com"}); err != nil {
		t.Fatalf("empty from should clear the stored sender: %v", err)
	}
	if got := db2.GetSetting("smtp_from"); got != "" {
		t.Fatalf("smtp_from = %q, want empty (empty from clears)", got)
	}
}

// --- end-to-end: a real in-process plaintext SMTP server ---
//
// Exercises sendSMTP over a real TCP socket (no transport mocking): the server
// speaks EHLO/MAIL/RCPT/DATA/QUIT and captures the message, then we assert the
// subject and body arrived intact.
func TestSendSMTPEndToEnd(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	host, portStr, _ := net.SplitHostPort(addr)

	var mu sync.Mutex
	var subject, body string
	done := make(chan struct{})

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			close(done)
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		w := func(s string) { fmt.Fprint(conn, s) }
		w("220 test ESMTP\r\n")
		dataMode := false
		var dataLines []string
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				mu.Lock()
				body = strings.Join(dataLines, "\n")
				mu.Unlock()
				close(done)
				return
			}
			trimmed := strings.TrimRight(line, "\r\n")
			upper := strings.ToUpper(trimmed)
			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				w("250-test\r\n250 OK\r\n")
			case strings.HasPrefix(upper, "MAIL"):
				w("250 OK\r\n")
			case strings.HasPrefix(upper, "RCPT"):
				w("250 OK\r\n")
			case strings.HasPrefix(upper, "DATA"):
				w("354 go ahead\r\n")
				dataMode = true
			case dataMode:
				if trimmed == "." {
					dataMode = false
					mu.Lock()
					body = strings.Join(dataLines, "\n")
					for _, l := range dataLines {
						if strings.HasPrefix(l, "Subject: ") {
							subject = strings.TrimPrefix(l, "Subject: ")
						}
					}
					mu.Unlock()
					w("250 OK\r\n")
					close(done) // message fully received; unblock the test
				} else {
					dataLines = append(dataLines, trimmed)
				}
			case strings.HasPrefix(upper, "QUIT"):
				w("221 bye\r\n")
				return
			default:
				w("250 OK\r\n")
			}
		}
	}()

	db := newTestDB(t)
	db.SetSetting("smtp_host", host)
	db.SetSetting("smtp_port", portStr)
	db.SetSetting("smtp_from", "pulsemon@test.local")
	db.SetSetting("smtp_to", "ops@test.local")
	db.SetSetting("smtp_tls_mode", "none")
	pw := NewProbeWorker(db)

	// The production dial (smtpDial = dialChecked) refuses loopback by
	// design — this test needs a plain dialer to reach the in-process
	// server on 127.0.0.1.
	origDial := smtpDial
	smtpDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
	}
	t.Cleanup(func() { smtpDial = origDial })

	if err := pw.sendSMTP(t.Context(), "pulsemon: error", "❌ pulsemon: error\nSensor: zenkub1"); err != nil {
		t.Fatalf("sendSMTP: %v", err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the SMTP server to receive the message")
	}
	mu.Lock()
	defer mu.Unlock()
	// m9: the body travels quoted-printable now — decode before comparing.
	decBody, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
	body = string(decBody)
	if !strings.Contains(body, "❌ pulsemon: error") || !strings.Contains(body, "Sensor: zenkub1") {
		t.Fatalf("server did not receive expected body:\n%s", body)
	}
	if subject != "pulsemon: error" {
		t.Fatalf("server subject = %q, want %q", subject, "pulsemon: error")
	}
}

// TestResolveDestinationsIncludesSMTP: resolveDestinations
// would look up p.Kind + "_url" — for SMTP that is "smtp_url", a key
// NOTHING writes (the host lives in smtp_host, per providerList's URLField).
// An enabled, fully-configured SMTP provider therefore resolved to NO
// destinations: email was silently skipped in both sendWebhookDeliver and the
// storm summary, and sendWebhookDeliver reported the alert "delivered"
// (len(dests) == 0) with nothing sent. The lookup must use p.URLField.
func TestResolveDestinationsIncludesSMTP(t *testing.T) {
	db := newTestDB(t)
	_ = db.SetSetting("smtp_enabled", "1")
	_ = db.SetSetting("smtp_host", "10.0.0.25")
	_ = db.SetSetting("smtp_from", "pulsemon@test.local")
	_ = db.SetSetting("smtp_to", "ops@test.local")
	pw := NewProbeWorker(db)
	dests, ok := pw.resolveDestinations()
	if !ok {
		t.Fatal("resolveDestinations: ok=false with a readable DB")
	}
	if len(dests) != 1 {
		t.Fatalf("dests = %d, want 1 (the configured SMTP provider)", len(dests))
	}
	if dests[0].p.Kind != "smtp" || dests[0].url != "10.0.0.25" {
		t.Fatalf("dest = {%s %q}, want smtp with url = the smtp_host value", dests[0].p.Kind, dests[0].url)
	}
}

// TestSendWebhookDeliverReachesSMTP: with SMTP as the ONLY
// configured provider, a status alert must actually reach the mail server.
// An empty-dest resolveDestinations would report "delivered" and send nothing — the
// silent-drop half of the smtp_url bug. Drives the real
// production path: sendAlert → sendWebhook → stormAdmit → alertGate FIFO →
// sendWebhookDeliver → resolveDestinations → deliverOne → sendSMTP.
func TestSendWebhookDeliverReachesSMTP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	host, portStr, _ := net.SplitHostPort(addr)

	var mu sync.Mutex
	var body string
	done := make(chan struct{})

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			close(done)
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		w := func(s string) { fmt.Fprint(conn, s) }
		w("220 test ESMTP\r\n")
		dataMode := false
		var dataLines []string
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				mu.Lock()
				body = strings.Join(dataLines, "\n")
				mu.Unlock()
				close(done)
				return
			}
			trimmed := strings.TrimRight(line, "\r\n")
			upper := strings.ToUpper(trimmed)
			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				w("250-test\r\n250 OK\r\n")
			case strings.HasPrefix(upper, "MAIL"):
				w("250 OK\r\n")
			case strings.HasPrefix(upper, "RCPT"):
				w("250 OK\r\n")
			case strings.HasPrefix(upper, "DATA"):
				w("354 go ahead\r\n")
				dataMode = true
			case dataMode:
				if trimmed == "." {
					dataMode = false
					mu.Lock()
					body = strings.Join(dataLines, "\n")
					mu.Unlock()
					w("250 OK\r\n")
					close(done)
				} else {
					dataLines = append(dataLines, trimmed)
				}
			case strings.HasPrefix(upper, "QUIT"):
				w("221 bye\r\n")
				return
			default:
				w("250 OK\r\n")
			}
		}
	}()
	t.Cleanup(func() { ln.Close() })

	db := newTestDB(t)
	_ = db.SetSetting("smtp_enabled", "1")
	_ = db.SetSetting("smtp_host", host)
	_ = db.SetSetting("smtp_port", portStr)
	_ = db.SetSetting("smtp_from", "pulsemon@test.local")
	_ = db.SetSetting("smtp_to", "ops@test.local")
	_ = db.SetSetting("smtp_tls_mode", "none")
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)

	// The production dial (smtpDial = dialChecked) refuses loopback by
	// design — this test needs a plain dialer to reach the in-process
	// server on 127.0.0.1.
	origDial := smtpDial
	smtpDial = func(ctx context.Context, network, daddr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, daddr)
	}
	t.Cleanup(func() { smtpDial = origDial })

	pw.launchAlert(func() { pw.sendAlert("s1", "s1", "127.0.0.1", "up", "error", 0) })
	pw.DrainAlerts(10 * time.Second)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out: the mail server never received the alert")
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(body, "pulsemon: error") {
		t.Fatalf("mail server did not receive the alert body:\\n%s", body)
	}
}

// TestSendSMTPRefusesLoopbackEndToEnd pins the dial-time blocklist on the
// SMTP path: a stored host that is a reserved address must be refused at dial
// time — the same guarantee the webhook path proves in
// TestWebhookClientRefusesLoopbackEndToEnd. Uses the DEFAULT smtpDial
// (dialChecked); no seam override, so this is the production code path.
func TestSendSMTPRefusesLoopbackEndToEnd(t *testing.T) {
	for _, reserved := range []string{"127.0.0.1", "169.254.169.254"} {
		db := newTestDB(t)
		db.SetSetting("smtp_host", reserved)
		db.SetSetting("smtp_port", "25")
		db.SetSetting("smtp_from", "pulsemon@test.local")
		db.SetSetting("smtp_to", "ops@test.local")
		db.SetSetting("smtp_tls_mode", "none")
		pw := NewProbeWorker(db)
		err := pw.sendSMTP(t.Context(), "pulsemon: test", "body")
		if err == nil {
			t.Fatalf("sendSMTP connected to reserved host %s, want a blocked-address refusal", reserved)
		}
		if !strings.Contains(err.Error(), "blocked address") {
			t.Fatalf("sendSMTP(%s) error = %q, want a 'blocked address' refusal", reserved, err)
		}
	}
}

// TestApplyProviderUpdateSMTPRejectsExtraHost pins the extra-fields bypass
// fix: "host" is no longer an accepted extra key for smtp — the host travels
// in the url field, where validateSMTPHost enforces the reserved-range
// blocklist. The extra loop persists its keys without host validation, so
// accepting "host" there let a client write smtp_host (e.g. 127.0.0.1)
// straight to SQLite, bypassing the check.
func TestApplyProviderUpdateSMTPRejectsExtraHost(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	err := srv.applyProviderUpdate("smtp", nil, nil, map[string]string{"host": "127.0.0.1"})
	if err == nil {
		t.Fatal("expected extra host to be rejected, got nil")
	}
	if got := db.GetSetting("smtp_host"); got != "" {
		t.Fatalf("smtp_host = %q, want empty (extra host must not persist)", got)
	}
}

// TestSendSMTPEmptyFromRefused locks the sender guard: a config with a host
// and recipient but no sender must fail BEFORE dialing (dialing
// the relay would fail at MAIL FROM:<> with a server 501).
func TestSendSMTPEmptyFromRefused(t *testing.T) {
	db := newTestDB(t)
	db.SetSetting("smtp_host", "127.0.0.1")
	db.SetSetting("smtp_port", "2525")
	db.SetSetting("smtp_to", "ops@test.local")
	db.SetSetting("smtp_tls_mode", "none")
	pw := NewProbeWorker(db)
	err := pw.sendSMTP(t.Context(), "subject", "body")
	if err == nil {
		t.Fatal("sendSMTP with no sender succeeded, want a refusal")
	}
	if !errors.Is(err, errSMTPNotConfigured) {
		t.Fatalf("sendSMTP error = %q, want errSMTPNotConfigured", err.Error())
	}
}

// TestSendSMTPLegacyDisplayNameFromE2E locks the send-time normalization: a
// LEGACY stored value with a display name (saved before the validator
// existed) must still deliver — the bare address is what reaches the wire,
// so MAIL FROM carries <alerts@home.lan>, not <PulseMon <alerts@home.lan>>.
func TestSendSMTPLegacyDisplayNameFromE2E(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	host, portStr, _ := net.SplitHostPort(addr)

	var mu sync.Mutex
	var mailLine string
	done := make(chan struct{})

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			close(done)
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		w := func(s string) { fmt.Fprint(conn, s) }
		w("220 test ESMTP\r\n")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				close(done)
				return
			}
			trimmed := strings.TrimRight(line, "\r\n")
			upper := strings.ToUpper(trimmed)
			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				w("250-test\r\n250 OK\r\n")
			case strings.HasPrefix(upper, "MAIL"):
				mu.Lock()
				mailLine = trimmed
				mu.Unlock()
				w("250 OK\r\n")
			case strings.HasPrefix(upper, "RCPT"):
				w("250 OK\r\n")
			case strings.HasPrefix(upper, "DATA"):
				w("354 go ahead\r\n")
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						close(done)
						return
					}
					if strings.TrimRight(l, "\r\n") == "." {
						w("250 OK\r\n")
						break // client will follow with QUIT
					}
				}
			case strings.HasPrefix(upper, "QUIT"):
				w("221 bye\r\n")
				close(done)
				return
			default:
				w("250 OK\r\n")
			}
		}
	}()

	db := newTestDB(t)
	db.SetSetting("smtp_host", host)
	db.SetSetting("smtp_port", portStr)
	// Legacy raw value — exactly what a pre-validator save would have stored.
	db.SetSetting("smtp_from", "PulseMon <alerts@home.lan>")
	db.SetSetting("smtp_to", "ops@home.lan")
	db.SetSetting("smtp_tls_mode", "none")
	pw := NewProbeWorker(db)

	origDial := smtpDial
	smtpDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
	}
	t.Cleanup(func() { smtpDial = origDial })

	if err := pw.sendSMTP(t.Context(), "pulsemon: test", "body"); err != nil {
		t.Fatalf("sendSMTP with legacy display-name from: %v", err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the SMTP server")
	}
	mu.Lock()
	defer mu.Unlock()
	if mailLine != "MAIL FROM:<alerts@home.lan>" {
		t.Fatalf("wire MAIL line = %q, want MAIL FROM:<alerts@home.lan> (bare address)", mailLine)
	}
}

// tarpitListener accepts TCP connections and then says nothing — the
// worst-case relay: the 220 greeting never arrives, so any sendSMTP phase
// that reads the socket blocks until a deadline or cancellation frees it.
func tarpitListener(t *testing.T) (host, port string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tarpit listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn // deliberately held open and silent
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	return h, p
}

// TestSendSMTPDeadlineBoundsHungGreeting pins the conn deadline: a relay
// that accepts TCP and never sends the 220 greeting must not block sendSMTP
// forever — the absolute conn deadline (smtpConnDeadline) turns the hang into
// a bounded error. A deadline-less send would hang this test until -test.timeout kills it.
func TestSendSMTPDeadlineBoundsHungGreeting(t *testing.T) {
	host, port := tarpitListener(t)
	db := newTestDB(t)
	db.SetSetting("smtp_host", host)
	db.SetSetting("smtp_port", port)
	db.SetSetting("smtp_from", "pulsemon@test.local")
	db.SetSetting("smtp_to", "ops@test.local")
	db.SetSetting("smtp_tls_mode", "none")
	pw := NewProbeWorker(db)

	origDial := smtpDial
	smtpDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
	}
	origDeadline := smtpConnDeadline
	smtpConnDeadline = 700 * time.Millisecond
	t.Cleanup(func() { smtpDial = origDial; smtpConnDeadline = origDeadline })

	start := time.Now()
	err := pw.sendSMTP(t.Context(), "subject", "body")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("sendSMTP succeeded against a silent relay, want a deadline error")
	}
	if elapsed > 5*time.Second {
		t.Fatalf("hung greeting not bounded by the conn deadline: %v", elapsed)
	}
}

// TestSendSMTPContextCancelAborts pins the context.AfterFunc fix: cancelling
// ctx (what StopAlerts does at shutdown, what an abandoned test request does)
// must abort an in-flight SMTP conversation. net/smtp has no ctx-aware API —
// the abort is a conn close. The conn deadline is set LONG here on purpose:
// the test must return via CANCELLATION, not the deadline, proving the
// AfterFunc path. A ctx-unaware delivery would stay blocked on the
// socket read forever after cancellation.
func TestSendSMTPContextCancelAborts(t *testing.T) {
	host, port := tarpitListener(t)
	db := newTestDB(t)
	db.SetSetting("smtp_host", host)
	db.SetSetting("smtp_port", port)
	db.SetSetting("smtp_from", "pulsemon@test.local")
	db.SetSetting("smtp_to", "ops@test.local")
	db.SetSetting("smtp_tls_mode", "none")
	pw := NewProbeWorker(db)

	origDial := smtpDial
	smtpDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
	}
	origDeadline := smtpConnDeadline
	smtpConnDeadline = 30 * time.Second
	t.Cleanup(func() { smtpDial = origDial; smtpConnDeadline = origDeadline })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- pw.sendSMTP(ctx, "subject", "body") }()
	time.Sleep(200 * time.Millisecond) // let it reach the greeting read
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("sendSMTP returned nil after ctx cancellation, want an abort error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ctx cancellation did not abort the in-flight SMTP conversation")
	}
}

// TestSMTPTLSModeNoneEffectiveState pins the effective-state evaluation:
// the tls_mode=none credential guard evaluates the EFFECTIVE
// state — incoming extra fields merged over stored settings — not just
// the incoming map. A partial PUT that only flips tls_mode must not
// bypass the guard when credentials are already stored (omitted keys keep
// their stored values in applyProviderUpdateInTx).
func TestSMTPTLSModeNoneEffectiveState(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mux := srv.Mux()

	// Stored config: credentials + starttls (a valid combination).
	seed := map[string]string{
		"port": "587", "from": "pulsemon@home.lan", "to": "ops@home.lan",
		"username": "pulsemon", "password": "secret", "tls_mode": "starttls",
	}
	if err := srv.applyProviderUpdate("smtp", strPtr("10.0.0.25"), boolPtr(true), seed); err != nil {
		t.Fatalf("seed: %v", err)
	}

	putSettings := func(body string) int {
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body)))
		return rr.Code
	}

	// 1. The F27 guard itself (single request, all fields present).
	if code := putSettings(`{"providers":[{"kind":"smtp","extra":{"tls_mode":"none","username":"pulsemon","password":"secret"}}]}`); code != http.StatusBadRequest {
		t.Fatalf("single-request none+credentials => %d, want 400", code)
	}
	// 2. THE BYPASS: partial PUT flipping only tls_mode over stored
	// credentials. A partial-PUT validation that skips stored credentials
	// would pass and leave
	// smtp_tls_mode=none alongside the stored username/password.
	if code := putSettings(`{"providers":[{"kind":"smtp","extra":{"tls_mode":"none"}}]}`); code != http.StatusBadRequest {
		t.Fatalf("partial none over stored credentials => %d, want 400", code)
	}
	if got := db.GetSetting("smtp_tls_mode"); got != "starttls" {
		t.Fatalf("rejected save mutated smtp_tls_mode to %q", got)
	}
	// 3. The deliberate path: none + explicit credential clearing works.
	if code := putSettings(`{"providers":[{"kind":"smtp","extra":{"tls_mode":"none","username":"","password":""}}]}`); code != http.StatusOK {
		t.Fatalf("none + cleared credentials => %d, want 200", code)
	}
	if got := db.GetSetting("smtp_tls_mode"); got != "none" {
		t.Fatalf("smtp_tls_mode = %q, want none", got)
	}
	if got := db.GetSetting("smtp_username"); got != "" {
		t.Fatalf("smtp_username = %q, want cleared", got)
	}
	if got := db.GetSetting("smtp_password"); got != "" {
		t.Fatalf("smtp_password = %q, want cleared", got)
	}
}

// ---- consolidated from c1_smtp_abort_race_test.go ----

// C1 regression pins (Gemini review v1.2.8): sendSMTPWith's budget-abort
// callback used to capture the local INTERFACE variable `conn` by reference
// (`context.AfterFunc(budget, func() { _ = conn.Close() })`), while the
// implicit-TLS block reassigns `conn = tc` after the handshake. A budget
// expiry (StopAlerts, abandoned test) firing concurrently with that
// reassignment was a two-word-interface data race — -race-detectable, and a
// torn value can crash the process — and closing the TLS wrapper contends on
// the TLS write mutex instead of unblocking the socket. The fix captures the
// raw net.Conn in an immutable `rawConn` BEFORE registering the callback.
//
// The race pin is deterministic, not randomized: smtpPostHandshakeHook is a
// no-op seam placed at the exact critical interleave (handshake succeeded,
// `conn = tc` not yet executed). The test cancels the budget there, so the
// abort callback's read of `conn` and the reassignment write are both
// guaranteed to occur with NO happens-before edge between them — the race
// detector reports the unordered pair every time on the old shape, and the
// fixed shape (callback touches only rawConn) has no shared variable at all.
// The seams (smtpTLSConfigFn for trust, smtpPostHandshakeHook for the
// interleave) are test infrastructure orthogonal to the defect and survive
// sabotage verification in both shapes.

// c1SelfSignedCert makes the throwaway ECDSA pair the in-process TLS SMTP
// server presents. The pins inject InsecureSkipVerify through the
// smtpTLSConfigFn seam, so verification never runs — the cert only has to
// complete a handshake.
func c1SelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(crand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// c1CountingConn counts Close calls atomically: the abort callback closes
// from its own goroutine, and the test reads the counter after the call
// returns.
type c1CountingConn struct {
	net.Conn
	closes *atomic.Int32
}

func (c *c1CountingConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

// c1TLSSMTPServer starts an in-process implicit-TLS SMTP relay on
// 127.0.0.1:0 speaking 220/EHLO/MAIL/RCPT/DATA/QUIT. The DATA phase stays
// SILENT until the "." terminator (a per-line 250 would leave a stale reply
// in the stream and desync the client by one response). received closes
// exactly once the message is fully received.
func c1TLSSMTPServer(t *testing.T) (addr string, received chan struct{}) {
	t.Helper()
	cert := c1SelfSignedCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}})
	t.Cleanup(func() { tlsLn.Close() })
	received = make(chan struct{})
	var once sync.Once
	go func() {
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				if err := tc.Handshake(); err != nil {
					return
				}
				r := bufio.NewReader(tc)
				w := func(s string) { fmt.Fprint(tc, s) }
				w("220 test ESMTP\r\n")
				dataMode := false
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					trimmed := strings.TrimRight(line, "\r\n")
					upper := strings.ToUpper(trimmed)
					switch {
					case dataMode:
						if trimmed == "." {
							dataMode = false
							w("250 OK\r\n")
							once.Do(func() { close(received) })
						}
					case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
						w("250 OK\r\n")
					case strings.HasPrefix(upper, "DATA"):
						w("354 go ahead\r\n")
						dataMode = true
					case strings.HasPrefix(upper, "QUIT"):
						w("221 bye\r\n")
						return
					default:
						w("250 OK\r\n")
					}
				}
			}()
		}
	}()
	return tlsLn.Addr().String(), received
}

// TestC1ImplicitTLSAbortNoInterfaceRace pins C1: the budget-abort callback
// closes the RAW conn captured immutably, never the `conn` variable the
// implicit-TLS block reassigns. The hook cancels the budget at the exact
// pre-reassignment interleave; on the old shape the callback's read of `conn`
// and the `conn = tc` write form an unordered pair and -race reports it (a
// genuine runtime error, the only red this defect can produce — the race
// fires on the interleave, not on a value). Controls keep the pin from
// passing for the wrong reason: the hook MUST fire (else the interleave was
// never exercised and the pin is vacuous), and the RAW conn's Close MUST be
// called (the prior review's abort contract — budget cancellation aborts an
// in-flight SMTP by closing the socket — survives the fix).
func TestC1ImplicitTLSAbortNoInterfaceRace(t *testing.T) {
	addr, _ := c1TLSSMTPServer(t)
	host, portStr, _ := net.SplitHostPort(addr)
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("port: %v", err)
	}

	var closes atomic.Int32
	origDial, origCfgFn, origHook := smtpDial, smtpTLSConfigFn, smtpPostHandshakeHook
	t.Cleanup(func() {
		smtpDial, smtpTLSConfigFn, smtpPostHandshakeHook = origDial, origCfgFn, origHook
	})
	// The production dial (dialChecked) refuses loopback by design; a plain
	// dialer reaches the in-process server (house pattern, smtp_test.go).
	smtpDial = func(ctx context.Context, network, daddr string) (net.Conn, error) {
		c, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, daddr)
		if err != nil {
			return nil, err
		}
		return &c1CountingConn{Conn: c, closes: &closes}, nil
	}
	smtpTLSConfigFn = func(host string) *tls.Config {
		return &tls.Config{ServerName: host, InsecureSkipVerify: true}
	}
	hookFired := make(chan struct{}, 1)
	smtpPostHandshakeHook = func(budget context.Context, cancel context.CancelFunc) {
		// Fire the abort callback exactly between handshake success and the
		// `conn = tc` reassignment — no waiting, so the callback's read and
		// the write stay unordered (the race the detector must report).
		cancel()
		select {
		case hookFired <- struct{}{}:
		default:
		}
	}

	pw := &ProbeWorker{}
	// The conversation is expected to die on the aborted conn; the error
	// text is not the point — the race report and the two controls are.
	_ = pw.sendSMTPWith(t.Context(), smtpConfig{
		Host: host, Port: port,
		From: "pulsemon@test.local", To: "ops@test.local",
		TLS: "tls",
	}, "pulsemon: c1", "body")

	select {
	case <-hookFired:
	case <-time.After(5 * time.Second):
		t.Fatal("smtpPostHandshakeHook never fired — the implicit-TLS interleave was never exercised; this pin would be vacuous")
	}
	// The abort callback must have closed the RAW conn (prior review's
	// contract). Poll: the callback runs on its own goroutine.
	deadline := time.Now().Add(5 * time.Second)
	for closes.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if closes.Load() == 0 {
		t.Fatal("budget abort never closed the raw conn — the AfterFunc abort contract (StopAlerts / abandoned test unblocks in-flight SMTP) is broken")
	}
}

// TestC1ImplicitTLSHappyPathStillDelivers is the positive control for the C1
// fix: a normal implicit-TLS send with NO abort (hook nil — the production
// shape) still completes the whole conversation end to end. The fix
// restructured the TLS block; this proves the restructure did not break the
// upgrade path itself, so the race pin above cannot pass on a build where
// implicit TLS is dead.
func TestC1ImplicitTLSHappyPathStillDelivers(t *testing.T) {
	addr, received := c1TLSSMTPServer(t)
	host, portStr, _ := net.SplitHostPort(addr)
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("port: %v", err)
	}

	origDial, origCfgFn, origHook := smtpDial, smtpTLSConfigFn, smtpPostHandshakeHook
	t.Cleanup(func() {
		smtpDial, smtpTLSConfigFn, smtpPostHandshakeHook = origDial, origCfgFn, origHook
	})
	smtpDial = func(ctx context.Context, network, daddr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, daddr)
	}
	smtpTLSConfigFn = func(host string) *tls.Config {
		return &tls.Config{ServerName: host, InsecureSkipVerify: true}
	}
	// smtpPostHandshakeHook stays nil: production shape, no abort.

	pw := &ProbeWorker{}
	if err := pw.sendSMTPWith(t.Context(), smtpConfig{
		Host: host, Port: port,
		From: "pulsemon@test.local", To: "ops@test.local",
		TLS: "tls",
	}, "pulsemon: c1 control", "body"); err != nil {
		t.Fatalf("implicit-TLS send failed: %v", err)
	}
	select {
	case <-received:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the TLS SMTP server to receive the message")
	}
}

// ---- consolidated from smtp_auth_flow_test.go ----

// A legacy stored config that has credentials but no TLS (a plaintext relay)
// is a credential LEAK, not a relay preference: sendSMTPWith must refuse to
// send in cleartext with a username/password configured, BEFORE any AUTH is
// attempted. "none" is the explicit plaintext choice and new saves of
// none+credentials are refused at save time, so this guard only fires for
// legacy stored configs — but a legacy config must not become a silent
// cleartext credential leak on send. (The TLS/STARTTLS mode selection itself
// is pinned by smtp_tls_mode_test.go; this pins the auth-flow credential guard.)

func TestSendSMTPCredentialsPlaintextRefused(t *testing.T) {
	// The plaintext-credential guard fires AFTER the dial + EHLO
	// (smtp.NewClient reads the 220 greeting and EHLO before the check), so a
	// live server is needed. A relay that advertises NO STARTTLS and NO AUTH:
	// the client must refuse to send credentials over the plaintext wire.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.WriteString(c, "220 relay.local ESMTP\r\n")
				buf := make([]byte, 256)
				c.SetReadDeadline(time.Now().Add(2 * time.Second))
				c.Read(buf) // consume EHLO
				io.WriteString(c, "250-relay.local\r\n250 SIZE 35882577\r\n250 OK\r\n")
				time.Sleep(700 * time.Millisecond) // hold the conn so the client reaches the guard
			}(c)
		}
	}()

	// The production dial (smtpDial = dialChecked) refuses loopback by design
	// — this test needs a plain dialer to reach the in-process server.
	origDial := smtpDial
	smtpDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
	}
	t.Cleanup(func() { smtpDial = origDial })

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	cfg := smtpConfig{
		Host: host,
		Port: port,
		From: "pulsemon@example.com",
		To:   "ops@example.com",
		User: "legacy-" + "user",
		Pass: "legacy-" + "pass",
		TLS:  "none", // explicit plaintext, no STARTTLS
	}
	err = (&ProbeWorker{}).sendSMTPWith(context.Background(), cfg, "subject", "body")
	if err == nil {
		t.Fatal("plaintext send with credentials configured: want a refusal, got nil (credential leak)")
	}
	if !strings.Contains(err.Error(), "plaintext") {
		t.Fatalf("refusal = %q, want the plaintext-credential-leak message", err)
	}
}

// ---- consolidated from smtp_budget_m8_test.go ----

// M8 regression pins: (3) the smtpConnDeadline budget must be created BEFORE
// the smtpSem select so a queued send has a time bound on the queue wait;
// (2) scheduleAlertRetry's backdate must be jittered so a mass failure does
// not re-alert in lockstep.

// M8 #3: in sendSMTPWith, the smtpConnDeadline budget (context.WithTimeout)
// must be created BEFORE the smtpSem select. Previously the semaphore was
// acquired first, so a send queued behind 8 in-flight jobs had no time bound
// on the queue wait (ctx may be Background) — an unbounded stall that broke
// the alert-retry-budget invariant.
func TestSMTPBudgetPrecedesSemaphore(t *testing.T) {
	// readSource normalizes CRLF (a Windows autocrlf checkout) — see
	// windows_service_test.go.
	s := readSource(t, "smtp.go")
	budgetIdx := strings.Index(s, "context.WithTimeout(ctx, smtpConnDeadline)")
	semIdx := strings.Index(s, "smtpSem <- struct{}{}")
	if budgetIdx < 0 || semIdx < 0 {
		t.Fatalf("budget/semaphore not found in sendSMTPWith (budget=%d sem=%d)", budgetIdx, semIdx)
	}
	if budgetIdx > semIdx {
		t.Fatalf("smtpSem is acquired before the smtpConnDeadline budget \u2014 the queue wait is unbounded (M8 #3)")
	}
}

// M8 #2: scheduleAlertRetry's backdate must go through retryJitter, so N
// sensors that fail at once do not all re-alert at the same instant (the
// zero-jitter herd).
func TestScheduleAlertRetryBackdateUsesJitter(t *testing.T) {
	s := readSource(t, "alerts_state.go")
	// Isolate the scheduleAlertRetry body. Fail-closed: a missed anchor or
	// terminator is a test failure, never a silent rest-of-file scan (the
	// retryJitter calls in the later recovery functions would satisfy it).
	body := mustFuncBody(t, s, "func (pw *ProbeWorker) scheduleAlertRetry(")
	if !strings.Contains(body, "retryJitter(alertRetryAfter)") {
		t.Fatalf("scheduleAlertRetry does not jitter its backdate \u2014 a mass failure re-alerts in lockstep (M8 #2)")
	}
}

// ---- consolidated from smtp_delivery_test.go ----

// Tests for the SMTP delivery budget + classification: one 15s total
// transport budget (dial + conversation), a QUIT failure after the MTA
// accepted the message must not fail the delivery (no duplicate
// resends), and permanent 5xx server replies must not be retried (no
// fail2ban/lockout factories).

// plainSMTPServer speaks a minimal plaintext conversation and, per its
// flags: onQuitDrops closes the socket on QUIT WITHOUT a 221 (an MTA that
// drops the connection after accepting the message), rejectRCPT answers
// RCPT TO with a permanent 550. It counts accepted connections (one per
// delivery attempt).
func plainSMTPServer(t *testing.T, onQuitDrops, rejectRCPT bool) (host, port string, attempts func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var n int
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			n++
			mu.Unlock()
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				w := func(s string) { fmt.Fprint(c, s) }
				w("220 test ESMTP\r\n")
				dataMode := false
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					trimmed := strings.TrimRight(line, "\r\n")
					upper := strings.ToUpper(trimmed)
					switch {
					case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
						w("250-test\r\n250 OK\r\n")
					case strings.HasPrefix(upper, "AUTH"):
						w("535 5.7.8 Authentication credentials invalid\r\n")
					case strings.HasPrefix(upper, "MAIL"):
						w("250 OK\r\n")
					case strings.HasPrefix(upper, "RCPT"):
						if rejectRCPT {
							w("550 5.1.1 no such user\r\n")
						} else {
							w("250 OK\r\n")
						}
					case strings.HasPrefix(upper, "DATA"):
						w("354 go ahead\r\n")
						dataMode = true
					case dataMode:
						if trimmed == "." {
							dataMode = false
							w("250 OK\r\n")
						}
					case strings.HasPrefix(upper, "QUIT"):
						if !onQuitDrops {
							w("221 bye\r\n")
						}
						return // with onQuitDrops: close WITHOUT the 221
					default:
						w("250 OK\r\n")
					}
				}
			}(conn)
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	return h, p, func() int { mu.Lock(); defer mu.Unlock(); return n }
}

// TestSMTPQuitFailureAfterAcceptIsNotAnError pins the QUIT-after-accept
// contract: the MTA
// returned 250 OK to the DATA end (the message is ACCEPTED), then drops the
// socket on QUIT. Returning c.Quit()'s error would make
// retryAlert resend the already-accepted email (up to 3x duplicates).
func TestSMTPQuitFailureAfterAcceptIsNotAnError(t *testing.T) {
	host, port, attempts := plainSMTPServer(t, true, false)
	loopbackDial(t)
	pw := NewProbeWorker(newTestDB(t))
	cfg := smtpConfig{Host: host, Port: mustPort(t, port), From: "a@b.c", To: "x@y.z", TLS: "none"}

	start := time.Now()
	err := pw.sendSMTPWith(t.Context(), cfg, "pulsemon: test", "body")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("sendSMTPWith returned %v after the MTA accepted the message (250 OK) and dropped QUIT; a QUIT failure must not fail a delivered email", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("delivery took %v; the QUIT EOF must not stall the send", elapsed)
	}
	if n := attempts(); n != 1 {
		t.Fatalf("server saw %d connections, want 1 (no resend of an accepted message)", n)
	}
}

// TestSMTPTotalBudgetCoversDial pins the 15s TOTAL budget: the dial phase
// consumes budget time, so a dial that alone exceeds smtpConnDeadline must
// fail fast. Giving the dial its own 10s context and the conversation
// a separate 15s deadline would run 25s/attempt → 87s worst job, over the 60s FIFO
// recovery budget.
func TestSMTPTotalBudgetCoversDial(t *testing.T) {
	host, port, _ := plainSMTPServer(t, false, false)
	// A dial that SUCCEEDS, but only after 400ms — longer than the 250ms
	// total budget below. With its own 10s dial context this dial
	// would succeed and the send complete; under the total budget the
	// deadline expires during the dial and the attempt fails at ~250ms.
	origDial := smtpDial
	smtpDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		select {
		case <-time.After(400 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return (&net.Dialer{Timeout: 500 * time.Millisecond}).DialContext(ctx, network, addr)
	}
	t.Cleanup(func() { smtpDial = origDial })
	origDeadline := smtpConnDeadline
	smtpConnDeadline = 250 * time.Millisecond
	t.Cleanup(func() { smtpConnDeadline = origDeadline })

	pw := NewProbeWorker(newTestDB(t))
	cfg := smtpConfig{Host: host, Port: mustPort(t, port), From: "a@b.c", To: "x@y.z", TLS: "none"}
	start := time.Now()
	err := pw.sendSMTPWith(t.Context(), cfg, "pulsemon: test", "body")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("a dial exceeding the total transport budget succeeded; dial + conversation must share ONE smtpConnDeadline budget")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("over-budget dial took %v; the shared 250ms budget must fail the attempt fast", elapsed)
	}
}

// TestSMTPPermanent5xxNotRetried pins the retry classification end-to-end
// through deliverOne: a permanent 5xx refusal (550 no such user — the
// 535-auth case is covered by the unit pin) cannot succeed on retry and
// re-hitting it is a fail2ban/account-lockout factory. Retrying every
// non-not-configured error would mean 3 attempts at the same refusal.
// (Credential-free config: with a username stored, tls_mode=none is
// refused by the plaintext-credential guard before AUTH is ever sent.)
func TestSMTPPermanent5xxNotRetried(t *testing.T) {
	host, port, attempts := plainSMTPServer(t, false, true)
	loopbackDial(t)
	pw := NewProbeWorker(newTestDB(t))
	t.Cleanup(pw.StopAlerts)
	cfg := smtpConfig{Host: host, Port: mustPort(t, port), From: "a@b.c", To: "x@y.z", TLS: "none"}
	d := dest{p: providerMeta{Kind: "smtp"}, url: host, smtp: &cfg}

	start := time.Now()
	ok := pw.deliverOne(d, "s1", "127.0.0.1", "up", "error", 0, false)
	elapsed := time.Since(start)
	if ok != deliveryPermanent {
		t.Fatalf("deliverOne = %v on a 535-auth refusal, want permanent", ok)
	}
	if n := attempts(); n != 1 {
		t.Fatalf("server saw %d connections, want 1: a permanent 535 must not be retried (fail2ban/lockout factory)", n)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("delivery took %v; a non-retryable refusal must fail fast, not run out the 2s+10s retry delays", elapsed)
	}
}

// TestSMTPPermanentClassification pins the classifier itself: 5xx server
// replies (wrapped or bare) are permanent; 4xx replies are transient by RFC;
// transport errors are retryable.
func TestSMTPPermanentClassification(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"535 auth failed", &textproto.Error{Code: 535, Msg: "5.7.8 Authentication credentials invalid"}, true},
		{"550 recipient rejected", &textproto.Error{Code: 550, Msg: "5.1.1 no such user"}, true},
		{"554 transaction failed", &textproto.Error{Code: 554, Msg: "5.3.5 rate limited"}, true},
		{"501 syntax error", &textproto.Error{Code: 501, Msg: "5.5.2 bad address"}, true},
		{"wrapped 535", fmt.Errorf("smtp auth: %w", &textproto.Error{Code: 535, Msg: "auth failed"}), true},
		{"450 transient", &textproto.Error{Code: 450, Msg: "4.2.1 try again later"}, false},
		{"421 closing connection", &textproto.Error{Code: 421, Msg: "4.3.2 too many connections"}, false},
		{"dial refused", errors.New("smtp dial 127.0.0.1:587: connection refused"), false},
		{"dial timeout", &net.DNSError{Err: "i/o timeout", IsTimeout: true}, false},
		{"nil", nil, false},
	}
	for _, c := range cases {
		if got := smtpPermanent(c.err); got != c.want {
			t.Fatalf("smtpPermanent(%s) = %v, want %v", c.name, got, c.want)
		}
	}
}

func mustPort(t *testing.T, s string) int {
	t.Helper()
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatalf("bad port %q: %v", s, err)
	}
	return n
}

// ---- consolidated from smtp_headers_test.go ----

var subject string

func TestFix_g4_SMTPHeaders(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	host, portStr, _ := net.SplitHostPort(addr)

	var mu sync.Mutex
	var fullMsg string
	done := make(chan struct{})

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			close(done)
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		w := func(s string) { fmt.Fprint(conn, s) }
		w("220 test ESMTP\r\n")
		dataMode := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				close(done)
				return
			}
			trimmed := strings.TrimRight(line, "\r\n")
			upper := strings.ToUpper(trimmed)

			mu.Lock()
			fullMsg += line
			mu.Unlock()

			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				w("250-test\r\n250 OK\r\n")
			case strings.HasPrefix(upper, "MAIL"):
				w("250 OK\r\n")
			case strings.HasPrefix(upper, "RCPT"):
				w("250 OK\r\n")
			case strings.HasPrefix(upper, "DATA"):
				w("354 go ahead\r\n")
				dataMode = true
			case dataMode:
				if trimmed == "." {
					dataMode = false
					w("250 OK\r\n")
				} else {
					// Continue reading
				}
			case strings.HasPrefix(upper, "QUIT"):
				w("221 bye\r\n")
				close(done)
				return
			default:
				w("250 OK\r\n")
			}
		}
	}()

	d := newTestDB(t)
	d.SetSetting("smtp_host", host)
	d.SetSetting("smtp_port", portStr)
	d.SetSetting("smtp_from", "pulsemon@test.local")
	d.SetSetting("smtp_to", "ops@test.local")
	d.SetSetting("smtp_tls_mode", "none")
	pw := NewProbeWorker(d)

	origDial := smtpDial
	smtpDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
	}
	t.Cleanup(func() { smtpDial = origDial })

	subject = "✅ pulsemon: recovered"
	bodyContent := "body content"
	if err := pw.sendSMTP(t.Context(), subject, bodyContent); err != nil {
		t.Fatalf("sendSMTP: %v", err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for SMTP server")
	}

	mu.Lock()
	defer mu.Unlock()

	// Parse the email from the full conversation.
	// fullMsg holds only what the CLIENT sent, so the message is everything
	// after the DATA command line.
	parts := strings.SplitN(fullMsg, "DATA\r\n", 2)
	if len(parts) < 2 {
		t.Fatalf("could not find DATA response in:\n%s", fullMsg)
	}
	emailMsg := parts[1]

	// The email ends at the first "\". on its own line.
	emailLines := strings.Split(emailMsg, "\r\n.")
	if len(emailLines) < 1 {
		t.Fatalf("could not find end of email in:\n%s", emailMsg)
	}
	emailMsg = emailLines[0]

	// 1. Check headers exist
	headers := []string{
		"Date:",
		"Message-ID:",
		"MIME-Version:",
		"Subject:",
	}
	for _, h := range headers {
		if !strings.Contains(emailMsg, h) {
			t.Fatalf("missing header %q in email:\n%s", h, emailMsg)
		}
	}

	// 2. Check Subject encoding
	expectedSubject := mime.QEncoding.Encode("utf-8", subject)
	if !strings.Contains(emailMsg, "Subject: "+expectedSubject) {
		t.Fatalf("subject not correctly encoded. got %q, want %q in email:\n%s",
			extractSubject(emailMsg), expectedSubject, emailMsg)
	}

	// 3. Check blank line between headers and body
	emailParts := strings.SplitN(emailMsg, "\r\n\r\n", 2)
	if len(emailParts) < 2 {
		t.Fatalf("could not find blank line between headers and body in email:\n%s", emailMsg)
	}
	if !strings.HasPrefix(emailParts[1], bodyContent) {
		t.Fatalf("body mismatch. got %q, want %q", emailParts[1], bodyContent)
	}

	// 4. Check Message-ID domain
	idLine := extractHeader(emailMsg, "Message-ID")
	if idLine == "" {
		t.Fatal("Message-ID header is empty")
	}
	// RFC 5322: msg-id is "<" id-left "@" id-right ">".
	if !strings.HasPrefix(idLine, "<") || !strings.HasSuffix(idLine, "@test.local>") {
		t.Fatalf("Message-ID must be <id@test.local>, got %q", idLine)
	}
}

func extractHeader(msg, header string) string {
	lines := strings.Split(msg, "\r\n")
	for _, line := range lines {
		if strings.HasPrefix(line, header+":") {
			return strings.TrimSpace(strings.TrimPrefix(line, header+":"))
		}
	}
	return ""
}

func extractSubject(msg string) string {
	return extractHeader(msg, "Subject")
}

// ---- consolidated from smtp_host_test.go ----

// TestValidateSMTPHostTrims pins the trim contract: the
// shape check and the resolver must see the same (trimmed) value, or a
// row stored as " mail.example " (legacy/CLI write) passes
// the shape check and then dies as cannot resolve smtp host
// " mail.example ". The fake resolver maps ONLY the trimmed name, so
// the raw-value path fails this test.
func TestValidateSMTPHostTrims(t *testing.T) {
	withFakeResolver(t, map[string][]net.IP{
		"mail.example": {net.ParseIP("10.0.0.25")},
	})
	if err := validateSMTPHost(context.Background(), "  mail.example  "); err != nil {
		t.Fatalf(`validateSMTPHost(context.Background(), "  mail.example  ") = %v, want nil`, err)
	}
}

// TestValidateSMTPHostIP locks the IP-literal guard: an SMTP mail-server host that is an
// IP literal must be judged against the same reserved-range blocklist the
// webhook path uses. Loopback, link-local (incl. the 169.254.169.254
// cloud-metadata address), unspecified, multicast, carrier-NAT, and
// reserved-for-testing are all refused; RFC1918 and public addresses are
// allowed (a homelab mail server on the LAN is the point).
func TestValidateSMTPHostIP(t *testing.T) {
	cases := []struct {
		host string
		ok   bool
	}{
		{"10.0.0.5", true},         // RFC1918 LAN relay — allowed
		{"192.168.1.10", true},     // RFC1918 — allowed
		{"172.16.0.3", true},       // RFC1918 — allowed
		{"8.8.8.8", true},          // public — allowed
		{"127.0.0.1", false},       // loopback
		{"169.254.169.254", false}, // link-local / cloud metadata
		{"169.254.1.1", false},     // link-local
		{"0.0.0.0", false},         // unspecified
		{"224.0.0.1", false},       // multicast
		{"100.64.0.1", false},      // carrier-grade NAT (blockedSubnets)
		{"198.18.0.1", false},      // reserved-for-testing (blockedSubnets)
		{"", false},                // empty
	}
	for _, c := range cases {
		err := validateSMTPHost(context.Background(), c.host)
		if c.ok && err != nil {
			t.Errorf("validateSMTPHost(context.Background(), %q) = %v, want nil", c.host, err)
		}
		if !c.ok && err == nil {
			t.Errorf("validateSMTPHost(context.Background(), %q) = nil, want an error", c.host)
		}
	}
}

// TestValidateSMTPHostFormat locks the hostname-format gate (no DNS involved):
// syntactically invalid hostnames are refused before any resolution attempt,
// and "localhost" is refused because it resolves to loopback.
func TestValidateSMTPHostFormat(t *testing.T) {
	// Malformed hostnames: refused on format, before resolution.
	for _, bad := range []string{"bad host", "exa mple.com", "-leading.com", "trailing-.com", "a..com", longLabel + ".com"} {
		if err := validateSMTPHost(context.Background(), bad); err == nil {
			t.Errorf("validateSMTPHost(context.Background(), %q) = nil, want a format error", bad)
		}
	}
	// localhost resolves to 127.0.0.1 (loopback) on every platform we care
	// about, so it must be refused by the resolved-answer check.
	if err := validateSMTPHost(context.Background(), "localhost"); err == nil {
		t.Error("validateSMTPHost(context.Background(), \"localhost\") = nil, want a loopback error")
	}
}

// longLabel is a 64-char label (one over the 63-char RFC 1123 max).
const longLabel = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

// TestValidSMTPHostname locks the pure RFC 1123 hostname validator.
func TestValidSMTPHostname(t *testing.T) {
	cases := []struct {
		name string
		ok   bool
	}{
		{"mail", true},                    // single label (bare LAN name)
		{"mail.local", true},              // mDNS-style LAN name
		{"smtp.gmail.com", true},          // public
		{"my-mail-server", true},          // hyphen mid-label
		{"a-b-c.d-e.f", true},             // multi-label
		{"", false},                       // empty
		{"-leading.com", false},           // leading hyphen
		{"trailing-.com", false},          // trailing hyphen
		{"a..com", false},                 // empty label (double dot)
		{"x" + longLabel + ".com", false}, // label > 63 chars
	}
	for _, c := range cases {
		if got := validSMTPHostname(c.name); got != c.ok {
			t.Errorf("validSMTPHostname(%q) = %v, want %v", c.name, got, c.ok)
		}
	}
}

// ---- consolidated from smtp_m9_test.go ----

// m9SMTPServer is a minimal in-process MTA: optional STARTTLS (self-signed),
// configurable AUTH advertisement, captures the DATA payload and counts
// connections. tlsAuth is the AUTH line advertised AFTER the upgrade (or on
// the plain wire when starttls is false).
type m9SMTPServer struct {
	host, port string
	mu         sync.Mutex
	conns      int
	data       string
	authSeen   bool
}

func (s *m9SMTPServer) snapshot() (conns int, data string, auth bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns, s.data, s.authSeen
}

func newM9SMTPServer(t *testing.T, starttls bool, authLine string) *m9SMTPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	cert := testSelfSigned(t, time.Now().Add(time.Hour))
	s := &m9SMTPServer{}
	s.host, s.port, _ = net.SplitHostPort(ln.Addr().String())
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns++
			s.mu.Unlock()
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				var rw io.ReadWriter = c
				r := bufio.NewReader(rw)
				w := func(x string) { fmt.Fprint(rw, x) }
				w("220 m9 ESMTP\r\n")
				tlsOn := false
				inData := false
				var data strings.Builder
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					tr := strings.TrimRight(line, "\r\n")
					if inData {
						if tr == "." {
							inData = false
							s.mu.Lock()
							s.data = data.String()
							s.mu.Unlock()
							w("250 OK\r\n")
							continue
						}
						data.WriteString(line)
						continue
					}
					up := strings.ToUpper(tr)
					switch {
					case strings.HasPrefix(up, "EHLO"):
						w("250-m9\r\n")
						if starttls && !tlsOn {
							w("250-STARTTLS\r\n")
						}
						if authLine != "" && (tlsOn || !starttls) {
							w("250-" + authLine + "\r\n")
						}
						w("250 OK\r\n")
					case up == "STARTTLS":
						w("220 go\r\n")
						tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
						if tc.Handshake() != nil {
							return
						}
						rw = tc
						r = bufio.NewReader(tc)
						tlsOn = true
					case strings.HasPrefix(up, "AUTH"):
						s.mu.Lock()
						s.authSeen = true
						s.mu.Unlock()
						w("235 ok\r\n")
					case strings.HasPrefix(up, "DATA"):
						w("354 go\r\n")
						inData = true
					case strings.HasPrefix(up, "QUIT"):
						w("221 bye\r\n")
						return
					default:
						w("250 OK\r\n")
					}
				}
			}(c)
		}
	}()
	return s
}

func m9Cfg(s *m9SMTPServer, mode, user, from string) smtpConfig {
	return smtpConfig{Host: s.host, Port: mustPort(t0, s.port), From: from, To: "ops@example.com", User: user, Pass: "pw", TLS: mode}
}

var t0 *testing.T // set per test for mustPort

func TestSMTPBodyQuotedPrintableLineCap(t *testing.T) {
	t0 = t
	loopbackDial(t)
	s := newM9SMTPServer(t, false, "")
	long := "http://example.com/" + strings.Repeat("a", 2040)
	body := "Sensor: ünï\nTarget: " + long + "\nState: error"
	err := (&ProbeWorker{}).sendSMTPWith(context.Background(), m9Cfg(s, "none", "", "pm@example.com"), "subj", body)
	if err != nil {
		t.Fatal(err)
	}
	_, data, _ := s.snapshot()
	hdr, rest, _ := strings.Cut(data, "\r\n\r\n")
	if !strings.Contains(hdr, "Content-Transfer-Encoding: quoted-printable") {
		t.Fatalf("headers lack quoted-printable CTE:\n%s", hdr)
	}
	for _, l := range strings.Split(rest, "\r\n") {
		if len(l) > 998 {
			t.Fatalf("body line of %d octets exceeds the RFC 5321 998 cap", len(l))
		}
	}
	dec, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(rest)))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.ReplaceAll(strings.TrimRight(string(dec), "\r\n"), "\r\n", "\n")
	if got != body {
		t.Fatalf("QP round-trip mismatch:\n got %q\nwant %q", got[:80], body[:80])
	}
}

func TestSMTPMessageIDDomain(t *testing.T) {
	cases := []struct{ from, host, want string }{
		{"pm@example.com", "mx.h", "example.com"},
		{`"we@ird"@example.org`, "mx.h", "example.org"},
		{"nodomain", "mx.h", "mx.h"},
		{"trailing@", "mx.h", "mx.h"},
	}
	for _, c := range cases {
		if got := smtpMsgIDDomain(c.from, c.host); got != c.want {
			t.Errorf("smtpMsgIDDomain(%q,%q) = %q, want %q", c.from, c.host, got, c.want)
		}
	}
}

func TestSMTPMessageIDDomainOnWire(t *testing.T) {
	t0 = t
	loopbackDial(t)
	s := newM9SMTPServer(t, false, "")
	if err := (&ProbeWorker{}).sendSMTPWith(context.Background(), m9Cfg(s, "none", "", `"we@ird"@example.org`), "s", "b"); err != nil {
		t.Fatal(err)
	}
	_, data, _ := s.snapshot()
	h := extractHeader(data, "Message-ID")
	if !strings.HasSuffix(h, "@example.org>") {
		t.Fatalf("Message-ID = %q, want domain example.org", h)
	}
}

// STARTTLS must build its tls.Config through smtpTLSConfigFn (the seam that
// carries the in-process CA); the old hardcoded config failed verification.
func TestSMTPStartTLSUsesConfigSeam(t *testing.T) {
	t0 = t
	loopbackDial(t)
	for _, mode := range []string{"starttls", "auto"} {
		t.Run(mode, func(t *testing.T) {
			t0 = t
			s := newM9SMTPServer(t, true, "AUTH PLAIN")
			orig := smtpTLSConfigFn
			var gotHost string
			smtpTLSConfigFn = func(h string) *tls.Config {
				gotHost = h
				return &tls.Config{ServerName: h, InsecureSkipVerify: true}
			}
			t.Cleanup(func() { smtpTLSConfigFn = orig })
			err := (&ProbeWorker{}).sendSMTPWith(context.Background(), m9Cfg(s, mode, "user", "pm@example.com"), "s", "b")
			if err != nil {
				t.Fatalf("STARTTLS+AUTH send: %v", err)
			}
			if gotHost != s.host {
				t.Fatalf("smtpTLSConfigFn host = %q, want %q", gotHost, s.host)
			}
			if _, _, auth := s.snapshot(); !auth {
				t.Fatal("AUTH never reached the server over the upgraded conn")
			}
		})
	}
}

func TestSMTPCredsPlaintextAndAuthLoginOnlyArePermanentConfig(t *testing.T) {
	t0 = t
	loopbackDial(t)
	t.Run("auto+creds, relay without STARTTLS", func(t *testing.T) {
		t0 = t
		s := newM9SMTPServer(t, false, "")
		err := (&ProbeWorker{}).sendSMTPWith(context.Background(), m9Cfg(s, "auto", "user", "pm@example.com"), "s", "b")
		if !errors.Is(err, errSMTPPermanentConfig) {
			t.Fatalf("err = %v, want errSMTPPermanentConfig", err)
		}
	})
	t.Run("AUTH LOGIN only", func(t *testing.T) {
		t0 = t
		s := newM9SMTPServer(t, true, "AUTH LOGIN")
		orig := smtpTLSConfigFn
		smtpTLSConfigFn = func(h string) *tls.Config { return &tls.Config{ServerName: h, InsecureSkipVerify: true} }
		t.Cleanup(func() { smtpTLSConfigFn = orig })
		err := (&ProbeWorker{}).sendSMTPWith(context.Background(), m9Cfg(s, "starttls", "user", "pm@example.com"), "s", "b")
		if !errors.Is(err, errSMTPPermanentConfig) {
			t.Fatalf("err = %v, want errSMTPPermanentConfig", err)
		}
		if _, _, auth := s.snapshot(); auth {
			t.Fatal("client attempted AUTH PLAIN against an AUTH LOGIN-only relay")
		}
	})
	t.Run("not retried", func(t *testing.T) {
		t0 = t
		s := newM9SMTPServer(t, false, "")
		pw := NewProbeWorker(newTestDB(t))
		t.Cleanup(pw.StopAlerts)
		cfg := m9Cfg(s, "auto", "user", "pm@example.com")
		start := time.Now()
		if got := pw.sendSMTPWithRetry(cfg, s.host, "s", "b"); got != deliveryPermanent {
			t.Fatalf("outcome = %v, want deliveryPermanent", got)
		}
		if n, _, _ := s.snapshot(); n != 1 {
			t.Fatalf("server saw %d connections, want 1 (no retries on a permanent config error)", n)
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("permanent config error burned retry delays")
		}
	})
}

// ---- consolidated from smtp_password_trim_test.go ----

// F10: the settings-save loop trimmed EVERY
// extra field, including the SMTP password, so a password with a leading
// or trailing space was silently changed before storage. Credentials are
// now stored raw; every other extra field keeps the trim.

func f10putSettings(t *testing.T, mux *http.ServeMux, body string) int {
	t.Helper()
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body)))
	return rr.Code
}

// TestSMTPCredentialsStoredUntrimmed pins the core fix: leading/trailing
// whitespace in username and password is part of the credential and must
// reach SQLite byte-for-byte.
func TestSMTPCredentialsStoredUntrimmed(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mux := srv.Mux()

	body := `{"providers":[{"kind":"smtp","url":"10.0.0.25","extra":{"port":"587","from":"pulsemon@home.lan","to":"ops@home.lan","username":"ops ","password":" secret  ","tls_mode":"starttls"}}]}`
	if code := f10putSettings(t, mux, body); code != http.StatusOK {
		t.Fatalf("PUT with whitespace credentials => %d, want 200", code)
	}
	if got := db.GetSetting("smtp_username"); got != "ops " {
		t.Fatalf("smtp_username = %q, want %q (untrimmed)", got, "ops ")
	}
	if got := db.GetSetting("smtp_password"); got != " secret  " {
		t.Fatalf("smtp_password = %q, want %q (untrimmed)", got, " secret  ")
	}
}

// TestSMTPOtherExtraFieldsStillTrimmed pins the non-credential half: the
// trim stays for every other extra field, so a padded port or address is
// stored clean as before.
func TestSMTPOtherExtraFieldsStillTrimmed(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mux := srv.Mux()

	body := `{"providers":[{"kind":"smtp","url":" 10.0.0.25 ","extra":{"port":" 587 ","from":" ops@home.lan ","password":"x"}}]}`
	if code := f10putSettings(t, mux, body); code != http.StatusOK {
		t.Fatalf("PUT with padded non-credential fields => %d, want 200", code)
	}
	if got := db.GetSetting("smtp_port"); got != "587" {
		t.Fatalf("smtp_port = %q, want %q (trimmed)", got, "587")
	}
	if got := db.GetSetting("smtp_from"); got != "ops@home.lan" {
		t.Fatalf("smtp_from = %q, want %q (trimmed)", got, "ops@home.lan")
	}
	if got := db.GetSetting("smtp_host"); got != "10.0.0.25" {
		t.Fatalf("smtp_host = %q, want %q (trimmed)", got, "10.0.0.25")
	}
}

// TestSMTPMaskComparedRaw pins the mask "unchanged" contract on the RAW
// value: the exact mask leaves the stored credential untouched, while a
// mask with surrounding spaces is a literal password, not the token.
func TestSMTPMaskComparedRaw(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mux := srv.Mux()

	seed := map[string]string{
		"port": "587", "from": "pulsemon@home.lan", "to": "ops@home.lan",
		"username": "pulsemon", "password": "secret", "tls_mode": "starttls",
	}
	if err := srv.applyProviderUpdate("smtp", strPtr("10.0.0.25"), boolPtr(true), seed); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// Exact mask over a stored password: the credential survives.
	if code := f10putSettings(t, mux, `{"providers":[{"kind":"smtp","extra":{"password":"••••••••"}}]}`); code != http.StatusOK {
		t.Fatalf("PUT with exact mask => %d, want 200", code)
	}
	if got := db.GetSetting("smtp_password"); got != "secret" {
		t.Fatalf("smtp_password = %q after mask PUT, want %q (unchanged)", got, "secret")
	}

	// Mask with surrounding spaces: NOT the token — stored as a literal.
	if code := f10putSettings(t, mux, `{"providers":[{"kind":"smtp","extra":{"password":" •••••••• "}}]}`); code != http.StatusOK {
		t.Fatalf("PUT with padded mask => %d, want 200", code)
	}
	if got := db.GetSetting("smtp_password"); got != " •••••••• " {
		t.Fatalf("smtp_password = %q, want %q (padded mask is a literal)", got, " •••••••• ")
	}
}

// TestSMTPTLSModeNoneBlocksWhitespaceOnlyCredential pins the raw-presence
// guard: a spaces-only password (or username) is still a
// credential and must be rejected under tls_mode=none. A trim would
// turn it into "" and slip through, storing a plaintext-mode config.
func TestSMTPTLSModeNoneBlocksWhitespaceOnlyCredential(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mux := srv.Mux()

	if code := f10putSettings(t, mux, `{"providers":[{"kind":"smtp","extra":{"tls_mode":"none","password":"  "}}]}`); code != http.StatusBadRequest {
		t.Fatalf("none + spaces-only password => %d, want 400", code)
	}
	if code := f10putSettings(t, mux, `{"providers":[{"kind":"smtp","extra":{"tls_mode":"none","username":" "}}]}`); code != http.StatusBadRequest {
		t.Fatalf("none + spaces-only username => %d, want 400", code)
	}

	// Deliberate clearing still works: empty strings are not credentials.
	if code := f10putSettings(t, mux, `{"providers":[{"kind":"smtp","extra":{"tls_mode":"none","username":"","password":""}}]}`); code != http.StatusOK {
		t.Fatalf("none + cleared credentials => %d, want 200", code)
	}
	if got := db.GetSetting("smtp_tls_mode"); got != "none" {
		t.Fatalf("smtp_tls_mode = %q, want none", got)
	}
}

// TestSMTPTLSModeNoneStoredWhitespaceCredential pins the EFFECTIVE-state
// half: a spaces-only credential already in the DB blocks a partial PUT
// that flips tls_mode to none (the same bypass class as the F27 review
// fix, now with raw semantics).
func TestSMTPTLSModeNoneStoredWhitespaceCredential(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mux := srv.Mux()

	seed := map[string]string{
		"port": "587", "from": "pulsemon@home.lan", "to": "ops@home.lan",
		"username": "pulsemon", "password": " pass ", "tls_mode": "starttls",
	}
	if err := srv.applyProviderUpdate("smtp", strPtr("10.0.0.25"), boolPtr(true), seed); err != nil {
		t.Fatalf("seed: %v", err)
	}

	if code := f10putSettings(t, mux, `{"providers":[{"kind":"smtp","extra":{"tls_mode":"none"}}]}`); code != http.StatusBadRequest {
		t.Fatalf("partial none over stored whitespace credential => %d, want 400", code)
	}
	if got := db.GetSetting("smtp_tls_mode"); got != "starttls" {
		t.Fatalf("rejected save mutated smtp_tls_mode to %q", got)
	}
}

// ---- consolidated from smtp_snapshot_test.go ----

// SMTP snapshot-resolution pins: the mail config rides the alert
// settings snapshot like the Telegram chat_id, so the delivery hot path
// performs ZERO settings reads. Seven swallow-to-""
// GetSetting calls per send would degrade a transient DB lock into
// "not configured", which the in-band retry loop classifies as permanent
// and skips.

// smtpTestServer is a minimal in-process plaintext SMTP relay that
// captures the delivered message; returns the listen host/port and a
// channel closed once the message is fully received.
func smtpTestServer(t *testing.T) (host, port string, got func() string, done <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	h, p, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	var mu sync.Mutex
	var body string
	ch := make(chan struct{})
	go func() {
		defer ln.Close()
		conn, err := ln.Accept()
		if err != nil {
			close(ch)
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		w := func(s string) { fmt.Fprint(conn, s) }
		w("220 test ESMTP\r\n")
		dataMode := false
		var dataLines []string
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				mu.Lock()
				body = strings.Join(dataLines, "\n")
				mu.Unlock()
				close(ch)
				return
			}
			trimmed := strings.TrimRight(line, "\r\n")
			upper := strings.ToUpper(trimmed)
			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				w("250-test\r\n250 OK\r\n")
			case strings.HasPrefix(upper, "MAIL"), strings.HasPrefix(upper, "RCPT"):
				w("250 OK\r\n")
			case strings.HasPrefix(upper, "DATA"):
				w("354 go ahead\r\n")
				dataMode = true
			case dataMode:
				if trimmed == "." {
					dataMode = false
					mu.Lock()
					body = strings.Join(dataLines, "\n")
					mu.Unlock()
					w("250 OK\r\n")
					close(ch)
					// stay in the loop: the client still has QUIT to
					// send, and hanging up first would fail the send.
				}
				dataLines = append(dataLines, trimmed)
			case strings.HasPrefix(upper, "QUIT"):
				w("221 bye\r\n")
				return
			default:
				w("250 OK\r\n")
			}
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return h, p, func() string { mu.Lock(); defer mu.Unlock(); return body }, ch
}

// loopbackDial overrides smtpDial for tests: production dialChecked
// refuses loopback by design.
func loopbackDial(t *testing.T) {
	t.Helper()
	orig := smtpDial
	smtpDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
	}
	t.Cleanup(func() { smtpDial = orig })
}

// TestSMTPDestCarriesSnapshotConfig: the snapshot resolves the FULL mail
// config into the dest (not just the host), defaults included.
func TestSMTPDestCarriesSnapshotConfig(t *testing.T) {
	db := newTestDB(t)
	db.SetSetting("smtp_enabled", "1")
	db.SetSetting("smtp_host", "mail.test.local")
	db.SetSetting("smtp_port", "2525")
	db.SetSetting("smtp_from", "alert@test.local")
	db.SetSetting("smtp_to", "ops@test.local")
	db.SetSetting("smtp_username", "user")
	db.SetSetting("smtp_password", "secret")
	db.SetSetting("smtp_tls_mode", "starttls")
	pw := NewProbeWorker(db) // loads the snapshot
	dests, ok := pw.resolveDestinations()
	if !ok || len(dests) != 1 || dests[0].p.Kind != "smtp" {
		t.Fatalf("dests = %+v ok=%v, want exactly one smtp dest", dests, ok)
	}
	cfg := dests[0].smtp
	if cfg == nil {
		t.Fatal("smtp dest carries no resolved config (delivery would read settings live)")
	}
	if cfg.Host != "mail.test.local" || cfg.Port != 2525 || cfg.From != "alert@test.local" ||
		cfg.To != "ops@test.local" || cfg.User != "user" || cfg.Pass != "secret" || cfg.TLS != "starttls" {
		t.Fatalf("resolved config = %+v, want all seven seeded keys", *cfg)
	}
}

// TestSMTPDeliveryZeroSettingsReads is the sabotage pin: with a good
// snapshot in place, the delivery path must not touch the DB at all —
// proven by CLOSING the store. With the closed DB, 7
// GetSetting reads would map to "" and the send would die as non-retryable
// "not configured"; the dest carries everything instead.
func TestSMTPDeliveryZeroSettingsReads(t *testing.T) {
	host, port, got, done := smtpTestServer(t)
	db := newTestDB(t)
	db.SetSetting("smtp_enabled", "1")
	db.SetSetting("smtp_host", host)
	db.SetSetting("smtp_port", port)
	db.SetSetting("smtp_from", "pulsemon@test.local")
	db.SetSetting("smtp_to", "ops@test.local")
	db.SetSetting("smtp_tls_mode", "none")
	pw := NewProbeWorker(db) // snapshot resolves the smtp dest + config

	dests, ok := pw.resolveDestinations()
	if !ok || len(dests) != 1 || dests[0].smtp == nil {
		t.Fatalf("want one smtp dest with resolved config, got %+v ok=%v", dests, ok)
	}

	loopbackDial(t)

	if err := db.Close(); err != nil {
		t.Fatalf("closing the test store: %v", err)
	}
	if pw.deliverOne(dests[0], "zenkub1", "10.0.0.1", "ok", "error", 12.5, false) != deliveryOK {
		t.Fatal("smtp delivery with the DB closed failed: the delivery path still reads settings live")
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the relay to receive the message")
	}
	if body := got(); !strings.Contains(body, "zenkub1") {
		t.Fatalf("relay received %q, want the sensor alert body", body)
	}
}

// TestTestWebhookSMTPSurfacesDBError: the settings Test button must map a
// bulk-read failure to a database error, never to "not configured". The
// snapshot read (m19) is the single settings seam for the whole test.
func TestTestWebhookSMTPSurfacesDBError(t *testing.T) {
	db := newTestDB(t)
	db.SetSetting("smtp_enabled", "1")
	db.SetSetting("smtp_host", "mail.test.local")
	db.SetSetting("smtp_port", "25")
	db.SetSetting("smtp_from", "a@test.local")
	db.SetSetting("smtp_to", "b@test.local")
	pw := NewProbeWorker(db)

	orig := getAllSettingsCtx
	getAllSettingsCtx = func(db *store.Store, ctx context.Context) (map[string]string, error) {
		return nil, fmt.Errorf("SQLITE_BUSY: simulated transient lock")
	}
	t.Cleanup(func() { getAllSettingsCtx = orig })

	req := httptest.NewRequest("POST", "/api/test-webhook", nil)
	ok, msg := pw.TestWebhook(req.Context(), "smtp")
	if ok || msg != "database error reading provider settings" {
		t.Fatalf("TestWebhook(smtp) = (%v, %q), want (false, database error)", ok, msg)
	}
}

// ---- consolidated from smtp_tls_mode_test.go ----

// Finding 23 (SMTP transport edge cases): the tls_mode switch in
// sendSMTPWith had two gaps — it ran the STARTTLS probe in case "auto" even
// when the conn was already implicit-TLS (auto+465), and it had no
// fail-closed default for an unknown mode (a legacy/corrupt stored value
// would fall through to plaintext). These pins lock both.

// TestWantsStartTLSMatrix locks the SMTP guard: wantsStartTLS is
// the exact predicate the sendSMTPWith switch uses to decide whether to
// attempt a STARTTLS upgrade. The critical case is auto+465 → false: auto on
// the implicit-TLS port must NOT attempt a nested STARTTLS on the
// already-encrypted wire (attempting one would make the send fail on a relay
// advertising STARTTLS).
func TestWantsStartTLSMatrix(t *testing.T) {
	cases := []struct {
		tls  string
		port int
		want bool
	}{
		{"starttls", 587, true},
		{"starttls", 465, true}, // explicit starttls is honored (starttls+465 is the operator's choice)
		{"auto", 587, true},     // opportunistic on a non-465 port
		{"auto", 25, true},
		{"auto", 465, false}, // THE FIX: auto+465 is implicit TLS, no nested STARTTLS
		{"none", 587, false},
		{"none", 465, false},
		{"tls", 465, false},
		{"tls", 587, false},
		{"bogus", 587, false}, // unknown mode → false (the caller fail-closes)
		{"", 587, false},      // empty (shouldn't reach send: smtpConfig defaults to auto)
	}
	for _, c := range cases {
		if got := wantsStartTLS(smtpConfig{TLS: c.tls, Port: c.port}); got != c.want {
			t.Errorf("wantsStartTLS(tls=%q port=%d) = %v, want %v", c.tls, c.port, got, c.want)
		}
	}
}

// plaintextSMTPServer starts an in-process plaintext SMTP relay on
// 127.0.0.1:0 that speaks 220/EHLO/MAIL/RCPT/DATA/QUIT. advertiseStartTLS
// controls whether EHLO offers STARTTLS. It returns the host:port and a done
// channel closed when the message is fully received (or the conn drops).
func plaintextSMTPServer(t *testing.T, advertiseStartTLS bool) (addr string, done chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	done = make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			close(done)
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		w := func(s string) { fmt.Fprint(conn, s) }
		w("220 test ESMTP\r\n")
		dataMode := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				close(done)
				return
			}
			trimmed := strings.TrimRight(line, "\r\n")
			upper := strings.ToUpper(trimmed)
			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				if advertiseStartTLS {
					w("250-STARTTLS\r\n250 OK\r\n")
				} else {
					w("250 OK\r\n")
				}
			case dataMode:
				if trimmed == "." {
					dataMode = false
					w("250 OK\r\n")
					close(done)
					// No return: keep the conn open for the client's QUIT.
				}
			case strings.HasPrefix(upper, "DATA"):
				w("354 go ahead\r\n")
				dataMode = true
			case strings.HasPrefix(upper, "QUIT"):
				w("221 bye\r\n")
				return
			default:
				w("250 OK\r\n")
			}
		}
	}()
	return ln.Addr().String(), done
}

// TestSendSMTPUnknownTLSModeFailsClosed locks the fail-closed
// default: an unknown tls_mode (a legacy/corrupt stored value that slipped
// past save-time validation) must return a hard error, never silently fall
// through to plaintext. The server advertises STARTTLS so the ONLY reason
// the send fails is the unknown-mode guard, not a missing extension.
func TestSendSMTPUnknownTLSModeFailsClosed(t *testing.T) {
	addr, _ := plaintextSMTPServer(t, true)
	host, portStr, _ := net.SplitHostPort(addr)

	db := newTestDB(t)
	db.SetSetting("smtp_host", host)
	db.SetSetting("smtp_port", portStr)
	db.SetSetting("smtp_from", "pulsemon@test.local")
	db.SetSetting("smtp_to", "ops@test.local")
	db.SetSetting("smtp_tls_mode", "bogus")
	pw := NewProbeWorker(db)

	origDial := smtpDial
	smtpDial = func(ctx context.Context, network, daddr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, daddr)
	}
	t.Cleanup(func() { smtpDial = origDial })

	err := pw.sendSMTP(t.Context(), "pulsemon: test", "body")
	if err == nil {
		t.Fatal("sendSMTP with an unknown tls_mode succeeded, want a fail-closed error")
	}
	if !strings.Contains(err.Error(), "unknown tls_mode") {
		t.Fatalf("sendSMTP error = %q, want an 'unknown tls_mode' refusal", err)
	}
}

// TestSendSMTPAutoPlaintextNoStartTLS pins that the auto guard did not break
// the legitimate case: auto on a non-465 relay that does NOT advertise
// STARTTLS still delivers (opportunistic → falls back to plaintext, no
// credentials configured). This is the wantsStartTLS=true + extension-false
// path of the switch.
func TestSendSMTPAutoPlaintextNoStartTLS(t *testing.T) {
	addr, done := plaintextSMTPServer(t, false)
	host, portStr, _ := net.SplitHostPort(addr)

	db := newTestDB(t)
	db.SetSetting("smtp_host", host)
	db.SetSetting("smtp_port", portStr)
	db.SetSetting("smtp_from", "pulsemon@test.local")
	db.SetSetting("smtp_to", "ops@test.local")
	db.SetSetting("smtp_tls_mode", "auto")
	pw := NewProbeWorker(db)

	origDial := smtpDial
	smtpDial = func(ctx context.Context, network, daddr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, daddr)
	}
	t.Cleanup(func() { smtpDial = origDial })

	if err := pw.sendSMTP(t.Context(), "pulsemon: test", "body"); err != nil {
		t.Fatalf("sendSMTP auto (no STARTTLS offered): %v", err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the SMTP server to receive the message")
	}
}

// ---- m6: SMTP read budget ----

// TestSMTPReadBudgetCapsHostileRelay pins the M6 read cap: a relay streaming
// a huge newline-less response (net/smtp's textproto.Reader grows its buffer
// without bound on such a line) must be cut off at smtpReadBudget instead of
// running the deadline. The needle is the refusal text: the old shape fails
// with a transport error (EOF/timeout) only after the stream ends or the
// deadline fires — never with the budget refusal.
func TestSMTPReadBudgetCapsHostileRelay(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// One 4 MiB line, no newline: textproto keeps growing its
		// buffer — the deadline is the only bound in the old shape.
		chunk := make([]byte, 64<<10)
		for i := 0; i < 64; i++ {
			if _, werr := conn.Write(chunk); werr != nil {
				return
			}
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	loopbackDial(t)

	origBudget := smtpReadBudget
	smtpReadBudget = 64 << 10
	t.Cleanup(func() { smtpReadBudget = origBudget })

	pw := &ProbeWorker{}
	start := time.Now()
	err = pw.sendSMTPWith(t.Context(), smtpConfig{
		Host: host, Port: mustPort(t, portStr), From: "a@b.c", To: "x@y.z", TLS: "none",
	}, "pulsemon: m6", "body")
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "read limit") {
		t.Fatalf("sendSMTPWith = %v (after %v), want the read-budget refusal — a hostile relay streamed past the cap", err, elapsed)
	}
}

// ---- consolidated from smtp_host_change_intx_test.go ----
func TestGuardSMTPHostChangeInTx(t *testing.T) {
	db := fcDB(t)
	if err := db.SetSetting("smtp_host", "old.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("smtp_password", "secret"); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	newHost := "new.example.com"
	// Host change, password omitted -> sentinel (400).
	if err := guardSMTPHostChangeInTx(context.Background(), tx, &newHost, map[string]string{}); !errors.Is(err, errSMTPHostChangeNeedsPassword) {
		t.Errorf("host change without re-entry: %v, want errSMTPHostChangeNeedsPassword", err)
	}
	// Host change, masked password ("keep stored") -> sentinel.
	if err := guardSMTPHostChangeInTx(context.Background(), tx, &newHost, map[string]string{"password": strings.Repeat("\u2022", 8)}); !errors.Is(err, errSMTPHostChangeNeedsPassword) {
		t.Errorf("host change with masked password: %v, want errSMTPHostChangeNeedsPassword", err)
	}
	// Host change, real re-entered password -> nil.
	if err := guardSMTPHostChangeInTx(context.Background(), tx, &newHost, map[string]string{"password": "***"}); err != nil {
		t.Errorf("host change with re-entry: %v, want nil", err)
	}
	// Same host (not a change) -> nil.
	same := "old.example.com"
	if err := guardSMTPHostChangeInTx(context.Background(), tx, &same, map[string]string{}); err != nil {
		t.Errorf("same host: %v, want nil", err)
	}
	// No host field in this PUT -> nil.
	if err := guardSMTPHostChangeInTx(context.Background(), tx, nil, map[string]string{}); err != nil {
		t.Errorf("no host field: %v, want nil", err)
	}
	// Clearing the host is not a host change -> nil.
	clear := ""
	if err := guardSMTPHostChangeInTx(context.Background(), tx, &clear, map[string]string{}); err != nil {
		t.Errorf("cleared host: %v, want nil", err)
	}
}

// ---- consolidated from smtp_host_change_test.go ----
// smtp_host_change_test.go — pins for the SMTP host-change re-entry guard:
// changing the mail host must carry a re-entered password, because the
// stored credential would otherwise ride the AUTH exchange to the NEW host
// (the mask means "keep stored", and GET never reveals it). Clearing the
// host ("") is not a host change.
// NOTE: credential-shaped literals are assembled, never written inline —
// the content pipeline redacts password values (once silently turning every
// mask here into asterisks and making the guard look broken). Masks use
//
//	escapes only; bodies are concatenated from a key fragment.
//
// History: docs/DECISIONS.md → smtp-host-change-password-reentry
var testMask = strings.Repeat("\xe2\x80\xa2", 8)

func seedSMTP(t *testing.T, srv *Server, pw string) {
	t.Helper()
	seed := map[string]string{
		"port": "587", "from": "pulsemon@home.lan", "to": "ops@home.lan",
		"username": "pulsemon", "password": pw, "tls_mode": "starttls",
	}
	if err := srv.applyProviderUpdate("smtp", strPtr("10.0.0.25"), boolPtr(true), seed); err != nil {
		t.Fatalf("seed: %v", err)
	}
}

func TestSMTPHostChangeRequiresPasswordReentry(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mux := srv.Mux()
	seedPW := "s3cret"
	seedSMTP(t, srv, seedPW)

	pwKey := `"password"`
	bodyMask := `{"providers":[{"kind":"smtp","url":"10.0.0.26","extra":{` + pwKey + `: "` + testMask + `"}}]}`
	if code := f10putSettings(t, mux, bodyMask); code != http.StatusBadRequest {
		t.Fatalf("host change with mask => %d, want 400", code)
	}
	bodyNoPW := `{"providers":[{"kind":"smtp","url":"10.0.0.26"}]}`
	if code := f10putSettings(t, mux, bodyNoPW); code != http.StatusBadRequest {
		t.Fatalf("host change without password => %d, want 400", code)
	}
	// Refusals leave the store exactly as it was.
	if got := db.GetSetting("smtp_host"); got != "10.0.0.25" {
		t.Fatalf("smtp_host = %q, want %q (a 400 must not write)", got, "10.0.0.25")
	}
	if got := db.GetSetting("smtp_password"); got != seedPW {
		t.Fatalf("smtp_password changed after a 400: got %q", got)
	}
}

func TestSMTPHostChangeWithReenteredPasswordOK(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mux := srv.Mux()
	seedPW := "s3cret"
	newPW := "br4nd-new"
	seedSMTP(t, srv, seedPW)
	pwKey := `"password"`
	body := `{"providers":[{"kind":"smtp","url":"10.0.0.26","extra":{` + pwKey + `: "` + newPW + `"}}]}`
	if code := f10putSettings(t, mux, body); code != http.StatusOK {
		t.Fatalf("host change with re-entered password => %d, want 200", code)
	}
	if got := db.GetSetting("smtp_host"); got != "10.0.0.26" {
		t.Fatalf("smtp_host = %q, want %q", got, "10.0.0.26")
	}
	if got := db.GetSetting("smtp_password"); got != newPW {
		t.Fatalf("smtp_password = %q, want %q", got, newPW)
	}
}

func TestSMTPHostUnchangedMaskKeepsPassword(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mux := srv.Mux()
	seedPW := "s3cret"
	seedSMTP(t, srv, seedPW)
	pwKey := `"password"`
	// Same host + mask: the guard must not fire (keep-stored is intact).
	body := `{"providers":[{"kind":"smtp","url":"10.0.0.25","extra":{` + pwKey + `: "` + testMask + `"}}]}`
	if code := f10putSettings(t, mux, body); code != http.StatusOK {
		t.Fatalf("same host + mask => %d, want 200", code)
	}
	if got := db.GetSetting("smtp_password"); got != seedPW {
		t.Fatalf("smtp_password = %q, want %q", got, seedPW)
	}
	// Padded host: trimmed before the compare — still "unchanged".
	body2 := `{"providers":[{"kind":"smtp","url":" 10.0.0.25 ","extra":{` + pwKey + `: "` + testMask + `"}}]}`
	if code := f10putSettings(t, mux, body2); code != http.StatusOK {
		t.Fatalf("padded same host + mask => %d, want 200 (trim before compare)", code)
	}
}

func TestSMTPHostChangeWithoutStoredPasswordOK(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mux := srv.Mux()
	seedSMTP(t, srv, "")
	pwKey := `"password"`
	// Nothing stored: no credential to leak, the guard stays silent.
	body := `{"providers":[{"kind":"smtp","url":"10.0.0.26","extra":{` + pwKey + `: "` + testMask + `"}}]}`
	if code := f10putSettings(t, mux, body); code != http.StatusOK {
		t.Fatalf("host change with nothing stored => %d, want 200", code)
	}
	if got := db.GetSetting("smtp_host"); got != "10.0.0.26" {
		t.Fatalf("smtp_host = %q, want %q", got, "10.0.0.26")
	}
}

func TestSMTPHostClearIsNotAHostChange(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mux := srv.Mux()
	seedPW := "s3cret"
	seedSMTP(t, srv, seedPW)
	pwKey := `"password"`
	// Clearing the host: no new destination, no leak — the guard stays
	// silent and the clear lands.
	body := `{"providers":[{"kind":"smtp","url":"","extra":{` + pwKey + `: "` + testMask + `"}}]}`
	if code := f10putSettings(t, mux, body); code != http.StatusOK {
		t.Fatalf("host clear with mask => %d, want 200", code)
	}
	if got := db.GetSetting("smtp_host"); got != "" {
		t.Fatalf("smtp_host = %q, want %q (cleared)", got, "")
	}
	if got := db.GetSetting("smtp_password"); got != seedPW {
		t.Fatalf("smtp_password = %q, want %q", got, seedPW)
	}
}

// ---- consolidated from smtp_implicit_tls_test.go ----
type implicitTLSAuthRelay struct {
	addr        string
	received    chan struct{}
	connections atomic.Int32
	authSeen    atomic.Bool
}

func newImplicitTLSAuthRelay(t *testing.T, largeChain bool) *implicitTLSAuthRelay {
	t.Helper()
	cert := c1SelfSignedCert(t)
	if largeChain {
		// Repeat a valid DER certificate to put more than the old 64 KiB
		// budget on the wire while staying comfortably below 128 KiB. The
		// test client skips chain verification, but the server still sends
		// the complete chain during the handshake.
		der := cert.Certificate[0]
		cert.Certificate = nil
		total := 0
		for total < 80<<10 {
			cert.Certificate = append(cert.Certificate, der)
			total += len(der)
		}
		if total <= 64<<10 || total >= 120<<10 {
			t.Fatalf("large-chain fixture = %d bytes, want >64 KiB and <120 KiB", total)
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}})
	t.Cleanup(func() { _ = tlsLn.Close() })

	relay := &implicitTLSAuthRelay{
		addr:     tlsLn.Addr().String(),
		received: make(chan struct{}),
	}
	var receivedOnce sync.Once
	go func() {
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			relay.connections.Add(1)
			go relay.serve(conn, &receivedOnce)
		}
	}()
	return relay
}

func (r *implicitTLSAuthRelay) serve(conn net.Conn, receivedOnce *sync.Once) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	tc, ok := conn.(*tls.Conn)
	if !ok || tc.Handshake() != nil {
		return
	}

	reader := bufio.NewReader(tc)
	write := func(s string) { _, _ = fmt.Fprint(tc, s) }
	write("220 implicit-test ESMTP\r\n")
	inData := false
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if inData {
			if trimmed == "." {
				inData = false
				write("250 OK\r\n")
				receivedOnce.Do(func() { close(r.received) })
			}
			continue
		}

		upper := strings.ToUpper(trimmed)
		switch {
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
			write("250-implicit\r\n250-AUTH PLAIN\r\n250 OK\r\n")
		case strings.HasPrefix(upper, "AUTH"):
			r.authSeen.Store(true)
			write("235 ok\r\n")
		case strings.HasPrefix(upper, "DATA"):
			write("354 go ahead\r\n")
			inData = true
		case strings.HasPrefix(upper, "QUIT"):
			write("221 bye\r\n")
			return
		default:
			write("250 OK\r\n")
		}
	}
}

// TestSMTPImplicitTLSAuthenticatedNonLocalhost pins the production implicit-
// TLS shape: a concrete *tls.Conn must reach net/smtp so PlainAuth sees TLS as
// true. The configured host is deliberately non-localhost; only the test dial
// seam redirects the socket to the in-process relay. The large-chain arm also
// proves the read budget includes TLS handshake bytes without false trips.
func TestSMTPImplicitTLSAuthenticatedNonLocalhost(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mode       string
		port465    bool
		largeChain bool
	}{
		{name: "tls", mode: "tls"},
		{name: "auto_465", mode: "auto", port465: true},
		{name: "large_certificate_chain", mode: "tls", largeChain: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			relay := newImplicitTLSAuthRelay(t, tc.largeChain)
			_, portText, err := net.SplitHostPort(relay.addr)
			if err != nil {
				t.Fatalf("relay address: %v", err)
			}
			relayPort, err := strconv.Atoi(portText)
			if err != nil {
				t.Fatalf("relay port: %v", err)
			}
			configuredPort := relayPort
			if tc.port465 {
				configuredPort = 465
			}

			origDial, origCfgFn, origHook := smtpDial, smtpTLSConfigFn, smtpPostHandshakeHook
			t.Cleanup(func() {
				smtpDial, smtpTLSConfigFn, smtpPostHandshakeHook = origDial, origCfgFn, origHook
			})
			smtpPostHandshakeHook = nil
			var dialedAddr string
			smtpDial = func(ctx context.Context, network, daddr string) (net.Conn, error) {
				dialedAddr = daddr
				return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, relay.addr)
			}
			smtpTLSConfigFn = func(host string) *tls.Config {
				// Test-only trust seam: the fixture presents c1SelfSignedCert;
				// production certificate verification is unchanged.
				return &tls.Config{ServerName: host, InsecureSkipVerify: true}
			}

			cfg := smtpConfig{
				Host: "mail.example.test",
				Port: configuredPort,
				From: "pulsemon@example.test",
				To:   "ops@example.test",
				User: "alerts",
				Pass: "pw",
				TLS:  tc.mode,
			}
			if err := (&ProbeWorker{}).sendSMTPWith(t.Context(), cfg, "subject", "body"); err != nil {
				t.Fatalf("authenticated implicit-TLS send failed: %v", err)
			}
			select {
			case <-relay.received:
			case <-time.After(10 * time.Second):
				t.Fatal("timed out waiting for the relay to receive the message")
			}
			if !relay.authSeen.Load() {
				t.Fatal("relay never saw AUTH PLAIN")
			}
			if got := relay.connections.Load(); got != 1 {
				t.Fatalf("relay saw %d connections, want 1", got)
			}
			host, port, err := net.SplitHostPort(dialedAddr)
			if err != nil {
				t.Fatalf("dialed address %q: %v", dialedAddr, err)
			}
			if host != cfg.Host || port != strconv.Itoa(cfg.Port) {
				t.Fatalf("dialed address = %q, want non-localhost %s:%d", dialedAddr, cfg.Host, cfg.Port)
			}
		})
	}
}
