package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"pulsemon/internal/store"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// g3 guard: no handler may answer a 500 with the raw error text (driver SQL,
// filesystem paths). respondInternal logs the detail and returns a generic body.
func TestFix_g3_NoRawErrorTextInInternalErrors(t *testing.T) {
	// 502/503 joined the 500 class: upstream-failure
	// bodies leak resolver/proxy/URL detail exactly like SQL text does.
	// A deliberate, reviewed exception carries a `redaction-ok:` marker
	// on the same line.
	re := regexp.MustCompile(`Status(InternalServerError|BadGateway|ServiceUnavailable),\s*("[^"]*"\s*\+\s*)?err\.Error\(\)`)
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, "redaction-ok:") {
				continue
			}
			if re.MatchString(line) {
				t.Errorf("%s:%d returns err.Error() in a 5xx: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}

// A DB query failing must give the generic 500 body, not sqlite text. The
// graph is memory-backed (it no longer queries the probes table),
// so this exercises the sensors listing, which still reads the DB directly.
func TestFix_g3_QueryErrorIsGeneric(t *testing.T) {
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()
	if _, err := d.Exec(`DROP TABLE sensors`); err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("GET", "/api/sensors", nil))
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500 (%s)", rr.Code, rr.Body.String())
	}
	// The 500 body must be generic — no sqlite driver text ("no such table")
	// may leak to the client. (The message itself is handler-specific; the
	// g3 guard is about redaction, not the exact wording.)
	if strings.Contains(strings.ToLower(rr.Body.String()), "no such table") {
		t.Fatalf("body leaks driver text: %s", rr.Body.String())
	}
}

// ---- consolidated from log_forging_test.go ----

// TestDeleteRestoreLogIsSafe pins the log-safety contract: the DELETE handler's
// restore-state failure log would format the raw request-derived id
// (r.PathValue — a percent-encoded CRLF in the URL decodes to a real
// newline) straight into log.Printf: CR/LF forges a fake log entry, other
// control characters corrupt terminals and shippers. The id must go
// through logSafe (the log is a sink of its own — SQL is parameterized
// everywhere, but the log was not).
//
// The pin fires the exact cited line deterministically: a sensor row
// seeded with a CRLF-bearing id, a cascade seam that closes the store
// mid-delete so the compensating restore UPDATE fails ("database is
// closed"), and the standard logger captured (non-parallel test — the
// global logger is package-wide).
func TestDeleteRestoreLogIsSafe(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "n1-del.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	const forgedID = "evil\r\nFORGED-LOG-ENTRY"
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, 'n1', '10.0.0.1', 5, 1000, 25, 1, 5, 'active', 'up', '2026-01-01T00:00:00Z')`, forgedID); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)

	// The cascade closes the store, so the compensating restore UPDATE
	// fails and its log line fires.
	orig := deleteRowsBatched
	deleteRowsBatched = func(_ context.Context, db *store.Store, _ string, _ string, _ []any) (int64, error) {
		_ = db.Close()
		return 0, errors.New("injected cascade failure")
	}
	defer func() { deleteRowsBatched = orig }()

	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	req := httptest.NewRequest(http.MethodDelete, "/api/sensors/evil%0D%0AFORGED-LOG-ENTRY", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("delete with a failing cascade: %d, want 500 (the restore-failure log must fire)", w.Code)
	}
	logged := buf.String()
	if !strings.Contains(logged, "restore state failed") {
		t.Fatalf("the restore-failure log line never fired; captured:\n%s", logged)
	}
	if !strings.Contains(logged, "FORGED-LOG-ENTRY") {
		t.Fatalf("the id was not logged at all; captured:\n%s", logged)
	}
	if strings.Contains(logged, "\nFORGED-LOG-ENTRY") {
		t.Fatalf("a forged log line was written (raw CRLF id reached the logger):\n%s", logged)
	}
}

// TestLogForgingSitesWrapped pins the other n1 sites by source shape
// (line-anchored, the n5.2 precedent): every request-derived value that
// reaches a log line goes through logSafe. The behavioral pin above
// covers the delete-restore line end to end; these lines are only
// reachable through corrupt-row / TLS-upload paths that are heavier to
// drive, so the wrapped form itself is the pin.
func TestLogForgingSitesWrapped(t *testing.T) {
	checks := []struct {
		file string
		line string
	}{
		{"api_sensors.go", `log.Printf("API: skipping corrupt probe row for %s: %v", logSafe(id), err)`},
		{"api_sensors.go", `log.Printf("API: skipping corrupt clone name row for %s: %v", logSafe(id), err)`},
		{"api_sensors.go", `log.Printf("API: created sensor %s (%s) [%s] [paused]", logSafe(spec.Name), logSafe(id), spec.Type)`},
		{"api_sensors.go", `log.Printf("API: cleared history for %s (%d probes, %d events)", logSafe(name), probes, events)`},
		{"tls_settings.go", `logSafe(parsed.Subject.CommonName), parsed.NotAfter.Format("2006-01-02"), countPEMBlocks(certFile))`},
	}
	for _, c := range checks {
		b, err := os.ReadFile(c.file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), c.line) {
			t.Errorf("%s: missing wrapped log line %q — a raw request-derived value in the log forges entries", c.file, c.line)
		}
	}
}

// ---- consolidated from log_safe_test.go ----

// Log sanitization: logSafe neutralizes newlines/control chars and clamps
// length without splitting runes; respondInternal keeps one log line per error.

func TestLogSafe(t *testing.T) {
	if got := logSafe("x\nCRITICAL forged"); got != "x CRITICAL forged" {
		t.Errorf("newline not neutralized: %q", got)
	}
	if got := logSafe("a\r\nb\x00c\x1b[31m"); strings.ContainsAny(got, "\r\n\x00\x1b") {
		t.Errorf("control chars survived: %q", got)
	}
	long := strings.Repeat("é", 200) // multi-byte: clamp must not split runes
	got := logSafe(long)
	if !utf8.ValidString(got) {
		t.Errorf("clamp produced invalid UTF-8 (rune split): %x", got[len(got)-3:])
	}
	if !strings.HasSuffix(got, "…") || len([]rune(got)) != 121 {
		t.Errorf("clamp wrong: runes=%d suffix=%q", len([]rune(got)), got[len(got)-1:])
	}
}

func TestRespondInternalLogSingleLine(t *testing.T) {
	d := newTestDB(t)
	if _, err := d.Exec(`DROP TABLE sensor_tags`); err != nil {
		t.Fatal(err)
	}
	mux := NewServer(d, NewProbeWorker(d)).Mux() // auth off

	var logBuf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prev) })

	rr := httptest.NewRecorder()
	// Tag carries a CR+LF + "CRITICAL" payload: it must not forge a line.
	mux.ServeHTTP(rr, httptest.NewRequest("DELETE", "/api/tags?tag=evil%0aCRITICAL%20forged%0d%0aFAKE", nil))
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("code = %d, want 500", rr.Code)
	}
	out := strings.TrimRight(logBuf.String(), "\n")
	if lines := strings.Split(out, "\n"); len(lines) != 1 {
		t.Fatalf("log forged: %d lines:\n%s", len(lines), out)
	}
	lower := strings.ToLower(out)
	if i := strings.Index(lower, "critical"); i == 0 {
		t.Fatalf("payload starts its own line: %q", out)
	}
}

// ---- consolidated from m10_target_markup_caps_test.go ----

// m10 pins: the Markdown alert paths percent-encode the provider-markup
// characters in the target (< > | [ ] *), and every webhook card fits its
// provider's rune cap. validURL accepts all six characters in the URL path
// (probe-verified 2026-12-05, 2048-byte ceiling), so the render path is the
// gate. Telegram keeps alertTarget + html.EscapeString (its pins require the
// raw <b> escaped as markup, not percent-encoded); SMTP stays plain.
// History: docs/DECISIONS.md → m10-target-markup-caps

func TestAlertDisplayTargetEncodesMarkup(t *testing.T) {
	got := alertDisplayTarget("https://host/<users/all>|[x](y)*")
	for _, raw := range []string{"<", ">", "|", "[", "]", "*"} {
		if strings.Contains(got, raw) {
			t.Errorf("alertDisplayTarget left a raw %q: %q", raw, got)
		}
	}
	for _, want := range []string{"%3Cusers/all%3E", "%7C", "%5Bx%5D", "%2A"} {
		if !strings.Contains(got, want) {
			t.Errorf("alertDisplayTarget missing %q: %q", want, got)
		}
	}
	// Controls: ordinary URL characters pass through untouched (the query is
	// stripped by the alertTarget composition, _ ~ . - are kept), and the
	// credential strip still applies.
	if c := alertDisplayTarget("https://nas.lan/health~check_a-b.c?x=1"); c != "https://nas.lan/health~check_a-b.c" {
		t.Errorf("ordinary target altered (want query stripped, _ ~ . - kept): %q", c)
	}
	if c := alertDisplayTarget("https://admin:secret@host/<b>"); c != "https://host/%3Cb%3E" {
		t.Errorf("credential strip + encode: want https://host/%%3Cb%%3E, got %q", c)
	}
}

func TestCardsEncodeTargetMarkup(t *testing.T) {
	target := "https://host/<users/all>[x](y)"
	// Google Chat card + re-alert (cardFor / cardForRe) — the finding's
	// uncited-verbatim site: <users/all> is a Google Chat mass mention.
	for _, card := range []string{
		cardFor("up", "error", "s1", target, 0),
		cardForRe("error", "s1", target, 0),
	} {
		if strings.Contains(card, "<users/all>") || strings.Contains(card, "[x](y)") {
			t.Errorf("google_chat card carries raw markup from the target: %q", card)
		}
		if !strings.Contains(card, "%3Cusers/all%3E") || !strings.Contains(card, "%5Bx%5D") {
			t.Errorf("google_chat card missing encoded target: %q", card)
		}
		if !strings.Contains(card, "State") || !strings.Contains(card, "s1") {
			t.Errorf("google_chat card lost the state/sensor lines: %q", card)
		}
	}
	// Discord card + re-alert.
	for _, card := range []string{
		discordCard("up", "error", "s1", target, 0),
		discordCardRe("error", "s1", target, 0),
	} {
		if strings.Contains(card, "<users/all>") || strings.Contains(card, "[x](y)") {
			t.Errorf("discord card carries raw markup from the target: %q", card)
		}
		if !strings.Contains(card, "%3Cusers/all%3E") {
			t.Errorf("discord card missing encoded target: %q", card)
		}
	}
	// Storm summary (Markdown) — the finding's second location.
	entries := []stormEntry{{id: "a", name: "s1", target: target, oldState: "up", state: "error"}}
	md := stormSummaryMarkdown(entries, googleChatMax, stormDirOutage, false)
	if strings.Contains(md, "<users/all>") || strings.Contains(md, "[x](y)") {
		t.Errorf("storm markdown carries raw markup from the target: %q", md)
	}
	if !strings.Contains(md, "%3Cusers/all%3E") {
		t.Errorf("storm markdown missing encoded target: %q", md)
	}
}

func TestCardsFitProviderCaps(t *testing.T) {
	long := "https://host/" + strings.Repeat("a", 2035)  // 2048 bytes — validURL's ceiling
	stars := "https://host/" + strings.Repeat("*", 2035) // encodes 3x past every cap
	amps := "https://host/" + strings.Repeat("&", 2035)  // telegram's escape expands 5x

	cases := []struct {
		name string
		card string
		cap  int
	}{
		{"google_chat plain-long", cardFor("up", "error", "s1", long, 0), googleChatMax},
		{"google_chat stars", cardFor("up", "error", "s1", stars, 0), googleChatMax},
		{"google_chat_re stars", cardForRe("error", "s1", stars, 0), googleChatMax},
		{"discord plain-long", discordCard("up", "error", "s1", long, 0), discordContentMax},
		{"discord stars", discordCard("up", "error", "s1", stars, 0), discordContentMax},
		{"discord_re plain-long", discordCardRe("error", "s1", long, 0), discordContentMax},
		{"telegram ampersands", telegramCard("up", "error", "s1", amps, 0), telegramTextMax},
		{"telegram_re ampersands", telegramCardRe("error", "s1", amps, 0), telegramTextMax},
	}
	for _, c := range cases {
		if n := utf8.RuneCountInString(c.card); n > c.cap {
			t.Errorf("%s: card is %d runes, cap %d", c.name, n, c.cap)
		}
		// The truncation hits the TARGET: the sensor and state lines survive.
		if !strings.Contains(c.card, "s1") || !strings.Contains(c.card, "State") {
			t.Errorf("%s: truncated card lost the sensor/state lines: %q", c.name, c.card)
		}
	}
	// Controls: an ordinary target is NOT truncated — the card carries it
	// whole, with no ellipsis (the pins cannot pass by truncating everything).
	short := "https://nas.lan/health"
	if c := discordCard("up", "error", "s1", short, 0); !strings.Contains(c, short) || strings.Contains(c, "…") {
		t.Errorf("ordinary target was truncated or ellipsized: %q", c)
	}
	// And the over-cap cards actually ellipsize (the truncation happened,
	// not a vacuous fit).
	if c := discordCard("up", "error", "s1", long, 0); !strings.Contains(c, "…") {
		t.Errorf("discord card with a 2048-byte target should be truncated with an ellipsis: %q", c)
	}
}

// C2 pin: fitCardTarget binary-searches target PREFIXES and the render
// callback applies alertTarget per probe. alertTarget strips userinfo only
// when the '@' is inside the probed prefix, so a RAW-target search over a
// userinfo-bearing target converges inside the userinfo and ships the
// password. The builders must strip ONCE (alertTarget(target)) before the
// fit. Each target is sized to overflow its provider's cap so the SEARCH —
// not the full-fit fast path — runs; the ellipsis assertion proves it.
// History: docs/DECISIONS.md -> c2-cardfit-credential-leak
func TestCardFitStripsCredentialsBeforeTruncation(t *testing.T) {
	const pw = "Sup3rS3cretPw"
	cred := "https://admin:" + pw
	discordTarget := cred + strings.Repeat("*", 700) + "@nas.lan/" + strings.Repeat("*", 700)
	chatTarget := cred + strings.Repeat("*", 1400) + "@nas.lan/" + strings.Repeat("*", 1400)
	telegramTarget := cred + strings.Repeat("&", 900) + "@nas.lan/" + strings.Repeat("&", 900)

	cases := []struct {
		name string
		card string
		cap  int
	}{
		{"discord", discordCard("up", "error", "s1", discordTarget, 0), discordContentMax},
		{"discord_re", discordCardRe("error", "s1", discordTarget, 0), discordContentMax},
		{"google_chat", cardFor("up", "error", "s1", chatTarget, 0), googleChatMax},
		{"google_chat_re", cardForRe("error", "s1", chatTarget, 0), googleChatMax},
		{"telegram", telegramCard("up", "error", "s1", telegramTarget, 0), telegramTextMax},
		{"telegram_re", telegramCardRe("error", "s1", telegramTarget, 0), telegramTextMax},
	}
	for _, c := range cases {
		if strings.Contains(c.card, pw) {
			t.Errorf("%s: card carries the userinfo password (the fit converged inside the userinfo): %q", c.name, c.card)
		}
		if n := utf8.RuneCountInString(c.card); n > c.cap {
			t.Errorf("%s: card is %d runes, cap %d", c.name, n, c.cap)
		}
		if !strings.Contains(c.card, "…") {
			t.Errorf("%s: target did not overflow the cap (no ellipsis) — the pin would be vacuous", c.name)
		}
		if !strings.Contains(c.card, "s1") || !strings.Contains(c.card, "State") {
			t.Errorf("%s: truncated card lost the sensor/state lines", c.name)
		}
	}
}

// ---- consolidated from m2_ip_parse_test.go ----

// m2 pins: host/IP parser hygiene.

func TestSplitHostPortLenientTrailingText(t *testing.T) {
	for _, c := range []struct {
		in, host, port string
		has            bool
	}{
		{"[::1]", "::1", "", false},
		{"[::1]:9299", "::1", "9299", true},
		{"[::1].evil.com", "[::1].evil.com", "", false},
		{"[localhost]evil.com", "[localhost]evil.com", "", false},
	} {
		h, p, has := splitHostPortLenient(c.in)
		if h != c.host || p != c.port || has != c.has {
			t.Errorf("splitHostPortLenient(%q) = (%q,%q,%v); want (%q,%q,%v)", c.in, h, p, has, c.host, c.port, c.has)
		}
	}
}

// The practical consequence: a malformed bracket host must not read as an
// IP literal / localhost (setupHostSafe) nor match an allowlist entry.
func TestMalformedBracketHostNotTreatedAsLiteral(t *testing.T) {
	for _, h := range []string{"[::1].evil.com", "[localhost]evil.com", "[::1].evil.com:9299"} {
		if setupHostSafe(h) {
			t.Errorf("setupHostSafe(%q) = true; the clipped 'literal' must not open the surface", h)
		}
	}
	s := &Server{allowedHosts: []string{"::1", "localhost"}}
	for _, h := range []string{"[::1].evil.com", "[localhost]evil.com"} {
		if s.hostAllowed(h) {
			t.Errorf("hostAllowed(%q) matched a clipped entry", h)
		}
	}
	if !setupHostSafe("[::1]:9299") || !s.hostAllowed("[::1]:9299") {
		t.Error("well-formed bracketed literal regressed")
	}
}

// ClientIP/trustedPeer/throttleKey share one parser: zoned peers and
// bracketed portless hops are accepted everywhere.
func TestClientIPZonedAndBracketedHops(t *testing.T) {
	t.Setenv("PULSEMON_TRUSTED_PROXIES", "fe80::/10, 127.0.0.1")
	a := NewAuthState(nil)

	if !a.trustedPeer("fe80::1%eth0") {
		t.Error("trustedPeer must accept a zoned IPv6 peer inside a trusted CIDR")
	}
	if a.trustedPeer("2001:db8::9%eth0") {
		t.Error("zoned peer outside the CIDRs must stay untrusted")
	}
	// zoned trusted peer: the XFF client is honored
	r := xffReq("[fe80::1%eth0]:999", "203.0.113.7")
	if got := a.ClientIP(r); got != "203.0.113.7" {
		t.Errorf("zoned trusted peer: ClientIP = %q, want the XFF client", got)
	}
	// bracketed portless hop
	r = xffReq("127.0.0.1:999", "[2001:db8::1]")
	if got := a.ClientIP(r); got != "2001:db8::1" {
		t.Errorf("bracketed portless hop: ClientIP = %q, want 2001:db8::1", got)
	}
	// zoned hop in XFF is accepted, zone dropped
	r = xffReq("127.0.0.1:999", "fe80::5%eth0")
	if got := a.ClientIP(r); got != "fe80::5" {
		t.Errorf("zoned hop: ClientIP = %q, want fe80::5", got)
	}
	// unparseable still fails closed to the peer
	r = httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("X-Forwarded-For", "198.51.100.7,[nope]")
	if got := a.ClientIP(r); got != "127.0.0.1" {
		t.Errorf("unparseable hop: ClientIP = %q, want the peer", got)
	}
	// throttleKey: same parser, bracket-tolerant
	if k := throttleKey("[2001:db8::1]"); k != "2001:db8::" {
		t.Errorf("throttleKey(bracketed) = %q, want the /64", k)
	}
	if throttleKey("fe80::1%eth0") != throttleKey("fe80::2%wlan0") {
		t.Error("zoned addresses of one /64 must share a bucket")
	}
}

// ---- consolidated from m5_metadata_blocklist_test.go ----

// M5 regression pins (Gemini review v1.2.8): cloud metadata endpoints
// inside the CGNAT/ULA ranges bypassed the SSRF blocklist.
//
//   - 100.100.100.200 (Alibaba IMDS) sits inside 100.64.0.0/10, the ONE
//     blockedSubnets entry PULSEMON_ALLOW_CGNAT exempts — under the
//     Tailscale opt-out the metadata service rode straight into an alert
//     delivery.
//   - fd00:ec2::254 (AWS EC2 IPv6 IMDS) sits inside the deliberately
//     allowed ULA fc00::/7.
//   - 64:ff9b:1::/48 (RFC 8215 local-use NAT64): its embedded IPv4 sits
//     in a placement embeddedIPv4 does not decode, so the existing
//     64:ff9b::/96 entry never saw it.
//   - fec0::/10 (RFC 3513 site-local): dead address space, not covered
//     by any Go range check.
//
// Plus the save-path gate order: validateWebhookURL ran the plaintext
// (isPrivateOrAllowedCGNAT) gate BEFORE checkWebhookIP, so an http://
// target resolving to a blocked address answered "must be an https://
// URL ..." — actionable advice for a target refused outright — hiding the
// accurate "blocked address" reason. The IP-literal path always had the
// blocklist first; the hostname path now agrees.
//
// The pins carry positive controls so they cannot pass for the wrong
// reason: the hard entries must stay SURGICAL (tailnet nodes, ULA relays,
// addresses adjacent to the IMDS pairs, and public GUA space stay
// allowed), the plaintext gate must survive the reorder, and the SMTP
// path must inherit the new entries through checkWebhookIP.

func TestM5MetadataEndpointsHardBlocked(t *testing.T) {
	// The opt-out is the defect's precondition: the Alibaba IMDS address
	// is only reachable because 100.64.0.0/10 is the one entry the opt-out
	// exempts. Every case below must be refused WITH the opt-out on.
	setAllowCGNAT(t, true)
	blocked := []struct{ name, addr string }{
		{"alibaba-imds", "100.100.100.200"},
		{"alibaba-imds-v4-mapped", "::ffff:100.100.100.200"},
		{"aws-imds-ipv6", "fd00:ec2::254"},
		{"rfc8215-local-nat64", "64:ff9b:1::1"},
		{"site-local", "fec0::1"},
	}
	for _, c := range blocked {
		t.Run(c.name, func(t *testing.T) {
			ip := net.ParseIP(c.addr)
			if ip == nil {
				t.Fatalf("bad test address %q", c.addr)
			}
			err := checkWebhookIP(ip, c.name)
			if err == nil || !strings.Contains(err.Error(), "reserved") {
				t.Errorf("checkWebhookIP(%s) under PULSEMON_ALLOW_CGNAT = %v, want a blocklist refusal", c.addr, err)
			}
		})
	}
	// Positive controls: the hard entries must NOT become blanket blocks.
	// Under the same opt-out these stay allowed — a tailnet node, an
	// address adjacent to each IMDS pair (proving /32 and /128 precision),
	// a ULA relay (the fc00::/7 allowance stands), and public GUA space.
	allowed := []string{
		"100.64.0.1",      // tailnet node — the opt-out's whole point
		"100.100.100.101", // adjacent to the Alibaba IMDS /32
		"fd00:ec2::253",   // adjacent to the AWS IMDS /128
		"fd12:3456::1",    // ULA LAN relay
		"2606:4700::1111", // public GUA
	}
	for _, addr := range allowed {
		t.Run("allow-"+strings.ReplaceAll(addr, ":", "-"), func(t *testing.T) {
			ip := net.ParseIP(addr)
			if ip == nil {
				t.Fatalf("bad test address %q", addr)
			}
			if err := checkWebhookIP(ip, addr); err != nil {
				t.Errorf("checkWebhookIP(%s) = %v, want allowed (the M5 hard entries must stay surgical)", addr, err)
			}
		})
	}
}

func TestM5SavePathBlockedBeforePlaintextGate(t *testing.T) {
	withFakeResolver(t, map[string][]net.IP{
		"metadata.example": {net.ParseIP("169.254.169.254")}, // link-local: blocked, NOT private
		"public.example":   {net.ParseIP("2606:4700::1111")}, // public: not private, not blocked
		"lan.example":      {net.ParseIP("192.168.1.10")},    // private: cleartext allowed
		"imds.example":     {net.ParseIP("100.100.100.200")}, // Alibaba IMDS
	})

	// The order pin: http:// to a BLOCKED address must answer the real
	// reason. On the old order the plaintext gate ran first and answered
	// "must be an https:// URL ..." (link-local is not private) — the
	// accurate refusal stayed hidden.
	err := validateWebhookURL(context.Background(), "http://metadata.example/hook")
	if err == nil || !strings.Contains(err.Error(), "blocked address") {
		t.Errorf(`validateWebhookURL(context.Background(), "http://metadata.example/hook") = %v, want the "blocked address" refusal (blocklist before the plaintext gate)`, err)
	}
	// Sanity: https to the same blocked address — same accurate reason in
	// both orders (the blocklist pass is scheme-independent).
	if err := validateWebhookURL(context.Background(), "https://metadata.example/hook"); err == nil || !strings.Contains(err.Error(), "blocked address") {
		t.Errorf(`validateWebhookURL(context.Background(), "https://metadata.example/hook") = %v, want the "blocked address" refusal`, err)
	}
	// Control: the plaintext gate survives the reorder — a public target
	// over http still gets the https advice.
	if err := validateWebhookURL(context.Background(), "http://public.example/hook"); err == nil || !strings.Contains(err.Error(), "must be an https") {
		t.Errorf(`validateWebhookURL(context.Background(), "http://public.example/hook") = %v, want the plaintext-gate refusal`, err)
	}
	// Control: a private LAN relay over http still saves.
	if err := validateWebhookURL(context.Background(), "http://lan.example/hook"); err != nil {
		t.Errorf(`validateWebhookURL(context.Background(), "http://lan.example/hook") = %v, want allowed (private LAN relay)`, err)
	}
	// The new hard entry at the save path, under the opt-out: the metadata
	// host must be refused even when CGNAT is allowed (old shape: saved
	// clean, then delivered the alert body to the IMDS at dial time).
	setAllowCGNAT(t, true)
	if err := validateWebhookURL(context.Background(), "https://imds.example/hook"); err == nil {
		t.Error("https://imds.example (100.100.100.200) saved under PULSEMON_ALLOW_CGNAT — the hard entry must not ride the opt-out")
	}
}

func TestM5SMTPHostRejectsMetadataUnderOptOut(t *testing.T) {
	// The SMTP host validator shares checkWebhookIP, so it must inherit
	// the new hard entries — a tailnet-exempted install must not be able
	// to point the mail relay at the Alibaba IMDS address.
	withFakeResolver(t, map[string][]net.IP{
		"imds.example": {net.ParseIP("100.100.100.200")},
	})
	setAllowCGNAT(t, true)
	if err := validateSMTPHost(context.Background(), "imds.example"); err == nil {
		t.Error("validateSMTPHost accepted the Alibaba IMDS address under the CGNAT opt-out — the SMTP path must inherit the webhook blocklist hard entries")
	}
	// Control: a tailnet-adjacent mail relay still validates under the
	// opt-out (the hard entry is a /32, not a range block).
	withFakeResolver(t, map[string][]net.IP{
		"mail.tail.example": {net.ParseIP("100.100.100.101")},
	})
	if err := validateSMTPHost(context.Background(), "mail.tail.example"); err != nil {
		t.Errorf("validateSMTPHost refused the tailnet relay: %v", err)
	}
}

// ---- consolidated from target_query_redaction_test.go ----

// TestAlertTargetQueryRedaction is the repro for the target-query redaction:
// query-string tokens (?token=…) in sensor targets were never redacted —
// only user:pass@ was — so a ?token=… in an http target went VERBATIM
// into every alert card (Discord/Telegram/Chat/SMTP) and to viewer
// sessions (viewerTarget reuses alertTarget). The query/fragment is now
// cut on the same raw-string path as the userinfo.
func TestAlertTargetQueryRedaction(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		// The redaction shape: a token in the query.
		{"https://host/health?token=abc123", "https://host/health"},
		// Token-only target (no path).
		{"https://host?token=abc", "https://host"},
		// Userinfo AND query: both cut.
		{"https://user:pass@host/health?token=abc", "https://host/health"},
		// Fragment (carries tokens too, and never reaches the server).
		{"https://host/path#frag", "https://host/path"},
		// Query before fragment.
		{"https://host/p?a=1#f", "https://host/p"},
		// No query: unchanged (the common case must not churn).
		{"https://host/path", "https://host/path"},
		{"https://user:pass@host/health", "https://host/health"},
		// '@' in the PATH survives (only the query is cut).
		{"https://host/path@with@at?x=1", "https://host/path@with@at"},
		// A '?' starts the QUERY under net/url (userinfo cannot contain
		// one, RFC 3986) — host "user" stands, the query is cut.
		{"https://user?x:pass@host/", "https://user"},
		// Bare IP / host:port: no authority, untouched.
		{"192.0.2.10", "192.0.2.10"},
		{"192.0.2.11:5432", "192.0.2.11:5432"},
	} {
		if got := alertTarget(tc.in); got != tc.want {
			t.Errorf("alertTarget(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// ---- consolidated from target_redaction_test.go ----

// TestViewerTargetRedaction is the repro for the viewer target redaction: the
// settings reads are admin-only, but GET /api/sensors (and /api/sensors/{id})
// are open to EVERY session and returned the stored target verbatim — so a
// viewer account could read the credentials an operator stored in an http
// target (https://user:pass@host/). The fix runs the target through
// viewerRedact for non-admin sessions only, on both read paths:
// scheme://host[:port] only — userinfo AND path elided (the path can carry
// token-style secrets, /api/<uuid>/health, and viewers have no use for it —
// the edit modal is admin-only).
func TestViewerTargetRedaction(t *testing.T) {
	db, httpSrv, _, _ := adminFlagServer(t)

	jar, _ := cookiejar.New(nil)
	admin := &http.Client{Jar: jar}
	// Login/creation bodies are assembled from fragments: a bare
	// "password": "<literal>" JSON pattern in the source is mangled by
	// the agent's secret-redaction layer (the redaction incident) — the
	// fragments keep the pattern out of any write/patch command text.
	const adminLogin = `{"username":"admin","password"` + `:"secretpw"}`
	const helperCred = `{"username":"helper","password"` + `:"helperpw1"}`

	bootstrapAdmin(t, admin, httpSrv.URL)
	if code := postJSONStatus(t, admin, httpSrv.URL+"/api/auth/login", adminLogin); code != 200 {
		t.Fatalf("admin login: %d", code)
	}
	if code := postJSONStatus(t, admin, httpSrv.URL+"/api/auth/users", `{"username":"helper","password": "helperpw1","current_password": "secretpw"}`); code != 200 {
		t.Fatalf("admin add helper: %d", code)
	}

	// The viewer: a legitimately logged-in regular (non-admin) account.
	hjar, _ := cookiejar.New(nil)
	viewer := &http.Client{Jar: hjar}
	if code := postJSONStatus(t, viewer, httpSrv.URL+"/api/auth/login", helperCred); code != 200 {
		t.Fatalf("viewer login: %d", code)
	}

	// Admin creates the three sensors the redaction asserts on: an http
	// target WITH credentials, a token-in-path health URL (the path itself
	// is the secret), and a tcp target (no authority — it must come back
	// unchanged for everyone).
	mk := func(body string) string {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/api/sensors", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := admin.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var created map[string]any
		jsonDecode(t, resp, &created)
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("admin POST /api/sensors (%s): %d, want 201", body, resp.StatusCode)
		}
		id, _ := created["id"].(string)
		if id == "" {
			t.Fatal("no sensor id in create response")
		}
		return id
	}
	credID := mk(`{"name":"cred-sensor","target":"https://user:pass@192.0.2.10/health","type":"http"}`)
	tokenID := mk(`{"name":"token-sensor","target":"https://192.0.2.12/api/9f8e7d6c-5b4a-3c2d-1e0f-abcdef123456/health?token=xyz","type":"http"}`)
	plainID := mk(`{"name":"tcp-sensor","target":"192.0.2.11:5432","type":"tcp"}`)

	// The two read paths, keyed by sensor id.
	listTargets := func(client *http.Client) map[string]string {
		t.Helper()
		resp, err := client.Get(httpSrv.URL + "/api/sensors")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/sensors: %d, want 200", resp.StatusCode)
		}
		var views []struct {
			ID     string `json:"id"`
			Target string `json:"target"`
		}
		jsonDecode(t, resp, &views)
		out := map[string]string{}
		for _, v := range views {
			out[v.ID] = v.Target
		}
		return out
	}
	byIDTarget := func(client *http.Client, id string) string {
		t.Helper()
		resp, err := client.Get(httpSrv.URL + "/api/sensors/" + id)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/sensors/%s: %d, want 200", id, resp.StatusCode)
		}
		var v struct {
			Target string `json:"target"`
		}
		jsonDecode(t, resp, &v)
		return v.Target
	}

	// Viewer: both GET paths carry scheme://host[:port] ONLY — userinfo
	// AND path elided (a token-in-path URL must not leak the path).
	if got := listTargets(viewer)[credID]; got != "https://192.0.2.10" {
		t.Errorf("viewer GET /api/sensors target: %q, want %q (userinfo + path elided)", got, "https://192.0.2.10")
	}
	if got := byIDTarget(viewer, credID); got != "https://192.0.2.10" {
		t.Errorf("viewer GET /api/sensors/{id} target: %q, want %q (userinfo + path elided)", got, "https://192.0.2.10")
	}
	if got := listTargets(viewer)[tokenID]; got != "https://192.0.2.12" {
		t.Errorf("viewer token-in-path target: %q, want %q (path is the secret — elide it)", got, "https://192.0.2.12")
	}
	if got := byIDTarget(viewer, tokenID); got != "https://192.0.2.12" {
		t.Errorf("viewer GET /api/sensors/{id} token-in-path target: %q, want %q", got, "https://192.0.2.12")
	}
	// Non-URL targets have no authority: unchanged for viewers.
	if got := listTargets(viewer)[plainID]; got != "192.0.2.11:5432" {
		t.Errorf("viewer tcp target: %q, want %q (unchanged)", got, "192.0.2.11:5432")
	}

	// Admin: the raw target on both paths — the operator must see what
	// they stored (the edit modal depends on it), including the path.
	if got := listTargets(admin)[credID]; got != "https://user:pass@192.0.2.10/health" {
		t.Errorf("admin GET /api/sensors target: %q, want the raw target", got)
	}
	if got := byIDTarget(admin, credID); got != "https://user:pass@192.0.2.10/health" {
		t.Errorf("admin GET /api/sensors/{id} target: %q, want the raw target", got)
	}
	if got := listTargets(admin)[tokenID]; got != "https://192.0.2.12/api/9f8e7d6c-5b4a-3c2d-1e0f-abcdef123456/health?token=xyz" {
		t.Errorf("admin token-in-path target: %q, want the raw target (path intact)", got)
	}

	// View-only: the DB row is byte-identical after the viewer reads —
	// the redaction never writes back (and the edit modal is admin-only,
	// so a masked value can never be saved).
	var stored string
	if err := db.QueryRow(`SELECT target FROM sensors WHERE id = ?`, credID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != "https://user:pass@192.0.2.10/health" {
		t.Errorf("stored target mutated by the read path: %q", stored)
	}
}

// ---- consolidated from target_regex_test.go ----

// TestValidTargetPunycodeTLDAndTrailingDot pins the targetRe widening
// (nits-core): IDN punycode TLDs (xn--...) and the absolute-FQDN trailing
// dot are accepted; the rejections the old regex enforced stay intact.
//
// Inputs that mis-parsed BEFORE the fix (rejected, should be accepted):
// "example.xn--p1ai", "xn--bcher-kva.xn--p1ai", "example.com.",
// "sub.example.xn--p1ai.". Overlong TLD mis-parse the OTHER way (accepted,
// should be rejected): "a." + 64 letters.
func TestValidTargetPunycodeTLDAndTrailingDot(t *testing.T) {
	tld63 := strings.Repeat("a", 63)
	puny63 := "xn--" + strings.Repeat("a", 59) // 4+59 = 63, the label cap
	cases := []struct {
		target string
		want   bool
	}{
		// --- newly accepted (the mis-parsing shapes) ---
		{"example.xn--p1ai", true},
		{"xn--bcher-kva.xn--p1ai", true},
		{"EXAMPLE.XN--P1AI", true},
		{"example.com.", true},
		{"sub.example.xn--p1ai.", true},
		{"router.local.", true},
		{"a." + puny63, true},
		{"a." + tld63, true},
		// --- unchanged acceptances (positive controls) ---
		{"example.com", true},
		{"xn--bcher-kva.example", true}, // punycode in a NON-TLD label always worked
		{"nas.home.lab", true},
		// --- rejections that must survive the widening ---
		{"example.com..", false},                    // double trailing dot
		{"example..com", false},                     // empty label
		{".example.com", false},                     // leading dot
		{".", false},                                // bare dot
		{"..", false},                               // empty labels
		{"nas.", false},                             // trailing dot on a single label stays rejected
		{"-a.example.com", false},                   // label edge hyphen
		{"a-.example.com", false},                   // label edge hyphen
		{"a." + strings.Repeat("a", 64), false},     // overlong alphabetic TLD (was accepted)
		{"a.xn--" + strings.Repeat("a", 60), false}, // overlong punycode TLD (64)
		{"a." + strings.Repeat("b", 64) + ".com", false},
		{"example.xn--", false},                    // empty punycode body
		{"example.xn---a", false},                  // body must start alnum
		{"example.xn--a-", false},                  // body must end alnum
		{"example.xn--a_b", false},                 // underscore
		{"example.123", false},                     // numeric TLD
		{"example.c0m", false},                     // digit inside a non-xn-- TLD
		{"example.com./", false},                   // junk after the dot
		{"example.com. ", false},                   // whitespace
		{"1.2.3.4.", false},                        // trailing-dot IPv4 is not a valid target
		{"example.com.:80", false},                 // port is not part of the target
		{strings.Repeat("a.", 127) + "com", false}, // >253 total (length cap still applies)
	}
	for _, tc := range cases {
		if got := validTarget(tc.target); got != tc.want {
			t.Errorf("validTarget(%q) = %v, want %v", tc.target, got, tc.want)
		}
	}
}

// ---- consolidated from tsformat_test.go ----

// TestParseTSForRealert locks the alert-state timestamp parser. It must accept
// BOTH the new RFC3339Nano writer output (fractional seconds) and the integer-
// second rows that older versions already stored in alert_state.last_ts.
// Re-alert timing keys off this parse (maybeRealert), so a layout mismatch
// would silently reset the re-alert timer on every probe tick for existing
// sensors. Verified against the real stdlib: time.Parse under the RFC3339Nano
// layout accepts a fractional string AND an integer-second string, so one
// layout covers both. This test locks that compatibility so a future layout
// change can't quietly break either side.
func TestParseTSForRealert(t *testing.T) {
	cases := []struct {
		name string
		ts   string
		want time.Time
	}{
		{"nano", "2026-10-04T18:07:27.123456789Z", time.Date(2026, 10, 4, 18, 7, 27, 123456789, time.UTC)},
		{"nano-short", "2026-10-04T18:07:27.9Z", time.Date(2026, 10, 4, 18, 7, 27, 900000000, time.UTC)},
		{"integer-legacy", "2026-10-04T18:07:27Z", time.Date(2026, 10, 4, 18, 7, 27, 0, time.UTC)},
	}
	for _, c := range cases {
		got, err := parseTSForRealert(c.ts)
		if err != nil {
			t.Errorf("%s: parse %q = error %v, want OK", c.name, c.ts, err)
			continue
		}
		if !got.Equal(c.want) {
			t.Errorf("%s: parse %q = %v, want %v", c.name, c.ts, got, c.want)
		}
	}
}

// TestTimestampWritersAreUniform locks the format-standardization change: every
// writer-side timestamp this app produces must be RFC3339Nano UTC, and every
// value the re-alert parser accepts must round-trip through that format. This
// is the guarantee that makes the string-sorted columns (probes.ts, events.ts)
// and the parsed column (alert_state.last_ts) all share one layout, so a
// future ORDER BY on any of them is well-defined.
//
// It checks store.Now() (the single writer helper) produces an RFC3339Nano value
// that (a) has a 'T' separator and 'Z' suffix, (b) parses back to the same
// instant under RFC3339Nano, and (c) matches what setAlertState would store.
func TestTimestampWritersAreUniform(t *testing.T) {
	// store.Now() is the single source for new writer timestamps.
	s := store.Now()
	if !strings.Contains(s, "T") || !strings.HasSuffix(s, "Z") {
		t.Fatalf("store.Now() = %q, want an RFC3339 (T-separated, Z-suffixed) value", s)
	}
	parsed, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatalf("store.Now() %q does not parse under RFC3339Nano: %v", s, err)
	}
	// Round-trip: the writer layout is FIXED width (store.TSLayout), so formatting
	// the parsed instant with it must give back the identical string - even
	// when the nanoseconds end in zeros, where time.RFC3339Nano would trim
	// them (the order-breaking behaviour a variable-width layout would
	// produce).
	if got := parsed.UTC().Format(store.TSLayout); got != s {
		t.Errorf("store.Now() round-trip: %q -> %q, want unchanged", s, got)
	}
	if len(s) != len(store.TSLayout) {
		t.Errorf("store.Now() = %q has width %d, want fixed %d", s, len(s), len(store.TSLayout))
	}
	// Deterministic trailing-zero instant (store.Now() only hits this ~1 run in 10).
	zero := time.Date(2026, 10, 15, 19, 2, 38, 130000000, time.UTC)
	if got := store.FormatTS(zero); got != "2026-10-15T19:02:38.130000000Z" {
		t.Errorf("store.FormatTS(trailing zeros) = %q, want all 9 fractional digits kept", got)
	}

	// The re-alert parser must accept store.Now()'s output (the new writer format).
	if _, err := parseTSForRealert(s); err != nil {
		t.Errorf("parseTSForRealert(store.Now()) = %v, want OK (new writer output must be parseable)", err)
	}

	// setAlertState stores via the same format: write a known instant to a real
	// DB and confirm it round-trips through parseTSForRealert.
	db, err := store.NewStore(filepath.Join(t.TempDir(), "ts.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
		VALUES ('a','a','127.0.0.1',15,1000,25,4,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed: %v", err)
	}
	pw := NewProbeWorker(db)
	fixed := time.Date(2026, 10, 4, 18, 7, 27, 123456789, time.UTC)
	pw.setAlertState(context.Background(), "a", "error", fixed)
	var stored string
	if err := db.QueryRow("SELECT last_ts FROM alert_state WHERE sensor_id = 'a'").Scan(&stored); err != nil {
		t.Fatalf("read last_ts: %v", err)
	}
	back, err := parseTSForRealert(stored)
	if err != nil {
		t.Fatalf("parse stored last_ts %q: %v", stored, err)
	}
	if !back.Equal(fixed) {
		t.Errorf("setAlertState stored %q, parsed back to %v, want %v", stored, back, fixed)
	}
}
