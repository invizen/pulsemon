package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

// SMTP is the one alert provider that is not a single-URL HTTP POST. It dials
// a mail server with net/smtp (stdlib — no third-party dependency), so it has
// its own transport (sendSMTP), its own config shape (host/port/from/to/user/
// pass/tls, all under the smtp_ prefix), and a protocol-level test instead of
// the JSON-post test the webhook providers share.
//
// The settings "url" field is not used for SMTP (host lives in
// smtp_host); the UI's URL input is repurposed as the Host field. Delivery is
// a plain-text email so it renders identically in every mail client.

// smtpConfig is the persisted SMTP settings. It is resolved at snapshot
// load (resolveDestsGet: the dest carries it, so delivery performs zero
// per-alert settings reads) and, for the settings Test button, fresh from
// ONE bulk settings read — never per-key swallow: a transient lock mapped
// Host to "" and the send died as non-retryable "not configured".
// Operator edits take effect on the next alert via the snapshot swap on
// every PUT /api/settings commit.
type smtpConfig struct {
	Host string
	Port int
	From string
	To   string
	User string
	Pass string
	TLS  string // "auto" (default), "starttls", "tls", "none"
}

// smtpConfigFromGet resolves the SMTP settings through an error-aware
// getter (the snapshot's bulk map, or the getAllSettings seam).
func smtpConfigFromGet(get settingGet) (smtpConfig, error) {
	var cfg smtpConfig
	var err error
	keys := []*string{&cfg.Host, &cfg.From, &cfg.To, &cfg.User, &cfg.Pass, &cfg.TLS}
	names := []string{"smtp_host", "smtp_from", "smtp_to", "smtp_username", "smtp_password", "smtp_tls_mode"}
	for i, k := range names {
		*keys[i], err = get(k)
		if err != nil {
			return smtpConfig{}, err
		}
	}
	port, err := get("smtp_port")
	if err != nil {
		return smtpConfig{}, err
	}
	if p, aerr := strconv.Atoi(port); aerr == nil && p > 0 && p <= 65535 {
		cfg.Port = p
	} else {
		cfg.Port = 587 // conventional submission port
	}
	if cfg.TLS == "" {
		cfg.TLS = "auto"
	}
	return cfg, nil
}

// smtpConfig reads the SMTP settings live (settings Test button, tests)
// via the same bulk seam the snapshot uses: a real read failure returns an
// error instead of a half-configured zero value.
func (pw *ProbeWorker) smtpConfig() (smtpConfig, error) {
	m, err := getAllSettings(pw.db)
	if err != nil {
		return smtpConfig{}, err
	}
	return smtpConfigFromGet(func(k string) (string, error) { return m[k], nil })
}

// smtpPort validates a stored smtp_port value: a 1–65535 integer. Empty is
// rejected (the UI always supplies one; a blank port can't dial).
func smtpPort(v string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return 0, fmt.Errorf("port must be a number, got %q", v)
	}
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("port %d out of range (1-65535)", n)
	}
	return n, nil
}

// smtpAddr validates a stored smtp_from / smtp_to value: it must be a single
// RFC 5322 address (bare a@b, or "Display" <a@b>) and must contain no CR/LF —
// sendSMTP builds the raw message headers by string concatenation, so a
// control character in a stored address would inject a forged header line.
// It returns the BARE address (addr.Address), which is what MAIL FROM /
// RCPT TO need: net/smtp wraps its argument in <...>, so a display name
// (PulseMon <a@b>) or a comma-separated list would produce
// MAIL FROM:<PulseMon <a@b>> — a 501 syntax error that silently kills every
// alert.
func smtpAddr(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", fmt.Errorf("required")
	}
	if strings.ContainsAny(v, "\r\n") {
		return "", fmt.Errorf("must not contain newline characters")
	}
	a, err := mail.ParseAddress(v)
	if err != nil {
		return "", fmt.Errorf("invalid address %q: %s", v, err.Error())
	}
	if a.Address == "" {
		return "", fmt.Errorf("invalid address %q: missing @address", v)
	}
	return a.Address, nil
}

// smtpEnvelopeAddr normalizes a STORED address for the SMTP envelope at
// SEND time. Parseable values — including legacy
// display-name forms stored before smtpAddr existed — collapse to the
// bare address; unparseable values pass through raw for the pre-validator
// 501 behavior. But NEVER with control characters: net/smtp writes the
// envelope verbatim, so a stored value containing CR/LF (written by an
// older build before save-time CRLF rejection, or migrated in) would
// INJECT SMTP commands into the session. Save-time validation cannot be
// assumed for values that predate it — the sender is the last gate.
func smtpEnvelopeAddr(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", fmt.Errorf("stored address %q contains control characters — re-save it", raw)
	}
	if a, err := mail.ParseAddress(raw); err == nil {
		return a.Address, nil
	}
	return raw, nil
}

// smtpDial establishes sendSMTP's TCP connection. It defaults to dialChecked
// (webhook.go): the rebind-safe, blocklist-enforcing dial the webhook
// providers use. Tests override it to reach an in-process server on loopback.
var smtpDial = dialChecked

// smtpConnDeadline is the total per-attempt transport budget: dial AND the
// whole conversation (greeting → QUIT) share one 15s deadline. The per-
// attempt bound the alert-retry-budget invariant depends on: 3 attempts ×
// 15s + the two in-band delays must stay under recoveryRetryDelay (60s),
// pinned by TestInFifoRetryBudgetUnderRecoveryRetryDelay. A LAN relay
// completes the exchange in well under a second; 15s is the tarpit bound.
// A var so tests can shorten it.
var smtpConnDeadline = 15 * time.Second

// smtpTLSConfigFn builds the tls.Config for sendSMTPWith's implicit-TLS
// upgrade. A var seam so tests can inject InsecureSkipVerify/RootCAs for
// their in-process CA (production verifies against the system pool);
// ServerName always stays the configured host.
// History: docs/DECISIONS.md → c1-smtp-rawconn-abort.
var smtpTLSConfigFn = func(host string) *tls.Config {
	return &tls.Config{ServerName: host}
}

// smtpPostHandshakeHook, when non-nil (tests only — nil in production),
// runs after the implicit-TLS handshake succeeds and BEFORE sendSMTPWith
// reassigns conn to the TLS conn: the exact interleave where the abort
// callback read conn concurrently with the reassignment. The pin cancels
// the budget here to force that interleave deterministically.
// History: docs/DECISIONS.md → c1-smtp-rawconn-abort.
var smtpPostHandshakeHook func(budget context.Context, cancel context.CancelFunc)

// errSMTPNotConfigured is a sentinel for "the SMTP provider has no
// host/sender/recipient configured" — a configuration gap that cannot
// succeed on retry. The retry loop classifies it with errors.Is, not a
// string prefix, so the classification survives rewording.
var errSMTPNotConfigured = errors.New("smtp: not configured")

// errSMTPPermanentConfig wraps LOCAL config verdicts that can never
// succeed on retry (unknown tls_mode, plaintext mode with credentials,
// control characters in stored addresses). sendSMTPWith checks them
// BEFORE the sem queue, dial, TLS and AUTH, and sendSMTPWithRetry
// classifies them like errSMTPNotConfigured — previously these
// surfaced only mid-conversation and the retry loop burned 3 attempts
// (+12s) on a config that could never work.
var errSMTPPermanentConfig = errors.New("smtp: permanent config error")

// smtpPermanent reports a permanent SMTP failure: a 5xx server reply
// (535 auth failed, 550 mailbox unavailable, 554 transaction failed,
// 501 syntax, ...). Retrying a 5xx cannot succeed and — for 535 —
// re-hits the MTA's auth-failure counter (fail2ban / account lockout).
// 4xx replies are transient by RFC, and transport errors (dial, TLS,
// deadline) are retryable. net/smtp surfaces server replies as
// *textproto.Error.
func smtpPermanent(err error) bool {
	var te *textproto.Error
	return errors.As(err, &te) && te.Code >= 500
}

// sendSMTP delivers a plain-text alert email. Every phase is bounded,
// matching the webhook deliveries:
//
//   - dial — 10s ctx timeout (dialChecked's shared dialer has none of its
//     own) through smtpDial (default: dialChecked, webhook.go) — the same
//     rebind-safe path the webhook providers use: resolve the host, enforce
//     the reserved-range blocklist on every answer, and pin the dial to the
//     checked IP. A save-time-allowed name that rebinds to loopback or
//     cloud-metadata (169.254.169.254) at dial time is refused, and a stored
//     reserved literal is refused too.
//   - conversation — an absolute deadline on the conn (smtpConnDeadline)
//     covers every read/write from the 220 greeting through QUIT, and
//     context.AfterFunc closes the conn when ctx is cancelled. Both are
//     needed: net/smtp's Client methods take no ctx and have no timeout of
//     their own, so a relay that accepts TCP and then hangs (tarpit, missing
//     220 greeting) would otherwise block this goroutine forever — leaking
//     the alert delivery and stalling the settings Test button. Closing the
//     conn is the ONLY way to abort a blocked net/smtp read, which is what
//     lets StopAlerts (shutdown) and an abandoned test request cancel an
//     in-flight delivery.
//
// net/smtp's Client has no pluggable dialer, so we dial the TCP connection
// ourselves and hand it to smtp.NewClient.
//
// TLS mode:
//   - "auto"     (default) — implicit TLS on port 465 (handshake on the raw
//     conn before SMTP), opportunistic STARTTLS elsewhere (a 25-port relay
//     without STARTTLS stays plaintext, which is normal for a LAN relay).
//   - "starttls" — require STARTTLS.
//   - "tls"      — implicit TLS on any port (a relay on a non-465 port).
//   - "none"     — plaintext, no TLS at all.
//
// The (subject, body) form reads the SMTP config live through the bulk
// seam (settings Test button, tests); the alert delivery paths pass the
// snapshot-resolved config via sendSMTPWith — see the dest comment.
func (pw *ProbeWorker) sendSMTP(ctx context.Context, subject, body string) error {
	cfg, err := pw.smtpConfig()
	if err != nil {
		// A read failure is NOT errSMTPNotConfigured: a transient lock
		// must be retryable, never classified as a permanent config gap.
		return fmt.Errorf("smtp: reading settings: %w", err)
	}
	return pw.sendSMTPWith(ctx, cfg, subject, body)
}

// wantsStartTLS reports whether sendSMTPWith should attempt a STARTTLS
// upgrade after the (optional) implicit handshake: always for "starttls"
// (required), for "auto" on a non-465 port (opportunistic — auto+465 is
// implicit TLS, where a nested STARTTLS on the already-encrypted wire would
// fail), never for "none"/"tls". Unknown modes return false here; the
// caller's fail-closed default turns them into a hard error before any wire
// is used. Pure, so the 465 guard is testable without a live SMTP+TLS
// conversation.
func wantsStartTLS(cfg smtpConfig) bool {
	switch cfg.TLS {
	case "starttls":
		return true
	case "auto":
		return cfg.Port != 465
	default:
		return false
	}
}

// smtpSem caps concurrent SMTP conversations (dial + TLS + DATA) at
// smtpConcurrency: a mass recovery fans out one conversation per sensor per
// SMTP provider, and an unbounded fan-out would open hundreds of parallel
// sessions against one relay. A var (re-created whole) so tests can shrink
// it.
var (
	smtpConcurrency = 8
	smtpSem         = make(chan struct{}, smtpConcurrency)
)

// smtpReadBudget caps the TOTAL bytes one SMTP session may read from the
// relay. net/smtp reads responses through textproto.Reader, which grows its
// buffer unboundedly on a long line without a newline or continuous 220-/250-
// continuation lines — a malicious or compromised relay (or a plaintext MITM)
// can stream hundreds of MB within the deadline, and smtpSem runs 8 sessions
// in parallel. A legitimate SMTP conversation reads well under 1 KiB; an
// implicit-TLS handshake also crosses this limiter and can carry a large
// certificate chain, so the cap is 128 KiB — still pure headroom. The
// conn-level deadline bounds TIME; this bounds VOLUME. History:
// docs/DECISIONS.md → m6-smtp-read-budget, smtp-implicit-tls-conn-type.
var smtpReadBudget int64 = 128 << 10

// limitReadConn is a net.Conn whose Read side is capped at rem bytes total;
// once the budget is spent every further Read fails, so a hostile relay
// cannot grow the response buffer past the cap. Writes are untouched (the
// embedded net.Conn serves them): SMTP commands are bounded by the message
// body, not by this budget.
type limitReadConn struct {
	net.Conn
	rem int64
}

func (c *limitReadConn) Read(p []byte) (int, error) {
	if c.rem <= 0 {
		return 0, errors.New("smtp response exceeded read limit")
	}
	if int64(len(p)) > c.rem {
		p = p[:c.rem]
	}
	n, err := c.Conn.Read(p)
	c.rem -= int64(n)
	return n, err
}

// sendSMTPWith delivers with an already-resolved config (zero settings
// reads on the delivery hot path).
func (pw *ProbeWorker) sendSMTPWith(ctx context.Context, cfg smtpConfig, subject, body string) error {
	if cfg.Host == "" {
		return fmt.Errorf("%w: no host", errSMTPNotConfigured)
	}
	if cfg.From == "" {
		return fmt.Errorf("%w: no sender", errSMTPNotConfigured)
	}
	if cfg.To == "" {
		return fmt.Errorf("%w: no recipient", errSMTPNotConfigured)
	}
	// local config verdicts BEFORE the sem queue, dial, TLS and
	// AUTH — none of these can succeed on retry.
	// The tls_mode domain is enforced at the settings PUT (validateSettingsPut:
	// "valid: auto, starttls, tls, none") and nowhere else writes the key, so
	// the defensive default: arm that used to live here was unreachable dead
	// code — an out-of-domain value cannot be stored, and if one
	// ever were, smtpDial's own mode switch is the backstop.
	// History: docs/DECISIONS.md -> n-batch-20261214-n5-alert-nits
	if cfg.TLS == "none" && cfg.User != "" {
		return fmt.Errorf("%w: tls_mode none is plaintext — refusing to send credentials over it; set tls_mode=starttls or remove the username/password", errSMTPPermanentConfig)
	}
	// r-smtp-tls-precheck: an out-of-domain tls_mode (only a legacy/corrupt
	// stored row could produce one — the PUT validates the domain) must fail
	// BEFORE the dial: the post-dial default arm costs a wasted connect +
	// banner + the full retry ladder for a config that can never succeed.
	if cfg.TLS != "" && cfg.TLS != "auto" && cfg.TLS != "starttls" && cfg.TLS != "tls" && cfg.TLS != "none" {
		return fmt.Errorf("%w: smtp: unknown tls_mode %q — re-save the provider with a valid mode", errSMTPPermanentConfig, cfg.TLS)
	}
	if strings.ContainsAny(cfg.From, "\r\n\x00") || strings.ContainsAny(cfg.To, "\r\n\x00") {
		return fmt.Errorf("%w: stored address contains control characters — re-save it", errSMTPPermanentConfig)
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	if ctx == nil {
		ctx = context.Background()
	}
	// one absolute budget (smtpConnDeadline) covers the semaphore
	// wait AND dial AND the whole conversation. Previously the budget
	// started AFTER the smtpSem select, so a send queued behind 8
	// in-flight SMTP jobs had no time bound on the queue wait (ctx may
	// be Background) — an unbounded stall that broke the alert-retry-
	// budget invariant (3×15s + 2 in-band delays < recoveryRetryDelay).
	// The conn deadline is the budget's deadline, and budget cancellation
	// (shutdown, abandoned test) closes the conn — the only way to abort
	// a blocked net/smtp read.
	budget, cancel := context.WithTimeout(ctx, smtpConnDeadline)
	defer cancel()
	// Concurrency cap (see smtpSem): budget-aware so a full queue never
	// blocks past the budget.
	select {
	case smtpSem <- struct{}{}:
		defer func() { <-smtpSem }()
	case <-budget.Done():
		return budget.Err()
	}
	conn, err := smtpDial(budget, "tcp", addr)
	if err != nil {
		return fmt.Errorf("smtp dial %s: %w", addr, err)
	}
	deadline, _ := budget.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return fmt.Errorf("smtp deadline %s: %w", addr, err)
	}
	// the abort callback must close the RAW socket and must never read
	// a variable the implicit-TLS block below reassigns. The old shape's
	// closure captured `conn` (a two-word interface) by reference, so a
	// budget expiry concurrent with `conn = tc` was a data race (-race-
	// detectable; a torn interface value can crash the process), and firing
	// after the reassignment closed the TLS wrapper instead of unblocking
	// the socket. rawConn is written once, before registration — immutable
	// thereafter, so the callback and the main path never share a variable.
	// History: docs/DECISIONS.md → c1-smtp-rawconn-abort.
	rawConn := conn
	stop := context.AfterFunc(budget, func() { _ = rawConn.Close() })
	defer stop()

	// Put the read limiter underneath any implicit-TLS wrapper. net/smtp
	// detects TLS with a direct *tls.Conn assertion; handing it a
	// *limitReadConn makes PlainAuth reject non-localhost AUTH as plaintext.
	// History: docs/DECISIONS.md → smtp-implicit-tls-conn-type.
	limited := &limitReadConn{Conn: rawConn, rem: smtpReadBudget}
	conn = limited

	// Implicit TLS ("tls" mode, or "auto" on 465): handshake on the limited
	// raw conn BEFORE the SMTP conversation starts.
	implicitTLS := cfg.TLS == "tls" || (cfg.TLS == "auto" && cfg.Port == 465)
	if implicitTLS {
		tc := tls.Client(limited, smtpTLSConfigFn(cfg.Host))
		if err := tc.HandshakeContext(budget); err != nil {
			rawConn.Close()
			return fmt.Errorf("smtp tls handshake: %w", err)
		}
		if smtpPostHandshakeHook != nil {
			smtpPostHandshakeHook(budget, cancel)
		}
		// Reassign ONLY after a successful handshake: the abort callback
		// keeps closing rawConn (the socket), never tc.
		conn = tc
	}

	// NewClient must receive the concrete *tls.Conn for implicit TLS. For
	// plaintext/STARTTLS it receives the limiter as before; StartTLS wraps
	// that limiter itself and sets its TLS flag.
	c, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("smtp hello %s: %w", cfg.Host, err)
	}
	defer c.Close()

	// STARTTLS upgrade for the non-implicit modes.
	tlsOn := implicitTLS
	switch cfg.TLS {
	case "starttls":
		if err := c.StartTLS(smtpTLSConfigFn(cfg.Host)); err != nil {
			return fmt.Errorf("smtp starttls: %w", err)
		}
		tlsOn = true
	case "auto":
		// Opportunistic: only if the server advertises STARTTLS in EHLO.
		// Skipped when the conn is already implicit-TLS (auto+465): a
		// nested STARTTLS on the already-encrypted wire would fail.
		if wantsStartTLS(cfg) {
			if ok, _ := c.Extension("STARTTLS"); ok {
				if err := c.StartTLS(smtpTLSConfigFn(cfg.Host)); err != nil {
					return fmt.Errorf("smtp starttls: %w", err)
				}
				tlsOn = true
			}
		}
	case "none":
		// no TLS
	case "tls":
		// implicit TLS was applied above (handshake on the raw conn); no
		// STARTTLS.
	default:
		// Fail closed: an unknown tls_mode (a legacy/corrupt stored value
		// that slipped past save-time validation) must never silently fall
		// through to plaintext. r-smtp-tls-precheck: unreachable for
		// out-of-domain modes — the top-of-function check rejects before
		// any dial — and the bare classification stays the
		// n-batch-20261214-n5-alert-nits contract.
		return fmt.Errorf("smtp: unknown tls_mode %q", cfg.TLS)
	}

	// Q1: what TLS state did we ACTUALLY end up in?
	// A relay without STARTTLS is legitimate in "auto" mode (a 25-port LAN
	// relay) — but only credential-free: with NO username configured the
	// plaintext send is allowed and gets a one-line warning per send (a
	// silent plaintext send would leave an operator who believed auth was in
	// effect with no idea the mail — and the session it rode in — was
	// cleartext). WITH credentials configured, a plaintext wire is a
	// credential leak, not a relay preference: fail clearly (the operator
	// must set tls_mode=starttls or remove the credentials). "none" is the
	// explicit plaintext choice; new saves of none+credentials are refused at
	// save time, so this guard only fires for legacy stored configs.
	if !tlsOn && cfg.User != "" {
		return fmt.Errorf("%w: credentials are configured but the connection to %s is plaintext (no STARTTLS); set tls_mode=starttls or remove the username/password", errSMTPPermanentConfig, cfg.Host)
	}
	if !tlsOn && cfg.TLS == "auto" && cfg.User == "" {
		log.Printf("smtp: %s does not offer STARTTLS; sending in plaintext (no credentials configured)", logSafe(cfg.Host)) // s-logsafe-consistency
	}

	if cfg.User != "" {
		// the client only speaks AUTH PLAIN. A relay that advertises no
		// AUTH, or only LOGIN/CRAM-MD5, can never succeed — classify it as
		// a permanent config error instead of burning the retry budget.
		if ok, params := c.Extension("AUTH"); !ok || !smtpAuthPlain(params) {
			return fmt.Errorf("%w: server %s does not advertise AUTH PLAIN (offers %q)", errSMTPPermanentConfig, cfg.Host, params)
		}
		auth := smtp.PlainAuth("", cfg.User, cfg.Pass, cfg.Host)
		if err := c.Auth(auth); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	// Normalize the stored addresses to bare form. Save-time validation
	// (smtpAddr) does this for new values; this also rescues LEGACY values
	// stored before the validator existed (e.g. a display name), so an
	// upgrade doesn't break a working config. An unparseable value is
	// passed through raw — it will 501 at the server, which is exactly the
	// pre-validator behavior — UNLESS it carries control characters:
	// net/smtp writes the envelope verbatim, so a stored pre-validator
	// value containing CRLF (written before save-time rejection existed,
	// or by an older DB) would INJECT SMTP commands into the session at
	// send time. Reject loudly instead.
	from, err := smtpEnvelopeAddr(cfg.From)
	if err != nil {
		return fmt.Errorf("smtp from address: %w", err)
	}
	to, err := smtpEnvelopeAddr(cfg.To)
	if err != nil {
		return fmt.Errorf("smtp to address: %w", err)
	}
	if err := c.Mail(from); err != nil {
		return fmt.Errorf("smtp MAIL FROM: %w", err)
	}
	if err := c.Rcpt(to); err != nil {
		return fmt.Errorf("smtp RCPT TO: %w", err)
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA: %w", err)
	}
	// from is already normalized by smtpEnvelopeAddr; parsing it again is
	// redundant and can disagree with the envelope. History: docs/DECISIONS.md -> m16-alert-transport-hardening.
	domain := smtpMsgIDDomain(from, cfg.Host)

	msgIDBytes := make([]byte, 16)
	if _, err := rand.Read(msgIDBytes); err != nil {
		return fmt.Errorf("smtp: failed to generate random msg-id: %w", err)
	}
	msgID := hex.EncodeToString(msgIDBytes)

	// quoted-printable body — the 8bit shape put a 2048-byte target on
	// one line (RFC 5321 §4.5.3.1.6 caps lines at 998 octets); QP soft-wraps
	// at 76 and keeps UTF-8 intact.
	var qp bytes.Buffer
	qw := quotedprintable.NewWriter(&qp)
	if _, err := qw.Write([]byte(body)); err != nil {
		return fmt.Errorf("smtp encode body: %w", err)
	}
	if err := qw.Close(); err != nil {
		return fmt.Errorf("smtp encode body: %w", err)
	}
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nSubject: %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n%s\r\n",
		from, to, time.Now().Format(time.RFC1123Z), msgID, domain, mime.QEncoding.Encode("utf-8", subject), qp.String())
	if _, err := w.Write([]byte(msg)); err != nil {
		return fmt.Errorf("smtp write: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp end data: %w", err)
	}
	// w.Close() returned 250 OK: the MTA accepted the message, so a
	// dropped QUIT must not fail the delivery — the retry loop would
	// resend an already-accepted email (up to 3x duplicates).
	_ = c.Quit()
	return nil
}

// smtpMsgIDDomain picks the Message-ID domain from the sender address: the
// text after the LAST '@' (a quoted local-part may itself contain '@'),
// falling back to the SMTP host when there is none — never the empty
// "<hex@>" a strict MTA rejects.
func smtpMsgIDDomain(fromAddr, host string) string {
	if i := strings.LastIndexByte(fromAddr, '@'); i >= 0 && i+1 < len(fromAddr) {
		return fromAddr[i+1:]
	}
	return host
}

// smtpAuthPlain reports whether the EHLO AUTH extension params list PLAIN.
func smtpAuthPlain(params string) bool {
	for _, m := range strings.Fields(params) {
		if strings.EqualFold(m, "PLAIN") {
			return true
		}
	}
	return false
}

// smtpSubject picks the email subject from the transition, mirroring the
// webhook cards' recoveryTitle.
func smtpSubject(oldState, state string) string {
	switch {
	case state == "up":
		return "✅ pulsemon: recovered"
	case state == "warning" && oldState == "error":
		return "⚠️ pulsemon: partial recovery"
	default:
		return "pulsemon: " + state
	}
}

// SMTP alert body. Plain text (no markup) so it renders identically in every
// mail client — the same information as the Discord/Google Chat/Telegram cards.
func smtpBody(oldState, state, name, target string, rttMs float64) string {
	target = alertTarget(target)
	icon := statusIcon(state)
	if icon == "" {
		icon = "✅"
	}
	title := recoveryTitle(oldState, state)
	body := fmt.Sprintf("%s pulsemon: %s\nSensor: %s\nTarget: %s\nState: %s", icon, title, name, target, state)
	if rttMs > 0 {
		body += fmt.Sprintf("\nPing: %d ms", int(rttMs+0.5))
	}
	return body
}

func smtpBodyRe(state, name, target string, rttMs float64) string {
	target = alertTarget(target)
	icon := statusIcon(state)
	if icon == "" {
		icon = "✅"
	}
	body := fmt.Sprintf("%s pulsemon: still %s (re-alert)\nSensor: %s\nTarget: %s\nState: %s — no change, re-notifying", icon, state, name, target, state)
	if rttMs > 0 {
		body += fmt.Sprintf("\nPing: %d ms", int(rttMs+0.5))
	}
	return body
}

// smtpEnabledGet: explicit "1" flag. No legacy default (fresh install = off).
func smtpEnabledGet(get settingGet) (bool, error) {
	v, err := get("smtp_enabled")
	return v == "1", err
}

// smtpHasURLGet: SMTP is "configured" when it has a host, a SENDER, and a
// recipient — the mail-server equivalent of Telegram needing a URL and a
// chat_id. A host alone can't deliver (no one to send to), a recipient
// alone has nowhere to go, and a missing sender produces MAIL FROM:<>
// (a null reverse path that submission servers reject with 501) — so all
// three are required for the provider to count as ready.
func smtpHasURLGet(get settingGet) (bool, error) {
	host, err := get("smtp_host")
	if err != nil {
		return false, err
	}
	from, err := get("smtp_from")
	if err != nil {
		return false, err
	}
	to, err := get("smtp_to")
	if err != nil {
		return false, err
	}
	return host != "" && from != "" && to != "", nil
}
