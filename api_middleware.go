package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// maxRequestBytes bounds every incoming request body (authGate wraps
// r.Body with http.MaxBytesReader). The largest real payload — a TLS
// cert+key upload — is ~16 KB; sensor/user/settings payloads are bytes.
// Anything past 1 MiB is either a bug or a DoS attempt.
const maxRequestBytes = 1 << 20

func respondWithError(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(APIError{Error: message})
}

// respondInternal is the ONLY way a handler reports a 500: it logs the full
// error for the operator (the service log is where raw SQL/driver detail
// belongs) and returns a generic body to the dashboard, so internal error
// text never leaks to the client. 4xx validation messages are user-facing
// and keep their specific text via respondWithError.
func respondInternal(w http.ResponseWriter, what string, err error) {
	log.Printf("API: %s: %v", logSafe(what), err)
	respondWithError(w, http.StatusInternalServerError, "internal error")
}

// logSafe bounds and de-controls a value before it lands in a log line.
// Several 'what' strings concatenate request-supplied ids/tags (e.g.
// "delete tag "+tag); SQL is parameterized everywhere, but the LOG is a
// sink of its own: CR/LF forges a fake entry, other control characters
// corrupt terminals and shippers, and an unbounded value lets any session
// write arbitrarily long log lines. Sanitizing
// HERE covers every current and future call site in one place.
func logSafe(s string) string {
	const max = 120
	mapped := strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f {
			return ' '
		}
		return c
	}, s)
	if !utf8.ValidString(mapped) {
		mapped = strings.ToValidUTF8(mapped, "?")
	}
	if utf8.RuneCountInString(mapped) > max {
		// Truncate by RUNES: a byte slice could split a multi-byte
		// character and re-introduce the very invalid UTF-8 we removed.
		r := []rune(mapped)
		return string(r[:max]) + "…"
	}
	return mapped
}

// requestBodyErr maps the MaxBytesReader limit (authGate bounds every body
// to maxRequestBytes) to a clean 413; any other decode error is a plain 400.
// Every JSON handler routes its json.Decoder error through this, so an
// oversized body never surfaces as "invalid request body: http: request
// body too large".
func requestBodyErr(err error) (int, string) {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		// m-7: the limit is per-endpoint (the 1 MiB authGate default or a
		// handler's tighter credential cap) — quote the one that fired.
		return http.StatusRequestEntityTooLarge, fmt.Sprintf("request body too large (limit %d)", mbe.Limit)
	}
	return http.StatusBadRequest, "invalid request body: " + err.Error()
}

// decodeJSONBody decodes EXACTLY one JSON value from the body's decoder.
// json.Decoder.Decode stops at the first value, so `{"a":1} garbage`
// would otherwise decode cleanly and the trailing bytes ride along
// unchecked; a trailing token is malformed input and 400s via
// requestBodyErr at every call site, like a decode error. io.EOF (an
// empty body) is returned unchanged so callers that legitimately accept
// no fields keep that path.
func decodeJSONBody(dec *json.Decoder, v any) error {
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		// A *http.MaxBytesError from the trailing read (valid JSON +
		// >1 MiB of trailing data) must surface as 413 via
		// requestBodyErr, not be wrapped into a generic 400.
		// History: docs/DECISIONS.md -> m-batch-20261214-minor-m5-maxbytes.
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return err
		}
		return fmt.Errorf("trailing data after JSON value")
	}
	return nil
}

func respondWithJSON(w http.ResponseWriter, code int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	// The status line is already written, so an Encode failure can't change
	// it — log it so a payload that can't be marshalled to JSON surfaces as
	// a visible error + truncated body instead of a silent empty response.
	// ErrBodyNotAllowed is the expected, per-request outcome for HEAD
	// (net/http suppresses the body) — not an error worth a log line.
	if err := json.NewEncoder(w).Encode(payload); err != nil && !errors.Is(err, http.ErrBodyNotAllowed) {
		log.Printf("respondWithJSON: encode: %v", err)
	}
}

// respondThrottled answers a 429 with a Retry-After header derived from
// wait (ceiling to whole seconds, minimum 1) and a caller-supplied message.
// The throttle/lockout sites (login per-IP, login per-username, setup,
// password-change per-IP, password-change per-username) share this instead
// of copy-pasting the secs computation + header + body.
func respondThrottled(w http.ResponseWriter, wait time.Duration, msg string) {
	secs := int((wait + time.Second - 1) / time.Second)
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	respondWithError(w, http.StatusTooManyRequests, msg)
}

// parseAllowedHosts splits PULSEMON_ALLOWED_HOSTS (comma-separated host or
// host:port entries) into a lower-cased list, dropping blanks
func parseAllowedHosts(v string) []string {
	var out []string
	for _, h := range strings.Split(v, ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// splitHostPortLenient splits a host[:port] value into its bare host (no
// port, no brackets) and port. Unlike net.SplitHostPort it also accepts a
// bracketed IPv6 with NO port ("[::1]"), which SplitHostPort rejects — the
// allowlist commonly stores IPv6 that way. It returns the bare host, the
// port ("" if none), and whether a port was present.
func splitHostPortLenient(v string) (host, port string, hasPort bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	if strings.HasPrefix(v, "[") {
		if end := strings.IndexByte(v, ']'); end >= 0 {
			host = v[1:end]
			rest := v[end+1:]
			if strings.HasPrefix(rest, ":") {
				return host, rest[1:], true
			}
			if rest == "" {
				return host, "", false
			}
			// Trailing text after ']' ("[::1].evil.com") is not a
			// bracketed literal: do NOT clip it down to the bare
			// host (that turned it into the IP literal ::1 and
			// sailed past setupHostSafe/hostAllowed). Fall through
			// and return the whole value, which matches nothing.
		}
	}
	if h, p, err := net.SplitHostPort(v); err == nil {
		return h, p, true
	}
	return v, "", false
}

// hostAllowed reports whether r.Host matches the allowlist. An entry with a port must equal r.Host exactly; an entry without a
// port matches r.Host's host portion (any port). Matching is case-insensitive
// and bracket-agnostic, so a bracketed IPv6 entry ([::1]) matches a request
// to [::1]:9299 the same way a bare entry (::1) does. r.Host is
// client-controlled, so this is the only Host check that a DNS-rebinding
// page can't satisfy — the Origin==Host CSRF gate compares two values the
// attacker's page both controls.
func (s *Server) hostAllowed(host string) bool {
	reqHost, _, _ := splitHostPortLenient(host)
	for _, a := range s.allowedHosts {
		entHost, _, entHasPort := splitHostPortLenient(a)
		if entHasPort {
			if strings.EqualFold(a, host) {
				return true
			}
			continue
		}
		if entHost == reqHost {
			return true
		}
	}
	return false
}

// setupHostSafe reports whether a Host header can't be an attacker's
// DNS-rebinding name, and so may serve the unauthenticated open surfaces
// (the first-account bootstrap POST; the auth-off /api/ reads) when
// PULSEMON_ALLOWED_HOSTS is UNSET. A rebinding page always presents its
// own zone in Host — a public, multi-label DNS name — because the browser
// sends the page origin's hostname; the attacker cannot make Host an IP
// literal, "localhost", a single-label name, or a name under a reserved
// suffix (none of which is registrable on the public Internet). Those LAN
// shapes stay open by default; anything else is 421 with a message naming
// PULSEMON_ALLOWED_HOSTS. A reverse proxy presenting a public hostname
// must set PULSEMON_ALLOWED_HOSTS (the exact list is the proxy case's
// contract). History: docs/DECISIONS.md → open-mode-host-shape
func setupHostSafe(hostport string) bool {
	h, _, _ := splitHostPortLenient(hostport)
	h = strings.TrimSuffix(h, ".")
	// An EMPTY Host (HTTP/1.0 request, or a proxy that strips the header)
	// is not a LAN shape — the single-label fall-through below would
	// return true for it ("no dot = LAN name"), failing OPEN on the
	// unauthenticated surfaces. Refuse it: the caller cannot be a
	// browser page origin, and the allowlist is the operator's answer.
	// History: docs/DECISIONS.md -> r-host-empty-refuse
	if h == "" {
		return false
	}
	if h == "localhost" || net.ParseIP(h) != nil || !strings.Contains(h, ".") {
		return true // IP literal, localhost, or a single-label LAN name
	}
	for _, suf := range []string{".local", ".lan", ".home.arpa", ".internal", ".localdomain"} {
		if strings.HasSuffix(h, suf) {
			return true
		}
	}
	return false
}

// openModeHostOK is the unauthenticated-surface Host gate: the exact
// allowlist when PULSEMON_ALLOWED_HOSTS is set, the setupHostSafe shape
// check when it is unset. Authenticated traffic is deliberately never
// host-gated (the session cookie is the credential; r.Host is
// client-controlled, so a gate there would lock out direct-IP use while
// protecting no one).
func (s *Server) openModeHostOK(r *http.Request) bool {
	if len(s.allowedHosts) > 0 {
		return s.hostAllowed(r.Host)
	}
	return setupHostSafe(r.Host)
}

// unauthMutateAllowed reports whether a state-changing request arriving
// WITHOUT a session from r.Host is permitted. With
// PULSEMON_ALLOWED_HOSTS unset the LAN-trust default stands (allowed); with
// it set, "auth off = fully open" becomes "open to allowlisted hosts" — a
// DNS-rebinding page fires simple credentials-including requests and, with
// no session cookie protecting the endpoints, every mutating route is
// reachable by it. /api/auth/login is deliberately NOT gated (the auth entry
// point must keep working; it has its own per-IP rate limiting).
func (s *Server) unauthMutateAllowed(r *http.Request) bool {
	if len(s.allowedHosts) == 0 {
		return true
	}
	return s.hostAllowed(r.Host)
}

// authGate wraps the mux with a per-request auth check. The enabled state
// (at least one user in the users table) is memoized in AuthState for
// enabledTTL, so the 5s dashboard poll doesn't pay a SELECT COUNT(*) on the
// hot path. In-app user mutations refresh it immediately; an out-of-band
// `pulsemon auth-user add/remove` is honored within the TTL (≤2s), no
// restart required.
//
// Setup mode (no users exist yet): only the bootstrap surface is reachable —
// static UI assets, /api/healthz, /api/auth/status, and POST /api/auth/users
// (the first account). Everything else is 403 until an account exists, so an
// unauthenticated LAN host can't use the fresh-install window for SSRF or
// internal port scanning.
//
// Every request body is additionally bounded to maxRequestBytes via
// http.MaxBytesReader: a malformed or malicious client can no longer stream
// an arbitrarily large body into the JSON decoders (sensors, users, TLS
// upload, settings). The largest real payload — a TLS cert+key upload — fits
// in ~16 KB, so 1 MiB is generous. Oversized bodies surface as a clean 413
// instead of a generic decode error.
func (s *Server) authGate() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		// Strict CSP: the dashboard is fully self-contained (go:embed web/*, no
		// CDN), so 'self' is the whole story. script-src and style-src are
		// 'self' with NO 'unsafe-inline' and no hashes — the theme, app, and
		// custom CSS all live in files (web/theme.js, web/app.js, web/styles.css,
		// web/vendor/tailwind.css), so an injected inline <script>/<style> is
		// refused. That is defence in depth on top of the esc() HTML-escaping:
		// if one interpolation were ever missed, a reflected payload has no
		// script/style source to run from. object-src/base-uri/form-action are
		// locked down; frame-ancestors 'none' keeps the clickjacking guard.
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		// Sensitive JSON payloads (/api/settings, /api/auth/status, sensor
		// data) must not be cached by browsers or intermediate proxies:
		// no-store on every /api/ response. Static assets set their own
		// no-cache in serveStatic and keep that contract.
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		// Every request body is bounded to maxRequestBytes via
		// http.MaxBytesReader BEFORE w is wrapped: the MaxBytesReader's
		// requestTooLarge hook closes the connection through the writer
		// it was given, so it gets the raw writer (the gzip wrapper is
		// transparent via Unwrap, but this is the authoritative path).
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
		}
		// gzip /api/ responses when the client accepts them:
		// every open dashboard tab re-pulls the whole uncompressed fleet
		// every 5s, and the payload grows with sensor count. Compressing the
		// JSON cuts that per-tab, per-poll traffic (it compresses ~5-10x).
		// Only /api/ is wrapped — static assets set their own caching and are
		// served raw. The two heavier scale fixes (per-sensor history locks,
		// batched probe writes) are deferred — they only pay off at 1000s of
		// sensors.
		//
		// HEAD is EXCLUDED: net/http answers HEAD with a bodyless writer
		// (Write returns ErrBodyNotAllowed), so wrapping it just declares
		// Content-Encoding: gzip on a body the client never gets and logs
		// one ErrBodyNotAllowed per HEAD request in respondWithJSON.
		//
		// POST /api/update is EXCLUDED: handleUpdate ends in a synchronous
		// performRestart that SIGTERMs this process before the deferred
		// gzip Close can write the trailer — a truncated gzip stream breaks
		// the client's decode (ERR_CONTENT_DECODING_FAILED) on the 202. The
		// update responses are a few hundred bytes; compression buys nothing.
		if strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/update" {
			// The body MAY depend on Accept-Encoding (the gzip wrap
			// below): caches must not serve one variant to a client of
			// the other. Vary goes on EVERY /api/ response — the
			// old shape only tagged the gzip arm, so an identity
			// response (a client without Accept-Encoding: gzip)
			// carried no Vary and a cache could key it independently
			// of the gzip variant. HEAD is included (its cached
			// headers feed the same variant keys); /api/update stays
			// excluded WITH the wrap — its response never compresses,
			// so nothing varies there.
			w.Header().Add("Vary", "Accept-Encoding")
			if r.Method != http.MethodHead && acceptsGzip(r) {
				gzw := &gzipResponseWriter{ResponseWriter: w}
				defer gzw.Close()
				w = gzw
			}
		}
		// Cross-port CSRF gate (RFC 6265bis): the session cookie is
		// SameSite=Strict, but "same-site" is scheme+host — the PORT is
		// not part of the site. In a homelab, every other web app on the
		// same IP (192.168.1.10:8080) is same-SITE to this one
		// (192.168.1.10:9299): a page there can fire a simple
		// credentials-including POST (empty body, no custom headers → no
		// CORS preflight) at /api/auth/disable — wiping all dashboard
		// accounts — and the browser WILL attach the session cookie.
		// Browsers send Origin on every cross-origin request; a request
		// with no Origin (curl, server-to-server) cannot be a browser
		// CSRF and passes. A reverse proxy must preserve the original
		// Host header (Caddy does by default) for the comparison to
		// match.
		//
		// Sec-Fetch-Site is the second arm: modern browsers send it on
		// every request (fetch, XHR, form POST) and compute it from the
		// URL's site, so it also covers the narrow window where a
		// browser omits Origin on a POST (legacy quirks, some redirect
		// chains) — and the DNS-rebinding residual noted below. A
		// MISSING value passes (curl, server-to-server, the test
		// suite): a non-browser cannot be a browser CSRF, and
		// cookie-authenticated non-browser API clients must keep
		// working. "same-site" is refused: a page on another PORT of
		// the same IP is same-site, and that is exactly the cross-port
		// vector this gate exists for.
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" &&
				sfs != "same-origin" && sfs != "none" {
				respondWithError(w, http.StatusForbidden, "cross-origin request blocked")
				return
			}
			if orig := r.Header.Get("Origin"); orig != "" {
				u, err := url.Parse(orig)
				// Fail closed on an empty host on EITHER side: Origin: null
				// parses with u.Host == "", and an HTTP/1.0 request with no
				// Host header (legal pre-HTTP/1.1) leaves r.Host == "".
				// Without this, EqualFold("", "") reads the degenerate
				// both-empty case as a MATCH. No browser sends Host-less
				// HTTP/1.0, and a non-browser client needs no Origin to
				// pass (the arm is skipped when Origin is absent), so
				// rejecting it breaks nothing — the gate must never treat
				// "no origin host" as equal to "no request host".
				// Reject a scheme mismatch too: the browser's Origin scheme
				// must equal the EXTERNAL scheme of the request (https over
				// direct TLS or a trusted proxy reporting https). Without
				// this, an http:// page on the same host passes the host
				// check and CSRFs the https dashboard (scheme is not part of
				// the host comparison). requestScheme uses the same
				// trusted-peer rule as cookieSecure, so a direct attacker
				// can't spoof it.
				//
				// Normalize default ports on BOTH sides before the host
				// comparison: a browser omits :80/:443 in Origin, but a
				// reverse proxy may forward Host with the explicit port
				// (host.example:443) — the raw comparison 403'd that
				// legitimate same-origin request. Only the two default
				// ports are stripped (see stripDefaultPort); any other
				// port survives, so the cross-port gate above stays
				// intact, and the scheme arm below is untouched — it is
				// what blocks the cross-scheme attack.
				// History: docs/DECISIONS.md → q7-csrf-default-port
				scheme := s.requestScheme(r) // bind once: the three compares below must agree on one value
				if err != nil || u.Host == "" || r.Host == "" ||
					!strings.EqualFold(stripDefaultPort(u.Host, scheme),
						stripDefaultPort(r.Host, scheme)) ||
					!strings.EqualFold(u.Scheme, scheme) {
					respondWithError(w, http.StatusForbidden, "cross-origin request blocked")
					return
				}
			}
		}
		// healthz is the container healthcheck and the external monitoring
		// probe — it must be reachable in every state (setup, unauthenticated,
		// authenticated).
		if r.URL.Path == "/api/healthz" {
			s.mux.ServeHTTP(w, r)
			return
		}
		if !s.auth.Enabled() {
			if s.auth.Bootstrapped() {
				// TORN-READ GUARD: (Enabled=false, Bootstrapped=true) is
				// ambiguous. It is either the operator's documented "auth
				// off = fully open" state (all accounts deleted) — OR the
				// enabledTTL window after an out-of-band CLI first-user
				// add: the user row and auth_bootstrapped committed
				// together, Enabled() still caches a stale 'false', and
				// Bootstrapped() just live-read '1'. In the second case
				// this branch would open the dashboard to any LAN host at
				// the exact moment authentication is being enabled — and
				// the handlers' requireAuth/requireAdmin would stand down
				// on the same stale cache, so the gate is the only line
				// of defense left. Settle the ambiguity with a fresh count
				// before opening: a real user exists → fall through to the
				// authenticated path below (401 without a session). The
				// extra COUNT lands only in this rare branch (the
				// deliberately-open auth-off state), never on the hot
				// authenticated path.
				if !s.auth.EnabledNow() {
					// Auth was disabled by the operator (all accounts
					// deleted): the documented "auth off = fully open"
					// behavior applies, with the rebinding carve-out: a
					// DNS-rebinding page's whole attack is a same-origin
					// GET (it reads /api/sensors — targets with user:pass@
					// creds — and /api/settings — SMTP user, Telegram chat
					// ID), and it always presents its own public zone in
					// Host. So EVERY /api/ request whose Host fails
					// openModeHostOK is refused — reads included. With
					// PULSEMON_ALLOWED_HOSTS set that is the exact
					// allowlist; unset it is the setupHostSafe LAN-shape
					// default. healthz is served above (the container
					// healthcheck must reach it in every state), and the
					// static UI carries no data.
					if strings.HasPrefix(r.URL.Path, "/api/") && !s.openModeHostOK(r) {
						respondWithError(w, http.StatusMisdirectedRequest,
							"this hostname is not permitted while auth is off; set PULSEMON_ALLOWED_HOSTS to allow it")
						return
					}
					s.mux.ServeHTTP(w, r)
					return
				}
				// Enabled() was stale — a CLI first-user add committed
				// within the TTL. Fall through: this request needs a
				// session like any other authenticated-state request.
			} else {
				// Fresh install: no account has ever existed. Only the bootstrap
				// surface is reachable — static UI assets, /api/auth/status, and
				// POST /api/auth/users (the first account). Everything else
				// (sensor create/pulse, settings, TLS upload, user list) is 403
				// until an account exists, so an unauthenticated LAN host can't
				// use the fresh-install window for SSRF or internal port scanning.
				//
				// RESIDUAL LIMITATION: the first-user bootstrap is open to
				// any host whose Host header has a LAN shape (IP literal,
				// localhost, single-label, reserved-suffix name) — the
				// setupHostSafe default when PULSEMON_ALLOWED_HOSTS is
				// unset. A remote DNS-rebinding page can only present its
				// own public zone in Host, so it is refused (421); a rogue
				// host ON the LAN can still win the race, which is the
				// trusted-LAN acceptance (a setup token or loopback-only
				// bootstrap is worse UX than that risk justifies). Setting
				// PULSEMON_ALLOWED_HOSTS narrows it to an exact list.
				if r.Method == http.MethodPost && r.URL.Path == "/api/auth/users" &&
					!s.openModeHostOK(r) {
					respondWithError(w, http.StatusMisdirectedRequest,
						"first-account setup via this hostname requires PULSEMON_ALLOWED_HOSTS")
					return
				}
				if r.URL.Path == "/api/auth/status" ||
					(r.Method == http.MethodPost && r.URL.Path == "/api/auth/users") ||
					!strings.HasPrefix(r.URL.Path, "/api/") {
					s.mux.ServeHTTP(w, r)
					return
				}
				respondWithError(w, http.StatusForbidden, "dashboard setup required: create the first account in Settings")
				return
			}
		}
		// Authenticated traffic is intentionally NOT host-gated:
		// PULSEMON_ALLOWED_HOSTS is documented setup-mode hardening
		// (README: "Has no effect once an account exists") — it closes
		// the unauthenticated rebinding-bootstrap window, not a global
		// access boundary. The session cookie is the credential, and
		// the Host header is client-controlled: a cookie holder can
		// set any Host, so a gate here would lock out direct-IP login
		// and use while protecting no one. Rebinding-with-cookie is
		// already defeated by cookie domain scoping (the browser won't
		// attach a 192.168.1.10 cookie to a request addressed to
		// evil.com), and browser cross-origin vectors on authenticated
		// endpoints are the Origin/Sec-Fetch-Site gate above.
		// (mechanism verified, documented
		// as by design.)
		for _, tok := range sessionCookieValues(r) {
			// ONE lock pass for the gate's session work: liveness, the
			// TTL-cached owner re-check (I/O runs outside a.mu), the
			// sliding expiry, and the sliding-cookie renewal decision.
			// A shadowing first cookie (sessionCookieValues) fails the
			// lookup and the loop moves on to the valid one.
			// session-cookie-shadowing.
			if user, ok, due, pinSecure, renewAge := s.auth.SessionUserAndRenewal(r.Context(), tok, true); ok {
				r = r.WithContext(context.WithValue(r.Context(), authUserCtxKeyVal, user))
				// Sliding cookie: the login cookie carries a fixed
				// Max-Age=authSessionTTL (7d), so without a re-issue
				// the browser would delete it exactly one TTL after
				// login even though ValidSession slides the in-memory
				// expiry on every use — the sliding-session design was
				// defeated by the cookie's fixed expiry. Re-issue the
				// SAME token once the cookie ages past half the TTL:
				// at most one Set-Cookie per ~3.5 days of activity,
				// never per 5s poll. The re-issue lifetime is the
				// renewal-capped one: a renewal near the
				// 30-day absolute cap expires with the session, not a
				// week past it.
				// Skip the renewal on logout/disable: both handlers end the
				// session and clear the cookie, so a renewal Set-Cookie in
				// the same response would ride ahead of the clear — two
				// Set-Cookies for one name, and a re-issued token for a
				// session about to die. Self-delete (DELETE
				// /api/auth/users/<this user>) is the third session-ender:
				// the handler clears the cookie after RemoveUser. The
				// check above must NOT stamp cookieIssued for these
				// requests — a FAILED disable/self-delete leaves the
				// session live, and a stamped check would delay the next
				// real renewal by half a TTL. The stamp happens on the
				// emit below.
				noRenew := r.URL.Path == "/api/auth/logout" || r.URL.Path == "/api/auth/disable" ||
					r.URL.Path == "/api/auth/login"
					// /api/auth/login mints a NEW session cookie: a renewal
					// here would emit a second Set-Cookie carrying the old
					// token ahead of the new one (and the handler drops the
					// old session — m2-login-norenew).
				if !noRenew && r.Method == http.MethodDelete {
					if name, ok := strings.CutPrefix(r.URL.Path, "/api/auth/users/"); ok && strings.ToLower(name) == user {
						noRenew = true
					}
				}
				// the password change is the fourth session-ender: the
				// handler rotates (old token dropped, ONE new Set-Cookie).
				// A renewal here would emit a second Set-Cookie carrying
				// the dying token ahead of the rotated one.
				if !noRenew && r.Method == http.MethodPost {
					if rest, ok := strings.CutPrefix(r.URL.Path, "/api/auth/users/"); ok {
						if name, ok := strings.CutSuffix(rest, "/password"); ok && strings.ToLower(name) == user {
							noRenew = true
						}
					}
				}
				if due && !noRenew {
					s.setAuthCookieLifetime(w, r, tok, pinSecure, renewAge)
					s.auth.stampCookieIssued(tok)
				}
				s.mux.ServeHTTP(w, r)
				return
			}
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			// The login/status endpoints must be reachable WITHOUT a
			// session — the UI's gate calls them to decide whether to
			// show the login form. Login is exempt from the Host gate
			// it is the auth entry point and has
			// its own per-IP rate limiting; logout (a POST) is gated like
			// any other sessionless mutating endpoint.
			if r.URL.Path == "/api/auth/login" || r.URL.Path == "/api/auth/status" {
				s.mux.ServeHTTP(w, r)
				return
			}
			// Logout is reachable without a session (the UI clears its
			// cookie on the way out and curl-based ops rely on it), so it
			// gets the same treatment as the other sessionless mutating
			// endpoints: allowed by default on the trusted LAN, 421 when
			// PULSEMON_ALLOWED_HOSTS is set and the Host isn't listed
			// An allowed logout must be FORWARDED
			// to the handler — falling through to the 401 below would
			// break every sessionless logout
			// (TestOriginGateBlocksCrossPortSameIP pins the allowed cases).
			if r.URL.Path == "/api/auth/logout" {
				if s.unauthMutateAllowed(r) {
					s.mux.ServeHTTP(w, r)
					return
				}
				respondWithError(w, http.StatusMisdirectedRequest, "host not in PULSEMON_ALLOWED_HOSTS")
				return
			}
			respondWithError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		// Document requests still get the page; the UI's own login overlay
		// handles the unauthenticated experience.
		s.mux.ServeHTTP(w, r)
	})
}

// stripDefaultPort removes the scheme's DEFAULT port (:80 for http, :443
// for https) from a host:port string, so the CSRF Origin gate can compare
// a browser's Origin — which omits the default port (https://host.example)
// — against a Host header a reverse proxy may forward with the explicit
// port (host.example:443). Only those two defaults are stripped: any other
// port (including :8443) is preserved verbatim, so the cross-port CSRF
// vector this gate exists for stays blocked, and normalization never
// widens the gate. A host without a port (or an unparseable one) is
// returned unchanged — the comparison then fails closed as before.
// The caller compares results case-insensitively (EqualFold).
// History: docs/DECISIONS.md → q7-csrf-default-port
func stripDefaultPort(host, scheme string) string {
	h, p, err := net.SplitHostPort(host)
	if err != nil {
		return host
	}
	if (scheme == "https" && p == "443") || (scheme == "http" && p == "80") {
		// SplitHostPort strips the IPv6 brackets; put them back so a
		// default-port Host compares equal to the browser's portless
		// Origin ("[2001:db8::1]" is what the no-port spelling keeps).
		if strings.Contains(h, ":") {
			return "[" + h + "]"
		}
		return h
	}
	return host
}
