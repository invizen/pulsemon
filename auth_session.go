// auth_session.go — in-memory session lifecycle: creation, sliding
// renewal, the absolute max age, drops, and the cookie helpers that issue
// sessions. Sessions are deliberately not persisted (see the auth.go header).
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strings"
	"time"
)

// maxSessionsPerUser caps the concurrent live sessions ONE user can hold:
// CreateSession evicts that user's OLDEST session before minting a new one
// once they're at the cap. The session map has no other bound —
// sweepExpiredSessions evicts only EXPIRED sessions (30-day TTL / max-age),
// and a repeated SUCCESSFUL login mints a fresh 30-day session while clearing
// the IP's failure throttle (loginSuccess) and skipping loginSlowDown. So a
// single valid credential — e.g. a lower-trust viewer account, or a
// compromised one — driven by a script that discards each returned cookie
// would otherwise mint unbounded sessions the GC never reclaims (unbounded
// memory growth). A per-user cap (not a global one) bounds the total
// (users × cap, and the users table is small) and targets the exact vector:
// one principal can't exhaust the map. 32 is far above any real per-user
// device count (a homelab operator runs 1–3 sessions); a var so tests shrink
// it without minting 32 sessions.
var maxSessionsPerUser = 32

// createSessionPostVerifyHook is a test seam, called in CreateSession right
// after VerifyUser succeeds (after the generation capture, before the mint
// gate). Production: nil. It lets a test simulate a concurrent password
// change / user removal landing in the capture->mint window.
var createSessionPostVerifyHook func(user string)

// CreateSession validates the credentials and returns a new opaque session
// token tied to the user. The third return, kdfRan, is VerifyUser's
// explicit KDF-cost signal (see VerifyUser) propagated to the login
// disconnect arm's throttle-refund decision.
func (a *AuthState) CreateSession(ctx context.Context, username, password string, cookieSecure bool) (string, bool, bool) {
	// Capture the removal generation AND this user's credential generation
	// BEFORE the KDF: a dropUserSessions / dropUserSessionsExcept /
	// Disable landing at any point during this login bumps removeGen, and a
	// password change bumps credGen[user]. The post-KDF gate below
	// invalidates a mint that raced either. Capturing after the KDF left a
	// window where a password change verified against the OLD hash minted a
	// session that survived the rotation.
	lowerUser := strings.ToLower(username)
	a.mu.Lock()
	gen := a.removeGen
	credGenBefore := a.credGen[lowerUser]
	a.mu.Unlock()

	user, matchedHash, ok, kdfRan := a.verifyUserHash(ctx, username, password)
	if !ok {
		return "", false, kdfRan
	}
	if createSessionPostVerifyHook != nil {
		createSessionPostVerifyHook(user)
	}
	tok, err := newSessionToken()
	if err != nil {
		return "", false, true
	}
	now := time.Now()
	// Unconditional existence check, OUTSIDE a.mu: the common path, and the
	// backstop that a deleted user never gets a session. userExists is a
	// live SQLite query and a.mu is taken on every authenticated request in
	// authGate — under write contention (15s busy_timeout) one login would
	// stall the whole API, so the query runs with the lock released.
	if !userExistsQuery(a, user) {
		return "", false, true
	}
	// C2 hash re-check (OUTSIDE a.mu, same IsPattern): the row must
	// STILL carry the hash the KDF matched — a delete+recreate mid-KDF
	// passes userExists and the generation gates (credGen was deleted
	// back to 0), but bcrypt's random salt guarantees the new row's
	// hash differs. History: docs/DECISIONS.md → c2-login-recreate-hash-recheck
	if !userHashMatchesQuery(a, user, matchedHash) {
		return "", false, true
	}
	// Generation gate: loop while removeGen changed since the capture,
	// re-verifying existence each time (a concurrent removal lands in the
	// query gap; a SINGLE re-check left a window for a second removal). A
	// credential-generation change (password change) aborts IMMEDIATELY —
	// the verified password is stale and will not become valid again, so
	// retrying would spin. credGenBefore is never re-anchored for that
	// reason. The re-anchor happens UNDER the lock and the lock is released
	// before the existence re-verify, so the next iteration re-locks a free
	// mutex (sync.Mutex is not reentrant).
	for {
		a.mu.Lock()
		if a.credGen[user] != credGenBefore {
			a.mu.Unlock()
			return "", false, true
		}
		if a.removeGen == gen {
			break // stable: proceed to mint, still under the lock
		}
		gen = a.removeGen // re-anchor under the lock
		a.mu.Unlock()     // release before the existence re-verify
		if !userExistsQuery(a, user) {
			return "", false, true
		}
		// C2: re-verify the hash too — a recreate landing in this gap
		// passes existence but not the matched hash.
		if !userHashMatchesQuery(a, user, matchedHash) {
			return "", false, true
		}
	}
	// Opportunistic GC: see sweepExpiredSessions. Bounded O(n) work, run
	// only once the map is large enough that abandoned sessions are the
	// likely cause (mirrors sweepThrottle for the login-throttle maps) —
	// and rate-limited to once per sweep interval for the same reason the
	// throttle GC is: past the threshold a full walk per
	// login is O(n^2) for a fleet of shared-credential devices.
	if len(a.sessions) > 64 && now.After(a.nextSweepSessions) {
		a.sweepExpiredSessions(now)
		a.nextSweepSessions = now.Add(throttleSweepInterval)
	}
	// Per-user session cap (maxSessionsPerUser): before minting, evict this
	// user's OLDEST session if they're already at the cap. This is the bound
	// against the unbounded-mint vector — sweepExpiredSessions above only
	// reclaims EXPIRED sessions, and a fresh login's session isn't expired,
	// so without this a cookie-discarding login loop grows the map forever.
	// The walk is O(n) but logins are bcrypt-rate-limited (cold) and n is
	// bounded by the cap itself. Evicting the oldest (not the newest) keeps
	// the latest login live — the "sign out the oldest device" behavior.
	{
		userCount := 0
		oldestTok := ""
		oldest := time.Time{}
		for k, s := range a.sessions {
			if s.user != user {
				continue
			}
			userCount++
			if oldestTok == "" || s.created.Before(oldest) {
				oldestTok, oldest = k, s.created
			}
		}
		if userCount >= maxSessionsPerUser && oldestTok != "" {
			delete(a.sessions, oldestTok)
		}
	}
	a.sessions[tok] = authSession{user: user, expiry: now.Add(authSessionTTL), created: now, cookieIssued: now, cookieSecure: cookieSecure}
	a.mu.Unlock()
	return tok, true, true
}

// sweepExpiredSessions evicts sessions whose sliding TTL has lapsed or that
// have passed their absolute authSessionMaxAge cap from login. Expired
// entries are already rejected — and individually deleted — by
// ValidSession/SessionUser when their token is presented; this sweep
// covers the rest: abandoned sessions whose cookie was discarded and
// will never be presented again, which would otherwise pin their map
// entries for the process's entire uptime. It is called opportunistically
// from CreateSession once the map grows past a threshold (no goroutine,
// no ticker — mirrors sweepThrottle). Caller must hold a.mu.
func (a *AuthState) sweepExpiredSessions(now time.Time) {
	for tok, s := range a.sessions {
		// Evict on the lapsed sliding TTL OR on the absolute authSessionMaxAge
		// cap from login. A continuously-active session's sliding expiry is
		// still in the future at max-age, so the TTL test alone would let it
		// linger here until its (slid) expiry lapses; the cap test reclaims it
		// now. (Both paths already reject the token on presentation — this is
		// memory hygiene for sessions that won't be presented again.)
		if now.After(s.expiry) || now.After(s.created.Add(authSessionMaxAge)) {
			delete(a.sessions, tok)
		}
	}
	for u, t := range a.userOKCache {
		if now.After(t.Add(userOKTTL)) {
			delete(a.userOKCache, u)
		}
	}
	for u, e := range a.adminCache {
		if now.After(e.at.Add(userOKTTL)) {
			delete(a.adminCache, u)
		}
	}
}

// sessionWithinMaxAge reports whether the session is still within the
// absolute authSessionMaxAge cap from its login time (s.created). Unlike
// s.expiry — which ValidSession and SessionUser slide forward on every live
// hit — created is fixed at login, so this is what bounds the total lifetime
// of a continuously-active session. A session past the cap is rejected and
// deleted by the caller even if its sliding expiry is still in the future.
// Caller must hold a.mu.
func (a *AuthState) sessionWithinMaxAge(s authSession) bool {
	return time.Since(s.created) <= authSessionMaxAge
}

// SessionUser returns the username a live session belongs to, validating
// the expiry (deleting the entry if lapsed) so the result is safe to use
// as an authorization check on its own. Like ValidSession it re-checks the
// owner against the users table (TTL-cached) — the in-memory map alone
// cannot see an out-of-band account deletion — and slides the expiry on a
// live hit: this is the validation path for the gate-exempt
// /api/auth/status, so without the slide a status-poll-only client would
// never extend its session. It also enforces the absolute
// authSessionMaxAge cap, so a status poll can't slide a session past its
// login-time max age. The gate's per-request path uses
// SessionUserAndRenewal (renew=true) so validation and the sliding-cookie
// renewal share ONE lock pass; this is its renew=false form. The live
// users-table query runs with NO a.mu held (IsAdmin pattern) — running it
// under the lock would stall every concurrent authenticated request for the
// query's duration under a 15s busy_timeout.
func (a *AuthState) SessionUser(tok string) (string, bool) {
	u, ok, _, _, _ := a.SessionUserAndRenewal(tok, false)
	return u, ok
}

// SessionUserAndRenewal is the gate's per-request session check: liveness
// (expiry + absolute max age), the TTL-cached owner re-check, the sliding
// expiry, and — when renew — the sliding-cookie renewal decision, all in
// ONE lock pass (two passes per request would double the contention). The live
// users-table COUNT runs between two short critical sections, with NO a.mu
// held (IsAdmin pattern); the session is re-validated after the query so a
// logout/remove landing in the I/O window still wins. On a cache hit the
// whole check is a single lock acquisition.
func (a *AuthState) SessionUserAndRenewal(tok string, renew bool) (user string, ok, due, pinSecure bool, maxAge time.Duration) {
	a.mu.Lock()
	s, live := a.sessions[tok]
	if !live || !time.Now().Before(s.expiry) || !a.sessionWithinMaxAge(s) {
		if live { // M4: an absent key needs no delete — keep the lock pass to real work
			delete(a.sessions, tok)
		}
		a.mu.Unlock()
		return "", false, false, false, 0
	}
	queried := false
	if t, fresh := a.userOKCache[s.user]; !fresh || time.Since(t) >= userOKTTL {
		a.mu.Unlock()
		exists := userExistsQuery(a, s.user)
		a.mu.Lock()
		queried = true
		if !exists {
			delete(a.sessions, tok)
			a.mu.Unlock()
			return "", false, false, false, 0
		}
		// Re-validate: the session may have been dropped while the query ran.
		s, live = a.sessions[tok]
		if !live || !time.Now().Before(s.expiry) || !a.sessionWithinMaxAge(s) {
			// an entry that EXPIRED (not dropped) during the out-of-lock
			// query would otherwise leak in a.sessions — delete it here.
			delete(a.sessions, tok)
			a.mu.Unlock()
			return "", false, false, false, 0
		}
	}
	now := time.Now()
	s.expiry = now.Add(authSessionTTL)
	if queried {
		a.userOKCache[s.user] = now
	}
	if renew {
		maxAge = authSessionTTL
		if rem := s.created.Add(authSessionMaxAge).Sub(now); rem < maxAge {
			maxAge = rem
		}
		if maxAge > 0 && time.Since(s.cookieIssued) >= authSessionTTL/2 {
			// report due WITHOUT stamping s.cookieIssued — the gate
			// may skip the emit (noRenew: logout/disable/self-delete),
			// and a stamped-without-emit check on a FAILED disable
			// delayed the next real renewal by half a TTL. The stamp
			// belongs to the emit (stampCookieIssued).
			due, pinSecure = true, s.cookieSecure
		}
	}
	a.sessions[tok] = s
	a.mu.Unlock()
	return s.user, true, due, pinSecure, maxAge
}

// CookieRenewalDue reports whether the session's browser cookie is old
// enough to warrant a re-issue (and stamps cookieIssued=now when it is).
// The cookie carries a fixed Max-Age=authSessionTTL set at login, so a
// continuously-active user — whose in-memory expiry ValidSession slides on
// every request — would still be logged out when the browser deletes the
// cookie exactly TTL after login. Re-issuing once the cookie ages past
// half the TTL keeps an active user's cookie ≥ half a TTL from browser-
// side expiry; an idle user's cookie and session both lapse after TTL of
// inactivity (the intended sliding behavior). The gate re-issues the SAME
// token (no rotation) when this returns true — at most one Set-Cookie per
// half-TTL of activity, never per request.
//
// The third return is the renewed cookie's lifetime: the full TTL, capped
// at the session's REMAINING absolute lifetime (created +
// authSessionMaxAge − now) — uncapped, a renewal near the 30-day cap
// handed the browser a week-long cookie for a session the server rejects
// within a day. A session at/past the cap gets no renewal at all.
func (a *AuthState) CookieRenewalDue(tok string) (due bool, pinSecure bool, maxAge time.Duration) {
	if tok == "" {
		return false, false, 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[tok]
	if !ok || !time.Now().Before(s.expiry) {
		return false, false, 0
	}
	maxAge = authSessionTTL
	if rem := s.created.Add(authSessionMaxAge).Sub(time.Now()); rem < maxAge {
		maxAge = rem
	}
	if maxAge <= 0 {
		return false, s.cookieSecure, 0
	}
	if time.Since(s.cookieIssued) < authSessionTTL/2 {
		return false, s.cookieSecure, maxAge
	}
	s.cookieIssued = time.Now()
	a.sessions[tok] = s
	return true, s.cookieSecure, maxAge
}

// stampCookieIssued records that the browser cookie was re-issued (
// the stamp belongs to the EMIT, not the check — SessionUserAndRenewal
// reports due without stamping, so a noRenew request never advances the
// renewal timer).
func (a *AuthState) stampCookieIssued(tok string) {
	a.mu.Lock()
	if s, ok := a.sessions[tok]; ok {
		s.cookieIssued = time.Now()
		a.sessions[tok] = s
	}
	a.mu.Unlock()
}

// DropSession removes one session (logout).
func (a *AuthState) DropSession(tok string) {
	a.mu.Lock()
	delete(a.sessions, tok)
	a.mu.Unlock()
}

// dropUserSessions drops every live session for username and bumps
// removeGen (CreateSession's out-of-lock existence check re-verifies
// when it changes).
func (a *AuthState) dropUserSessions(username string) {
	a.mu.Lock()
	for tok, s := range a.sessions {
		if s.user == username {
			delete(a.sessions, tok)
		}
	}
	a.removeGen++
	// evict the existence cache and the credential generation so a
	// zombie session can't ride the cache and a re-created name starts
	// clean.
	delete(a.userOKCache, username)
	delete(a.credGen, username)
	a.mu.Unlock()
}

func (a *AuthState) dropUserSessionsExcept(username, keepTok string) {
	a.mu.Lock()
	for tok, s := range a.sessions {
		if s.user == username && tok != keepTok {
			delete(a.sessions, tok)
		}
	}
	// a password change invalidates any in-flight login that verified
	// the OLD hash. Bump the global removal generation AND this user's
	// credential generation (CreateSession's post-KDF gate aborts a mint
	// that raced the change), and evict the existence cache so a zombie
	// session can't ride it.
	a.removeGen++
	a.credGen[username]++
	delete(a.userOKCache, username)
	a.mu.Unlock()
}

// RotateUserSessions drops ALL of username's sessions — including the
// caller's own (M11: the old keep-session contract let a stolen copy of
// the change-password cookie ride for authSessionMaxAge) — and mints one
// fresh session in the SAME lock pass, returning its token. Generation
// semantics match the password-change drop: removeGen++ aborts in-flight
// existence re-verifies, credGen++ aborts logins that verified the OLD
// hash, and the cache eviction stops a zombie riding it. A token-mint
// failure fails CLOSED: when the hash already changed, no session of the
// user may survive.
// History: docs/DECISIONS.md → m11-password-change-session-rotation
func (a *AuthState) RotateUserSessions(username string, cookieSecure bool) (string, error) {
	tok, err := newSessionToken()
	if err != nil {
		a.dropUserSessionsExcept(username, "")
		return "", err
	}
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	for t, s := range a.sessions {
		if s.user == username {
			delete(a.sessions, t)
		}
	}
	a.sessions[tok] = authSession{user: username, expiry: now.Add(authSessionTTL), created: now, cookieIssued: now, cookieSecure: cookieSecure}
	a.removeGen++
	a.credGen[username]++
	delete(a.userOKCache, username)
	return tok, nil
}

// SessionCookieSecure reports the session's mint-time Secure pin (false
// when the token is gone). The password-change handler preserves it
// across the M11 rotation; the renewal path reads the same field.
func (a *AuthState) SessionCookieSecure(tok string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[tok]
	return ok && s.cookieSecure
}

// newSessionToken returns an opaque random session id (base64url, 192 bits
// of entropy — it lives only in the cookie and the in-memory map).
func newSessionToken() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// setAuthCookie sets (or, with an empty value, clears) the session cookie.
// A clear uses a past Expires so the browser drops the cookie outright
// (an empty-valued cookie with a future expiry is retained by some
// browsers). Secure is applied on HTTPS requests — including plain-HTTP
// requests arriving from a trusted TLS-terminating reverse proxy (see
// cookieSecure) — so a proxied install never hands the session token to a
// plaintext hop; on a direct plain-HTTP LAN install it is omitted so the
// dashboard keeps working.
// pinSecure carries the session's mint-time Secure decision through
// renewals (see authSession.cookieSecure); non-renewal callers pass false
// and the attribute is computed from this request alone.
func (s *Server) setAuthCookie(w http.ResponseWriter, r *http.Request, value string, pinSecure bool) {
	s.setAuthCookieLifetime(w, r, value, pinSecure, authSessionTTL)
}

// setAuthCookieLifetime is setAuthCookie with an explicit cookie lifetime:
// session-cookie RENEWALS pass the CookieRenewalDue-capped lifetime so a
// renewal near the absolute session cap cannot advertise a full-TTL cookie
// for a session about to die.
func (s *Server) setAuthCookieLifetime(w http.ResponseWriter, r *http.Request, value string, pinSecure bool, lifetime time.Duration) {
	expires := time.Now().Add(lifetime)
	// max(1, ...) so a sub-second renewal lifetime does not truncate
	// to 0, which in Go's http.Cookie OMITS Max-Age entirely.
	maxAge := max(1, int(lifetime.Seconds()))
	if value == "" {
		expires = time.Unix(0, 0) // past: delete the cookie
		// MaxAge < 0 makes Go emit "Max-Age=0" (delete NOW). MaxAge == 0
		// OMITS the attribute, leaving only the 1970 Expires and defeating
		// the client-clock-skew resilience below.
		maxAge = -1
	}
	// Both Expires and Max-Age are sent: RFC 6265 §5.3 gives Max-Age
	// precedence, and it is relative to the client's receipt time — an
	// absolute Expires computed from the SERVER clock is mishandled by a
	// client whose clock runs ahead (unsynced homelab Pi): a "future"
	// expiry can already be in the client's past, so the browser drops
	// the session cookie immediately after a successful login.
	http.SetCookie(w, &http.Cookie{
		Name:     authSessionName,
		Value:    value,
		Path:     "/",
		Domain:   "",
		Expires:  expires,
		MaxAge:   maxAge,
		Secure:   pinSecure || s.cookieSecure(r),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

// forwardedProto returns the rightmost non-empty scheme token across ALL
// X-Forwarded-Proto header lines. HAProxy-style proxies APPEND a new header
// line (or a comma to a shared one) instead of overwriting, so the
// client-controlled value ends up left and the trusted hop's value right —
// the same append semantics ClientIP relies on for X-Forwarded-For.
// r.Header.Get (first line only) reads the CLIENT'S value behind an
// appending proxy, which downgraded the Secure cookie flag and broke the
// CSRF scheme gate.
func forwardedProto(r *http.Request) string {
	vals := r.Header.Values("X-Forwarded-Proto")
	for i := len(vals) - 1; i >= 0; i-- {
		parts := strings.Split(vals[i], ",")
		for j := len(parts) - 1; j >= 0; j-- {
			if p := strings.TrimSpace(parts[j]); p != "" {
				return p
			}
		}
	}
	return ""
}

// cookieSecure reports whether the session cookie should carry the Secure
// flag: always over TLS, and — for a TLS-terminating reverse proxy — when
// the immediate TCP peer is in PULSEMON_TRUSTED_PROXIES and reports the
// original scheme as https. The header is only trusted from a peer we've
// explicitly whitelisted (the same rule ClientIP uses for X-Forwarded-For),
// so a direct attacker cannot spoof it into a Secure cookie (or dodge one).
func (s *Server) cookieSecure(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return s.auth.trustedPeer(peerIP(r)) &&
		strings.EqualFold(forwardedProto(r), "https")
}

// requestScheme reports the EXTERNAL scheme of the request: "https" over
// direct TLS, and — for a TLS-terminating reverse proxy — when the immediate
// TCP peer is in PULSEMON_TRUSTED_PROXIES and reports X-Forwarded-Proto:
// https; "http" otherwise. The Origin CSRF gate compares the browser's
// Origin scheme against this, so an http:// page can never masquerade as the
// https dashboard's own origin (and vice versa). Same trusted-peer rule as
// cookieSecure, so a direct attacker cannot spoof it.
func (s *Server) requestScheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	if s.auth.trustedPeer(peerIP(r)) &&
		strings.EqualFold(forwardedProto(r), "https") {
		return "https"
	}
	return "http"
}
