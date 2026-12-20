// auth_session.go — in-memory session lifecycle: creation, sliding
// renewal, the absolute max age, drops, and the cookie helpers that issue
// sessions. Sessions are deliberately not persisted (see the auth.go header).
package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"log"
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
	// Existence + hash re-check in ONE query, OUTSIDE a.mu: the row must
	// STILL carry the hash the KDF matched. A deleted user has no row, and
	// a delete+recreate mid-KDF passes the generation gates (credGen was
	// deleted back to 0) but not this check — bcrypt's random salt
	// guarantees the new row's hash differs. userHashMatches strictly
	// implies userExists (and fails CLOSED on a read error, the safe
	// direction for a mint), so the separate existence query that used to
	// precede it was a redundant second post-KDF round trip per login
	// The query is live SQLite (ctx-threaded per m14b) and a.mu is
	// taken on every authenticated request in authGate — under write
	// contention (15s busy_timeout) one login would stall the whole API,
	// so it runs with the lock released.
	// History: docs/DECISIONS.md → c2-login-recreate-hash-recheck,
	// m15-hot-path-allocations, m14b-request-context-threading
	if !userHashMatchesQuery(a, ctx, user, matchedHash) {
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
		a.mu.Unlock()     // release before the re-verify
		// One query re-verifies existence AND the matched hash — a
		// recreate landing in this gap passes existence but not the hash.
		if !userHashMatchesQuery(a, ctx, user, matchedHash) {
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
			// prune this user's EXPIRED sessions inline before counting.
			// The opportunistic sweep only runs past 64 sessions, so below
			// that a user's idle-expired entries still counted toward the
			// cap and the "oldest" eviction could take a still-valid
			// session (e.g. a 20-day-old one with a live sliding expiry)
			// while 31 dead newer ones stayed. Same predicate as
			// sweepExpiredSessions / the presentation-time checks.
			if now.After(s.expiry) || now.After(s.created.Add(authSessionMaxAge)) {
				delete(a.sessions, k)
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
	a.sessions[tok] = authSession{user: user, expiry: now.Add(authSessionTTL), created: now, cookieIssued: now, cookieSecure: cookieSecure, passwordHash: matchedHash}
	// A fresh login must not inherit a cached admin verdict: an
	// out-of-band delete+recreate as non-admin within userOKTTL of the
	// old admin's last request would ride the stale true for the whole
	// TTL. The gen bump drops any in-flight IsAdmin write-back too.
	// History: docs/DECISIONS.md -> m9-rotation-hash-binding.
	delete(a.adminCache, user)
	a.adminCacheGen++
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
	for u, e := range a.userOKCache {
		if now.After(e.at.Add(userOKTTL)) {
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
// s.expiry — which SessionUser/SessionUserAndRenewal slide forward on every live
// hit — created is fixed at login, so this is what bounds the total lifetime
// of a continuously-active session. A session past the cap is rejected and
// deleted by the caller even if its sliding expiry is still in the future.
// Caller must hold a.mu.
func (a *AuthState) sessionWithinMaxAge(s authSession) bool {
	return time.Since(s.created) <= authSessionMaxAge
}

// SessionUser returns the username a live session belongs to, validating
// the expiry (deleting the entry if lapsed) so the result is safe to use
// as an authorization check on its own. It re-checks the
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
func (a *AuthState) SessionUser(ctx context.Context, tok string) (string, bool) {
	u, ok, _, _, _ := a.SessionUserAndRenewal(ctx, tok, false)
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
func (a *AuthState) SessionUserAndRenewal(ctx context.Context, tok string, renew bool) (user string, ok, due, pinSecure bool, maxAge time.Duration) {
	a.mu.Lock()
	s, live := a.sessions[tok]
	if !live || !time.Now().Before(s.expiry) || !a.sessionWithinMaxAge(s) {
		if live { // an absent key needs no delete — keep the lock pass to real work
			delete(a.sessions, tok)
		}
		a.mu.Unlock()
		return "", false, false, false, 0
	}
	queried := false
	queriedOK := false
	cachedHash := ""
	// The re-check binds to the HASH, not just existence — an
	// out-of-band delete+recreate or CLI password change (separate
	// process, invisible to this map) passes an existence-only
	// COUNT(*) but always changes the hash (bcrypt's random salt), and
	// the session carries the hash it was MINTED under. A cache entry
	// whose hash no longer matches the session's forces a re-query.
	if e, fresh := a.userOKCache[s.user]; !fresh || time.Since(e.at) >= userOKTTL || e.hash != s.passwordHash {
		a.mu.Unlock()
		nowHash, err := userHashQuery(a, ctx, s.user)
		accountGone := false
		hashMismatch := false
		switch {
		case errors.Is(err, sql.ErrNoRows):
			accountGone = true // out-of-band remove
		case err != nil:
			// Query error keeps the userExists fail-open tradeoff (a
			// DB hiccup must not kill live sessions) and is NOT
			// cached — the next request re-queries.
			// s-session-keep-log-guard: the "keeping session" claim is
			// only true for a LIVE ctx — a dead one rejects below.
			if ctx.Err() == nil {
				log.Printf("auth: account re-check failed for %q (keeping session): %v", s.user, err)
			}
		case nowHash != s.passwordHash:
			hashMismatch = true // delete+recreate or out-of-band password change
		default:
			queriedOK = true
			cachedHash = nowHash
		}
		a.mu.Lock()
		queried = true
		if accountGone || hashMismatch {
			// Missing accounts revoke all sessions; a hash mismatch revokes
			// only stale-hash siblings and preserves the current rotation.
			// History: docs/DECISIONS.md → session-hash-mismatch-scope.
			if accountGone {
				for t, ss := range a.sessions {
					if ss.user == s.user {
						delete(a.sessions, t)
					}
				}
				a.removeGen++
				delete(a.userOKCache, s.user)
				delete(a.credGen, s.user)
			} else {
				for t, ss := range a.sessions {
					if ss.user == s.user && ss.passwordHash != nowHash {
						delete(a.sessions, t)
					}
				}
				if e, ok := a.userOKCache[s.user]; ok && e.hash != nowHash {
					delete(a.userOKCache, s.user)
				}
			}
			delete(a.adminCache, s.user)
			a.adminCacheGen++
			a.mu.Unlock()
			return "", false, false, false, 0
		}
		if ctx.Err() != nil {
			// the request ctx died (client
			// disconnect, or pre-cancelled) and the re-check FAILED
			// OPEN on the resulting read error. That fail-open is a
			// DB-hiccup tradeoff for a LIVE session, not a validation
			// verdict for a dead request: stamping userOKCache (or
			// sliding the session) on it would extend the tradeoff to
			// ordinary client disconnects. Fail THIS request closed —
			// no stamp, no slide, no delete; the next live validation
			// re-queries. The reject arm stays first: a reliable
			// negative (query completed before the cancel landed)
			// still drops the session.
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
	if queried && queriedOK {
		a.userOKCache[s.user] = userOKEntry{at: now, hash: cachedHash}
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
// caller's own (the old keep-session contract let a stolen copy of the
// change-password cookie ride for authSessionMaxAge) — and mints one
// fresh session in the SAME lock pass, returning its token. Generation
// semantics match the password-change drop: removeGen++ aborts in-flight
// existence re-verifies, credGen++ aborts logins that verified the OLD
// hash, and the cache eviction stops a zombie riding it. A token-mint
// failure fails CLOSED: when the hash already changed, no session of the
// user may survive.
//
// expectedHash is the hash SetUserPassword COMMITTED: the mint binds to
// it, not to whatever the row happens to carry at rotation time. An
// out-of-band delete+recreate (separate process — invisible to removeGen)
// landing between the commit and the rotation changes the row's hash;
// the mismatch fails the mint closed instead of minting a 30-day session
// bound to the replacement account's identity.
// History: docs/DECISIONS.md → m11-password-change-session-rotation,
// m-batch-20261214-m4-rotation-generation-gate,
// m9-rotation-hash-binding
func (a *AuthState) RotateUserSessions(username string, cookieSecure bool, genBefore uint64, expectedHash string) (string, error) {
	// The minted session carries the row's CURRENT hash (the renewal
	// binding compares against it). The query runs BEFORE a.mu (no lock
	// across I/O) and doubles as the existence gate (fail-closed).
	newHash, hashErr := userHashQuery(a, context.Background(), username)
	tok, err := newSessionTokenFn()
	if err != nil {
		a.dropUserSessionsExcept(username, "")
		return "", err
	}
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	// Rotation gate (m-8): a removal-generation change (delete/disable —
	// rotations no longer bump it), a failed hash re-read, or a mismatched
	// committed hash drops sessions WITHOUT minting; the abort deletes
	// credGen (NOT ++) so it cannot resurrect what RemoveUser cleaned.
	if hashErr != nil || newHash != expectedHash || a.removeGen != genBefore {
		for t, s := range a.sessions {
			if s.user == username {
				delete(a.sessions, t)
			}
		}
		a.removeGen++
		delete(a.credGen, username)
		delete(a.userOKCache, username)
		return "", errUserChangedMidRotation
	}
	for t, s := range a.sessions {
		if s.user == username {
			delete(a.sessions, t)
		}
	}
	a.sessions[tok] = authSession{user: username, expiry: now.Add(authSessionTTL), created: now, cookieIssued: now, cookieSecure: cookieSecure, passwordHash: newHash}
	// m-8: removeGen is the REMOVAL generation — a rotation must not bump
	// it (unrelated rotations cross-abort); the credGen bump below guards
	// this user. History: docs/DECISIONS.md -> q-rotation-independence.
	a.credGen[username]++
	delete(a.userOKCache, username)
	return tok, nil
}

// removeGenSnapshot captures the removal generation for the rotation
// gate: the handler reads it BEFORE SetUserPassword commits, so a
// delete/disable landing during the rotation aborts the mint instead of
// returning a live session for a user that no longer exists.
func (a *AuthState) removeGenSnapshot() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.removeGen
}

// SessionCookieSecure reports the session's mint-time Secure pin (false
// when the token is gone). The password-change handler preserves it
// across the rotation; the renewal path reads the same field.
func (a *AuthState) SessionCookieSecure(tok string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[tok]
	return ok && s.cookieSecure
}

// newSessionTokenFn is the token-mint seam (tests force a mint failure to
// pin RotateUserSessions' fail-closed path through the handler).
var newSessionTokenFn = newSessionToken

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
// session-cookie RENEWALS pass the renewal-capped lifetime so a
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
