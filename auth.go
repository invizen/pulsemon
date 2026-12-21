package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"pulsemon/internal/store"

	"golang.org/x/crypto/bcrypt"
)

// Authentication: the users table is the single source of truth for who may
// log in; sessions are in-memory (a restart logs everyone out) and only
// /api/auth/{status,login,logout} and the first-user bootstrap
// (POST /api/auth/users on a fresh install) are unauthenticated.
//
// Invariants:
//   - the last user cannot be removed, only disabled; the CLI
//     (pulsemon auth-user) is the out-of-band recovery path and bypasses the
//     login throttle.
//   - the in-memory throttle resets on restart by design: the threat model
//     is a LAN brute-forcer, and the only way to reset a lockout is a
//     process restart, which already implies host access.
//   - auth-off installs are a trusted-LAN single-operator mode: requireAdmin
//     stands down and the dashboard is fully open.
const (
	authSessionName = "pulsemon_session"
	// authSessionTTL is the SLIDING inactivity window: a session lapses if it
	// goes unused for this long. SessionUser and SessionUserAndRenewal move
	// expiry
	// forward on every live hit, so an active operator stays logged in while
	// an idle session dies after a week. It is deliberately SHORTER than
	// authSessionMaxAge (see below): with the two equal the sliding machinery
	// was a no-op and every session died exactly 30 days after login.
	authSessionTTL = 7 * 24 * time.Hour
	// authSessionMaxAge is the ABSOLUTE session lifetime from login, independent
	// of activity: a sliding TTL alone would let a continuously-active (or
	// periodically-replayed stolen) cookie never lapse. Sliding 7-day, absolute
	// 30-day; the gate's renewal check keeps an active cookie ≥ half the
	// TTL from expiring on the browser side.
	authSessionMaxAge = 30 * 24 * time.Hour
	bcryptCost        = bcrypt.DefaultCost
	minPasswordLen    = 8
	maxUsernameLen    = 32

	// Per-IP login throttle: up to loginFailMax failures in a rolling
	// loginFailWindow, then locked for loginLockout. In-memory only by design —
	// the threat model is "don't let an attacker spray passwords", and the only
	// way to reset a lockout is a process restart, which already means host
	// access.
	loginFailMax    = 7
	loginFailWindow = 60 * time.Second
	loginLockout    = 5 * time.Minute
	// loginSlowDown is a constant-time-ish delay applied to every rejected
	// login (401) so the response time doesn't depend on which path ran, and
	// an online attacker gets at most ~5 guesses/second per IP.
	loginSlowDown = 200 * time.Millisecond

	// Second, SLOWER per-username limit: the 60s window only catches bursts
	// (6 guesses/min runs forever under it), so the hourly budget caps a single
	// account's total failed checks, then locks it for loginHourLockout.
	// Persists across rolling lockouts; known-good (account, IP) pairs are
	// exempt; success clears it.
	loginHourFailMax = 30
	loginHourWindow  = time.Hour
	loginHourLockout = time.Hour

	// knownGoodTTL bounds how long a previously-successful IP bucket stays
	// exempt from the per-username lockout. It matches the session's ABSOLUTE
	// cap (authSessionMaxAge), not the sliding idle TTL: a session can stay
	// valid up to max-age if active, so the operator's IP must stay exempt for
	// that whole window, not just the 7-day idle period. An IP that hasn't
	// logged in in a month expires (and is recoverable via the CLI — see the
	// file header).
	knownGoodTTL = authSessionMaxAge

	// enabledTTL bounds how long the "is auth enabled?" (user count > 0)
	// cache is trusted before re-reading the DB. In-app user mutations
	// refresh it immediately (the dashboard is never stale); this only caps
	// how long an OUT-OF-BAND `pulsemon auth-user add/remove` waits before
	// the gate notices. 2s is far below any human-perceptible gap and keeps
	// the SELECT COUNT(*) off the per-request hot path.
	enabledTTL = 2 * time.Second
)

// knownGoodRevokeFails: failed credential checks from an exempt
// (username, bucket) pair that REVOKE its knownGood exemption. Without the
// revocation a bucket-sharer (NAT / Docker bridge / VPN gateway collapses
// clients into one throttleKey bucket) rides the 30-day exemption and paces
// 6 guesses / 61s under the per-IP 7/60s cap — ~8,500 guesses/day — past
// the account's hourly budget, which password_blocklist assumes is the
// binding cap. A success re-mints the exemption and resets the count. A
// var so tests can shrink it.
var knownGoodRevokeFails = 10

// usernameRe: starts with a letter, then letters/digits/._- . Stored
// lowercase; the UNIQUE constraint is on the lower-cased column value.
var usernameRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9._-]*$`)

// dummyBcryptHash is the unknown-user KDF equalizer: a well-formed hash
// built ONCE at init at bcryptCost, so unknown-user and wrong-password
// VerifyUser paths take the same time (no username-enumeration oracle).
// Invariants: the cost stays tied to bcryptCost (a fixed cost re-opens the
// oracle if the cost is ever raised), and the embedded body is the canonical
// public bcrypt test vector — its shape and cost matter, nothing ever
// authenticates against it. Never paste a real account's hash here.
var dummyBcryptHash = []byte(fmt.Sprintf("$2a$%02d$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy", bcryptCost))

// acquireBcryptSem blocks until a KDF slot frees up or ctx is canceled.
// Returns false (no slot taken) when ctx completes first — the caller must
// then skip the KDF entirely. The semaphore (a.bcryptSem) bounds CONCURRENT
// bcrypt KDFs to the process CPU budget — GOMAXPROCS-derived (cgroup-aware,
// unlike NumCPU which counts host cores) — so a multi-IP burst cannot drive
// more parallel KDFs than the container is allowed. Blocking (it queues,
// never rejects)
// so under attack the operator's login waits for a free core instead of
// 429ing — the exact regression a select/default variant would cause. Both
// KDF flavors go through it (verify + generate; setup mode is an
// unauthenticated surface). The select makes the wait cancellable: a
// multi-IP burst whose clients time out no longer parks handlers on the
// semaphore (and burns CPU on the queued KDFs) after the flood stops.
func (a *AuthState) acquireBcryptSem(ctx context.Context) bool {
	// An ALREADY-cancelled ctx must never take a free slot: Go's select
	// picks pseudo-randomly when both cases are ready, so ~50% of
	// disconnected clients would acquire and pay a full dummy KDF
	// (kdfRan=true → no throttle refund) for a request nobody waits for.
	// History: docs/DECISIONS.md -> m-batch-20261214-minor-m1-ctx-first.
	if ctx.Err() != nil {
		return false
	}
	select {
	case a.bcryptSem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (a *AuthState) releaseBcryptSem() { <-a.bcryptSem }

type authSession struct {
	user   string
	expiry time.Time
	// created is the login time, kept for the absolute authSessionMaxAge cap.
	// Unlike expiry — which SessionUser/SessionUserAndRenewal slide forward on every
	// live hit — created is fixed at login and never moved, so it bounds the
	// total lifetime of a continuously-active session. The sliding TTL alone
	// can't do that: activity keeps pushing expiry out, so without this field
	// an always-open tab (or a periodically-used stolen cookie) never lapses.
	created time.Time
	// cookieIssued is when the browser cookie for this session was last
	// (re)issued. The cookie carries a fixed Max-Age=authSessionTTL set at
	// login, so without re-issuance the browser deletes it exactly TTL
	// after login even though SessionUser slides the in-memory expiry on
	// every use — the sliding-session design was defeated by the cookie's
	// fixed expiry. authGate re-issues the
	// same token once the cookie ages past half the TTL, keeping an
	// active user's cookie ahead of its browser-side expiry.
	cookieIssued time.Time
	// cookieSecure pins the Secure decision made when the session was
	// minted: renewals re-issue the cookie on a
	// LATER request, whose HTTPS-ness may differ (a TLS-terminating proxy
	// that misses X-Forwarded-Proto on one hop would re-issue the same
	// token WITHOUT Secure — downgrading the very protection the login
	// applied). A Secure-minted session stays Secure through every
	// renewal; the pin only ever ratchets UP (a non-secure mint plus an
	// https renewal still sets Secure for that response).
	cookieSecure bool
	// passwordHash is the users.password_hash this session was MINTED
	// under (docs/DECISIONS.md -> m-batch-20261214-m3-session-hash-binding).
	// Session validation compares it against the row's
	// CURRENT hash: an out-of-band delete+recreate or CLI password
	// change (separate process) passes an existence-only re-check but
	// always changes the hash (bcrypt's random salt), so the mismatch
	// revokes the session. Sessions minted before this field existed
	// carry "" and are rejected on the first renewal — a deliberate
	// fail-closed upgrade (one re-login).
	passwordHash string
}

type rotationState struct {
	active     int
	removedGen uint64
}

type AuthState struct {
	db *store.Store

	// nextSweepSessions rate-limits the session-map GC (see
	// sweepExpiredSessions / CreateSession).
	// Guarded by a.mu.
	nextSweepSessions time.Time

	// userCountFn is the count source Enabled() reads through. Defaults to
	// db.UserCount; a test may substitute a counting stub to prove the cache
	// actually stops the per-request query. Guarded by enabledMu.
	userCountFn func() (int, error)

	mu sync.Mutex
	// latchMu guards the one-time bootstrapped latch transition so
	// refreshEnabledNow completes before the flag is visible — the
	// old Swap-then-refresh order let healthz read a torn
	// (Bootstrapped, stale-Enabled) pair. See the Bootstrapped()
	// comment for the DECISIONS citation.
	latchMu  sync.Mutex
	sessions map[string]authSession // session token → owner + expiry

	// removeGen: monotonic counter bumped in dropUserSessions under mu
	// — CreateSession runs its live userExists query OUTSIDE mu and
	// re-verifies when this changes mid-query (catches a concurrent
	// RemoveUser). Guarded by mu.
	removeGen uint64

	// credGen: per-username credential generation, bumped under mu in
	// dropUserSessionsExcept (a password change). CreateSession captures it
	// before the KDF and aborts a mint if it changed (the verified password
	// is stale). Per-user (not global) so a password change for one account
	// doesn't abort a concurrent login for another. Bounded by the user
	// count; entries are deleted on RemoveUser/Disable. Guarded by mu.
	credGen map[string]uint64

	// credGenSeq is the monotonic source for credGen values and the
	// per-user generation used by in-flight rotations. It survives
	// Disable's map reset. Guarded by mu.
	credGenSeq uint64

	// rotations tracks only active rotations. Each entry carries the
	// per-user removal generation captured at rotation start; entries are
	// deleted when the last rotation finishes, so deleted users leave no
	// tombstones behind. Guarded by mu.
	rotations map[string]*rotationState

	// userOKCache: username → last account-liveness answer (see
	// userOKEntry and userOKTTL). Guarded by mu. Sessions are in-memory,
	// so an out-of-band `pulsemon auth-user remove` (a separate process
	// with its own AuthState) cannot touch this map — session validation
	// therefore re-checks the users table at most once per userOKTTL per
	// user. Populated only by validation, never by CreateSession: a
	// freshly minted session gets a LIVE check on first use (the
	// login/remove race).
	userOKCache map[string]userOKEntry

	// adminCache: username → last IsAdmin answer + when it was read
	// (see userOKTTL). Guarded by mu. Caches BOTH answers: non-admins are
	// the steady state (viewer accounts 403 on every admin route), so a
	// positives-only cache would leave the common path uncached — the
	// point is zero DB queries per admin-gated request in steady state.
	// A read error is NOT cached (IsAdmin fails closed). In-app user
	// mutations (AddUser/RemoveUser/Disable) clear it via
	// refreshEnabledNow so a last-admin promotion is visible on the very
	// next request; the TTL bounds out-of-band CLI changes.
	adminCache map[string]adminEntry
	// adminCacheGen counts clears; an in-flight IsAdmin write-back that
	// spans a clear is dropped instead of reviving a stale answer.
	adminCacheGen uint64

	// enabledCache: whether auth is enabled (user count > 0), memoized for
	// enabledTTL so the 5s dashboard poll doesn't pay a SELECT COUNT(*) on
	// every request. enabledAt is zero until the first read; in-app user
	// mutations call refreshEnabledNow to invalidate it instantly.
	enabledMu sync.Mutex
	enabled   bool
	enabledAt time.Time

	// enabledFast/enabledAtFast: lock-free mirrors of the two fields above
	// (the gate calls Enabled() 3× per admin request). Written only under
	// enabledMu via setEnabledLocked, read atomically in Enabled()'s fast
	// path.
	enabledFast   atomic.Bool
	enabledAtFast atomic.Int64

	// bootstrapped: one-way ratchet — true once this install has ever had an
	// account (settings auth_bootstrapped=1, set by AddUser and never cleared,
	// including when the operator later disables auth). The flag never goes
	// back to false, so caching only the TRUE value stays correct even for an
	// out-of-band `pulsemon auth-user add` (a separate process that writes the
	// setting without touching this AuthState): the latch only ratchets
	// false→true, and a not-yet-latched read always re-queries, so it picks up
	// the CLI's write on the next call. atomic so the per-request auth gate
	// reads it lock-free.
	bootstrapped atomic.Bool

	// bootstrappedFn is the read source Bootstrapped() uses. Defaults to
	// db.GetSetting("auth_bootstrapped"); a test may substitute a counting
	// stub to prove the latch stops the per-request query.
	bootstrappedFn func() string

	// loginThrottle: per-client-IP login failure accounting. Keyed by the
	// request's source IP as resolved by ClientIP — the TCP peer by default,
	// or the first X-Forwarded-For entry ONLY when the immediate TCP peer is
	// inside a trusted-proxy CIDR (PULSEMON_TRUSTED_PROXIES) — so a reverse-
	// proxied install still attributes attempts to the real client. An
	// untrusted peer's XFF header is ignored, so it can't be rotated to dodge
	// the throttle. failAt holds the timestamps of recent failed attempts;
	// lockUntil holds the time at which the IP is released from lockout.
	loginThrottle struct {
		sync.Mutex
		// fails entries carry the ATTEMPTED username: a success clears
		// only that username's failures (loginSuccess), so one account's
		// valid login on a shared bucket cannot reset another account's
		// failure debt (the bucket-sharer per-IP lockout bypass).
		fails   map[string][]ipFail
		lockout map[string]time.Time
		// userFails / userLock are a PER-USERNAME layer on top of the per-IP
		// maps: the per-IP throttle is keyed by source address,
		// so a multi-IP attacker (an IPv6 /48 is 65k distinct /64 buckets)
		// hammering ONE account never exhausts any single IP's budget. The
		// per-username counter accumulates failures for that account across
		// ALL sources and locks the account out at the same loginFailMax /
		// loginFailWindow / loginLockout cadence. Only a failed credential
		// check increments it (a success clears it via clearUserFail), so an
		// operator who typos once from two devices doesn't self-lock.
		userFails map[string][]time.Time
		userLock  map[string]time.Time
		// userHour: the per-username HOURLY budget (loginHourFailMax). The
		// rolling userFails window only catches bursts; userHour caps the
		// account's total failed checks per hour so a paced multi-IP attack
		// can't stay under the 60s threshold indefinitely. It PERSISTS across
		// rolling lockouts (a rolling expiry wipes userFails, not userHour)
		// and self-resets by wall clock once the window elapses. The key
		// space is attacker-chosen (unknown names are counted —
		// userfails-unknown-names), so it is swept with userFails
		// (sweepThrottle) and wiped with the per-username hard cap.
		// userfails-unknown-names.
		userHour map[string]*userHourBudget
		// knownGood: (username, IP bucket) → last successful login. A
		// previously-successful (account, client) pair is EXEMPT from the
		// per-username lockout, scoped to the account (a success by another account
		// on the same IP does not exempt this one). Bounded by sweepThrottle.
		knownGood map[string]time.Time
		// knownGoodFails: (username, IP bucket) → failed credential checks
		// since the knownGood exemption was (re-)minted. At
		// knownGoodRevokeFails the exemption is revoked — a bucket-sharer
		// must not pace around the account's hourly budget for the full
		// knownGoodTTL (see knownGoodRevokeFails). Bounded by knownGood's
		// key space; reset on re-mint, swept/purged with knownGood.
		knownGoodFails map[string]int
		// nextSweep rate-limits the O(n) map GC to once per throttleSweepInterval:
		// a spray keeps every entry in-window, so a per-call sweep prunes nothing at
		// O(n) cost. The sweep/wipe trigger watches ALL THREE maps — userFails is
		// keyed by arbitrary request usernames, so a small IP pool rotating names
		// grows it while the per-IP map stays tiny.
		nextSweep time.Time
	}

	// trustedProxies: CIDRs of immediate TCP peers whose X-Forwarded-For is
	// trusted for rate-limiting. Loaded from PULSEMON_TRUSTED_PROXIES at
	// construction; empty (the default) means the header is never trusted.
	trustedProxies []*net.IPNet

	// bcryptSem bounds concurrent bcrypt KDFs to the process CPU budget
	// (GOMAXPROCS-derived, cgroup-aware — see acquireBcryptSem). Per-instance:
	// the server constructs exactly one AuthState, so the bound is process-wide
	// in production; a test's instance is isolated, which is what the
	// saturating tests want.
	bcryptSem chan struct{}
}

func NewAuthState(db *store.Store) *AuthState {
	a := &AuthState{
		db:          db,
		sessions:    map[string]authSession{},
		userOKCache: map[string]userOKEntry{},
		adminCache:  map[string]adminEntry{},
		credGen:     map[string]uint64{},
		rotations:   map[string]*rotationState{},
		// GOMAXPROCS not NumCPU: cgroup-aware, so a CPU-quota'd container
		// sizes the cap to its quota. History: docs/DECISIONS.md → m2-bcryptsem-cpubudget.
		bcryptSem: make(chan struct{}, max(1, runtime.GOMAXPROCS(0)-1)),
	}
	a.trustedProxies = parseTrustedProxies(os.Getenv("PULSEMON_TRUSTED_PROXIES"))
	return a
}

// userOKTTL bounds how long a confirmed "account exists" answer is reused
// by session validation (see SessionUser/ValidSession). It matches
// enabledTTL: an out-of-band `pulsemon auth-user remove` is a separate
// process that cannot touch this process's in-memory session map, so a
// removed user's sessions die within this window instead of living out
// their 30-day TTL. It also bounds the IsAdmin answer cache (adminCache).
const userOKTTL = 2 * time.Second

// adminEntry is one cached IsAdmin answer (see AuthState.adminCache).
type adminEntry struct {
	at    time.Time
	admin bool
}

// userOKEntry is one cached account-liveness answer: `at` is when the
// check ran and `hash` is the password_hash the users row carried then.
// Session validation compares the cached/queried hash against the
// session's MINT-TIME hash (docs/DECISIONS.md ->
// m-batch-20261214-m3-session-hash-binding): existence alone passes a
// delete+recreate
// (COUNT(*) = 1), and the CLI runs in a separate process that cannot
// touch the session map — so this hash is the only revocation path for
// out-of-band account changes.
type userOKEntry struct {
	at   time.Time
	hash string
}

// userExists reports whether the account exists in the users table — the
// cross-process source of truth for session validity. A read error is
// treated as "exists" (fail open for the session): a transient DB hiccup
// must not log the operator out, the same tradeoff Enabled() makes.
// ctx threads the caller's request context — a cancelled client
// fails the query into this same fail-open branch (a disconnect must not
// mint-or-kill decisions differently than a hiccup).
func (a *AuthState) userExists(ctx context.Context, username string) bool {
	var n int
	if err := a.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE username = ?", username).Scan(&n); err != nil {
		log.Printf("auth: user existence check failed for %q (keeping session): %v", username, err)
		return true
	}
	return n > 0
}

// userExistsQuery is the live users-table existence check — kept as the
// mint-path canary (TestCreateSessionOneQueryPerLogin asserts the mint path
// never regresses to an existence query) and as a test seam (a var so
// tests can stub it to prove the lock is free while the query runs).
// Session validation moved to userHashQuery (docs/DECISIONS.md ->
// m-batch-20261214-m3-session-hash-binding): existence alone cannot
// see a delete+recreate.
var userExistsQuery = func(a *AuthState, ctx context.Context, username string) bool { return a.userExists(ctx, username) }

// userHashQuery returns the password_hash the users row carries NOW
// (sql.ErrNoRows when the row is gone) — the out-of-lock seam session
// validation runs (IsPattern — no lock held across I/O; same stubbing
// contract as userExistsQuery). The renewal check compares this
// against the session's mint-time hash, so an out-of-band delete+recreate
// or CLI password change revokes live sessions instead of passing the
// old existence-only COUNT(*).
var userHashQuery = func(a *AuthState, ctx context.Context, username string) (string, error) {
	var h string
	err := a.db.QueryRowContext(ctx, "SELECT password_hash FROM users WHERE username = ?", username).Scan(&h)
	return h, err
}

// userHashMatches reports whether the users row STILL carries the EXACT
// password_hash the login KDF matched — the post-KDF hash re-check. A
// delete+recreate (in-band or out-of-band via the CLI, same password or
// not) always yields a different hash (bcrypt's random salt), so a
// mismatch means the verified credentials belong to a dead account
// instance. A read error fails CLOSED here — unlike userExists, whose
// fail-open keeps live sessions alive: a login is retryable, and minting
// on a row that cannot be verified is the escalation this prevents.
// History: docs/DECISIONS.md → c2-login-recreate-hash-recheck
// ctx threads the request context; a cancelled client fails the
// re-check CLOSED (a login is retryable — minting on an unverifiable row
// is the escalation this prevents, cancel or not).
func (a *AuthState) userHashMatches(ctx context.Context, username, passwordHash string) bool {
	var n int
	if err := a.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE username = ? AND password_hash = ?", username, passwordHash).Scan(&n); err != nil {
		log.Printf("auth: hash re-check failed for %q (rejecting mint): %v", username, err)
		return false
	}
	return n > 0
}

// userHashMatchesQuery is the out-of-lock seam for userHashMatches — the
// same stubbing contract as userExistsQuery (no lock held across I/O).
var userHashMatchesQuery = func(a *AuthState, ctx context.Context, username, passwordHash string) bool {
	return a.userHashMatches(ctx, username, passwordHash)
}

// Enabled reports whether at least one user exists, memoized for enabledTTL
// so the 5s dashboard poll doesn't pay a SELECT COUNT(*) per request.
// In-app mutations call refreshEnabledNow (never stale in-app); out-of-band
// CLI changes are honored within enabledTTL. The count-and-fallback rules
// live in refreshEnabledLocked; the atomic mirror is the lock-free fast
// path, and the mutex path is double-checked (a queued waiter refreshed).
func (a *AuthState) Enabled() bool {
	if at := a.enabledAtFast.Load(); at != 0 {
		// guard the wall-clock diff against a backward NTP step — a
		// negative diff would pin the cached state for delta+TTL and hide
		// CLI auth-user changes on RTC-less SBCs.
		diff := time.Now().UnixNano() - at
		if diff >= 0 && diff < enabledTTL.Nanoseconds() {
			return a.enabledFast.Load()
		}
	}
	a.enabledMu.Lock()
	defer a.enabledMu.Unlock()
	// Double-check: a queued waiter may have refreshed while we waited
	// on the mutex (N concurrent misses would run N COUNT(*)s).
	if time.Since(a.enabledAt) < enabledTTL {
		return a.enabled
	}
	a.refreshEnabledLocked()
	return a.enabled
}

// refreshEnabledLocked re-reads the user count and updates the Enabled()
// cache. The caller holds enabledMu. On a COUNT error the LAST KNOWN value
// is kept (a transient "database is locked" must not read as "auth
// disabled"); if there is no last known value yet (first-ever read) the gate
// fails CLOSED — enabled — so a DB hiccup can never open the dashboard.
func (a *AuthState) refreshEnabledLocked() {
	fn := a.userCountFn
	if fn == nil {
		fn = a.db.UserCount
	}
	n, err := fn()
	if err != nil {
		log.Printf("auth: user count failed (keeping previous state): %v", err)
		if a.enabledAt.IsZero() {
			a.setEnabledLocked(true, time.Now()) // never read: fail closed
		} else {
			// refresh the TTL on a sustained error so the re-query is
			// rate-limited to once per enabledTTL instead of every call. The
			// last-known value is kept (a DB hiccup must not open the dashboard).
			a.setEnabledLocked(a.enabled, time.Now())
		}
		return
	}
	a.setEnabledLocked(n > 0, time.Now())
}

// setEnabledLocked records the enabled state and its lock-free mirror; the
// caller holds enabledMu (the only writer, so the mirror can't desync).
func (a *AuthState) setEnabledLocked(v bool, at time.Time) {
	a.enabled = v
	a.enabledAt = at
	a.enabledFast.Store(v)
	a.enabledAtFast.Store(at.UnixNano())
}

// refreshEnabledNow re-reads the user count and updates the Enabled() cache
// immediately; called by the in-app user mutations (AddUser/RemoveUser/
// Disable). It also clears adminCache — these same sites are the only
// in-app places an admin flag changes (bootstrap create, last-admin
// promotion); without the clear a promoted user's cached 'non-admin' 403s
// for up to userOKTTL.
func (a *AuthState) refreshEnabledNow() {
	a.mu.Lock()
	a.adminCache = map[string]adminEntry{}
	a.adminCacheGen++
	a.mu.Unlock()
	a.enabledMu.Lock()
	defer a.enabledMu.Unlock()
	a.refreshEnabledLocked()
}

// EnabledNow force-refreshes the Enabled() cache (bypassing the TTL) and
// returns the fresh value. The gate calls it in the (Enabled=false,
// Bootstrapped=true) branch before treating that pair as "operator
// disabled auth": the CLI first-user add commits the user row and the
// bootstrapped flag together, so a stale 'false' can outlive the commit
// by up to enabledTTL, and only a fresh count tells a real auth-off state
// from that torn window. Unlike refreshEnabledNow it does NOT clear
// adminCache — a gate read is not a mutation site, and clearing on every
// read in the (rare, deliberately open) auth-off state would trash the
// admin TTL cache for no gain.
func (a *AuthState) EnabledNow() bool {
	a.enabledMu.Lock()
	defer a.enabledMu.Unlock()
	a.refreshEnabledLocked()
	return a.enabled
}

// UserCount/CRUD live on *store.Store (internal/store); AuthState adds the password
// hashing, validation, and session bookkeeping on top.
var (
	errUsernameInvalid = fmt.Errorf("username must start with a letter and contain only letters, digits, . _ - (max %d)", maxUsernameLen)
	errPasswordWeak    = fmt.Errorf("password must be at least %d characters", minPasswordLen)
	// errPasswordTooLong: bcrypt rejects inputs over 72 bytes
	// (ErrPasswordTooLong) — pre-check it so create maps to a 400 instead of
	// a 500 and change-password returns our text, not the library's
	errPasswordTooLong = fmt.Errorf("password exceeds 72 bytes")
	// errPasswordCommon: the password is one of the most common passwords
	// (see isCommonPassword). Rejected at creation so an internet-reachable
	// install can't be a free password-cracking target — the 8-char minimum
	// alone still admits "password" and "qwerty123", the first entries of any
	// cracking list. Maps to a 400 (a client error, not a 500).
	errPasswordCommon = fmt.Errorf("password is too common — choose one not in the most-used passwords list")
	// errUserChangedMidRotation: the account died (or the removal
	// generation moved) between the handler's capture and the rotation's
	// lock — the rotation aborts WITHOUT minting. The handler's error
	// path clears the cookie; the user re-authenticates.
	errUserChangedMidRotation = fmt.Errorf("user changed during password rotation")
	// errUserExists is the ONLY db error AddUser maps to a user-facing
	// message; every other db failure propagates as a raw error so the
	// handler can 500 it (respondInternal) instead of misreporting it as
	// a duplicate.
	errUserExists = fmt.Errorf("user already exists")
	// errBootstrapped: a concurrent unauthenticated first-user creation
	// won the setup-mode bootstrap. The handler
	// maps it to 409 — the install is no longer fresh, the account
	// already exists.
	errBootstrapped = fmt.Errorf("an account already exists — this install is set up")
	// errBootstrappedEarly wraps errBootstrapped for the pre-bcrypt count
	// check: the caller paid NO KDF cost, so the setup throttle refunds the
	// attempt (a claimed install must not lockout-accumulate the operator's
	// IP for ordinary traffic). errors.Is(errBootstrapped) stays true so
	// the 409 mapping is unchanged.
	errBootstrappedEarly = fmt.Errorf("%w (pre-check)", errBootstrapped)
)

// setupNoKDF reports whether a setup-mode rejection paid NO bcrypt KDF cost
// the cheap validation sentinels, the early bootstrap pre-check, and a
// client that left while QUEUED on bcryptSem. In-tx race loss and db
// failures DID pay the KDF (bcrypt runs to completion and ignores ctx) and
// are NOT refunded: a disconnect mid-KDF must not buy a free retry (it would
// hand a scripted attacker an unbounded per-IP guessing channel).
func setupNoKDF(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, errBootstrappedEarly) || errors.Is(err, errUsernameInvalid) ||
		errors.Is(err, errPasswordWeak) || errors.Is(err, errPasswordTooLong) ||
		errors.Is(err, errPasswordCommon)
}

func validUsername(u string) bool {
	return u != "" && len(u) <= maxUsernameLen && usernameRe.MatchString(u)
}

// validateNewUser holds the STRUCTURAL checks a new account must pass
// before any KDF runs. AddUserMode calls it; handleAuthUsers calls it
// BEFORE reauthCurrentPassword so a structurally invalid new account
// (short, >72 bytes, blocklisted, bad username) never pays the reauth
// bcrypt. Single source of truth — no drift between the two.
// History: docs/DECISIONS.md -> m-batch-20261214-minor-m7-validate-first.
func validateNewUser(username, password string) error {
	username = strings.ToLower(username)
	if !validUsername(username) {
		return errUsernameInvalid
	}
	// count runes, not UTF-8 bytes — a 7-rune multibyte password is
	// weak even though it's > 7 bytes.
	if utf8.RuneCountInString(password) < minPasswordLen {
		return errPasswordWeak
	}
	if strings.TrimSpace(password) == "" {
		return errPasswordWeak
	}
	if len(password) > 72 { // bcrypt input limit
		return errPasswordTooLong
	}
	// Reject the most common passwords at creation: the 8-char minimum alone
	// still admits "password" and "qwerty123", the first entries of any
	// cracking list. A set lookup (isCommonPassword) — cheap, before the
	// bcrypt KDF, so it costs the unauthenticated setup surface nothing. The
	// operator can always pick a password outside the list (it's the top-N
	// offenders, not all of password space); the hourly login budget is the
	// binding runtime cap for accounts that do exist.
	if isCommonPassword(password) {
		return errPasswordCommon
	}
	return nil
}

// AddUser validates and creates an account; the first AddUser enables
// authentication. Check-and-create runs in ONE BEGIN IMMEDIATE transaction:
// on a fresh install the bootstrap POST is unauthenticated and LAN-open, so
// with a DEFERRED begin every concurrent first-user POST reads
// user_count=0 first — N racers, N "first" accounts. BEGIN IMMEDIATE
// serializes the writers: the winner commits the account and the
// auth_bootstrapped flag in the SAME tx; losers get errBootstrapped (409).
// In-app adds keep the normal path (duplicate → errUserExists 400).
func (a *AuthState) AddUser(ctx context.Context, username, password string) error {
	// In-app / CLI add: the user table may already be populated; a
	// duplicate username is the expected client error (400).
	return a.AddUserMode(ctx, username, password, false)
}

// AddUserMode is AddUser with the setup-mode flag explicit. setupMode=true
// means the caller came through the fresh-install gate: ONLY the first
// account may be created, and the check runs INSIDE the ImmediateTx on the
// serialized connection — the gate's Enabled() is TTL-cached, so N
// concurrent setup POSTs all pass the gate and only the in-tx user_count
// distinguishes winner from losers.
func (a *AuthState) AddUserMode(ctx context.Context, username, password string, setupMode bool) error {
	username = strings.ToLower(username)
	if err := validateNewUser(username, password); err != nil {
		return err
	}
	if setupMode {
		// Cheap pre-check BEFORE paying bcrypt: setup mode is
		// single-shot, so with any account already present this request
		// is guaranteed to lose the in-tx bootstrap check below. Without
		// it, unauthenticated setup mode is an unlimited bcrypt-CPU
		// endpoint. The authoritative check stays in
		// the tx (a pre-check alone cannot close the race); a failed
		// count just falls through to it.
		if n, err := a.db.UserCount(); err == nil && n > 0 {
			return errBootstrappedEarly
		}
	}
	// Same bcrypt semaphore as VerifyUser: setup
	// mode is an unauthenticated surface, so without the cap concurrent
	// bootstrap POSTs would run as many parallel KDFs as the box has cores.
	// A canceled ctx (client gone) skips the KDF — it never ran, so the
	// caller's throttle refund logic treats it as a no-KDF rejection.
	if !a.acquireBcryptSem(ctx) {
		return ctx.Err()
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	a.releaseBcryptSem()
	if err != nil {
		return err
	}
	// A FRESH context for the tx itself: the request ctx is only the
	// KDF-skip signal above; the (millisecond) tx runs to completion so
	// a mid-tx disconnect can't leave a half-committed bootstrap.
	txCtx := context.Background()
	err = a.db.ImmediateTx(txCtx, func(c *sql.Conn) error {
		var n int
		if err := c.QueryRowContext(txCtx, "SELECT COUNT(*) FROM users").Scan(&n); err != nil {
			return err
		}
		if n > 0 && setupMode {
			// Setup mode is single-shot: an account already exists (the
			// winner of this race committed before our serialized BEGIN
			// took its snapshot). 409, not 400 — the client's own
			// username was fine, the install just isn't fresh anymore.
			return errBootstrapped
		}
		if setupMode {
			// Bootstrapped() reads the flag via GetSetting, which
			// swallows transient DB errors and returns "" — so a flaky
			// read opens the setup gate on an intentionally-disabled
			// install (0 users, auth_bootstrapped='1'). Re-check the flag
			// INSIDE the tx, failing closed: a non-ErrNoRows read error
			// returns (no bootstrap on an unknown state), and '1' refuses
			// the re-bootstrap. The user_count check above is not enough
			// because a disabled install has 0 users by design.
			var bs string
			if err := c.QueryRowContext(txCtx,
				"SELECT value FROM settings WHERE setting_key = 'auth_bootstrapped'").Scan(&bs); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if bs == "1" {
				return errBootstrapped
			}
		}
		admin := 0
		if n == 0 {
			admin = 1 // first account = the admin (the account panel is admin-gated)
		}
		if _, err := c.ExecContext(txCtx,
			"INSERT INTO users (username, password_hash, created_at, is_admin) VALUES (?, ?, ?, ?)",
			username, string(hash), store.Now(), admin); err != nil {
			// Only a UNIQUE-constraint violation (by result code) means
			// "account exists" — any other db failure must surface as a
			// 500, not be misreported as a duplicate.
			if isUniqueConstraintErr(err) {
				if n == 0 {
					// Lost the bootstrap race to a concurrent first user
					// that committed between our BEGIN and our INSERT.
					return errBootstrapped
				}
				return errUserExists
			}
			return err
		}
		if n == 0 {
			// First account: mark the install bootstrapped atomically
			// (see the function comment for why the flag must commit with
			// the user row).
			if _, err := c.ExecContext(txCtx,
				"INSERT OR REPLACE INTO settings (setting_key, value, updated_at) VALUES ('auth_bootstrapped', '1', ?)",
				store.Now()); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// monotonic credGen — a recreated username never reuses the
	// generation (0) an in-flight login captured pre-recreate, so the
	// post-KDF gate aborts even before the hash re-check runs.
	a.mu.Lock()
	a.credGenSeq++
	a.credGen[username] = a.credGenSeq
	if st := a.rotations[username]; st != nil {
		st.removedGen = a.credGenSeq
	}
	a.mu.Unlock()
	a.refreshEnabledNow() // first user enables auth — don't wait for the TTL
	log.Println("Dashboard user added: " + username)
	return nil
}

// Bootstrapped reports whether this install has ever had an account
// (settings row auth_bootstrapped=1, set by AddUser, never cleared —
// including after auth is later disabled). The gate uses it to pick between
// the two zero-user states: fresh install → bootstrap-only surface;
// intentionally disabled → fully open. The answer latches: once a read sees
// '1', later calls return true without touching SQLite; a not-yet-latched
// read re-queries, so an out-of-band CLI add is picked up on the next call.
func (a *AuthState) Bootstrapped() bool {
	if a.bootstrapped.Load() {
		return true
	}
	// The latch transition is mutex-guarded: refreshEnabledNow must
	// COMPLETE before the flag becomes visible — a concurrent
	// healthz/gate seeing (Bootstrapped=true, Enabled=stale-false)
	// leaks Version unauthenticated. The lock is held only at the
	// one-time transition; after it, every caller takes the fast path
	// above. (The old Swap-then-refresh exposed that torn pair.)
	// History: docs/DECISIONS.md -> m-batch-20261214-minor-m6-latch-order.
	a.latchMu.Lock()
	defer a.latchMu.Unlock()
	if a.bootstrapped.Load() {
		return true
	}
	read := func() string { return a.db.GetSetting("auth_bootstrapped") }
	if a.bootstrappedFn != nil {
		read = a.bootstrappedFn
	}
	if read() == "1" {
		a.refreshEnabledNow()
		a.bootstrapped.Store(true)
		return true
	}
	return false
}

// IsAdmin reports whether the username holds the admin flag — the gate for
// account management and the admin routes (settings, TLS, self-update,
// history wipes). Unknown/deleted users are not admins; a db error fails
// closed. Cached per username for userOKTTL (adminCache): in-app mutations
// clear it via refreshEnabledNow, out-of-band CLI changes are honored within
// the TTL. The query runs OUTSIDE a.mu (no lock held across I/O).
func (a *AuthState) IsAdmin(ctx context.Context, username string) bool {
	username = strings.ToLower(username)
	a.mu.Lock()
	if e, ok := a.adminCache[username]; ok && time.Since(e.at) < userOKTTL {
		a.mu.Unlock()
		return e.admin
	}
	gen := a.adminCacheGen
	a.mu.Unlock()
	var n int
	if err := a.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE username = ? AND is_admin = 1", username).Scan(&n); err != nil {
		return false // fail closed: a read error must not grant admin
	}
	admin := n > 0
	a.mu.Lock()
	if a.adminCacheGen == gen { // a concurrent clear wins
		a.adminCache[username] = adminEntry{at: time.Now(), admin: admin}
	}
	a.mu.Unlock()
	return admin
}

// RemoveUser deletes an account and every live session it owns. The last
// remaining user is protected — use Disable (auth-off) for that. The count
// below is only a fast path; the authoritative guard is the atomic
// conditional DELETE in db.RemoveUser. Removing the
// last admin promotes the oldest remaining user in the same transaction, so
// the install is never left without an admin.
func (a *AuthState) RemoveUser(ctx context.Context, username string) error {
	username = strings.ToLower(username)
	// the atomic conditional DELETE in db.RemoveUser is the authoritative
	// last-user / not-found guard — it returns the raw DB error on a transient
	// failure (500), not ErrLastUser. The old non-atomic userExists pre-check
	// failed OPEN (true on a DB error), masking a 500 as a 400 ErrLastUser.
	if err := a.db.RemoveUser(ctx, username); err != nil {
		return err
	}
	a.dropUserSessions(username)
	a.purgeUserThrottle(username) // a re-created name starts with a clean budget
	a.refreshEnabledNow()         // may be the last user — don't wait for the TTL
	log.Println("Dashboard user removed: " + username)
	return nil
}

// SetUserPassword replaces a user's password. It does NOT touch the
// session store: the password-change handler follows with
// RotateUserSessions, which drops EVERY session of the user — the
// caller's own included (the old keep-session contract let a
// stolen copy of the change-password cookie ride for
// authSessionMaxAge) — and mints the replacement in one lock pass.
// The second return is the COMMITTED hash: the rotation binds its mint
// to it, so an out-of-band delete+recreate landing between the commit
// and the rotation fails the mint closed instead of minting against the
// replacement account's row (History: docs/DECISIONS.md →
// m11-password-change-session-rotation, m9-rotation-hash-binding).
func (a *AuthState) SetUserPassword(ctx context.Context, username, password string) (string, error) {
	username = strings.ToLower(username)
	// rune count, not bytes — a multi-byte password with <8 runes must
	// still be rejected as weak (len() counts UTF-8 bytes).
	if utf8.RuneCountInString(password) < minPasswordLen {
		return "", errPasswordWeak
	}
	if strings.TrimSpace(password) == "" {
		return "", errPasswordWeak
	}
	// the O(1) length cap runs BEFORE isCommonPassword (which allocates
	// via strings.ToLower) — a 1 MiB password must not allocate before the
	// bcrypt 72-byte limit rejects it.
	if len(password) > 72 { // bcrypt input limit
		return "", errPasswordTooLong
	}
	// Same blocklist as AddUser: a password created under the
	// hardening rule must not be changeable back onto the list —
	// otherwise the creation-time check is a formality (create with a
	// strong password, change to "password" in the next request).
	if isCommonPassword(password) {
		return "", errPasswordCommon
	}
	// Same bcrypt semaphore as VerifyUser: this is
	// a KDF too — a session holder (or a throttled spray) must not drive
	// GenerateFromPassword calls in parallel beyond the CPU budget on top
	// of the login-path KDFs.
	if !a.acquireBcryptSem(ctx) {
		return "", ctx.Err()
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	a.releaseBcryptSem()
	if err != nil {
		return "", err
	}
	if err := a.db.SetUserPasswordCtx(ctx, username, string(hash)); err != nil {
		return "", err
	}
	log.Println("Dashboard password changed: " + username)
	return string(hash), nil
}

// verifyUserHash is VerifyUser's core plus the password_hash the password
// MATCHED ("" unless ok) — CreateSession's post-KDF gate re-checks that
// exact row hash: bcrypt's random salt makes every password change or
// delete+recreate (even out-of-band via the CLI, even same-password)
// differ, so a mismatch means the verified credentials are stale.
// kdfRan (fourth return) is the explicit KDF-cost signal the login and
// change-password disconnect arms refund on: false ONLY when ctx was
// canceled while queued on bcryptSem (zero KDF cost paid); true on every
// path that acquired a slot — bcrypt runs ctx-ignoring to completion, so
// a disconnect mid-KDF still paid. An elapsed-time heuristic (25ms floor)
// would fail BOTH ways: fast-CPU paid KDFs read as "fast" and get
// refunded (an unbounded guessing channel), or long queue waits with zero
// KDF cost read as "paid" (operator self-lockout).
// History: docs/DECISIONS.md → c2-login-recreate-hash-recheck
func (a *AuthState) verifyUserHash(ctx context.Context, username, password string) (string, string, bool, bool) {
	username = strings.ToLower(username)
	hash, err := a.db.UserHashCtx(ctx, username)
	if err != nil && !errors.Is(err, sql.ErrNoRows) && ctx.Err() == nil {
		// A real DB failure (BUSY, I/O) must not vanish into the
		// dummy-KDF branch silently: log it so an operator sees WHY
		// legitimate logins 401 during an outage. The response stays
		// 401 — a 500 would leak DB health to unauthenticated callers
		// and change the auth contract mid-flow.
		// History: docs/DECISIONS.md -> m-batch-20261214-minor-m4-dberr-log.
		log.Printf("auth: UserHashCtx(%q): %v", username, err)
	}
	if err != nil || hash == "" {
		// Constant-time-ish compare against dummyBcryptHash (built at bcryptCost,
		// so unknown-user and wrong-password ALWAYS run the same KDF cost — no
		// timing oracle if the cost is ever raised). Both paths go through
		// bcryptSem: the dummy path is the one an unknown-username spray drives, so
		// it needs the concurrency cap too. The acquire is ctx-aware: a disconnected
		// client skips the KDF; the live-client timing equalizer is untouched.
		if !a.acquireBcryptSem(ctx) {
			return "", "", false, false // queued cancel: the KDF never ran
		}
		defer a.releaseBcryptSem()
		bcrypt.CompareHashAndPassword(dummyBcryptHash, []byte(password))
		return "", "", false, true
	}
	if !a.acquireBcryptSem(ctx) {
		return "", "", false, false // queued cancel: the KDF never ran
	}
	defer a.releaseBcryptSem()
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return "", "", false, true
	}
	return username, hash, true, true
}

// VerifyUser reports whether username/password is a valid account — the
// public face of verifyUserHash (see there for the kdfRan semantics).
func (a *AuthState) VerifyUser(ctx context.Context, username, password string) (string, bool, bool) {
	u, _, ok, kdfRan := a.verifyUserHash(ctx, username, password)
	return u, ok, kdfRan
}

// Disable removes ALL users, opening the dashboard again. ctx threads
// the request context — a cancelled client aborts the DELETE instead of
// wiping every account on a hidden Background context.
func (a *AuthState) Disable(ctx context.Context) error {
	if err := a.db.RemoveAllUsersCtx(ctx); err != nil {
		return err
	}
	a.mu.Lock()
	a.sessions = map[string]authSession{}
	// disable invalidates any in-flight login. Bump the removal
	// generation and evict every existence-cache + credential-generation
	// entry so a zombie session can't be minted (or ride the cache) after
	// auth is disabled.
	a.removeGen++
	a.credGenSeq++
	for _, st := range a.rotations {
		st.removedGen = a.credGenSeq
	}
	for u := range a.userOKCache {
		delete(a.userOKCache, u)
	}
	a.credGen = map[string]uint64{}
	a.mu.Unlock()
	a.purgeAllUserThrottle() // every account is gone, so every per-user entry is stale
	a.refreshEnabledNow()    // all users gone — open the dashboard immediately
	log.Println("Dashboard authentication disabled (all users removed)")
	return nil
}
