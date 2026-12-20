// auth_throttle.go — login throttling and lockout: per-IP + per-username
// failure budgets, the known-good exemption, sweep/hard-cap bounding, and
// the IP attribution (trusted proxies / XFF) those budgets are keyed on.
// login-throttle-known-good-exemption, knowngood-bound
package main

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
)

// parseTrustedProxies turns a comma-separated list of CIDRs (or bare IPs,
// which become /32 / /128) into matchable networks. Entries that don't parse
// are dropped with a warning rather than failing startup — a typo must not
// take the dashboard down, it just means that entry isn't trusted.
func parseTrustedProxies(raw string) []*net.IPNet {
	var out []*net.IPNet
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		var cidr string
		if strings.Contains(part, "/") {
			cidr = part
		} else if ip := parseIPLoose(part); ip != nil {
			// parseIPLoose, not net.ParseIP: bracketed IPv6 ([::1]) is a
			// legal proxy entry (URL form) and must not be silently dropped.
			ones := 32
			if ip.To4() == nil {
				ones = 128
			}
			cidr = fmt.Sprintf("%s/%d", ip.String(), ones)
		} else {
			log.Printf("auth: PULSEMON_TRUSTED_PROXIES: ignoring unparseable entry %q", part)
			continue
		}
		if _, n, err := net.ParseCIDR(cidr); err == nil {
			out = append(out, n)
		} else {
			log.Printf("auth: PULSEMON_TRUSTED_PROXIES: ignoring invalid CIDR %q: %v", part, err)
		}
	}
	return out
}

// purgeUserThrottle drops every per-username throttle entry for username —
// userFails, userLock, userHour, and the (username, ip) knownGood
// exemptions (keyed username\x00ip; the \x00 makes the prefix
// collision-free since usernames match usernameRe). RemoveUser calls it
// after the account row is gone: without the purge a RE-CREATED username
// inherits the old account's IP exemptions and failure history (a
// recreated account starts already-locked by the old account's 30/hr debt).
func (a *AuthState) purgeUserThrottle(username string) {
	a.loginThrottle.Lock()
	defer a.loginThrottle.Unlock()
	delete(a.loginThrottle.userFails, username)
	delete(a.loginThrottle.userLock, username)
	delete(a.loginThrottle.userHour, username)
	prefix := username + "\x00"
	for k := range a.loginThrottle.knownGood {
		if strings.HasPrefix(k, prefix) {
			delete(a.loginThrottle.knownGood, k)
			delete(a.loginThrottle.knownGoodFails, k)
		}
	}
}

// purgeAllUserThrottle drops ALL per-username throttle state (userFails,
// userLock, userHour, knownGood). Disable removes every user, so every
// per-user entry is stale: without the purge a re-created account inherits
// a removed account's exemptions and failure debt.
func (a *AuthState) purgeAllUserThrottle() {
	a.loginThrottle.Lock()
	defer a.loginThrottle.Unlock()
	a.loginThrottle.userFails = map[string][]time.Time{}
	a.loginThrottle.userLock = map[string]time.Time{}
	a.loginThrottle.userHour = map[string]*userHourBudget{}
	a.loginThrottle.knownGood = map[string]time.Time{}
	a.loginThrottle.knownGoodFails = map[string]int{}
}

// peerIP extracts the client's IP from the request's direct TCP peer
// (r.RemoteAddr), stripping the port. This is the ONLY source of truth for
// the login throttle unless the peer is a configured trusted proxy — see
// ClientIP. Using the peer (and not X-Forwarded-For) means an attacker can't
// rotate a spoofed X-Forwarded-For header to dodge the per-IP lockout.
func peerIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ClientIP resolves the client's IP for the login throttle. Default is the
// direct TCP peer: a spoofed X-Forwarded-For from an untrusted peer is
// IGNORED, so it cannot be rotated to reset the per-IP counter. When the
// peer is in PULSEMON_TRUSTED_PROXIES, XFF is walked RIGHT to LEFT and the
// first entry that parses and is NOT itself a trusted proxy is used
// (proxies APPEND, so everything left of our hop is client-supplied).
// XFF is trusted ONLY for rate-limiting, never authentication.
func (a *AuthState) ClientIP(r *http.Request) string {
	peer := peerIP(r)
	if a.trustedPeer(peer) {
		// Combine ALL X-Forwarded-For lines before parsing: HAProxy-style
		// proxies APPEND a new header line instead of extending the first,
		// and r.Header.Get returns only the first — the CLIENT-CONTROLLED
		// one. Reading it alone attributed every attempt to the attacker's
		// chosen address; joining with "," keeps the original rightmost-
		// untrusted semantics for single-line XFF.
		if vals := r.Header.Values("X-Forwarded-For"); len(vals) > 0 {
			xf := strings.Join(vals, ",")
			parts := strings.Split(xf, ",")
			var leftmost net.IP
			for i := len(parts) - 1; i >= 0; i-- {
				// Hops can carry a port ("203.0.113.5:54321" — Azure App
				// Gateway / IIS ARR): strip it before parsing. A hop that
				// still won't parse ends the walk — everything left of it
				// is client-supplied; fail closed, never into that prefix.
				hop := strings.TrimSpace(parts[i])
				if h, _, err := net.SplitHostPort(hop); err == nil {
					hop = h
				}
				ip := parseIPLoose(hop)
				if ip == nil {
					break
				}
				if !a.trustedIP(ip) {
					return ip.String()
				}
				leftmost = ip
			}
			if leftmost != nil {
				return leftmost.String()
			}
		}
		return peer
	}
	// Untrusted peer: the header is IGNORED (a sender can rotate it to
	// dodge the throttle — see the ClientIP doc), but its PRESENCE is the
	// signature of a reverse proxy sitting in front of pulsemon WITHOUT
	// PULSEMON_TRUSTED_PROXIES: every client behind that proxy shares the
	// proxy's throttle bucket, so loginFailMax bad guesses from ANYONE lock
	// everyone out for loginLockout. Surface it once — a log line only,
	// security behavior unchanged (a direct connection sending the header
	// is a false positive, hence the hedged wording).
	if r.Header.Get("X-Forwarded-For") != "" && xffMisconfigWarned.CompareAndSwap(false, true) {
		log.Printf("auth: ignoring X-Forwarded-For from untrusted peer %s — if pulsemon sits behind a reverse proxy, set PULSEMON_TRUSTED_PROXIES to the proxy's address; until then every client behind it shares the proxy's login-throttle bucket (so %d failed guesses from anyone lock everyone out for %s), and — behind a TLS-terminating proxy — the dashboard's API calls are blocked with 403 'cross-origin request blocked' (logged once)", peer, loginFailMax, loginLockout)
	}
	return peer
}

// xffMisconfigWarned: logged-once flag for the "untrusted peer carrying
// X-Forwarded-For" shape (see ClientIP) — the signature of a reverse
// proxy missing from PULSEMON_TRUSTED_PROXIES. atomic.Bool rather than
// sync.Once so tests can reset it between runs.
var xffMisconfigWarned atomic.Bool

// parseIPLoose is the ONE IP-literal parser for the client-address
// surface (ClientIP's XFF walk, trustedPeer, throttleKey), so the three
// can never disagree on what an address is. netip.ParseAddr accepts zone
// IDs (fe80::1%eth0), which net.ParseIP rejects; the zone is dropped
// (it names a local interface, not a different host). A bracketed
// literal without a port ("[2001:db8::1]", an XFF hop shape) is
// unwrapped. Anything else that is not an IP returns nil.
// History: docs/DECISIONS.md → m2-host-ip-parser-hygiene
func parseIPLoose(s string) net.IP {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '[' && s[len(s)-1] == ']' {
		s = s[1 : len(s)-1]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return nil
	}
	return net.IP(addr.WithZone("").AsSlice())
}

// trustedPeer reports whether the IP string (host, no port) is inside any of
// the trusted-proxy CIDRs. An unparseable IP is never trusted.
func (a *AuthState) trustedPeer(ip string) bool {
	p := parseIPLoose(ip)
	if p == nil {
		return false
	}
	return a.trustedIP(p)
}

// trustedIP reports whether p is inside any of the trusted-proxy CIDRs.
func (a *AuthState) trustedIP(p net.IP) bool {
	for _, n := range a.trustedProxies {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

// cgnetRange is 100.64.0.0/10 (RFC 6598). Addresses from this space can
// only reach the socket over an overlay (Tailscale/Headscale): every one of
// them is an individually assigned, individually trusted peer — exactly
// like RFC1918 space — so the login throttle buckets it PER-IP. A public-
// internet attacker never presents a 100.64/x source address: carrier NAT
// is invisible past the carrier's public egress.
var cgnetRange = func() *net.IPNet {
	_, n, err := net.ParseCIDR("100.64.0.0/10")
	if err != nil {
		panic(err) // unreachable: literal
	}
	return n
}()

// throttleKey maps a client IP to its login-throttle bucket:
//
//   - private (RFC1918), loopback, and CGNAT (RFC 6598, see cgnetRange)
//     IPv4 → the exact address (/32): each device is a distinct host with
//     no rotation, and a shared /24 let one misbehaving client lock out
//     the whole homelab subnet.
//   - other IPv4 → the /24: an internet attacker rotating within a /24
//     stays in one bucket.
//   - IPv6 → the /64: one host owns a whole /64 (privacy-extension
//     rotation), so per-address keying would hand it 2^64 separate
//     budgets.
//
// An unparseable string is returned as-is.
func throttleKey(ip string) string {
	// parseIPLoose accepts zone IDs (fe80::1%eth0) and strips them — a
	// zoned peer fell through to the as-is path and fragmented the /64
	// bucket per interface — and brackets without a port.
	p := parseIPLoose(ip)
	if p == nil {
		return ip
	}
	if v4 := p.To4(); v4 != nil {
		if v4.IsPrivate() || v4.IsLoopback() || cgnetRange.Contains(v4) {
			return v4.String()
		}
		return fmt.Sprintf("%d.%d.%d.0", v4[0], v4[1], v4[2])
	}
	return p.Mask(net.CIDRMask(64, 128)).String()
}

// userHourBudget is one account's slow (hourly) failed-login budget: the
// window anchor (start) and the failed-check count since it opened. A fail
// at/after start+loginHourWindow re-anchors the window (count resets to 0),
// so the budget is a rolling 1-hour total, not a fixed clock-aligned hour.
type userHourBudget struct {
	start time.Time
	count int
}

// ensureThrottleMaps lazily initializes the throttle maps (cheap, idempotent).
func (a *AuthState) ensureThrottleMaps() {
	if a.loginThrottle.fails == nil {
		a.loginThrottle.fails = map[string][]ipFail{}
	}
	if a.loginThrottle.lockout == nil {
		a.loginThrottle.lockout = map[string]time.Time{}
	}
	if a.loginThrottle.userFails == nil {
		a.loginThrottle.userFails = map[string][]time.Time{}
	}
	if a.loginThrottle.userLock == nil {
		a.loginThrottle.userLock = map[string]time.Time{}
	}
	if a.loginThrottle.userHour == nil {
		a.loginThrottle.userHour = map[string]*userHourBudget{}
	}
	if a.loginThrottle.knownGood == nil {
		a.loginThrottle.knownGood = map[string]time.Time{}
	}
	if a.loginThrottle.knownGoodFails == nil {
		a.loginThrottle.knownGoodFails = map[string]int{}
	}
}

// Throttle GC tuning. Vars, not consts, so tests
// can exercise the cap paths without 100k-entry seeding.
var (
	throttleSweepThreshold = 1024
	throttleSweepInterval  = 30 * time.Second
	throttleHardCap        = 1 << 17
)

// ipFail is one counted per-IP admission: when it happened and which
// username it targeted. The username tag lets loginSuccess clear only the
// SUCCESSFUL account's failures — the old whole-bucket wipe let a bucket-
// sharer (NAT/bridge/VPN collapse) interleave guesses against one account
// with a valid low-trust login and reset the per-IP lockout counter every
// cycle.
type ipFail struct {
	at   time.Time
	user string
}

// beginAttempt atomically decides whether ip may run a credential check NOW
// and, if so, records the attempt in the SAME critical section — before the
// caller runs bcrypt. Counting first is what closes the concurrency bypass:
// a check-then-KDF-then-record shape let N parallel requests all pass
// before any of them recorded, so a burst ran the KDF N times.
// With the count inside the lock, at most loginFailMax concurrent attempts
// pass; the rest get a fast 429 without touching the KDF.
//
// username tags the admission (see ipFail): the per-IP budget stays
// cross-account, but a success clears only its own account's entries.
//
// Returns (false, how-long-until-the-lockout-lifts) when locked out; the
// caller answers 429 + Retry-After. A failed attempt is NOT recorded again
// by the caller — it is already counted here, for success OR failure alike
// (a success clears the counter via loginSuccess).
func (a *AuthState) beginAttempt(ip, username string) (bool, time.Duration) {
	a.loginThrottle.Lock()
	defer a.loginThrottle.Unlock()
	a.ensureThrottleMaps()
	now := time.Now()
	// Opportunistic GC (see sweepThrottle), rate-limited by nextSweep: a
	// spray keeps every entry in-window, so a per-call sweep prunes nothing
	// at O(n) cost.
	//
	// The trigger watches ALL FOUR maps: userFails is keyed by the
	// lowercased username (capped at maxUsernameLen — overlong ones are
	// rejected before any throttle map is touched), so a small IP pool
	// rotating random usernames grows userFails while len(fails) stays
	// tiny — and knownGood is the same class: loginSuccess DELETES from
	// fails and INSERTS into knownGood, so successful logins from rotating
	// source buckets grow knownGood while fails AND userFails hover near
	// zero. Gating the sweep on the per-IP map alone left both unbounded.
	if (len(a.loginThrottle.fails) > throttleSweepThreshold ||
		len(a.loginThrottle.userFails) > throttleSweepThreshold ||
		len(a.loginThrottle.userHour) > throttleSweepThreshold ||
		len(a.loginThrottle.knownGood) > throttleSweepThreshold) && !now.Before(a.loginThrottle.nextSweep) {
		a.sweepThrottle(now)
		a.loginThrottle.nextSweep = now.Add(throttleSweepInterval)
	}
	// the hard-cap memory wipes run OUTSIDE the nextSweep gate so a
	// distributed flood during the 30s sweep cooldown can't grow a layer
	// unbounded (each layer still fails open on its own cap).
	// Spray-proof memory bound: if a sweep still leaves a map huge
	// (every entry fresh — a wide one-shot spray), drop ONLY that
	// layer's throttle state. Each layer fails open on its own cap: a
	// per-IP spray resets the per-IP maps, a username-rotation spray
	// resets the per-username maps, a successful-login spray resets
	// knownGood. The per-username maps are no longer bounded by
	// account count (unknown names are counted — userfails-unknown-
	// names), so a wide name-rotation spray can reach this cap and
	// wipe an ACTIVE account lockout mid-attack; that trade is
	// accepted: reaching it needs ~18k distinct IP buckets in 30s
	// (the per-IP 7/60s cap), which is the out-of-model botnet the
	// reverse proxy is for. userHour is wiped WITH its layer: it
	// shares the per-username key space and its persist-across-
	// lockouts contract is meaningless once the lockout is gone.
	// Chosen bound: 131072 entries ≈ tens of MB worst case per
	// map.
	if len(a.loginThrottle.fails) > throttleHardCap {
		a.loginThrottle.fails = map[string][]ipFail{}
		a.loginThrottle.lockout = map[string]time.Time{}
	}
	if len(a.loginThrottle.userFails) > throttleHardCap {
		a.loginThrottle.userFails = map[string][]time.Time{}
		a.loginThrottle.userLock = map[string]time.Time{}
		a.loginThrottle.userHour = map[string]*userHourBudget{}
	}
	// userHour is ALSO capped on its own (entries survive a full hour).
	// The cap pass prunes the 1-hit spray shape FIRST (a name-rotation
	// spray gives every bogus name count==1; a real account spends
	// count>1) — the full wipe below is the last resort; wiping
	// unconditionally reset every real account's hourly budget.
	if len(a.loginThrottle.userHour) > throttleHardCap {
		for u, b := range a.loginThrottle.userHour {
			if b.count <= 1 {
				delete(a.loginThrottle.userHour, u)
			}
		}
	}
	if len(a.loginThrottle.userHour) > throttleHardCap {
		a.loginThrottle.userHour = map[string]*userHourBudget{}
	}
	if len(a.loginThrottle.knownGood) > throttleHardCap {
		a.loginThrottle.knownGood = map[string]time.Time{}
		a.loginThrottle.knownGoodFails = map[string]int{}
	}
	if until, ok := a.loginThrottle.lockout[ip]; ok {
		if now.Before(until) {
			return false, until.Sub(now)
		}
		// Lockout elapsed: clear it and the stale failures.
		delete(a.loginThrottle.lockout, ip)
		delete(a.loginThrottle.fails, ip)
	}
	cutoff := now.Add(-loginFailWindow)
	fails := a.loginThrottle.fails[ip]
	kept := fails[:0]
	for _, f := range fails {
		if f.at.After(cutoff) {
			kept = append(kept, f)
		}
	}
	if len(kept) >= loginFailMax {
		log.Printf("auth: login throttle: IP bucket %s locked out for %s after %d failures within %s", ip, loginLockout, loginFailMax, loginFailWindow)
		a.loginThrottle.lockout[ip] = now.Add(loginLockout)
		a.loginThrottle.fails[ip] = kept
		return false, loginLockout
	}
	// Counted NOW, before the KDF: this timestamp is the attempt itself.
	a.loginThrottle.fails[ip] = append(kept, ipFail{at: now, user: username})
	return true, 0
}

// knownGoodKey keys the knownGood exemption by (username, ip bucket).
// Usernames match usernameRe (letters, digits, . _ -) and ip buckets are
// dotted/colon address strings, so neither side can contain \x00 and the
// pair is collision-free.
func knownGoodKey(username, ip string) string {
	return username + "\x00" + ip
}

// loginSuccess clears the SUCCESSFUL username's failure accounting for ip
// and marks (username, ip) as known-good. Scoped, not whole-bucket: a
// success by one account on a shared bucket (NAT / bridge / VPN collapse)
// must not clear ANOTHER account's failure debt — the old whole-bucket
// wipe let a bucket-sharer interleave guesses against a high-value account
// with a valid low-trust login and reset the per-IP lockout counter every
// cycle. The bucket's lockout itself still clears (a valid credential from
// the bucket is the operator signal the penalty was for a typo burst).
func (a *AuthState) loginSuccess(username, ip string) {
	a.loginThrottle.Lock()
	defer a.loginThrottle.Unlock()
	a.ensureThrottleMaps()
	if fs := a.loginThrottle.fails[ip]; len(fs) > 0 {
		kept := fs[:0]
		for _, f := range fs {
			if f.user != username {
				kept = append(kept, f)
			}
		}
		if len(kept) == 0 {
			delete(a.loginThrottle.fails, ip)
		} else {
			a.loginThrottle.fails[ip] = kept
		}
	}
	delete(a.loginThrottle.lockout, ip)
	// Mark this (username, IP bucket) pair known-good: a successful
	// login is the signal that this is the operator (or a trusted
	// client) for THAT account, so the per-username lockout must not
	// block them on a later attempt. Scoped to the account — a success
	// by any other user on the same shared IP must not exempt this one
	// (see the knownGood field comment).
	a.loginThrottle.knownGood[knownGoodKey(username, ip)] = time.Now()
	// Re-mint resets the revocation count: an operator who typos a few
	// times and then logs in successfully keeps their exemption (the count
	// is "since mint", so N fails must come from AFTER the last success).
	delete(a.loginThrottle.knownGoodFails, knownGoodKey(username, ip))
}

// checkUserLock is the READ-ONLY state query for the per-username lockout:
// it reports whether username is locked out (a multi-IP attacker that has
// exhausted the account's budget) without reserving anything. Returns
// (false, how-long-until-the-lockout-lifts) when locked. An elapsed lockout
// is cleared here so the next attempt starts fresh. Tests and observability
// use it; PRODUCTION GATES MUST USE beginUserAttempt — a read-only
// check-then-KDF-then-record shape let N concurrent requests all pass
// before any of them recorded.
//
// ipBucket is the request's throttle bucket (throttleKey of the client IP);
// a known-good (username, bucket) pair is exempt (see knownGoodKey).
func (a *AuthState) checkUserLock(username, ipBucket string) (bool, time.Duration) {
	a.loginThrottle.Lock()
	defer a.loginThrottle.Unlock()
	a.ensureThrottleMaps()
	now := time.Now()
	// Known-good (username, IP bucket) pair: exempt from the per-username
	// lockout (see knownGoodKey).
	if t, ok := a.loginThrottle.knownGood[knownGoodKey(username, ipBucket)]; ok && now.Sub(t) < knownGoodTTL {
		return true, 0
	}
	if until, ok := a.loginThrottle.userLock[username]; ok {
		if now.Before(until) {
			return false, until.Sub(now)
		}
		// Lockout elapsed: clear it and the stale failures.
		delete(a.loginThrottle.userLock, username)
		delete(a.loginThrottle.userFails, username)
	}
	return true, 0
}

// beginUserAttempt is the per-username admission gate: it decides whether
// username may run a credential check NOW and, when admitted, reserves the
// attempt in the SAME critical section — before the caller runs bcrypt.
// The per-username mirror of beginAttempt (per-IP): counting first is what
// closes the concurrency bypass — the read-only check-then-KDF-then-record
// shape (checkUserLock + recordUserFail) let N parallel requests (N =
// source IPs × the per-IP cap) all pass before any of them recorded a
// failure, so a multi-IP burst ran the KDF N times against one account in
// one wave instead of the intended 7/60s + 30/hr cadence.
//
// Returns (admitted, wait, kind): kind names the counter the admission
// reserved (0 = none, 1 = the hourly/rolling budget, 2 = the known-good
// exemption's revocation counter — m-7 moved that charge pre-KDF so a
// concurrent burst cannot overshoot knownGoodRevokeFails by the burst
// width); a member whose KDF never ran releases it via
// refundUserAttempt. Refusals (kind 0) set the lockout WITHOUT counting;
// admitted attempts (kind 1/2) ARE the count — recordUserFail only
// enforces revocation. History: docs/DECISIONS.md -> q-knowngood-pre-kdf.
func (a *AuthState) beginUserAttempt(username, ipBucket string) (bool, time.Duration, int) {
	a.loginThrottle.Lock()
	defer a.loginThrottle.Unlock()
	a.ensureThrottleMaps()
	now := time.Now()
	// Known-good (username, IP bucket) pair: exempt (see knownGoodKey).
	// m-7: the exemption's revocation counter is charged HERE (pre-KDF):
	// the old post-KDF increment let a concurrent burst overshoot
	// knownGoodRevokeFails by the burst width (every admitted member ran
	// its KDF before any fail was recorded). A member whose KDF never ran
	// refunds via refundUserAttempt(kind=2).
	k := knownGoodKey(username, ipBucket)
	if t, ok := a.loginThrottle.knownGood[k]; ok && now.Sub(t) < knownGoodTTL {
		if a.loginThrottle.knownGoodFails[k] < knownGoodRevokeFails {
			a.loginThrottle.knownGoodFails[k]++
			return true, 0, 2
		}
		// Budget spent: fall through to the account gates; recordUserFail
		// revokes the exemption after the KDF result.
		// History: docs/DECISIONS.md → knowngood-admission-cap.
	}
	if until, ok := a.loginThrottle.userLock[username]; ok {
		if now.Before(until) {
			return false, until.Sub(now), 0
		}
		// Lockout elapsed: clear it and the stale failures.
		delete(a.loginThrottle.userLock, username)
		delete(a.loginThrottle.userFails, username)
	}
	// Rolling 60s window: prune the stale entries.
	cutoff := now.Add(-loginFailWindow)
	fails := a.loginThrottle.userFails[username]
	kept := fails[:0]
	for _, t := range fails {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= loginFailMax {
		// Window full: the 5-min lockout engages and this attempt is
		// refused WITHOUT counting (mirrors beginAttempt's per-IP
		// crossing) — the KDF never runs, so no budget is consumed.
		// Checked BEFORE the hourly increment for that reason.
		log.Printf("auth: account %q locked out for %s — %d failures within %s", username, loginLockout, loginFailMax, loginFailWindow)
		a.loginThrottle.userLock[username] = now.Add(loginLockout)
		a.loginThrottle.userFails[username] = kept
		return false, loginLockout, 0
	}
	// Hourly budget: re-anchor by wall clock (>=: reset the instant a 1h
	// lockout lifts). PERSISTS across rolling lockouts, so paced bursts
	// (~70/hr via 7-fails/60s → 5-min cycles) can't outrun the 30/hr cap.
	b := a.loginThrottle.userHour[username]
	if b == nil {
		b = &userHourBudget{}
		a.loginThrottle.userHour[username] = b
	}
	if now.Sub(b.start) >= loginHourWindow {
		b.start, b.count = now, 0
	}
	if b.count >= loginHourFailMax {
		// Budget spent: refuse WITHOUT counting and WITHOUT a userFails
		// append — the check never ran; reserved=false, callers refund nothing.
		log.Printf("auth: account %q locked out for %s — hourly failure budget (%d) spent", username, loginHourLockout, loginHourFailMax)
		a.loginThrottle.userLock[username] = now.Add(loginHourLockout)
		a.loginThrottle.userFails[username] = kept
		return false, loginHourLockout, 0
	}
	// Admitted: increment AFTER the cap check (exactly loginHourFailMax
	// KDFs/hr). History: docs/DECISIONS.md → m1-hourly-admission-boundary.
	b.count++
	a.loginThrottle.userFails[username] = append(kept, now)
	return true, 0, 1
}

// clearIPThrottle drops one bucket's per-IP failure accounting (fails +
// lockout) without touching the per-username maps. The setup-success path
// uses it to close out the dedicated "setup|ip" bucket: loginSuccess
// records the (username, ip) known-good exemption under the BARE bucket
// key (what checkUserLock looks up), so its own fails/lockout clear lands
// on the login bucket and the setup bucket needs its own explicit clear.
func (a *AuthState) clearIPThrottle(ip string) {
	a.loginThrottle.Lock()
	defer a.loginThrottle.Unlock()
	delete(a.loginThrottle.fails, ip)
	delete(a.loginThrottle.lockout, ip)
}

// recordUserFail runs AFTER a failed credential check (post-KDF). The
// account's budget was already reserved by beginUserAttempt BEFORE the KDF
// (the read-only check-then-KDF-then-record gate let N concurrent
// requests all pass before any of them recorded), so this hook no longer
// counts — it only charges the known-good exemption's revocation counter:
// a fail from a KNOWN-GOOD (username, bucket) pair is charged to the
// exemption itself, and knownGoodRevokeFails such fails revoke it — without
// the revocation a bucket-sharer (NAT / bridge / VPN collapse) keeps the
// 30-day exemption forever (the per-IP 7/60s layer only forces a 5-minute
// pause per burst).
//
// ipBucket is the request's throttle bucket. Only pairs WITH an active
// exemption accumulate (no entry is minted for non-exempt users — the map
// stays bounded by knownGood's keys).
func (a *AuthState) recordUserFail(username, ipBucket string) {
	a.loginThrottle.Lock()
	defer a.loginThrottle.Unlock()
	a.ensureThrottleMaps()
	k := knownGoodKey(username, ipBucket)
	// Count fails only while the exemption is still LIVE (the same TTL the
	// allow check enforces): an expired entry is already destined for the
	// sweep, and tallying fails against it would "revoke" a dead exemption.
	// m-7: the counter itself is charged at ADMISSION (beginUserAttempt,
	// pre-KDF) — this only enforces revocation now.
	if t, ok := a.loginThrottle.knownGood[k]; ok && time.Since(t) < knownGoodTTL {
		if a.loginThrottle.knownGoodFails[k] >= knownGoodRevokeFails {
			delete(a.loginThrottle.knownGood, k)
			delete(a.loginThrottle.knownGoodFails, k)
		}
	}
}

// clearUserFail clears the per-username fail accounting for username (a
// successful login resets the account's budget).
func (a *AuthState) clearUserFail(username string) {
	a.loginThrottle.Lock()
	defer a.loginThrottle.Unlock()
	delete(a.loginThrottle.userFails, username)
	delete(a.loginThrottle.userLock, username)
	delete(a.loginThrottle.userHour, username)
}

// refundAttempt releases ONE counted admission (the timestamp
// beginAttempt appended) when the caller discovers — BEFORE paying the
// bcrypt KDF — that the check needn't run: the setup-mode bootstrap lost
// the single-shot race (errBootstrappedEarly) or failed cheap validation.
// Without refunds, ordinary traffic against a CLAIMED install would
// accumulate toward the setup bucket's lockout while costing the server
// nothing — throttling is for KDF cost, and no cost was paid. Best-effort:
// it pops the most recent entry, which under concurrency may refund a
// different same-IP attempt; the failure direction is at most one extra
// admitted free attempt, never a false lockout. Caller must only refund
// admissions beginAttempt ACCEPTED (returned ok).
//
// When a refund brings the count back UNDER loginFailMax it also clears any
// lockout: a burst of >loginFailMax no-KDF-cost requests that are all
// subsequently refunded (browser double-submits, scripts hitting
// errBootstrappedEarly / invalid usernames) would otherwise leave the IP
// locked out for the full lockout despite paying zero KDF cost. The
// lockout is only ever set with >= loginFailMax entries present, so
// dropping back under the threshold means the IP no longer has enough real
// (KDF-cost) failures to justify it. A genuine attacker who pays the KDF
// for loginFailMax failures never gets those refunded, so their lockout is
// preserved.
func (a *AuthState) refundAttempt(ip string) {
	a.loginThrottle.Lock()
	defer a.loginThrottle.Unlock()
	f := a.loginThrottle.fails[ip]
	if len(f) > 0 {
		f = f[:len(f)-1]
		if len(f) == 0 {
			// don't leave an empty slice in the map — delete the key
			// (a long tail of refunds otherwise leaks one entry per IP).
			delete(a.loginThrottle.fails, ip)
		} else {
			a.loginThrottle.fails[ip] = f
		}
		if len(f) < loginFailMax {
			delete(a.loginThrottle.lockout, ip)
		}
	}
}

// refundUserAttempt releases ONE reserved per-username attempt that never
// reached the KDF (client disconnected while queued on bcryptSem, !kdfRan)
// — the per-username mirror of refundAttempt. It drops the newest rolling
// timestamp, decrements the hourly budget, and releases the lockout only
// when BOTH budgets are back under threshold (a refund that left the
// account over budget must not open the gate). Call it only when
// beginUserAttempt returned kind != 0 (a reserved counter).
func (a *AuthState) refundUserAttempt(username, ipBucket string, kind int) {
	a.loginThrottle.Lock()
	defer a.loginThrottle.Unlock()
	if kind == 2 {
		// m-7: the known-good reservation (charged at admission) refunds
		// here — the KDF never ran, so the exemption's revocation counter
		// must not move.
		k := knownGoodKey(username, ipBucket)
		if n := a.loginThrottle.knownGoodFails[k]; n > 0 {
			if n <= 1 {
				delete(a.loginThrottle.knownGoodFails, k)
			} else {
				a.loginThrottle.knownGoodFails[k] = n - 1
			}
		}
		return
	}
	f := a.loginThrottle.userFails[username]
	if len(f) > 0 {
		f = f[:len(f)-1]
		if len(f) > 0 {
			a.loginThrottle.userFails[username] = f
		} else {
			delete(a.loginThrottle.userFails, username)
		}
	}
	b := a.loginThrottle.userHour[username]
	if b != nil && b.count > 0 {
		b.count--
		if b.count == 0 {
			delete(a.loginThrottle.userHour, username)
			b = nil
		}
	}
	if len(a.loginThrottle.userFails[username]) < loginFailMax &&
		(b == nil || b.count < loginHourFailMax) {
		delete(a.loginThrottle.userLock, username)
	}
}

// sweepThrottle drops throttle entries that can no longer affect a decision:
// no unexpired lockout and no failure within the rolling window. It is called
// opportunistically from beginAttempt once the maps grow past a threshold,
// bounding memory under a multi-IP spray (one failed login per source IP,
// where no single IP ever re-triggers its own prune). Caller must hold
// a.loginThrottle.
func (a *AuthState) sweepThrottle(now time.Time) {
	cutoff := now.Add(-loginFailWindow)
	for ip, ts := range a.loginThrottle.fails {
		recent := false
		for _, f := range ts {
			if f.at.After(cutoff) {
				recent = true
				break
			}
		}
		if recent {
			continue
		}
		if until, ok := a.loginThrottle.lockout[ip]; ok && now.Before(until) {
			continue // active lockout: keep
		}
		delete(a.loginThrottle.fails, ip)
		delete(a.loginThrottle.lockout, ip)
	}
	// Per-username layer: same drop rule — no in-window failure
	// and no active account lockout.
	for u, ts := range a.loginThrottle.userFails {
		recent := false
		for _, t := range ts {
			if t.After(cutoff) {
				recent = true
				break
			}
		}
		if recent {
			continue
		}
		if until, ok := a.loginThrottle.userLock[u]; ok && now.Before(until) {
			continue // active lockout: keep
		}
		delete(a.loginThrottle.userFails, u)
		delete(a.loginThrottle.userLock, u)
	}
	// The hourly budget: evict ONLY once its OWN 1-hour window has fully
	// elapsed — at that instant beginUserAttempt's re-anchor rule has
	// already zeroed the count, so the entry is spent and the drop is a
	// semantic no-op. The old rule (no in-window userFails + no active
	// lockout) let a 1025-bogus-name spray every 61s sweep a paced
	// attacker's budget mid-hour — 29 fails spread over the hour, none
	// in the last 60s, counter reset, the 30/hr cap never fired. An
	// active-lockout account keeps its budget (persist-across-rolling-
	// lockouts contract).
	for u, b := range a.loginThrottle.userHour {
		if until, ok := a.loginThrottle.userLock[u]; ok && now.Before(until) {
			continue // active lockout: keep
		}
		if now.Sub(b.start) >= loginHourWindow {
			delete(a.loginThrottle.userHour, u)
		}
	}
	// Known-good IP buckets: drop entries older than
	// knownGoodTTL, so a stale IP stops being exempt from the per-username
	// lockout. s-sweep-throttle-boundary: >= matches the readers' strict <
	// exemption — an entry at exactly the TTL is no longer exempt, so the
	// sweep must drop it in the same pass instead of one pass late.
	for ip, t := range a.loginThrottle.knownGood {
		if now.Sub(t) >= knownGoodTTL {
			delete(a.loginThrottle.knownGood, ip)
			delete(a.loginThrottle.knownGoodFails, ip)
		}
	}
}
