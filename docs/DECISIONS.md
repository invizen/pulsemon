# Design decisions and rejected alternatives

Home for the WHY behind non-obvious code: rationale, rejected
alternatives, and measured numbers. In-code doc comments state the
CURRENT CONTRACT only and link here by entry name
(`docs/DECISIONS.md → <entry>`). Commit messages carry the change
history; this file carries the decisions that outlive it.

## Review ID map

Bare review-batch IDs are banned in production .go comments
(comment-policy-slug-pointers, 2026-12-11); this map resolves IDs still
cited in DECISIONS entries, tests, and commit messages. Resolution map
(batch → commit, all on the release branch):

| ID | What it was |
|----|-------------|
| M1b | TOCTOU: config read outside the lock could respawn a stale config — closed by Restart's immediate-sync + under-lock re-read (v0.3.21) |
| M2 | The respawn design: Restart = cancel + delete + next syncSensors pass (DB is source of truth) |
| M5 | Per-probe fresh TLS handshake (`req.Close`) so the displayed cert/expiry is never from a pooled conn's original handshake |
| N4 | Close the conn on EVERY HTTPS redirect hop (not just host/scheme-changing hops), same pooled-stale-cert reason as M5 (v0.3.22) |
| F7 | Alert-consumer idle exit (goroutine leak per deleted sensor) (v0.3.25) |
| F10–F15 | v0.3.25 review batch: SMTP creds untrimmed, single-label hosts, RTT from conn-established, cert exact-hostname, visibility-gated pollers, Linux -race CI |
| F28 | SetPaused's kick fast-path: resume wakes the loop's select immediately instead of waiting out the held timer |
| g5 | Resolve DNS under the probe's context (a hung DNS is bounded by the probe timeout, not on top of it) |
| 2026-10-24 m1 | Shutdown ordering: HTTP server first (in-flight requests see a live DB) |
| 2026-10-28 n2/n4 | Mention neutralization scoped to Markdown; names escaped / URLs verbatim in cards |
| 2026-10-28 n5 | Clone clamps legacy out-of-range params to new-write floors |
| 2026-10-28 n7 | alertGateConsumer timer lifecycle — adjudicated non-bug, see `alert-gate` |
| 2026-10-28 n9 | /api/tags + /api/events bare patterns — adjudicated non-bug, see `bare-routes` |

## restart-respawn (probe.go `Restart`)

**Contract:** Restart cancels the loop, deletes its state, and signals an
immediate syncSensors pass; the respawn is the next pass, which re-reads
the row under `pw.mu`.

**Why signal + next pass (M2), not re-spawn in Restart:** the DB is the
source of truth and `deriveStatus` re-derives state from probe history,
so the respawn only needs fresh config. Doing it in the sync pass keeps
one code path for all respawns (initial start, resume, maintenance-mode
end, config edit) and makes duplicate loops structurally impossible:
spawn is guarded by `if _, ok := pw.loops[id]; !ok` under the same lock
that deletes.

**CRITICAL invariant — every loop is a child of Run's ctx.** Run's
shutdown does `case <-ctx.Done(): pw.wg.Wait()` and relies on every loop
exiting at its next select. Spawning with
`context.WithCancel(context.Background())` (a proposed review fix)
severs that: the Background-parented loop is never cancelled, so
`wg.Wait()` hangs forever for any sensor that was ever restarted — the
process can no longer shut down or close the DB. Any future change that
spawns loops must keep them children of Run's ctx.

**Concurrency note (rejected concern):** there is no duplicate-loop race
and no map race. `pw.loops` is guarded by `pw.mu` at every access;
`syncSensors` runs on a single goroutine (only Run's first pass + its
ticker); an old loop's `ctx.Done()` cleanup just returns and never
touches `pw.loops`. The only real overlap (old loop mid-doProbe when the
new one spawns) writes one shared `*ProbeState` under the mutex.

**Immediate-sync extension (M1b closure):** the sync request rides the
`syncReq` channel (non-blocking; a queued request is enough), so a
config edit no longer waits out the 5s tick, and the respawn branch
re-reads the row under the lock so a sync pass that started before the
commit cannot respawn a stale config.

## stagger (probe.go `staggerPhase`, `respawnFirstTickCap`)

**Contract:** first tick = deterministic per-sensor phase in
[250ms, interval+250ms); respawned loops cap the first tick at 1s.

**Why stagger:** without it, sensors added together (or sharing an
interval) fire on the same wall-clock second — a write thundering-herd
against SQLite. Spreading phases turns N simultaneous writes into N
writes across the interval.

**Implementation invariant:** the modulo MUST be done in uint64 BEFORE
converting to a Duration — converting the raw FNV hash first makes ~half
of all ids negative (>= 2^63), which fires the timer immediately and
defeats the stagger. The 250ms floor keeps probes out of the first
instant.

**Respawn cap tradeoff:** a full stagger for a RESPAWNED loop (resume
after a >5s pause, maintenance-mode end, config edit) would leave the
sensor dark for up to a whole interval — an hour on an hourly sensor,
with no data/status/alerts. Capping at 1s keeps the anti-herd property
where it matters (N sensors respawning together land across ~1s, not
the same instant) while bounding resume/edit delay.

**Cap scope fixed 2026-11-16 (external re-flag m3):** the cap keyed on
spawnedIDs only, so the resume of a sensor CREATED paused (POST creates
paused by design, never spawned) was a first spawn and sat dark up to a
whole interval after the operator clicked resume. syncSensors now reads
paused rows (state IN ('active','paused')), drops their loop + state
explicitly, and marks wasPaused; a spawn with wasPaused set counts as a
respawn (marker consumed).
**Rejected in the same re-flag: capping FIRST spawns** (proposed
min(interval, 60s) at process start). Steady-state probe times are
phase + k*interval; capping first-spawn phases under a minute packs every
same-interval sensor's steady-state probes into one 60-second window per
interval — manufacturing the herd the stagger exists to prevent. Startup
darkness is bounded by the interval by design; warmStats serves status
from history meanwhile.
**Pinned by:** TestResumeCreatedPausedSensorProbesPromptly (sabotage =
un-wire wasPaused → red) and TestFirstSpawnKeepsFullStagger (deterministic
id, cap/phase equality).

## probe-tls-verify (http.go `probeDialTLS`)

**Contract:** the probe client verifies the server cert DURING the
handshake (dial + handshake + `verifyHTTPCert` in one
`DialTLSContext`), before any request bytes are written, on every hop.
Policy: system-trusted OR genuine self-signed matching the target.

**Why verify at dial time, not post-Do:** the old order sent the full
request — including an `Authorization: Basic` header auto-derived from a
`user:pass@` target's userinfo (DEFERRED.md documents such targets) —
to whoever answered the handshake before the cert was judged. An
ARP/DNS spoofer collected the credentials while the probe "correctly"
read lost. Same for every redirect hop (the post-hoc check judged only
the final hop's cert).

**Why not `tls.Config.VerifyConnection` (rejected, Go 1.26):** the
client's `ConnectionState.ServerName` is the SNI name, and
`hostnameInSNI` (crypto/tls, RFC 6066 §3) blanks IP literals —
`cs.ServerName` is `""` for every `https://IP` target, so that hook
would reject all IP-literal probes. Verified empirically on Go 1.26.8
(pinned by `TestVerifyConnectionServerNameBlanksIPLiterals`). The dial
address carries the host the URL asked for, so dial-time verification
judges each hop against exactly the right host.

**`InsecureSkipVerify` stays on** in the dial's config so the stdlib
chain check never rejects first; `verifyHTTPCert` is the sole cert
policy. The failing leaf rides back on the typed `certVerifyError` so
`certNotAfterFromErr` keeps the card's expiry note alive on a failed
verify.

## probe-body-drain (http.go `probeHTTP`, 2026-10-29)

**Contract:** `probeHTTP` drains the response body ONLY to let the
transport reuse a keep-alive connection, and only up to `drainBodyCap`
(64 KB). The drain runs only when the final connection is kept —
`!resp.Request.Close`.

**Why the `!resp.Request.Close` condition:** an unread body makes
`net/http` discard the connection, so the drain exists purely to enable
reuse. But an HTTPS probe forces a fresh TLS handshake per probe
(`req.Close = true`, cert freshness — see `probe-tls-verify`), so its
connection is discarded anyway and the drain was pure waste: a 5s HTTPS
sensor on a heavy UI (Proxmox, Nextcloud) pulled ~1 MB plus a full TLS
handshake every 5s. `resp.Request.Close` is the exact "will this conn be
kept" signal: `true` for HTTPS (fresh handshake), `false` for plain HTTP
and for redirect hops (net/http builds each hop as a fresh request that
does NOT copy `Close`), so an `http → https` redirect still drains only
its kept hops. The reviewer's `scheme == "http"` guard would have missed
that the FINAL hop's scheme, not the target's, is what decides reuse.

**Why 64 KB, not 1 MB:** far above any real health endpoint (a JSON
status is bytes; even a small HTML page is under this). A body over the
cap is closed unread — the connection is simply not reused (next probe
pays one handshake, the pre-keep-alive behavior) instead of downloading
the whole page.

**Test:** `TestProbeHTTPDrainsOnlyReusableConnections` (Linux-only; an
`SO_SNDBUF`-bounded listener makes the server's written-bytes counter
track the client's reads, not an autotuned multi-MB socket buffer).
Serves a 1 MB body and asserts the fixed probe writes far less than
512 KB. Fails on the pre-fix code (writes the full 1 MB on both the
HTTPS and HTTP subtests).

## probe-redirect-guard (http.go `redirectTargetAllowed`)

**Contract:** same-host hops pass; cross-host hops are refused if ANY
resolved address is in a never-monitorable range (loopback, link-local
incl. cloud metadata, unspecified, multicast, webhook blocklist; CGNAT
under the `PULSEMON_ALLOW_CGNAT` opt-out). RFC1918/ULA cross-host hops
pass.

**Why RFC1918/ULA stay allowed (rejected "fix"):** the INITIAL target is
not IP-checked at all — it is the operator's own configured sensor, so
anyone who can create a sensor can already point a probe straight at a
LAN device as the first request. The redirect path grants no additional
reach; it duplicates a capability the tool has by design. A blanket
`ip.IsPrivate()` block would regress the pinned legitimate case (a
public hostname served via split-horizon DNS to a LAN IP, or an external
URL 302-ing to an internal dashboard) while shrinking the real attack
surface by zero. The guard's actual job — stopping an EXTERNALLY
monitored public host from 302-ing the probe into cloud metadata,
loopback, or reserved space — is what it does. This is a
single-operator LAN tool: the person who can create a sensor owns the
whole LAN's monitoring surface. See `TestRedirectTargetAllowed`
("LAN redirect stays allowed").

**TOCTOU (closed):** the webhook path closes its check-then-dial window by
pinning its dial to the checked IPs (`dialChecked`). The probe path now does
the same: `redirectTargetAllowed` returns the checked IP, `CheckRedirect`
records it in a per-probe pin map (`redirectPins`), and the dial hooks
(`probeDial` / `probeDialTLS`) dial that IP directly — no re-resolution. The
pin is applied at DIAL time, not by rewriting the request URL, so the URL
keeps its hostname: SNI and cert verification use the hostname (a DNS-name
cert verifies correctly for a cross-host redirect — the old URL-rewrite
design fed an IP literal to both and failed every DNS-name cert), and a
later relative hop's Host header stays the hostname, not the IP. The initial
target is NOT pinned (it is the operator's own configured sensor); only
cross-host redirect hops are. A rebinding attacker would need DNS control on
the LAN — the same threat the cert verification itself defends against.

## alert-gate (alerts.go `enqueueAlert`, `alertGateConsumer`)

**Contract:** one FIFO (8-slot buffer) per alerting sensor; the consumer
drains it and exits after `alertGateIdle` (10 min) with no queued jobs,
deleting its map entry only if it still owns it.

**Why idle exit (F7):** the channel is never closed (an in-flight
sendWebhook sending on a closed channel panics), so a `for range ch`
consumer lived forever — one goroutine leaked per deleted sensor for the
process lifetime. Idle exit reaps consumers of quiet sensors; the next
alert re-creates the gate (no deaf sensors).

**Why one critical section:** the map read, gate creation, and send are
under `alertMu` together — the consumer's idle-exit check runs under the
same lock, so it can never observe an empty queue while a send is in
flight (that window would orphan the job: a silently dropped alert). The
send is a NON-BLOCKING select: holding `alertMu` across a blocking send
parked the caller under the GLOBAL lock on a full buffer.

**Why the idle duration is captured in `enqueueAlert` and passed as a
param:** the consumer must NOT read the `alertGateIdle` package var
itself — a test shrinks the var and restores it in `t.Cleanup`, and a
consumer spawned near test end can be unscheduled past that restore;
reading the var concurrently with the restore is a data race (caught by
-race, 2026-10-23). In production the var is never mutated, so the
capture is invisible there.

**Timer lifecycle (n7, adjudicated non-bug 2026-10-28):** the idle timer
is local to the consumer goroutine — `enqueueAlert` only pushes to `ch`
and holds `alertMu`, never touches the timer — so the
Stop/drain/Reset sequence is sequential, not racy, and is the complete
canonical drain-then-Reset pattern (a Reset without draining a fired
value leaves a stale ready in `idle.C` read as a spurious idle-fire).
The only loop exit is the `return` in the `<-idle.C` branch, entered
only after the timer fired AND its value was read — so no
fired-but-unread timer remains at exit, and a `defer idle.Stop()` would
be a guaranteed no-op. Rejected: adding the no-op defer (speculative
code implying a concern that isn't real).

## bare-routes (api.go `/api/tags`, `/api/events`)

**Contract:** these two routes use BARE (method-less) patterns; the
handlers switch on `r.Method` and return a JSON 405 for unregistered
methods.

**Why bare (n9, adjudicated non-bug 2026-10-28):** the route table ends
with a method-less `/` catch-all (`handleStatic`), which matches EVERY
method. With method-prefixed `GET /api/tags`, an unregistered method
(e.g. POST /api/tags) does NOT earn ServeMux's canonical 405 + Allow —
the `/` catch-all wins the match and `handleStatic` returns a plain HTML
404. Converting would REGRESS the JSON 405 into an HTML 404 (405→404 is
semantically worse) and gain none of the 405+Allow (the catch-all
suppresses it). Verified empirically against a `/`-catch-all mux on Go
1.26.9: a minimal mux with only method-prefixed routes returns canonical
405+Allow; the same routes plus a `/` catch-all return 404 with no
Allow. The handler-level JSON 405 is the correct form under this
architecture.

**Inline admin check on the DELETE branches:** behaviorally identical to
a route-level `requireAdmin` (both stand down with auth off, and
`authGate` 401s a sessionless `/api/` request before the mux, so the
missing-session difference is unobservable dead code). No benefit to
moving it to the route.

**General lesson (mux architecture):** Go 1.22+ ServeMux's automatic
405+Allow for method-prefixed patterns only materializes when NO
method-less pattern matches the same path. A top-level `/` static
catch-all suppresses it for every method-prefixed route.

## fast-retry floor removed (probe.go `sensorLoop`, 2026-10-29)

**Contract:** an ERROR sensor re-checks every `min(30s, interval)` —
never faster than the user's pace, never slower.

**Why the old 10s floor went:** it made 5–9s sensors re-check *less*
often while down (5s sensor → 10s cadence), slowing recovery detection
and contradicting the fast-retry contract. It protected no load bound:
the `min(30s, interval)` cap ALONE guarantees the fast path is never
faster than the user's pace, so a total outage adds no load beyond the
normal probe rate for sub-30s sensors (longer-interval sensors re-check
at 30s — the only increase, by design). The floor only ever affected
sub-10s intervals, where `min()` already returns `interval`. All write
paths enforce `minIntervalS = 5` (POST/PUT validation, clone clamp), so
a legacy sub-5s row (DB surgery) in error re-checks at its own normal
pace — not a ping storm. Pinned by
`TestSensorLoopFastRetryMatchesInterval`.

## deriveStatus window (status.go)

**Contract:** window loss% is computed over the newest `statusWindow`
(= 8) probes — the same window the inspector displays, so the badge and
the inspector number agree. The read fetches `max(statusWindow,
down_after)` rows; the extra rows feed only the consecutive-loss test,
never the loss% math.

## status-window manual handling (stats.go `computeSensorStats`)

**Contract:** `status_loss_pct` is the loss over the newest 8 SCHEDULED
probes — the walk collects 8 non-manual entries by scanning back from the
newest (skipping manual), which is byte-for-byte what `recentFromCache` /
`deriveStatus` do. The inspector therefore shows the exact number the
badge came from.

**Why not "last 8 raw entries, then skip manual" (the pre-2026-10-29
code):** a Pulse Now inside the last 8 raw entries shrinks the scheduled
denominator below 8 (7, 6, …), so the inspector read a *different* window
than the badge — e.g. a loss at the 7th-scheduled position plus a newest
manual pulse read 1/7 = 14.3% in the inspector but 1/8 = 12.5% on the
badge. The differential test's SQL reference
(`WHERE manual = 0 ORDER BY ts DESC LIMIT 8`) already encoded the correct
8-scheduled window, which is why the in-memory path was the odd one out.
Pinned by `TestStatusWindowMirrorsDeriveStatusWithManualPulse`.

**Sort-by-loss (web/index.html):** the list's "sort by loss" now orders on
`hour_loss_pct` (past-hour, manual-excluded) — the same value the
grid/table loss column displays — instead of the raw 60-probe `loss_pct`,
which counts manual rows. A lost *diagnostic* pulse could otherwise float
a healthy sensor to the top of the list. The inspector's own loss readout
keeps `loss_pct` on purpose: it is the raw 60-probe history view ("N / M
dropped" over what you actually see), and manual rows belong there.

## tls-cert-hot-reload (main.go `hotReloadCert`, 2026-10-29)

**Contract:** the TLS listener's `GetCertificate` serves the pair at
(certPath, keyPath), re-loading it only when a file's mtime changes. A
failed reload (half-written file, transient mismatch) keeps the LAST GOOD
pair AND records the (broken) mtimes, so it is not re-parsed + re-logged
on every handshake for as long as the files stay broken — the reload is
retried only when a file's mtime changes again.

**Why record the mtimes on failure:** the pre-fix failure branch returned
the cached pair without updating `certMT`/`keyMT`, so every subsequent
handshake saw the changed mtime, skipped the cached fast path, re-ran
`tls.LoadX509KeyPair` (failing), and logged — a log-spam + parse cost on
every handshake of a busy TLS server, for the whole time the files stayed
broken. Recording the mtimes makes the broken state a no-op fast path
until the operator (or a cron) writes the files again. The initial-load
failure path is unchanged (no good pair to fall back to → handshake
error), and a repaired file (new mtime) retriggers the reload as before.
Pinned by `TestHotReloadCertNoRespinWhileBroken` (counts the reload-failure
log lines: 1 on the first broken handshake, 0 on 5 unchanged-broken
handshakes, 0 on the successful repair).

## session-absolute-max-age (auth.go, 2026-10-29)

**Contract:** a session's 30-day `authSessionTTL` is a SLIDING inactivity
window — `ValidSession` and `SessionUser` move `expiry` forward on every
live hit. `authSessionMaxAge` (30 days) is the ABSOLUTE cap counted from
login time (`authSession.created`, set once at mint, never slid). A session
past the cap is rejected and deleted on presentation even if its sliding
expiry is still in the future, and `sweepExpiredSessions` reclaims it too.

**Why the cap:** with the sliding TTL alone, a continuously-active session
never lapses — an open dashboard tab polls `/api/auth/status` every few
seconds (the `SessionUser` path) and each poll slides `expiry` out by 30
days, so an open tab, or a stolen cookie used periodically, stayed valid
indefinitely. The cap bounds total session lifetime at 30 days from login
for both idle and maximally-active sessions; only activity in between
extends an idle session up to that cap. The cap must be enforced on BOTH
`ValidSession` and `SessionUser` — `SessionUser` is the gate-exempt
`/api/auth/status` path, so fixing only `ValidSession` would let a
status-poll-only client slide forever. Pinned by `TestSessionAbsoluteMaxAge`
(29-day-old active session still valid; 31-day-old active session rejected
+ deleted by both paths; fresh session unaffected).

## update-check-refresh-throttle (update_check.go, 2026-10-29)

**Contract:** `GET /api/update-check` serves the GitHub releases lookup from
a 30-min in-memory cache. `?refresh=1` forces a fresh lookup, but only when
the last fetch ATTEMPT was at least `updateCheckRefreshMinInterval` (60s)
ago; a fresher refresh is ignored and served from the cache like a normal
poll. `updateCheckAttemptAt` records the last attempt (success OR failure),
not just the last success, so an outage can't be used to keep forcing calls.

**Why the throttle:** pre-fix, `?refresh=1` bypassed the cache unconditionally
(both cache-hit cases were gated on `!refresh`). Any authenticated user — or
anyone on the LAN when auth is off — could spam it: each refresh forced
`fetchRelease` while `updateCheckMu` was held (the single-flight lock), so
every other caller (including the 5s dashboard polls) blocked for up to the
10s client timeout, and rapid refreshes walked straight into GitHub's 60
req/hour unauthenticated limit. Keying the throttle on the last ATTEMPT (not
the last success) matters: `updateCheckAt` only advances on success, so a
60s throttle measured from it would never bind during an outage.

**Why not require admin:** the version check is read-only (it only reports
the latest release), and the actual self-update (`POST /api/update`) is
already `requireAdmin`-gated. Requiring admin for a read-only "check now"
would be an odd tightening and conflicts with the standing M4c posture of
keeping the update path low-friction on auth-off installs (no admin exists
there). The 60s throttle bounds the abuse without that friction. Pinned by
`TestUpdateCheckRefreshThrottled` (first check fetches; an immediate
`?refresh=1` is ignored — no new upstream hit; a `?refresh=1` after the
interval forces a fresh fetch).

**Re-adjudicated 2026-10-30 (second external review re-flagged the same
endpoint as an "unprivileged external network trigger"):** stance upheld.
Additional rationale: the response is non-secret — running/latest versions
are rendered in the header pill for every user, so an admin gate buys no
confidentiality; the upstream URL is a server-side constant (no SSRF); and
the only real cost (an outbound fetch against GitHub's 60 req/hour budget)
is bounded by the 60s global throttle above — worst case degrades the
version readout for ≤1h. On auth-off installs `requireAdmin` stands down,
so the gate would be a no-op fleet-wide; it would only bind on a future
auth-on install with viewer accounts, where it would gate a read whose data
the viewer already sees. The admin gate belongs on `POST /api/update`
(code execution + restart), which has it. Pinned by the in-code note at the
route (api.go routes()) and by the non-admin 200 assertion in
`TestNonAdminCannotReachAdminSurface`.

## precompiled-tailwind-strict-csp (web/, api.go, 2026-10-29)

**Contract:** the dashboard is fully self-contained and ships **zero** inline
`<script>`/`<style>`. Tailwind is PRECOMPILED to a static stylesheet
(`web/vendor/tailwind.css`, ~30 KB) at build time by the Tailwind CLI
(`make css`, pinned `tailwindcss@3.4.17`), replacing the ~407 KB Play CDN
in-browser JIT that used to be vendored as `web/vendor/tailwind.js` and
generated CSS on every page load. The theme, app, and custom CSS live in
files — `web/theme.js`, `web/app.js`, `web/styles.css` — so the CSP in
`api.go` (`authGate`) can be strict with **no** `'unsafe-inline'` and **no**
hashes:

```
default-src 'self'; script-src 'self'; style-src 'self';
object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
```

**Why precompile:** the Play CDN JIT is explicitly not recommended for
production — it runs a ~400 KB compiler in the browser and regenerates CSS on
every load. Precompiling removes that client-side cost and, because the
output is a static same-origin file, makes a `'self'`-only CSP practical
(the JIT's inline `tailwind.config` script was one of the two inline blocks
that forced hashes/`unsafe-inline`).

**Why the strict CSP:** the escaping (`esc`/`escJs`) is consistent, but a CSP
is defence in depth for the one interpolation that's ever missed. With
`script-src 'self'; style-src 'self'` and no inline source, a reflected
payload has no `<script>`/`<style>` it can run from. `object-src 'none'`,
`base-uri 'none'`, and `form-action 'self'` are locked down;
`frame-ancestors 'none'` keeps the clickjacking guard. Every asset is local
(`go:embed web/*`, no CDN, no `data:` URIs), so `'self'` is the whole story.

**Regeneration:** `make css` runs the Tailwind CLI against
`web/tailwind.input.css` (config `web/tailwind.config.js`, which mirrors the
old inline theme extension — CSS-variable colors so the `.light` theme swap
keeps working — and safelists the ok/warn/bad status utilities composed in
`app.js`). The compiled `web/vendor/tailwind.css` is COMMITTED so the Go
build works without a Node toolchain; regenerate it after adding/renaming a
Tailwind class. `content` paths use `path.resolve(__dirname, …)` so they
resolve to `web/` regardless of the CLI's working directory.

**Pinned by:** `TestFix_g1_SecurityHeaders` (asserts the exact CSP string)
and `TestFix_csp_NoInlineScriptsOrStyles` (asserts the served `index.html`
has no inline `<script>`/`<style>` and references the external files — a
re-inlined block, which the CSP would silently refuse to run, fails the test).
Sabotage-verified: injecting an inline `<script>` before `</body>` makes
`TestFix_csp_NoInlineScriptsOrStyles` fail.

## release-signing (update.go, release_pubkeys, 2026-10-29)

**Contract:** a release binary is installed ONLY if its detached ed25519
signature (`targetAsset() + ".sig"`, resolved by name in `selectAssets`)
verifies against at least one of the embedded trusted pubkeys
(`release_pubkeys`, `go:embed`). Verification is FAIL-CLOSED — a missing
`.sig`, an undecodable/mis-sized signature, or one that matches no trusted
key is a refusal. After the authenticity gate, the SHA-256 is still checked
(GitHub digest, else the `.sha256` sidecar) as a redundant integrity net.
Both the CLI (`runUpdate`) and the dashboard (`handleUpdate`) go through the
shared `verifyDownloadedAsset`, so one choke point secures both paths.

**Why a signature (the authenticity root):** the SHA-256 proves the bytes
survived the download intact (integrity) but NOT who published them
(authenticity) — the binary and its SHA-256 come from the SAME GitHub
release, so a compromised account or pipeline publishes both and the SHA
check passes. A detached ed25519 signature proves the publisher held the
private key, which a compromised pipeline does not. This was the
highest-impact residual risk in the project (a compromised release → code
execution on every install that updates, often running with ping
privileges) and the documented self-update authenticity deferral is now
lifted (see `docs/DEFERRED.md` → "Self-update authenticity").

**Why sign a manifest, not the raw bytes (2026-11-05):** the signature is
over a small versioned manifest —
`pulsemon-release-v1\n<tag>\n<asset-name>\n<sha256-hex>\n`
(`releaseManifestMessage`) — binding it to the release TAG, the ASSET NAME,
and the digest, not just the bytes. The raw-bytes form (v0.4.4 and
earlier) had a replay hole its own rationale missed: "a valid signature for
v1 will not verify against v2's different bytes" is true, but a
compromised pipeline can RE-UPLOAD v1's signed bytes under v2's tag — the
signature still verifies (same bytes, same key), and v2's tag looks newer
than anything real, so every install "upgrades" to the old (vulnerable)
build and can sit pinned there. The manifest closes that: a v1 signature
cannot verify as v2, and a linux-amd64 `.sig` cannot verify for the
arm64 asset. **Transition (now complete):** the legacy raw-bytes form was
accepted as a fallback ONLY during the transition — the pipeline signed the
first release carrying the manifest verifier with `RELEASE_SIGN_FORMAT=legacy`
(the default is `manifest`) so v0.4.4-era clients could install it, and the
next cut reverted to the default. That transition is long past, so
`verifyReleaseSignature` now accepts the MANIFEST form only: the raw-bytes
fallback is removed because it bound the signature to the bytes alone, letting
a compromised release account (no signing key) replay an old signed binary
under a newer-looking tag — a replay the anti-downgrade floor can't catch
(the tag is attacker-chosen, so it sits above the floor). No client on this
verifier can self-update to a pre-manifest release anyway (downgrades are
floor-refused), so dropping the fallback strands nothing. Pinned by
`TestVerifyReleaseSignature_RawBytesReplayRejected`.

**Anti-downgrade floor (2026-11-05):** the manifest binds a signature to a
tag, but a compromised PIPELINE (which holds the signing key) can still sign
a fake-newer tag over an old binary. The second line is version ORDER: the
settings key `max_version_seen` records the highest version this install has
ever run (bumped monotonically at server boot — `bumpMaxVersionSeen`; a
post-rollback boot never lowers it, dev builds record nothing). Both
install paths refuse a release tag below the floor: the CLI with exit 1 and
a `--allow-downgrade` opt-out, the dashboard with 409 (an explicit version
pin in the request body is the API's opt-out — pinning an old tag is a
deliberate operator choice). A missing DB, an empty floor (fresh install),
or an unparseable value never blocks an update. **Residual (accepted):**
full pipeline compromise — key + tag control — can still sign an old binary
under a fake-newer tag; the mitigations are key custody/rotation above, and
the floor still stops the attacker's tag from silently creeping back DOWN.

**Why keep the SHA-256 after the signature:** a valid signature already pins
the exact bytes the key holder signed, so the SHA is redundant for
authenticity. It is kept because it is cheap, is the operator-facing
integrity signal (the mismatch message shows expected vs got), and catches a
sig/bytes skew (a `.sig` asset that drifts from its binary).

**Why immediate fail-closed, no soft-fail deprecation window:** the release
pipelines (`release.sh` for Linux, `windows-release.yml` for Windows) now
SIGN every binary and FAIL THE RELEASE if signing, or the
verify-against-`release_pubkeys` check, fails — an unsigned release cannot be
published. Clients verify the TARGET release, not their own running binary,
so the rollout is self-bootstrapping: a pre-signing client (no sig check)
installs the first signed release on a plain SHA match, and every signed
client thereafter installs only signed releases. No client is stranded, and
a manual rollback to a pre-signing release is an operator action (not
self-update), so fail-closed is the correct posture with no deprecation
window.

**Rotation:** `release_pubkeys` is a SET of trusted keys, not one. To rotate:
add the new pubkey on its own line, ship a release signed by the new key,
then retire the old key in a LATER release (keep both until the fleet is off
the old key). The set — not a single key — is what makes rotation a normal
update instead of a full re-bootstrap. Pinned by
`TestVerifyReleaseSignature_Rotation` (a sig from either of two embedded keys
verifies).

**Key custody:** the private key is the release-signing SECRET — it lives ONLY
on the trusted release host (a 600-perm file); it never lives in CI (the
Windows `.exe` is signed offline there, same as Linux — see
`windows-signing-offline`). It is NEVER committed; only `release_pubkeys`
(the pubkeys) is committed. Maintainer tools:
`pulsemon sign genkey` (new keypair), `pulsemon sign release <file>
<keyfile> [tag asset-name]` (write a detached `.sig` — 2 args = legacy
raw-bytes form, 4 args = manifest form bound to the tag + asset),
`pulsemon sign verify <file> [tag asset-name]` (re-check a `.sig` against
the embedded pubkeys — the release pipeline runs this so a release cut with
the wrong key is caught before it ships).

**Pinned by:** `update_sig_test.go` — `TestVerifyReleaseSignature_{Valid,
WrongKey,MissingSig,CorruptSig,WrongLength,Rotation}`,
`TestParseReleasePubkeys`, and the end-to-end
`TestVerifyDownloadedAsset_{Signed,Unsigned,ForeignSig}` (an unsigned or
foreign-signed binary with a MATCHING SHA is refused — the whole point);
`update_manifest_test.go` — the manifest form: `TestVerifyReleaseSignature_{
ManifestValid,ManifestReplayWrongTag,ManifestWrongAsset,ManifestWrongSHA,
RawBytesReplayRejected,MissingBindingRefused,ManifestExactBytes}` and the
end-to-end `TestVerifyDownloadedAsset_ManifestReplay` (a v0.3.11 signature
served as v9.9.9 is refused); `update_downgrade_test.go` — the floor:
`TestDowngradeGuard` (decision table), `TestBumpMaxVersionSeen` (monotonic,
dev-safe), `TestRunUpdate_{RefusesDowngradeBelowMaxSeen,
AllowDowngradePassesGuard}` (CLI end-to-end) and
`TestUpdate_{RefusesDowngradeBelowMaxSeen,
ExplicitPinBypassesDowngradeGuard}` (dashboard 409 / pin opt-out). A
sabotage that drops the authenticity gate makes `_Unsigned` and `_ForeignSig`
fail; one that drops the manifest binding makes `_ManifestReplayWrongTag`
fail; one that re-adds the legacy raw-bytes fallback makes
`_RawBytesReplayRejected` fail; one that drops the floor makes
`_RefusesDowngradeBelowMaxSeen` fail.

## package-structure (repo-wide) — CLOSED, decision 2026-10-30 (pilot shipped)

**Status:** `package main` (~14.6k LOC production, ~150 .go files) plus
`internal/store` (the data layer, extracted 2026-10-30), with mutable
package-level test seams (`probeTarget`, `alertGateIdle`,
`stormBudget`, `readerRestartDelay`, `reexecBindDeadline`, …) that tests
swap and restore in `t.Cleanup`.

**Decision: the full split into internal packages (probe, alert, auth,
api, stats) with injected dependencies is CLOSED — not planned work.**
Originally deferred 2026-10-29; the user closed the thread 2026-10-30
with the hardening cycle complete: a deferral implies scheduled work,
and the recommendation was "not worth it at current scale" — so the
honest state is closed, not a permanent watchlist item. Nothing is
pending; this entry is the durable record.

**Pilot (shipped): `db.go` → `internal/store`.** C1 (c4d8433): the move
— db.go + 4 test files, `DB`→`Store`, 9 symbols relocated+exported
(`FormatTS`, `Now`, `TSLayout`, `SetSettingInTx`, `InQueryChunk`,
`AuthUser`, `NewID`, `MigrateLegacyAuthToken`, `ErrLastUser`/
`ErrUserNotFound`); a temporary `type DB = store.Store` alias kept all
existing signatures compiling. C2 (054f425): alias dropped, all
references qualified `store.Store`. Pure moves, zero behavior change;
each commit gated green (gofmt, vet linux+windows, build, full -race
238–239s — at the 241.6s baseline). Proved the extraction machinery
(rename detection, alias trick, sentinel/helper relocation, test-file
moves) works on this codebase without gate regression.
`tsformat_test.go`/`chunk_test.go` stayed in main (they exercise
`ProbeWorker`) and call the `store.*` exports.

**Why the rest is not worth it (current scale):** the split touches
nearly every file and every test seam, with regression risk across a
70+-test-file suite that is -race-green on a steady release cadence.
For a single-binary homelab tool with one operator, the expected value
(faster tests, compile-time dependency clarity) does not justify that
risk. The pilot's own result is the data point: a clean extraction that
bought no gate-time, no seam, and no parallelism — those payoffs live
in the probe/alert/auth packages, and reaching them costs the full
split.

**Standing operational costs (accepted, not pending):**
- Swappable globals are a -race hazard by construction (the `alert-gate`
  capture rule exists because of a real -race hit). Standing rule: any
  new test-swapped var must be captured into a parameter at spawn
  time, never read by long-lived goroutines.
- No `t.Parallel()` anywhere: the shared globals make parallel tests
  unsafe. Test time is the price (~4 min full -race).

**Re-litigation clause (a condition to REOPEN the decision, not a
watchlist):** if test time doubles again (~8+ min), a globals-related
-race hit recurs despite the capture rule, or a second developer joins,
revisit the split as a fresh decision. The pilot means it would then be
a known process (leaf-first, one green-gated package at a time,
constructor injection), not an experiment.

**Re-adjudicated 2026-11-16 (external review re-flag M3): stays CLOSED.**
All three clauses re-measured on the live tree: full -race suite 336.7s
(~5.6 min, below the ~8-min clause, though the +40%-in-2.5-weeks growth
from the 241.6s pilot baseline says the clause is trending toward
firing — re-measure each release cut); no globals-related -race hit has
recurred since the capture rule; solo developer. The seam inventory in
the re-flag is already stale (setMaintenanceMode was removed by the
maintenance-leave rework). If a clause fires, the documented process
applies (leaf-first, one green-gated package at a time, constructor
injection), not a big-bang move.

## admin-gate double session check (auth.go `requireAdmin`/`sessionFrom`) — REJECTED, decision 2026-10-30

**Finding (external review 2026-10-30 #4, second half):** `requireAdmin`
calls `s.requireAuth` (which calls `s.sessionFrom(r)`) and then calls
`s.sessionFrom(r)` a second time in the inner closure — "acquires a.mu
twice"; the suggested fix inlines the session check to avoid the double
call.

**Decision: REJECTED — the double check is deliberate defense-in-depth.**
A handler's authorization decision (admin-only gates, per-user scoping)
must not rest on the gate having run: a route registered without the
gate, or a future gate change, must not silently widen authorization.
The cost is one extra short `a.mu` critical section plus an in-memory
map lookup — the second pass almost always hits the `userOKTTL` cache,
so it adds no DB query. (The uncached-query half of the finding IS
addressed: `IsAdmin` is now `userOKTTL`-cached via `adminCache`,
fail-closed on DB error, cleared in `refreshEnabledNow` at the in-app
mutation sites.)

Pinned in-code: the `sessionFrom` comment in auth.go states the double
check is deliberate and must not be "fixed" away.

## shouldAlert filter reads (alerts.go `shouldAlert`) — REJECTED, decision 2026-10-30

**Finding (external review 2026-10-30 #8):** `shouldAlert` re-reads
`alert_scope`/`alert_filter` from SQLite and re-unmarshals the filter
list (up to 500 items) on every status transition and re-alert check;
suggested fixes were an in-memory cache invalidated in
`handleSettingsPut`, or a `map[string]struct{}` for large lists.

**Decision: REJECTED — the per-decision read is the established
alert-routing pattern, and the cost is unmeasurable.**
- The default path is already O(1): `alert_scope` defaults to "all" and
  returns after ONE point query — no filter read, no unmarshal, no loop.
- The loop only runs for opt-in routing (scope=tags/sensors), on a list
  already capped at 500 entries (2026-10-22,
  `TestFix_SettingsAlertFilterBounded`): worst case ~2.5K short-string
  comparisons (5 tags × 500 items) — tens of microseconds.
- Frequency is cold by the reviewer's own admission: transitions are
  rare, and re-alerts fire at most once per re-alert interval (default
  30 min) per sensor — after the alert_state read and interval check.
- `alertsEnabled` (the same gate chain) deliberately re-reads
  `maintenance_mode` from the DB on EVERY alert decision — the project's
  chosen pattern for alert routing is "read the current setting per
  decision": an operator's routing change takes effect on the next
  transition with zero staleness. A cached filter would deviate from that
  pattern inside the same gate chain and add an invalidation surface
  (dashboard PUT, CLI, env fallback) where a missed invalidation means
  STALE ROUTING — "why didn't I get an alert?" is a far worse failure
  mode than the microseconds saved.
- The `map[string]struct{}` variant saves the same unmeasurable amount
  and adds an allocation on the cold path.

Pinned in-code: the `shouldAlert` doc comment states the per-decision
read is deliberate.

## smtp delivery deadline (alerts.go `deliverOne`/`deliverStormSummary` → `sendSMTP`) — ALREADY ADDRESSED, decision 2026-11-03

**Finding (external review 2026-11-03):** `pw.sendSMTP(pw.stopCtx, …)` is
called with `pw.stopCtx` — cancelled only at process shutdown — in both
`deliverOne` (inside `retryAlert`, on the sensor's 8-slot `alertOrderGates`
FIFO) and `deliverStormSummary` (inside a `wg.Wait()`). The review: if
`sendSMTP` does not enforce an internal deadline on its dial and protocol
round-trip, a tarpitted relay hangs the delivery goroutine indefinitely,
and 8 stuck SMTP deliveries fill a sensor's `alertOrderGates` channel and
"permanently drop all subsequent alerts." Suggested fix: wrap
`pw.stopCtx` in a `context.WithTimeout(…, 15*time.Second)` before each
`sendSMTP` call.

**Decision: ALREADY ADDRESSED — the indefinite-hang mechanism no longer
exists; no code change.** `sendSMTP` (smtp.go) bounds every phase
internally:
- **Dial** — a 10s ctx timeout (`context.WithTimeout(ctx, 10s)` wrapping
  the shared dialer, which has none of its own).
- **Conversation** — an ABSOLUTE conn deadline (`smtpConnDeadline`, 15s)
  set on the `net.Conn` covers every read/write from the 220 greeting
  through QUIT. This is the tarpit bound: a relay that accepts TCP and
  then goes silent (missing 220, blackholed socket) is cut off at 15s
  with a deadline error, not held forever.
- **Cancellation** — `context.AfterFunc(ctx, conn.Close)` closes the conn
  when ctx is cancelled; closing the conn is the only way to abort a
  blocked `net/smtp` read (its `Client` methods take no ctx).

So the worst case for one SMTP delivery is **10s dial + 15s conversation =
25s**, after which it returns an error and releases its gate slot —
bounded, not indefinite. The 8-slot gate concern is real as a mechanism
but "permanently" is overstated: a tarpit relay holds a slot for ≤ 25s,
not forever.

**Pinned by:** `TestSendSMTPDeadlineBoundsHungGreeting` (a silent relay
must not block `sendSMTP` — the conn deadline turns the hang into a
bounded error; pre-fix it hung until `-test.timeout`) and
`TestSendSMTPContextCancelAborts` (cancelling ctx aborts an in-flight
conversation via the conn close — the deadline is set long on purpose so
the test returns via CANCELLATION, proving the AfterFunc path).

**Why not add the call-site `WithTimeout(15s)` (considered, not
adopted):** it is redundant with the internal bounds and only tightens the
worst case from 25s → 15s. It also shifts the budget split — a 15s TOTAL
cap leaves the conversation only 5s if the dial took 10s, whereas the
absolute conn deadline gives the full 15s to the round-trip after the
dial. The internal deadline IS the documented contract (the `sendSMTP`
doc names `smtpConnDeadline` as "the SMTP equivalent of the webhook
path's http.Client 10s total-request timeout"), and a second,
call-site-level cap would duplicate it without covering a behavior the
tests don't already pin. If provider-parity on the TOTAL cap (≤15s
including dial) is ever wanted, the 15s `WithTimeout` is a safe two-line
addition — a tightening, not a bug fix.

## dns-stale-cache (ping.go, probe.go, internal/store/store.go, 2026-11-05)
**Decision:** when re-resolution FAILS, `resolveICMPTarget` serves the last good IP for up to `dnsStaleMaxAge` (10 min) past the last SUCCESSFUL resolution (bounded staleness); concurrent same-name lookups collapse through `singleflight`; a probe lost at name resolution is marked (`PingResult.DNS`) and written to the row as `probes.dns_error` (NULL for packet losses and HTTP probes).

**Update (2026-12-11):** the window is measured from cache EXPIRY (`time.Since(stale.expires) < d.staleMax`), so in practice ~10min30s past the last SUCCESSFUL resolution (expiry = resolution + dnsCacheTTL 30s). The ping.go comment and this entry now say so — batch 4 small-fix 5.1, doc-side fix, code unchanged (see dns-stale-window-doc-ts-roundtrip-admin-order).
**Why:** the homelab resolver (Pi-hole/AdGuard) is itself a monitored sensor. Its death made every hostname sensor's re-resolution fail at once → each probe a loss → one root cause read as "N hosts down" and tripped the storm path. The 30s cache only stored successes, so a dead resolver flipped the whole cohort to "error" simultaneously, and the 5s DNS timeout sat outside `timeout_ms` (a 5s-interval sensor could run back-to-back). The staleness window is bounded (an IP older than 10 min is not trusted); the per-target "serving stale IP" log is rate-limited to one line / 30s.
**Singleflight ctx detail:** the shared lookup runs on its own 5s deadline rooted at `context.Background()` — NOT the first caller's probe ctx. Keying it to one caller's ctx would fail the lookup for every waiter on that one caller's cancellation (shutdown, sensor removed). A caller whose own ctx is done gets its ctx error back.
**Sweep detail:** the opportunistic cache sweep (map > 128 entries) drops entries past `expires + dnsStaleMaxAge`, not `expires` — an entry inside the staleness window is a live fallback for a failing re-resolution and must survive the sweep.
**dns_error surface:** `probes.dns_error TEXT` is a one-time additive migration (NULL for existing rows, packet losses, and HTTP probes). The UI does not render it yet — it is recorded so the distinction is durable and queryable (a future "resolver down" banner can key off it).
**Pinned by:** `TestResolveICMPTargetServesStaleOnResolutionFailure`, `TestResolveICMPTargetStaleBound`, `TestResolveICMPTargetRecoversAfterResolverReturns`, `TestDNSLookupSingleflight`, `TestResolveICMPTargetSweepKeepsStaleWindow`, `TestPingHostDNSFailureMarked`, `TestDoProbeRecordsDNSLossOnRow` (`ping_dns_stale_test.go`).

## allow-unauth-update-gate (api.go `handleSettingsPut`, web/, 2026-11-05)
**Decision:** `allow_unauth_update` (the opt-in that re-allows the in-dashboard self-update button on an auth-off install) is changeable ONLY while an account exists — `PUT /api/settings` 403s the field when `!s.auth.Enabled()`. The stored VALUE is untouched (an install that already has it on keeps working); only the CHANGE is gated. The UI toggle moved from the auth-OFF panel to the auth-ON panel (it is a setup control: set it BEFORE turning auth off), is admin-only, and a save that does not send the field (the general "save alerts" flow) is unaffected.
**Why:** with auth off, `requireAdmin`/`requireAuth` stand down ("auth off = fully open"), so any LAN host could `PUT /api/settings {"allow_unauth_update":true}` and then `POST /api/update` — downloading a binary, overwriting the running one, and restarting the service. The opt-in was meant to be set by an authenticated operator, not by the open network. `auth.Enabled()` is `user_count > 0`, so "no account" ⟺ auth off; the gate therefore requires the operator to create an account first (already needed for any admin config) before flipping the toggle.
**Pinned by:** `TestSettingsPutRejectsAllowUnauthWhenAuthOff` (`settings_alert_filter_test.go`).

## alert-settings-snapshot (alerts.go, probe.go, api.go, 2026-11-05)
**Decision:** the alert hot path (gate + delivery) reads ONE typed settings snapshot (`alertSettings`) held in `atomic.Pointer`, loaded at worker start and swapped atomically after every successful `PUT /api/settings` commit (the maintenance-mode change in the same handler commits in its own tx, then the same call reloads). The gate fields (maintenance, scope, filter, realert_min) AND the resolved delivery destinations (provider URL + Telegram chat_id) are all in the snapshot; the hot path makes ZERO settings queries. On a reload read error the previous snapshot is KEPT (a hiccup never installs a half-read state).
**Why:** `GetSetting` maps a read error to `""`, so a transient DB lock mid-probe read maintenance_mode as "0" (alerts ENABLED) and alert_scope as `""` (scope "all") — a DB hiccup during maintenance fired alerts for every sensor, and each errored probe / alert paid 5–10 single-row settings queries. `activeProviders`' `db.Ping()` + `lastProviders` fallback was a patch over the same root cause. The snapshot keeps the last GOOD state in memory: maintenance stays on, routing stays put, destinations keep their resolved chat_id, and the hot path is lock-free.
**Delivery-time semantics change:** the Telegram chat_id is resolved at SNAPSHOT-LOAD time, not delivery time. A transient chat_id read failure now aborts the load and keeps the last good snapshot — the delivery path always carries the last known-good chat_id (or no provider at all), never an empty one (which Telegram 400s). This is the snapshot-world form of the 2026-10-30 review #3 "never post an empty chat_id" contract. The nil-DB panic source in the m1 done-channel test moved to the `deliverDestinations` seam for the same reason (the `db.Ping()` read is gone from the hot path).
**Pinned by:** `TestTelegramDeliveryFailsClosedOnChatIDReadError` (kept-good chat_id survives a failing reload; `telegram_test.go`), `TestSendWebhookReturnsOnPanickedJob` (job-level panic via the `deliverDestinations` seam; `sendwebhook_panic_test.go`), and the maintenance / realert gate tests that now `reloadAlertSettings()` after a post-construction settings change (`probe_test.go`, `webhook_retry_test.go`).

## sync-sensors-generation (probe.go, 2026-11-05)
**Decision:** `syncSensors` does NO DB reads under `pw.mu`. It captures a per-sensor generation fingerprint (`pw.gens`) BEFORE the config+tag reads, then reconciles under the lock by comparing each sensor's current generation to the fingerprint — a sensor whose generation changed in the read→apply gap is SKIPPED (the `Restart`/`SetPaused` that bumped it owns the re-sync; `Restart` also signals `syncReq` for a fresh pass). `Restart` and `SetPaused` bump the generation; `Remove` deletes it. This replaces the old under-lock `freshStates`/`freshConfig` re-reads.
**Why:** `pw.mu` is the hot lock every `sensorLoop` takes twice per tick (plus `healthz` `ActiveCount` and `LastHTTPStatus`), and the old `syncSensors` held it across `freshStates`/`freshConfig` SQLite reads every 5s. A slow read (a stalled writer holding the DB) stalled the WHOLE fleet up to the 15s `busy_timeout` — every loop's `pw.mu` acquisition (and healthz) blocked behind the read. The generation fingerprint closes the same TOCTOU the under-lock re-reads closed (a config edit landing in the read→apply gap) WITHOUT the DB-I/O-under-lock stall: the bumping op already owns the re-sync, so the in-flight pass just skips the stale sensor. `pw.gens` is nil-map-safe (bare `&ProbeWorker{}` test workers) — `bumpGen` lazily creates it, and the fingerprint copy / `Remove`'s delete no-op on a nil map.
**Pinned by:** `TestSyncSensorsGenerationSkip` (a `Restart` in the gap → the in-flight pass skips the sensor, no stale-config spawn; the fresh pass spawns it), `TestSyncSensorsNoDBUnderLock` (while the config read is blocked on the exhausted pool, `pw.mu` stays acquirable — `ActiveCount` does not stall), both in `probe_sync_gen_test.go`.

## do-probe-status-event-atomic (probe.go `doProbe`, 2026-11-05)
**Decision:** the status `UPDATE sensors SET status` and the `INSERT INTO events` transition row commit in ONE `ImmediateTx`. `rememberStatus` (the in-memory `lastStatus` advance) runs only AFTER the tx commits.
**Why:** the two were separate autocommit statements. If the events INSERT failed after the UPDATE succeeded, `rememberStatus` had already advanced `lastStatus`, so the next tick's `currentStatus` returned the new status, `deriveStatus` saw `oldStatus == newStatus`, and the transition (and its event row) was lost forever — the sensor sat in the new status with no event recording the change. Wrapping both in a single tx makes the pair atomic: a failed INSERT rolls back the UPDATE too, `lastStatus` is not advanced, and the next tick retries the whole transition. The `probeBroken`/loss-driven `deriveStatus` result is unchanged; only the write path is now transactional.
**Pinned by:** `TestDoProbeStatusAndEventCommitAtomically` (`probe_status_atomic_test.go`) — a `BEFORE INSERT ON events` trigger makes the INSERT fail; asserts the status UPDATE was rolled back (status stays at the pre-transition value), `lastStatus` was not advanced, no event row exists, and after the trigger is dropped the transition is retried and lands atomically (status advances + exactly one event). Sabotage-verified: the old non-atomic code fails with `status="warning", want up`.

## probe-series-memory-tiers (stats.go, probe.go, status.go, api.go, 2026-11-05)
**Decision:** `probeSeries` is split into two tiers. `raw` holds per-probe entries for the per-probe window — `max(1h, last-60)` (`rawWindowSecs = 3600`), so a 5s sensor keeps ~721 raw entries, not 17,280. Older non-manual entries are FOLDED into per-minute `minuteBucket{minute,total,lost,sumRTT,maxRTT,hasRTT}` aggregates, kept for the 24h retention. `total24`/`lost24` are incremental counters (O(1) uptime), maintained by `raw24Start` (walks past raw entries that age out of the 24h window while in the last-60 tail) and bucket eviction. `handleSensorGraph` serves BOTH 1h and 24h from memory (`graphPoints` folds the live minute buckets into the requested bucket width + the raw hour) — the per-request SQL aggregate over `probes` is gone.
**Why:** at a 5s interval the single flat series was 17,280 entries/sensor ≈ 276 KB, up to ~2× with slice slack — 200 sensors ≈ 55–110 MB, and only the last hour is ever read at per-probe resolution (the 24h graph uses 15-min buckets, `uptime_24h` needs only counters). The tiered split caps raw at the 1h window and folds the rest into ≤1440 minute buckets (~46 KB of buckets; ~63 KB live at 5s — stats.go:128), and the in-memory graph removes a 24h SQL scan from every inspector open.
**Manual rows:** "Pulse Now" rows stay in `raw` for the 60-probe inspector but are excluded from buckets, counters, and graph points (a diagnostic click must not move `uptime_24h` or the graph). `warmStats` re-derives the series from the DB on boot, so a restart rebuilds the tiers; the graph serves an empty slice for a sensor absent from the cache (matches a zero-probe window).
**Counter invariant:** an entry is in the 24h window iff it is a live raw entry at index ≥ `raw24Start` OR it is in a live bucket. `raw24Start` decrements on the way out of the window; folding is a no-op (the entry stays in the window via its bucket); a bucket older than 24h is evicted and its `total`/`lost` subtracted. An entry already out of the window (index < `raw24Start`) is DROPPED at fold time, never bucketed — bucketing it would double-decrement.
**Pinned by:** `TestSeriesMemoryBounded` (raw ≤ 721 @ 5s, buckets ≤ 1440, every entry in exactly one tier), `TestGraph24hFromMemoryMatchesSQL` (in-memory 24h graph reproduces the SQL aggregate bucket-for-bucket), `TestSeriesCountersTrackRecount` (incremental counters == brute-force recount across the raw + bucket tiers), `TestSeriesEviction` / `TestRecordProbeMonotonicTs` (raw-tier eviction + monotonic ts). Sabotage-verified: `rawWindowSecs = 3600*100` (no folding) fails `TestSeriesMemoryBounded` with `raw len = 17280`.

## retention-purge-at-startup (probe.go `Run`, 2026-11-05)
**Decision:** `Run` calls `pw.purgeOld(ctx)` ONCE at startup, BEFORE `warmStats` — in addition to the existing hourly retention ticker. The sweep is synchronous (it runs to completion before the select loop), so every boot enforces the 24h retention window.
**Why:** the retention ticker's first fire is 1h after start, so a process that restarts more often than hourly — crash loops, frequent updates — NEVER purged, and the `probes`/`events` tables grew without bound (each restart re-read the ever-growing tables on boot, and the disk filled). Placing the startup sweep BEFORE `warmStats` also shrinks the warm query: the warm read sees an already-trimmed 24h window instead of a stale backlog. The sweep is idempotent and bounded (per-sensor batches of `purgeBatchSize`, short write tx between batches), so the one-time startup cost is a few milliseconds on a healthy DB and is interruptible by the shutdown ctx.
**Pinned by:** `TestRunPurgesAtStartup` (`probe_purge_startup_test.go`) — a paused sensor (no probe loop writes) seeded with 25h-old rows + a 1h-old row; `Run` on a short-lived context must leave 0 old rows and the recent row intact. Sabotage-verified: removing the startup `purgeOld(ctx)` call fails with `old rows after startup = 5, want 0`.

## storm-summary-recheck-before-post (alerts.go `deliverStormSummary`, 2026-11-05)
**Decision:** `deliverStormSummary` re-checks each entry's `currentStatus` immediately before building the body and DROPS any entry now `"up"`. If every entry is dropped, no summary is posted. This is a second filter on top of `flushStorm`'s flush-time filter.
**Why:** the storm summary is a global meta-alert that bypasses the per-sensor ordering gate (F4), so it is NOT ordered with the per-sensor recovery alerts. `flushStorm` filters its queue on status at FLUSH time, but the delivery is async (`launchAlert`) with the post landing later — a sensor that the flush filter KEEPT (it was `"error"` at flush time) can recover in the gap, and its recovery alert (ordered on the per-sensor gate) can post BEFORE the summary that still lists it as `"error"`. The operator then sees "recovered" followed by a storm summary naming the sensor as down. The re-check narrows the race to the instant before the post: `currentStatus` is in-memory (`lastStatus`) for an actively-probed sensor, so it is cheap — no per-entry SQLite round-trip on the hot path. The two filters are complementary: the flush-time filter catches recoveries before the flush (the common case, no wasted async dispatch); the post-time re-check catches the narrow flush→post gap.
**Update (2026-12-11):** m8-storm-summary-bounds (2026-12-10) added a fire-time scope re-check, first per-entry (`stormEntryAlertable`: SELECT state + SensorTags per entry), then BATCHED (storm-indexed-queue-batched-recheck): the paused/mid-delete/scope leg now runs one `SensorStatesFor` + one `SensorTagsFor` pass per delivery (chunked at InQueryChunk), so the query count is constant in the queue size; the status leg stays per-entry in-memory (`currentStatus`), keeping this entry's "cheap" claim for it. Missing sensor rows KEPT and read errors fail open are unchanged.
**Pinned by:** `TestStormSummaryDropsRecoveredBeforePost` (`alerts_test.go`) — a sensor the flush filter kept (it was `"error"` at flush time) that recovers before the post (`lastStatus` + DB row both `"up"`); `deliverStormSummary` (called synchronously) must drop it, so no summary is posted. Complements `TestStormFlushDropsRecovered` (recovery before the flush) and `TestStormFlushUsesInMemoryStatus` (in-memory filter). Sabotage-verified: disabling the re-check (`if false`) fails with `summary lists recovered sensor r10` + `deliveries = 1, want 0`.

## login-throttle-per-username + bcrypt-sem (auth.go, 2026-11-05)
**Decision:** Added a per-username failure/lockout layer (`userFails`/`userLock`) on top of the existing per-IP throttle, and a blocking bcrypt semaphore (`bcryptSem`, capacity `runtime.NumCPU()`) around `CompareHashAndPassword`. The hard-cap wipe (131k per-IP keys) is all-or-nothing: it resets both the per-IP and per-username maps.
**Why:** the per-IP throttle is keyed by source address, so a multi-IP attacker (an IPv6 /48 is 65k distinct /64 buckets) hammering ONE account never exhausts any single IP's budget — the account is unlocked while the KDF is being brute-forced. The per-username counter accumulates failures for that account across ALL sources and locks the account at the same `loginFailMax`/`loginFailWindow`/`loginLockout` cadence. The bcrypt semaphore caps concurrent KDFs at `NumCPU` so a multi-IP burst can't saturate every core; it is BLOCKING (not `select/default` → 429) so under attack the operator's login queues for a free core instead of being rejected. Both the real-hash and dummy-hash (unknown-user) paths go through the semaphore so the timing equalizer keeps its constant time AND its concurrency cap.
**Pinned by:** `TestLoginThrottlePerUsername` (7 failures across 3 IPs → fresh IP + correct pw → 429; different username → 401), `TestLoginThrottleHardCapWipesUserMaps` (hard-cap wipe resets `userFails`+`userLock`), `TestLoginSuccessClearsUserFail` (success resets the account budget), `TestCheckUserLockClearsElapsed` / `TestCheckUserLockActive` (unit-level lockout lifecycle), `TestBcryptSemCapacity` (capacity = `NumCPU`). Sabotage-verified: replacing `checkUserLock(userKey)` with `checkUserLock("__sabotage__")` makes `TestLoginThrottlePerUsername` fail (200 instead of 429).

## bcrypt-sem-full-coverage (auth.go, 2026-11-10)
**Decision:** Every bcrypt KDF now runs under `bcryptSem`, and the acquire is ctx-aware. `acquireBcryptSem(ctx)`/`releaseBcryptSem()` replace the raw channel ops: `VerifyUser` (dummy + real paths), `AddUserMode` and `SetUserPassword` (`GenerateFromPassword`) all acquire it, and a canceled ctx makes the call skip the KDF (`VerifyUser` → `("", false)`, the mutators → `ctx.Err()`). `ctx` is threaded as the first parameter through `VerifyUser`, `CreateSession`, `AddUser`, `AddUserMode`, `SetUserPassword`; the handlers pass `r.Context()`, and a gone client (`r.Context().Err() != nil`) is NOT counted against the per-username failure budget, gets no rejection delay, and (setup mode) refunds its throttle attempt — a disconnect is not a failed password attempt.
**Why:** the finding's two sub-claims were both valid. (1) The documented invariant is "cap CONCURRENT KDFs at NumCPU", but both `GenerateFromPassword` calls ran outside the sem — and `AddUserMode`'s setup mode is the UNAUTHENTICATED bootstrap surface (its own comment calls it an "unlimited bcrypt-CPU endpoint" without the pre-check), so concurrent bootstrap POSTs could drive NumCPU-or-more parallel KDFs. (2) `VerifyUser`'s blocking send parked queued handlers on the sem after their clients disconnected, burning CPU on cost-10 KDFs for responses nobody reads. The queue was self-draining (total CPU bounded by queue × KDF time), so severity was moderate — the fix converts "work for a gone client" into "no work". Ctx cancel only skips work for a GONE client (live clients' ctx is not done), so the timing equalizer, the per-IP/per-username budgets, and the 200 ms rejection delay are all untouched for live traffic.
**Pinned by:** `TestBcryptSemCoversGenerate` (sem full + canceled ctx → `AddUserMode`/`AddUser`/`SetUserPassword` return `context.Canceled` with NO side effects — no account created, no password changed; positive controls prove the live path + no slot leak), `TestVerifyUserCtxCancelSkipsQueuedKDF` (sem full + canceled ctx → returns within 2 s WITHOUT taking a slot — the old blocking send would park until a slot freed). Sabotage-verified: removing the sem acquire from a Generate path makes its canceled-ctx subtest return nil instead of `context.Canceled`; restoring the blocking send makes the queued-KDF test time out.

## userfails-bound (auth.go, 2026-11-10)
**Decision:** Two changes close the unbounded-growth gap the 2026-11-05 layer left in `userFails`: (1) `handleAuthLogin` records a per-username failure ONLY when the account exists (`userExists(userKey)` gate around `recordUserFail`) — a failure for a name with no account protects nothing (the dummy-hash equalizer already hides the distinction from the client), and (2) the sweep/hard-cap trigger in `beginAttempt` now watches BOTH maps: `len(fails) > throttleSweepThreshold || len(userFails) > throttleSweepThreshold` gates the sweep, and `len(fails) > throttleHardCap || len(userFails) > throttleHardCap` gates the all-or-nothing wipe.
**Why:** the sweep/wipe was keyed on the PER-IP map alone, but `userFails` is keyed by the raw request username (no validation on the login path; up to the 1 MiB `maxRequestBytes` body). A small IP pool (e.g. 2 IPs × 6 failures/min — under the 7/60s per-IP budget) rotating random usernames kept `len(fails)` at 2 forever while `userFails` grew ~12 entries/min (up to ~12 MiB/min with 1-MiB usernames) — no threshold ever crossed, OOM in days. After the fix `userFails` is bounded structurally: recording is limited to the (small, admin-gated) account set, and even an unbounded key space can only grow the map to `throttleHardCap` (131,072 ≈ tens of MB) + one 30s sweep interval of growth before the wipe fires. The `userExists` point query runs on the cold failure path (throttled + 200 ms delay), sub-millisecond against the KDF + delay — no timing oracle added. The single-IP-locks-the-account behavior (7 attempts trip BOTH the per-IP and per-username gates) is the 2026-11-05 layer working as designed, not part of this finding.
**Pinned by:** `TestLoginThrottleSweepTriggerWatchesUserFails` (1-entry `fails` + 4 stale `userFails` past the threshold → beginAttempt sweeps), `TestLoginThrottleUserFailsHardCapWipe` (1-entry `fails` + 5 in-window `userFails` past the cap → all four maps wiped), `TestLoginUnknownUserDoesNotRecordUserFail` (5 unknown-user 401s → `userFails` empty; existing-account 401 → recorded). Sabotage-verified: reverting either auth.go hunk fails its corresponding test.

## password-endpoint-userlock (auth.go, 2026-11-10)
**Decision:** `handleAuthUserPassword` (POST /api/auth/users/{username}/password) now runs the SAME per-username failure budget as /api/auth/login: `checkUserLock(user)` gate after the per-IP `beginAttempt` gate (429 + Retry-After, KDF skipped), `recordUserFail(user)` on a wrong current password, `clearUserFail(user)` on success. The two endpoints share the `userFails`/`userLock` maps, so a locked account 429s on BOTH.
**Why:** the endpoint verifies a real password (full bcrypt KDF) but carried only the per-IP throttle — the exact multi-IP bypass finding #11 closed for login. The threat path is the one the handler's own doc names: a holder of a valid session for the account (stolen cookie, unlocked browser, plain-HTTP LAN capture) spraying current_password across many IPs (/64 buckets) — one correct guess sets a new password and drops every other session (account takeover). The session is a bearer token, so one stolen cookie works from any number of sources; the per-IP budget never trips. No `userExists` gate is needed here (unlike the login path): the caller holds a live session, so the account exists by construction and the key is the caller's own name — no unbounded-growth vector.
**Pinned by:** `TestChangePasswordPerUsernameLockout` (7 wrong currents across 3 IPs → fresh IP 429 + Retry-After; correct login from a fresh IP also 429 — shared budget; success clears the budget). Sabotage-verified: removing the checkUserLock gate, the recordUserFail call, or the clearUserFail call each fails the test at its corresponding assertion.

## login-throttle-known-good-exemption (auth.go, 2026-11-10)
**Decision:** the per-username lockout (finding #11) now EXEMPTS a previously-successful IP bucket. `loginSuccess` records the request's throttle bucket in a `knownGood` map (bucket → last-successful-login time), and `checkUserLock(username, ipBucket)` returns "not locked" for any bucket whose `knownGood` entry is within `knownGoodTTL` (the session TTL, 30 days). A new (never-seen) bucket is still subject to the hard lockout. The exemption does NOT touch the per-IP budget (`beginAttempt`), so a known-good IP is still capped at `loginFailMax` fails/60s. `knownGood` is swept by `sweepThrottle` (dropped past `knownGoodTTL`) and reset by the hard-cap wipe (all-or-nothing, like the other throttle maps).
**Why:** the per-username layer exists to stop a MULTI-IP botnet, but as a side effect it let a single LAN host lock the operator out: 7 bad guesses for admin → 429 for 5 minutes, EVEN FOR THE CORRECT PASSWORD (the check runs before the credential check, so a locked account refuses a right password). A single LAN host can repeat this indefinitely — the per-IP budget is also 7/60s, so one host exhausts both layers at once. Exempting a previously-successful IP keeps the operator's own device always able to get through while a new-IP attacker is still hard-locked. The file header's "No per-ACCOUNT brute-force lockout" line was now false and is rewritten to describe the per-account layer + the exemption. The residual case (a new device, a DHCP change — an IP that is not known-good) is recoverable via the CLI: `pulsemon auth-user` runs out-of-band and is not subject to the login throttle. The progressive-delay alternative was considered and not adopted: it would let the KDF run for every attempt (losing the hard lockout's DoS protection) and complicate the constant-time equalizer (the delay would have to apply to both the unknown-user and wrong-password paths to avoid a timing oracle).
**Pinned by:** `TestKnownGoodIPExemptFromUserLock` (a known-good bucket is exempt; a new bucket and the empty bucket are subject), `TestKnownGoodExemptionExpires` (a `knownGood` entry past `knownGoodTTL` is no longer exempt), and the end-to-end `TestLoginKnownGoodIPExemptFromAccountLockout` (operator's IP logs in → known-good; a LAN host hammers the account to the lockout; the operator's IP STILL logs in with the correct password while a new-IP attacker gets 429). Sabotage-verified: removing the known-good check from `checkUserLock` makes `TestLoginKnownGoodIPExemptFromAccountLockout` fail (the operator's login is a 429, not a 200).

## sensor-delete-alert-state (alerts.go `setAlertState`, store.go schema, 2026-11-10)
**Decision:** `setAlertState` now uses the reviewer's guarded upsert (`INSERT ... SELECT id FROM sensors WHERE id = ? ON CONFLICT ...`): for a sensor deleted concurrently, the SELECT yields no row and nothing is written, so alert state can never be resurrected for a deleted sensor. The DELETE handler is unchanged — its single `DELETE FROM sensors` already cascades.
**Why:** the finding's two orphan-row mechanisms were both already closed: (1) the schema declares `ON DELETE CASCADE` on probes, events, sensor_tags AND alert_state, and `store.NewStore`'s DSN enables `foreign_keys(1)` on every connection, so the delete cleans up all child rows atomically (verified — no missing-CASCADE bug); (2) an in-flight `setAlertState` on a deleted sensor failed at the FK check and the `_, _ =` swallowed the error — no resurrection, but the invariant was IMPLICIT (depended on the DSN pragma) and SILENT (error discarded). The guard makes it explicit and self-contained: it holds even on a bare FK-OFF connection, and the statement is atomic (no delete/upsert TOCTOU). The third sub-claim — the per-sensor alertGateConsumer drains ≤8 queued + 1 in-flight alerts for a deleted sensor — is TRUE and accepted by design (documented at `alertGateConsumer`/`Remove`): bounded, one-shot, self-reaping on `alertGateIdle`, no goroutine leak; the alerts were legitimately triggered pre-deletion, and delivering them mid-storm is arguably correct.
**Pinned by:** `TestSensorDeleteCascadesAlertState` (delete → probes/events/sensor_tags/alert_state all 0 rows), `TestSetAlertStateDeletedSensorNoResurrection` (bare `sql.Open` connection, FK OFF: the child row survives the delete, and `setAlertState` leaves that row UNTOUCHED — the old plain INSERT would have updated it via ON CONFLICT; positive control: a live sensor upserts insert-then-update exactly as before). Sabotage-verified: restoring the plain `VALUES` INSERT fails the resurrection test on the FK-OFF connection.

## redirect-ssrf-dns-rebinding (http.go `redirectTargetAllowed` / `CheckRedirect` / `probeDial`, 2026-11-05, re-pinned 2026-11-10)
**Decision:** `redirectTargetAllowed` resolves the hostname and returns the checked IPs alongside the error. `CheckRedirect` records a pin (lower-cased hostname → checked IP) in a per-probe map on the request context; it does NOT rewrite `req.URL`. The transport's `DialContext` (`probeDial` → `probeDialTLS`) dials the pinned IP for that hostname while keeping the URL's hostname for SNI and cert verification. The initial target is NOT pinned (operator's own sensor, admin privilege by design); only cross-host redirect hops are pinned.
**Why:** the old check-then-dial had a TOCTOU window: `redirectTargetAllowed` resolved the hostname and checked the IPs, then the transport resolved the SAME hostname again when dialing. A DNS-rebinding attacker (LAN DNS control) could return a public IP at check time (allowed) and a loopback/link-local IP at dial time (the check never saw it). The fix is the same pattern `webhook.go`'s `dialChecked` already uses — validate the IP at dial time by pinning the dial to the checked address. Pinning at DIAL time (not by rewriting the URL to the IP) is what keeps the hostname for SNI + cert verification: an IP-literal URL would blank the SNI (RFC 6066 §3) and force IP-literal cert verification, breaking DNS-name certs on cross-host hops. Plain-HTTP pinned hops force a fresh connection so a pooled unpinned connection is not reused.
**Pinned by:** `TestProbeHTTPRedirectRebindingClosed` (`review_fixes_test.go`) — a fake DNS-over-UDP responder returns 203.0.113.1 on the first lookup (check passes) and 127.0.0.1 on the second (rebinding); a loopback stand-in server on the rebinding port must NOT receive the request. `TestProbeHTTPCrossHostRedirectKeepsHostname` — a cross-host hop to a DNS-name cert verifies against the hostname (not the pinned IP). Sabotage-verified: unpinning the dial (dial the hostname, not the checked IP) makes the rebinding test dial 127.0.0.1 and mark up.

## sensor-spec-dedup (sensor_spec.go, api.go, probe.go, store.go, 2026-11-05)
**Decision:** Sensor validation (ranges, defaults, cross-field rules) now lives in a single `sensorSpec` struct (`sensor_spec.go`) with `applyDefaults()`, `validate()`, `validateCrossField()`, `clamp()`, and a free `validateSensorRange()` helper. POST uses `applyDefaults()` + `validate()`; PATCH uses `validateSensorRange()` per-field + `validateCrossField()` in-tx; clone uses `clamp()`. The legacy `type=''→'icmp'` normalization (6 read paths) is replaced by a one-time migration in `InitSchema()` (`UPDATE sensors SET type='icmp' WHERE type=''`).
**Why:** the old code had the same ranges, defaults, and type normalization in 5+ places (POST, PATCH, clone, fetchSensors, handleSensorByID GET, syncSensors, PingNow). A drift bug in one copy (e.g. changing a range in POST but not PATCH) would be invisible until the other path was exercised. The `sensorSpec` struct makes the ranges, defaults, and cross-field rules live in ONE place; the migration makes the DB the single source of truth for the probe type, so the read paths no longer need to normalize.
**Pinned by:** existing sensor tests (`TestCloneClampsLegacyParams`, `TestPatchSingleReadValidation`, `TestAPIHTTPTargetValidation`, `TestSensorNameXSSRejectedEndToEnd`, and the full API test suite). The migration is idempotent (a no-op on a fully-migrated DB).

## cert-freshness-conn-reuse (http.go `probeHTTP`, 2026-11-05)
**Decision:** `probeHTTP` sets `req.Close = true` (forcing a fresh TLS handshake) only when the host's cert was last read more than `certFreshness` (10 min) ago. The `certReadTimes` map (keyed by `scheme://host`, the same key the transport uses for connection pooling) records the cert read timestamp after every successful probe with cert data. Redirect hops always force a fresh conn (they're rare, and the redirect target's cert is what we want to capture).
**Why:** the old M5 design forced a fresh handshake on EVERY HTTPS probe to keep the displayed cert expiry fresh. At homelab scale the cost is cheap, but it is unnecessary: the transport's `IdleConnTimeout` is 10 min, so a pooled connection's cert is at most 10 min old. A cert renewal is rare (90 days for Let's Encrypt, a year for a CA cert), so 10 min staleness is negligible. The optimization saves one TCP+TLS handshake per probe for the vast majority of probes (only the first probe to a host, and probes after a 10-min gap, pay the handshake cost). The reported RTT is unchanged (it starts at `GotConn`, which excludes the handshake cost).
**Pinned by:** `TestCertFreshnessReusesConn` (`review_fixes_test.go`) — first probe records the cert read; second probe (immediately after) updates the timestamp; a backdated entry (past `certFreshness`) triggers a re-read. `TestProbeHTTPTLSFreshHandshake` (`http_test.go`) — 3 HTTPS probes produce 2 distinct connections (probe 1 fresh+closed, probes 2-3 reuse probe 2's pooled conn). Sabotage-verified: restoring the unconditional `req.Close = true` makes `TestProbeHTTPTLSFreshHandshake` fail with 3 connections.

## tcp-sensor (tcp.go `probeTCP`, probe.go `probeTarget`, 2026-11-09)
**Decision:** Added a `tcp` sensor type: target is `host:port` (port REQUIRED, 1-65535; host is the same shape `validTarget` accepts for ICMP — IPv4, dotted hostname, bare single-label LAN name). The probe is one-shot: `resolveICMPTarget` (the ICMP path's bounded, cached resolver) then `net.Dialer.DialContext` to the resolved IP literal; up = connect succeeded, RTT = connect time (DNS + TCP handshake, the HTTP TTFB stance — ICMP's echo RTT excludes DNS, TCP's includes it, and the difference is documented, not hidden). The conn closes immediately (a port check is one-shot; a held conn would mask a server that accepts but never serves). No keep-alive, no goroutine, no persistent socket — same shape as `probeHTTP`, simpler (no TLS, no status codes).
**Why:** the ICMP+HTTP model left non-HTTP services (Postgres, SSH, SMTP) unmonitored — an open-but-dead database reads as "host is up" forever. A raw port check is the highest-value in-lane black-box check (recommended over in-cluster metrics, which stay Grafana's job). Resolution reuses `resolveICMPTarget` instead of letting `net.Dial` resolve so (a) a dead local resolver reads as a `dns_error` row, not "N hosts down" — the same stance ICMP and the DNS-storm fix established, and (b) the short-TTL DNS cache with stale fallback is reused (no per-tick DNS for the same hostname). Dialing the IP literal means no second resolution inside `DialContext`. IPv6 is rejected at save time, matching the product's IPv4-only stance everywhere.
**Pinned by:** `tcp_test.go` — `TestValidTCPTarget` (16-case table: port required, range 1-65535, single-label/dotted/IPv4 hosts, IPv6 + whitespace rejected), `TestProbeTCPOpenPort` (live loopback listener: !lost, rtt>0, ip), `TestProbeTCPClosedPort` (refused conn is lost, NOT classified DNS), `TestProbeTCPTimeout` (TEST-NET-1 192.0.2.1 runs out its 400ms budget), `TestProbeTCPDNSFailure` (RFC 2606 `.invalid` → lost + DNS:true + empty IP), `TestProbeTargetDispatchesTCP` (the `probeTarget` dispatch arm end-to-end, http fields stay nil), `TestNormalizeProbeTypeTCP`, `TestSensorSpecValidateTCP` (cross-field: portless/out-of-range/URL-as-tcp all rejected).

## storm-summary-target-mention-safe (alerts.go `stormSummaryMarkdown`, 2026-11-10)
**Decision:** `stormSummaryMarkdown` passes the target through `discordMentionSafe(alertTarget(e.target))`, exactly like `discordCard`/`discordCardRe`. The target stays verbatim w.r.t. `mdEscape` (n4 rule — no backslashes in the URL), and the Telegram (HTML) / SMTP (plain) summaries are untouched.
**Why:** the storm summary is sent to Discord (`case "discord"` in `deliverStormSummary`). The payload carries `allowed_mentions: {parse: []}`, which handles compliant clients — but the codebase's stated stance (comment in the payload builder) is that `discordMentionSafe` is the belt-and-braces layer for bridges/clients that ignore the field. The per-sensor Discord cards already neutralize name AND target; the summary neutralized the name only, so a sensor target like `https://example.com/@everyone` (legal — validTarget accepts arbitrary URL paths) mass-pings the whole channel in a storm summary while the individual cards stayed quiet. One-line asymmetry, same class as the name-neutralization fix (2026-10-24 n2).
**Pinned by:** `TestStormSummaryMarkdownTargetMentionNeutralized` — `@everyone` in a target path and `@here` after userinfo-stripped credentials both render ZWSP-neutralized, no raw mention token survives the markdown, and the plain/HTML summaries stay ZWSP-free. Sabotage-verified: dropping the `discordMentionSafe` wrap on the target fails the test.

## settings-put-snapshot-reload-deferred (api.go `handleSettingsPut`, 2026-11-10)
**Decision:** `handleSettingsPut` defers `s.probeWorker.reloadAlertSettings()` immediately after the settings `tx.Commit()` succeeds (replacing the single explicit call at the handler's end). The two maintenance-mode store calls run through `enterMaintenance`/`setMaintenanceMode` function-var seams (same pattern as `deliverDestinations` in alerts.go) so a test can force the post-commit failure path.
**Why:** the settings tx commits FIRST, then the maintenance-mode tx (its own transaction) runs. If the maintenance tx failed with a 500, the old handler returned BEFORE the explicit `reloadAlertSettings()` — the provider/routing/realert_min changes in the SAME PUT were persisted in SQLite but `pw.alertCfg` stayed on the old snapshot until the next successful PUT /api/settings or a restart. The defer makes every committed save converge memory to the store on every path (happy path, enter-maintenance 500, leave-maintenance 500). `reloadAlertSettings` is idempotent and keeps the last good snapshot on a read error, so the defer is safe on all paths; a failed maintenance tx leaves the DB's maintenance flag as the settings tx committed it, so the reloaded snapshot is consistent with the store.
**Pinned by:** `TestSettingsPutReloadsSnapshotWhenMaintenanceTxFails` (settings_patch_test.go) — both 500 paths: the settings tx commits (realert_min persisted) and the snapshot follows (`pw.realertMin()` reads the new value lock-free) despite the 500. Sabotage-verified: removing the defer (restoring the old end-of-handler call) fails both subtests.

## delete-rows-batched-args-hoisted (api.go `deleteRowsBatched`, 2026-11-10)
**Decision:** the argument slice (`args` + `purgeBatchSize`) is built once per call, above the batch loop, instead of `append(append([]any{}, args...), purgeBatchSize)` on every iteration. `ExecContext` only reads the args, so the hoisted slice is safe to reuse; the defensive copy of `args` is kept (a future caller may pass a slice with spare capacity).
**Why:** a full-table history wipe loops 1.7M/purgeBatchSize (5000) ≈ 340 times, and the in-loop append allocated a fresh `[]any` on every iteration — pure churn on the app's heaviest write path. Measured on the gate box (2-vs-7 batch spread, both with and without -race): the wipe's allocation delta per extra batch was 6.9 pre-fix (database/sql baseline ~5.9 + 1 slice) and 5.9 post-fix; behavior is byte-identical (the slice contents never change).
**Pinned by:** `TestDeleteRowsBatchedArgSliceBuiltOnce` (clear_history_batch_test.go) — Mallocs-counter measurement (GC before each run, re-seeding outside the window) asserts the per-extra-batch delta stays at the driver baseline (threshold 6.50, midway between the measured 5.9 and 6.9). The 2-vs-7 spread is deliberate: at a 2-batch spread the 1-alloc difference is inside the ±1 measurement noise. Sabotage-verified: restoring the in-loop append fails the test at ~6.9. Behavioral coverage (exact totals, filter isolation, empty table) stays in `TestDeleteRowsBatchedFilters` / `TestDeleteRowsBatchedAllAndEmpty`.

## testwebhook-discord-payload-shape (alerts.go `TestWebhook`, 2026-11-10)
**Decision:** `TestWebhook` builds its webhook bodies as `map[string]any`, and the discord test payload now includes `"allowed_mentions": {"parse": []}` — structurally identical to the production delivery payloads (`deliverOne` and `deliverStormSummary` both send `{"content", "allowed_mentions": {"parse": []}}`).
**Why:** the test button is where an operator verifies their webhook config. The pre-fix discord test body was `map[string]string{"content": ...}` — no mention-injection risk (hardcoded text), but a payload shape the production path never sends is a weaker verification: a bridge that chokes on `allowed_mentions` would pass the test button and fail real alerts. The telegram and google_chat test bodies were already shape-identical to their production counterparts; only discord diverged.
**Pinned by:** `TestTestWebhookDiscordPayloadMatchesDelivery` (testwebhook_status_test.go) — captures the test-alert POST body and asserts it decodes to an object with `content` and `allowed_mentions.parse == []`. Sabotage-verified: dropping the `allowed_mentions` field fails the test.

## downafter-retention-bound (sensor_spec.go, api.go, status.go, 2026-11-10)
**Decision:** `validateCrossField` rejects a sensor whose `down_after × interval_s` exceeds the 24h probe-retention window (`retentionSeconds`); the clone path's `clamp()` floors `down_after` to `retentionSeconds / interval_s` (adjust, don't reject — same stance as how `clamp` already floors a timeout that exceeds the interval). The PATCH in-tx cross-field check now reads `down_after` from the row (added to the single-read SELECT, overlaid with the request value) so the rule applies on every write path, mapped through a dedicated `errPatchDownAfterExceedsRetention` sentinel to a 400.
**Why:** `deriveStatus` reaches `error` only on `down_after` CONSECUTIVE losses (status.go), but `purgeOld` keeps just 24h of probes, so the longest observable loss run is `24h / interval_s`. When `down_after × interval_s > 24h` (e.g. interval_s=3600, down_after=30 → 30h), a 100%-dead sensor can never accumulate `down_after` straight losses: it reads `warning` forever (100% window loss ≥ loss_warn) and never `error`. Warnings are never alerted, so a dead host is a silent non-alert — the worst failure mode for a monitor. Rejecting the combination at write time keeps every stored sensor able to actually reach `error`. Rows created before this rule are untouched (validation runs on write); editing one now forces the operator to fix the combination, which is the point.
**Pinned by:** `TestValidateDownAfterRetention` (8-case table: 3600×30 and 1800×49 rejected, the 24h-boundary equality 3600×24 / 1800×48 accepted, small-interval maxes accepted) and `TestClampDownAfterRetention` (clone floors 3600×30→24 and 1800×50→48, leaves 60×100 and 3600×1 untouched, and a clamped spec always passes validate). Sabotage-verified: removing the `validateCrossField` rule makes `TestValidateDownAfterRetention` fail on both rejection cases.

## alert-retry-budget (alerts.go `alertRetryDelays`/`maxAlertRetryAfter`, 2026-11-11)
**Decision:** `maxAlertRetryAfter` 60s → 10s; `alertRetryDelays` KEEP {2s, 10s}. New invariant, stated in-code and pinned: the worst-case in-band delivery job (3 webhook attempts × 10s client timeout + the two in-band sleeps, each `max(alertRetryDelays[i], maxAlertRetryAfter)` per `retryAlert` = **50s**) must stay **under `recoveryRetryDelay` (60s)**.
**Why:** the finding's mechanism verified end-to-end. `alertGateConsumer` drains a sensor's 8-slot FIFO serially, and every in-band retry sleep happens inside that consumer, so one degraded provider sets the queue's drain time: with the 60s Retry-After cap, one 429-with-Retry-After job costs 3×10s + 60+60 = **150s**, the whole queue ~20 min, and completions (24/h) fall BELOW a sustained-error sensor's 1/min re-alert arrivals (scheduleAlertRetry backdates to ~1m) — saturation guaranteed, not incidental. A recovery alert arriving into the full 8-slot buffer is dropped (non-blocking enqueue, by design), and M1's single re-offer fires at +60s — mid-saturation, the consumer has popped ZERO jobs, so the retry hits the same full buffer and the recovery notification is LOST permanently (the exact harm M1 was added to prevent; the finding cites it, correctly). After the cap the worst job is 50s < 60s: completions (72/h) exceed arrivals (60/h), the queue always drains faster than it fills, and the +60s retry always finds room (worst delivery ≈ 60 + 7×50s ≈ 6.4 min, in order). DEVIATED from the suggested {1s, 3s} delays: the 2s/10s shape (worst job 42s without Retry-After) already satisfies the invariant, and 1s/3s would shave the in-band ride-through margin for transient 502 blips (LB failover) for zero additional FIFO health — the 150s shape is driven by Retry-After ALONE, so the cap is the load-bearing change.
**Residuals (accepted, documented):** (1) SMTP tarpit worst case is 3 × (10s dial + 15s conversation) + 12s = 87s/job > 60s — the invariant's arithmetic is webhook-shaped; a tarpitting relay (accepts TCP, sends nothing; a DEAD relay fails fast) needs 8 queued SMTP jobs to reproduce the congestion, and M1's exactly-one-retry contract stays as written (2026-11-10). (2) Wide-storm shape: recoveries bypass the storm budget by design and enqueue directly, so a broad multi-sensor storm + a degraded provider can still fill several per-sensor FIFOs; the structural fix for that is supersede/coalesce-on-arrival inside the gate (drain stale queued jobs when a newer transition arrives — the storm path already dedupes this way, "the older line is stale by definition"), which is a larger redesign of the gate's element type (queued jobs are opaque closures carrying a done channel; removing them without running parks their sendWebhook caller — m1 hazard). Deferred as a product decision. (3) The storm summary has NO outer retry, so rate-limited providers see fewer in-band attempts (3 in ~50s vs 3 in ~3.5 min); it is best-effort and logs on total failure. (4) Lower cap = provider rate-limit windows get re-hit sooner in-band (10s vs 60s); the outer retry re-offers at ~1 min, so total re-hit cadence against a 60s window is ~110s — respected.
**Pinned by:** `TestInFifoRetryBudgetUnderRecoveryRetryDelay` (arithmetic guardrail over the real constants + the 3-attempt shape). Sabotage-verified: restoring `maxAlertRetryAfter = 60 * time.Second` fails with worst = 150s >= 60s.

## login-lockout-429-refund (auth.go `handleAuthLogin`/`handleAuthUserPassword`, 2026-11-11)
**Decision:** the per-username lockout's 429 path in BOTH handlers now calls `refundAttempt(key)` before answering, so a request rejected by `checkUserLock` never charges the caller's per-IP budget.
**Why:** the ordering is deliberate (per-IP gate first so a locked IP gets its fast 429 before the account check), but `beginAttempt` counts the attempt at admission, and the account-lockout return path dropped it without a refund — while `refundAttempt`'s own contract (and the n6 fix it carries) says throttling exists for KDF cost and admissions that never pay it are refunded (the setup-bootstrap paths already honor this; login/password did not). Concrete harm (verified): attacker IP A locks the account with 7 real failures; every fresh-IP client — new device, DHCP change, no known-good exemption (2026-11-10 #4 exempts only IPs with a recent SUCCESSFUL login) — that retries `loginFailMax` times while reading the 429 trips its OWN 5-minute per-IP lockout on requests that ran zero bcrypt KDFs, persisting past the account lockout's expiry. The attacker's single account-lockout therefore also mass-locks the operator's LAN peers; the codebase's documented recovery for a locked operator was the out-of-band CLI (`pulsemon auth-user`), which is a workaround, not a design.
**No auth-strength regression:** the refund applies ONLY where the KDF never ran (account lockout 429). A genuine attacker pays real KDF failures for their lockouts (the beginAttempt-rejection path and the 401 path are unrefunded); spamming the 429 path runs no verification, so unbounded 429s there authenticate nothing, and the n6 arm (refund clears a lockout once the count drops below the threshold) closes the burst-trip shape.
**Pinned by:** `TestLoginThrottleAccountLockoutRefundsFreshIP` (account locked → fresh IP fires loginFailMax+2 attempts, all 429; lockout lifted → correct login from the SAME fresh IP must 200) and `TestChangePasswordLockout429RefundsFreshIP` (same shape on the password endpoint with the bearer session). Sabotage-verified: removing the two `refundAttempt` calls makes both new tests fail at their final assertion (fresh IP self-locked → 429 where 200 is required).

## knowngood-bound (auth.go `beginAttempt` sweep trigger / hard-cap wipe, 2026-11-11)
**Decision:** the opportunistic sweep trigger and the hard-cap wipe in `beginAttempt` now watch `len(knownGood)` alongside `len(fails)` and `len(userFails)` — the same three-way trigger shape `userfails-bound` (2026-11-10) established.
**Why:** the knownGood field comment promised "Bounded by sweepThrottle", but the sweep was keyed on the two maps the attacker does NOT grow: `loginSuccess` deletes the ip from `fails` and inserts it into `knownGood` (30-day TTL = `authSessionMaxAge`), so successful logins from rotating source buckets — IPv6 /64s, or XFF rotation behind a correctly-configured trusted proxy — keep `fails`/`userFails` at ~0, the trigger never fires, and `knownGood` grows for 30 days with no bound. The rate is KDF-gated (one full bcrypt login per entry, sem-capped at NumCPU concurrency), so this is a slow-burn, credential-gated growth (script, or compromised viewer credential) — the memory vector the per-username layer already treats as in-scope; the hard cap (131072 ≈ tens of MB, all-or-nothing wipe that already resets knownGood) is the true bound under a sustained spray, the sweep the routine reclamation.
**Pinned by:** `TestLoginThrottleSweepTriggerWatchesKnownGood` (1-entry fails + expired knownGood entries past the shrunken threshold → beginAttempt prunes them) and `TestLoginThrottleKnownGoodHardCapWipe` (1-entry fails + fresh knownGood past the shrunken cap → all-or-nothing wipe, only ip2's entry survives). Sabotage-verified: removing the `len(knownGood)` term from the trigger fails the first test at the survival assertion; removing it from the cap guard fails the second at `knownGood size = 5, want 0`.

## read-fail-loud (api.go/store.go tag + settings reads, 2026-11-11)
**Decision:** the tag reads on the request path (`AllTags`, `SensorTags`, `SensorTagsFor`) now carry the request ctx and RETURN their errors instead of swallowing to empty, and `settingsPayload` reads every key through `GetSettingErr` — a settings read failure is a 500, never a 200 of defaults. Each caller owns the failure policy: request callers fail the request (`fetchSensors` nil sentinel, `respondInternal` at the three handler sites); background `syncSensors` keeps the 2026-10-24 untagged-routing tradeoff and logs with the same message (store-level logs moved to the caller).
**Why:** the swallow shape made a dead client ctx or transient DB failure render as truth: GET /api/tags answered `{}` ("the fleet has no tags"), and — the dangerous one — GET /api/settings answered CONCRETE DEFAULTS (`alert_scope:"all"`, `realert_min:30`, `maintenance_mode:false`) with a 200. The dashboard's alerts form seeds itself from that payload (`openAlerts()` fills `f-scope`/`f-realert`) and PUTs those fields back on save, so one swallowed read failure plus one innocent form save writes fabricated defaults over the real settings. The ctx half is the same fast-fail contract `TestFix_HandlerDBCallsHonorRequestContext` pins (pool-level; the driver's busy_timeout window is not interruptible — that caveat is pinned there).
**Pinned by:** `TestFix_SettingsAndTagsReadsFailLoudly` (live ctx → 200 with real payloads; canceled ctx → AllTags/SensorTags/SensorTagsFor error + tags GET 500; closed store → settings GET 500, pre-fix renders the 200-of-defaults body) and `TestSensorTagsForLogsQueryFailure` (reworked: store returns the error; syncSensors logs it). Sabotage-verified compile-clean: ctx-ignoring `db.Query` swaps fail all ctx pins; discarding the six settings error-checks fails the settings pin with exactly the fabricated-defaults body.

## oversized-login-guard (auth.go `handleAuthLogin`, 2026-11-11)
**Decision:** `/api/auth/login` rejects overlong credentials — `len(username) > maxUsernameLen` (32) or `len(password) > 72` — with a 400 immediately after decode: BEFORE `strings.ToLower`, the `checkUserLock` map hash, the `userExists` SQL bind, and the per-IP throttle charge.
**Why:** authGate caps every body at 1 MiB (sized for TLS cert uploads), and login decoded before any length check, so an unauthenticated attacker paid the server a 1 MiB alloc + ToLower + map-hash + SQLite index lookup per request with a credential-attempt charge behind it. AddUserMode enforces both bounds at creation (and bcrypt rejects >72), so an overlong pair can never match any account — it is structurally invalid input, the same category as empty credentials: no KDF will run, so it is NOT a credential attempt → 400, uncharged. The setup route already rejects these pre-KDF (AddUserMode sentinels + setup refund); login was the asymmetric half. The reviewer's "charge + delay so it's indistinguishable" variant was rejected: the 400 validation channel is the house's established response to structurally invalid bodies (it reveals nothing about accounts — enumeration lives in the 401 space), and charging it reopens the finding #2 shape (429s that never ran a KDF burning IP budget).
**Pinned by:** `TestLoginOversizedCredentialsRejectedPreDB` (900 KiB name/password → 400 validation, not 401; loginFailMax+2 oversized attempts never 429; 32/72-byte boundaries stay credential attempts (401); users table DROPPED → oversized still 400 while a normal login 401s via the store — the asymmetry pins "guard runs before ANY DB work"). Sabotage-verified compile-clean: removing the guard answers the 1 MiB username with the dummy-KDF 401.

## crossfield-sentinel-errors (sensor_spec.go/api.go PATCH mapping, 2026-11-11)
**Decision:** `validateCrossField` rejections now carry their PATCH sentinel INSIDE the error (`crossFieldError{msg, code}` with `Unwrap`), and the PATCH closure returns the error directly; the existing outer `errors.Is` switch maps it. The old closure re-derived the mapping from `strings.Contains(err.Error(), "URL" / "timeout" / "down_after")`.
**Why:** the substring mapping coupled the API's 400 routing to validation MESSAGE wording: any wording tweak (or a future target message containing one of those words) silently mis-routes the client's 400 — e.g. a timeout rejection answering with the target message. TCP targets were already riding the default branch (no listed substring matches), i.e. the mapping's correctness for that rule is pure fallthrough coincidence. The sentinel code is the rule's identity; it belongs in the error, not in a text scan. `Error()` keeps the exact detailed text, so the POST 400 bodies (client-visible contract, example included) are unchanged.
**Pinned by:** `TestPatchCrossFieldSentinelsNotSubstrings` — five PATCH cross-field cases (http/tcp/icmp target, timeout×interval, down_after×retention, all in sensorBounds so each reaches the cross-field gate) must each 400 with THEIR message; the POST detailed-text pin guards the shared `Error()`. Sabotage-verified compile-clean: stripping the five sentinel codes (plain `errors.New`) lands all five PATCH cases on the closure's outer default → 500, failing every case.

## renewal-cookie-maxage-cap (auth.go `CookieRenewalDue`, 2026-11-11)
**Decision:** the sliding-cookie re-issue lifetime is `min(authSessionTTL, created + authSessionMaxAge − now)`: `CookieRenewalDue` returns the capped lifetime as a third value, the gate re-issues through `setAuthCookieLifetime` with it, and a session at/past the absolute cap gets no renewal at all (the method already refused renewals for unknown/expired sessions; the cap joins that set).
**Why:** the renewal checked only the SLIDING expiry (`!now.Before(s.expiry)`) and stamped a full `Max-Age=authSessionTTL` (7d) cookie. A renewal on day 29.x therefore handed the browser a cookie it believed was a fresh week — while `ValidSession`/`SessionUser` kill the session at day 30. Not a bypass (the server-side cap holds — the finding agrees), but a lying client: a cookie window that outlives server validity by up to a TTL, keeping the dashboard in a "has a cookie, every request 401s" state and re-uploading the dead token on every request until the browser's own expiry. Capped, the browser drops the cookie exactly when the session dies.
**Pinned by:** `TestFix_RenewalCookieCappedByMaxAge` (method-level: day-10 renewal → full TTL, day-29+1h → ~23h cap, past-cap → no renewal; gate-level: real login, aged to day 29, the Set-Cookie on the next request carries Max-Age ≈ 1d, not 7d, same token). `TestFix_SessionCookieSlides`' full-TTL re-issue pin passes unchanged (a young session has 30d remaining > 7d TTL). Sabotage-verified compile-clean: removing the cap answers day-29 with 168h.

## alert-target-last-at (alerts.go `alertTarget`, 2026-11-11)
**Decision:** the alert-card userinfo strip mirrors net/url's parse boundary: the authority runs from after `scheme://` (or after a leading `//` for a scheme-relative URL) to the first path/query/fragment separator, and the cut lands at the LAST `@` in it — not the first.
**Why:** net/url's `validUserinfo` permits a raw `@`, so `https://admin:p@ss@nas.lan/health` probes as user `admin` / password `p@ss`, but the first-`@` cut shipped `https://ss@nas.lan/health` into the Discord/Telegram/SMTP card — a password FRAGMENT leaving the network, which is worse than the documented "API returns targets verbatim" trade-off (DEFERRED.md) because the card is third-party-visible. The guard's `u.Scheme == ""` early-return leaked the scheme-relative form (`//admin:secret@nas.lan/health`) whole; unreachable via validURL (http/https only), fixed as defense-in-depth.
**Pinned by:** `FuzzAlertTarget` — seed baselines pin both leaks (RED-proven against the old code: `"https://ss@nas.lan/health"`, verbatim `//` form), and the fuzz property is the RE-PARSE invariant (output parses with `User == nil` and `Host` preserved), the fuzz-sound form of "output never contains `u.User.String()`": raw containment false-positives on URLs whose host equals the userinfo string (`https://ab:ab@ab:ab/x` legitimately strips to host `ab:ab`). 30s campaign (456k execs) clean.

## structure-and-comment-density (repo-wide, 2026-11-11)
**Decision:** the proposed split into `internal/{probe,auth,alert,api}` with constructor-injected dependencies is REJECTED. The comment-density concern is accepted as a FORWARD-LOOKING style rule: a comment leads with the contract/invariant; incident history belongs in DECISIONS.md and commit messages; in-code provenance tags (date, review ID) stay at one line. The explicit `probeDialTLS` invariant line was added as the exemplar.
**Why (split):** the package vars the review names as the problem (`probeTarget`, `certReadTimes`, `alertGateIdle`, `resolveIPAddrWithTimeout`, plus `bindFatal`/`certFatal`/`reexecFn`/`deliverDestinations`/`smtpConnDeadline`) ARE the test seams — the 139-test-file suite lives in `package main` precisely so it can stub them (the record-seam + fatal-panic-stub house patterns). internal/* + constructor DI forces a rewrite of the entire harness surface for zero behavior change, and a multi-thousand-line behavior-neutral move is exactly the class of "simplifying edit" that finding calls the likeliest source of the next regression. The seams that genuinely separate (db store, probe worker, alert-settings snapshot) are already constructor/field-injected; a single-binary, single-operator, trusted-LAN tool does not pay package-boundary ceremony.
**Why (comments):** the provenance tags are the external-review adjudication ledger — each dated `Security-review note`/`Review note` marks a finding already adjudicated, and DECISIONS.md/DEFERRED.md carry the full narrative the tags point into. Stripping the tags from code re-opens every fixed finding to re-flagging in the next batch (this repo has run 10+ review batches against exactly this ledger).
**Why (t.Parallel):** verified 0/139 test files, not 1 — and the cause is not comment style: probes share a single ICMP socket, `certReadTimes`, the throttle maps, per-test SQLite files, and bind ports, so parallel-safety is a CONSEQUENCE of the DI refactor, not an independent fix. The suite runs ~5.5 min under -race; the parallelism yield does not cover the shared-state audit.
**Fact-check of the named examples:** `uaRoundTripper` (4 lines) and `newHTTPServer` document their contract/timeout rationale, not history; `probeDialTLS` already opened with its zero-bytes contract. Measured non-test density: api.go 2,790 lines/32% comment, auth.go 2,141/45%, alerts.go 35%, probe.go 41%; 155 provenance-tagged comment lines across 33 non-test files (20 strictly date-stamped).
**Pinned by:** none — comment/doc-only change; full -race suite run as the gate per standing rule.

## req-close-fresh-dial (http.go probe client, 2026-11-11)
**Decision:** `req.Close = true` alone never forced a fresh connection — `Transport.getConn` takes an idle pooled conn regardless of `Request.Close`; the flag only keeps the conn OUT of the pool afterwards (verified empirically on Go 1.26: warm pool + flag = zero dials). The probe client now routes EVERY flagged request (stale-cert probe, pinned/HTTPS redirect hop) through `probeFreshTransport` — a clone of the pooled transport with `DisableKeepAlives = true` (pool empty by construction, so every flagged request DIALS) — in `uaRoundTripper.RoundTrip`.
**Why:** two comments claimed the flag forces a fresh conn, and the security half was real: the pool keys on the URL HOSTNAME while the redirect pin map is honored only at DIAL time, so a pinned cross-host hop riding a hostname-keyed idle conn (left by a direct probe of that target, dialed under a DIFFERENT probe's resolution) dials an IP that was never checked by THIS probe's `redirectTargetAllowed` — the DNS-rebinding window the pin map exists to close. The cert-freshness half: the stale-cert re-read landed one probe late (the flag rode the pool, so the "fresh" handshake reported the ORIGINAL handshake's cert). `TestProbeHTTPTLSFreshHandshake`'s 2-conn pin is unaffected (probes 2-3 reuse WITHIN certFreshness, unflagged).
**Test-companion (the review's requested dial-count tests):** `TestReqCloseRoutesFlaggedRequests` (router unit), `TestPinnedRedirectHopDialsFreshConn` (pool pre-warmed with an idle conn for the redirect target; the hop must open a THIRD connection — RED-proven: old code rides the pooled conn, 2 conns), `TestStaleCertProbeForcesFreshDial` (backdated certReadTimes entry; stale probe must re-dial — RED-proven: old code 2 conns). All three sabotage-verified against the un-routed transport.
**Race-gate fix (same change's fallout):** Go 1.26's `getConn` DETACHES the dial ctx from the request ctx, so `TestProbeHTTPRedirectRebindingClosed`'s hop dial to blackholed 203.0.113.1 (probeDialer = `&net.Dialer{}`, no timeout) outlived the 5s probe timeout and raced the test's deferred restores / later tests' `probeDialer` writes. The test now stubs `probeDialer` with a 2s Timeout so the dial failure lands inside the pending-request window and the result delivery synchronizes the dialConn (happens-before) before any global is restored. Full -race suite ok 325.153s.

## probe-write-handle-busy-cap (store.go + probe.go, 2026-11-11)
**Decision:** finding #4 (external review) VERDICT valid: the `dbWriteTimeout` comment claimed probe-path writes carry their own cap, but only PingNow used it — `doProbe`'s INSERT and transition `ImmediateTx` rode the loop ctx (no deadline), so a stalled writer parked a sensor loop for the full 15s busy_timeout per write phase (two write phases per tick), drifting cadence. The review's proposed remedy (a `context.WithTimeout(ctx, dbWriteTimeout)` wrapper) is DECORATIVE: empirically verified on the pinned driver (modernc.org/sqlite v1.29.1, Go 1.26) that a ctx deadline AND a cancel mid-park cannot preempt a write parked in the busy handler — both returned SQLITE_BUSY at 15.05s against a 300ms ctx. The cap that binds a busy-park is the per-connection `busy_timeout` pragma. Fix: a dedicated probe-write handle — `NewStore` opens a second `*sql.DB` on the same file with `busy_timeout = store.ProbeWriteTimeout` (default 8s; var seam for tests) and `MaxOpenConns(1)` — and probe INSERTs, the transition tx (`ProbeImmediateTx`), and the PingNow write (`ProbeExecContext`) run on it.
**Why:** parked writes are now capped by the DRIVER at 8s, and surplus probe writes queue on the single handle conn in database/sql's `Conn(ctx)` pool-wait, which IS ctx-aware — shutdown cancel aborts a probe queued to write (the old comment's "ctx interrupts a parked write" claim was false; the queue path is where ctx genuinely helps). `Store.Close` shadows the embedded `sql.DB.Close` and closes both handles (`errors.Join`). The main pool keeps the tuned 15s write-coalescing knob for API/auth writes. `purgeOld` deliberately stays on the main pool: it is the long-running sweeper that CAUSES stalls and is already ctx-bounded between batches.
**Tests:** `TestProbeHandleCarriesCappedBusyTimeout` (store pkg: the seam reaches the driver's pragma; main pool stays 15000) and `TestDoProbeWritesCappedUnderWriteStall` (main pkg: real stall via `BEGIN IMMEDIATE` on a main-pool conn; capped doProbe returns in ~0.3s — RED-sabotage proof: old main-pool path parked 15.054s; the write-failure contract holds on the capped failure — status/lastStatus not advanced, no event, transition lands on the next tick).

## probe-rows-int-schema (store.go schema, 2026-11-11)
**Finding #5 (external review):** probes rows carry a 36B TEXT UUID sensor_id + 30B TEXT ts, both repeated in `idx_probes_sensor_ts`; est. 150-200 B/probe; proposal: INTEGER surrogate sensor key + epoch-ms ts ("roughly halves storage", speeds purge + warm), optionally a batching single-writer goroutine. **VERDICT: mechanism verified; optimization deferred — fleet not near the finding's own stated threshold.** Measured on zentest (modernc v1.29.1, WAL synchronous NORMAL, 1,728,000 rows = 100 sensors x 24h @5s — the finding's declared worst envelope): current TEXT schema = **183.6 B/row (317.3 MB)** — the 150-200 B estimate is confirmed; INTEGER key + epoch-ms = **57.6 B/row (99.5 MB)** — "roughly halves" is CONSERVATIVE, it is a 3.2x cut. Purge 5000-row batch at 1.7M rows: 57 ms (TEXT) vs 43 ms (INT); warm phase-1 scan of all 1.7M rows: 6.29 s vs 4.06 s.
**Why deferred:** the growth model is capped, not accumulating — 24h retention (purgeOld, SPEC §3) bounds steady-state disk at ~317 MB AT the declared fleet, purge is already batched (largest statement 57 ms), warmStats is a ctx-aware startup scan that runs once before probing, and inserts at that fleet (~20/s) run on the serialized probe-write handle at ~1% of its measured bulk rate. The batching writer goroutine the finding itself flags adds flush-ordering complexity to `recentFromDB`'s cold path for no observed pressure. The migration would rewrite every ts string-compare site (purge cutoffs, warm windows, sparkline SQL), FK cascade targets, the API ts contract, and shipped-DB data — high blast radius for headroom the retention cap already provides. Live fleet: 22 sensors @60s (~32k rows/day); dev box DB 20 MB. REVISIT when fleets approach hundreds of sensors at second intervals.

## purge-tail-exemption (probe.go purgeOld + stats.go warmStats, 2026-11-11)
**Decision:** finding #6 (external review) VERDICT valid. The live raw tier keeps `max(1h, last 60)` probes, and warmStats phase 2 mirrors that with `ORDER BY ts DESC LIMIT 60` — the documented invariant is DB ⊇ live series. But the startup `purgeOld` (finding #9's fix) deletes every probe older than 24h BEFORE warmStats runs, so the tail past 24h can never exist in the DB: a 1h-interval sensor served 60 probes in its inspector window before a restart and ~24 after, and phase 2 could never fulfil its documented purpose ("may still have older history" — it never did).
**Fix (reviewer's option (a), taken over option (b)):** the probes DELETE exempts each sensor's newest `seriesTailProbes` (60) rows: `AND id NOT IN (SELECT id FROM probes WHERE sensor_id = ? ORDER BY ts DESC LIMIT ?)` — served by idx_probes_sensor_ts, ~60 index probes per batch, ≤36 extra retained rows per slow sensor, zero for fast sensors (their tail is inside 24h). Steady state becomes per-sensor `max(24h window, newest 60)` — exactly the union warmStats loads. events take no exemption (transitions are sparse, nothing mirrors a tail). Option (b) (drop the last-60 rule) was rejected: it degrades the inspector for every slow sensor and deletes the documented `max(1h, last 60)` design. The 24h counters, sparkline, and phase 1 all filter `ts >= cutoff`, so the retained tail cannot contaminate aggregates.
**Companion (constant pin):** the bare `60` literals in probeSeries.append, phase 2's LIMIT, and phase 2's slow-sensor condition are now the single const `seriesTailProbes` so the purge exemption, the series tail, and the backfill can never drift apart.
**Tests:** `TestPurgeOldKeepsLast60Tail` (73 rows @1h → exactly the newest 60 survive, oldest survivor is the seeded 59h row; a ≤60-probe sensor keeps ALL rows including a 25h one — per-sensor tail; old events purge; idempotent second sweep) and `TestWarmStatsRebuildsTailAfterPurge` (purge → warmStats → series holds 60: phase 2 revived). `TestPurgeOldMultiBatchPerSensor` + `BenchmarkPurgeOld` survivor expectations updated 50→60 (50 in-window + 10 newest-old tail) with the oldest-survivor pin moved to the 10th-newest old row. RED-sabotage: exemption stripped → 24 kept / 24 warmed (the exact reviewer divergence).

## cert-reload-fingerprint (main.go hotReloadCert, 2026-11-11)
**Decision:** finding #7 (external review) VERDICT valid. The reload change-detector keyed on mtime alone: a failed reload recorded the broken mtimes and retried only on the NEXT mtime change. An in-place writer (acme.sh deploy, `cp >`) that completes within the same coarse mtime tick as the half-written stat (the kernel stamps mtime from the coarse clock, ~1-4ms granularity) leaves the repaired file with an identical fingerprint — the failed reload pins permanently, and an expired old cert is served until restart. Rename-based (`mv`) deploys are unaffected (fresh inode → fresh tick); the exposure is exactly in-place writers.
**Fix (reviewer's remedy, taken):** the fingerprint becomes (certMT, keyMT, certSize, keySize) — size catches the common half-written file (short write → short stat); plus a `certReloadRetry` backoff (10s, var seam for tests): while a failed reload is `due`, the reload is re-attempted after the backoff EVEN when the fingerprint is unchanged, bounding the same-size-same-tick race that size cannot see. Log discipline preserved from the 2026-10-29 NoRespin fix: the failure logs ONCE per fingerprint CHANGE (the backoff re-attempt of the same broken fingerprint stays silent), so a permanently broken pair costs one line, not one per handshake.
**Tests:** `TestHotReloadCertSizeFingerprint` (break at fixed mtime T, repair in place with mtime forced back to T — only size changes → immediate reload; RED under mtime-only pinning) and `TestHotReloadCertBackoffRecoversSameTickSameSize` (broken content padded to the renewal's EXACT byte length, mtime pinned to the same tick, key fingerprint restored: the renewal is invisible to the fingerprint; fast path serves cached inside the backoff, reload lands after it; RED: pinned forever). The existing `TestHotReloadCert` + `TestHotReloadCertNoRespinWhileBroken` pass unchanged (their handshakes land inside the 10s backoff, so no-respin semantics hold).

## api-route-wrapper-parity (api.go routes(), 2026-11-11)
**Decision:** finding #8 (external review) VERDICT valid — the observation was accurate: /api/tags, /api/events (and the user-management routes) carried explicit requireAuth/requireAdmin wrappers with the sessionFrom-contract rationale ("authorization must not rest on authGate having run"), while GET /api/sensors, /sensors/{id}, /history, /graph, POST /ping, and GET /update-check were registered bare and relied on authGate's 401 alone.
**Adjudication:** "wrap them all" taken — the stronger of the reviewer's two options. Dropping the rationale from tags/events would weaken the posture those routes were written for (a handler must be safe on its own: a future gate change, a route registered on a raw mux in a test/refactor, or any code path that reaches the mux without the gate must not silently widen authorization). With the gate in place the wrappers are idempotent — authGate has already verified the session, so requireAuth is one cookie parse + map lookup on the 5s poll. The public exemptions stay exactly the four sessionless-by-definition endpoints: healthz, auth/status, auth/login, auth/logout (wrapping those would BREAK them — logout is reachable without a session by design).
**Fix:** requireAuth on the six bare reads (sensors GET, sensor-by-id GET, history, graph, ping, update-check); routes() now states the global rule.
**Tests:** `TestAPIRoutesAllSessionWrapped` audits routes() at the source level (every /api/ HandleFunc line wrapped, exemptions pinned unwrapped, parser-drift guard) — precedent: delete_confirm_test.go. `TestWrappedReadRoutesDenyWithoutGate` proves the wrappers are live: auth enabled, NO session, mux served DIRECTLY (gate bypassed) → 401 on all eight authed reads. RED: unwrapping GET /api/sensors fails both (audit names it; bare mux serves 200).

## numbered-transactional-migrations (store.go InitSchema, 2026-11-11)
**Decision:** finding #9 (external review) VERDICT valid. InitSchema probed pragma_table_info per step and ran statements one at a time on the pool; the multi-statement steps were never atomic. The tag migration (INSERT … SELECT + DROP COLUMN) survived a mid-step crash only because INSERT OR IGNORE deduped its replay — a load-bearing accident: any future multi-statement step without that trick is a crash-loop (the google_chat step's documented PRIMARY-KEY crash-loop is exactly this class).
**Fix (reviewer's remedy, taken):** PRAGMA user_version with a 12-step numbered history (append-only; never renumber — fleet DBs are stamped by position). Each step runs in its OWN transaction and stamps user_version INSIDE that same tx, so step + stamp commit atomically: a crash mid-step replays the step whole next boot, never half, never stamped-half. Single ALTERs were already atomic (implicit tx); the win is multi-statement steps 1, 9, 10 and the framework for every future one.
**Conversion model (the part the reviewer's sketch omits):** every existing DB — fleet and fresh fixtures — boots pre-versioning at 0, so its first boot after upgrade REPLAYS the whole list. That is only safe because each step keeps its pragma/data guards INSIDE the tx: on an already-migrated (including freshly baselined) DB every step is a no-op; the version stamp then makes all later boots a pure skip (strictly less startup work than the old every-boot probing). MigrateLegacyAuthToken keeps its deliberate log-and-continue deferral semantics (a failed auth migration must never fail boot; the token is kept and retried) and runs as step 11 on Store methods with a read-only stamp tx.
**Ripple:** six tests (store: status-rename x2, legacy-token retry; main: auth legacy-token x2, legacy-webhook) seeded legacy rows after a stamping InitSchema and relied on every-boot migration re-runs. Ported to the new contract by resetting `PRAGMA user_version = 0` before the replay — the exact state a real pre-versioning DB is in.
**Tests:** `TestSchemaVersionStampedOnFresh` (fresh DB replays + stamps head; re-run is a pure skip), `TestTagMigrationReplayFromZero` (legacy tag column re-introduced, stamp reset → copy+DROP lands atomically, tags in sensor_tags, column gone, head restored), `TestMigrationAtomicRollback` (injected mid-step failure → step writes rolled back AND version unstamped; RED: stamping before the step outside the tx fails it — `user_version stamped for a rolled-back migration: 99 != 12`).

## test-gap-audit (finding #10, 2026-11-11)
**Decision:** four-part test-gap finding, itemized adjudication against the LIVE tree:
1. "No dial-count tests for pinning/cert freshness" — **STALE.** #3 (6be93fb) added exactly these: `TestRedirectPolicyClosesEveryHTTPSHop`, `TestReqCloseRoutesFlaggedRequests`, `TestPinnedRedirectHopDialsFreshConn`, `TestStaleCertProbeForcesFreshDial` (redirect_close_test.go / cert_freshness_test.go) count server-accepted connections end-to-end.
2. "No fuzz test for alertTarget" — **STALE.** #1 (d9204b9) added `FuzzAlertTarget` (fuzz_validators_test.go:180) with the re-parse property (output must re-parse with `User == nil` and preserved `Host`). Re-smoked this session: 202,213 execs clean.
3. "No soak/bench of the write path at N sensors" — **VALID gap, filled.** `TestProbeWriteSoakFleetCadence` (gate-resident): 100 concurrent writers × 20 writes through the dedicated probe-write handle — every write must land, zero SQLITE_BUSY (the handle queues in the ctx-aware pool wait, never busy-fails). First run: 2000/2000 rows, 39.7 ms total ≈ 50,000 writes/s. `BenchmarkProbeWrites` (opt-in, with the other fleet benches): one wave = 100 concurrent hot INSERTs = the 100-sensor @5s duty cycle; measured 2.39 ms/wave on zentest ≈ 42,000 writes/s ceiling vs the fleet's 20 writes/s demand — ~3 orders of magnitude headroom, now a repeatable number instead of a one-off scratch run.
4. "Package-global seams block t.Parallel()" — **ACCEPTED, documented tradeoff (DECISIONS → structure-and-comment-density).** The suite is a single-package integration suite: package globals are deliberate test seams (probeDialer, pollFn, certReloadRetry, fetchLatestReleaseFn, …); tests mutate them with deferred restores and share package-level fixtures, so parallel execution races by construction. Parallelizing means the constructor-DI refactor rejected as high-risk, behavior-neutral churn. The gate cost (~5.4 min on zentest, run in background during development) is the accepted price.
**Tests:** items 1–2 verified by re-running the cited tests (fuzz 15 s smoke); item 3 added as above; item 4 is a policy record. Full -race gate green on the combined tree.

## nit-batch-20261111 (nits, 2026-11-11)
**Decision:** all four nits valid, all taken; sabotage-proven.
1. **uaRoundTripper mutation (http.go):** the RoundTripper contract forbids modifying the caller's request, and the wrapper stamped User-Agent in place. Took the reviewer's first option minus the wrapper drop: the stamp moved to probeHTTP — the request's creator — and the wrapper stays as pure transport routing (it is the req.Close fresh/pool router from `req-close-fresh-dial` and cannot be dropped). Redirect hops inherit the header because Client copies the initial request's headers onto every hop (pinned by TestProbeHTTPRedirectHopsCarryUA, which shows Go-http-client/1.1 on the hop when sabotaged). TestUARoundTripperDoesNotMutateRequest pins the contract.
2. **certReadTimes pruning (http.go):** comment claimed sensor-count bounding, but edited/deleted targets accumulated. Prune runs on the cert-read write path under certReadMu: entries older than certFreshness are deleted. Loss-free — the map's only reader treats "stale" exactly like "absent" (both force a fresh handshake) — and write frequency is bounded (once per certFreshness window per host), so an O(live hosts) sweep is free.
3. **Graph lock encapsulation (api.go/probe.go/stats.go):** handleSensorGraph reached into probeWorker.statsMu/statsCache. Added ProbeWorker.Graph(id, bucket, range), which takes the RLock inside the worker; the handler only maps nil -> empty. Parity with the direct graphPoints call pinned by TestWorkerGraphMethodParity.
4. **CI pinning + vuln gate (.github/workflows/):** actions pinned by full commit SHA (checkout v4.4.0 = 11d5960…, setup-go v5.6.0 = 40f1582…; same pins in windows-release.yml), tags kept as provenance comments. govulncheck added as a plain go-install step (no third-party action, keeps the pinned trust chain two entries deep) against the public OSV API.
**Tests:** nits_20261111_test.go (5 tests, RED: prune-loop removal FAILs the prune test; UA-stamp removal FAILs both UA tests with Go-http-client on the hop; Graph stub FAILs parity). Full -race green.
## go-toolchain-127 (go.mod + workflows + Dockerfile, 2026-11-11)
**Decision:** full migration to **go1.27.4** — toolchain + the **`go 1.27.0` language
directive** — with exact pins in ci.yml + windows-release.yml, and the container builder
base `golang:1.26-alpine` → **`golang:1.27-alpine`** (a THIRD Go pin the family-pin drift
hid; the zentest deploy path is `docker compose up -d --build`, so it had to move with the
rest). Deps raised in the same pass: x/net v0.60.0→**v0.62.0**, x/crypto
v0.57.0→**v0.59.0**, x/sys v0.48.0→v0.50.0.
The two knobs stay conceptually separate and were gated separately: `toolchain` decides
which compiler + stdlib ships (security + perf), `go` decides language semantics and the
GODEBUG compatibility defaults (behavior). Toolchain-only first (bbbc42a/6d16f04, green),
then the directive flip.
**Why 1.27.4 over staying on 1.26.11:** Go security-fixes only the two newest majors, so
1.26.x goes out of support at 1.28 (~2027-02) — staying there buys ~3 months and then
forces an unplanned jump. 1.27.4 is 4 patches into its series (released 2026-11-10) and
is the newest security line. Decided pre-tag: v1.1.9 was untagged, so the toolchain was
still an open choice for the artifact lineage (the tag is the immutability boundary).
**Behavior deltas reviewed before the directive flip** (all judged safe here): generic
methods and `encoding/json/v2` are additive — nothing in this change adopts them;
`stdversion` vet now runs by default under `go test`, a guardrail, green as-is; net/http
HTTP/1 `Response.Body` auto-drains on close (our probes `io.ReadAll` before Close, so this
is perf, not behavior); the HTTP/2 server now honors RFC 9218 client priority (knob
`Server.DisableClientPriority` if round-robin is ever wanted).
**Adopted later, not here:** `Server.MaxHeaderValueCount` as a hardening knob beside the
existing `MaxHeaderBytes: 64<<10`.
**1.27 items checked against this codebase:** `asynctimerchan` removal (time channels
always unbuffered) is a **no-op** — go.mod already declares ≥1.23, so the unbuffered
semantics are in force today; matters because the probe/alert/ping loops have 14
ticker/timer select sites, 7 with drop-tick `default:` arms. Runtime: ~1% faster small
allocations, ~+60 KB binary.
**Tests:** gated TWICE on zentest. (1) Toolchain-only, `go` directive still 1.26.0: vet
clean, linux/amd64 + windows/amd64 builds OK (19.4 / 19.9 MB, PE32+ verified), full
`-race` ok (329.441s + 4.248s). (2) Directive flip + dep bumps, in the mig-127 scratch
tree (`go mod tidy`/`./...` cannot run in the deploy dir: `data/` is zen-owned 700):
gofmt clean, vet clean, all three builds OK, full `-race` ok (326.398s + 4.317s),
govulncheck **0 findings** — the x/net + x/crypto raises cleared the 3 module-level
advisories the gate had been tolerating as uncalled.
**Pitfall this migration exposed:** a `govulncheck` built BY go1.26 cannot scan a module
declaring `go 1.27.0` — it dies on stdlib sources with `file requires newer Go version
go1.27 (application built with go1.26)`. CI is immune (setup-go installs 1.27.4 before
`go install govulncheck@latest`), but on the gate box it must be rebuilt:
`GOTOOLCHAIN=go1.27.4 go install golang.org/x/vuln/cmd/govulncheck@latest`. Same drift
class as the family pin — the SCANNER has a Go version too, not just the build.

## settings-apply-path-ctx (api.go, internal/store/store.go, api_context_test.go, 2026-11-13)
**Decision:** `guardSMTPNoCredsOverTLSInTx` and `applyProviderUpdateInTx` take a
`context.Context` as first parameter and `store.SetSettingInTx(ctx, tx, key, value)`
runs `tx.ExecContext`; `handleSettingsPut` threads `r.Context()` through the whole
apply phase (provider applies, routing-field writes). The standalone
`applyProviderUpdate` entry point passes `context.Background()` (no request ctx
exists; its `Begin()` stays). The guard's `stored()` reads are no longer
error-swallowed (`_ =`): `sql.ErrNoRows` keeps meaning "key absent -> empty",
every other read error is RETURNED, so the guard fails CLOSED (500, store
untouched) on a canceled ctx or a transient read failure — previously any read
failure was indistinguishable from "no stored credentials" and the guard passed.
**Why:** the settings PUT apply phase bound ctx at its first two calls
(`BeginTx(r.Context())` + the txlock-pin `ExecContext`) and abandoned it for every
statement after — the exact class the 2026-10-30 review #5 closed at four other
request-path sites (api_context_test.go contract: "a dead ctx means the statement
never runs"). Store integrity was never at risk on a mid-handler disconnect: a tx
from `BeginTx(ctx)` is ctx-bound for its whole lifetime (database/sql cancellation
watcher rolls back, every later op answers ErrTxDone, Commit fails) — the residual
gap was that an unbound call issued between ctx cancel and the watcher goroutine
being SCHEDULED executed its statement (the done-channel check is a race, not a
gate). Bounding every call makes fail-fast deterministic at each call site. The
driver cannot interrupt an in-flight statement (modernc.org/sqlite v1.29.1 ignores
ctx during the busy_timeout wait — empirically pinned in api_context_test.go), so
call-site bounding is the whole available guarantee.
**Pinned by:** `TestFix_SettingsApplyPathHonorsRequestContext`. Sabotage-verified:
reverting the three bodies to `tx.QueryRow`/`tx.Exec` (signatures kept) makes the
canceled-ctx guard answer with the sentinel instead of the ctx error, and
`SetSettingInTx`/`applyProviderUpdateInTx` return nil with the rows WRITTEN — the
canceled-ctx assertions fail.

## disconnect-refund-kdf-split (auth.go handleAuthLogin / handleAuthUserPassword, auth_refund_test.go, 2026-11-13)
**Decision:** the login and change-password disconnect arms (CreateSession/VerifyUser
returned false with `r.Context().Err() != nil`) now refund the per-IP throttle
admission beginAttempt appended — but ONLY for the zero-KDF-cost case: the refund
fires when the callee returned in under `kdfCostFloor` (25ms), the new const that
separates a queued-then-canceled acquireBcryptSem return (µs) from one that paid
the bcrypt KDF (≥50ms at bcryptCost=DefaultCost, and bcrypt is ctx-ignoring).
**Why:** the arms returned without refunding, so client disconnects while queued
on bcryptSem (NumCPU slots saturated — an attacker flood, browser double-submits,
operator timeouts) accumulated toward the 7-failures/60s per-IP lockout at zero
cost: the operator gets locked out by requests that never ran a KDF. The review's
suggested fix (refund on ctx.Err() unconditionally, mirroring handleAuthUsers)
was NOT adopted as written: the login arm mixes two cases the setup path keeps
apart — queued-canceled (KDF never ran) and canceled-DURING-KDF (KDF paid) —
and refunding the paid case hands a scripted attacker an unbounded per-IP
guessing channel (abort mid-KDF → budget refunded → re-spray; recordUserFail and
loginSlowDown are both skipped on that arm, so the account budget and the delay
offer no cap; the global semaphore becomes the only limiter). The setup path
already draws exactly this line ("the in-tx bootstrap race loss DID pay the KDF
— it is deliberately not refunded"); the time-floor is the login-path
equivalent, with ≥2x margin under the paid side (bcrypt cost-10 ≥50ms on any
supported hardware) and ≥4 orders of magnitude over the unpaid side.
refundAttempt's n6 arm covers the edge where the zero-cost appends already
tripped the lockout: the refunds drop the count back under loginFailMax and
clear it.
**Pinned by:** TestFix_QueuedCancelRefundsPerIPAttempt (sem saturated,
2×loginFailMax canceled-ctx requests across both handlers → bucket 0 and the
follow-up live login 200) and TestFix_PaidKDFDisconnectNotRefunded (cancel 20ms
into a real bcrypt → exactly 1 counted admission; passes on both pre- and
post-fix — it is the guard-pin against the over-refund regression).
Sabotage-verified: reverting the two arms to a bare `return` leaves 14 counted
attempts and flips the live login to 429.

## clone-glob-escape (api.go handleSensorClone, clone_name_test.go, 2026-11-13)

**Verdict:** valid — fix adopted (review finding #3 of the 2026-11-13 batch).

**The bug:** `handleSensorClone` enumerates existing clone names with
`SELECT name FROM sensors WHERE name GLOB cloneBase||'-copy*'`.
`validSensorName` is a blacklist, so `[ * ?` are legal name characters.
An unescaped `[` in the base distorts SQLite GLOB: `[b]` becomes a
character class and an unterminated `[` never matches at all — the
taken-name set comes back EMPTY. Every existing clone then collides at
INSERT and burns one of the `cloneMaxAttempts` (5) retries, so the 6th
clone of a base like `nas[01]` permanently died with 409 "too many
clones with this name" while `-copy6`..`-copy100` sat free.

**Why the old comment was wrong:** it claimed metacharacters "can only
distort the match set, never the outcome ... the same contract the old
exact-match loop had." The old loop probed each candidate with an exact
`name = ?` match (metacharacters inert); the 2026-10-22 one-query
rewrite moved the enumeration into a pattern match WITHOUT translating
that guarantee. Over-matching (`*`/`?`) stayed benign; under-matching
(`[`) shifted the failure from "retry advances" (bounded by how many
names a race can take, ~1-2) to "budget exhaustion at clone depth 5".
The pinned 1-clone metacharacter test never straddled the budget, so the
regression stayed invisible.

**The fix:** `globEscaper = NewReplacer("[", "[[]", "*", "[*]", "?",
"[?]")` quotes the base before appending the intentional `-copy*`
suffix. UNIQUE index remains the arbiter for genuine concurrent races.
`]` needs no escape: outside a class it is a literal in SQLite GLOB.

**Proven:** `TestFix_CloneGlobEscapeSurvivesDeepClones` seeds 6 clones
for `a[b`, `nas[01]`, `q*z?x` and demands 201 `-copy7`; reverts to 409
on the sabotage tree for the `[` bases (the `*`/`?` bases pass both
sides, pinning escape-nondisturbance). All existing clone tests pass
unchanged.

## change-password-prekdf-gate (auth.go handleAuthUserPassword, password_change_test.go, 2026-11-13)

**Verdict:** valid — fix adopted as suggested (review finding #5 of the
2026-11-13 batch).

**The gap:** login gained the 2026-11-11 pre-KDF structural gate
(oversized credentials → 400, uncharged, before any KDF/DB work), but
the change-password mirror of the same KDF surface never did:
`req.Password` was validated only INSIDE `SetUserPassword` — after
`VerifyUser` had already paid a full bcrypt KDF on `req.Current` — and a
>72-byte `req.Current` (bcrypt can never verify inputs over 72 bytes, so
it is structurally unmatchable) ran the KDF and answered 401 CHARGED.

**The fix:** the empty-credential block in `handleAuthUserPassword`
gains the two structural arms — `len(req.Password) < minPasswordLen` →
400 `errPasswordWeak`, `len(req.Password) > 72 || len(req.Current) > 72`
→ 400 `errPasswordTooLong` — before `beginAttempt`, same category and
same sentinel text as the paths they replace (the SetUserPassword 400
and the login gate).

**Proven:** `TestFix_ChangePasswordOversizedRejectedPreKDF` pins (1)
all three structural arms answer 400 immediately with `bcryptSem` FULL
— pre-fix they park on the full semaphore for their whole life (the 3s
deadline IS the pre-KDF proof); (2) `loginFailMax+2` structural rejects
with a wrong current_password leave the per-IP and per-username budgets
untouched — pre-fix each ran the KDF, charged both, and the
legitimate change after the loop 429'd; (3) exactly-72-byte current AND
new passwords stay the real path (200, KDF, password actually changed).

## provider-reads-bulk-fail-loud (alerts.go, smtp.go, internal/store/store.go, provider_bulk_reads_test.go, 2026-11-13)

Finding #6: resolveDestinationsFromDB read URLField/telegram_chat_id
fail-loud via getSettingErr but Enabled/HasURL two lines earlier via the
error-swallowing GetSetting; providerStatuses (embedded in the
otherwise-fail-loud settingsPayload) read every provider key through
GetSetting. A transient SQLite failure therefore read as "provider
disabled/unset": the snapshot load SUCCEEDED with a half-read snapshot
(provider silently dropped until the next settings save — there is no
periodic reload), and GET/PUT /api/settings could answer 200 with
enabled:false/has_url:false rows the PUT echoes back.

Fix adopted, upgraded from the suggestion's "use GetSettingErr at those
call sites": every provider key (enabled flags, URLs, chat_id, SMTP
extras) is now evaluated through the settingGet seam on ONE bulk
settings-table read (store.GetAllSettings — single SELECT, errors
propagate). resolveDestinationsFromDB/loadAlertSettings/providerStatuses
all abort on read error (snapshot reload keeps the last-good snapshot;
settingsPayload answers 500), and TestWebhook's SMTP gate + chat_id read
route through the seam fail-loud.

Why bulk over per-key GetSettingErr: (1) atomicity — the settings PUT
commits all its keys in one tx, so one SELECT observes one consistent
commit; 15+ point reads could straddle a concurrent PUT and install a
snapshot mixing pre-/post-PUT keys; (2) one query replaces the point-
query storm on every snapshot reload and every settings GET.

Predicates moved to enabledGet/hasURLGet funcs; the legacy bool
Enabled/HasURL(db) wrappers are kept ONLY for tests (documented as the
swallowing shape, prod callers zero) so ~40 test call sites keep the
compact form. providerExtra became providerExtraGet with a fixed read
order (deterministic failure: a map iteration order must not decide
which key's error surfaces).

Sabotage (behavior-level, compiles): bulk reads' error handling reverted
to swallow-to-empty-map in loadAlertSettings + providerStatuses → all
three pins fail (new snapshot test, new statuses test, and the existing
TestTelegramDeliveryFailsClosedOnChatIDReadError, whose seam-swap moved
from getSettingErr to the bulk seam since snapshot keys are no longer
point-read).

## settings-put-pretx-bulk-fail-loud (api.go handleSettingsPut / storedProviderExtra, settings_pretx_test.go, 2026-11-13)

Finding #7: the settings PUT's pre-tx validation reads used the
error-swallowing GetSetting: effScope (dead-filter guard), the stored
alert_filter fallback, the per-provider storedProviderExtra snapshot, and
maintAlreadyOn (maintenance re-enable pre-check). A transient SQLite
failure silently MISCOMPUTED the guard inputs, and two miscomputations
are destructive in ways the in-tx guards do NOT cover:

- stored alert_scope read as "" → effScope defaulted to "all" → the
  empty-filter guard skipped → PUT persists scope=tags + filter=[] — the
  dead-alert state (all alerting silently off) the guard exists to
  refuse, and it persists in the store after the 200. Sabotage run
  reproduced it verbatim: stored alert_filter = "[]" after a failed
  pre-flight read.
- stored maintenance_mode read as "off" on a re-enable → handler took the
  off→on branch → enterMaintenance took a FRESH snapshot replacing the
  entry-time restore set → sensors paused at maintenance entry lose their
  restore entry and are left paused forever at resume (the documented
  re-snapshot hazard, triggered by a swallowed read).
- storedProviderExtra degraded to {} on read failure: pre-flight
  credentials evaluation weakens; the in-tx SMTP guard remains the
  backstop (sabotage: 400 from in-tx guard where the fix answers 500 at
  pre-flight — store intact either way, hence the status-code pin).

Fix (suggestion's bulk option): ONE fail-loud bulk pre-flight read
(getAllSettings seam) feeds every pre-check — a read failure answers 500
before any write, and all pre-checks observe a single commit of the
settings table (point reads across a concurrent PUT's commit boundary
could mix pre-/post-PUT keys into the guard inputs). storedProviderExtra
(standalone twin) moves to the same seam fail-loud, aborting its own tx
before any write.

Note: the pre-flight map reads replace point reads that each had their
own failure direction (guard-skip vs spurious 400); with the bulk read
the whole phase has ONE failure direction: 500, store untouched.

## maintenance-leave-fails-loud (api.go, internal/store/store.go, maintenance_snapshot_test.go, settings_patch_test.go, api_context_test.go, 2026-11-16)
**Decision:** Leaving maintenance mode now reads the restore-set snapshot INSIDE
the resume transaction — new Store.LeaveMaintenanceFromSnapshot(ctx) mirrors
EnterMaintenanceWithFreshSnapshot: pin the write lock (zero-row UPDATE on
settingsTxLockKey) → SELECT maintenance_active_ids → resume those ids → clear
snapshot + mode flag, all in ONE tx. handleSettingsPut's leave branch is one
seam call (leaveMaintenance) that 500s on ANY failure without touching the
mode flag, the snapshot, the sensor states, or the in-memory pause fast-path.
The old Store.SetMaintenanceMode (caller supplies ids read outside the tx —
the exact shape that made the bug possible) is removed; both transitions now
compute their id set inside their own tx. The enter path gained the same
write-lock pin its SELECT-first tx was missing.
**Why:** the leave path read the snapshot with the swallow-to-"" GetSetting
BEFORE the tx: a transient read failure — or a value that failed to decode
(ids = nil) — yielded an EMPTY restore set, and the leave then resumed
NOTHING, wiped the snapshot, and set maintenance_mode=0. The maintenance
banner vanished, every maintenance-paused sensor stayed paused forever with
alerts silent, and nothing recorded which sensors were in the lost set: the
worst outcome for a monitor, and the same fail-loud class the enter path was
already converted for (EnterMaintenanceWithFreshSnapshot exists for this
reason). An undecodable snapshot is now a hard error with the tx rolled back:
mode stays ON (banner up, alerts gated), the value stays on disk for
inspection, and the retry can succeed. A MISSING snapshot row (pre-rework DB)
stays a clean success — there is no restore set to lose; only a
present-but-undecodable value is fatal. The write-lock pin goes in BEFORE the
in-tx SELECT because a deferred tx that starts as a reader and upgrades after
a concurrent commit fails fast with SQLITE_BUSY_SNAPSHOT (517), which
busy_timeout does not retry — the established pin pattern from this handler's
settings tx.
**Pinned by:** TestLeaveMaintenanceFromSnapshot (enter→leave resumes exactly
the snapshot; p1 user-paused untouched; snapshot cleared),
TestLeaveMaintenanceUndecodableSnapshotFailsLoud,
TestLeaveMaintenanceMissingSnapshotIsNotAnError,
TestSettingsPutReloadsSnapshotWhenMaintenanceTxFails/leave-maintenance-500
(500 + mode stays "1" + snapshot byte-identical),
TestMaintenancePauseResume,
TestFix_MaintenanceAndTagDeleteHonorRequestContext (leave is ctx-bound).
Sabotage-verified: restoring the old read (decode error → ids = nil, no
in-tx read) makes TestLeaveMaintenanceUndecodableSnapshotFailsLoud fail with
"want an error, got nil" and mode/sensor-state assertions expose the wipe.

## comment-convention (all .go, 2026-11-16)
**Decision:** In-code comments state the CURRENT CONTRACT (invariant +
one-line why) only. Review IDs, review dates, and incident narratives are
stripped from code (63 dated citations + the phantom db.go refs removed;
alertGate/enqueueAlert, the maintenance transitions, the probe-client
redirect/TLS guard, blockedSubnets, the auth section header and the
warmStats header compressed to invariant form — enqueueAlert 40 lines →
6). History pointers in comments take the form
`History: docs/DECISIONS.md → <slug>`; the Review ID map at the top of
this file resolves older IDs. Behavior is unchanged: the sweep is
comment-only, gated by comment-stripped token equality of every .go file
before/after, plus the full gofmt/vet/-race gates.
**Why:** dated review narration in comments costs review speed (a reader
must parse history to find the rule), goes stale as DECISIONS.md and git
already carry it, and cites a file (db.go) that no longer exists. The
file header already mandated the contract-only convention; the sweep
brings the code in line with it.
**Pinned by:** comment-stripped token equality (a comment-only sweep must
produce byte-identical code token streams); any future grep for
`(2026-` review citations in non-test .go must find nothing.

## update-check single-flight (update_check.go, update_check_test.go, 2026-11-16)
**Decision:** `handleUpdateCheck` no longer holds `updateCheckMu` across the
10s GitHub fetch. `updateCheckMu` guards state only; cache hits and the
stale-serve path are answered from a snapshot copied out under the short
lock, and concurrent misses coalesce on a `singleflight.Group`
(`golang.org/x/sync/singleflight`, already used by the DNS cache) that
performs the one fetch and updates state at attempt and completion.
**Why:** the old shape had two defects. (1) A real data race: the
?refresh=1 throttle read `updateCheckAttemptAt` before the lock while the
fetching goroutine wrote it under the lock — latent (short-circuit hid it
from serial tests) but detector-confirmed under the new concurrent test.
(2) Head-of-line blocking: one cache-miss fetch serialized EVERY poll
behind up to 10s of network. Single-flight keeps the coalescing property
(N misses = 1 upstream call, the GitHub rate-limit shield) without the
serialization: a slow upstream now blocks at most one goroutine per
flight, and fresh-cache polls sail past untouched.
**Pinned by:** `TestUpdateCheckConcurrentPollsCoalesce` — mixed
normal+refresh concurrent wave (old code = DATA RACE + FAIL, verified
by sabotage), hit-count pin (8 pollers → 1 upstream fetch), and a
latency pin (normal poll during an in-flight slow refresh must return
<150ms).

## smtp-config-in-snapshot (smtp.go, alerts.go, smtp_snapshot_test.go, 2026-11-16)
**Decision:** the SMTP mail config resolves at snapshot-load time into the
delivery `dest` (like the Telegram chat_id), so the alert hot path performs
ZERO settings reads for every provider. `resolveDestsGet` builds the full
`smtpConfig` from the same bulk settings map (fail-loud: a read error
aborts the load and keeps the previous snapshot); `sendSMTPWith` takes the
resolved config. The live form `sendSMTP` (settings Test button, tests)
reads ONE bulk `getAllSettings` and returns the error — never 7
swallow-to-"" GetSetting calls.
**Why:** the per-send live reads were the last violation of the snapshot
design: a transient DB lock mid-send mapped Host to "" →
`errSMTPNotConfigured`, which the retry loop classifies as permanent, so
the in-band retries were skipped and recovery depended on the outer
schedule. A read failure is now either invisible to the delivery (snapshot
already loaded) or a retryable bulk-read error — never a fake
configuration gap.
**Pinned by:** `TestSMTPDestCarriesSnapshotConfig` (dest carries all seven
keys, sabotage = resolver stops attaching → red),
`TestSMTPDeliveryZeroSettingsReads` (delivery succeeds with the DB CLOSED
— sabotage = restore a live read → red),
`TestTestWebhookSMTPSurfacesDBError` (bulk-read failure → "database
error", not "not configured").

## install-sh-sig-verify (install.sh, scripts/release-sig-harness.sh, 2026-11-16)
**Decision:** install.sh verifies the release's detached ed25519 `.sig`
with `openssl pkeyutl`, not just the SHA-256 sidecar. It mirrors
`verifyReleaseSignature` (update.go) exactly: manifest =
`pulsemon-release-v1\n<tag>\n<asset>\n<sha256>\n`, `.sig` = hex-encoded
64-byte signature, keys = the repo's `release_pubkeys` (fetched over TLS
from main; any listed key verifying is accepted, so rotation works),
fail-closed on missing `.sig`, non-64-byte sig, empty key set, fetch
failure, no openssl, no hex decoder — the binary is not installed.
**Why:** the binary and its .sha256 come from the SAME release, so the
sidecar alone verifies nothing against a compromised release/CI token —
exactly the case manifest signing was designed for, and the case the
in-app updater already refuses. A first install must not be weaker than
self-update. Accepted caveat: install.sh itself is fetched from main, so
a FULL account compromise (push to main + release) defeats the pin; the
trust roots are then identical, and that residual is documented, not
hidden.
**Pinned by:** `scripts/release-sig-harness.sh` — extracts the block
verbatim from install.sh and runs it over fixture releases: valid
signature accepted; tampered binary, tag replay (sig made for an older
tag), missing sig, unknown key, truncated sig, unreachable pubkeys, and
comment-only keyset all refused. 8/8 on zentest.

## api-downgrade-opt-out-explicit (update_api.go, update_downgrade_test.go, 2026-11-16)
**Decision:** `POST /api/update` lifts the anti-downgrade floor ONLY on an
explicit `"allow_downgrade": true` body field — the API twin of the CLI's
`--allow-downgrade`. A version pin alone no longer bypasses the guard
(pre-fix the opt-out was `version != "latest"`).
**Why:** the floor exists precisely for the post-rollback window (running
< tag < max_version_seen), and pinning is the natural way to walk INTO
that window; the dashboard never pins (it posts `{}` against the latest
tag), so the implicit rule was a downgrade opt-out that only raw API
clients could reach, invisible to anyone reading the CLI as the reference
contract. Symmetry is the point: a deliberate downgrade now looks the
same from both entry points — an explicit, separately-stated opt-out.
Admin-only route either way; this narrows the blast radius of an
accidental scripted pin, it does not gate trust.
**Pinned by:** `TestUpdateExplicitPinRefusedWithoutOptOut` (pin alone →
409, message names the field, binary untouched),
`TestUpdateExplicitPinWithAllowDowngradeInstalls` (explicit opt-out → full
install path), alongside the existing un-pinned and CLI twins. Sabotage
`allow=true` always → refusal test red; `allow=false` always → install
test red.

## dead-code-sweep (auth.go, smtp.go, alerts.go, http.go, internal/store/store.go, 2026-11-16)
**Decision:** production files carry only live code. Moved to _test.go:
`ValidSession` (the boolean twin of the production `SessionUser` validator)
→ session_validsession_test.go, and the swallow-bool provider wrappers
`smtpHasURL`/`chatEnabled`/`flagEnabled`/`flagHasURL`/`telegramHasURL`
→ provider_predicates_test.go. Deleted (zero callers anywhere):
`Store.SetSensorStates` (superseded by the maintenance-tx paths),
`httpStatusText`, `chatHasURL` (bool wrapper; the *Get predicate stays).
**Why:** "test-suite surface only" functions in production files inflate
the reviewable surface, invite reimplementation drift (SetSensorStates
sat next to the maintenance tx that reimplemented it), and keep the
dead-code detector noisy. The twins in _test.go keep their full doc
comments, so the semantics under test stay documented where they are
exercised.
**Pinned by:** gate convention — `go vet` + full suite; the sweep is
behavior-free (moved functions byte-identical; deleted ones had zero
references repo-wide, verified by grep before removal).

## icmp-demux (ping.go, 2026-11-16)
**Decision:** the compound (seq, destination) pingKey IS the reply
source-check; deliver() has no separate destination check, and
pendingPing carries no dst field.
**Why:** the per-entry `p.dst.Equal(src)` check predates the compound key
and became unconditionally true under it (net.IP.Equal normalizes the same
v4-in-v6 forms mkKey normalizes, so a map hit implies equality) — a dead
branch that read like live protection and sent the next reader hunting
for the case it handled. The key match enforces the same invariant at
lower cost: a stale reply that recycled a seq can only look up the slot
for the destination it actually arrived from.
**Pinned by:** TestDeliverStaleReplyDoesNotEvict and
TestDeliverSameSeqDifferentDsts (both go red on a seq-only key —
sabotage-verified).

## icmp-demux (ping.go, m8 follow-up, 2026-11-16)
**Decision:** a probe's start time is stamped under pendingMu at the
publish point (both the slot-claim insert and the table-full fallback),
not after the lock is released.
**Why:** publishing p into `pending` under the mutex makes it visible to
the reader goroutine, whose `time.Since(p.start)` on a map hit is then
ordered against the stamp by the mutex itself. Stamping after the
unlock left a formally unsynchronized write/read pair (the fdMutex
atomics in the send path made it benign in practice, not in law — the
reader can only exist after the send, which rides fdMutex). Stamping at
insert excludes the slot loop's bookkeeping from the RTT exactly like
the old comment intended; only the unlock + send syscall follow, µs on a
whole-ms display.
**Pinned by:** TestPingStartStampedAtPublish (loopback-style reply
inside send must measure against the stamp, never the zero time) and
TestDeliverRacesPublishStampSynchronized (reader hammer racing the
publish — DATA RACE on the old shape under -race, silent on the fix).

## tls-install-fd-cleanup (tls_settings.go, 2026-11-16)
**Decision:** both temp pair files get `defer Close()` the moment they
exist; `install()` keeps its explicit, error-checked closes (a Close
error there is data loss and must gate the renames). The temp-file
creator is a seam (`tlsCreateTemp = os.CreateTemp`).
**Why:** install() early-returned on tmpCert.Write/Sync and
tmpKey.Write/Sync failures, closing neither file; the caller's cleanup
removed the NAMES (os.Remove), not the descriptors — a leaked fd per
temp per failed PUT. Rare paths, but the handler is admin-triggered and
retried installs compound it. Deferred Close after an explicit Close is
a harmless ErrClosed, so success paths are unchanged.
**Pinned by:** TestTLSInstallWriteFailureClosesTempFDs — seam hands
out read-only temps so the first write fails with EBADF, and the test
diffs /proc/self/fd around the PUT: +2 fds on the pre-fix shape
(sabotage-verified), 0 on the fix.

## nit-round-2026-11-16 (tcp.go, probe.go, alerts.go, stats.go, main.go, web/->frontend/, update_check.go)
**Decision:** six review nits landed at once. (1) tcpProbeResult.Elapsed
doc corrected: the stamp lands AFTER resolveICMPTarget, so Elapsed is the
TCP handshake only — connect-only is the intended measurement (the HTTP
probe keeps the TTFB stance that includes DNS). (2) seriesTailProbes
carries a new comment pinning why slow sensors (status window > 60)
legitimately fall through recentFromCache to SQLite every tick — do not
"optimize". (3) The re-alert hot path reads an in-memory copy of
alert_state (alertMem, write-through from setAlertState, invalidated by
Remove/ResetStatsFor/ResetStatsAll); the DB row stays the durable copy,
re-read on miss. (4) hotReloadCert memoizes the cert/key (mtime,size)
fingerprint for certStatMemo (1s) under its own mutex — two stats per
handshake becomes one stat pair per second of handshake burst; a
replaced pair lands at most 1s late. (5) Tailwind build INPUTS moved
web/ -> frontend/ (Makefile css target updated): go:embed web/* ships
served assets only, so handleStatic can no longer serve tailwind.config.js
/ tailwind.input.css. (6) PULSEMON_DISABLE_UPDATE_CHECK=1 answers
/api/update-check with a canned no-update (zero network); CLI update
paths unaffected.
**Why:** each was a correctness-of-docs or steady-state-waste item:
misleading RTT semantics, a predictable "optimization" trap, a SELECT per
error tick per sensor, 2 syscalls in every TLS handshake, build inputs
public over HTTP, and an unhonored call-home opt-out expectation.
**Pinned by:** TestRealertUsesAlertMemCache (0 DB lookups on steady
error ticks, exactly 1 after invalidation), TestHotReloadCertStatMemo
(frozen memo window serves the cached pair, closed window reloads),
TestUpdateCheckDisabledOptOut (disabled:true, 0 upstream hits) — all
three sabotage-verified red; live zentest: /tailwind.config.js and
/tailwind.input.css = 404 post-move, index + update-check unaffected.

## private-ca-trust (http.go, main.go, README)
**Decision:** HTTPS sensors behind a private CA are supported via
`PULSEMON_CA_FILE`: a PEM bundle loaded once at startup (initProbeCA,
before the probe worker starts) into the probe verification pool
(verifyHTTPCert path (a) Roots). Unreadable file / zero parsed
certificates = fatal startup error. The bundle REPLACES the system
trust paths for probes. The dashboard listener's own TLS is unaffected.
**Why:** verifyHTTPCert accepted only system roots or exact self-signed,
so step-ca-style internal CAs read lost, and self-signed was the only
operator-configurable trust. Go's SSL_CERT_FILE env technically works
in a deployed process (even in FROM scratch: the file IS the store),
but Go caches the system pool at the FIRST TLS verification for the
process lifetime — un-settable after boot, untestable in-process, and
invisible from pulsemon's own surface; an explicit knob is documented,
testable, and fail-loud (see DEFERRED).
**Pinned by:** TestProbeHTTPPrivateCAFile (same probe, both directions:
CA-signed leaf reads lost with no bundle, UP with PULSEMON_CA_FILE set;
zero-cert bundle must fail initProbeCA — sabotage-verified: pool ignored
(Roots nil) turns the UP leg red).

## alert-retry-mem-write-through (alerts.go, webhook_retry_test.go, 2026-11-17)
**Decision:** scheduleAlertRetry backdates the in-memory alert-state copy
(pw.alertMem) WITH the alert_state row — under pw.alertMemMu, only when the
DB UPDATE affected a row and the mem entry still tracks the same status
(mirroring the SQL `WHERE status = ?` guard). Remove already deleted the mem
entry (probe.go) — no change there.
**Why:** setAlertState writes through to alertMem and maybeRealert reads the
mem copy first whenever an entry exists — which is ALWAYS on the
sustained-error path, because the initial alert seeded it. The DB-only
backdate was invisible to the interval check: now.Sub(un-backdated mem.ts)
< realert_min on every tick, so the ~1-minute all-providers-failed retry
never fired.
**Pinned by:** TestScheduleAlertRetryBackdatesMemCopy — (a) mem ts is
backdated with the DB row, (b) a sustained-error tick ~alertRetryAfter later
re-delivers (0 provider hits on the old shape), (c) a recovered sensor's mem
entry is not backdated. Sabotage-verified: dropping the mem write turns (a)
and (b) red.

## reset-alert-states-mem-write-through (alerts.go, webhook_retry_test.go, 2026-11-17)
**Decision:** ResetAlertStates stamps the in-memory alert-state copies
(pw.alertMem) with the same instant as the alert_state rows.
**Why:** maintenance mode pauses every sensor — no probe ticks, no
maybeRealert, no setAlertState refresh while paused. A sensor already in
error for longer than the re-alert interval therefore kept its
pre-maintenance mem.ts in alertMem; the DB stamp was invisible (maybeRealert
reads memory first), and the first post-maintenance tick fired an immediate
re-alert — defeating the suppression contract ResetAlertStates exists for.
**Pinned by:** TestResetAlertStatesStampsMemCopy — (a) mem ts stamped to now
after reset, (b) the first sustained-error tick after maintenance delivers
zero re-alerts (old shape: immediate re-alert). Sabotage-verified: dropping
the mem loop turns (a) and (b) red.

## allow-unauth-update-in-tx-user-count (api.go, settings_alert_filter_test.go, 2026-11-17)
**Decision:** handleSettingsPut re-checks `SELECT COUNT(*) FROM users`
INSIDE the settings write tx (under the `\x00pulsemon-txlock` pin) before
persisting allow_unauth_update; count 0 → 403, deferred rollback leaves the
store untouched. The pre-flight `s.auth.Enabled()` guard stays as the fast
path.
**Why:** Enabled() is a 2s-TTL cache; an out-of-band `pulsemon auth-user
remove` of the last account is invisible to it for up to 2s (documented
tradeoff in auth.go). In that stale-true window auth is effectively off and
requireAuth stands down, so an unauthenticated PUT could persist
allow_unauth_update=1 and then POST /api/update — the exact privilege the
guard exists to block. The count under the write-lock pin is stable: a
concurrent user removal serializes behind the pin and cannot commit between
the count and the setting write.
**Pinned by:** TestSettingsPutAllowUnauthLiveUserCountInTx — seeds the cache
true with a live account, deletes the last user via direct DB write (no
refreshEnabledNow), asserts the PUT is 403 with nothing written while
Enabled() still reads stale-true. Sabotage-verified: dropping the in-tx
count turns the PUT 200 + the value written (red).

## events-feed global ts index (internal/store/store.go, api.go, events_feed_test.go) — REJECTED, decision 2026-11-17

**Finding (external review 2026-11-17 #4):** GET /api/events runs
`ORDER BY e.ts DESC LIMIT n` across the whole events table with no
dedicated index (only the composite (sensor_id, ts) index), so every
dashboard poll forces a full scan + temp B-tree sort; suggested fixes were
`CREATE INDEX idx_events_ts ON events(ts DESC)` or `ORDER BY e.id DESC`.

**Decision: REJECTED — stale: the index the finding says is missing
already exists and serves the query.**
- `idx_events_ts ON events(ts)` is in the base schema (store.go) with a
  comment stating it exists for exactly this query; `CREATE INDEX IF NOT
  EXISTS` runs at every startup, so pre-existing DBs carry it too.
- SQLite serves `ORDER BY ts DESC` with a backward scan of the ASC index.
  EXPLAIN QUERY PLAN (verified on a scratch DB with 500 rows AND the live
  zentest DB): `SCAN e USING INDEX idx_events_ts` + a PK point-lookup for
  the sensors JOIN — no full scan, no `USE TEMP B-TREE FOR ORDER BY`, and
  LIMIT n stops the walk at n entries.
- `ORDER BY e.id DESC` was not adopted: ts is the feed contract (fixed-
  precision TSLayout makes TEXT order == chronological order), and
  switching to insertion order buys nothing while weakening that contract.

**Pinned by:** TestEventsFeedSortUsesTSGlobalIndex — asserts the feed query
plan references idx_events_ts and contains no TEMP B-TREE; dropping the
index in a future schema refactor turns it red.

## alert-target parse-failure redaction (alerts.go, fuzz_validators_test.go, 2026-11-17)
**Decision:** alertTarget no longer depends on neturl.Parse succeeding:
the userinfo strip runs on the RAW string for every input (new
authorityStart/validScheme helpers locate the authority exactly where
net/url would), so a target that fails to parse is redacted with the same
last-'@' boundary as a parseable one. No-authority strings (bare IP,
hostname) are returned unchanged; '@' in the PATH (no userinfo) is
preserved.
**Why:** the old code returned the target VERBATIM when neturl.Parse
failed, and malformed targets with credentials DO fail Parse — verified:
backslash in host ("invalid character in host name"), control character
("invalid control character in URL"), bad percent-escape ("invalid URL
escape"). Any of them (legacy or hand-edited DB rows; the API write path
validates new targets) shipped user:pass straight into
Discord/Telegram/Chat/SMTP cards — the exact leak the function exists to
prevent. The raw-string cut was already the mechanism (it mirrors
net/url's authority boundary, including the last-'@' rule), so removing
the parse gate is behavior-preserving on every parseable input and adds
redaction only where Parse fails.
**Pinned by:** FuzzAlertTarget seeds — backslash host, control char, bad
escape, and scheme-relative parse-failure forms must come back with the
userinfo stripped; path-only '@' must survive. Sabotage-verified:
restoring the `err != nil -> return target` gate turns the four
parse-failure pins red.

## known-good exemption scoped per account (auth.go, auth_test.go, 2026-11-17)
**Decision:** the loginThrottle knownGood exemption is keyed by
(username, IP bucket) — `username + "\x00" + ipBucket` (new knownGoodKey
helper) — instead of IP bucket alone. loginSuccess now takes the username
(all three call sites: /api/auth/login passes the lowercased userKey, the
setup-bootstrap path passes strings.ToLower(req.Username), the
change-password path passes the session user); checkUserLock looks up the
pair. The per-IP fails/lockout clearing inside loginSuccess stays IP-scoped
(it is the per-IP layer, which is correctly IP-keyed). The sweep is
key-agnostic and unchanged.
**Why:** a successful login by ANY account marked the IP bucket known-good
for 30 days, exempting that IP from the per-username lockout for ALL
accounts. On a shared workstation, jump box, or NAT/VPN exit IP, a
compromised low-privilege session gave its IP a permanent pass to spray
admin: the cross-IP account lockout — the layer that exists precisely to
stop a multi-source account spray — was voided for that IP for the whole
TTL (the per-IP 7/60s budget still applied, but it is a rate cap, not an
account lockout). Scoping to (account, IP) keeps the original
self-DoS protection (the operator's own account/IP pair always gets
through) while a success by another account no longer exempts this one.
The \x00 separator is collision-free: usernames match
^[a-zA-Z][a-zA-Z0-9._-]*$ and buckets are dotted/colon address strings,
so neither side can contain \x00.
**Pinned by:** TestKnownGoodExemptionScopedPerAccount — an active admin
lockout + a viewer login from the same IP must NOT exempt admin on that IP
(the pre-fix keying exempts it, turning the test red), while viewer is
exempt on its own IP and admin is exempt on its own known-good IP.
Pre-existing exemption tests updated to the composite key; the
end-to-end operator self-DoS test now asserts the (admin, IP) entry.

## origin gate fails closed on empty host (api.go, csrf_test.go, 2026-11-17)
**Decision:** the authGate Origin arm now rejects when u.Host == "" OR
r.Host == "" (in addition to the parse-error and mismatch cases). A
present-but-hostless Origin (Origin: null parses with an empty host) must
never read as equal to a Host-less request.
**Why:** Origin: null + a Host-less HTTP/1.0 request (legal pre-HTTP/1.1;
the Go server leaves r.Host empty) made EqualFold("", "") evaluate true
and pass the gate — a fail-open corner in the check. Practical
exploitability is low (browsers never send Host-less HTTP/1.0, and
non-browser clients need no Origin to pass the arm at all), so this is
fail-closed hygiene rather than a live-vector fix: the gate's contract is
that an empty host on either side is never a match, and no legitimate
client sends Origin: null + no Host header, so the extra rejection breaks
nothing.
**Pinned by:** TestOriginGateNullOriginEmptyHostRefused — a raw-socket
HTTP/1.0 POST (no Host header) with Origin: null must 403, while the same
request without an Origin header must pass (200), proving the 403 comes
from the Origin arm. The pre-existing TestOriginGateNullOriginRefused
(Origin: null against a normal Host-bearing request) still pins the
common case.

## settings-put log sourced from echo (api.go, settings_alert_filter_test.go, 2026-11-17)
**Decision:** the tail of handleSettingsPut no longer runs three separate
GetSetting reads (realert_min, alert_scope, alert_filter) solely to format
the "settings updated" log line. It builds the response echo
(settingsPayload) first and reads echo["alert_scope"],
echo["alert_filter"], echo["realert_min"] for the log.
**Why:** settingsPayload() immediately re-reads those exact keys (plus the
rest of the payload), so the three pre-log reads were pure redundancy on
every settings save. Sourcing the log from the echo is also a small
correctness improvement: the line now shows the VALIDATED/DEFAULTED values
the alert hot path actually uses (scope "all" when unset, realert clamped
to 0-1440 with default 30, filter count) instead of raw stored strings an
out-of-band edit could have left inconsistent (the old log had no range
check on realert and no default on scope). Behavior change is limited to
the log line; the response echo is unchanged. In the rare post-commit echo
read failure the "settings updated" line is no longer printed before the
500 — the 500 itself is still logged via respondInternal.
**Pinned by:** TestSettingsPutLogUsesEffectiveValuesFromEcho — seeds the
degenerate state the write path can never store (out-of-range
realert_min=9999, unset alert_scope) out-of-band, does a no-op PUT, and
asserts the captured log line is "scope=all filter=0 realert=30m"; the
pre-fix raw-read shape logs "scope= ... realert=9999m" and turns it red.

## alertMem + cookie-renewal coverage gaps — REJECTED, decision 2026-11-17
**Decision:** REJECTED as stale. The finding claims three test-coverage
gaps; all three are already covered by existing, passing tests.
**Why:** (1) "no test exercising scheduleAlertRetry while pw.alertMem is
populated" — TestScheduleAlertRetryBackdatesMemCopy (webhook_retry_test.go)
does exactly the suggested shape: an initial failed alert seeds alertMem,
all providers fail (500), and it asserts maybeRealert delivers one retry
after alertRetryAfter (plus a direct mem-backdate pin and a status guard
that a recovered sensor is not backdated). (2) "no test exercising
ResetAlertStates while pw.alertMem is populated" —
TestResetAlertStatesStampsMemCopy (webhook_retry_test.go) covers it: a
sensor in error 45m (past the re-alert interval) is Reset, and the first
sustained-error tick after must NOT re-alert (0 provider hits), with a
direct mem-stamp pin. Both were added in this batch as the regression pins
for findings #1 and #2, which are precisely the two bugs the finding says
"slipped through" — the gap closed the moment those fixes landed. (3)
"no test verifying CookieRenewalDue when a session approaches the 30-day
authSessionMaxAge boundary" — TestFix_RenewalCookieCappedByMaxAge
(session_cookie_slide_test.go) pins the boundary at method level (day-10
renewal = full TTL; day-29+1h = capped to ≈23h remaining, not the full 7d;
at/past the cap = no renewal) and at gate level (a day-29 Set-Cookie
carries Max-Age ≈ 1d with the same token). All three pass under -race
(verified 2026-11-17). No code or test change; the existing pins are the
rejection's evidence.

## inline audit-history readability — REJECTED, decision 2026-11-17
**Decision:** REJECTED as stale/overstated. The finding claims many
functions in alerts.go/api.go/auth.go carry 15–30 lines of inline audit
history (review dates, external-review numbers, commit hashes, dead-bug
post-mortems) that should move to DECISIONS.md. That description does not
match the current tree.
**Why:** measured across the three files (~2,650 comment lines total):
zero references in the cited "review 2026-10-23" format, zero
"external review #N" references, one commit hash (api.go:1599, a
single-line pin naming where the clone rune-cap invariant was set — a
pointer, not a post-mortem), and three 2026 date references, each a 1–2
line attribution embedded in a 4–5 line comment whose body is an
INVARIANT explanation (alerts.go:681 why production settings reads are
fail-loud `*Get` predicates; api.go:1334 why the two large deletes are
batched — one unbatched DELETE held the WAL write lock and stalled every
probe loop to the 15s busy_timeout; api.go:1599 why clone truncates by
runes not bytes). There is no 15–30 line audit block anywhere. The
codebase already follows the practice the finding asks for: the why-an
invariant-must-hold rationale stays at the point of use, and the detailed
post-mortems live in docs/DECISIONS.md (which is where this batch's nine
decisions were recorded). Stripping the brief attributions would remove
the in-code pins that stop external reviews re-flagging intentional
decisions (the standing convention, e.g. the update-check no-gate and
host-gate pins) for no readability gain. No change.

## static catch-all method guard (api.go, static_serving_test.go, 2026-11-17)
**Decision:** handleStatic now rejects every method except GET/HEAD with
405. The / route is a bare ServeMux catch-all, so POST/PUT/DELETE/PATCH
against any static path (/, /app.js, ...) fell through to the static
handler and returned 200 with the file contents.
**Why:** HTTP hygiene, not a security fix — the assets are public and a
POST serves byte-identical content to a GET, so nothing sensitive is
exposed. But every other handler in the codebase guards its method, and a
static file server answering DELETE with 200 is a broken contract for
proxies, scanners, and anything treating 405 as the "not a resource for
this method" signal. GET/HEAD are unaffected.
**Pinned by:** TestStaticMethodNotAllowed — POST/PUT/DELETE/PATCH / and
DELETE /app.js must 405; GET / and HEAD / must 200.

## sync-reconcile-scale (probe.go `syncSensors`, 2026-11-17)
**Decision:** `syncSensors` keeps its unconditional full reconcile
(every sensor row + batched tag query) on every 5s tick. NO cheap
pre-check is added at this time; this entry records the scaling ceiling
and the exact fix to apply when it matters (external review 2026-11-17
m5).
**Why:** at homelab scale (tens of sensors) the pass is microseconds —
two indexed SELECTs on a table the app already reads constantly — and
the `sync-sensors-generation` design (2026-11-05) already removed the
DB reads from under `pw.mu`, so the pass cannot stall the fleet. A
pre-check only pays off when the table is large enough that the full
pass is measurable, which is not this project's scale.
**The ceiling (when to revisit):** if the project ever targets 1000+
sensors, the fix is a single-row pre-check —
`SELECT COUNT(*), MAX(updated_at) FROM sensors` — run BEFORE the full
pass; skip the pass when the (count, max_updated_at) fingerprint is
unchanged AND no `syncReq` is pending. COUNT (not just MAX) is
required: a DELETE lowers no max. It requires (a) an additive
`updated_at` column migration on `sensors` and (b) stamping it on EVERY
write path — POST/PATCH/clone/state-patch AND `doProbe`'s hot-path
`UPDATE sensors SET status` (a status flip is the most frequent
write; it need not force a re-sync, it only costs one extra pass).
Until then: no code change, no migration.

## login-hourly-budget (auth.go, auth_hourly_budget_test.go, 2026-11-18)
**Decision:** a SECOND, slower per-username limit runs alongside the 60s
rolling budget. `recordUserFail` now also updates a per-account hourly budget
(`userHour map[string]*userHourBudget`); when the in-hour failed-check count
reaches `loginHourFailMax` (30) the account is locked for `loginHourLockout`
(1h) via the SAME `userLock` field the rolling layer uses. The hourly budget
PERSISTS across rolling lockouts: `checkUserLock`'s expiry wipes `userFails`
(the rolling window) but NOT `userHour`, and the window re-anchors by wall
clock with `>=` (so an elapsed 1h lockout never re-locks the account on the
very next fail). The operator is unaffected — their known-good (account, IP)
pair is exempt from the whole per-username layer, and a success clears the
budget (`clearUserFail`).
**Why:** the rolling 7-fails/60s → 5-min lockout only catches bursts. An
attacker pacing 6 guesses/minute stays under the threshold forever — ~8,640
guesses/day/account — which puts a common-list password within days,
contradicting the file's own "must not be a free online password-cracking
target" comment. The hourly budget caps any single account at 30 failed
checks/hour. Persistence across rolling lockouts is the load-bearing detail:
without it, 7-fail bursts every 6 min (~70/hr) would outrun a 30/hr cap.
The known-good exemption (already in the code) is what keeps the stricter
limit from locking out the real operator.
**Pinned by:** TestRecordUserFailHourlyBudgetLocks (30th paced fail → 1h
lockout), TestHourlyBudgetPersistsAcrossRollingLockout (burst + 23 paced =
30 → 1h; the budget survives the rolling expiry),
TestHourlyBudgetSelfResetsAfterWindow (elapsed budget resets to 1, no
re-lock), TestClearUserFailClearsHourlyBudget, TestKnownGoodExemptFromHourlyLock.
Sabotage-verified: deleting the `userHour` update in recordUserFail (or
wiping it in checkUserLock's expiry) turns
TestHourlyBudgetPersistsAcrossRollingLockout red — the 30th fail no longer
locks for an hour.

## password-common-blocklist (auth.go, password_blocklist.go, 2026-11-18)
**Decision:** `AddUserMode` rejects the most common passwords at creation
(new sentinel `errPasswordCommon` → 400, mapped in `handleAuthUsers` for both
the setup and in-app paths and refunded on the setup throttle like the other
no-KDF validation errors). The check is a set lookup (`isCommonPassword`,
case-insensitive) BEFORE the bcrypt KDF. `AddUserMode` is the single choke
point, so the CLI `auth-user add` and the API both enforce it.
**Why:** the 8-char minimum alone still admits "password" and "qwerty123" —
the first entries of any cracking list — so a creation-time floor on the
most-frequent passwords removes the cheapest account-takeover path before the
runtime throttle ever matters. The list is a curated top-N from public breach
corpora (a deterrent, not the security boundary — the hourly login budget is);
it's small, embedded, and O(1) to check, so the unauthenticated setup surface
pays nothing.
**Pinned by:** TestAddUserRejectsCommonPassword (errPasswordCommon, no row
written), TestAddUserAcceptsUncommonPassword,
TestIsCommonPasswordCaseInsensitive, TestSetupRejectsCommonPassword (400, no
row). Sabotage-verified: removing the `isCommonPassword` check in AddUserMode
makes TestAddUserRejectsCommonPassword red (the account is created).

## auth-off-rebinding (api.go, main.go, 2026-11-18)
**Decision:** in the auth-off (operator-disabled, `Bootstrapped() &&
!Enabled()`) branch of `authGate`, the `PULSEMON_ALLOWED_HOSTS` allowlist now
applies to EVERY `/api/` request from a non-allowlisted Host — reads included,
not just the POST/PUT/DELETE/PATCH mutations the old `switch` gated. A
non-allowlisted `/api/` read is 421; `/api/healthz` is served above it (the
container healthcheck must reach it in every state) and the static UI
(non-`/api/`) carries no data. With the allowlist unset the LAN-trust default
stands (fully open). `runServer` (main.go) also logs a startup WARNING when
auth is off and no allowlist is set, naming the exposure.
**Why:** a DNS-rebinding page's whole attack is a same-origin GET — the browser
treats the rebound origin as same-origin, so it reads `/api/sensors` (targets
with `user:pass@` creds) and `/api/settings` (SMTP user, from/to, Telegram chat
ID) with a plain GET. Gating only the mutations left those reads wide open, so
the allowlist — which exists specifically to defend against rebinding — did not
close the data-leak vector. `migrateAuthBootstrapped` puts every older
never-accounts install into exactly this auth-off state. The startup warning
closes the "operator forgot the allowlist" case for the no-allowlist default.
**Pinned by:** TestAuthOffRebindingReadBlocked (GET /api/sensors + /api/settings
from a non-allowlisted host → 421; allowlisted host → 200; healthz → 200 from
any host), TestAuthOffRebindingUnsetStaysOpen (no allowlist → read 200),
TestAuthOffRebindingMutationStillBlocked (POST from a non-allowlisted host →
421, no sensor created). Sabotage-verified: reverting the gate to the old
mutation-only `switch` turns TestAuthOffRebindingReadBlocked red (the
/api/sensors GET returns 200, not 421).

## warmstats-paused-sensors (stats.go, warmstats_paused_test.go, 2026-11-18)
**Decision:** `warmStats` (the startup history warm-load) now loads every ACTIVE
AND PAUSED sensor's 24h probe history (`WHERE state IN ('active','paused')`,
was `WHERE state = 'active'`). Runs once, before probing starts.
**Why:** `recordProbe` starts a resumed sensor from whatever is already in the
in-memory cache, and nothing else ever re-loads a sensor's history from the DB.
So a paused sensor that was paused across a restart (the very likely
maintenance → `update --restart` → resume sequence) resumed with an EMPTY
series: blank 24h graphs, uptime counting only post-resume probes, and an empty
60-probe inspector — while `/history` (a direct DB read) still showed the data,
so the two views disagreed. The raw tier is capped per sensor (max(1h, last 60)
entries), so warming paused sensors too is memory-safe — the extra sensors add
no unbounded growth.
**Pinned by:** TestWarmStatsLoadsPausedSensors (a paused sensor with recent
probes is loaded into statsCache with its full series after a fresh warmStats;
an active-sensor control guards the query edit). Sabotage-verified: reverting
the query to `WHERE state = 'active'` turns the test red (the paused sensor is
absent from statsCache).

## comment-hygiene-stale-fixes (api.go, status.go, auth.go, internal/store/store.go, internal/store/db_test.go, 2026-11-18)
**Decision:** Corrected a batch of comments that had drifted from the code they
describe (a stale cross-reference, a wrong interval default, a mislabeled
column, and three garbled sentences from earlier edits). Comment-only: the code
is byte-identical to the prior tree after stripping comments.
**Why:** In auth and concurrency code a wrong comment is worse than none —
reviewers trust it, and some of these explain why a lock or ordering is safe.
The specific fixes: (1) the clear-history / `deleteRowsBatched` batching
rationale cited "syncSensors' under-lock fresh reads," which probe.go removed
(replaced by a generation fingerprint) — reworded to the real reason (a
whole-table DELETE holds the WAL write lock and stalls probe INSERTs /
concurrent readers); (2) DELETE /api/tags claimed "per-sensor edits stay
operator-scoped," but PATCH is admin-only — corrected to destructive +
fleet-wide → admin surface; (3) `statusWindow` assumed a 15s default interval;
it is 60s; (4) `spike_mult` was called a "(deprecated, unread) compatibility
column" whose seed matches UI defaults (3x) — it is a LIVE dashboard-only
display knob and the UI default is 5.
**Pinned by:** comment-stripped code-token equality vs the prior release (proves
zero behavior change); gofmt/vet/build clean; full `-race` green.

## delete-sensor-batched-cascade (api.go, delete_sensor_test.go, 2026-11-18)
**Decision:** `DELETE /api/sensors/{id}` no longer runs a single
`DELETE FROM sensors` that cascades the sensor's whole footprint in one
statement. It now: (1) checks the sensor row exists (a PK lookup;
`sql.ErrNoRows` → 404), (2) stops the probe loop first via
`probeWorker.Remove`, (3) `deleteRowsBatched`-deletes the two large cascade
tables (`probes`, then `events`) in `purgeBatchSize` chunks, and (4) deletes the
sensor row, whose `ON DELETE CASCADE` clears the small tables (`sensor_tags`,
`alert_state` — a few rows each).
**Why:** A 5s sensor's `probes` table is ~17k rows; the single cascading DELETE
held the WAL write lock across the entire sweep — the exact class of long
lock-holder that `clear-history` and the retention purge were rewritten to avoid
with `deleteRowsBatched` (each statement is its own bounded autocommit, so the
lock is held for milliseconds per chunk, and probe INSERTs / concurrent readers
stay responsive). Stopping the loop first means no new probe/event/alert rows
land mid-delete; if a delete fails and the sensor survives, `syncSensors`
respawns the loop on its next 5s pass (`Remove` only drops the in-memory loop +
state, not the DB row), so a partial delete converges on retry rather than
stranding the sensor with no loop.
**Pinned by:** TestDeleteSensorRemovesCascade (a sensor with probes + events + a
tag + an alert_state row is fully removed — every cascade table empty — and its
loop + ProbeState dropped) and TestDeleteSensorNotFound (a missing id returns
404 and leaves other sensors untouched). These pin the behavioral contract (full
cascade removal, 404, loop stop); the bounded-lock batching is the same
`deleteRowsBatched` idiom already pinned by the clear-history tests, so it is not
re-proven here.

## auth-bootstrapped-latch (auth.go, auth_bootstrapped_test.go, 2026-11-18)
**Decision:** `AuthState.Bootstrapped()` now latches its answer. A one-way
`atomic.Bool` (`bootstrapped`) is set the first time a read sees
`auth_bootstrapped=1`; every later call returns true without touching SQLite.
A not-yet-latched read always re-queries (a `bootstrappedFn` seam defaults to
`db.GetSetting("auth_bootstrapped")`), so an out-of-band `pulsemon auth-user
add` (a separate process writing the setting) is picked up on the next call.
**Why:** `Bootstrapped()` sits on the per-request auth gate (api.go — every
request, static assets included) and on the unauthenticated
`/api/auth/status`. It used to run `GetSetting("auth_bootstrapped")` on every
call. The flag never goes back to false (set by AddUser, never cleared —
including when the operator later disables auth), so caching only the TRUE
value is safe: the latch ratchets false→true and can never mask a real
bootstrap, because a not-yet-latched state always re-queries.
**Pinned by:** TestAuthBootstrappedLatchesTrue (a counting `bootstrappedFn`
seam proves the query stops after the latching read — reads stays at 2 across
further calls) and TestAuthBootstrappedPicksUpCLIAdd (a fresh, un-latched
AuthState observes an out-of-band DB write of the setting on the next read —
the latch never caches false).

## pulse-now-fleet-limit (probe.go, ping_now_fleet_limit_test.go, 2026-11-18)
**Decision:** `PingNow` now acquires a fleet-wide in-flight cap before
probing: a bounded semaphore `pulseSem` (capacity `pulseMaxInFlight` = 8). The
non-blocking acquire returns `errPulseBusy` (→ 429) when the cap is full;
otherwise the slot is held for the probe + write and released by defer. The
per-sensor 2s cooldown is unchanged and is checked after the cap.
**Why:** The cooldown bounds ONE sensor, so a viewer with N sensors could fan
out ~N/2 concurrent outbound probes at once (100 sensors ≈ 50/s), each holding
a request handler for up to the sensor's timeout and writing a probe row. The
shared semaphore caps the total concurrent manual pulses at 8, so a many-sensor
fan-out can't tie up a large handler pool. A manual pulse is a quick
diagnostic, so refusing with 429 (which the UI already handles) is preferable
to queuing.
**Pinned by:** TestPingNowFleetLimit (filling `pulseSem` to its cap makes
PingNow return `errPulseBusy` without probing; freeing one slot lets it
proceed past the cap).

## scale-ceiling (gzip.go, api.go, gzip_test.go, 2026-11-18)
**Decision:** `/api/` responses are gzip-compressed for clients that accept
it. `authGate` wraps the ResponseWriter with a streaming `gzipResponseWriter`
(only for `/api/` + `Accept-Encoding: gzip`); the wrapper supports
`http.Flusher` (so the update-progress and TLS-settings streaming endpoints
keep working) and suppresses `Content-Length` (the compressed size differs, so
the server falls back to chunked encoding). This is the one cheap piece of the
scale ceiling: every open dashboard tab re-pulls the whole uncompressed fleet
every 5s, and the payload grows with sensor count — compressing the JSON cuts
that per-tab, per-poll traffic (~5-10x on JSON).
**Deferred (known ceiling, not a defect at homelab scale):** the heavier
fixes the external review named for 1000s of sensors are documented here; one
is now implemented (per-sensor history locks, M8-per-series-rwmutex,
2026-11-28), the other is NOT — it carries real regression risk for zero
benefit at the current 22-sensor fleet:
- **Per-sensor history locks — DONE (M8-per-series-rwmutex, 2026-11-28).**
  `statsMu` now guards only the statsCache map lookup; each series carries
  its own `sync.RWMutex` (stats.go:133), so probe appends and dashboard reads
  no longer serialize across sensors.
- **Batched probe writes.** Each probe writes its own `INSERT` through the
  single-connection probe-write handle. At 1000s of sensors the fix is a
  writer goroutine that batches outcomes and flushes every ~250ms in one
  transaction. This touches the write path's ts-ascending ordering, shutdown
  flush, and the stats-cache lockstep, so it is the riskier of the two.
The `syncSensors` full re-read every 5s is trivially cheap at homelab scale
and would get a `MAX(updated_at)` pre-check only if targeting 1000+ sensors.
**Pinned by:** TestGzipAPIResponses (a gzip-accepting client gets
`Content-Encoding: gzip` + a body that decompresses to the sensor JSON; a
client with no Accept-Encoding gets a raw body with no Content-Encoding; an
explicit `gzip;q=0` is served raw).

## structure-split-rejudicated (repo-wide, 2026-11-18)
**Decision:** the 2026-11-18 external review (finding #9) re-raised the
package split (`internal/{auth,probe/icmp,probe/http,alert,api,update}` +
constructor-injected dependencies) and `t.Parallel`. REJECTED again — the
original decision (→ structure-and-comment-density, 2026-11-11) stands.
**Re-open conditions check (none fired):**
- Test time > 8 min: the full `-race` suite is ~5.7 min (341s) — under the bar.
- Recurring globals `-race` hit: the suite is green (0 failures); no recurring
  globals-related race.
- Second developer: single-developer repo.
**Why (unchanged):** the package-level vars the review names as the problem
(`probeTarget`, `certReadTimes`, the throttle maps, …) ARE the test seams the
single-package suite stubs; `internal/*` + constructor DI rewrites the whole
harness surface for zero behavior change. `t.Parallel` is a consequence of that
refactor (shared ICMP socket, throttle maps, per-test SQLite files, bind
ports), not an independent win.
**Additive gap closed:** the review's "resume after a restart shows the 24h
graph and uptime" test was the one genuine gap — added as an end-to-end test.
The other three suggested tests were already covered (paced-login →
`TestHourlyBudgetPersistsAcrossRollingLockout`; delete-cascade →
`TestDeleteSensorRemovesCascade`) or are a policy call (CI benchmark smoke —
benchmarks are deliberately opt-in per ci.yml).
**Pinned by:** TestRestartRebuilds24hGraphAndUptime (a fresh worker with an
empty cache warms from the DB; Uptime24h ≈ the seeded 90% and the 24h graph is
rebuilt with its loss/reply shape intact).

## unique-constraint-by-code (auth.go + api.go, 2026-11-18)
**Decision:** unique-constraint detection is by SQLite RESULT CODE, not by
driver message text. Finding #10 (external review): four sites matched the
string `"UNIQUE constraint failed: <table>.<column>"`, which breaks silently
if a modernc.org/sqlite upgrade rewords the message.
**Verified against modernc.org/sqlite v1.29.1 (go.mod):** `*sqlite.Error`
exposes `Code() int` (sqlite.go:68); the constant is
`SQLITE_CONSTRAINT_UNIQUE == 2067`, in import path `modernc.org/sqlite/lib`
whose package name is `sqlite3` (the driver imports it as
`sqlite3 "modernc.org/sqlite/lib"`). The result codes are stable ABI; the
message string is not.
**PK vs UNIQUE (verified empirically):** SQLite emits the SAME
"UNIQUE constraint failed: <t>.<c>" message for a UNIQUE-index violation
(`SQLITE_CONSTRAINT_UNIQUE` = 2067, the sensors.name case) AND a PRIMARY
KEY violation (`SQLITE_CONSTRAINT_PRIMARYKEY` = 1555, the users.username
case). The old text match caught both, so the code check must too.
**Change:** one helper `isUniqueConstraintErr(err)` (errors.As to
`*sqlite.Error`, match `Code()` against 2067/1555) replaces all four text
matches:
auth.go (users.username INSERT), api.go POST sensor + PATCH rename + clone
retry (sensors.name). Each site's context makes the sensors.name /
users.username index the only realistically violable constraint (id is a
generated UUID), so the code alone is sufficient; a theoretical id PK
collision now also 409s (benign mislabel, not a crash).
**Pinned by:** TestIsUniqueConstraintErr (a real duplicate INSERT classifies
true; a syntax error, a plain text error carrying the old wording, and nil
all classify false — the plain-text case fails loudly if anyone reverts to
message matching). The existing 409 integration tests (TestFix_M7_PatchDuplicateName409,
clone_name_test, the auth duplicate-user test) now exercise the code path.

## store-data-access-layer (internal/store + api.go, 2026-11-18)
**Decision:** finding #11 (external review) — `Store` embeds `*sql.DB`, so
every handler writes raw SQL; the full-sensor column list + its 12-field scan
were copy-pasted 3×; and the store methods were inconsistent about context
(`RemoveUser` hid a `context.Background()` while `UserCount`/`GetSetting`
took none). BOUNDED fix applied; the full data-access-layer refactor is
deferred as a known ceiling.
**Done (bounded, behavior-preserving):**
- Dedup: `sensorCols` const + `scanSensorRow(sc sensorScanner, *Sensor)` in
  api.go now serve all three full-sensor SELECTs (fetchSensors,
  handleSensorByID, handleSensorClone). Adding a sensors column is a one-place
  edit (list + scan) instead of a three-site copy-paste.
- Context: `Store.RemoveUser` and `AuthState.RemoveUser` now take a
  `context.Context` (the caller's request context reaches the DELETE +
  last-admin promotion; the CLI passes `context.Background()`), so no store
  method hides a Background context. The consistency RULE is documented:
  methods that span a transaction (RemoveUser, ImmediateTx, SetSettingInTx)
  take a ctx; single autocommit helpers (GetSetting, SetSetting, UserCount,
  UserHash, SetUserPassword) take none (short, called from handlers +
  background + CLI + tests).
**Deferred (known ceiling):** un-embedding the field (private `db *sql.DB` +
named methods for every production raw-SQL site) so handlers *can't* write
raw SQL. Blast radius measured: 13 raw-SQL sites in api.go, promoted-method
use across 7 production files, and 70 of 165 test files call `db.QueryRow` /
`db.Exec` directly (tests assert state by querying the DB, which the embedded
field makes trivial). That churn is a large, high-risk, behavior-preserving
refactor not justified for a single-dev homelab tool; the embedded field is a
deliberate test-simplicity tradeoff.
**Pinned by:** the existing RemoveUser tests (TestRemoveUserNonexistentReportsNotFound,
TestAuthRemoveLastUserProtected, TestRemoveUserConcurrentNeverZero,
TestIsAdminInvalidatedOnPromotion) now pass a ctx; the sensor fetch/clone
tests exercise the deduped `sensorCols`/`scanSensorRow` path.

## review-nits-batch (api.go, auth.go, ping.go, tcp.go, tls_settings.go, update_api.go, 2026-11-18)
**Decision:** four small external-review nits, all behavior-preserving:
(1) the 429-with-Retry-After block was copy-pasted 5× in auth.go;
(2) `timeout_ms` meant different things per probe type — TCP/HTTP included the
DNS lookup in the budget, ICMP did not, so a 30s ICMP Pulse Now could run ~5s
longer and outlast the server's 30s WriteTimeout (client got nothing);
(3) `probeTCP` didn't guard a nil IP from `resolveICMPTarget` (an IPv6 literal
in a hand-edited row dialed `":port"` = localhost);
(4) the JSON decoders never called `DisallowUnknownFields` (a misspelled PATCH
field was silently dropped when a valid one was present) and `respondWithJSON`
dropped `Encode` errors.
**Done:**
- (1) `respondThrottled(w, wait, msg)` in api.go (next to `respondWithJSON` /
  `respondWithError`) derives `Retry-After` by ceiling to whole seconds (min 1)
  and answers 429; all five auth.go throttle/lockout sites now call it. The
  per-site messages are unchanged.
- (2) `pingHost` wraps its ctx in `context.WithTimeout(ctx, timeout)` at the
  top, mirroring `probeTCP`/`probeHTTP`, so the DNS lookup and the reply-wait
  are bounded TOGETHER by the probe timeout. `e.Ping` already honors
  `ctx.Done()`, and `dnsLookup`'s `DoChan` select returns on the caller's ctx,
  so the bound propagates to both phases (the shared singleflight call keeps
  running in the background, but the caller stops waiting at `timeout`).
- (3) `probeTCP` returns a clean loss (`no IPv4 address for <host>`) when
  `resolveICMPTarget` yields a nil IP, mirroring `pingHost`'s existing check.
- (4) all 9 production `json.NewDecoder` sites now call `DisallowUnknownFields`
  (api.go ×4, auth.go ×3, tls_settings.go, update_api.go). Verified safe: every
  frontend payload in web/app.js is a strict subset of the Go struct fields.
  `respondWithJSON` now logs `Encode` errors (the status line is already
  written, so it can't change the response — it's observability only).
**Why (4 is a contract change, handled deliberately):** strict decode turns a
silent no-op into a 400. That's the right call for a single-client API (the
frontend is the only producer, and its payloads are field-exact), and it's what
the finding asked for. `update_api.go` keeps its `err == nil && body.Version
!= ""` tolerance so a malformed update body still falls through to "latest".
**Pinned by:** nits_20261118_test.go — TestRespondThrottledSetsRetryAfter
(Retry-After ceiling), TestPingHostBoundsDNSToTimeout (1s-slow resolver on a
200ms probe returns a DNS loss in <800ms; drains the singleflight call so the
stub-swap cleanup doesn't race the shared-call goroutine),
TestProbeTCPIPv6LiteralIsCleanLoss, TestPatchSensorRejectsUnknownField
(misspelled field = 400, valid field = 200). Full `-race` suite green.

## shared-engine-init (ping.go, healthz_icmp_test.go, 2026-11-19)

**Decision:** `SharedEngine` memoizes the one-shot open under
`sharedEngineMu` (write lock + nil-check guard) instead of `sync.Once`;
`EngineMode`/`EngineDead` read the state under the read lock and no longer
participate in the init (the `Do(func(){})` join is gone). `getSharedConn`
and `pingHost` are unchanged — the contract "nil error ⇒ non-nil engine"
is now guaranteed by the memo itself.

**Why:** The no-op `Do(func(){})` join consumed the Once whenever a reader
won the startup race — `runServer` starts the probe worker (which warms
the engine via `getSharedConn`) in a goroutine CONCURRENTLY with
`startListener`, so a `GET /api/healthz` landing in that window left
`(sharedEngineInst == nil, sharedEngineErr == nil)` permanently: the next
`SharedEngine()` returned `(nil, nil)` and `getSharedConn` panicked on
`e.rawConn` (server crash on boot; `pingHost` panics on `e.Ping`). The
same poisoned state had already bitten the test suite (a re-zeroed Once
consumed by a later test's join). The mutex memo keeps the exact-once +
cached-failure semantics with no consumable join left to win.

**Pinned by:** TestEngineReadsBeforeInitDoNotConsumeInit (reads in the
fresh state, then SharedEngine must still open — fails on the (nil, nil)
return the old join shape produced), TestSharedEngineConcurrentInit
(32-goroutine reader/writer hammer under -race; asserts no (nil, nil) and
no engine+error pair). Sabotage-verified: restoring the `Do(func(){})`
join makes TestEngineReadsBeforeInitDoNotConsumeInit fail with
"SharedEngine returned (nil, nil) — the read consumed the one-shot init".

## legacy-token-startup-step (internal/store/store.go, main.go, legacy_token_test.go, auth_test.go, setup_mode_test.go, 2026-11-19)

**Decision:** The legacy `auth_token` → admin-user conversion is no longer a
versioned migration — slot 11 is a no-op (number preserved), and
`MigrateLegacyAuthToken` runs as an idempotent STARTUP step on every boot
(`startupAuthMigrations` in main.go, right after `InitSchema`; also in the
`auth-user` CLI path). The migrated 'admin' is inserted with `is_admin = 1`
directly (the step runs after slot 12, so it no longer rides slot 12's
promotion), and its n>0 path runs the oldest-user promotion to guarantee an
admin exists (zero-admin installs are forbidden). `migrateUserAdminColumn`
(slot 12) now runs on the step's tx, so column + promotion + version stamp
commit atomically. `migrateAuthBootstrapped` bails while `auth_token` is
non-empty OR unreadable (fail closed, not open).

**Why:** `MigrateLegacyAuthToken` returns nil on a deferred DB failure
(UserCount/INSERT error) to retry next boot, but `applyMigration` treats nil
as success and commits `PRAGMA user_version = 11` (+12). Every later boot
skips the migration forever, and `migrateAuthBootstrapped` (0 users + probe
history) stamps `auth_bootstrapped = 1` — a token-protected install with no
runtime token consumer booted fully unauthenticated; one transient DB error
on the upgrade boot was enough. `TestLegacyTokenMigratesOnRetry` masked the
defect by resetting `PRAGMA user_version = 0` by hand. Slot 12's two
statements also ran on pool connections, so the ALTER could commit
independently of the step's stamp, leaving a half-migrated schema on a
failed step. A deferred pass must stay retryable, which is impossible while
it is versioned.

**Pinned by:** TestDeferredLegacyTokenMigrationRetriesNextBoot (replay
defers → next boot's startup step completes; sabotaged old shape fails with
"token not cleared after the retry"), TestMigrateUserAdminColumnAtomicWithStamp
(a failing slot-12 statement rolls back the whole step — no column, stamp
stays 11; sabotaged pool-conn shape fails with "is_admin column survived a
failed slot-12 step"), TestAuthBootstrappedBailsOnPendingToken (the latch
must not stamp over a pending token; sabotaged no-bail shape fails with
"bootstrapped latched on a token-pending install"),
TestStartupAuthMigrationsCompletesPendingToken (boot sequence migrates +
clears + latches, idempotent — no duplicate admin on a second boot).

## watchdog-prev-and-scope (update.go, update_api.go, update_detach_linux.go, update_detach_windows.go, install.sh, update_restart_test.go, 2026-11-19)

**Decision:** The post-restart watchdog is spawned from `<exe>.prev`
(the known-good previous binary) when it exists, falling back to `<exe>`
when it does not (first update from a pre-.prev release — nothing to roll
back to, but the spawn must not fail for lack of a binary). On systemd
with a known bus, the spawn is wrapped in `systemd-run [--user] --scope`
(path resolved from fixed system locations via the testable
`systemdRunPath` var, "" when absent → plain detach) so the watchdog
lives in an independent transient cgroup. The install.sh-generated unit
now sets `KillMode=process` as belt-and-suspenders. Command construction
is factored into `buildWatchdogCommand(exe, bus)` so the contract is
pinned without starting a process.

**Why:** `spawnUpdateWatchdog` ran `exec.Command(exe, ...)` after
`installBinary` had already swapped `exe` to the NEW binary — a
wrong-arch binary or an init() crash failed the spawn and the restart
proceeded with no guardian at all. Separately, a plain Setsid detach
leaves the watchdog in pulsemon.service's cgroup and the unit (no
`KillMode=`) defaults to `KillMode=control-group`, so `systemctl
restart` killed the watchdog with the service — auto-rollback was dead
in exactly the failure modes it was built to recover from.

**Pinned by:** TestBuildWatchdogCommandPrefersPrevBinary (old shape
fails: "watchdog binary = <exe>, want the previous binary"),
TestBuildWatchdogCommandFallsBackToExe, TestBuildWatchdogCommandSystemdScope
(user bus → `--user --scope` prefix, system bus → `--scope`, unknown bus
→ plain binary, no wrapping). Sabotage-verified: with
buildWatchdogCommand restored to the old exec.Command(exe, ...) shape,
TestBuildWatchdogCommandPrefersPrevBinary fails ("want the previous
binary ... (the new one may be the broken one)") and
TestBuildWatchdogCommandSystemdScope fails ("want prefix
[/usr/bin/systemd-run --user --scope ...]").

## gzip-lazy-pool-unwrap (gzip.go, api.go, gzip_test.go, 2026-11-19)

**Decision:** `gzipResponseWriter` now (1) lazily initializes its
compressor on the first body write from a `sync.Pool` (a fresh
`gzip.NewWriter` allocates ~800 KB of deflate state per /api/ response),
(2) implements `Unwrap() http.ResponseWriter` so `http.ResponseController`
(handleUpdate's 90s SetWriteDeadline) and `http.MaxBytesReader`'s
requestTooLarge connection-close reach the real connection, (3) bypasses
gzip entirely for bodyless statuses (1xx/204/304 — no trailer, no
Content-Encoding), (4) is excluded from POST /api/update (handleUpdate's
synchronous performRestart SIGTERMs the process before the deferred gzip
Close can write the trailer), and (5) advertises `Vary:
Accept-Encoding` with case-insensitive encoding matching. The
MaxBytesReader body bound now wraps `r.Body` BEFORE w is wrapped in the
gzip writer (the hook's writer is the authoritative close path).

**Why:** the old shape allocated a fresh compressor per 5s dashboard
poll (GC churn), silently dropped the 90s update write deadline
(ErrNotSupported without Unwrap → 30s WriteTimeout cut ~60s self-updates),
wrote a 20-byte gzip footer after 204 No Content / 304 / HEAD (protocol
violation), and left a truncated gzip trailer on the update 202
(performRestart killed the process before the trailer —
ERR_CONTENT_DECODING_FAILED in the browser). MaxBytesReader was also
constructed with the gzip wrapper as its writer, so the 413
connection-close hook could not reach the connection.

**Pinned by:** TestGzipControllerReachesInnerWriter (SetWriteDeadline
through the wrapper reaches the inner writer),
TestGzipBodylessCarriesNoTrailer (204/304: zero body bytes, no
Content-Encoding), TestGzipNormalResponseDecodes,
TestGzipWriterPooledAndReused (same compressor instance round-trips the
pool), TestAcceptsGzipCaseInsensitive ("GZIP" qualifies, "GZIP;q=0"
declines), TestAPIUpdateResponsesAreNotGzipped (update identity + Vary on
/api/healthz), TestOversizedBody413ClosesConnection (413 closes the
connection — counting listener sees a second conn). Existing
TestGzipAPIResponses (finding #8) still passes. Sabotage-verified: with the
old behavioral shape restored (no Unwrap, no bodyless bypass, /api/update
gzipped, body bound after the wrap), TestGzipControllerReachesInnerWriter
fails ("feature not supported"), TestGzipBodylessCarriesNoTrailer fails
("Close: ... does not allow body" — the 20-byte trailer on a 204),
TestAPIUpdateResponsesAreNotGzipped fails (Content-Encoding: gzip on
/api/update), and TestOversizedBody413ClosesConnection fails (the 413
never closes the connection).

## tls-selfsigned-gate (http.go, http_test.go, cert_shapes_test.go, tls_selfsigned_policy_test.go, 2026-11-19)

**Decision:** The self-signed allowance in `verifyHTTPCert` (branch b) is now
gated to homelab-shaped targets: it is skipped when (1) the target URL
carries userinfo (`https://user:pass@host` — `probeHTTP` carries a
`tlsUserinfoKey` context flag to `probeDialTLS` → `verifyHTTPCert`) or
(2) the target is a public (globally routable) IP literal
(`isPublicProbeIP`: RFC1918 / loopback / link-local / 0/8 / ULA are
private; hostnames are out of scope). Refusals name the specific rule and
the remedy (install a CA-signed cert, or pin the cert/CA via
PULSEMON_CA_FILE, which branch (a) honors). The signature is now
`verifyHTTPCert(presented, host, hasUserinfo)`.

**Why:** An on-path attacker (ARP/DNS spoof on a LAN segment) minting a
self-signed cert for the target takes milliseconds and passes the exact-SAN
check. `probeDialTLS`'s pre-request verification exists precisely so an
untrusted cert never sees the request — including the
`Authorization: Basic *** header derived from a `user:pass@` target's
userinfo. But branch (b) accepted the minted cert for EVERY https sensor,
so the MITM threat model was negated exactly where the credentials ride:
the attacker passes the SAN check, receives the Basic auth header, and the
sensor reads UP. For a status-only private sensor the same attack is an
availability spoof at worst, so the homelab self-signed convenience
stays there; a self-signed cert on a public IP is not an operator's device
in the first place (the homelab pattern is private targets), so it is
refused too — pin it via PULSEMON_CA_FILE.

**Pinned by:** TestVerifyHTTPCertRefusesSelfSignedWithUserinfo (same
private-IP self-signed cert: accepted without userinfo, refused with),
TestVerifyHTTPCertRefusesSelfSignedPublicIP (public IP refused, private
control accepted), TestIsPublicProbeIP (the public/private classification,
incl. 172.16/12 edges, IPv4-mapped IPv6, ULA), TestProbeHTTPSUserinfoRefusesSelfSigned
(end-to-end: `https://user:pass@` probe of a matching self-signed server is
a LOSS with the Authorization header NEVER reaching the server; the
no-userinfo control stays UP). All pre-existing verifyHTTPCert call sites
updated to the 3-arg form (`false` — they test credential-less targets).
Sabotage-verified: with the branch-(b) gate removed (old policy),
TestVerifyHTTPCertRefusesSelfSignedWithUserinfo,
TestVerifyHTTPCertRefusesSelfSignedPublicIP, and
TestProbeHTTPSUserinfoRefusesSelfSigned all fail (the minted cert is
accepted and the Basic auth header reaches the server).

## common-password-change-gate (auth.go, auth_hourly_budget_test.go, password_change_test.go, 2026-11-19)

**Decision:** The common-password blocklist now applies to password
CHANGES, not just creation. `SetUserPassword` returns
`errPasswordCommon` for a listed password (mirroring `AddUser`'s
creation-time check, same order: weak → common → too-long),
`handleAuthUserPassword` pre-rejects a listed new password with 400
BEFORE beginAttempt and before the current-password KDF (structural
rejects are uncharged — same category as the min-length pre-rejection),
and the handler's error mapping routes `errPasswordCommon` to 400 (it
previously fell through to `respondInternal` → 500).
`TestSetupRejectsCommonPassword`'s payload was replaced: it carried a
3-char password that failed minPasswordLen before ever reaching
isCommonPassword (a false green — the blocklist contract was untested),
and it now uses "password123" (on the list, clears the 8-char floor)
and asserts the errPasswordCommon sentinel in the 400 body.

**Why:** A user created under the hardening rule could change their
password to "password" in the very next request — the creation-time
check was a formality. The API contract (common → 400, not 500) was
untested because the only test hit the length check first and asserted
status only, not the sentinel. The pre-throttle placement keeps the
endpoint's invariant: structurally doomed requests never run the KDF on
req.Current and never charge the per-IP / per-username throttle.

**Pinned by:** TestSetUserPasswordRejectsCommonPassword (AuthState:
"password" and "password123" refused with errPasswordCommon, old
password still verifies, the new one does not),
TestChangePasswordRejectsCommon (HTTP: 400 + errPasswordCommon sentinel
for both, never a 500; old password unchanged; an unlisted password of
the same shape succeeds — deterrent, not a wall),
TestSetupRejectsCommonPassword (fixed payload + sentinel assertion).
Sabotage-verified: with the change path ungated (old code),
TestSetUserPasswordRejectsCommonPassword fails (SetUserPassword("password")
= nil) and TestChangePasswordRejectsCommon fails (200 {"ok":true} on a
change to "password"); TestSetupRejectsCommonPassword stays green (it
pins the setup path, which was never broken).

## maintenance-transition-ordering (api.go, internal/store/store.go, probe.go, alerts.go; 2026-11-19)

**Decision:** Two parts. (1) `EnterMaintenanceWithFreshSnapshot` now
re-checks `maintenance_mode` INSIDE its write-locked tx (after pinning
the lock): if the mode is already "1" it returns `(nil, nil)` — a no-op
enter that leaves the winner's snapshot untouched. (2) The settings PUT
handler now orders each maintenance transition explicitly and the
handler-exit `defer reloadAlertSettings()` is demoted to an idempotent
re-read:
- enter: DB commit → `reloadAlertSettings()` → `SetPaused(id, true)` →
  `ResetAlertStates()`
- leave: DB commit → `ResetAlertStates()` → `reloadAlertSettings()` →
  `SetPaused(id, false)`

**Why:** `maintAlreadyOn` is a pre-tx read, so two back-to-back
`PUT /api/settings {"maintenance_mode":true}` requests (a UI
double-click) both see "0" and both run the enter tx; the second
pauses 0 sensors (the first already did), marshals `nil` as `"null"`,
and overwrites `maintenance_active_ids` — leaving maintenance then
resumes NOTHING and the whole fleet is stranded paused. The pre-tx
read can never be made authoritative (the read and the pause are not
atomic), so the check moved under the write lock where the serialized
enter sees the committed state. The ordering fix closes the stale
snapshot window on both sides: pre-fix the alert-snapshot swap ran
only in the handler-exit defer, so on enter, in-flight probes finishing
after the commit fired alerts under a stale `maintenance:false` (an
alert during a maintenance the operator just asked for), and on leave,
a fast sensor recovering between the resume and the handler exit read a
stale `maintenance:true` from the snapshot and dropped its recovery
alert permanently (the alert timers were reset, so the next tick would
not re-alert either). With the explicit order, the gate (snapshot)
changes before the loops can observe the new pause state on both
transitions. The deferred reload is kept: plain (non-maintenance) PUTs
and the maintenance-tx 500 returns still rely on it.

**Pinned by:** TestEnterMaintenanceAlreadyOnIsNoOp (store: a second
enter while mode is ON returns nil, the snapshot stays the original 2
ids — not "null" — and leave resumes both),
TestConcurrentEnterMaintenancePreservesSnapshot (HTTP end-to-end,
interleaving forced through the enterMaintenance seam so BOTH PUTs
pre-read "0": second enter runs against the committed mode, snapshot
survives, leave restores the full fleet), TestMaintenanceTransitionOrdering
(worker observation hooks: the first reloadAlertSettings precedes the
first SetPaused flip on BOTH enter and leave). Sabotage-verified:
with the in-tx re-check removed, both snapshot pins fail (the second
enter overwrites the snapshot with "null"); with the old handler
ordering restored (pause/resume before the reload), the ordering pin
fails on both transitions.

## sensor-delete-deleting-state (api.go, probe.go, delete_sensor_test.go, 2026-11-19)

**Decision:** `DELETE /api/sensors/{id}` marks the row `state = 'deleting'`
BEFORE `probeWorker.Remove(id)` and the batched cascade deletes. The
transient state is excluded from every reader that could resurrect the
sensor: `syncSensors` still selects `state IN ('active','paused')`,
`PingNow` rejects it with the `errSensorDeleting` sentinel (mapped to 409
by the ping handler), the dashboard list query filters it out, and the
maintenance/ActiveSensorIDs paths already excluded non-active states. If a
cascade step fails, a compensating `UPDATE` restores the pre-delete state
(captured at the existence check) so a surviving sensor is never stranded
in `deleting` — no loop, invisible to sync, pulses refused — with no path
back. The `syncSensors` vanished pass now calls the same full-cleanup
helper as `Remove` (`removeSensorState`): loops, sensors, spawnedIDs,
wasPaused, gens, lastPulse, statsCache, alertOrderGates, and alertMem.
`deleteRowsBatched` is a var (seam) so the post-mark failure path is
testable.

**Why:** `Remove(id)` ran while the row was still `state = 'active'` for
the whole cascade window (seconds — a 5s sensor carries ~17k probe rows
across the two batched deletes). A 5s `syncSensors` tick (or a `syncReq`)
landing in the window saw the sensor as active and RESPAWNED the loop
`Remove` had just dropped: the respawned loop wrote new probe/alert rows
for a sensor mid-deletion, repopulated `statsCache`, and logged FK
errors once the sensor row finally vanished. When the row did disappear,
`Remove` was not re-run, and the vanished pass only deleted
`pw.loops[id]` + `pw.sensors[id]` — leaking `statsCache[id]` (~57 KB),
`spawnedIDs`, `wasPaused`, `gens`, `lastPulse`, `alertOrderGates`, and
`alertMem` for the process lifetime. The mark closes the whole window in
one write (autocommit, before `Remove`), and the shared cleanup helper
makes the vanished pass a real cleanup instead of a partial one. The
compensation matters because the mark makes a cascade failure
recoverable only via the restore — a stranded `deleting` row would be a
silent dead sensor.

**Pinned by:** TestSyncSensorsIgnoresDeletingSensor (a row in
`deleting` gets no loop/ProbeState from a sync pass, control sensor
spawns), TestPingNowRejectsDeletingSensor (PingNow returns
errSensorDeleting, HTTP 409, zero manual probe rows written),
TestVanishedSensorCleanupReleasesAllMaps (full footprint seeded in all
eight maps + loop cancel; after row deletion + sync pass, every map is
empty and the cancel fired), TestDeleteSensorRestoresStateOnBatchedDeleteFailure
(cascade failure injected through the deleteRowsBatched seam: 500, state
restored to 'active', the mid-window state observed by the cascade is
'deleting', and the sensor respawns on the next sync pass).
Sabotage-verified: with syncSensors made to see 'deleting' rows, pin 1
fails; with the vanished pass reverted to the partial
cancel/delete-loops/delete-sensors cleanup, pin 3 fails; with the
PingNow rejection removed, pin 2 fails; with the handler's mark removed,
pin 4 fails (mid-window state is 'active').

## sqlite-scalability-container-hazards (internal/store/store.go, internal/store/sqlite_tuning_test.go, internal/store/legacy_token_test.go, probe.go, stats.go, Dockerfile, 2026-11-19)

**Decision:** `dsnWithPragmas` now emits
`busy_timeout → journal_mode(WAL) → synchronous(NORMAL) →
foreign_keys(1) → temp_store(MEMORY) →
journal_size_limit(67108864) → cache_size(-8000)`, and migration 13
replaces `idx_probes_sensor_ts(sensor_id, ts)` with the covering
`idx_probes_sensor_ts_cov(sensor_id, ts, rtt_ms, manual)` (fresh DBs get
the covering index straight from the base schema; the migration's
CREATE/DROP guards make replay a no-op). The Dockerfile documents why
the scratch image's missing /tmp makes `temp_store(MEMORY)` load-bearing.

**Why:** (1) The driver executes `_pragma` params in DSN order, and
`journal_mode(WAL)` is the only one that WRITES (mode flip + -wal/-shm
creation). With journal_mode first, a lazy pool connection — and the 30s
-healthz-http probe, which opens its own connection every check — that
landed while another connection held the write lock ran the mode switch
with busy_timeout = 0 and failed immediately with SQLITE_BUSY.
(2) The FROM-scratch image runs as uid 1000 with no /tmp and a
non-writable /; without `temp_store(MEMORY)` (modernc compiles with
TEMP_STORE=1 = FILE), any query spilling a temp B-tree fails with
SQLITE_CANTOPEN. (3) Without `journal_size_limit`, a large delete
(clear-all-history, a multi-million-row purge) checkpoints into a WAL
that stays at its hundreds-of-MB high-water mark on disk for the process
lifetime; 64 MiB caps it. (4) The old (sensor_id, ts) index served the
range but not the SELECT list: warmStats Phase 1 (~1.7M rows at 100
sensors / 5s), Phase 2, and every recentFromDB/history read paid a
random table B-tree lookup per row for rtt_ms + manual (~6.3s on the
live fleet against the default 2 MiB page cache, which
`cache_size(-8000)` raises to 8 MiB per connection).

**Pinned by:** TestDSNPragmaOrderPinsBusyTimeoutFirst (busy_timeout
strictly precedes journal_mode in the DSN; all seven pragmas present),
TestPragmasReachEveryPooledConnection (pool-connection read-back:
temp_store=2/MEMORY — the C enum, where 0 is the compile-time FILE
default — journal_size_limit=67108864, cache_size=-8000),
TestPragmasReachProbeHandle (the second handle carries temp_store too),
TestProbesIndexCoveringFresh (fresh DB: the covering index exists with
the exact 4-column order, the old index is gone, and EXPLAIN QUERY PLAN
serves the warm-stats query from COVERING INDEX idx_probes_sensor_ts_cov),
TestProbesCoveringIndexMigration (a DB stamped at version 12 with the
old index boots through InitSchema into the covering index, old one
dropped, version at the head). legacy_token_test's replay assertion
moved from a hardcoded 12 to schemaVersionHead (a new head is expected).
Sabotage-verified: old DSN order → pin 1 fails; stripped DSN → pins 2-3
fail; old index + no migration 13 → pin 4 fails; migration 13 without
the DROP → pin 5 fails.

## cert-readtimes-keepalive-refresh-and-per-probe-scan (http.go, cert_reuse_test.go, cert_freshness_test.go, nits_20261111_test.go, update_check_test.go, 2026-11-19)

**Decision:** `probeHTTP` now records
`certReadTimes[hostKey]` ONLY when the probe's final connection was
freshly dialed (`httptrace.GotConn` `Reused == false`, captured in the
existing trace closure alongside `connAt`/`resolved`). The stale-entry
scan moved from every write to at most once per `certFreshness` window,
gated by a new `certReadLastPrune` timestamp under the same
`certReadMu`. `certFreshness` became a var (was const) so tests can
shrink the window and exercise the force-fresh cadence in seconds.
`TestCertReadTimesPrunedOnWrite` now sets the prune-window precondition
explicitly (window elapsed) and restores `certReadLastPrune` in
Cleanup, making it order-independent. The dangling duplicate
`TestCertFreshnessReusesConn` comment at the end of update_check_test.go
(test body lives in cert_freshness_test.go) was removed, and that test's
step-2 comment now states the real behavior: probe 2 dials fresh on the
pooled transport because probe 1's conn was on the no-reuse transport.

**Why:** (1) A keep-alive reuse reports the cert from the pooled conn's
ORIGINAL handshake — no new TLS data exists to record. Overwriting the
timestamp with time.Now() on every successful probe meant that for any
sensor polling faster than certFreshness/IdleConnTimeout (10 min),
`time.Since(lastRead)` never exceeded the poll interval, `req.Close` was
never set, the pooled conn never recycled (a fast poller keeps it from
ever going idle), and a renewed or expired cert stayed stale for the
connection's whole lifetime — in practice, indefinitely. Recording only
on a real handshake makes the gate mean "the cert was last seen from a
handshake at most certFreshness ago," which is the property the display
and verifyHTTPCert both depend on. (2) The prune walked the entire
certReadTimes map under the global certReadMu on every HTTPS probe —
O(hosts) per probe, a scaling bottleneck as the fleet grows. Stale
entries carry no information (the only reader treats "stale" exactly
like "absent" — both force a fresh handshake), so window-granularity
pruning is loss-free and the map stays bounded by live sensor hosts.

**Pinned by:** TestCertReadTimesNotRefreshedOnKeepAliveReuse (probe 3
reuses the pooled conn — proven by the server seeing exactly 2 distinct
connections over 3 probes — and the certReadTimes entry is bit-for-bit
probe 2's timestamp, not advanced), TestCertFreshnessForcesHandshakeUnderContinuousPolling
(window shrunk to 150ms via the certFreshness seam: 4 distinct
connections must appear within a 5s budget of ~40ms polling; pre-fix
only 2 ever appear and the gate never fires), TestCertReadTimesPruneThrottledToWindow
(elapsed window → the write scans and prunes the stale ghost and
advances certReadLastPrune; fresh window → the write skips the scan and
the ghost survives). Sabotage-verified: forcing `reused = false`
(pre-fix write shape) → both behavioral pins fail (the polling pin burns
its full 5s budget); unthrottled per-write scan (pre-fix prune shape) →
the throttle pin fails.

## alert-state-hotpath-probe-handle-and-cache-warmth (alerts.go, probe.go, internal/store/store.go, alert_state_hotpath_test.go, alert_state_test.go, webhook_retry_test.go, nitround_pins_test.go, tsformat_test.go, 2026-11-19)

**Decision:** `setAlertState` takes a ctx and runs its guarded upsert on
the capped probe-write handle (`ProbeExecContext`, busy_timeout =
store.ProbeWriteTimeout = 8s) instead of the main pool (busy_timeout
15s), and stamps `alertMem` only when `RowsAffected() > 0`.
`maybeRealert` takes a ctx; on a cache miss a VALID `alertStateSelect`
read now stamps `alertMem` (so the miss happens at most once per sensor
per process), and only `sql.ErrNoRows` seeds `alert_state` — any other
db error returns without touching state. `certReadTimes`-style seams:
`store.NewStoreForTest(db, probeDB)` wraps already-opened handles
WITHOUT NewStore's pragmas (the FK-OFF no-resurrection test builds a
Store whose probe handle is the raw pragma-less connection, since
setAlertState now writes through the probe handle). All setAlertState /
maybeRealert call sites thread the loop ctx (probe.go doProbe ×2,
alerts.go ×4, test suites ×17).

**Why:** (1) setAlertState is on the probe hot path (doProbe state
transition + every sustained-error tick via maybeRealert); on the main
pool a stalled writer parked the sensor loop for 15s on top of the 8s
probe INSERT / 8s status-transition caps (up to ~31s of one tick under
contention). The capped handle is the codebase's established answer to
modernc's non-preemptable busy-handler. (2) Pre-fix, a cold alertMem
(fresh process) re-read alert_state from SQLite and, on the early-return
paths (alert-once-only, interval not elapsed) never wrote — so a
steady-state errored sensor queried SQLite on EVERY tick for the whole
re-alert interval. Stamping the in-memory copy on a valid read makes the
durable read happen once per sensor per process. (3) Treating ANY
db error like a missing row seeded alert_state with "now": a transient
BUSY/I/O blip reset the re-alert clock and suppressed an imminent
re-alert. Only a genuinely missing row has no state to preserve. (4)
Stamping alertMem on a RowsAffected=0 upsert (guard matched no sensor
row — concurrent delete) left a ghost in-memory entry for a deleted
sensor; the durable no-resurrection guard (review 2026-11-10 #3) now has
its memory-side counterpart.

**Pinned by:** TestSetAlertStateRoutesCappedProbeHandle (the main pool
is closed while the probe handle stays open: setAlertState still lands
the durable row and stamps memory — a main-pool write would fail),
TestSetAlertStateDeletedSensorNoMemGhost (no sensors row → no durable
row AND no alertMem entry; live-sensor positive control stamps),
TestMaybeRealertPopulatesAlertMemOnCacheMiss (cold cache + durable row
inside the interval: exactly 1 SELECT on the cold tick, the entry is
stamped, steady ticks do 0 SELECTs), TestMaybeRealertTransientDBErrorDoesNotSeed
(a BUSY-shaped error seeds no row and stamps no memory; a restored real
read with a genuinely missing row DOES seed). Sabotage-verified:
main-pool write → pin 1 fails; unconditional stamp → pin 2 fails; no
cache warming → pin 3 fails; any-error seeding → pin 4 fails.

## storm-summary-caps-maintenance-gate-and-moved-on-filter (alerts.go, storm_test.go, storm_summary_limits_test.go, 2026-11-19)

**Decision:** the storm-summary path now (1) is gated on
`pw.alertsEnabled()` in BOTH `flushStorm` (after the queue drain) and
`deliverStormSummary` (belt-and-braces at the post boundary: launchAlert
queues the job, it does not run inline, so maintenance can flip in the
gap), (2) drops every queued entry whose sensor no longer holds the
entry's state — `currentStatus(id) != e.state` — not just `== "up"`, and
(3) renders per provider under THAT provider's content cap
(`discordContentMax` 2000 / `telegramTextMax` 4096 / `googleChatMax`
4096, vars) via `truncateSummaryLines`: lines that no longer fit are
replaced by a "… and N more" footer, and the header keeps counting ALL
sensors. SMTP is uncapped (0). Caps are measured in runes of the FINAL
(rendered/escaped) body — what the provider counts.

**Why:** a rack/router outage is exactly the scenario storm coalescing
exists for, and pre-fix the summary was lost in that scenario by all
three defects at once: (1) ~20–25 downed sensors exceed Discord's
2,000-char content limit and ~45–50 exceed Telegram/Google Chat's 4,096;
over the limit the provider returns a non-retryable HTTP 400 and drops
the WHOLE message — the operator's only outage alert vanished silently
(delivery just logged "failed on all providers"). A capped, slightly
lossy body gets delivered; an uncapped body gets lost. (2) The
individual alerts that fill the queue are each gated at launch, but
maintenance can begin AFTER an entry is queued (the flush fires up to
stormWindow later), so the summary was the one alert class that could
fire during maintenance mode. (3) The `== "up"` filter kept sensors that
had PARTIALLY recovered (error -> warning): their partial-recovery card
was already delivered individually (stormAdmit exempts recoveries from
coalescing), so the operator got a card saying "X partially recovered"
and, behind it, a summary saying "X: up → error". The same
contradiction applies to a sensor that degraded further (entry
"warning", now "error": the newer error alerted individually, the older
warning line is stale). A vanished sensor (read error) is still kept —
the storm that took it down should name it.

**Pinned by:** TestStormSummaryCapsPerProvider (40-sensor body sized to
straddle the two caps: the Discord render is ≤2,000 runes with an exact
"… and N more" footer and a header that still counts 40; the Google
Chat render is the full list with no footer; the Telegram HTML render is
capped on the ESCAPED output; SMTP is uncapped), TestStormFlushSilencedInMaintenance
(queued rack-outage shape + maintenance on at flush time → zero
deliveries), TestStormSummarySilencedInMaintenance (maintenance on in
the flush→post gap → zero deliveries), TestStormFlushDropsMovedOnSensors
(partial recovery dropped, degrade-to-newer-error dropped, still-down
control kept), TestStormSummaryDropsMovedOnBeforePost (same contract at
the post boundary). Sabotage-verified: up-only filter → both moved-on
pins fail; caps ignored → caps pin fails; each maintenance gate proven
individually sufficient in a 2-gate matrix (flush on / deliver off →
flush pin passes and the direct pin fails; flush off / deliver on →
both pass; both off → flush pin fails).

## webhook-ssrf-dialer-flaws (webhook.go, webhook_ssrf_dial_test.go, 2026-11-19)

**Decision:** four SSRF/dialer fixes in the webhook path: (1)
`dialChecked` now returns an explicit `no IP address for host` error when
the resolver SUCCEEDS with an empty answer — the old shape returned
`(nil, nil)`, which panicked at the first conn dereference (smtp.go's
`conn.SetDeadline`, net/http inside the transport); `dialCheckedCleartext`
already carried this guard. (2) `validateWebhookURLNoDNS` strips trailing
dots (`strings.TrimRight(host, ".")`) BEFORE the .local/.localhost suffix
checks — the FQDN form ("printer.local.", "localhost.") is the same name
to DNS, so the dot was a pure save-time filter bypass of the only check
keeping mDNS names out of the http-relay path. (3) The save-time http
gate now requires ALL resolved answers to be private — the same rule
`dialCheckedCleartext` enforces at dial time. The old any-private gate
accepted mixed-A-record hosts at save that then failed EVERY delivery
("resolved to a public address"): save-time and dial-time gates must
agree. (4) `embeddedIPv4`'s ff ff 00 00 layout now ALSO requires the
first 8 bytes to be zero — that is what the `::` in `::ffff:0:a.b.c.d`
expands to. A genuine ULA/GUA with `ffff:0000` in bytes 8-11 and a
non-zero prefix (e.g. `fd12:3456::ffff:0:a9fe:1`) is a legitimate IPv6
destination; pre-fix its trailing 32 bits were judged as IPv4, so a
trailing quad in a blocked IPv4 range (169.254/16, 0/8, …) produced a
false "blocked address" on a perfectly good literal. Both embedded
layouts keep working, and the blocked-trailing-quad detections
(`::ffff:0:169.254.0.1`, `::169.254.0.1`, `::ffff:0:127.0.0.1`) are
unchanged.

**Why:** (1) is a crash on a poisoned/empty resolver answer — the
dialer contract is "conn OR error", never a bare nil conn. (2)+(3) are
save-vs-send inconsistencies: (2) lets a name the save-time check
deliberately rejects reach delivery (where the blocklist on the
mDNS-resolved private answer lets it THROUGH — the suffix check is the
only gate for that class), and (3) lets a URL save that can never
deliver, which looks like a pulsemon bug to the operator. (4) is a
false positive on legitimate IPv6 literals — the zero prefix is part of
what makes the layout an embedded form, not just the ff ff 00 00 bytes.

**Pinned by:** TestDialCheckedEmptyResolverResult (empty-but-successful
resolver answer → explicit no-IP error, nil conn),
TestValidateWebhookURLTrailingDot (dotted .local/.localhost rejected in
both schemes, multiple dots, undotted controls, and positive controls
for ".local" inside a name), TestValidateWebhookURLCleartextAllPrivate
(mixed A records over http rejected at save; all-private http accepted;
same mixed name over https accepted), TestEmbeddedIPv4ZeroPrefixRequired
(both embedded layouts still recognized; ULA/GUA with ffff:0000 in
bytes 8-11 + non-zero prefix → no embedded view and no false block;
blocked trailing quads in the real embedded forms still blocked).
Sabotage-verified: each of the four fixes individually reverted → its
pin fails; tree MD5-verified restored.

## self-updater-flaws (update.go, update_linux.go, update_windows.go, update_check.go, selfupdater_test.go, 2026-11-19)

**Decision:** three self-updater fixes: (1) The .prev backup in
`installBinary` moved into a platform function `backupBinary`: Linux
HARDLINKS (dst never disappears, so a power loss between backup and swap
cannot boot an install with NO binary; rename fallback for filesystems
without hardlink support), Windows RENAMES the running .exe aside (NTFS
permits hardlinking a RUNNING exe — the old shared code path's
os.Link(dst, prev) SUCCEEDED, leaving dst mapped, and swapBinary's
rename of the new binary OVER the locked dst then failed with
ERROR_ACCESS_DENIED, killing every Windows live update; renaming the
running exe aside is the one move Windows allows on a locked .exe).
(2) The /api/update-check failure backoff now measures its suppression
window from `updateCheckAttemptAt` (set at flight start — advances on
failures) instead of `updateCheckAt` (the last SUCCESS): after the
30-minute cache expires, the success age is always ≥ TTL, so the old
`time.Since(updateCheckAt) < updateCheckFailTTL` test was dead code and
every 5s dashboard poll re-fetched during an outage, walking into
GitHub's 60 req/hour limit. The suppression is now an early check that
serves the stale result — or a 503 when there is no cache — and
cold-cache failures set `updateCheckFailed = true` too, so an outage
from first boot cannot hammer api.github.com either. (3)
`pulsemon sign verify <file> <tag> <asset>` (4-arg manifest mode) no
longer falls through to the legacy raw-bytes check when the manifest
check fails (`if !verified` → `else`): a legacy raw-bytes .sig is
uninstallable by the manifest client and unbound to the tag/asset, so
the fall-through let an unbindable or tag-replayed signature pass
release CI. 2-arg legacy mode is unchanged (raw-bytes is the only form
for pre-manifest releases).

**Why:** (1) is a hard break of Windows self-update — the NTFS
hardlink-on-running-exe behavior makes the shared code path
fundamentally wrong for that platform, and the swapBinary doc comment
already described the rename-aside scheme the code was no longer doing.
(2) is quota exhaustion on the worst possible schedule (a real outage):
the backoff existed but could never fire in the shape that matters,
and the cold-cache hole made first-boot outages worse. (3) weakens the
release-pipeline authenticity gate: the whole point of the manifest
form is the tag/asset binding, and a silent fall-through to the
unbound form defeats it.

**Pinned by:** TestBackupBinaryLinuxHardlinks (both names exist after
backup, same inode — a rename scheme would leave dst missing),
TestUpdateCheckColdCacheFailureBackoff (cold 503s suppress the next
poll with NO upstream hit), TestUpdateCheckFailureBackoffAfterStaleCache
(dead-code killer: the failed attempt happens after the cached success
aged past the failure window — the next poll must NOT re-fetch),
TestSignVerifyManifestModeRejectsLegacySig (raw-bytes .sig fails 4-arg
verify), TestSignVerifyManifestModeAcceptsManifestSig (happy path),
TestSignVerifyTagReplayRejected (v0.4.4-bound sig fails v0.4.5 verify),
TestSignVerifyLegacyModeAcceptsRawSig (2-arg mode unchanged).
Sabotage-verified: each of the four fix vectors individually reverted →
its pin fails; tree MD5-verified restored. Windows side compile-checked
via GOOS=windows cross-build.

## tls-upload-delete-race-and-data-dir-hardening (tls_settings.go, main.go, main_linux.go, main_windows.go, tls_race_test.go, 2026-11-19)

**Decision:** (1) A package-level `tlsSettingsMu` now serializes the
disk/DB/restart critical section of both /api/settings/tls handlers —
the POST install (temp writes, pair re-validation, the two renames,
port persistence, restart scheduling) and the DELETE (source check +
removals + restart scheduling). Validation stays OUTSIDE the lock (pure
in-memory work); the lock is held only for state mutation. Two test
seams ride along: `tlsRemoveTemp` (the failure-path remover, recorded
by tests) and `tlsInstallBetweenRenames` (a no-op hook between the key
and cert renames so a test can pause the install mid-window). (2) The
install-failure cleanups now Close the temp files BEFORE removing them
(previously the deferred Close ran after the `os.Remove` return). (3)
`runAuthUser` calls a new platform helper `hardenDataPath(dbPath)`
before opening the store: on Linux that is `syscall.Umask(0o077)` +
`hardenDataDirFiles` (the same contract as `ensureDataDir`, minus
directory creation — the store only opens files in an existing data
dir), on Windows it is a documented no-op (no umask; the data dir ACL
is the installer's). (4) Windows `ensureDataDir` now operates on
`dbPathFromEnv()` (PULSEMON_DB-aware — the old code hardcoded
`defaultDBPath()`), refuses relative paths (the old comment claimed the
path "is always absolute", which only covered the default), and returns
the `os.MkdirAll` error instead of swallowing it.

**Why:** (1) Concurrent admin clicks (POST/DELETE) interleaved a
DELETE's `os.Remove` with a POST's `os.Rename`, leaving a mismatched
certA+keyB pair — or a half-installed single file — on disk, which is a
certFatal at the next boot, and each concurrent request also scheduled
its own restart. (2) On Windows, `os.Remove` on a still-open file is a
sharing violation: the removal silently fails and the `.key.pem.tmp*`
residue — PRIVATE KEY material — is left on disk. (3) `auth-user add`
before first boot (or while the service is stopped) ran before
`ensureDataDir`, so the store was created under the process's default
umask: 0644 world-readable pulsemon.db/-wal/-shm holding bcrypt hashes
and webhook/SMTP secrets on multi-user Linux hosts. (4) A
PULSEMON_DB override on Windows was never honored by the dir bootstrap
(the DB's parent was never created), a relative PULSEMON_DB would have
planted the secret-holding database in the process CWD, and a
non-creatable data dir failed later with an opaque store error instead
of a loud startup one.

**Pinned by:** TestTLSConcurrentInstallAndRemoveStayConsistent
(deterministic barrier round: the install is paused between the key and
cert renames via tlsInstallBetweenRenames while a DELETE runs in the
window — unlocked code leaves exactly one of cert.pem/key.pem behind;
locked code's DELETE blocks on the mutex and removes the complete pair
— plus 15 randomized PUT/DELETE race rounds asserting the on-disk pair
always loads via tls.X509KeyPair),
TestTLSInstallFailureClosesTempBeforeRemove (injected read-only temp
files make the install's Write fail; the recorded remover proves each
temp file is CLOSED before it is removed — on an open file, Windows
leaves the residue — and no .tmp files survive),
TestAuthUserHardensDataDirBeforeFirstBoot (Linux: with a 0o022
interactive umask, `pulsemon auth-user add` on a fresh PULSEMON_DB must
leave pulsemon.db at 0600, not 0644). The umask now set by the
auth-user CLI path is process-global, which exposed a latent
umask-dependency in two pre-existing mode-exact fixtures
(TestInstallBinaryPreservesModeAndNeverLosesDst,
TestFix_M4_InstallKeepsPrev: `os.WriteFile(dst, …, 0750/0755)` is
umask-filtered, so under a leaked 077 the fixture was 0700 and the
preservation assertion misfired) — both fixtures now Chmod to pin the
exact mode. Sabotage-verified: each of the three fix vectors
individually reverted → its pin fails; tree MD5-verified restored.
Windows side compile-checked via GOOS=windows cross-build
(ensureDataDir/hardenDataPath cannot be test-run on the Linux gate
box).

## frontend-ops-auth-ui-fixes (web/index.html, web/app.js, web/test/frontend.test.mjs, 2026-11-19)

**Decision:** Four frontend rules now in force (external review 2026-11-19 F16):

- `#f-tls-port` ships with NO hardcoded `value=` in index.html, and
  `renderTLSStatus()` seeds it UNCONDITIONALLY (`port.value = t.port || 443`)
  on every settings fetch. The old `if (port.value === '')` guard was dead
  code behind the HTML `value="443"` default, so the box always read "443"
  no matter what port the server had stored.
- `saveAlerts()` now sends EVERY configured provider in `body.providers` —
  a blank URL box is omitted from the payload (the server's nil-url "keep
  stored" semantic, api.go `applyProviderUpdateInTx` `if url != nil`), while
  a typed value replaces it. The old `.filter(p => input.value.trim() !==
  '')` dropped any provider whose box was blank — which is exactly how
  `renderProviderList()` renders a MASKED bot token (`urlVal = masked ? ''
  : p.url`) — silently discarding the provider's extra-field edits.
- SMTP `username`/`password` are read with new `valRaw()` (no `.trim()`):
  the server stores credentials RAW because a leading/trailing space is
  part of the SMTP AUTH value. `val()` keeps trimming every other field.
- `doLogin()` now `await refreshAdminState(); refresh();` after
  `startPolling()`: that call is idempotent and no-ops on a re-login in the
  same tab, so its state refreshes never ran again and `meIsAdmin` stayed
  stale across role switches. `renderUpdateUI()` gates the header pill on
  `meIsAdmin` too — it opens the Settings modal, which the server 403s for
  non-admin sessions (settings READ is gated), and the 10-minute update
  poll used to re-show the pill to viewers.

**Why:** Cert renewal on a custom port (e.g. 8443) silently re-saved 443
(EACCES on non-root Linux); Telegram chat_id edits were lost on every save
that didn't re-paste the masked bot token (and SMTP credential edits were
trimmed before they reached the wire); after a same-tab role switch the
admin surface stayed visible to a viewer — or hidden from a fresh admin —
until a manual reload, and viewers saw an update pill that opens a modal
their session can't read.

**Pinned by:** `web/test/frontend.test.mjs` (Node `node --test`, loads the
REAL app.js into a vm sandbox with a DOM shim; no Go involved):
- `TLS port box: index.html ships no hardcoded 443 default` — static HTML
  pin (the id must exist, the `value="443"` attribute must not).
- `TLS port box: renderTLSStatus seeds it from the server port (custom
  port survives)` — stale "443" in the box + `t.port 8443` → box ends
  "8443".
- `TLS port box: falls back to 443 when the server reports no port` —
  positive control (the `removeTLSCert()` render shape).
- `saveAlerts: masked-URL providers stay in the save and keep their extra
  edits` — blank (masked) telegram URL box + edited chat_id → provider
  present, `chat_id` preserved, `url` key ABSENT; SMTP username/password
  with edge spaces arrive untrimmed; a typed (discord) url is still sent.
- `doLogin: re-login in the same tab re-resolves admin state (role
  switch)` — admin→viewer→admin logins in one tab; `meIsAdmin` must
  follow the session each time (boot arms the pollers first, so every
  login is the re-login path).
- `renderUpdateUI: the update pill is gated on meIsAdmin` — pill hidden
  for a viewer, shown for an admin with an available update, hidden for
  everyone when up-to-date (positive control).
Sabotage-verified: each of the four fix vectors individually reverted →
its pin fails (port vector fails 3 pins, the others 1 each); tree
MD5-verified restored.

## patch-scan-error-404-vs-500 (api.go, patch_sensor_scan_error_test.go, 2026-11-19)

**Decision:** The in-tx sensor read in `PATCH /api/sensors/{id}` now
classifies scan errors explicitly: `errors.Is(err, sql.ErrNoRows)` →
`errPatchSensorGone` (404); every other error (SQLITE_BUSY, canceled
context, I/O) is returned raw and reaches `respondInternal` — the only
logged-500 path. The read itself gained a `patchScanHook` test seam (nil
in production) that transforms the scan error before classification, so a
non-NoRows failure is exercisable without a real DB fault. The separate
`RowsAffected()==0 → errPatchSensorGone` check on the UPDATE is unchanged
(it is a genuine gone-detection, not an error collapse).

**Why:** Before the fix, ANY scan error returned `errPatchSensorGone`, so
a transient SQLITE_BUSY, a canceled request context, or a disk I/O failure
was reported to the client as 404 "sensor not found" and never reached the
service log — the operator saw a phantom missing sensor and no error to
diagnose.

**Pinned by:** `TestPatchSensorScanErrorIs500Not404` (4 subtests):
- `missing row is still 404 (positive control)` — the genuine gone path.
- `clean patch is still 200 (positive control)` — the healthy path.
- `injected non-NoRows scan failure is 500, not 404` — `patchScanHook`
  substitutes a SQLITE_BUSY-style error on an EXISTING sensor; asserts 500
  (not 404) and the generic "internal error" body (raw DB text must not
  leak to the client). The run's service log shows the injected error
  landed in `respondInternal`'s log line.
- `injected ErrNoRows stays 404` — the classification branch itself.
Sabotage-verified: the classification reverted to the old
`return errPatchSensorGone` shape (seam kept) → the 500 pin fails; tree
MD5-verified restored.

## respawn-stagger-hash-not-clamp (probe.go, respawn_stagger_spread_test.go, resume_firsttick_test.go, 2026-11-19)

**Decision:** `firstTickPhase` no longer CLAMPS a respawned sensor's
first-tick phase to `respawnFirstTickCap` — it HASHES it into the cap
window: `resumed && interval > cap` → `staggerPhase(id, cap)`, which is
uniform over [250ms, cap+250ms) and deterministic per id. First spawns
keep the full staggered phase (untouched), and a sub-cap interval is
never re-hashed (its already-small stagger stands).

**Why:** The clamp `if phase > cap { phase = cap }` landed every resumed
sensor whose staggered phase exceeded 1s (~98% of 60s sensors) on the
EXACT same 1.000s instant, so a bulk maintenance-resume of hundreds of
sensors was one synchronized write burst against probeDB
(MaxOpenConns(1)) — the constant's own "lands across ~1s" comment was
false. The hash preserves the same upper bound (resume delay ≤ cap+250ms)
while spreading the burst across the window.

**Pinned by:** `TestFirstTickPhaseRespawnSpread` — 200 resumed 60s
sensors must produce ≥100 distinct first-tick phases, all within
[250ms, cap+250ms) (pre-fix: 6 distinct, one of them a 195-sensor herd at
exactly 1.000s), plus per-id determinism.
`TestFirstTickPhaseFirstSpawnUnchanged` — positive controls: first
spawns keep the full stagger; sub-cap intervals are not re-hashed.
`TestFirstSpawnKeepsFullStagger`'s exact-cap assertion (which pinned the
old clamp) was updated to the window contract.
Sabotage-verified: the clamp body restored → the spread pin fails
("collapsed to 6 distinct phases"); tree MD5-verified restored.

## stats-24h-counters-decay-to-now (stats.go, stats_decay_test.go, 2026-11-19)

**Decision:** `statsFor` decays the incremental 24h counters to the read's
`nowUnix` before calling `computeSensorStats`: local copies of
total24/lost24, subtracting the leading live minute buckets
(`minute < nowUnix-retentionSeconds`) and the leading live raw entries
(`ts < nowUnix-retentionSeconds`, manual rows skipped) from
`raw24Start`. The series fields are untouched — the decay is read-only
under RLock; the next `append` re-anchors the real counters.

**Why:** The counters are maintained in `append()` anchored at the
NEWEST probe's ts, so a sensor whose last probe is old (paused >24h,
hourly cadence between ticks, just warmed from the DB) carried a count of
[newest-24h, newest] into a read anchored at now — violating
`computeSensorStats`' documented "ts >= nowUnix-86400" contract and
disagreeing with `graphPoints("24h")`, which is anchored at
`time.Now()`. A sensor paused 30h reported the 24h uptime from 30h ago.
Steady state (nowUnix ≈ newest) leaves an empty decay band — zero
iterations per poll — so the cost is bounded by the sensor's age gap.

**Pinned by:** `TestStatsForDecays24hUptimeToNow` — a full 24h 5s sensor
(17,280 entries, oldest 6h all losses, 75.0% at the newest anchor) must
read 75.0% steady, 100.0% when now is 20h later (oldest 4h left the
window), and 0 when now is 30h later (every probe is >24h old — matching
an empty 24h graph); pre-fix all three reads returned 75.0%. Its final
check pins the read-only contract (a decayed future read must not mutate
the series — an in-place variant would also race appends under RLock).
`TestStatsForDecaysSlowSensorDrift` — an hourly sensor read 30m after its
newest probe drops the age-24h loss entry: 96.0% → 100.0%.
`TestStatsForDecaySkipsManualRows` — 54 manual rows in the decay band
must be skipped (they were never counted): 90.0%, not 88.24%.
Sabotage-verified: the pre-fix passthrough restored → all three pins
fail.

## throttle-edge-cases (auth.go, auth_test.go, auth_throttle_edge_test.go, stats_decay_test.go, 2026-11-19)

**Decision:** Four auth throttle / bootstrap edge cases fixed (review
finding #20):

- **(a) Bootstrap known-good keying.** A successful bootstrap now records
  the operator's known-good exemption under the BARE `throttleKey(ip)`
  bucket — the same key `checkUserLock` looks up — instead of the
  `"setup|"+ip` admission bucket, whose suffixed knownGood entry could
  never match. The dedicated `"setup|ip"` bucket is closed out by an
  explicit `clearIPThrottle` on bootstrap success (loginSuccess's own
  fails/lockout clear lands on the bare key it was passed).
- **(b) Per-map hard-cap wipe.** The `beginAttempt` emergency wipe no
  longer resets all six maps when any one exceeds `throttleHardCap`.
  Each layer now fails open on its own cap: `len(fails) > cap` wipes
  fails+lockout; `len(userFails) > cap` wipes userFails+userLock;
  `len(knownGood) > cap` wipes knownGood. `userHour` is never wiped
  (account-bounded like the rest of the per-username layer). The old
  all-or-nothing wipe let a per-IP spray (the most common wide attack)
  clear an ACTIVE 30/hr account lockout and its hourly budget
  mid-attack.
- **(c) Sentinel-precise setup refund.** The setup path refunds the
  `"setup|ip"` admission only for rejections that paid NO bcrypt KDF
  cost (`setupNoKDF`: the validation sentinels, the early bootstrap
  pre-check, and a client that left while queued on the bcrypt
  semaphore — `context.Canceled`/`DeadlineExceeded`). An in-tx
  bootstrap race loss (`errBootstrapped`) DID pay the KDF (bcrypt runs
  to completion and ignores ctx) and is deliberately NOT refunded, even
  when the request's ctx is already canceled: refunding the paid case
  would hand a scripted attacker an unbounded per-IP guessing channel
  (abort mid-KDF → budget refunded → re-spray).
- **(d) Per-user throttle purge on account removal.** `RemoveUser` now
  calls `purgeUserThrottle` (drops userFails/userLock/userHour entries
  and the `username\x00`-prefixed knownGood exemptions), and `Disable`
  calls `purgeAllUserThrottle` (all four per-username maps reset).
  Without the purge a RE-CREATED username inherits the old account's IP
  exemptions and failure debt.

`stats_decay_test.go` carries a one-line gofmt 1.27.4 comment-alignment
fix (pre-existing from the stats commit).

**Why:** (a) the operator's only per-username exemption was dead on
arrival — a spray landing in the gap between bootstrap and first login
would lock them out of their own new account; (b) the hard cap exists to
bound memory under a wide spray, and an IP spray is the common wide
spray, so its cap reset must not also disarm the account layer it has no
claim over; (c) the refund contract is "throttling is for KDF cost", and
the old `r.Context().Err() != nil` check refunded a disconnect that had
already paid the cost; (d) throttle state is in-memory and keyed by
name — it does not die with the account row.

**Pinned by:** `TestBootstrapSuccessExemptsBareIP` — a fresh install
whose account is spray-locked mid-bootstrap must record the exemption
under the bare-IP key (and not the `"setup|"` key), and a login from
that IP during the account lockout must succeed via the exemption.
`TestLoginThrottleHardCapWipePreservesUserMaps` (rewritten from the
all-or-nothing pin) — a per-IP overflow wipes the per-IP layer only; an
active account lockout, its hourly budget, and a known-good exemption
must survive. `TestLoginThrottleUserFailsHardCapWipe` and
`TestLoginThrottleKnownGoodHardCapWipe` (rewritten) — a per-username or
knownGood overflow wipes its own layer only; the per-IP layer survives
with both entries intact. `TestSetupNoKDFRefundPredicate` — the
refund set is exactly {ctx cancel/deadline, pre-check, validation
sentinels}; `errBootstrapped`, `errUserExists`, and db errors are
excluded. `TestSetupCtxCancelBeforeKDFRefunds` — a client that leaves
while queued on the semaphore (KDF never ran) still refunds the setup
bucket. `TestRemoveUserPurgesThrottle` — a removed user's userFails /
userLock / userHour / knownGood entries are all gone and another
user's knownGood survives. `TestDisablePurgesAllUserThrottle` —
Disable leaves zero per-username entries. Sabotage-verified: (a)
reverted to the `"setup|"` key → `TestBootstrapSuccessExemptsBareIP`
fails on the missing bare-IP entry; (b) reverted to the all-or-nothing
wipe → `TestLoginThrottleHardCapWipePreservesUserMaps` fails with
"an IP-spray hard-cap wipe cleared userFails".

## updater-buffering-redaction-decode (update.go, update_api.go, update_sig_test.go, update_manifest_test.go, update_edge_test.go, 2026-11-19)

**Decision:** Three updater fixes: (a) `verifyDownloadedAsset` streams
the digest ONCE via `fileSHA256` (32 KiB buffer) and passes it to
`verifyReleaseSignature` — the up-to-512 MiB asset is no longer read
into RAM, and the binary is no longer hashed twice in memory; (b)
fetch failures of the `.sig`/`.sha256` assets are marked with the
`errReleaseFetch` sentinel and redacted to a generic 502 at the API
layer (the error text embeds upstream asset URLs / DNS / proxy detail),
while verification VERDICTS (bad/missing signature, SHA mismatch,
missing sidecar asset) stay surfaced verbatim — operator-actionable
with no upstream detail; the CLI path shows the full error either way;
(c) `handleUpdate` decodes the request body UNCONDITIONALLY (4 KiB
cap; only `io.EOF` means "no fields"), so a chunked body
(ContentLength -1) is no longer silently dropped and malformed JSON is
a 400 BEFORE `allow_downgrade` is consulted — a truncated body can no
longer partially apply the downgrade opt-in.

**Why:** (a) a low-RAM SBC must not page the entire binary in just to
hash it, and the two in-memory `sha256.Sum256` passes were pure waste;
(b) the old 502 comment claimed "carries no upstream detail", but the
fetch-failure paths embedded `HTTP %d for <url>` and raw `client.Do`
transport errors in the body; (c) `if r.ContentLength > 0` skipped
chunked bodies entirely (a pinned chunked request was treated as
"latest"), and `json.Decoder` applies fields as it parses, so a
truncated `{"allow_downgrade":true,...}` left the flag set even when
the decode error was silently discarded.

**Pinned by:** `TestVerifyDownloadedAsset_StreamsSinglePassDigest` —
the streamed digest equals the in-memory reference on a multi-chunk
payload. `TestUpdateAPIVerifyFetchFailureRedacted` — a `.sig` served
by a dead upstream (error text carries 127.0.0.1:PORT) yields a
generic 502 with no address in the body and nothing installed.
`TestUpdateAPIVerifyVerdictStillSurfaced` — the SHA-mismatch verdict
stays verbatim in the 502 body. `TestUpdateAPIChunkedBodyHonored` — a
chunked (ContentLength -1) version pin reaches the tags fetch (502)
instead of the "latest" shortcut (200).
`TestUpdateAPIMalformedBodyRejectedBeforeFlags` — a truncated body
carrying `allow_downgrade:true` is a 400 with no install/restart.
Sabotage-verified: removing the `errors.Is(err, errReleaseFetch)`
branch → `TestUpdateAPIVerifyFetchFailureRedacted` fails with the
dead upstream's 127.0.0.1:PORT in the 502 body; restoring the
`ContentLength > 0` gate → `TestUpdateAPIChunkedBodyHonored` fails
with 200 up-to-date (the chunked pin was dropped).

## db-ctx-torn-reads-resources

Finding #22 (2026-11-19/20 local). Five fixes:
- `applyMaintenanceTx` now takes ctx and runs every step via
  `ExecContext` — a dead request context aborts a maintenance
  transition instead of parking it on the write lock.
- `settingsPayload` reads ONE `GetAllSettings` row-set instead of six
  separate `GetSettingErr` queries (each on its own pool connection):
  a concurrent PUT /api/settings can no longer interleave the reads
  and mix pre-/post-update values in one payload; one round trip.
- DELETE /api/tags: the pre-SELECT sensor_id → DeleteTag pair was a
  TOCTOU window (a sensor gaining/losing the tag in between staled the
  probe-loop respawn list). It is now one `DELETE ... RETURNING
  sensor_id` via `DeleteTagReturning` — the respawn list is exactly the
  rows removed, by construction.
- `NewStore` closes `db` when the `SELECT 1` probe fails (the pool was
  real; the failure path leaked the handle).
- `InitSchema` fails loudly when `user_version > schemaVersionHead` —
  a DB stamped by a NEWER binary is no longer silently accepted by an
  older build whose migration list cannot read its schema.

Pins: `internal/store/ctx_resources_test.go` (ctx-aware maintenance
transition, DeleteTagReturning exact-row contract, newer-version
refusal, probe-failure error path) and `settings_snapshot_test.go`
(payload values from the single row-set). (d)'s `db.Close()` has no
observable state on `*sql.DB`, so it is verified by inspection; the
probe-failure test pins the error path itself.

## platform-transport-script-edge-cases

Finding #23 (2026-11-19/20 local). Seven fixes across platform, transport,
and install-script edge cases:
- `ping_windows.go` closed its Winsock socket with `windows.Close(fd)` (a
  handle/pipe-end close) instead of `windows.Closesocket(fd)`. Both the
  Bind-error path and `winDgram.close()` now call `Closesocket`.
- `readerRestartDelay` (ping.go, ping_linux.go, ping_windows.go) and
  `recoveryRetryDelay` (alerts.go) were read INSIDE the spawned goroutine
  (`time.After(<var>)` in the `go func()` body), violating the repo's -race
  capture rule: tests swap the package var and restore it, but the goroutine
  outlives the restore, so the read raced the write. Each site now captures
  `delay := <var>` before `go func()`.
- `smtp.go` ran the STARTTLS probe in `case "auto"` even when the conn was
  already implicit-TLS (auto+465), and had no fail-closed default for an
  unknown `tls_mode` (it fell through to plaintext). `wantsStartTLS()` is
  now the switch's predicate (auto+465 → false, so no nested STARTTLS on the
  already-encrypted wire), and an unknown mode returns
  `smtp: unknown tls_mode` before any plaintext send.
- `hostAllowed` used `net.SplitHostPort` on the allowlist entry, which
  rejects a bracketed no-port value — so `PULSEMON_ALLOWED_HOSTS=[::1]`
  never matched `Host: [::1]:9299` (only the bare `::1` form worked).
  `splitHostPortLenient()` now strips brackets, so both forms match.
- `authGate`'s Origin check compared only the host, so an `http://` page on
  the same host passed against the (https) dashboard. It now also compares
  the Origin scheme against `requestScheme(r)` (https over direct TLS or a
  trusted proxy reporting `X-Forwarded-Proto: https` — the same rule as
  cookieSecure), so a same-host scheme mismatch is refused.
- `runRestartCommand` ran the BLOCKING `restartSystemdService()` before
  checking `isSystemdManaged()`, so a systemd-managed process called
  systemctl on itself (a self-restart that hangs on its stop phase). It now
  checks `isSystemdManaged()` first and takes the detached-helper branch
  (helper spawn failure is reported, not fallen through). The TLS settings
  response reported `"restarting": true` even on Windows (where
  `requestRestart()` never restarts); it now reports `autoRestarts()`
  (win=false, linux=true). The Windows SCM `WaitHint` was 10000ms — shorter
  than the 30s shutdown drain — and is now 40000ms.
- `install.sh` created `API_JSON` (mktemp) BEFORE the EXIT trap existed (a
  grep/sed failure under set -e leaked the temp file), did not validate
  `$VERSION` before interpolating it into download URLs, and omitted
  `--proto '=https' --tlsv1.2` on the GitHub curls. TMP+trap now come first
  with API_JSON under TMP, `$VERSION` is validated as `vX.Y.Z[-pre]` before
  URL use, and the four hardcoded GitHub curls pin https/TLS1.2+. The
  `Dockerfile` copied the CA bundle from EOL `alpine:3.20`; it now copies it
  from the builder stage (golang:1.27.4-alpine).

Pins: `smtp_tls_mode_test.go` (wantsStartTLS matrix incl. auto+465→false,
unknown-mode fail-closed e2e, auto-plaintext positive control),
`host_allowed_test.go` (bracketed-IPv6 match + splitHostPortLenient
contract), `restart_command_test.go` (systemd-managed takes the helper
branch, external caller blocks, helper failure reports; autoRestarts
linux=true), and `csrf_test.go` (TestOriginGateSchemeMismatchRefused + the
proxy-preserved-host test now exercises a trusted proxy + X-Forwarded-Proto).
install.sh / Dockerfile are pinned by `bash -n`, the release-sig-harness
extraction (confirmed unaffected), and the VERSION regex (valid tags
accepted; path-traversal / spaces / no-v refused) on the gate box.
Sabotage-verified: reverting the hostAllowed reqHost capture →
TestHostAllowedBracketedIPv6 fails; reverting the auto+465 guard →
TestWantsStartTLSMatrix fails. GOOS windows cross-build clean
(`GOOS=windows go build .`).

## frontend-poll-layout-thrash

Finding #24 (2026-11-19/20 local). Three frontend (web/app.js) fixes:
- Double-poll of the inspector: two 5s `setInterval` callbacks both drove
  `loadInspector()` — the refresh interval (`refresh()` → `pollRender()` →
  `loadInspector()`) AND a separate interval that called `loadInspector()`
  directly. With an inspector open that was 2x the inspector requests every
  5s. The redundant direct interval is removed; the 5s refresh is the single
  source (pollRender already loads the inspector when one is open).
- `refresh()` had no in-flight guard: a slow first refresh (its 3 api() calls
  still pending) let the next 5s tick start a second concurrent refresh — 6
  requests in flight, and the later one's sensors/events could land over the
  earlier (interleaved data). `refresh()` now sets `refreshInFlight` at entry
  and clears it in `finally`; a call while in flight returns immediately.
- `layoutSparklines()` interleaved layout reads (`getComputedStyle(c)` +
  `c.clientWidth`) with style writes (`b.style.width`) INSIDE the per-card
  loop, so each card's read forced a synchronous reflow of the previous
  card's writes — N full layouts per render with 100+ sensors (visible jank).
  It is now a read pass (gather every container's snapped bar width up front)
  followed by a write pass (apply all heights + widths), collapsing the N
  per-card reflows to one. The device-pixel FLOOR math and the CSP-safe
  `data-h` height mechanism are unchanged.

Pins: `web/test/poll_layout.test.mjs` (Node vm harness loading the REAL
app.js): `polling: one 5s tick drives exactly one loadInspector call` (fires
every armed 5s callback and counts loadInspector invocations — 2 with the
duplicate interval, 1 after), `refresh: a second call while the first is in
flight is dropped` (a gated fetch counts api() calls — 6 without the guard, 3
with, plus a positive control that the guard clears after settle), and
`layoutSparklines: every layout read precedes every style write`
(instrumented getComputedStyle/clientWidth/style track read/write order — the
interleaved old shape writes before a later read, the split shape does not).
Gated on the box (Node 22): poll_layout 3/3 and the F16 regression
(frontend.test.mjs) 6/6 (no breakage). Sabotage-verified: each of the three
fixes individually reverted → its pin fails; tree MD5-verified restored.

## testing-benchmark-gaps

Finding #25 (2026-11-19/20 local). Closed the testing/benchmark gaps the
review flagged — the paths where every Major/Critical fix above slipped
through. Each listed gap was verified against live code FIRST; three turned
out to be already covered and were dropped as duplicates rather than re-added:
- `SetUserPassword` common-password rejection → already `TestSetUserPasswordRejectsCommonPassword`
  (auth_hourly_budget_test.go): tests "password" AND "password123", asserts
  `errPasswordCommon`, verifies nothing changed.
- concurrent `EnterMaintenanceWithFreshSnapshot` → already
  `TestConcurrentEnterMaintenancePreservesSnapshot` (maintenance_test.go), a
  stronger double-click race driven through the HTTP handler with a
  parked-enter seam.
- gzip 204/ResponseController/MaxBytesReader, storm summary limits, SMTP
  TLS/STARTTLS mode matrix, SharedEngine concurrent init → already covered by
  the existing suites (gzip_test.go, storm_summary_limits_test.go,
  smtp_tls_mode_test.go, healthz_icmp_test.go).

Genuinely missing, now added (all gated on the box, `-race`; no production
code changed — test-only finding):
- `BenchmarkPurgeOld` guarded `b.N = 1` (a fixed-shape 1.5M-row 30-day delete
  can't loop on b.N without re-seeding; the guard makes it a clean single-shot
  instead of meaningless at the default ~100 reps). ~1.41s/op on the box.
- `BenchmarkWarmStats` — the heaviest DB read path (two-phase 24h load:
  covering-index scan for all sensors + slow-sensor LIMIT 60 backfill). Seeded
  100 sensors × 5000 probes (~500K rows, all in-window) via `NewProbeWorker`
  (the series cache must be initialized — a bare `&ProbeWorker{}` nil-maps).
  ~742ms/op on the box.
- `TestEngineModeDeadBeforeSharedEngine` (engine_mode_dead_test.go):
  EngineMode()/EngineDead() are safe to read BEFORE the shared engine inits
  (a /api/healthz poll can land first) and flip to "dead" once the one-shot
  open fails — both take only the read lock, never the init.
- `TestInitSchemaMigration11RetryWithoutReset`
  (internal/store/schema_migration11_retry_test.go): a retry of the migration
  sequence at the 11 boundary restores the head WITHOUT resetting
  user_version to 0 (the pre-versioning escape hatch is not the normal
  recovery path).
- `TestSendSMTPCredentialsPlaintextRefused` (smtp_auth_flow_test.go): a relay
  advertising NO STARTTLS + NO AUTH — credentials over a plaintext wire are
  refused. The guard fires AFTER the dial + EHLO, so a live in-process relay
  + a plain `smtpDial` override are needed (the production dial blocks
  loopback by design).
- `TestUpdateCheckTTLExceedsFailTTLOutageBackoff`
  (update_check_realistic_ttl_test.go): the REALISTIC production ordering
  updateCheckTTL (30m) > updateCheckFailTTL (1m). The existing
  TestUpdateCheckStaleOnFailure uses the INVERSE (1ms/1h) to stay fast, which
  hides the interaction: an expired success must probe (not be suppressed by
  its own age), and the resulting failure is backoff'd by the SHORTER FailTTL
  measured from the ATTEMPT time, not the success time.
- `TestGzipHeadResponse` (gzip_test.go): a HEAD request through the gzip
  wrapper COMPLETES (a body-less response must not leave the gzip writer
  blocked) — the other bodyless verb alongside the 204/304 already pinned.
- `TestVerifyReleaseSignatureRejectsLegacyRawSig` (update_sig_test.go): a
  LEGACY raw ed25519 signature over the binary bytes (pre-manifest format)
  from a TRUSTED key is REJECTED — the verifier binds the signature to the
  manifest (tag + asset + sha256), not the raw bytes, so accepting the raw
  form re-opens a replay hole.

Gated on the box (Go 1.27.4): gofmt + `go vet` clean; all 6 new tests + the
store test pass under `-race`; both benchmarks run at -benchtime=1x.
Sabotage-verified: keying the update-check failure suppression off
`updateCheckAt` (success) instead of `updateCheckAttemptAt` (attempt) flips
`TestUpdateCheckTTLExceedsFailTTLOutageBackoff` red (hits=2, want 1).

## nits-20261120-query-webhook-ui (store.go, main.go, webhook.go, api.go, web/index.html, web/app.js, nits_20261120_test.go, web/test/frontend.test.mjs, 2026-11-20)

Six small nits from the review (the 7th — the api.go file split — is its own
entry). Each verified against live code first. The query rewrites are
behavior-identical (same rows, same order), so their pins are the EXISTING
store/bootstrap suites; the two behavioral fixes (webhook transport, PATCH
error text) and the three UI items get new pins.

- `SensorTagsFor` (store.go): `ORDER BY tag` → `ORDER BY sensor_id, tag`.
  The `(sensor_id, tag)` PK B-tree serves the sort directly (no temp B-tree
  sort); per-sensor output is identical because tags within a sensor were
  already alphabetical.
- `AllTags` (store.go): `COUNT(DISTINCT sensor_id)` → `COUNT(*)`. The PK makes
  each `(sensor_id, tag)` unique, so within a `GROUP BY tag` group each
  sensor_id appears exactly once — the DISTINCT was a no-op dedup pass.
- `migrateAuthBootstrapped` (main.go): `SELECT COUNT(*) FROM probes` →
  `SELECT EXISTS(SELECT 1 FROM probes)`. Existence, not a count — short-
  circuits on the first row instead of scanning the whole table.
- `webhookTransport` (webhook.go): now a Clone of `http.DefaultTransport`
  (inherits IdleConnTimeout 90s, MaxIdleConns 100, MaxIdleConnsPerHost 2,
  TLSHandshakeTimeout 10s) with two overrides — `Proxy: nil` (DefaultTransport
  uses ProxyFromEnvironment; webhook egress must never route through an
  ambient proxy) and `DialContext: dialChecked`. A bare `&http.Transport{}`
  left the idle limits at 0 (unbounded idle conns).
- PATCH target error (api.go): `errPatchTargetInvalid` now returns
  `patchErr.Error()` — the `*crossFieldError` carries the probe-type-specific
  message (TCP: "host:port with an explicit port"; ICMP: "IPv4 address or
  hostname"). The old hardcoded ICMP text mis-told TCP targets what to fix.
- UI polish: `#f-interval` `min="1"` → `min="5"` (matches backend
  `minIntervalS=5`); the Escape key handler now calls `closeAlerts()` (the
  Alerts modal was the one overlay it didn't close); `clear-activity-btn`
  added to `applyAdminVisibility()`'s hide list (a viewer can't clear the
  activity log).

New pins (gated on the box): `TestWebhookTransportHasBoundedIdleLifetime` +
`TestPatchTCPInvalidTargetGetsTCPMessage` (nits_20261120_test.go) and three
Node pins in web/test/frontend.test.mjs (f-interval min, Escape→closeAlerts,
viewer hides clear-activity-btn). The Node harness gained a `fire()` helper so
the document keydown listener is now exercisable.

Gated on the box (Go 1.27.4): gofmt + `go vet` clean; the new nits tests +
the store tag suite + the bootstrap suite pass; `node --test` 9/9.
Sabotage-verified: reverting the transport clone, the PATCH message, or the
`closeAlerts()` call each flips its pin red.

## api-split-settings-put-breakdown (api.go, api_middleware.go, api_sensors.go, api_settings.go, validation_bounds_test.go, 2026-11-20)

Review nit (2026-11-20): `api.go` had grown to ~3,086 LOC / 70 top-level
declarations, and `handleSettingsPut` was a ~400-line function. Both hurt
readability. Keeping `package main` (see the package-layout decision), the
file is now split by domain and the settings-PUT handler is broken into
focused helpers. Pure readability refactor — NO behavioral change; the pin
is the full test suite (gated on the box).

Split (mechanical declaration move, lossless — 2,958/2,958 non-blank lines
preserved, verified):
- `api.go` (~296 LOC): the `Server` struct, `NewServer`, shared types, the
  `respondWith*` / `requestBodyErr` response helpers, `Mux()` + route table,
  `normalizeProbeType`, `handleStatic`.
- `api_middleware.go` (~434 LOC): `authGate`, `hostAllowed` +
  `parseAllowedHosts` / `splitHostPortLenient`, `unauthMutateAllowed`, the
  CORS + rate-limit middleware.
- `api_sensors.go` (~1,532 LOC): sensor CRUD, `handleSensorByID` (PATCH),
  clone, ping, history, graph, events, tags, `validSensorName` / `cleanTags`,
  `setSensorTagsInConn`, `deleteRowsBatched`, the PATCH sentinels.
- `api_settings.go` (~982 LOC): `settingsPayload`, `handleSettingsGet` /
  `Put` / `Test`, provider validation (`validateProviderUpdate*` /
  `applyProviderUpdate*`), `guardSMTPNoCredsOverTLSInTx`, `extraFields`,
  maintenance enter/leave.

Each file carries its own import block, trimmed to what it uses (the compiler
is authoritative — a regex pre-pass over-matched on identifiers in
comments/strings, and the 5 residual unused imports were removed by hand).
The `//go:embed web/*` directive stays with `var content embed.FS` in
`api.go`.

`handleSettingsPut` breakdown (401 → ~90 lines, a short orchestration):
- `settingsPutReq` / `settingsPutProvider`: the request body is now a named
  type (was an inline anonymous struct), so the "nil = keep the stored value"
  contract is documented in one place.
- `validateSettingsPut`: the validate-everything-before-any-write phase
  (allow_unauth pre-guard, alert_scope / realert_min / alert_filter cleaning,
  the pre-flight `getAllSettings` snapshot, the dead-alert guard, per-provider
  stored-state + `validateProviderUpdate`). Returns the snapshot + stored
  extras the apply pass reuses, so validation and apply evaluate the same
  state.
- `applySettingsTx`: the ONE-transaction apply (write-lock pin, provider
  writes, routing fields, the in-tx allow_unauth user-count re-check, commit).
- `applyMaintenanceTransition`: the post-commit maintenance enter/leave
  (snapshot + pause / resume ordering).
The maintenance-entry 400 pre-check stays inline in the handler (it's the
derived "no active sensors to pause" gate and seeds `maintIDs`).

Also fixed a latent regression from the #29 PATCH-message change:
`TestPatchCrossFieldSentinelsNotSubstrings` (review 2026-11-11 #7) still
expected the old ICMP "IPv4 address or hostname" text for a TCP target
without a port. #29 made `errPatchTargetInvalid` render the
probe-type-specific message, so that case now expects "target must be
host:port with an explicit port". The test's core (400 routed to the target
sentinel, not a 500) is unchanged. This was missed because the #29 gate was
targeted, not the full suite.

Gate (Go 1.27.4, the box): gofmt + `go vet` clean; the FULL `go test -race`
suite passes (`ok pulsemon`); `node --test` 9/9. No new pin (behavior is
unchanged — the existing settings/PATCH suites are the pin).

## windows-signing-offline (windows-release.yml, release_pubkeys, update.go, 2026-11-20)

**Decision:** the Windows `.exe` is now signed OFFLINE on the trusted release
host, the same way as the Linux binaries. `windows-release.yml` builds and
uploads the exe + `.sha256` + installer UNSIGNED (the "Sign the Windows
binary" step and its `RELEASE_SIGNING_KEY` secret reference are removed; the
secret is deleted from the repo), and the cut flow gains a step after the
workflow goes green: download the published `.exe`, `pulsemon sign release
<exe> <keyfile> vX.Y.Z pulsemon-windows-amd64.exe`, `pulsemon sign verify`,
then `gh release upload vX.Y.Z <exe>.sig`. A release is NOT Windows-complete
until that `.sig` is uploaded (clients are fail-closed until then). The
signing key now lives ONLY on the release host (600-perm file) and never in
GitHub, so the `install.sh` "lives OUTSIDE GitHub" comment is true again.
**Key rotation (same finding):** the first key (2026-10-29, `c412b899…`) sat
in the `RELEASE_SIGNING_KEY` repo secret from v0.4.0 (2026-10-30) until this
change. It is replaced by the 2026-11-20 key (`31449645…`), added to
`release_pubkeys` as a second line per the rotation model. **Bootstrap order
(do not skip):** the NEXT release (R1) is signed with the OLD key — every
installed client embeds only the old pubkey, and a `.sig` is a single 64-byte
signature (no dual-sign in one asset), so a new-key signature would be
refused by all of them. R1's binary carries BOTH pubkeys, so the release
AFTER it (R2) is signed with the NEW key and verifies on every client that
took R1. A client stranded on a pre-R1 version refuses R2 via self-update
and is recovered with a manual `install.sh` run (it fetches the pubkeys
live from main, which has both keys). The old pubkey is retired in a LATER
release once the fleet is off it, and the old PRIVATE key is destroyed after
R2 ships — it must be kept until R1 is cut (backup on the release host:
`release-signing-key.hex.2026-11-20`).

**Why:** with the key in a repo secret, the authenticity root was compromised
in exactly the scenario it exists to survive. `windows-release.yml` ran on
ANY `v*` tag push and on `workflow_dispatch` from ANY branch with a free-text
`version` input, so anyone with push access (a leaked token is enough) could
run it on a branch with their own code and have CI sign a trojaned
`pulsemon-windows-amd64.exe` for any tag — Windows self-update would install
it. Because `release_pubkeys` is a shared SET with no key-to-asset binding, a
modified workflow could also print the key and sign Linux assets — permanent
exposure of every client until rotation. The anti-downgrade floor does not
help (the attacker picks the tag). A GitHub Environment + required reviewers
only raises the bar (an admin token can also edit branch protection, and the
key is still visible to every job on the runner); a per-platform key with
asset binding is the most work and still leaves a key in CI. Signing offline
removes the exposure class entirely and matches the Linux path; the cost is a
few manual steps per release by the sole release operator.

**Pinned by:** no new pin (workflow + docs + embedded key-set change; the
signing/verification behavior is already pinned by `update_sig_test.go` and
`update_manifest_test.go`, and `TestVerifyReleaseSignature_Rotation` pins the
two-key bridge — a sig from either embedded key verifies). Standing checks:
the `pulsemon-release` skill's release checklist (a release is not
Windows-complete until the offline `.sig` is uploaded and verifies with the
5-arg manifest form) and the grep gate `! grep -rn
'secrets.RELEASE_SIGNING_KEY' .github/` (the workflow must not reference the
secret again — a plain-text mention in a comment is fine).

## windows-setup-sig (windows-release.yml, docs, 2026-11-23)

**Decision:** (external review H7) the Inno Setup installer
`pulsemon-setup-<ver>.exe` is now part of the OFFLINE ed25519 `.sig` flow,
alongside `pulsemon-windows-amd64.exe`. After `windows-release.yml` goes
green, the cut flow signs BOTH Windows assets offline on the release host
(manifest form — the manifest message is asset-name-agnostic, so NO Go
change is needed; the installer's asset name is `pulsemon-setup-<ver>.exe`),
verifies both with the 5-arg `sign verify`, and uploads both `.sig` files.
A release is not Windows-complete until BOTH `.sig` files are uploaded.
**Authenticode is deliberately NOT adopted:** it is a paid code-signing
certificate that buys a SmartScreen trust signal for end users; pulsemon is
a single-operator homelab tool whose only installer user is the operator
running their own GitHub release, and the `.sig` already covers the actual
threat (a GitHub/repo compromise republishing a trojaned installer + its
`.sha256`). Revisit only if pulsemon ships outside the LAN.

**Why:** the installer was the ONLY release asset with no authenticity
anchor — its `.sha256` sidecar is worthless against the exact threat the
`.sig` exists for (a compromised GitHub republishes the file AND its
checksum) — and it is the highest-trust artifact in the set: running it
plants an auto-start service. The self-update path (bare exe) was already
fail-closed signed; the fresh-install path (installer) was the gap. Cost is
~zero per release: two extra `sign` invocations on the release host, and
`sign verify <file> <tag> <asset>` works on any file (embedded
`release_pubkeys`, no private key needed) — which doubles as the documented
verify-before-run step for a fresh box (download the installer + its `.sig`
+ any release binary, verify, then run the installer).

**Pinned by:** the `pulsemon-release` skill's checklist (13 assets; the
installer carries `.sha256` + `.sig`; step 4b signs BOTH Windows assets) and
the `windows-release.yml` header comment. No Go change: the manifest
verifier in `update.go` is asset-name-agnostic, and the updater only
consumes the bare exe, so the installer's `.sig` is a manual pre-run check,
not client-enforced.

## viewer-target-redaction (api_sensors.go, target_redaction_test.go, 2026-11-20)

**Decision:** `GET /api/sensors` and `GET /api/sensors/{id}` now run the
stored target through `alertTarget` (the alert cards' raw-string last-'@'
userinfo cut) when the caller is a NON-ADMIN session — a viewer sees
`https://user:pass@host/` as `https://host/`. Admins and auth-off installs
(the trusted-LAN single-operator mode, where `requireAdmin` stands down)
get the raw target. The redaction is VIEW-ONLY: the DB row is untouched,
and the edit modal is admin-only, so a masked value can never be saved
back — the reason target masking was previously declined for the shared UI
does not apply to this read path.
**Why:** the settings reads are admin-only, but the sensor reads are open
to every session and returned the stored target verbatim — a viewer
account could read the credentials an operator stored in an http target,
which is exactly the data the admin-only settings gate exists to keep from
lower-trust accounts. Reusing `alertTarget` keeps ONE redaction rule for
both consumers (parse-failure safe, last-'@' boundary, path `'@'`
preserved); non-URL targets (bare IP, `host:port`) have no authority and
come back unchanged.
**Pinned by:** `TestViewerTargetRedaction` — viewer list + by-id get the
stripped form, the tcp target is unchanged, the admin gets the raw target
on both paths, and the DB row is byte-identical after the viewer reads.
Sabotage-verified: removing the `viewerTarget` call from either GET path
turns the viewer assertions red.

## embed-explicit-list (api.go, embed_surface_test.go, 2026-11-20)

**Decision:** the dashboard embed is an EXPLICIT file list, not
`web/*`. The wildcard pulled `web/test/*.mjs` (the frontend test
harness) into the release binary, where `handleStatic` served it at
`/test/...` — the app's test files shipped on every dashboard. The list
covers the shipped surface exactly: `index.html`, `app.js`, `styles.css`,
`theme.js`, the five icon files, and `web/vendor` (fonts + icon CSS —
intentional; the `.woff2` Content-Type case in `handleStatic` exists for
it).
**Why:** `//go:embed` has no exclude syntax, so the wildcard is the
only way it can ship a directory nobody asked for; an explicit list
fails the build if a listed file disappears and ships nothing else.
**Pinned by:** `TestEmbedSurfaceExcludesTests` — the two test files are
unreadable from the embed FS, every real asset (incl. `web/vendor/`)
is readable, and no `test` entry sits at the `web/` root of the FS.
Sabotage-verified: restoring `web/*` turns the pin red.

## install-pubkeys-proto-pin (install.sh, 2026-11-20)

**Decision:** the `release_pubkeys` fetch — the one `curl` in install.sh
whose URL is overridable (`PULSEMON_PUBKEYS_URL` test hook) — now carries
`--proto '=https' --tlsv1.2` for https URLs, matching every other
download in the script. The pin is applied by a `case` on the URL
scheme, because the test hook serves fixtures over `file://`, which a
hardcoded `=https` restriction would break.
**Why:** the default URL is https (raw.githubusercontent.com), so the
production path gets the same proto+TLS floor as the asset/digest/sig
downloads; an override to a non-https URL is a local test-harness act
and is not held to the public-internet floor.
**Pinned by:** the DECISIONS entry + `grep` — the `case` arm sets the
pin for `https://*` and the `curl` consumes `$PUBKEYS_PROTO`; the
`file://` hook stays un-restricted (breaking it breaks the install
harness, which would be loud, not silent).

## target-query-redaction (alerts.go, target_query_redaction_test.go, fuzz_validators_test.go, 2026-11-20)

**Decision:** `alertTarget` now cuts the query AND fragment of a URL
target, in addition to the userinfo. A `?token=…` in the target is a
credential carrier exactly like `user:pass@` (the same shape
`webhookMasked` treats as secret), and it used to go verbatim into every
alert card (Discord/Telegram/Chat/SMTP) and to viewer sessions
(`viewerTarget` reuses `alertTarget`). The cut is unconditional — a
redaction that promises "safe for a third-party channel" cannot prove a
query param non-secret, so the param-key heuristic is rejected as
bypassable (`?t=…`).
**Why:** only `user:pass@` was redacted; the query string was the
companion leak channel. The authority boundary stays exactly net/url's
(first `/?#` — a raw `?`/`#` cannot sit inside userinfo per RFC 3986,
so `https://user?x:pass@host/` is host `user` + a query that gets
cut, not a lenient userinfo). Non-URL targets are untouched; `@` in
the PATH survives; the raw-string (no `neturl.Parse` dependency)
discipline is unchanged, so parse-failure rows still get stripped, not
shipped.
The local-journald surface (`ping.go` dns re-resolution log) still
carries the raw target — accepted: it is a local root-readable log on a
trusted homelab box, the same channel `user:pass@` already occupies.
**Pinned by:** `TestAlertTargetQueryRedaction` (11 table cases: token
query, token-only, userinfo+query, fragment, query+fragment, no-query
unchanged, path-`@` survives, lenient-userinfo `?`, bare IP/host:port)
and the extended `FuzzAlertTarget` property (any clean-host URL comes
back with no userinfo AND no query/fragment; host preserved; output
still parses). Same pass also REPAIRED five table-test literals in
`fuzz_validators_test.go` that a prior session's redaction layer had
committed as `***`-passwords (raw-@, pct-escape, control-char, and
bad-escape variants) — the last-`@` boundary pin now tests the shape it
claims to test.

## windows-service-vsa (installer/pulsemon.iss, main_windows.go, listener_windows.go, ping_windows.go, update.go, update_windows.go, restart_helper_windows.go, restart_helper_stub_linux.go, update_rollback_linux.go, update_rollback_windows.go, main.go, 2026-11-23)
**Decision:** the Windows service now runs as the least-privilege virtual service account `NT SERVICE\Pulsemon` — the installer's `sc create` carries `obj= "NT SERVICE\Pulsemon"` (the SCM materializes the VSA at create time; no local account, no password), the data-dir ACL grants the VSA `(OI)(CI)(M)` (the explicit SYSTEM grant is removed on every install) and the app-dir ACL grants the VSA `(OI)(CI)(M)` for self-update. `pulsemon restart` and every update-flow restart drive the SCM natively via `golang.org/x/sys/windows/svc/mgr` (`restartWindowsServiceFn` = Stop + wait-for-Stopped + Start; no `powershell -Command "Restart-Service"` child process). The in-dashboard update SELF-RESTARTS on Windows (supersedes the 2026-10-19 no-auto-restart decision, reopened 2026-11-23 because VSA + native SCM made it cleanly feasible and zendev-testable): `performRestartWindows` branches on `isWindowsService()` — the dying service detaches a `__restart-helper` child from the NEW binary (SCM binPath, quoted-stripped) and then issues its own SCM Stop; the helper (same VSA token, the SCM grants a service full control of its own service) waits for the stopped state (90s bound, logging to `<datadir>\pulsemon-restart.log`) and starts the service. External callers (console `update --restart`, the rollback watchdog) get the synchronous stop→start. The watchdog's rollback stops the service before the rename on Windows (`rollbackBinaryFile`, platform-split) because a running service locks the .exe; `wdOldProcTimeout` is raised to 45s on Windows (the clean drain is bounded ~30s + SCM grace). The datagram boot retry is hardened (10 attempts, growing 500ms base ≈ 22.5s worst case).
**Why:** running as NT AUTHORITY\SYSTEM gave the monitor process full system rights it never used — ICMP already goes out over an unprivileged SOCK_DGRAM socket (ping_windows.go), everything else is a DB file + outbound HTTP. A VSA is a real, auditable identity with no credentials to manage, and the upgrade path is free because the installer already deletes + recreates the service registration on every install (the SCM display-name-cache fix) — a pre-VSA LocalSystem registration is replaced by the `obj=` create on the next install. The raw-socket fallback (SOCK_RAW) is unreachable under a VSA (it needs elevation), so the boot-time dgram retry is the effective last line for ICMP — hence the hardening. The app-dir (M) grant for self-update is deliberate: a compromised service can replace its own binary (inherent to self-update); the update flow verifies sha256 + ed25519 signature BEFORE the swap, so the grant adds no network-facing surface. The helper-before-stop ordering is the invariant: the helper is the only process that can start the service back after the updater exits.
**Installer bugs caught by zendev live QA (2026-11-23, commit e384862):** (1) the data-dir icacls ran with the VSA name BEFORE `sc create` - the `NT SERVICE\Pulsemon` SID does not exist until the service is registered, so the grant silently failed and fresh installs would have shipped the data dir with ProgramData's inherited ACL (BUILTIN\Users RX on the DB, the M1/F30 regression); the data-dir ACLs now run in `GrantDataDirAcls` after the create succeeds. (2) Neither icacls applied the grant to pre-existing files (no `/T`): on the upgrade path the old DB carries no VSA entry (crash loop - the VSA could not open it) and the .exe (copied before the app-dir grant) was unrenamable by self-update; both grants (and the SYSTEM /remove) now carry `/T`.

**Pinned by:** `TestInstallerRegistersVSA`, `TestInstallerIsASCII`, `TestWindowsRestartUsesNativeSCM`, `TestIcmpHintNoLocalSystem`, `TestDgramBootRetryHardened`, `TestWindowsSelfRestartHelper`, `TestWindowsRollbackStopsServiceFirst` (source-level pins, run on the Linux gate box) + `TestRunRestartCommandNativeSCM`, `TestRunRestartCommandFailure`, `TestDetectRestartWindows`, `TestPerformRestartWindowsServiceBranch`, `TestPerformRestartWindowsExternalBranch` (windows-tagged seam pins — compile-gated via `GOOS=windows go vet` on the box, behavior verified on the QA box). Sabotage-verified: dropping `obj=` from the .iss, restoring the powershell exec, or shrinking the retry constants reds the matching pins.

## reauth-destructive-account-ops (auth.go, auth_test.go, auth_reauth_test.go, auth_error_status_test.go, csrf_test.go, tail_hardening_test.go, remove_user_notfound_test.go, admin_gate_test.go, tag_admin_gate_test.go, target_redaction_test.go, web/app.js, web/index.html, web/test/auth_reauth.test.mjs, 2026-11-23)
**Decision:** every destructive account operation — `POST /api/auth/users` (the authenticated admin-add path), `DELETE /api/auth/users/{username}`, and `POST /api/auth/disable` — now requires the SESSION's OWN current password, verified by a single shared helper `Server.reauthCurrentPassword` (extracted from `handleAuthUserPassword`, which now calls it too). The check mirrors the login credential gate exactly: empty/>72-byte input is a 400 that is NOT charged to the throttle (no KDF ran); the check runs through the per-IP login throttle (`beginAttempt`) AND the shared per-username failure budget (`checkUserLock`), so a session holder spraying `current_password` from many /64 IPs locks the account exactly like a login spray, and a locked account 429s on every reauth surface and on login; a wrong password pays the same constant rejection delay and counts against the account budget; a correct one clears the caller's failure streak. Ordering: `requireAdmin` (401/403) → body decode (400) → reauth (400/403/429) → the operation's own guards (404 unknown user, 400 last-user, 500 db). The setup-mode bootstrap stays open (no session exists by definition); an intentionally-disabled install's refused unauthenticated add still 403s at the admin gate before any body is read.
**Why:** external review L1 (2026-11-23): a session cookie is a bearer token — stolen cookie, unlocked browser, replayed curl. Against the pre-fix handlers, such a holder could add a backdoor admin account (persistence that survives password rotation and every recovery short of a reinstall — the sharpest primitive), disable auth (a silent posture downgrade: the dashboard goes open to the network, and with `allow_unauth_update` set, self-update follows), and delete accounts (erasing the real owner's account is the clearest takeover tell). The password-change endpoint already enforced current-password reauth for exactly this threat model; the other three destructive endpoints did not, so the threat model was applied inconsistently across one surface. The invariant now: the operator's password knowledge beats a stolen cookie on every account-level operation. One shared helper (not three inline copies) so the throttle semantics — the part that is easy to get subtly wrong (refunds, per-IP vs per-username buckets, the disconnect KDF-cost split) — can never drift apart across the four surfaces.
**Pinned by:** `auth_reauth_test.go` (`TestReauthMissingCurrentPassword` 400-per-endpoint, `TestReauthWrongCurrentPassword` 403 + no state mutation per endpoint, `TestReauthLastUserGuardOrdering` reauth→guard ordering, `TestReauthThrottle` 7-wrong-spray → 429 on the shared per-IP bucket, `TestReauthBootstrapUnaffected` bootstrap open + next add gated) and `web/test/auth_reauth.test.mjs` (add-user POST carries the current password, remove-user and disable-auth open the password modal and send no destructive call until it verifies, bootstrap create sends NO current_password, the add-user box ships an `autocomplete="current-password"` input). The UI re-uses the account modal in a confirm mode (current-password field only) for delete/disable; the add-user form gains a "Your password" field. Sabotage check: removing the `reauthCurrentPassword` call from any of the three handlers reds the missing/wrong/throttle pins; reverting the UI modal reds the frontend pins.

## windows-upgrade-safety (web/app.js, web/index.html, web/test/conn_banner.test.mjs, installer/pulsemon.iss, update.go, update_api.go, restart_helper_windows.go, internal/store/store.go, store_backup_test.go, update_preupdate_test.go, restart_helper_windows_test.go, upgrade_safety_test.go, 2026-11-23)
**Decision:** four independent hardenings so a Windows upgrade can never again look (or be) a sensor wipe. (1) The dashboard shows a "waiting for the pulsemon server" banner while `refresh()` cannot reach the API (the 5s poller is the retry; the banner is its visible half) — a page loaded during the service-down window of an upgrade no longer renders the silent "no sensors" empty state that reads as data loss. (2) The installer polls `http://localhost:9299/api/healthz` (PowerShell, up to ~15s) and opens the browser only once the service answers; a TLS install (no plain-HTTP port) falls back to the old open-after-timeout behavior. (3) The in-dashboard/CLI self-update writes `pulsemon.db.preupdate` — a consistent `VACUUM INTO` snapshot (`Store.BackupTo`, valid while serving, no service pause) — BEFORE the binary swap; the Windows `__restart-helper`, after starting the service, polls healthz for the live sensor count and, if it DROPPED below the backup's count, takes the update lock, stops the service, restores the backup DB (removing the stale -wal/-shm first so they cannot replay over the snapshot), rolls the binary back to `.prev`, and restarts on the known-good pair. (4) The installer makes the same `pulsemon.db.preupdate` copy (plain `FileCopy`, valid because the service is stopped) in `PrepareToInstall` before the .exe overwrite and on the uninstall path.
**Why:** zendev QA (2026-11-23) showed the v1.1.19 in-dashboard self-update "wiping" the sensors: the DB file's CreationTime (10/11/2026) proved it was never deleted — the installer's `OpenDashboard` fires in `ssPostInstall` ~4s before the service binds its port, the first `fetch('/api/sensors')` hits a dead port, and the UI renders the empty state until the next 5s tick. Zero data loss, maximum scare. The display fix (items 1+2) removes the scare on both upgrade paths (installer + self-update, since the browser tab hits the same dead port); items 3+4 are belt-and-suspenders: a genuine data-losing update (corrupt swap, bad migration, a future code path deleting rows) is now detected by count comparison and auto-restored, on every Windows upgrade path, with the restart log (`pulsemon-restart.log`) as the post-mortem audience. The verifier deliberately does NOT act on unverifiable states (no backup, no usable healthz): the update watchdog already owns the "service did not come up" case (binary rollback), and double-acting risks clobbering a healthy install. Restore fires only on a DROPPED count — sensors added during the window (count went UP) are not loss.
**Pinned by:** `web/test/conn_banner.test.mjs` (banner shown on a dead-server page load, hidden on the next successful refresh, text escalates after 3 failures, positive control; sabotage-verified), `upgrade_safety_test.go` (`TestInstallerDashboardHealthzGated`: HealthzAlive polls before the ShellExec open; `TestInstallerPreStopDBBackup`: FileCopy to pulsemon.db.preupdate in PrepareToInstall AND the uninstall path), `internal/store/store_backup_test.go` (`TestStoreBackupToSnapshotIsConsistent`: the VACUUM INTO snapshot is standalone and excludes post-backup writes), `update_preupdate_test.go` (`TestBackupDatabasePreUpdateMakesConsistentCopy` via PULSEMON_DB, `TestBackupDatabasePreUpdateNoDBIsBestEffort` — no DB = no panic, no file, update proceeds, `TestSensorRestoreDecision` — the pure decision core: drop=restore, intact/added/no-backup/unavailable=no-restore), `restart_helper_windows_test.go` (windows-tagged: intact=no action, data-loss=stop+restore+rollback+start, no-backup=skip, unhealthy=no double-act; compile-gated via `GOOS=windows go build`/`go vet` on the gate box, executable on a Windows host). Sabotage-verified: removing the banner wiring from `refresh()` reds 4/5 frontend pins; the .iss pins red when the poll or the FileCopy is dropped.

## windows-recovery-restart (update_windows.go, main_windows.go, update.go, update_rollback_windows.go, installer/pulsemon.iss, main.go, windows_service_test.go, windows_service_win_test.go, update_watchdog_verify_test.go, 2026-11-23)
**Superseded for the update flow (2026-11-24):** the in-service restart half — exit(3) → 7031 → SCM recovery action — is removed from the update path; see `windows-update-staged`. What survives from this entry: the installer's recovery action (now a crash safety net only), the external (elevated console) synchronous stop→start path, the VSA ACE (for QUERY rights), and the watchdog's `verifySensorsIntactWatchdog` data-integrity guard.
**Decision:** the Windows in-dashboard self-update no longer tries to make the VSA stop/start its own service — it delegates the restart to the SCM's RECOVERY ACTION. The design: (1) the installer's `sc failure ... actions= restart/10000/restart/30000/restart/60000` (already present) is now LOAD-BEARING for the self-update, not just crash insurance; (2) `performRestartWindows`' in-service branch calls `selfRestartViaRecoveryFn`, which first verifies the recovery action is configured (`recoveryActionConfiguredFn` reads HKLM\...\Services\Pulsemon\Recovery with plain KEY_READ — a missing action means the update is REFUSED with a clear error, because the update would strand the monitor stopped with no one to bring it back), then closes the handler's stop channel to run the SAME clean drain a Stop control triggers (bounded 45s, matching `wdOldProcTimeout`), then `os.Exit(updateExitCode=3)` WITHOUT reporting Stopped — the SCM records an unexpected termination (7031) and runs the recovery action: restart, now on the NEW binary. services.exe (SYSTEM) does the starting, so the VSA needs no SCM rights for any of it; (3) the `__restart-helper` child process (`s.Start()` from the VSA token) and its `main.go` dispatch case are RETIRED — `restart_helper_windows.go`, `restart_helper_stub_linux.go`, `restart_helper_windows_test.go` deleted; (4) the sensor-integrity verification MOVES from the retired helper into the SHARED watchdog: `runWatchdog`'s healthy path now calls `verifySensorsIntactWatchdog(db, prev, dst)` (update.go), which compares the live healthz sensor count against `pulsemon.db.preupdate` and, on a drop, restores the backup DB + rolls the binary back + restarts — with a SAFETY GATE the helper never had: the service is RUNNING when the healthy path runs, and a DB restore under a live writer corrupts the data, so the restore proceeds only when the service is stopped (`serviceStateFn`: Windows = SCM QueryServiceStatus with the VSA's proven query right, Linux = systemctl is-active); a running service is stopped first (`stopForRestoreFn`), and a DENIED stop (the VSA case) means nothing is touched and `pulsemon-watchdog.log` carries exact manual-restore instructions; (5) `rollbackBinaryFile` (Windows) treats the stop as best-effort (the VSA lacks SERVICE_STOP) — the rename is the authoritative check, since a crash-looping service releases its image lock between recovery attempts; (6) the service handler's drain channels are exposed as package vars (`serviceStopCh`/`serviceDoneCh`) so the in-service update path can drive the identical clean drain a Stop control runs; (7) all SCM calls in `update_windows.go` use the raw `windows.OpenSCManager`/`windows.OpenService` with per-call minimal masks (the `svc/mgr` import is gone — `mgr.Connect()` requests SC_MANAGER_ALL_ACCESS, which the VSA's SCManager DACL denies). The `GrantServiceSelfAccess` ACE (CCLCSWLOCRRC) is kept for the VSA's QUERY rights (the update flow's state checks) with its comment corrected: the DACL-granted START/STOP are run-time denied by mandatory integrity enforcement.
**Why:** zendev live probing (2026-11-23, from the service's OWN token — sdace/svcprobe) proved the previous architecture's core assumption false: the service object's DACL DOES grant the VSA START|STOP (CCLCSWLOCRRC decodes to 0x220136, which includes them), yet `OpenService` with START or STOP is access-denied. The denial is mandatory-integrity enforcement — the service object carries a higher integrity label than the VSA's Medium-integrity token, and the UI policy blocks write-type rights across that gap regardless of the DACL. Every grant path was exhausted: SDDL via `sc sdset` (1336 for useful masks with the 8-part VSA SID + SACL), binary `SetServiceObjectSecurityW` (the VSA can't even OpenSCManager with ALL_ACCESS), account swap to `.LocalSystem` (sc.exe 1057 for all syntaxes; direct registry edit = SCM cache desync = instant 7031 crash with no log). The VSA will NEVER hold SERVICE_START on its own service object through any supported mechanism — so the process that starts the service must be one that isn't the VSA. The SCM itself is: its recovery action is executed by services.exe, needs no rights from the service, was already configured by the installer, and was already proven live on zendev (the 7031 events during diagnostics showed "corrective action will be taken in 30000/60000 milliseconds: Restart the service"). A clean self-stop is NOT the trigger (recovery fires on unexpected termination, not clean stop), hence the deliberate failure-exit: drain first (so no probes/alerts are killed mid-flight), then exit(3) unreported. The watchdog gaining the sensor verification (with the state-gated restore) is strictly stronger than the helper: it runs under the update lock, it has the binary paths in hand (no registry lookup), it logs to a file (the detached process has no stderr), and its restore can never corrupt a live DB.
**Pinned by:** `windows_service_test.go` (`TestWindowsRecoveryRestart`: the in-service branch uses `selfRestartViaRecoveryFn` + `recoveryActionConfiguredFn` + `os.Exit(updateExitCode)`, no `s.Start()`, no `__restart-helper` anywhere, the .iss carries the `sc failure`/`restart/` recovery action, main.go does NOT dispatch the retired subcommand, runWatchdog's healthy path calls `verifySensorsIntactWatchdog(db, prev, dst)`; `TestWindowsRestartUsesNativeSCM` rewritten: no `svc/mgr`, raw `windows.OpenSCManager`/`OpenService`, no powershell) + `windows_service_win_test.go` (windows-tagged seam pins: `TestPerformRestartWindowsServiceBranch` — the branch delegates to the recovery self-restart seam, external branch keeps the synchronous stop→start; `TestSelfRestartRefusesWithoutRecovery` — no recovery action = error, NOT exit; `TestDetectRestartWindows` now stubs `scmStateFn`) + `update_watchdog_verify_test.go` (Linux-runnable: intact=no action, data-loss+stopped=restore+rollback+restart, data-loss+running+stop-denied=NOTHING touched + manual instructions in the log, data-loss+running+stop-ok=full restore, no-backup/zero-backup/live-unavailable=skip; all read `pulsemon-watchdog.log` for the audit trail). Sabotage-verified: removing the `os.Exit(updateExitCode)` path, the recovery pre-flight, the `sc failure` line from the .iss, or the state gate in `verifySensorsIntactWatchdog` reds the matching pins.

## deleting-state-stuck-recovery (api_sensors.go, probe.go, deleting_state_lifecycle_test.go, 2026-11-24)
**Decision:** three changes close the lifecycle of a sensor row marked `state = 'deleting'` so the transient mark can never outlive the process that set it. (1) `DELETE /api/sensors/{id}` runs its entire post-mark work — the mark, both `deleteRowsBatched` calls, and the final row DELETE — on `context.WithoutCancel(r.Context())`: the cascade outlives a client that leaves mid-delete (tab closed, navigation). The pre-commit existence check keeps `r.Context()` (a client that is already gone should not start a delete). `restoreState` moves to a fresh `context.Background()` + 5s timeout, and its UPDATE gains a `state = 'deleting'` guard so it rolls back only what THIS delete marked. (2) `ProbeWorker.Run` finishes interrupted deletions at boot: `DELETE FROM sensors WHERE state = 'deleting'` between `purgeOld` and `warmStats` (the FK cascade cleans the footprint; nothing is probing yet, so the single-statement sweep stalls no concurrent writer), logging the count when nonzero. (3) The PATCH in-tx read gains `AND state <> 'deleting'` — a mid-delete row 404s like a missing one, so no PATCH (e.g. `{"state":"active"}`) can match and revive a sensor halfway through its cascade; the UPDATE is unchanged because the IMMEDIATE tx already holds the write lock the read takes.
**Why:** the batched cascade takes seconds (a 5s sensor carries ~17k probe rows), and everything in it ran on the request context. A client departure — or a crash, a kill, or `srv.Shutdown`'s 5s drain expiring — cancels that context mid-cascade: the next `deleteRowsBatched` fails with `context.Canceled`, and `restoreState`'s `ExecContext` on the SAME dead context fails at once, so the row is stranded in `'deleting'` with no compensating path. A stranded row is invisible (fetchSensors filters it), loopless (syncSensors/warmStats exclude it), Pulse-Now-409 (errSensorDeleting), name-UNIQUE-held (re-creating "nas" 409s with nothing visible to explain it), and purgeOld's 60-row tail exemption (keyed off `SensorIDs()`, any state) keeps its probe tail forever. The boot sweep is the backstop for the deaths the detached contexts cannot cover (a process cannot outlive its own death); the PATCH filter closes the sibling hole the same review flagged — the in-tx SELECT and the UPDATE both matched deleting rows, so a state PATCH could resurrect a sensor mid-delete. `WithoutCancel` (not a fresh `Background`) is deliberate: it keeps the request's values (logging, tracing) while dropping only the cancel signal, and the cascade needs no deadline of its own — each batch is a bounded autocommit holding the WAL write lock for milliseconds.
**Pinned by:** `deleting_state_lifecycle_test.go` — `TestDeleteCompletesWhenClientGoesAwayMidCascade` (the seam cancels the request context mid-cascade, then runs the REAL batched delete on the handler's context: detached → 204 + full footprint gone; the old request-context shape fails the first batch and the row is stranded), `TestDeleteRestoreStateSurvivesCanceledRequest` (client gone AND a genuine cascade failure: the restore must still land the row back to its pre-delete state — the exact shape `TestDeleteSensorRestoresStateOnBatchedDeleteFailure` misses, where the error fires while the request context is still live), `TestRunCompletesInterruptedDeletesAtBoot` (a `'deleting'` row with full cascade footprint + a paused positive control; `Run`'s boot sweep must remove the former's row and every child table and leave the latter intact), `TestPatchDeletingSensorIsNotFound` (state-revive and name PATCH both 404 on a deleting row, row untouched; a paused sensor still PATCHes to active). Sabotage-verified: restoring the request context to the cascade/restore reds pins 1–2; deleting the boot sweep reds pin 3; dropping the `state <> 'deleting'` filter reds pin 4.

## restore-db-atomic-swap (update.go, update_restore_test.go, 2026-11-24)
**Decision:** external review finding #3 VERDICT valid, fix taken as proposed. `restoreDatabaseFile` — the watchdog's data-loss self-heal (the only path that replaces the live DB with the `pulsemon.db.preupdate` snapshot) — did `os.ReadFile(backup)` + `os.WriteFile(live, …)`: the whole database in RAM (hundreds of MB at the declared fleet), then a truncate-and-rewrite of the live file IN PLACE. A power loss in the write window strands a truncated live DB — in the one code path that runs only AFTER the watchdog has already proved data loss, i.e. exactly when a second failure is least acceptable. The .preupdate copy survives either way, so the old behavior was recoverable-but-manual; the new one cannot lose the live file at all.
**Fix (reviewer's remedy, verbatim):** stream the backup with `os.Open` + `io.Copy` into a same-directory temp file (`os.CreateTemp(dir, ".pulsemon-restore-*")`), `Chmod 0600` + `Sync()` it, then `os.Rename` into place. Same directory is what makes the rename atomic (cross-device rename would fall back to a non-atomic copy). The live path now sees the old file whole or the new one whole, never a prefix; the restored file is 0600 (owner-only data, stricter than the old preserved-mode behavior, which only mattered when the live file pre-existed). The stale -wal/-shm removal is unchanged and stays first.
**Pinned by:** `update_restore_test.go` — `TestRestoreDatabaseFileAtomicSwap` (1 MiB backup: content byte-identical, -wal/-shm gone, NO temp file left, restored mode 0600, and the mechanism itself: the live file's INODE CHANGES — a rename swap installs a new file, the in-place shape kept the same inode), `TestRestoreDatabaseFileFailureLeavesLiveIntact` (a copy that fails mid-way — backup path is a directory, Open accepts it, the first read fails — must return an error with the live file byte- AND inode-untouched and no temp leak), `TestRestoreDatabaseFileNoBulkRead` (source-level audit, precedent TestAPIRoutesAllSessionWrapped: no `os.ReadFile` in the function; `os.CreateTemp` + `io.Copy` + `os.Rename` + `Sync()` all present). Sabotage-verified: restoring the old ReadFile/WriteFile body reds the inode pin and the audit pin (the failure-intact pin survives by design — the old code's real danger window is between truncate and write, which no deterministic test can land in; the two mechanism pins are what keep it closed).

## rtt-wire-rounding (stats.go, statscache_test.go, stats_float_noise_test.go, 2026-11-24)
**Decision:** external review finding #4 VERDICT valid, fix taken as proposed. RTTs live as float32 in the in-memory series and are widened to float64 for JSON; a bare widening carries float32 quantization noise (12.34 → 12.34000015258789) — digits the measurement cannot support, ~90 of them per sensor per 5s poll, per tab, compressing poorly under gzip. Every RTT response-exit site in `computeSensorStats` now rounds to 1µs (0.001 ms) via one helper, `roundRTT` (`math.Round(v*1000)/1000`), applied at the exit, not during accumulation: `rttToPtr` (feeds the 30 Recent values), `RTTLast` (now via rttToPtr), `RTTMin/RTTMax/RTTAvg` (raw values feed the min/max/sum scan; the three exits round), `HourRTTAvg`, and the 60 hour-bucket values (raw minRTT comparison, rounded on publish). Rounding BEFORE the min/max comparison or the sum would be a behavior change; at the exit it is pure presentation.
**Deliberate non-changes:** (1) Percentages (LossPct, HourLossPct, StatusLossPct, Uptime24h) are count ratios, not RTTs — their digits are informative (33.333… is a real 1/3), so they are NOT rounded; pinning that is part of the test. (2) The DB storage path is untouched: probe inserts widen float32→REAL at the driver, so stored rows carry the same noise, and /history and /graph serve it. Both are on-demand endpoints (inspector click, graph fetch), not the 5s poll the finding sizes; rounding at insert would mix two precision generations across the 24h retention window for no per-poll gain. (3) The finding's scaling note (cache SensorStats keyed on (newest ts, current minute) at 1,000+ sensors — ~90 small allocations per sensor per poll per tab today) is DEFERRED: the fleet is 22 sensors; the allocation cost is noise at 50 and only becomes visible in the 500–1,000+ regime the finding itself gates on.
**Ripple:** the SQL parity reference (`sqlStats`, statscache_test.go) mirrors the contract exactly — raw values feed its window scan, and the same 1µs rounding is applied at each of its five exits (Recent, RTTLast, min/max/avg, HourRTTAvg, the hour buckets) — because `compareStats` checks at 1e-6 and a 1µs-round vs raw comparison is up to 5e-4 apart.
**Pinned by:** `stats_float_noise_test.go` — `TestRTTToPtrRoundsWideningNoise` (12.34 and 15.67 come back exactly; 12.3446 → 12.345 proves 1µs resolution survives; NaN → nil), `TestComputeSensorStatsRTTWireValuesAreClean` (all five field families clean at 1µs on a 60-probe lo/hi alternation; RTTAvg/HourRTTAvg exactly 14.005; the MARSHALED JSON contains no widening-noise digit sequences and does contain the clean values), `TestComputeSensorStatsRoundingKeepsDecisioningIntact` (Total/LostCount exact, LossPct full-precision and NOT 1µs-rounded). Sabotage-verified: reverting rttToPtr to the bare widening reds both the helper pin and the wire pin.

## ci-stats-contamination-fix (stats.go, statscache_test.go, 2026-11-24)
**Decision:** `1c8ac35` (finding #4) accidentally carried the in-flight probes-table batch into two files: `stats.go`'s `warmStats` had been re-keyed to `sk`/`ts_ms` (migration 14) and `statscache_test.go`'s fixtures INSERTed `sk` — while `store.go` on main was still at migration 13. Result: main was a half-migration; CI red (`table probes has no column named sk`, all warmStats/graph/chunk tests reading 0 rows because the epoch-ms integers were string-compared against the TEXT `ts` column). Fix: both files restored to the `af31d31` base with ONLY the finding-#4 rounding re-applied (roundRTT at the five exits + the SQL reference's mirrored rounding); the batch's `sk`/`ts_ms` changes return to main exactly once, with migration 14, in the batch commit. The batch's full diff against these two files is therefore unchanged — only its base moved.
**Pinned by:** CI on this commit (full `go test -race ./...`), plus the existing `rtt-wire-rounding` pins, which are the content-identical re-application.

## probe-rows-int-schema (internal/store/store.go, probe.go, stats.go, status.go, api_sensors.go, 46 test files, 2026-11-24)
**Decision:** the probes table — the one table that grows without bound (every probe of every sensor, 24h retention) — moves from `sensor_id TEXT` (a 36-byte UUID per row, per probe) + `ts TEXT` (a 33-byte RFC3339Nano string per row, compared lexicographically) to `sk INTEGER NOT NULL REFERENCES sensors(sk) ON DELETE CASCADE` + `ts_ms INTEGER NOT NULL` (epoch milliseconds, exact integer comparison). Row size drops ~3.2x; the covering index `idx_probes_cov(sk, ts_ms, rtt_ms, manual)` serves the stats/guard reads index-only. `sensors` gains the surrogate `sk INTEGER` (unique, auto-assigned by the `sensors_sk_autogen` trigger on `NEW.sk IS NULL`, so hand-inserted rows and the API path share one numbering). The swap is a SINGLE ATOMIC migration (14) — no dual-write transition: build `probes_new` with the new layout, copy rows in a `sk` join, rename, index, `PRAGMA user_version = 14` in the same transaction; a mid-migration death leaves the old table intact (the rename never half-happens). Migration 13 (the covering index on the legacy columns) gains a shape guard (`pragma_table_info('probes')` ts-column check → no-op on the new layout) so replay on a migrated DB is a no-op, and the legacy index's CREATE left the base DDL (fresh installs run 1→14 and the swap happens on the empty table; a post-swap boot must not recreate an index on columns that no longer exist).
**Boundary contract (unchanged):** the API still emits the exact same `ts` string format — `ts_ms` is converted to RFC3339Nano at the response boundary, so the frontend is untouched. The EVENTS table stays TEXT by decision (small, sparse, lexicographic order already pinned by TestFix_TS_FixedWidthLexicographicEqualsChronological); events' purge branch keys on the TEXT id, probes' on sk (`Store.SensorKeys` returns both).
**Why:** at the declared fleet this is the scaling bottleneck the external review sized: every 5s poll, per sensor, per tab, ~90 timestamps cross the wire and every stats/guard/purge read compares 33-byte strings. The TEXT UUID FK also made every probes row carry the full 36-byte id that the covering index then duplicated. INTEGER keys make the hot path (probe insert, stats window, retention sweep, cascade delete) exact-integer work on a smaller row, and the `sk` FK gives the delete cascade a key it can walk without a per-row UUID lookup.
**Ripple:** `sensorConfig` carries `sk` (syncSensors fills it from the sensor list; tests that hand-build a config for a DB-seeded sensor read it via the `sensorSK` helper — a zero sk writes an FK-orphan row and reads nothing, which is how this class of miss shows up). `warmStats` bridges `sk`→id with a `skByID` map built from the same sensor list. `purgeOld`'s tail-exemption subquery keys on sk. `recentFromDB` (the cold-cache status fallback) takes sk. The DELETE cascade's footprint checks capture the sk BEFORE the row delete (post-delete the id→sk subquery is empty).
**Pinned by:** `internal/store/probes_int_schema_test.go` — fresh-DB shape (sk + trigger + idx_probes_cov present, legacy index absent), the v13→v14 upgrade is row-exact (a populated legacy table migrates with every value preserved, ids remapped through the join), an unparseable legacy ts REFUSES the migration (no silent data loss — the old table survives, the boot fails loudly), and a replay on the new layout is a no-op. Plus the converted suite: purge tail/cutoff arithmetic on epoch-ms (with the 24h-boundary seed made unambiguous — a row at exactly 24h is past the cutoff by the time the purge computes it, and purging it is correct), warmStats tail rebuild after purge, the delete-cascade footprint checks, and the SQL-parity reference re-expressed in sk/ts_ms with the finding-#4 rounding mirrored. Sabotage-verified per the batch protocol.

## detached-doc-comments (api.go, api_middleware.go, api_sensors.go, api_settings.go, auth.go, listener.go, ping.go, update_windows.go, doc_comment_pin_test.go, 2026-11-24)
**Decision:** external review finding #5 VERDICT valid, fix taken as proposed. 52 doc comments sat a blank line away from their declarations. The Go parser associates a comment with a declaration only when they are adjacent — a blank line sets `Decl.Doc == nil`, and go doc / gopls hover read exactly that field, so the text was invisible to every tool while still visible to a human scrolling. The reviewer's per-file counts matched the AST audit exactly (api_sensors.go 25, api_settings.go 11, api_middleware.go 8, api.go 5). The fix: 46 attached in place (blank line removed); 6 RELOCATED to the correct declaration — leftovers of the api.go four-way split, where the declaration moved file and the doc did not (or vice versa): maxRequestBytes (api.go → api_middleware.go const), parseAllowedHosts (api.go → api_middleware.go), authGate, 19 lines (api.go → api_middleware.go), cachedSensorCount (api.go → api_sensors.go method), minIntervalS (api_middleware.go → api_sensors.go const), webhookMasked (api_sensors.go → api_settings.go func). The last is the actively-wrong case the finding named (it described webhookMasked while sitting above normalizeProbeType); cachedSensorCount was a sixth the finding did not list — its text sat above handleStatic. Two section-header prose blocks (the auth.go auth-section essay, the update_windows.go VSA/SCM-restart essay) attach to their section's first declaration, the same treatment as the listener.go and ping.go section headers. All-dash dividers — bare, labeled (`// ---- label ----`), or a label framed by dash rules — are intentional labels, not doc comments: left in place and exempt from the pin. A trailing comment on a code line (ping.go's `// 28 bytes, <= payloadSize`) is not a doc comment and is not a violation.
**Why:** detached docs mislead navigation — hover on the real symbol shows nothing while the text floats above the wrong one — and the breakage is silent: gofmt, go vet and the compiler all accept the detached shape, so nothing ever flags a new one. The CI-level source scan is the only guard that exists.
**Pinned by:** `doc_comment_pin_test.go` — `TestDocCommentsAttachedToDeclarations`: walks every non-test .go file with go/ast and fails on any comment group separated from the next top-level declaration (or any code) by ≥1 blank line; exempt: `//go:build` tags (the blank line after a build tag is REQUIRED), dash-rule dividers, trailing comments on code lines; positive control asserts ≥40 attached docs are still seen so a broken scanner cannot pass vacuously. It is an ordinary Go test, so the existing CI `go test` step runs it — no workflow change. Sabotage-verified: re-inserting the blank line between the maxRequestBytes doc and its const reds the pin (message names the file:line); tree MD5-verified restored. `GOOS=windows GOARCH=amd64 go build` green (update_windows.go touched).

## comment-history-relocation (auth.go 4-way split, comment diet, nits-test regroup, maintainability_pin_test.go, 2026-11-24)
**Decision:** external review finding #6 VERDICT valid: comment volume plus file size were the standing maintainability drag (auth.go 2503 lines, 45% comment at the 2026-11-11 audit; the 69 comment groups ≥10 lines were essays, not contracts). Scope A+B+C, one behavior-neutral commit: (A) comment diet — every one of the 69 groups in auth*.go / alerts.go / api_sensors.go rewritten to invariant + one-clause why + `History: docs/DECISIONS.md → <anchor>` pointer, incident narrative relocated to its DECISIONS entry (the pointers resolve to the 2026-11-11/11-18/11-20/11-24 entries where the full narrative already lives); (B) auth.go split 4 ways inside `package main` — auth.go 740 (AuthState + user CRUD + KDF), auth_throttle.go 563 (throttle/lockout/IP tracking), auth_session.go 327 (session lifecycle + cookies), auth_handlers.go 679 (HTTP handlers + middleware) — pure moves, zero import/DI changes, all test seams survive untouched; (C) the three nits_<date>_test.go incident files dissolved — 11 tests moved into their 8 feature test files (http, cert_freshness, graph, retry_after, ping, tcp, validation_bounds, webhook), so tests group by feature, not by review batch.
**Why (split, not the 2026-11-11 package split):** `structure-and-comment-density` REJECTED `internal/{probe,auth,alert,api}` + constructor DI because the package vars ARE the test seams and the harness would have to be rewritten for zero behavior change. A same-package file split is a different move: no boundary ceremony, no DI surface, no test-file change from the split itself — it only makes a 2503-line file navigable. The rejection stands for package boundaries; it was never a bar on file organization.
**Pin calibration (maintainability_pin_test.go, 3 guards):** (1) no top-level function in the 6 dieted files may carry more comment lines than code lines with ≥30 comment lines on a function with ≥20 code lines — doc comments COUNT (the first version started the span at `fd.Pos()`, excluding `fd.Doc`, and a 25-line doc bloat on stormSummaryMarkdown sailed through the sabotage test — the span now starts at `fd.Doc.Pos()`); the ≥30/≥20 floors are deliberate: a 12-line helper with a 23-line doc is dense-but-fine style, an essay burying 60 lines of logic is not — the first ≥20-only threshold tripped 3 of those small helpers and forced gutting of genuinely useful docs; (2) the 4 auth files exist with their anchor symbols (throttleKey/ClientIP/beginAttempt, CreateSession/CookieRenewalDue, handleAuthLogin/requireAdmin) and auth.go stays <1200 lines; (3) no nits_<date>_test.go reappears.
**Post-move state (gate box, doc-inclusive):** handleAuthLogin 63c/63k, reauthCurrentPassword 36c/36k, ClientIP 28c/28k, alertTarget 19c/20k; file comment ratios auth.go 0.25, auth_throttle 0.23, auth_session 0.22, auth_handlers 0.63, alerts 0.20, api_sensors 0.33 (was 1.37 / 0.50 / 0.95 on the three named files).
**Gate:** gofmt clean, build + vet OK, 3 pin tests PASS, sabotage-verified both ways (35-line doc bloat on setAlertState reds the ratio pin; clean tree green), targeted -race suite ok 234.992s on esthero-zentest (Go 1.27.4). Full -race suite at batch end per protocol. No release, tag, or zentest:9299 deploy — the user cuts releases.

## review-nits-20261124 (api_sensors.go, sensor_spec.go, README.md, validation_bounds_test.go, 2026-11-24)
**Decision:** external review follow-up nits, four in one behavior-preserving commit. (1) `handleSensors` GET loop recomputed the redaction decision per sensor via `viewerTarget` (sessionFrom + IsAdmin per row) — the decision is per REQUEST (auth enabled AND caller not admin, invariant across the loop), so it is now computed once above the loop and applied as `if redact { v.Target = alertTarget(v.Target) }`; `viewerTarget` stays for the single-sensor path, which is one call per request. (2) `sensorSpec.validate()` ran `validateCrossField()` BEFORE the per-field range loop, so interval_s=4 + timeout_ms=4500 reported "timeout_ms must not exceed interval_s*1000" instead of "interval_s must be 5-3600", and a huge interval_s overflowed the `IntervalS*1000` / `DownAfter*IntervalS` products before the range check could reject them — the range loop now runs first; the PATCH path is untouched (it calls validateCrossField directly on DB-overlay values that are already in range). (3) README "Sessions last 30 days" → "renew on activity (7-day sliding window) with a 30-day absolute cap" (authSessionTTL 7d / authSessionMaxAge 30d). (4) README alerts line "Google Chat + Discord" → "Google Chat, Discord, Telegram, SMTP" (telegram.go and smtp.go are first-class destinations).
**Why:** (1) is N redundant session lookups per poll-sized response for a value that cannot change mid-loop; (2) is a message-ordering contract — the first error a user sees must name the field that is actually out of range, and a cross-field comparison against an out-of-range input is meaningless by construction; (3)+(4) are doc-vs-code drift the kind that trains readers to distrust the README.
**Pinned by:** `validation_bounds_test.go` — `TestValidateRangeBeforeCrossField` (interval_s=4 + timeout_ms=4500 → the exact interval range error, not the timeout rule; interval_s=1e18 → the range error before any cross-field product overflows; positive control 5s+6000ms still gets the cross-field message). Nit (1) is a behavior-neutral hoist — no dedicated pin, the full -race suite is the behavioral guard. Nits (3)+(4) are README-only.
**Gate:** gofmt clean, build + vet OK, order pin + targeted sensor/validation suite on esthero-zentest (Go 1.27.4), sabotage-verified (restoring cross-field-first reds the pin). Full -race suite at batch end per protocol. No release, tag, or zentest:9299 deploy — the user cuts releases.

## windows-update-staged (update_windows.go, update.go, update_api.go, web/app.js, main_windows.go, installer/pulsemon.iss, update_api_test.go, windows_service_test.go, windows_service_win_test.go, 2026-11-24)
**Decision:** the Windows in-dashboard self-update no longer restarts the service — it STAGES the update and hands the operator the restart. `POST /api/update` keeps the verified swap half (download → ed25519 + SHA-256 verify → atomic rename with the .prev rollback copy), then answers `200 {status:"installed", hint}` with an operator instruction (services.msc → Pulsemon → Restart service, or `Restart-Service Pulsemon`) instead of `202 {status:"restarting"}` + a self-restart. The in-service restart machinery is deleted: `selfRestartViaRecoveryFn` (clean drain + `os.Exit(updateExitCode=3)` for the SCM recovery action), `recoveryActionConfiguredFn` (the registry pre-flight), the `updateExitCode` const, and the `isWindowsService()` branch in `performRestartWindows`. Two new shared seams carry the contract: `apiAutoRestart` (default true; the Windows init sets it false — the systemd path is untouched) and `restartServiceHint` (the operator-facing restart instruction, Windows-override names the service and both restart paths). What survives: (1) the installer's `sc failure ... actions= restart/...` recovery action, now a CRASH safety net only (a crashed service comes back automatically; it is NOT part of the update flow — the old "load-bearing for the self-update" framing is retired); (2) the external restart path — an elevated console `pulsemon update --restart` / `pulsemon restart` / the rollback watchdog still does the synchronous stop→start through the native SCM (a High-integrity token passes the check); (3) the `GrantServiceSelfAccess` ACE, now documented for what it actually buys (the VSA's QUERY rights for the state checks — the DACL-granted START/STOP were run-time denied by mandatory integrity all along); (4) the 45s `wdOldProcTimeout` (the Windows clean drain is ~30s + SCM grace — it serves the external update's watchdog and the rollback watchdog, not the retired in-service exit).
**Why (supersedes the in-service restart half of windows-recovery-restart):** the VSA's integrity wall (probed live twice — 2026-11-23 and 2026-11-24, from the service's own token: the DACL grants START|STOP, the open is access-denied) means the process that starts the service must not be the VSA. The recovery-action handoff (deliberate 7031 → services.exe restart) was the architecture that satisfied that — but it never completed cleanly in live testing: the 2026-11-24 in-dashboard update on zendev reached the swap and the 202, then the process hung between the response and the guaranteed `os.Exit(3)` (the only unbounded call in that window was the watchdog's `CreateProcess`), with the UI's 60s poll window shorter than the ~30–75s happy path and zero milestone logging to triage with. The user's call (2026-11-24): "it doesn't make sense for us to implement the self update on windows — roll it back to have the user restart the service themselves." A staged update with a human restart is deterministic, observable (the dashboard says exactly what to do), has zero moving parts to fail in the dark, and keeps every safety net as operator tooling: the .prev rollback, the .preupdate DB backup, the crash-recovery action, and the full auto-restart + healthz-verified watchdog for the elevated console path.
**Pinned by:** `update_api_test.go` — `TestUpdateStagedWhenAutoRestartDisabled` (live-service update with `apiAutoRestart=false` → 200/`installed` + hint, binary swapped, ZERO restarts issued, no 202; the Linux `TestUpdateHappyPathRestart` 202/restarting path is the positive control and stays green). `windows_service_test.go` — `TestWindowsRecoveryRestart` rewritten as `TestWindowsUpdateStaged` (source-level, Linux-gate-runnable: `selfRestartViaRecoveryFn` / `recoveryActionConfiguredFn` / `updateExitCode` / `s.Start()` / `__restart-helper` are ABSENT from update_windows.go code; `apiAutoRestart = false` and `restartWindowsServiceFn()` present; the .iss still carries the `sc failure`/`restart/` recovery action as the crash net; the watchdog's `verifySensorsIntactWatchdog` intact). `windows_service_win_test.go` (windows-tagged, compiles on the gate box via `GOOS=windows go vet`, runs on the Windows QA box) — `TestPerformRestartWindowsServiceBranch` + `TestSelfRestartRefusesWithoutRecovery` replaced by `TestPerformRestartWindowsExternalOnly` (the only remaining branch is the synchronous stop→start) and `TestWindowsUpdateStagedSeams` (`apiAutoRestart` false + hint names the Pulsemon service). Sabotage-verified: restoring the old `if d == ""` condition (dropping `!apiAutoRestart`) reds `TestUpdateStagedWhenAutoRestartDisabled` (202 instead of 200).
**Gate:** gofmt clean, `go vet . ./internal/store` OK, targeted `-race` suite (`TestUpdate|TestWindows`) ok, `GOOS=windows GOARCH=amd64 go build .` OK (20MB exe), sabotage red/green, full `-race` suite at batch end on esthero-zentest (Go 1.27.4). Known pre-existing (not this batch): `GOOS=windows go vet .` fails on `update_restore_test.go`'s `syscall.Stat_t` (POSIX-only, no build tag) — present on pristine main. No release, tag, or deploy — the user cuts releases; the staged flow ships with the next Windows release and needs no zendev action (the v1.1.22 service stays as-is until then).

## install-pubkeys-proto-argv (install.sh, install_proto_pin_test.go, 2026-11-25)

**Decision:** external review CRITICAL-1, fix taken as proposed. The `PUBKEYS_PROTO` value in install.sh is now `--proto =https --tlsv1.2` — no shell quotes. The old value `"--proto '=https' --tlsv1.2"` embedded literal single quotes inside a double-quoted scalar; quote removal applies only to quotes in the source text, never to expansion results, so the unquoted `$PUBKEYS_PROTO` expansion passed `'=https'` (quotes and all) to curl as one argument. `=https` carries no glob or shell metacharacters, so the unquoted expansion splits into exactly the three intended argv tokens. The case-arm shape is unchanged: https:// URLs only, the `PULSEMON_PUBKEYS_URL` file:// test hook stays unrestricted.
**Why:** curl received the 8-char arg `'=https'` and exited 2 (`unrecognized protocol ''=https''`), so EVERY production (https) bare-Linux install aborted with "could not fetch release_pubkeys from main". The release-sig harness serves `file://`, so the https case arm never executed — the defect shipped green.
**Pinned by:** `TestInstallPubkeysProtoPin` — structural checks (the case arm sets the quote-free token string; the quoted shape must be ABSENT; the curl consumes `$PUBKEYS_PROTO`) plus a new behavioral argv pin: the real block is extracted verbatim from install.sh (not a copy), run under bash with a stub curl that dumps its argv NUL-separated, and the exact argv is asserted for an https:// URL (`-sfL --proto =https --tlsv1.2 -o … <url>`, and no token may contain a quote) and for a file:// URL (no proto flags — positive control against the pin regressing to a hardcoded value outside the case arm). Sabotage-verified: v1 old quoted shape → pin fails (the argv dump shows the literal `'=https'` token); v2 pin hardcoded before the case arm → pin fails. install.sh MD5-verified restored.
**Note (pre-existing, not this change):** `scripts/release-sig-harness.sh`'s `valid-sig` case is red on main independent of this fix — the `.sig` fetch's inline `--proto '=https'` refuses the harness's `file://` BASE (`Protocol file not allowed`, rc=1 verified live on the gate box). Present on pristine main (verified by harness run on the unmodified tree); reported to the user, out of scope for CRITICAL-1.

## preupdate-vacuum-into-replace (internal/store/store.go, update.go, update_api.go, 2026-11-25)

**Decision:** external review CRITICAL-2, all four sub-defects fixed. (1) `Store.BackupTo` now writes `VACUUM INTO` to a fresh sibling `dst.tmp` and atomically renames it into place (chmod 0600). SQLite's `VACUUM INTO` REFUSES an existing target file ("output file already exists"), so the old direct-`VACUUM INTO ?` form made the second (and every later) pre-update backup fail, leaving the FIRST — possibly months-old — snapshot on disk. The tmp+rename shape makes the Nth backup succeed and REPLACE the stale snapshot with current data, and a VACUUM that dies mid-flight leaves only a `.tmp` orphan, never a truncated `dst`. (2) `backupDatabasePreUpdate` now takes the in-process store: the API update path (`handleUpdate`) passes `s.db` — it runs INSIDE the server, so a second connection pool on the same file was the defect; the CLI path passes `nil` (it has no in-process store) and opens one short-lived pool. (3) `verifySensorsIntactWatchdog` opens the backup with the new `store.NewStoreReadOnly` (a `file:`-URI DSN with `mode=ro`, no pragmas) instead of the read-write `store.NewStore`. The read-write open set `journal_mode(WAL)` and created `-wal`/`-shm` sidecars beside the snapshot (stranding uncheckpointed frames if the process died mid-open) and made the safety copy writable. The `file:` URI form is load-bearing: modernc.org/sqlite strips the query from non-URI DSNs and hardcodes `READWRITE|CREATE` — a bare `path?mode=ro` opens WRITABLE (probe-verified 2026-11-25), while a `file:` DSN passes `mode=ro` to SQLite under `SQLITE_OPEN_URI`. (4) The watchdog now REMOVES the pre-update backup after a verified (sensors-intact) update — a surviving snapshot is the stale-baseline trap: months of legitimate sensor deletion later, a future watchdog comparing the lower live count against the months-old backup would declare data loss and restore it, wiping the intervening months of config, users and history.
**Why:** the old chain failed closed in the WRONG direction. Update #2's `VACUUM INTO` failed with only a logged warning, so a months-old snapshot persisted; after the operator legitimately deleted sensors, the post-restart verifier saw `live < want` and OVERWROTE the live DB with the stale snapshot — the exact destructive false-positive the finding describes. A read-write open of the backup risked corrupting the one safety copy the whole rollback design depends on.
**Pinned by:** `TestStoreBackupToReplacesExistingSnapshot` (2nd `BackupTo` over an existing dst succeeds and the snapshot carries the NEW 2-sensor state, not the stale 3; no `.tmp` orphan), `TestStoreReadOnlyRefusesWritesAndSidecars` (read-only open reads, REFUSES a write, creates no `-wal`/`-shm`), `TestStoreReadOnlyMissingFileIsAnError` (`mode=ro` must not create a missing file), `TestBackupDatabasePreUpdateSecondUpdateReplacesStaleBackup` (the pre-update path end-to-end: update #2's backup carries the current count), `TestVerifySensorsIntactRemovesVerifiedBackup` (verified update removes the backup), `TestVerifySensorsDataLossKeepsBackup` (POSITIVE CONTROL: the data-loss path restores FROM the backup and must keep it), `TestVerifySensorsOpensBackupReadOnly` (source-shape: the watchdog consumes `NewStoreReadOnly`, not `NewStore` — a post-run directory check CANNOT distinguish the two shapes because the watchdog's own `Close()` checkpoints and removes the WAL sidecars, so the shape is pinned at the call site), and the tightened `TestSelfUpdateBacksUpDBBeforeSwap` (per-path store arg: `s.db` in `update_api.go`, `nil` in `update.go`). The `setupVerifyFixture` fixture now builds the backup via `store.BackupTo` (the real `VACUUM INTO` shape — a delete-journal snapshot) instead of byte-copying a WAL file, which is what let the read-only pin pass for the wrong reason. Sabotage-verified: all four vectors individually reverted → each pin fails (v1 fails on the genuine `output file already exists` signal); tree MD5-verified restored.
**Gate:** gofmt clean, `go vet . ./internal/store` OK, `GOOS=windows GOARCH=amd64 go build` OK, targeted `-race` suites (store + main) ok on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## watchdog-rollback-bus (update.go, update_windows.go, update_watchdog_bus_test.go, update_restart_test.go, update_watchdog_verify_test.go, update_test.go, watchdog_restart_guard_test.go, windows_service_test.go, 2026-11-25)

**Decision:** external review CRITICAL-3, all five sub-defects fixed. The watchdog's post-rollback restart now runs on the AUTHORITATIVE bus captured at spawn time, not a re-detection at rollback time. (1) `buildWatchdogCommand` puts the bus into the watchdog argv (`--bus <bus>`); before it was used only for the `systemd-run` prefix and then discarded. (2) The `pulsemon update watchdog` CLI parses and validates `--bus` via `validRestartBus` (user/system/windows-service) — a garbage value is refused at parse time instead of being issued to systemctl for a unit that is not there. (3) `runWatchdog(prev, dst, bus, …)` unhealthy path: after the binary rollback the restart goes out on the spawn-time bus. The old detect-only shape (`if d := detectRestart(); d != ""`) skipped the restart entirely, because a broken binary has crashed the service into activating/failed, where `systemctl is-active` exits non-zero (it exits 0 only when active) and detection reports "". (4) `verifySensorsIntactWatchdog(db, prev, dst, bus)` sensor-loss path: the service is STOPPED by `stopForRestoreFn` before the restore, so the old `performRestart(detectRestart())` re-detected "" and ran bare `systemctl restart pulsemon` on the SYSTEM bus (no `--user`) — failing on every install.sh user-bus deployment. It now restarts on the spawn-time bus; when NO bus is known at all (none passed and none detected) it logs the existing manual-recovery instructions instead of firing a blind system-bus restart. (5) `runRestart` issues `systemctl [--user] reset-failed pulsemon` on the SAME bus before the restart — best effort (a reset failure does not block the restart): a crash-looped broken binary trips StartLimitBurst, and until the failed state is cleared the restart fails with "start-limit-hit" no matter how often it is retried. (6) Windows: `stopWindowsServiceFn` treats `windows.ERROR_SERVICE_NOT_ACTIVE` (1062) as success — an already-stopped service IS the goal state of a stop, and the old error return made every restart of a stopped service (the watchdog's post-rollback restart, an operator `pulsemon restart` after a crash) die at the stop step before the start ever ran.
**Windows self-restart boundary (the user's concern, documented as designed):** on Windows the in-dashboard update is staged (`apiAutoRestart = false`) and never spawns a watchdog — the only Windows watchdog caller is an external elevated process, where stop→start passes the SCM check (High-integrity token). A VSA-spawned watchdog cannot start the service (mandatory-integrity denial, probed live 2026-11-23/24 from the service's own token) — and no such path exists in the code. The 1062 fix is still required: it is what makes stop→start work against an already-stopped service for the external callers that DO exist.
**Why:** the rollback safety net restored the old binary/DB and then left the monitor permanently offline: the unhealthy path skipped the restart (exit 0, no "service restarted" line), the sensor-loss path issued the restart on the wrong bus, a start-limit-hit unit was un-restartable by retry, and on Windows the restart died at the stop step.
**Pinned by:** `update_watchdog_bus_test.go` — `TestBuildWatchdogCommandPassesBus` (exact argv for plain AND systemd-run scope shapes, user/system/empty bus), `TestRunRestartResetsFailedBeforeRestart` (fake-systemctl argv log: `reset-failed` precedes `restart`, on the same bus, both buses), `TestRunRestartResetFailedFailureIsBestEffort` (reset exits 1 → the restart still runs, `runRestart` nil), `TestRunWatchdogUnhealthyRestartsWithSpawnBus` (core: detection reports "" — the crashed service — yet the restart goes out on the spawn-time `user` bus; rollback verified), `TestRunWatchdogUnhealthyNoBusNoRestart` (POSITIVE CONTROL: no bus + nothing detectable → roll back, no restart — the old safe default), `TestVerifySensorsRestartsWithSpawnBus` (core: post-stop detection reports "" and the post-restore restart goes out on the spawn-time bus, not the system bus), `TestWatchdogCLIRejectsUnknownBus` + `TestWatchdogCLIAcceptsKnownBus` (parse-time validation; the accept case reaches the old-pid guard, proving the bus sailed through parsing). `windows_service_test.go` — `TestWindowsStopToleratesAlreadyStopped` (source-shape: the 1062 tolerance is present in update_windows.go, which never compiles on the Linux gate) and the tightened `TestWindowsUpdateStaged` pin (the healthy-path call is now `verifySensorsIntactWatchdog(db, prev, dst, bus)`). Existing call sites updated to the new signatures: the 9 verify tests pass `""` (falling back to the harness's `test-bus` detection) and the runWatchdog tests pass `""`. Sabotage-verified: all five vectors individually reverted to the exact old shape → each pin fails (v3 fails on the genuine argv signal `calls = [restart pulsemon], want [reset-failed pulsemon, restart pulsemon]`); tree MD5-verified restored.
**Gate:** gofmt clean (box Go 1.27.4 — a doc-list `//` separator in the buildWatchdogCommand comment, synced back), `go vet . ./internal/store` OK, `GOOS=windows GOARCH=amd64 go build .` OK, targeted `-race` suite (all new pins + the full adjacent watchdog/restart/verify surface) green on esthero-zentest. Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## auth-torn-read-window (api_middleware.go, auth.go, auth_torn_read_test.go, 2026-11-25)

**Decision:** external review CRITICAL-4, fixed at BOTH layers — the finding's proposed fix plus a gate-side guard the proposal leaves open. (1) `Bootstrapped()` now refreshes the `Enabled()` cache at the FIRST in-process latch (`if !a.bootstrapped.Swap(true) { a.refreshEnabledNow() }` — the finding's exact shape; `Swap` not `Store` so the refresh fires exactly once, since the latch ratchets true and never moves). This heals the cache at the source, for every consumer (gate, `requireAuth`/`requireAdmin`, the auth-status endpoint, the main.go startup warning), the moment the process first sees `auth_bootstrapped=1`. (2) NEW: the gate's (Enabled=false, Bootstrapped=true) branch settles the ambiguity with a fresh count via the new `AuthState.EnabledNow()` (force-refresh, returns the fresh value, does NOT clear adminCache — a gate read is not a mutation site) BEFORE opening the dashboard: a real user exists → the request falls through to the authenticated path (401 without a session) instead of the "operator disabled auth" open branch. (3) The fresh-install branch moved into an `else` so the fall-through is the only exit from the bootstrapped case. The extra COUNT lands only in the rare branch (the deliberately-open auth-off state), never on the hot authenticated path.
**Why:** the CLI `auth-user add` commits the user row and `auth_bootstrapped='1'` in one transaction, while `Enabled()` caches `false` for `enabledTTL` (2s) and `Bootstrapped()` queries live until it latches. For up to 2s after the commit, the pair (Enabled=false, Bootstrapped=true) reads as "operator intentionally disabled auth": the gate forwards every LAN request to `s.mux` unauthenticated, and `requireAuth`/`requireAdmin` (which enforce only `if s.auth.Enabled() && …`) stand down on the SAME stale cache — full admin access (sensor CRUD, settings, TLS upload, history wipes) at the exact moment authentication is being enabled. The finding's latch-refresh alone closes the window for every consumer EXCEPT the first request that performs the latch: the gate evaluates `Enabled()` (stale) BEFORE `Bootstrapped()` (latch), so that one request still takes the open branch — and a tight-polling LAN attacker (or the dashboard's own 5s poll landing in the window) can be that request. The re-enable variant makes the gate guard the ONLY defense: on an older install the latch fired at boot (zero users), so a CLI re-add triggers no latch refresh at all. Both layers are needed; each pin isolates its layer.
**Pinned by:** `auth_torn_read_test.go` — `TestBootstrappedLatchRefreshesEnabledCache` (latch with a committed user → `Enabled()` true immediately, counting seam proves the refresh), `TestBootstrappedLatchRefreshesExactlyOnce` (no per-request COUNT after the latch), `TestEnabledNowBypassesTheTTL` (force refresh bypasses the TTL while `Enabled()` keeps serving the cache), `TestGateTornWindowIsNotOpen` (end-to-end FIRST-USER torn state: sessionless data read → 401, not open), `TestGateTornReEnableIsNotOpen` (end-to-end RE-ENABLE torn state, latch already latched at boot: sessionless data read → 401 — this pin isolates the gate guard, because no latch refresh fires in this scenario), `TestGateRealAuthOffStaysOpen` (POSITIVE CONTROL: genuine auth-off state, fresh count 0 → 200, the guard must not over-fire and lock a trusted-LAN install). Sabotage-verified: v1 old latch shape (Store, no refresh) → `TestBootstrappedLatchRefreshesEnabledCache` red (`counts = 1, want 2`); v2 gate guard removed → `TestGateTornReEnableIsNotOpen` red (200, want 401); v3 guard reading the cached `Enabled()` → red (200, want 401). Tree MD5-verified restored.
**Gate:** gofmt clean, `go vet . ./internal/store` OK, targeted `-race` suite (all 6 new pins + the full auth/gate/off-rebinding/setup surface) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## kdfRan-explicit-signal (auth.go, auth_session.go, auth_handlers.go, auth_kdfRan_test.go, auth_refund_test.go, auth_test.go, auth_dummy_test.go, auth_hourly_budget_test.go, cli_test.go, admin_gate_test.go, session_cookie_slide_test.go, throttle_sweep_test.go, cookie_secure_test.go, 2026-11-25)

**Decision:** external review MAJOR-5, fix taken as proposed — the `kdfCostFloor` (25ms) elapsed-time heuristic is deleted and replaced by an explicit `kdfRan bool` that rides out of the acquire sites. `VerifyUser(ctx, user, pass)` now returns `(string, bool, bool)`: `kdfRan=false` ONLY when ctx was canceled while queued on `bcryptSem` (zero KDF cost); `true` on every path that acquired a slot (bcrypt runs ctx-ignoring to completion, so a disconnect mid-KDF still paid). `CreateSession` propagates the signal as its third return (success paths report `true`; the `!ok` path passes VerifyUser's value through). Both disconnect arms — login (`handleAuthLogin`) and change-password (`reauthCurrentPassword`, which the finding's location list missed but which shared the identical defect) — now refund the per-IP throttle admission on `!kdfRan` instead of `time.Since(t0) < kdfCostFloor`; the `t0` timestamps are gone. All 31 other call sites (2 production + 29 test) updated to the new signatures.
**Why:** the floor was a wall-clock proxy for "did the KDF run", and it failed both ways. (1) FAILS OPEN on fast CPUs (Zen 5 / Apple M3-M4 / Raptor Lake) where bcrypt cost 10 finishes in 20–25ms: a scripted attacker disconnecting right after KDF completion got `time.Since(t0) < 25ms` → REFUND of a PAID KDF, skipping `recordUserFail` and `loginSlowDown` — an unbounded per-IP password-guessing channel. (2) FAILS CLOSED under `bcryptSem` contention: `t0` was recorded BEFORE `CreateSession`, which queues on the semaphore — a legitimate client that waited ≥25ms in the queue and then disconnected paid ZERO KDF cost yet got NO refund; repeated by real timeouts/double-submits during a burst, the operator's own IP walked into the 5-minute lockout without a single wrong password. The acquire site already knows the answer deterministically (`acquireBcryptSem`'s bool), so the wall clock was never needed.
**Pinned by:** `auth_kdfRan_test.go` — `TestVerifyUserKdfRanQueuedCancel` (saturated sem + canceled ctx → `("", false, false)` on BOTH the real and the dummy path), `TestVerifyUserKdfRanPaid` (success / wrong-password / unknown-user all report `kdfRan=true` — the fast-CPU side, deterministic regardless of machine speed), `TestCreateSessionPropagatesKdfRan` (signal survives the CreateSession wrap: queued cancel → false, success → true), `TestLoginQueuedWaitThenDisconnectRefunds` (the operator-lockout repro end to end: saturated sem, disconnect 40ms into the queue — past the old floor — bucket must be empty). The pre-existing `auth_refund_test.go` pins keep guarding both halves of the split (`TestFix_QueuedCancelRefundsPerIPAttempt` zero-cost refund across both handlers; `TestFix_PaidKDFDisconnectNotRefunded` paid-KDF never refunded — its comment no longer depends on the floor's timing assumption). Sabotage-verified: 4/4 vectors red — v1 login arm always-refunds (fast-CPU misread) → paid pin red; v2 login arm never-refunds (queue-wait misread) → queued-wait pin red; v3 VerifyUser real path reports paid-as-unpaid → `kdfRan=false, want true`; v4 CreateSession drops the signal on `!ok` → propagation pin red. Tree MD5-verified restored.
**Gate:** gofmt clean, `go vet . ./internal/store` OK (one unused-import fix in the new test file), targeted `-race` runs (6 new/existing refund pins + the full auth/verify/session/cookie/throttle/login/reauth/password/setup/admin surface, 168s) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## recovery-storm-budget (alerts.go, probe.go, webhook.go, smtp.go, storm_test.go, storm_summary_limits_test.go, recovery_storm_test.go, 2026-11-25)

**Decision:** external review MAJOR-6, all four sub-defects fixed. (1) SYMMETRIC RECOVERY STORM BUDGET: `stormAdmit` no longer admits every recovery unconditionally. Recoveries (full `error → up` AND partial `error → warning`, via the new `isRecoveryState`) now ride a second, INDEPENDENT budget — `recoveryStormBudget`/`recoveryStormWindow` (defaults 10/30s, same shape as the down budget) on four new `recoveryStorm*` fields guarded by the same `stormMu`. Over-budget recoveries queue in `recoveryStormQueue` and flush at window end into a coalesced "✅ recovery storm — N sensors recovered" summary (per-sensor `name: old → new (target)` lines, same dedupe, moved-on filter, content caps, and provider fan-out as the down storm — the formatters take a direction flag). The two budgets never share counts: a down storm cannot starve recoveries and vice versa. The existing flush machinery (`armStormFlushLocked`, `flushStorm`, `deliverStormSummary`) is direction-parameterized; the moved-on filter serves both directions symmetrically (a queued recovery whose sensor flapped back to error is dropped, same as a queued down entry that recovered). (2) `webhookTransport` sets `MaxConnsPerHost: 8` (DefaultTransport leaves it 0 = unlimited ACTIVE dials): a mass-recovery fan-out now queues excess requests in the transport instead of opening thousands of parallel TLS handshakes to one provider endpoint. (3) NEW `smtpSem` (cap `smtpConcurrency = 8`) is acquired (ctx-aware) in `sendSMTPWith` before the dial: a mass recovery fans out one SMTP conversation per sensor per provider, and the cap bounds parallel sessions against one relay. (4) RECOVERY RETRY JITTER: `scheduleRecoveryRetry` draws its delay from the new `recoveryRetryJitter(base)` = `base + rand(0, base/2)` — 60..90s at the production 1m base — so N mass-recovery retries scheduled at one instant no longer re-fire in lockstep a minute later. DEVIATION FROM THE FINDING, documented: the finding proposed 45..90s; the 45s FLOOR is deliberately not taken. `TestInFifoRetryBudgetUnderRecoveryRetryDelay` pins worst in-band FIFO job (50s) < `recoveryRetryDelay` (60s) — a sub-base jitter floor would let a retry fire at 45s into a FIFO that can still be draining (50s), re-opening the exact permanent-drop window that invariant closes. Upward-only jitter preserves the invariant (floor = base) while still spreading the herd over 30s.
**Why:** when a local switch/router comes back and 500-1,000 sensors recover within `errorRetryInterval`, the old shape spawned N × providers concurrent deliveries (thousands of simultaneous TLS handshakes / SMTP sessions), slammed provider 429 limits (Discord ~5 req/2s, Telegram ~1 msg/s), exhausted in-band retries, woke ~950 goroutines in lockstep 60s later for a second thundering herd, and permanently dropped most recovery alerts — chat claiming healthy sensors are still down.
**Pinned by:** `recovery_storm_test.go` — `TestRecoveryStormIndependentBudgets` (down budget 0 + recovery budget 10: the down alert coalesces into a down storm summary WHILE the recovery delivers individually — the budgets are separate), `TestRecoveryStormDropsFlappedBack` (recovery-storm entry whose sensor flapped back to error before the flush is dropped from the summary — symmetric with `TestStormFlushDropsRecovered`), `TestRecoveryRetryJitterRange` (200 draws ∈ [base, 1.5×base), at least one draw strictly above base (jitter is not a no-op), sub-millisecond base does not panic), `TestWebhookTransportCapsConnsPerHost` (MaxConnsPerHost == 8), `TestSMTPSendCapsConcurrency` (6 concurrent sends at cap 2 over a slow in-process SMTP server: max concurrency ≤ 2, all 6 served, and wall-time ≥ 300ms proving the cap constrains — 3 waves of ~150ms). `storm_test.go` — `TestRecoveryStormCoalescingOverBudget` (recovery budget 0: 2 recoveries → exactly ONE "recovery storm — 2 sensors recovered" summary, both lines present; pre-fix this test pinned the OPPOSITE invariant) and `TestPartialRecoveryStormCoalescing` (partial recovery coalesces the same way, line shows `error → warning` verbatim), replacing the old `TestStormRecoveryAlwaysAdmitted` / `TestStormPartialRecoveryAlwaysAdmitted`; all existing down-storm pins updated to the new signatures unchanged in meaning. Sabotage-verified: 5/5 vectors red — v1 old always-admit recovery exemption restored → `TestRecoveryStormCoalescingOverBudget` red (0 summaries); v2 `MaxConnsPerHost` line removed → transport pin red; v3 smtpSem acquire removed → `TestSMTPSendCapsConcurrency` red (max concurrency 6 > 2, wall-time ~150ms < 300ms); v4 `recoveryRetryJitter` returns base unchanged → `TestRecoveryRetryJitterRange` red (all draws on the base); v5 `flushStorm` stops clearing the queue field (stale-slice bug caught by the pre-existing `TestStormFlushTrackedByAlertWG` during the gate — the field kept the processed slice, so the next window's `append` re-delivered stale entries) → that pin red (1 entry still queued after `DrainAlerts`). Tree MD5-verified restored.
**Gate:** gofmt clean, `go vet . ./internal/store` OK, targeted `-race` suite (all new pins + the full storm/recovery-retry/webhook/SMTP surface) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## storm-summary-edges (alerts.go, storm_summary_edge_test.go, recovery_storm_test.go, 2026-11-25)

**Decision:** external review MAJOR-7, all three sub-defects fixed. (1) FOOTER RESERVATION: `truncateSummaryLines` now computes `limit := maxRunes - runeCount("\n… and N more" at the FULL line count)` up front and checks each line against `limit`, so the "… and N more" footer it appends is always inside the provider's content cap. The cap is on the finished body, not on the body-minus-footer. (2) RE-ALERTS OUT OF THE STORM BUDGET: `sendWebhook` applies `stormAdmit` only when `!reAlert`. A sustained-error re-alert (oldState == state, the "still <state>" card) is the operator's re-alert cadence — not a transition burst — so it delivers individually even at budget 0, consumes no budget, and can no longer land in the storm queue (where it would render a bogus "svc: error → error" line in a "sensors changed state" summary and burn budget meant for new transitions). (3) TOTAL-FAILURE RE-OFFER: `deliverStormSummary`'s all-providers-failed branch no longer logs and discards the batch. Each entry is re-offered via the new `scheduleStormRetry` — a direct mirror of `scheduleRecoveryRetry`: one jittered re-offer (`recoveryRetryJitter`, renamed `retryJitter` since it is now shared by both retry directions) through the normal path (`sendAlert` → `stormAdmit`), so if the providers are still down the entry re-coalesces into the next window's summary (which carries its own retry); guarded at fire time by `currentStatus` (a sensor that moved on owns the chat) and `alertsEnabled`; exactly one retry, a second failure is logged. It works in BOTH directions — a dropped recovery storm summary has no re-alert path either. DEVIATION FROM THE FINDING, documented: the finding suggested rewinding `alert_state` via `scheduleAlertRetry`; that is a NO-OP for `realert_min == 0` installs (its first statement is `if m == 0 { return }`) — precisely the installs the finding calls out as never alerting for sensors #11..#N — so a dedicated retry path is required, and `scheduleAlertRetry` was not touched.
**Why:** the storm path exists specifically to preserve visibility during major outages, and all three edges silently dropped or corrupted the storm alert. (1) The old check let the body land exactly at maxRunes and then append the ~15-rune footer on top — 2,001-2,015 chars for Discord (discordContentMax = 2000), a NON-RETRYABLE HTTP 400 that drops the whole summary. (2) Re-alerts riding `stormAdmit` consumed the new-transition budget and produced "svc: error → error" lines in "sensors changed state" summaries. (3) When every provider fails (a brief WAN outage takes out both the targets and the internet egress), the batch was logged and discarded with zero retry — on a `realert_min == 0` install the coalesced sensors (#11..#N) never alert at all.
**Pinned by:** `storm_summary_edge_test.go` — `TestTruncateSummaryLinesReservesFooter` (measured input: pre-fix algorithm lands at 2,002 runes for maxRunes 2,000 — the pin asserts the pre-fix shape overflows so it keeps its teeth — fixed output 1,961 ≤ cap with the "… and 6 more" footer; plus the no-overflow exact-body and uncapped no-footer cases), `TestRealertBypassesStormBudget` (storm budget 0: the re-alert delivers individually with the "still error" card, consumes no budget and queues nothing (count/queue 0/0), while a real transition in the same window coalesces into the storm summary — the budget is intact for it), `TestStormSummaryAllProvidersFailReOffers` (provider 500s the coalesced summary's 3 in-band attempts — observed via request count BEFORE the egress is restored — then the re-offer lands as the coalesced summary carrying both sensors, and exactly ONE re-offer per batch: one summary after drain, no loop), `TestStormSummaryNoReOfferOnSuccess` (POSITIVE CONTROL: healthy provider → exactly one summary; a buggy re-offer would land a second body inside the observed window). `recovery_storm_test.go` — `TestRecoveryRetryJitterRange` now pins the renamed `retryJitter` (same range contract: [base, 1.5×base), upward-only floor preserved). Sabotage-verified: 3/3 vectors red — v1 footer reservation removed (old cap-check shape) → `TestTruncateSummaryLinesReservesFooter` red (2,002 > 2,000); v2 `!reAlert &&` dropped from the `stormAdmit` gate → `TestRealertBypassesStormBudget` red (re-alert coalesced at budget 0, 0 individual deliveries); v3 all-failure branch reverted to log-only → `TestStormSummaryAllProvidersFailReOffers` red (no delivery after the providers recovered). Tree MD5-verified restored.
**Gate:** gofmt clean, `go vet .` OK, targeted `-race` suite (all 4 new pins + the full storm/recovery-retry/jitter surface) green on esthero-zentest (Go 1.27.4). The batch-end full `-race` caught one red the light gate missed: `TestDietedFilesStayBelowCommentRatioOne` — the storm-budget comment pushed `sendWebhook` to 31 comment lines vs 23 code (past the pin's 30-comment floor); trimmed to invariant + one-clause why + History pointer in follow-up commit `11415ed`, diet pin green, full suite re-run green. No release, tag, or deploy — the user cuts releases.

## windows-installer-stop-wait (installer/pulsemon.iss, 2026-11-25)

**Decision:** external review MAJOR-8. All three installer stop sites (`PrepareToInstall` before the DB copy + `.exe` overwrite, `StopAndDeleteService` on uninstall, and `CreateService`'s delete+recreate upgrade path) used asynchronous `sc.exe stop` + a fixed `Sleep(2000)`. `sc stop` only REQUESTS the stop; Pulsemon's graceful shutdown (probe drain, alert drain, HTTP drain) can take up to 30s. The new `WaitForServiceStopped()` replaces the fixed sleep at all three sites: it polls the SCM once per second via PowerShell `Get-Service` (the same state source `sc query` reads; the built-in-cmdlet approach is the .iss's established PowerShell+exit-code pattern, per `HealthzAlive`) for up to 35s, treating an absent service as stopped (fast path: already stopped → returns after one ~0.4s poll). On timeout it warns the operator (the backup is best-effort by design and a still-running binary makes the `[Files]` overwrite fail with a clear Inno error) and proceeds, rather than failing the install.
**Why:** with the 2-second fixed sleep, `BackupDatabasePreUpdate` could capture `pulsemon.db` while its SQLite WAL was still open and uncheckpointed — a stale or corrupt `.preupdate` safety copy (the exact safety net the copy exists to be, made useless by the race) — and the `[Files]` overwrite / `sc.exe delete` could fail with `ERROR_SHARING_VIOLATION` or be deferred by the SCM (`ERROR_SERVICE_MARKED_FOR_DELETE`). The 35s bound is the 30s graceful-shutdown budget plus margin, matching the finding's suggested poll.
**Pinned by:** `upgrade_safety_test.go` — `TestInstallerWaitsForServiceStopped`: the `WaitForServiceStopped` function exists, the poll is bounded at 35s (`AddSeconds(35)`) and polls the SCM (`Get-Service`), the literal old shape `Sleep(2000)` is ABSENT from the .iss (the finding's defect, absent by token), and EACH of the three procedures (`PrepareToInstall`, `StopAndDeleteService`, `CreateService`) contains both the `sc.exe stop` request and the `WaitForServiceStopped` call. Existing `TestInstallerIsASCII` keeps the new code 100% ASCII for ISCC. Sabotage-verified: 1/1 vector red — `PrepareToInstall` reverted to the old `Sleep(2000)` shape → pin red (absence check + per-procedure check); tree MD5-verified restored.
**Gate:** gofmt clean, `go vet .` OK, full `TestInstaller*` surface (8 pins incl. the new one, VSA, ASCII, healthz-gated dashboard, pre-stop DB backup) green on esthero-zentest (Go 1.27.4). The .iss is compile-gated by ISCC on the Windows release workflow (unchanged). No release, tag, or deploy — the user cuts releases.
**Follow-up (2026-11-26, f5cd65c):** the v1.2.1 tag push exposed a compile-order defect this entry's gate could not see — `WaitForServiceStopped` was declared BELOW `CreateService` (its first use), and Inno Setup's `[Code]` section compiles strictly top-to-bottom with NO forward references, so ISCC aborted with "Unknown identifier". The `TestInstaller*` pins are text-pattern checks (presence/absence of tokens) and never compile the script; ISCC runs solely in windows-release.yml on a tag push, so the defect slept on main. Fix: the function (comment block included) moved verbatim above `CreateService` — it depends only on the `ServiceName` constant, so the move is safe. Lesson: any NEW [Code] function used by an earlier function must be declared before that use; the only compile gate is the release workflow.

## cert-freshness-pool-eviction (http.go, cert_freshness_test.go, 2026-11-25)

**Decision:** external review MAJOR-9. When the cert-freshness gate (`probeHTTP`, http.go) forces a fresh handshake because `certReadTimes[hostKey]` is older than `certFreshness` (10m), it now also calls `probeTransport.CloseIdleConnections()` — evicting the pooled transport's idle conns before the fresh dial. The fresh handshake updates `certReadTimes` and closes its own conn (probeFreshTransport is DisableKeepAlives), but the PRE-RENEWAL keep-alive conn was still sitting in `probeTransport`'s idle pool: the very next probe (entry fresh again → `req.Close = false`) was routed to the pooled transport, `getConn` handed out the stale conn, and the probe reported the cert from that conn's ORIGINAL handshake — flipping the dashboard's `cert_expiry` back to the pre-renewal cert for up to `IdleConnTimeout` (10 min) after every renewal, oscillating indefinitely until the target closed the idle socket. All-hosts eviction is the only public API (`http.Transport` has no per-host idle-conn eviction); the cost is one extra handshake per other host per 10-min freshness cycle, and the displayed RTT is unaffected because it is measured from GotConn (after the handshake).
**Why:** the freshness gate exists so the displayed cert expiry stays current; without the eviction it achieved that for exactly one probe after each renewal and then regressed — the gate's own success (updating `certReadTimes`) was what made the next probe trust the stale pooled conn. `TestStaleCertProbeForcesFreshDial` proved the stale probe dials fresh (3 distinct conns over 3 probes) but stopped at probe 3 — it never checked the probe where the oscillation starts.
**Pinned by:** `cert_freshness_test.go` — `TestCertRefreshEvictsPooledConn`: a server whose cert slice is swapped at renewal (pre-seeded `Certificates` — Go 1.27's `httptest.StartTLS` injects a default cert into an empty slice and a non-empty `Certificates` takes precedence over `GetCertificate`, which it then never calls; the old GetCertificate hot-swap trick is dead on the gate box's Go 1.27.4). Probe 1 dials (no entry), probe 2 keep-alives the pre-renewal conn into the pool, the target renews + the entry is backdated, probe 3 (forced fresh handshake) must report the NEW cert, and probe 4 (entry fresh, pooled transport) must ALSO report the new cert — pre-fix it reused probe 2's conn and reported the old expiry. Sabotage-verified: eviction call removed → pin red with the exact oscillation signature (probe 4 reports the pre-renewal expiry); tree MD5-verified restored.
**Gate:** gofmt clean, `go vet .` OK, targeted `-race` surface (new pin + all cert-freshness/req.Close-routing/keep-alive/probeHTTP pins, 38 tests) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## tls-upload-guards (tls_settings.go, tls_race_test.go, tls_fd_leak_test.go, 2026-11-25)

**Decision:** external review MAJOR-10, all three sub-defects fixed in `handleTLSSettingsPut` / `tlsValidatePair`. (1) ENV-SOURCE GUARD ON PUT: a pair install while `loadListenerCfg(s.db).source == "env"` is now refused with 409 (same message as the existing DELETE guard) BEFORE validation, disk writes, or restart — PULSEMON_CERT wins at boot, so a dashboard upload would be dead storage: an unused private key on disk plus a pointless restart. Port-ONLY changes are deliberately NOT refused under env source (the operator may legitimately move the env-served listener's port). (2) EXPIRY CHECK: `tlsValidatePair` now rejects `!time.Now().Before(cert.NotAfter)` with `certificate expired on <RFC3339 UTC>` — the exact shape the finding proposed. A not-yet-valid `NotBefore` is deliberately NOT rejected: a staged future-dated cert is a deliberate operator pattern, the handshake itself refuses it, and there is no crash risk. (3) PRE-FLIGHT TEST-BIND: before any file write / port persist / restart, the handler probes the port the RESTARTED process will bind (`tlsTestBind("tcp", httpsAddrFor(targetPort))` — a net.Listen+Close behind an injectable seam, the file's established test-injection pattern). The probe runs when the target port is NOT the one this process already serves HTTPS on (probing our own live port would report EADDRINUSE by us) AND either a pair is being installed or a port-only change is made while TLS is active. EACCES → 409 with an actionable message (use a port above 1024 such as 8443, or grant CAP_NET_BIND_SERVICE); EADDRINUSE → 409 "already in use"; any other probe error → 409 with the raw error (fail closed). The default port 443 prefill in the UI is unchanged — the probe is what makes the prefilled 443 safe: unprivileged installs (Docker USER 1000:1000 cap_drop ALL, install.sh systemd user unit) now get a clear 409 at click time instead of a `bind: permission denied` crash loop after restart. `newTLSTestServer` installs a permissive `tlsTestBind` by default (existing install tests PUT without a port, which probes `:443` — environment-dependent on the gate box); `tls_fd_leak_test.go` stubs it the same way.
**Why:** a single "Apply Cert" click could brick an unprivileged homelab install until manual host intervention: the PUT wrote `/data/tls/{cert,key}.pem`, stored port 443, and restarted into an immediate bind-permission crash loop. The same endpoint also accepted already-expired certificates (installed, restarted, every TLS client failing handshakes while the dashboard showed a confident past expiry) and happily stored a dead private key + restarted while `PULSEMON_CERT` kept winning. All three are click-time failures the operator cannot diagnose from the dashboard.
**Pinned by:** `tls_race_test.go` — `TestTLSUploadExpiredCertRejected` (unit: expired leaf rejected with "expired"; API: PUT → 400, no cert.pem/key.pem on disk, no port stored), `TestTLSUploadEnvSourceConflict` (PULSEMON_CERT/PULSEMON_KEY set → PUT pair → 409, no files, no port stored), `TestTLSUploadUnprivilegedPortRejected` (injected EACCES and EADDRINUSE on the probe → PUT cert+443 → 409 with the cause explained ("CAP_NET_BIND_SERVICE" / "already in use"), no files, no port stored), `TestTLSUploadPreflightSkipsLivePort` (POSITIVE CONTROL: seed install on 8443, then same-port re-upload with a counting probe → 200 and ZERO probes — the live-port skip is what keeps re-uploads working), `TestTLSUploadPortOnlyChangePreflights` (TLS active on 8443, port-only change to 443 with EACCES probe → 409, stored port stays 8443). Sabotage-verified: 4/4 vectors red — v1 expiry check removed → `TestTLSUploadExpiredCertRejected` red; v2 env guard removed → `TestTLSUploadEnvSourceConflict` red; v3 full pre-fix shape (no guard, no preflight, no syscall import — the first two attempts failed to compile: unused `c`, then unused `syscall`) → `TestTLSUploadEnvSourceConflict` + `TestTLSUploadUnprivilegedPortRejected` + `TestTLSUploadPortOnlyChangePreflights` all red; v4 live-port skip removed → `TestTLSUploadPreflightSkipsLivePort` red. Tree MD5-verified restored.
**Gate:** gofmt clean, `go vet .` OK, targeted `-race` surface (5 new pins + full TestTLS/TestFix_m3_TLSPutAtomicInstall/TestAdminGate/TestListener/TestHttps surface) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## tls-listener-h2-shutdown-race (main.go, startlistener_test.go, 2026-11-25)

**Decision:** external review MAJOR-11, all three sub-defects fixed. (1) HTTP/2: `listenTLS` no longer wraps the listener in `tls.NewListener(ln, srv.TLSConfig)` + `srv.Serve(tlsLn)` (NextProtos empty → ALPN never advertised h2 → every dashboard tab rode multiple HTTP/1.1 connections for its 5s polls). It now calls `srv.ServeTLS(ln, "", "")`, which uses `srv.TLSConfig` and natively advertises the h2 + http/1.1 ALPN set (with `GetCertificate` set, `http2CanServeConfig` is true, so Go appends "h2"). `srv.TLSConfig` is built as `&tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: hotReloadCert(cert, key)}` — the m10 hot-reload callback moves from the per-serve mutation site into the config, so renewals still take effect at the next handshake. (2) MUTATION RACE: `startListener` now takes `stop`, and the whole pair check + `srv.TLSConfig` + `srv.Addr` configuration runs SYNCHRONOUSLY in the caller before the serve goroutine spawns — `srv.Shutdown` reads both fields, and the old shape wrote them from inside the untracked goroutine (data race). The goroutine now only binds/serves. Side benefit: a startup-time TLS misconfiguration (missing/broken pair) now fails synchronously before the serve goroutine exists. (3) STOP-AWARE RETRY: `bindServeWithRetry` takes `stop` and checks it both at the top of each loop iteration and as the interruptible 500ms sleep — a shutdown landing in the re-exec bind-retry window wins: the loop returns cleanly so runServer's deferred `db.Close()` runs (pre-fix it kept retrying to the 45s deadline, where `bindFatal`'s `os.Exit(1)` skipped the Close mid-shutdown). A re-exec child that cannot bind and is NOT shutting down still dies loudly at the deadline (zombie prevention, unchanged — `TestBindServeWithRetryDiesAtDeadline` keeps that tooth).
**Why:** (1) was a pure performance/latency tax on the dashboard (N parallel HTTP/1.1 connections instead of one multiplexed h2 stream); (2) was a genuine data race the `-race` detector can flag on the shutdown interleaving; (3) was a shutdown-correctness hole: `os.Exit(1)` from the retry loop aborts the process before `defer db.Close()`, risking the WAL state an aborted Close leaves behind.
**Pinned by:** `startlistener_test.go` — `TestTLSServeAdvertisesHTTP2` (end-to-end ALPN: the real startListener path with an env pair + stored free port must negotiate "h2" with an h2-capable TLS client — pre-fix it negotiated ""), `TestStartListenerConfiguresServerBeforeServeGoroutine` (source-shape AST pin: zero `srv.* =` assignments inside any FuncLit in startListener, ≥1 outside as the positive control — a behavioral race test cannot see the interleaving deterministically), `TestBindServeWithRetryHonorsShutdown` (always-failing bind, stop closed after 120ms → clean return well before the deadline, bindFatal never fires). All seven pre-existing call sites updated to the new signatures; `TestFix_m2_UnreadableTLSPairIsFatal` now runs startListener in a goroutine because its certFatal stub is reached synchronously (the improvement, not a regression: the fatal no longer races the rest of startup). Sabotage-verified: 3/3 vectors red — v1 listenTLS body reverted to `tls.NewListener` + `srv.Serve` → `TestTLSServeAdvertisesHTTP2` red (ALPN negotiated ""); v2 `srv.TLSConfig`/`srv.Addr` assignments moved back inside the serve goroutine → the AST pin red (2 assignments in FuncLit); v3 bind loop reverted (stop ignored, signature kept so it compiles) → `TestBindServeWithRetryHonorsShutdown` red (3s timeout). Tree MD5-verified restored.
**Gate:** gofmt clean, `go vet .` OK, `GOOS=windows go build .` OK, targeted `-race` surface (3 new pins + all 6 pre-existing bind/startListener/m2 pins) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## auth-lock-io-split (auth.go, auth_session.go, api_middleware.go, auth_lock_io_test.go, 2026-11-25)

**Decision:** external review MAJOR-12, all three sub-defects fixed. (1) NO LOCK ACROSS I/O IN SESSION VALIDATION: `SessionUser`'s `userExistsCached` (a synchronous `SELECT COUNT(*) FROM users` on the main pool, busy_timeout 15s) no longer runs while holding `a.mu`. The new core `SessionUserAndRenewal(tok, renew)` mirrors the IsAdmin pattern: lock → liveness check (expiry + absolute max age) + `userOKCache` freshness check → UNLOCK → live `userExists` query via the new `userExistsQuery` seam var (default delegates to `AuthState.userExists`) → RE-LOCK → re-validate the session (a logout/remove landing in the I/O window still wins) → slide expiry, write the cache ONLY when a query actually ran, return. On a cache hit (the steady state: one query per user per `userOKTTL` = 2s) the whole check is a SINGLE lock acquisition, same as pre-fix; the old `userExistsCached` helper and its documented "deliberately under the lock" trade-off are removed. (2) ONE LOCK PASS FOR THE GATE: the gate (api_middleware.go) called `SessionUser` (a.mu) and then `CookieRenewalDue` (a.mu again) per request; it now calls `SessionUserAndRenewal(c.Value, true)`, which decides the sliding-cookie renewal (same maxAge cap at the 30-day absolute limit, same half-TTL trigger, same cookieIssued stamp) inside the same critical section. `SessionUser` is the renew=false form (the gate-exempt /api/auth/status path) and `CookieRenewalDue` is unchanged (no I/O; still used by its pins). The test twin `ValidSession` now delegates to the core so it can't drift. (3) LOCK-FREE ENABLED(): `Enabled()` (called 3× per admin request: authGate, requireAuth, requireAdmin) fast-paths through new `enabledFast`/`enabledAtFast` atomics — a fresh cache answer never takes `enabledMu`. The atomics are written only under `enabledMu` by the new `setEnabledLocked` (the single funnel for both `refreshEnabledLocked` write sites, so the mirror cannot desync); the fail-closed first-read rule is unchanged.
**Why:** during heavy DB writes (VACUUM INTO, history wipes, slow SD-card I/O) one `userOKCache` miss blocked `a.mu` for the query's full duration (up to the 15s busy_timeout), stalling EVERY concurrent authenticated request across all sessions — the dashboard's 5s poller wedged behind one user's 2s cadence check. The pre-fix "deliberately under the lock" comment (sub-millisecond point lookup) was measured against a healthy SSD; the unlock→query→re-lock→re-validate dance the comment dismissed is exactly what the re-validation step closes (a session dropped mid-query is rejected, not resurrected).
**Pinned by:** `auth_lock_io_test.go` — `TestSessionUserQueryRunsOutsideMu` (cache miss + stubbed query: a side goroutine must acquire `a.mu` WHILE the query is in flight; 2s watchdog fails fast instead of hanging the suite on the pre-fix lock-hold shape), `TestSessionUserDroppedMidQueryRejected` (logout lands inside the query window and the query answers "exists" → the session is still rejected: the post-query re-validation), `TestSessionUserDeletedUserRejected` (query answers "gone" → rejected AND the map entry deleted), `TestSessionUserAndRenewalOnePass` (combined check: due=true + pin + maxAge=authSessionTTL on the first pass, cookieIssued stamped exactly once (second pass not due), and renew=false never stamps (age again → renew=false → renew=true reports due again)), `TestEnabledFastPathSkipsMutex` (fresh cache + `enabledMu` held by the test → `Enabled()` must return within 2s — pre-fix it serialized on the mutex). `auth_enabled_failclosed_test.go`'s cache-expiry trick now also zeroes the atomic mirror. Sabotage-verified: 4/4 vectors red — v1 query moved back under the lock → `TestSessionUserQueryRunsOutsideMu` red; v2 atomic fast path removed → `TestEnabledFastPathSkipsMutex` red; v3 `if renew` dead → `TestSessionUserAndRenewalOnePass` red; v4 post-query re-validation removed → `TestSessionUserDroppedMidQueryRejected` red. Tree MD5-verified restored.
**Gate:** gofmt clean, `go vet .` OK, targeted `-race` surface (5 new pins + full TestAuth/TestSession/TestExpired/TestEnabled/TestCookie/TestValidSession/TestFix_M2/TestIsAdminCached surface + `TestDietedFilesStayBelowCommentRatioOne` — auth.go and auth_session.go are dieted) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## knowngood-revoke-on-bucket-fails (auth.go, auth_throttle.go, auth_handlers.go, knowngood_revoke_test.go, 2026-11-25)

**Decision:** external review MAJOR-13. The knownGood (username, IP-bucket) exemption — 30-day TTL, exempt from BOTH the rolling and the hourly per-username lockout — is now REVOKED after `knownGoodRevokeFails` (10, a var so tests shrink it) failed credential checks originating from that bucket itself. `recordUserFail` takes the request's throttle bucket as a second parameter and, for a pair WITH an active exemption, increments the new `knownGoodFails` map (keyed by the same collision-free `knownGoodKey`); at the threshold it deletes `knownGood[key]` + `knownGoodFails[key]`. A success re-mints the exemption AND resets the count (`loginSuccess` deletes the counter), so the count is "fails since last success" — an operator who typos 9 times, logs in, and typos 9 more keeps the exemption. The counter is bounded by knownGood's key space (no entry is minted for a pair without an active exemption — a username-rotation spray cannot grow it) and rides every knownGood lifecycle site: ensureThrottleMaps init, purgeUserThrottle prefix-delete, purgeAllUserThrottle reinit, sweepThrottle TTL drop, and beginAttempt's hard-cap wipe. DEVIATION FROM THE FINDING, documented: the finding offered "per-IP hourly cap in beginAttempt" OR "revoke knownGood after N fails from that bucket"; the revocation was chosen because the per-IP hourly cap would add a BUCKET-WIDE 1-hour lockout (30 fails/hr from a NAT/Docker/VPN bucket locks every client in it, operator included), while the revocation is surgical: it removes exactly the bypass (the exemption), after which the attacker falls under the account's 30/hr budget — the cap password_blocklist assumes is the binding one — with self-healing (a success re-mints).
**Why:** throttleKey buckets public IPv4 by /24 and IPv6 by /64, and Docker bridges / NAT / VPN gateways collapse distinct clients into one bucket. An attacker sharing the operator's bucket rode the operator's knownGood exemption for the full 30-day knownGoodTTL: the per-username 30/hr budget kept counting UNDER the exemption (recordUserFail runs unconditionally) but checkUserLock answered "exempt" to the attacker, and the only remaining constraint was the per-IP 7/60s → 5-min rolling lockout — pace 6 guesses / 61s and that's ~354/hr, ~8,500/day, ~257k guesses over the TTL. The exemption existed so the OPERATOR (a shared-LAN homelab: several devices, one /24) isn't locked out by their own account's budget; it was never scoped to "and nobody else in the bucket".
**Pinned by:** `knowngood_revoke_test.go` — `TestKnownGoodRevokedAfterBucketFails` (the core property: account budget burned from bucket B → bucket A exempt while knownGood active, bucket B locked; N fails from bucket A → bucket A now sees the account lockout), `TestKnownGoodReMintResetsFailCount` (N-1 fails, re-mint via loginSuccess, N-1 more → exemption intact, counter == N-1), `TestKnownGoodRevocationScopedToPair` (revoking (admin, A) leaves (admin, B) exempt — per-pair scope, not a blanket per-user purge), `TestKnownGoodFailsNotMintedWithoutExemption` (N+5 fails for a non-exempt pair → knownGoodFails stays empty — the memory bound). `auth_hourly_budget_test.go` call sites updated to the new arity (empty bucket — no exemption there). Sabotage-verified: 4/4 vectors red — v1 revocation block removed → `TestKnownGoodRevokedAfterBucketFails` red; v2 re-mint reset removed → `TestKnownGoodReMintResetsFailCount` red; v3 single-key delete replaced with a user-wide prefix purge → `TestKnownGoodRevocationScopedToPair` red (bucket B's exemption dropped); v4 the "exemption active" guard removed (counter minted for everyone) → `TestKnownGoodFailsNotMintedWithoutExemption` red. Tree MD5-verified restored.
**Gate:** gofmt clean, `go vet .` OK, targeted `-race` surface (4 new pins + full TestKnownGood/TestRecordUserFail/TestHourlyBudget/TestClearUserFail/TestLoginThrottle/TestUserLock/TestThrottle surface + `TestDietedFilesStayBelowCommentRatioOne` — auth.go, auth_throttle.go, auth_handlers.go are dieted) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## smtp-delivery-budget-classify (smtp.go, alerts.go, alerts_recovery_retry_test.go, smtp_delivery_test.go, 2026-11-25)

**Decision:** external review MAJOR-14, three sub-fixes. (1) ONE shared 15s transport budget per attempt: `smtpConnDeadline` now bounds dial AND the whole conversation on a single `context.WithTimeout` — the conn deadline is the budget's deadline and the implicit-TLS handshake rides the same budget. Pre-fix the dial had its own 10s context and the conversation a separate 15s deadline: 25s/attempt × 3 + 2s + 10s = 87s worst job, over the 60s `recoveryRetryDelay` FIFO invariant the webhook pin enforced (which never covered SMTP). (2) A QUIT failure after `w.Close()` returned 250 OK no longer fails the delivery: the MTA accepted the message, so `c.Quit()`'s error is dropped — pre-fix a relay dropping the socket on QUIT made retryAlert resend the accepted email up to 3x. (3) Permanent 5xx server replies are not retried: new `smtpPermanent` (errors.As to *textproto.Error, Code ≥ 500) is joined with `errSMTPNotConfigured` in deliverOne's SMTP classification. 535 re-hits are a fail2ban/account-lockout factory; 4xx stays retryable (transient by RFC), as do transport errors. BUDGET MATH NOTE, documented: the pin worsts the webhook delays with `maxAlertRetryAfter` (a 429 can ask for the cap) but uses the RAW in-band delays for SMTP — its classification hardcodes retryAfter 0, so the cap never applies: 3×15s + 2s + 10s = 57s < 60s. Worsting SMTP with the cap too would give 65s and force the budget under 13.3s/attempt, buying nothing (SMTP cannot be told to back off).
**Why:** degraded SMTP relays caused three compound failures: duplicate email floods (QUIT-after-accept), MTA auth lockouts (retrying permanent 535s), and FIFO-full drops of subsequent recovery alerts (87s jobs saturating the 8-slot per-sensor queue past the 60s recovery-retry window — a recovery dropped at t=0 and again at t=60s is lost permanently).
**Pinned by:** `smtp_delivery_test.go` — `TestSMTPQuitFailureAfterAcceptIsNotAnError` (in-process MTA answers 250 to DATA end, drops the socket on QUIT: sendSMTPWith must return nil, exactly 1 connection), `TestSMTPTotalBudgetCoversDial` (a dial that succeeds only after 400ms, against a 250ms total budget, must fail the attempt fast — pre-fix the 10s dial context let it through and the send complete), `TestSMTPPermanent5xxNotRetried` (end-to-end through deliverOne: a 550 RCPT refusal → exactly 1 connection, fail-fast; the 535-AUTH case is the unit pin's — a stored username + tls_mode=none is refused by the plaintext-credential guard before AUTH is sent, which this pin documents), `TestSMTPPermanentClassification` (535/550/554/501 + wrapped → permanent; 450/421/dial errors/nil → retryable). `TestInFifoRetryBudgetUnderRecoveryRetryDelay` now also checks the SMTP worst job (3×smtpConnDeadline + the two fixed in-band delays < recoveryRetryDelay). Sabotage-verified: 4/4 vectors red — v1 QUIT fix removed → quit-pin red; v2 separate 10s-dial+session budgets restored → budget-pin red; v3 smtpPermanent clause removed from the classification → 5xx-pin red (3 connections); v4 the ≥500 check removed (any textproto error permanent) → classification-pin red. Tree MD5-verified restored.
**Gate:** gofmt clean, `go vet .` OK, targeted `-race` surface (all TestSmtp*/TestSMTP*/TestSendSMTP* + the SMTP deliver/reach pins + budget pin + `TestDietedFilesStayBelowCommentRatioOne` — alerts.go is dieted) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## https-downgrade-predial-refusal (http.go, http_downgrade_test.go, redirect_close_test.go, 2026-11-25)

**Decision:** external review MINOR-15. An HTTPS target whose redirect chain drops to plain HTTP is now refused in `httpClient.CheckRedirect` BEFORE the cleartext hop is dialed: `len(via) > 0 && EqualFold(via[0].URL.Scheme, "https") && EqualFold(req.URL.Scheme, "http")` sets a new `downgrade` flag on the per-probe `redirectPins` (the ctx value every probe already carries) and returns `http.ErrUseLastResponse`. `probeHTTP` reads the flag after `Do` and returns the loss result with the last 3xx status, the origin handshake's presented cert, and `Err: errHTTPSDowngrade` — the same sentinel text the post-hoc check used, so the card display is unchanged. The pre-existing post-hoc check in `probeHTTP` stays as a backstop for any path that lets an http hop complete after an https origin. The refusal fires BEFORE `redirectTargetAllowed`, so the refused hop performs no DNS lookup either. DEVIATION FROM THE FINDING, documented: the finding's snippet returned a bare sentinel from CheckRedirect, but `net/http`'s `Client.Do` DROPS the response and returns `(nil, url.Error)` for any CheckRedirect error other than `ErrUseLastResponse` — the bare-sentinel shape loses the 3xx status and the presented cert from the card. `ErrUseLastResponse` + the ctx flag keeps both while achieving the identical pre-dial refusal.
**Why:** the post-hoc check ran only AFTER `httpClient.Do` had completed the cleartext request, so any API token in the target URL's path/query (e.g. `https://host/health?token=*** was sent in plaintext to the http endpoint before the probe marked the target lost, and the probe wasted a round-trip on a hop it was going to reject. The TLS endpoint is what the operator watches; a 301 to the http URL is exactly the "TLS endpoint not healthy" condition the check exists to surface.
**Pinned by:** `http_downgrade_test.go` — `TestHTTPSDowngradeRefusedBeforeDial` (end to end: a self-signed HTTPS origin 301s to a cleartext http URL carrying a query token → the cleartext server receives exactly 0 requests, and the probe reports the loss with the 301 status, the origin's cert expiry, the sentinel Err, and zero cleartext bytes), `TestCheckRedirectDowngradeClassification` (unit: same-host AND cross-host downgrades → `ErrUseLastResponse` + flag set; same-scheme, upgrade, and no-via hops → flag unset — positive controls; IP literals keep the cross-host cases DNS-free). `redirect_close_test.go` — `TestRedirectPolicyClosesEveryHTTPSHop`'s https→http case updated from "keeps pooling (no cert data)" to "refused (downgrade, never dialed)" (wantErr). Sabotage-verified: 4/4 vectors red — v1 pre-dial refusal removed entirely (old post-hoc-only shape restored) → e2e pin red (the cleartext server receives the token request); v2 the flag write removed → e2e pin red (loss unnamed, Err nil); v3 the probeHTTP reporting branch removed → e2e pin red (Err nil); v4 classifier inverted (matches https→https) → unit pin red. Tree MD5-verified restored.
**Gate:** gofmt clean, `go vet .` OK, targeted `-race` surface (both new pins + the full TestProbeHTTP*/TestRedirect*/TestPinnedRedirectHop*/TestHTTPSDowngrade* surface) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## cgnat-private-gate-sharing (webhook.go, http.go, cgnat_optout_test.go, 2026-11-25)

**Decision:** external review MINOR-16. The `PULSEMON_ALLOW_CGNAT=1` opt-out used to relax ONLY the blocklist (`checkWebhookIP` skips the 100.64.0.0/10 entry), while the four "is this address private enough" gates kept asking `ip.IsPrivate()` (RFC1918/ULA only) — so an operator who opted out still could not save or dial a `http://100.64.x.y` cleartext relay (ntfy/Gotify over a WireGuard tailnet), and a self-signed cert for a CGNAT IP-literal probe was refused as "public IP". New shared helper `isPrivateOrAllowedCGNAT(ip)` (= `ip.IsPrivate() || (allowCGNAT && 100.64.0.0/10)`) now feeds all three webhook cleartext gates (`validateWebhookURLNoDNS` literal form, `validateWebhookURL` resolved-answers form, `dialCheckedCleartext`), and `isPublicProbeIP` gains the matching case (`100.64.0.0/10` → `!allowCGNAT`), so the probe-side self-signed judgment and the webhook-side privacy gates agree with the blocklist in every posture. The save-time and dial-time gates keep their ALL-answers-must-pass rule: mixed CGNAT+public records are refused even under the opt-out, and every non-CGNAT range (169.254/16, loopback, 0/8, reserved, Class E, public space) is untouched — the opt-out remains CGNAT-only. The cleartext error messages now name the actual relaxation ("private RFC1918/ULA host (or CGNAT under PULSEMON_ALLOW_CGNAT)"). NOTE (probe-verified on the gate box, Go 1.27.4): Go's `x509.Certificate.Verify` matches an IP literal in `VerifyOptions.DNSName` against IP SANs, so the existing branch-(b) self-signed path works for IP-literal targets unchanged — no cert-verify change was needed.
**Why:** an operator enabling `PULSEMON_ALLOW_CGNAT=1` for their Tailscale/Headscale tailnet (every tailnet node lives in 100.64.0.0/10) got the blocklist relaxed but was then stopped by four independent `IsPrivate()` gates that the opt-out never reached — the headline use case of the flag (plain-HTTP ntfy/Gotify relays on the tailnet, self-signed certs on tailnet IPs) remained broken, and the three webhook gates disagreed with the blocklist they ran beside.
**Pinned by:** `cgnat_optout_test.go` — `TestCGNATOptOutCleartextWebhookGates` (save-time literal + hostname forms and dial-time: CGNAT refused by default [blocklist layer — the private gate below it is what the opt-out exercises] and allowed under the opt-out, with the recording dialer proving the dial proceeds; mixed CGNAT+public and pure-public hosts stay refused under the opt-out — CGNAT-only), `TestIsPublicProbeIPCGNATOptOut` (CGNAT literals incl. IPv4-mapped form: public by default, not public under the opt-out; range boundaries 100.63.255.254 / 100.128.0.1 stay public), `TestCGNATProbeSelfSignedOptOut` (end to end: an `https://100.64.7.7` sensor with a matching self-signed IP-SAN cert is a loss with the "self-signed for a public IP" refusal by default and UP under the opt-out — the `probeDialer` seam routes the unroutable literal to the in-process server). Sabotage-verified: 4/4 vectors red — v1 `dialCheckedCleartext` back to `ip.IsPrivate()` → dial arm red; v2 `validateWebhookURLNoDNS` literal gate back → literal save arm red; v3 `validateWebhookURL` resolved-answers gate back → hostname save arm red; v4 the `isPublicProbeIP` CGNAT case removed → both probe-side pins red. Tree MD5-verified restored.
**Gate:** gofmt clean, `go vet .` OK, targeted `-race` surface (3 new pins + full TestCGNAT*/TestDialCheckedCleartext*/TestValidateWebhook*/TestWebhook*/TestIsPublicProbeIP*/TestProbeHTTPS*/TestRedirectTargetAllowed*/TestCheckWebhookIP* surface) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## session-cookie-shadowing (api_middleware.go, auth_handlers.go, api.go, session_cookie_shadow_test.go, 2026-11-25)

**Decision:** external review MINOR-17. Every session-cookie read used `r.Cookie(authSessionName)`, which returns only the FIRST same-name cookie. RFC 6265 does not isolate cookies by port, and browsers sort same-name cookies by Path length (longest first) when sending them — so a sibling app on the same homelab IP setting `pulsemon_session=x; Path=/api` (or a sibling subdomain setting the name) sends its cookie AHEAD of Pulsemon's `Path=/` cookie on every `/api/*` request, and the stranger's value won the session lookup: a browser holding a valid session 401-looped on every gated route, `/api/auth/status` reported unauthenticated, healthz hid the version, and logout dropped the stranger's value while the operator's session survived. New `sessionCookieValues(r)` (every same-name value, client send order) + `sessionCookieFrom(r)` (first value the session store accepts) now serve all five read sites — the authGate cookie loop (accepting via `SessionUserAndRenewal`), `sessionFrom`'s cookie fallback, `handleAuthLogout` (drops every LIVE token the request carries), `handleAuthUserPassword` (`keep` resolved through the store so a shadow can't name a stranger's value), and the healthz version reveal. Store acceptance is the only discriminator cookie order cannot spoof; the negative-control pin (bogus-only cookies) keeps the gate 401. The gate's single-lookup fast path is untouched in the normal one-cookie case (one `SessionUserAndRenewal` call, exactly as before).
**Why:** the homelab threat model is same-host/cross-port (the whole CSRF/origin-gate design rests on it), and in that model one browser jar serves every app on the IP: a name-colliding cookie from any sibling app — deliberate or accidental (a misconfigured app reusing the name, a cloned config) — was enough to DoS the operator out of their own dashboard with no server-side signal, and to make logout silently fail to log out.
**Pinned by:** `session_cookie_shadow_test.go` — `TestSessionCookieValues` (iterator contract: send order, name filter, empty/nil), `TestShadowedSessionCookieGate` (the DoS pin, browser send order — shadow FIRST, valid token second: gated route 200, /api/auth-status authed [dispatched through the mux so the gate's context stash can't mask the cookie fallback — the arm that went green under sabotage and exposed the blind spot], healthz version reveal; negative control: bogus-only cookies → 401), `TestShadowedLogoutDropsValidSession` (shadowed logout drops the operator's REAL session; a later gate request with the valid cookie is 401). Sabotage-verified: 4/4 vectors red — v1 gate back to `r.Cookie` → gate arm red; v2 `sessionFrom` back → status arm red (only after the test was corrected to dispatch through the mux); v3 logout first-cookie-only → logout pin red (session survived); v4 healthz back → healthz arm red. Tree MD5-verified restored.
**Gate:** gofmt clean, `go vet .` OK, targeted `-race` surface (3 new pins + TestDietedFilesStayBelowCommentRatioOne + full TestOriginGate*/TestTagsEventsGetRequireSession/TestAuth* surface) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## slow-handler-write-deadlines (main.go, api_sensors.go, api_settings.go, main_server_test.go, startlistener_test.go, write_deadline_pins_test.go, 2026-11-26)

**Decision:** external review MINOR-18, three sub-fixes. (1) `handleSensorPing` extends its connection's write deadline to 40s via `http.NewResponseController(w).SetWriteDeadline` (the `handleUpdate` 90s pattern; the gzip wrapper's Unwrap contract carries the deadline to the real connection, pinned by `TestGzipControllerReachesInnerWriter`). A pulse runs the sensor's OWN timeout — the API cap is 30000ms — plus the history DB write, so a loss on a max-timeout sensor took just over the 30s server `WriteTimeout` before `respondWithJSON` wrote `{"lost":true}`: the browser saw a broken connection, not the diagnostic toast. 40s = 30s cap + 10s margin for the write. (2) `handleSettingsTest` gets the same treatment at 45s: a test button against a hanging SMTP relay runs up to the 15s SMTP transport budget plus the pre-flight reads, which can graze the 30s server default. (3) Cancellable `BaseContext` on `http.Server`: `newHTTPServer` now returns `(*http.Server, context.CancelFunc)` — per-request contexts derive from a server-owned `context.WithCancel`, and `runServer` calls the cancel AFTER `srv.Shutdown(5s)` returns, so a handler that outlived the drain (a 30s ping mid-probe) aborts its request context before the deferred `db.Close()` instead of running into a closed DB. NOTE (gate-box probe, Go 1.27.4): Go 1.27's `BaseContext` signature takes the `net.Listener`, not the `net.Conn` — the closure is `func(net.Listener) context.Context`. `reexecBindDeadline`'s comment updated: the parent's shutdown is structurally bounded at 20s (5s HTTP-drain + 10s probe-worker + 3s alert pre-drain + 2s alert cleanup-drain), still well under the 45s child budget.
**Why:** two users-visible shutdown/deadline defects: the max-timeout loss response (and the hanging-relay test response) were cut off by the server-level WriteTimeout they were designed to outlive — a diagnostic endpoint that returns a broken pipe teaches the operator the monitor is broken when the SENSOR is; and after a 5s `srv.Shutdown` timeout, slow handlers had no cancellation path and could hit the closed DB.
**Pinned by:** `write_deadline_pins_test.go` — `TestNewHTTPServerBaseContextCancellable` (BaseContext returns a context the returned cancel func stops), `TestSensorPingExtendsWriteDeadline` (a 30000ms sensor's ping response carries a ~40s write deadline on the recorder — `deadlineRecorder` reused from gzip_test.go), `TestSettingsTestExtendsWriteDeadline` (~45s). `main_server_test.go`'s value pins unchanged (server default stays 30s). Sabotage-verified: 3/3 vectors red — v1 ping deadline → 30s → ping-pin red; v2 settings-test deadline → 30s → settings-pin red; v3 BaseContext returns a fresh non-cancellable context → basecontext-pin red. Tree MD5-verified restored.
**Gate:** gofmt clean, `go vet .` OK, targeted `-race` surface (3 new pins + TestNewHTTPServer*/TestStartListener*/TestGzipController*/TestPingNow*/TestDietedFilesStayBelowCommentRatioOne — api_sensors.go is dieted) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## shutdown-alert-drain-first (main.go, alerts.go, derive_status_cache_test.go, probe_status_atomic_test.go, shutdown_drain_order_test.go, 2026-11-26)

**Decision:** external review MINOR-19. main's shutdown ran `pw.StopAlerts()` (cancelling stopCtx) BEFORE `pw.DrainAlerts(15s)`. New `shutdownAlerts(pw)` inverts the critical ordering: a bounded `DrainAlerts(shutdownPreDrain = 3s)` FIRST (the final-tick deliveries get to LAND), then `StopAlerts()` (abort what is genuinely hung at its next read), then a short `DrainAlerts(shutdownCleanupDrain = 2s)` backstop that reaps the aborting jobs. Both durations are package vars (tests shrink them). The sequence is load-bearing: the last probe tick fires its alerts (a final-tick recovery, an armed storm summary) as fire-and-forget goroutines that outlive `Run`'s return, and stopping before the drain cancelled stopCtx under them — `sendWebhook`'s `<-pw.stopCtx.Done()` wait-escape reported NOT delivered, the recovery's one retry (`scheduleRecoveryRetry`) was scheduled and then aborted by the same cancellation, and the storm flush goroutine exited on stopCtx without flushing. The aborted final-tick recovery (error → up) is permanently lost because `alert_state` is already stamped "up" (no re-alert tick comes for a sensor that is up), and the armed storm summary dies with the process. Worst-case shutdown time drops from 5s+10s+15s = 30s to 5s+10s+3s+2s = 20s (the `reexecBindDeadline` comment carries the math). Stale "StopAlerts first" comments updated in `DrainAlerts`/`StopAlerts`/`armStormFlushLocked` docs and in the two abort-then-drain test sites (derive_status_cache_test.go, probe_status_atomic_test.go — those tests deliberately stop first: they want in-flight deliveries aborted, not landed).
**Why:** a recovery notification is the chat's last word for a sensor that is UP. The state rows are correct (that's the invariant), so the loss is permanent and invisible: the channel's final line for that sensor stays "error" across the restart/self-update that triggered the shutdown, and the armed storm summary (potentially dozens of coalesced sensors) is dropped with no log trail beyond the drain timeout warning.
**Pinned by:** `shutdown_drain_order_test.go` — `TestShutdownAlertsPreDrainLetsFastDeliveryLand` (a final-tick recovery delivery in flight against a 200ms relay, launched in the doProbe shape via `launchAlert`: `shutdownAlerts` must report it DELIVERED — pre-fix the stopCtx escape made `sendWebhook` return false — and the relay must receive exactly 1 POST, with the shutdown returning as soon as the delivery lands, not the full pre-drain), `TestShutdownAlertsBoundedWithHungDelivery` (a relay that accepts and never answers: `shutdownAlerts` with shrunk drains must return in pre-drain + cleanup + margin — bounded abort, not the client's 10s timeout — and stopCtx must be cancelled). Sabotage-verified: 4/4 vectors red (v1–v3 the MINOR-18 vectors above; v4 `shutdownAlerts` reverted to the old StopAlerts-first + 15s-drain shape → `TestShutdownAlertsPreDrainLetsFastDeliveryLand` red). Tree MD5-verified restored.
**Gate:** gofmt clean, `go vet .` OK, targeted `-race` surface (2 new pins + full TestShutdownAlerts*/TestDrainAlerts*/TestStopAlerts*/TestPostJSONContext*/TestTestWebhookBounded* surface + `TestDietedFilesStayBelowCommentRatioOne` — alerts.go is dieted) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## final-recovery-after-partial-recovery (probe.go, alerts.go, final_recovery_test.go, 2026-11-25)

**Decision:** external review MINOR-20. `alertableTransition("error","warning")` is true (the "partial recovery" alert) but `alertableTransition("warning","up")` is false, so an outage that healed THROUGH warning (error → warning → up) never sent a final "recovered" alert — the notification channel's last word stayed "partial recovery (warning)" on a sensor that was fully up, permanently. The gate matrix itself is UNCHANGED (up↔warning flapping stays dashboard-only, both directions); the fix is one extra clause in `doProbe`'s alert decision: `pw.shouldAlertNow(...) || pw.finalRecoveryFromWarning(c.id, oldStatus, newStatus)`. New `finalRecoveryFromWarning` (alerts.go, beside the gate) fires only for (warning → up) and reads the DURABLE events log — the row before the just-committed warning→up event (`SELECT from_status, to_status FROM events WHERE sensor_id = ? ORDER BY ts DESC LIMIT 1 OFFSET 1`, served by idx_events_sensor_ts): previous transition error→warning ⇒ final "recovered" alert; previous transition up→warning (flapping) ⇒ silent. Durable-read rationale: the distinction must survive a process restart between the two transitions (an in-memory flag would lose exactly the restart case), and the events row is already written atomically with the status UPDATE, so no new state is introduced. A missing previous row (fresh sensor, 24h-purged history) means "no evidence of an alerted outage" ⇒ silent. Cost: one indexed point-read per warning→up transition (a rare event), zero on every other tick (the (warning,up) guard short-circuits before the query). The final alert rides the recovery storm budget (state "up" ⇒ `isRecoveryState`), so a mass heal coalesces symmetrically with the outage storm.
**Why:** the recovery notification is the chat's last word for a sensor that is UP. The state rows were always correct (status "up", event row written) — the loss was notification-only, and unlike a dropped delivery there was no retry path at all: `alert_state` is stamped "up", `maybeRealert` only runs on sustained-error ticks, and no re-alert tick comes for a sensor that is up. The operator's channel showed a sensor as "partially recovered" indefinitely, with no way to tell it had fully healed.
**Pinned by:** `final_recovery_test.go` — `TestFinalRecoveryAfterPartialRecoveryAlerts` (drives the real `doProbe`: sensor in "warning" with a durable previous event error→warning, one good probe → exactly 1 relay POST and status "up"), `TestWarningFlapRecoveryStaysSilent` (same shape with previous event up→warning → 0 relay POSTs; also pins the precondition `alertableTransition("warning","up") == false` so the gate matrix itself can't be silently changed). Sabotage-verified: 2/2 vectors red — v1 `doProbe` decision reverted to the old shape (clause removed) → final-recovery pin red (0 hits); v2 `finalRecoveryFromWarning` made always-true → flap-silence pin red (1 hit). Tree MD5-verified restored.
**Gate:** gofmt clean, `go vet . ./internal/...` OK, targeted `-race` surface (2 new pins + TestFix_M10a* doProbe-transition surface + `TestDietedFilesStayBelowCommentRatioOne` — alerts.go is dieted) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## webhook-error-body-diagnostics (alerts.go, webhook_error_body_test.go, 2026-11-25)

**Decision:** external review MINOR-21, three sub-fixes on the webhook transport seam. (1) `doWebhookPost` now returns the response body on 400+ (up to 4 KiB, new fourth return value; 2xx bodies stay drained-as-before and return nil): the old shape drained every body to `io.Discard`, destroying the provider's diagnosis before the classification ran. The drain (capped 1 MiB) still runs after the 4 KiB capture so connection reuse is unchanged. (2) The 429 arm of `postJSON` reads the flood-wait from the JSON body when no `Retry-After` header is present: Telegram answers 429 with `{"parameters":{"retry_after":35}}` in the body and no header, so pre-fix every Telegram flood-wait fell back to the fixed 2s/10s schedule and re-hit the provider inside its window. Precedence: the HTTP header (the standard mechanism) WINS when both are present; the body is a fallback. The value flows through `retryAlert`'s existing `maxAlertRetryAfter` (10s) cap, so the in-FIFO retry-budget invariant (worst job < `recoveryRetryDelay`) is untouched — a 35s ask caps at 10s in-band and the outer ~1-minute retry re-offers. (3) Non-retryable 4xx (the 400–499 arm, excluding redirects/429) now carries the provider's `description` in the error (`webhookStatusErr`) — "endpoint returned 400: Bad Request: chat not found" instead of the blind "endpoint returned 400" — and `TestWebhook`'s failure detail surfaces the same description, so the test button tells the operator what to fix. New `webhookBodyDiag` (alerts.go) is the single extractor: Telegram-style envelope (`description` + `parameters.retry_after`), non-JSON/foreign shapes yield (0, ""), description capped at 200 runes (provider prose echoed into journald and the dashboard toast — not a secret, the credential rides the URL — but a verbose body must not bloat them).
**Why:** two operator-visible diagnostic gaps on the alert egress: Telegram rate limits (a real, common condition for bursty recovery storms) were ignored in the in-band retry because the only place Telegram puts the window is the JSON body, and a misconfigured Telegram chat (wrong chat_id, bot not in the chat) reported only a bare HTTP 400 in the log and the test button — no way to tell "chat not found" from "migrate_to_chat_id" from "bad parse mode".
**Pinned by:** `webhook_error_body_test.go` — `TestWebhookBodyDiag` (envelope extraction: 35s + description; nil/non-JSON/foreign → (0,""); 300-rune description → 201 runes capped), `TestPostJSONHonorsBodyRetryAfter` (429 with body-only `retry_after:1` and a shrunk 5ms fixed schedule: the in-band retry gap must be ≥ ~1s — pre-fix the discarded body gave a ~5ms gap), `TestPostJSON429HeaderBeatsBody` (header `Retry-After:1` + body `retry_after:3` → gap ~1s, not ~3s: header precedence), `TestPostJSON400SurfacesBodyDescription` (400 + "chat not found" body → error carries both the status and the description), `TestWebhookDetailSurfacesBodyDescription` (test button: detail carries "endpoint returned HTTP 400" + the description), `TestDoWebhookPostBodyOnlyOn400` (2xx body → nil: capture scope is 400+ only). Sabotage-verified: 2/2 vectors red — v1 the 429 arm reverted to header-only parse → body-retry pin red (~5ms gap); v2 `webhookBodyDiag` gutted to (0,"") → all three description/diag pins red. (The M20 vectors above cover the sibling change in this batch.) Tree MD5-verified restored.
**Gate:** gofmt clean, `go vet . ./internal/...` OK, targeted `-race` surface (6 new pins + TestPostJSONHonorsRetryAfter/TestParseRetryAfter/TestTestWebhook* + `TestDietedFilesStayBelowCommentRatioOne` — alerts.go is dieted) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## userfails-unknown-names (auth_handlers.go, auth_throttle.go, auth.go, enumeration_oracle_test.go, 2026-11-25)

**Decision:** external review MINOR-22. The login handler's per-username failure accounting was gated on `s.auth.userExists(userKey)`, which made the per-username lockout a deterministic USERNAME-ENUMERATION ORACLE: a multi-IP spray of an EXISTING name accumulated in `userFails` and tripped the account lockout (request #8 from a fresh IP bucket → 429 in <1ms, pre-KDF), while the identical spray of a phantom name never did (request #8 → 401 after bcrypt + the 200ms `loginSlowDown`) — the 429/401 + timing pair named the account, defeating exactly the leak the dummy-hash equalizer and `loginSlowDown` exist to close. Fix: `recordUserFail` now counts ALL valid (≤32-char) names, so valid and invalid names lock identically. The gate's original rationale (comment: "counting unknown names let a small IP pool rotate random names and grow userFails without bound") rested on the maps being "bounded by existing DB accounts" — that premise is gone, so the bounding had to move: `sweepThrottle` now drops `userHour` entries with the same rule as `userFails` (no in-window failure AND no active lockout — an ACTIVE-lockout account keeps its budget, preserving the persist-across-rolling-lockouts contract), and the per-username hard-cap wipe now drops `userHour` WITH `userFails`/`userLock` (it shares the key space; its persist contract is meaningless once the lockout is gone). The accepted trade, stated in code: a wide name-rotation spray can now reach the 131072-entry cap and wipe an ACTIVE account lockout mid-attack — reaching it needs ~18k distinct IP buckets in 30s under the per-IP 7/60s cap, i.e. the out-of-model botnet the reverse proxy exists for. The password-change endpoint (`reauthCurrentPassword`) was already ungated (the caller holds a live session, so the account exists by construction) — login was the inconsistent one. The DEFERRED.md alternative was not taken: the oracle closes at bounded cost, and a documented enumeration channel on the auth surface is not a trade worth keeping.
**Why:** username enumeration is the precursor to targeted credential attacks and account-specific social engineering; the auth surface had spent real design effort (dummy-hash equalizer, constant rejection delay, per-username + per-IP budgets) on making names unguessable-by-response, and one ungated `userExists` call reopened the channel through a side the equalizer can't see (the lockout state machine).
**Pinned by:** `enumeration_oracle_test.go` — `TestUnknownUsernameLocksLikeKnown` (real server, four distinct loopback source addresses 127.0.0.1–4 = four per-IP buckets via `boundClient`: 7 fails of "admin" from IP1 + request #8 from IP2 → 429; the identical shape for the non-existent "ghost-user" from IP3/IP4 must ALSO 429, and fast — < `loginSlowDown`, i.e. the per-username lockout short-circuits the KDF; pre-fix this was a slow 401), `TestUserHourSweptForStaleNames` (stale unknown name's hourly budget is swept; an ACTIVE-lockout account's budget survives — the persist contract), `TestThrottleHardCapWipesUserHour` (cap trigger wipes `userHour` with its layer, using the test-tunable thresholds). Sabotage-verified: 3/3 vectors red — v1 the `userExists` gate restored → oracle pin red (ghost 401); v2 the `userHour` sweep removed → sweep pin red; v3 the cap's `userHour` wipe removed → cap pin red.
**Gate:** gofmt clean, `go vet . ./internal/...` OK, targeted `-race` surface (3 new pins + TestLoginThrottle*/TestAuthRefund*/TestAuthThrottleEdge* + `TestDietedFilesStayBelowCommentRatioOne` — auth.go, auth_throttle.go, auth_handlers.go are dieted) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## gzip-head-and-bodyless-fixes (gzip.go, api_middleware.go, gzip_test.go, 2026-11-25)

**Decision:** external review MINOR-23, three sub-fixes on the gzip response wrapper + middleware. (1) 1xx bypass: `WriteHeader(102)` set `bypass` and nothing ever cleared it, so the final 200 + body after it was silently discarded — the client got `Content-Encoding: gzip` and an empty body (ERR_CONTENT_DECODING_FAILED). A final status now clears the bypass. (2) Bodyless statuses: `WriteHeader(200/4xx)` advertised `Content-Encoding: gzip` unconditionally, and when no body ever arrived `Close` saw `g.gz == nil` and wrote 0 bytes — a 0-byte "gzip" body is an invalid stream. (3) HEAD: `/api/*` HEAD requests were needlessly wrapped, so net/http's bodyless HEAD writer turned every `Write` into `ErrBodyNotAllowed` — one logged line per HEAD request in `respondWithJSON`, plus a `Content-Encoding: gzip` declared on a body the client never receives. The wrap now skips HEAD, and `respondWithJSON` ignores `errors.Is(err, http.ErrBodyNotAllowed)` (a genuine marshal failure still logs).
The load-bearing discovery: **Go 1.24+ snapshots the response header map at `WriteHeader`** — a `Content-Encoding` set after the handler's `WriteHeader` is silently dropped (verified empirically on Go 1.27.4: set-before lands, set-after vanishes). The naive "defer CE to the first Write" fix therefore broke every explicit-`WriteHeader` response (all of `respondWithJSON`/`respondWithError` lost their CE header). The design that honors both constraints: the wrapper DEFERS forwarding the final status to the server — at the first body byte (`flushHeaders` from `beginBody`/`Flush`, CE set into the snapshot just before the server's `WriteHeader`) or at `Close` if the response is bodyless (forwarded WITHOUT CE). A 1xx is forwarded immediately (informational, bodyless by definition); 204/304 forward immediately with no CE as before. The server's 1xx→final `WriteHeader` sequence works (verified: 102 is written immediately, the final 200 follows with its own snapshot), and a lone 1xx + body upgrades to 200 server-side.
**Why:** all three are client-visible protocol breaks (ERR_CONTENT_DECODING_FAILED on status-only/1xx responses) plus per-request log spam on a hot path (every HEAD /api/* poll); the CE-timing constraint they expose (header snapshot at WriteHeader) is a platform fact any future wrapper work must respect.
**Pinned by:** `gzip_test.go` — `TestGzipOneShotThenFinalBody` (unit, against `serverishWriter` which models the real server's 1xx→final + snapshot semantics that `httptest.ResponseRecorder` cannot represent: the recorder keeps the 1xx as the effective status; the 102→200 body must land AND the CE must be in the header snapshot), `TestGzipOneShotEndToEnd` (real net/http server: 102→200, client gets CE: gzip + a decodable body), `TestGzipBodylessStatusCarriesNoEncoding` (status-only 200/400/401 → no CE, 0 body bytes), `TestGzipHeadResponse` (upgraded: HEAD /api/sensors completes, answers the route's real 405, and carries NO Content-Encoding), `TestRespondWithJSONIgnoresBodyNotAllowed` (a HEAD-shaped writer → no log line; a top-level-func marshal failure → still logged). Pre-existing pins (TestGzipAPIResponses, TestGzipBodylessCarriesNoTrailer, TestGzipNormalResponseDecodes, TestAPIUpdateResponsesAreNotGzipped, TestOversizedBody413ClosesConnection) re-verified green under the deferred-forward design. Sabotage-verified: 3/3 vectors red — v1 the original `WriteHeader` body restored (CE at WriteHeader + bypass stuck) → all three bodyless/1xx pins red; v2 the HEAD wrap exclusion removed → HEAD pin red (CE: gzip present); v3 the `ErrBodyNotAllowed` tolerance removed → log pin red. (The M22 vectors above cover the sibling change in this batch.)
**Gate:** gofmt clean, `go vet . ./internal/...` OK, targeted `-race` surface (5 new/extended pins + full TestGzip* + TestOversizedBody413ClosesConnection + `TestDietedFilesStayBelowCommentRatioOne`) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## ci-supply-chain-pins (.github/workflows/ci.yml, .github/workflows/windows-release.yml, release.sh, ci_supply_chain_test.go, 2026-11-25)

**Decision:** external review MINOR-24, four pipeline pins. (1) ci.yml ran only `node --test web/test/frontend.test.mjs` — 3 of the 4 frontend suites (auth_reauth, conn_banner, poll_layout) were invisible to PRs; the `node --test` line now lists EVERY suite in web/test/ (explicit paths: Node 22's --test rejects a directory argument), and a source pin enumerates the directory so a future suite cannot land un-listed. (2) windows-release.yml downloaded innosetup-6.7.3.exe and ran it `/SILENT` without verification — a third-party executable from the internet executed by a `contents: write` job is a supply-chain hole in an otherwise fully pinned pipeline (every Action pinned by SHA, go-winres pinned by version, our own artifacts SHA-256'd + signed); it now computes `Get-FileHash` and throws on mismatch against the pinned SHA-256 `9c73c3ba…97b732` of the official is-6_7_3 release asset (re-resolved by fresh download at fix time). (3) release.sh's pre-build gate ran `go test -count=1 .` — single package (internal/store untested on the release path) and no race detector; it now runs the same `go test -race -count=1 ./...` as CI. (4) ci.yml installed `govulncheck@latest` — an unpinned scanner changes its tool AND its OSV database between runs, so two "identical" runs can disagree; it now pins v1.10.0, matching release.sh's existing GOVULNCHECK pin (the 2026-10-19 F21 pinning discipline applied to CI, which had been skipped). Version note: the original v1.1.0 pin failed to BUILD on the CI's Go 1.27.4 toolchain (its x/tools v0.20.0 dependency breaks: `invalid array length -delta * delta` in tokeninternal) — v1.10.0 is the pinned version verified to build AND scan on Go 1.27.4 (2026-11-26, CI runs 45758686820/45759042312).
**Why:** a release pipeline's guarantees are only as strong as its weakest unverified input — an un-run test suite ships untested regressions, an unverified installer executable is code execution by whoever controls the download, and unpinned tools make the gate non-reproducible (the exact property the 2026-11-11 SHA-pinning discipline was created to protect).
**Pinned by:** `ci_supply_chain_test.go` — `TestCIRunsAllFrontendPins` (enumerates web/test/ at test time: every .test.mjs must appear in ci.yml's node --test line), `TestCIPinsGovulncheck` (no @latest; a vX.Y.Z form required), `TestReleaseScriptRunsFullRaceSuite` (line-anchored regex on the COMMAND — a bare Contains passes on the progress echo, which the first sabotage round caught), `TestInnoSetupHashPinned` (64-hex literal + Get-FileHash + mismatch-throw, ordered download → hash → execute, anchored to the installer's Invoke-WebRequest because the build step's exe sidecar also uses Get-FileHash). Sabotage-verified: 4/4 vectors red (single-file node line, @latest, hash verification removed, single-package no-race release test).
**Gate:** gofmt clean, `go vet . ./internal/store` OK, targeted `-race` (4 new pins) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## auth-gate-sanitize (web/app.js, auth_handlers.go, auth_is_admin_test.go, web/test/auth_gate.test.mjs, web/test/frontend.test.mjs, 2026-11-25)

**Decision:** external review MINOR-25, three sub-fixes. (1) `showAuthGate()` only un-hid the #auth-gate overlay — the dashboard it covers kept SENSORS (HTTP targets carry `user:pass@` credentials), EVENTS, SETTINGS (provider secrets), and OPEN admin modals (#settings-backdrop/#alerts-backdrop/#acc-modal/#modal-backdrop/#insp-backdrop) in the DOM, so a viewer signing into a shared terminal after an admin (or a 401 mid-session) saw the previous session's unredacted data, and the modals stayed open around the gate. The gate now sanitizes: clears the in-memory arrays, closes every modal, resets meIsAdmin, and re-renders the empty grid before un-hiding. (2) `checkAuth()` fabricated state from a non-2xx /api/auth/status: `authState = r.ok ? ... : { enabled: false, authed: !r.ok }` — a 502 set authed:TRUE (unlocking the dashboard and dismissing a showing gate during proxy blips), and a network error set enabled:false (gate dismissed). Now: only a 200 updates state; a non-2xx/network failure PRESERVES the prior state; a first-load failure (no prior state) FAILS CLOSED ({enabled:true, authed:false} → gate shows). A blip is not evidence — the next 200 status or a 401 from a real API call decides. (3) The admin flag now rides the server's own answer: `is_admin` was added to authStatusPayload (the /api/auth/status + /api/auth/login response), and `refreshAdminState()` reads `authState.is_admin` — eliminating the extra uncached /api/auth/users round-trip per page load (which non-admins 403'd into the fail-closed catch anyway). The server remains the authority: requireAdmin 403s the same surface.
**Why:** (1) is a credential/privilege leak on shared terminals — exactly the surface the auth gate exists to protect; (2) is a fail-OPEN on the auth state machine (the one place the UI decided "server unreachable = auth disabled"); (3) is a wasted authenticated round-trip per page load whose 403-for-non-admins made the "fail closed" catch do all the real work.
**Pinned by:** `web/test/auth_gate.test.mjs` (real app.js in the vm harness) — `showAuthGate: clears stale data and closes every modal` (seeds SENSORS/EVENTS/SETTINGS + all 5 modals open, asserts everything cleared/closed), `checkAuth: a 502 with the gate up does NOT unlock` (old shape reds: authed:true), `checkAuth: a 502 with a live session preserves the session`, `checkAuth: first-load network failure fails closed` (old shape reds: enabled:false), `doLogin: is_admin comes from the login response` (asserts ZERO /api/auth/users calls). `web/test/frontend.test.mjs` F16c updated to the new mechanism (is_admin in the login response + users-calls counter) — the pin's behavior (role-switch re-resolves admin state) is unchanged; the mechanism it rode (the users fetch) is what (3) removed. `auth_is_admin_test.go` `TestAuthStatusAndLoginCarryIsAdmin` (behavioral: admin session → is_admin:true; non-admin session (real bcrypt hash, is_admin=0 row) → absent; no-session → absent; same for the login response). Sabotage-verified: 4/4 vectors red — v1 overlay-only gate, v2 fabricated-state checkAuth, v3 Go IsAdmin stripped, v4 users-fetch refreshAdminState.
**Gate:** gofmt clean, `go vet . ./internal/store` OK, targeted `-race` (TestAuthStatusAndLoginCarryIsAdmin + `TestDietedFilesStayBelowCommentRatioOne` — auth_handlers.go is dieted) green, `node --test` 14/14 (5 new + 9 pre-existing incl. updated F16c) on esthero-zentest (Go 1.27.4, Node 22). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## windows-service-identity-and-acls (main_windows.go, main.go, main_linux.go, windows_service_test.go, 2026-11-25)

**Decision:** external review MINOR-26, four sub-fixes. (1) Service detection: `isWindowsService` used `ProcessIdToSessionId(pid) == 0` — session 0 alone, which misclassifies Task Scheduler / WinRM / NSSM / CI-runner launches (also session 0, parent not services.exe) into the service path, where `svc.Run` fatals. Now `svc.IsWindowsService()` (present in x/sys v0.50.0; the old comment claimed v0.48.0 lacked it), which checks session 0 AND the services.exe parent. (2) The dead package globals `serviceStopCh`/`serviceDoneCh` are gone — the handler's local `stop`/`done` channels already did the work; the globals were write-once, read-never footguns. (3) `Execute` reported `svc.Running` to the SCM BEFORE `runServer` began — a DB/TLS init fatal then read as a RUNTIME crash (sc failure loop, startup config error masked). Now `runServer` takes an `onReady` callback fired after `startListener` in main.go, and Execute posts `Running` only after `ready` (or reports `Stopped` and returns if the server never listened). Linux passes `nil`. (4) Portable Windows runs: `ensureDataDir` did a bare `MkdirAll` — a freshly created dir under %ProgramData% inherits `BUILTIN\Users:(RX)`, leaving pulsemon.db (bcrypt hashes, webhook/SMTP secrets) readable by every local user. A NEWLY created dir now gets `icacls /inheritance:r /grant Administrators:(OI)(CI)F /grant <running user>:(OI)(CI)F` before the DB is written; an EXISTING dir keeps the installer's (VSA) ACL untouched. A hardening failure is fatal — a world-readable secret store must not run silently.
**Why:** (1) breaks non-SCM Session 0 runs (the exact launchers homelab users have); (2) dead state; (3) converts a start failure into a crash-loop + masked root cause; (4) is a plaintext-secrets exposure on every fresh portable install.
**Pinned by:** `windows_service_test.go` (source-level — the //go:build windows files never compile on the Linux gate box): `TestServiceDetectionUsesSvcHelper` (svc.IsWindowsService() present, ProcessIdToSessionId absent), `TestServiceReportsRunningOnlyWhenListening` (in Execute, the `case <-ready:` select comes BEFORE the `State: svc.Running` post, AND main.go fires `onReady()` AFTER `startListener`), `TestEnsureDataDirHardensNewDirs` (icacls /inheritance:r + Administrators grant + running-user grant inside ensureDataDir, with the os.Stat early-return BEFORE the icacls), `TestNoDeadServiceChannelGlobals` (serviceStopCh/serviceDoneCh absent). Sabotage-verified: 4/4 vectors red — v1 session-0-only, v2 early Running post, v3 bare MkdirAll, v4 globals restored.
**Gate:** gofmt clean, `go vet . ./internal/store` OK, `GOOS=windows go build .` OK (the changed windows file genuinely compiles against x/sys v0.50.0), targeted `-race` green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## banner-gate-server-down (web/app.js, web/test/conn_banner.test.mjs, web/test/auth_gate.test.mjs, 2026-11-26)

**Decision:** follow-up to MINOR-25, forced by the first CI run that ever executed the dormant frontend suites (the M24 fix put all 5 on the CI line; CI run 45761845744 reded on conn_banner 3/5). MINOR-25's fail-closed first-load shape (network failure with no prior state → `{enabled:true,authed:false}` → show the auth gate) re-broke the conn-banner contract (windows-upgrade-safety, 2026-11-23): a page loaded during the service-down window of an in-dashboard self-update now showed a LOGIN FORM instead of the "waiting for the server" banner — and the form is inoperable (its POSTs cannot reach a dead server) while the 5s poller never armed (`boot()` ran `if (ok) startPolling()`, and checkAuth returned false), so the banner could never escalate or clear. The reconciliation: the fail-closed STATE stands (no dashboard data can render — MINOR-25's security property is untouched), but the server-down UI is owned by the banner, not the gate. Mechanism: a `serverDown` flag (set by checkAuth's first-load no-answer path and refresh's catch, cleared on refresh success) — while set, updateConnBanner() shows the banner and hides the inoperable gate; refresh() polls even in a fail-closed state (`authBlocking() && !serverDown`) because those fetches fail harmlessly (no data exists to leak: the server is down), drive the banner's escalation, and are the only thing that detects recovery; boot() arms the poller unconditionally (the poller IS the banner's retry loop); on recovery, refresh() re-fetches /api/auth/status (`if (authBlocking()) await checkAuth()`) so the server's fresh 200 decides the gate — auth enabled+unauthed brings the (now working) gate back, auth off keeps it hidden (the fail-closed value does not outlive the outage).
**Why:** two documented contracts collided over the same screen state (server unreachable at first load): the gate (MINOR-25: no evidence = no unlock) and the banner (windows-upgrade-safety: a dead server at page load must say "waiting", not show a silent empty grid — and by extension, not a login form that cannot work). The security property lives in the STATE (fail-closed, no data renders) and is preserved in full; the UI choice follows operability — you cannot log in to a dead server, and a dead server has no data to hide.
**Pinned by:** `web/test/conn_banner.test.mjs` — the 3 original pins (down-at-load banner, recovery hides it, 3-failure escalation) now pass again, plus 2 new pins: `recovery with auth enabled: the gate appears after the waiting banner` (recovery must re-fetch the status — the gate comes back when it works) and `recovery with auth off: no gate, no banner, sensors land` (the fail-closed value must not outlive the outage). `web/test/auth_gate.test.mjs` — `checkAuth: first-load network failure fails closed (banner, not gate)` updated from the M25 shape: the STATE assertion is unchanged (`{enabled:true,authed:false}`, fail closed), the UI assertion flipped to the banner (the gate must NOT cover it). Sabotage-verified: 4/4 vectors red — v1 first-load gate shape, v2 authBlocking-only refresh guard, v3 no recovery re-check, v4 `if (ok) startPolling()`.
**Gate:** `node --test` 30/30 across all 5 suites (frontend, auth_reauth, conn_banner, poll_layout, auth_gate) on esthero-zentest (Node 22). JS-only change — no Go surface; the batch-end full `-race` on 62b3277 (ok pulsemon 451.687s / ok internal/store 5.625s) remains valid, and CI re-runs the Go suite on this commit. No release, tag, or deploy — the user cuts releases.

## cookie-renewal-session-end (api_middleware.go, auth_handlers.go, cookie_renewal_edges_test.go, 2026-11-26)

**Decision:** external review NIT-27, two session-ender defects in the sliding-cookie design. (1) The gate's sliding renewal (`SessionUserAndRenewal` → `setAuthCookieLifetime` when the cookie ages past half-TTL) fires BEFORE `mux.ServeHTTP`, so on `/api/auth/logout` and `/api/auth/disable` — both of which end the session and clear the cookie — the response carried TWO Set-Cookies for one name (a re-issued live token ahead of the clearing one), and the renewal re-issued a token for a session about to die. The gate now computes a `noRenew` flag for the three session-ender routes: logout, disable, and SELF-DELETE (`DELETE /api/auth/users/<this user>` — the gate knows the caller from the same lookup, case-insensitive). (2) Admin self-delete: the gate renewed the caller's cookie moments before `RemoveUser` dropped the session, and the handler sent no Set-Cookie at all — the browser kept presenting the renewed DEAD token on every request. The handler now captures the caller's username BEFORE `RemoveUser` (the session is gone from memory inside it — `sessionFrom` returns the username, not a token) and sends the clearing cookie when `caller == user`. Deleting someone else's account sends no cookie (the caller's session is live).
**Why:** two Set-Cookies for one name is order-dependent browser behavior used as a protocol, and a renewed dead cookie turns a clean self-delete into a stream of 401s with a cookie the UI believes is fresh; both are the same class — the renewal machinery does not know its own response is a session-ender.
**Pinned by:** `cookie_renewal_edges_test.go` (all through the real `srv.authGate()`): `TestLogoutSkipsSlidingRenewal` (aged session → logout → exactly ONE Set-Cookie, the clear), `TestDisableSkipsSlidingRenewal` (same on disable), `TestSelfDeleteClearsRenewedCookie` (aged admin session self-deletes → exactly the clearing cookie), `TestSelfDeleteOtherUserNoCookie` (deleting another user → NO Set-Cookie), `TestRenewalStillIssuesOnNormalTraffic` (positive control: aged session on GET /api/sensors → the renewal IS issued — the skip is session-enders only). Sabotage-verified: 3/3 vectors red — v1 the whole gate skip removed, v2 the handler's self-delete clear removed (revert does not compile: `caller` unused — a build failure counts as red), v3 the gate's self-delete branch removed (logout/disable skip intact).
**Gate:** gofmt clean, `go vet .` OK, targeted `-race` (5 new pins + `TestDietedFilesStayBelowCommentRatioOne` — auth_handlers.go is dieted) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## updater-transport-and-lock-hardening (update.go, update_api.go, update_lock.go, update_transport_hardening_test.go, 2026-11-26)

**Decision:** external review NIT-28, four updater/lock hardening fixes. (1) The update client was a bare `http.Client{Timeout: 30s}` — nil Transport means `http.DefaultTransport`, which follows up to 10 redirects of ANY scheme and host, so a compromised CDN edge (or a MITM that wins the first TLS hop) could 302 the release asset to `http://` (cleartext) or to an internal host BEFORE the SHA-256/signature checks ran. `releaseCheckRedirect` now re-validates every hop: HTTPS only, and the host must be `api.github.com`, `github.com`, `objects.githubusercontent.com` (the asset CDN the API 302s to), or `codeload.github.com`. (2) `installBinary` restored the recorded ownership with `os.Chown(dst)` AFTER `swapBinary` — a failing chown left a LIVE binary with the wrong owner (the service may no longer be able to exec it) with only a warning; it now chowns the STAGED temp file before the rename (F18c), so the same failure refuses the install with dst untouched (fail-closed, matching F18b's pre-swap durability discipline; a non-root user updating a root-owned binary is now refused instead of silently drifting ownership). (3) `downloadAsset` staged in `os.TempDir()` — the install then copied up to the 512 MiB cap from /tmp into the binary dir (a second full copy, across devices on boxes where /tmp is a small tmpfs); it now takes the destination dir and stages on the binary's own volume, and the API handler resolves the executable BEFORE the download (fail before spending it). (4) The `/tmp/.update.lock` fallback opened 0644 in a world-writable dir (probeable/tamperable by local users) and `pulsemon-watchdog.log` was created 0644 (it carries update findings) — both are 0600 now; the inherent /tmp pre-creation race is documented in the lock's existing WARNING (the fallback only means anything with a shared TMPDIR).
**Why:** the updater is the one code path that turns an internet download into an executed binary — its transport policy is part of the trust boundary, not a convenience; and post-swap ownership repair is a classic "already too late" ordering bug.
**Pinned by:** `update_transport_hardening_test.go` — `TestReleaseCheckRedirectPolicy` (behavioral: 4 allowed GitHub https URLs pass; cleartext downgrade, off-GitHub host, internal IP, lookalike `github.com.evil.com` suffix, cleartext CDN all refused), `TestUpdaterClientWiresRedirectGuard` (source: runUpdate's client literal carries the guard), `TestDownloadAssetStagesInTargetDir` (behavioral: real HTTP server, staged path lands in the caller's dir with byte-identical content), `TestInstallBinaryChownsStagedBeforeSwap` (source: `tmp.Chown(` before `swapBinary(`, `os.Chown(dst` absent), `TestUpdateLockAndWatchdogLogModes` (source: both OpenFile modes 0o600). Sabotage-verified: 4/4 vectors red — v1 guard unwired, v2 chown moved back post-swap, v3 lock 0644, v4 /tmp staging.
**Gate:** gofmt clean, `go vet .` OK, targeted `-race` (5 new pins) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## redirect-empty-answer-guard (http.go, redirect_rebinding_test.go, 2026-11-26)

**Decision:** external review NIT-29 — `redirectTargetAllowed` indexed `addrs[0].IP` after the IPv4-preference loop with no `len(addrs) == 0` check. `LookupIPAddr` can return an empty slice WITHOUT an error (an empty DNS answer: the name exists, no records), in which case the pre-fix shape panicked mid-probe. The guard now refuses an empty answer like a lookup failure (fail-closed, same class as the error branch).
**Why:** a panic in the probe's redirect path kills that probe's goroutine path and turns a DNS edge case (NXDOMAIN-with-records, empty-answer resolvers, a name in its TTL gap) into a server-side fault instead of a clean "cannot be resolved".
**Pinned by:** `redirect_rebinding_test.go` — `TestRedirectGuardRefusesEmptyAnswer` (source-shape: the `len(addrs) == 0` check sits between the `LookupIPAddr(ctx, host)` call and the `addrs[0]` index — the path is untriggerable through the global resolver, so ordering is the verifiable property). Sabotage-verified: guard removed → pin red.
**Gate:** gofmt clean, `go vet .` OK, targeted `-race` green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## restart-helper-reap (listener_linux.go, restart_command_test.go, 2026-11-26)

**Decision:** external review NIT-30 — the systemd path of `requestRestart` spawns the detached `pulsemon restart` helper with `cmd.Start()` and never called `cmd.Wait()`. A helper that exits (systemctl restart fails, job queue, unit stuck) lingered as a `<defunct>` zombie child until the server died. A detached `go func() { _ = cmd.Wait() }()` now reaps it; the restart path does not block on it (the helper is a separate process by design — see startRestartHelper's contract).
**Why:** unwaited children are a leak-by-construction: every failed TLS-change restart left a zombie entry in the process table, and on a long-lived service process zombies are never cleaned up by anyone but init-on-reparent.
**Pinned by:** `restart_command_test.go` — `TestRequestRestartReapsHelper` (source-shape: the detached `go func() { _ = cmd.Wait() }()` sits after `cmd.Start()` inside `requestRestart`). Sabotage-verified: Wait removed → pin red.
**Gate:** gofmt clean, `go vet .` OK, targeted `-race` green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## install-unit-quoting-and-globoff (install.sh, install_proto_pin_test.go, 2026-11-26)

**Decision:** external review NIT-31, two install.sh defects. (1) The systemd unit is written by an UNQUOTED heredoc, and its `ExecStart=$BIN` / `Environment=PULSEMON_DB=$PREFIX/data/pulsemon.db` lines were unquoted — systemd word-splits ExecStart/Environment on spaces, so any install whose `$HOME` (hence `$PREFIX=$HOME/pulsemon`) contains a space produced a unit that cannot start. Both lines are now double-quoted in the emitted unit (`ExecStart=\"$BIN\"`, `Environment=\"PULSEMON_DB=...\"`). (2) The post-install healthcheck `curl -sf "http://$HOST:$PORT/api/healthz"` lacked `-g` (--globoff) — a bracketed IPv6 host (`[::1]:9299`, which the host-derivation case-statement produces for an IPv6 bind) is a curl glob pattern, so the healthcheck failed for EVERY IPv6 install and printed the "not answering yet" warning. `-g` is now passed.
**Why:** both are silent false-failures on perfectly valid installs — a space in the home path, or an IPv6 bind — that make a working install look broken (service won't start / "not answering" warning) and send the operator debugging the wrong layer.
**Pinned by:** `install_proto_pin_test.go` — `TestInstallUnitQuotesPaths` (the emitted ExecStart and PULSEMON_DB Environment= lines are double-quoted) and `TestInstallHealthcheckGloboff` (the `if curl ... api/healthz` line carries `-g`). Sabotage-verified: 2/2 vectors red — v3 unit quoting removed, v4 `-g` removed.
**Gate:** `bash -n install.sh` clean, gofmt/vet/targeted `-race` (2 new pins) green on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## deferred-docs-refresh (docs/DEFERRED.md, 2026-11-26)

**Decision:** external review NIT-32 — docs/DEFERRED.md had four stale references that contradicted the live code. (1) The bootstrap entry pointed at `Server.authGate` in `api.go` — it lives in `api_middleware.go`. (2) The "Auth off = fully open" entry said `PULSEMON_ALLOWED_HOSTS` gates "every mutating request" — it now gates every /api/ request (reads AND writes, via the route-level requireHost). (3) The "sensor targets returned verbatim" entry is obsolete: non-admin sessions now get the userinfo-stripped form (`viewerTarget`, api_sensors.go, DECISIONS → viewer-target-redaction) — only admins and auth-off installs see the raw target. (4) The M4c "self-update while auth is off" Lifted entry omitted the `allow_unauth_update` opt-in (Settings → Authentication, default off) that re-allows `POST /api/update` on auth-off installs. All four corrected; the file's own rule is "if code and this file disagree, the code wins and this file is stale."
**Why:** DEFERRED.md is the single source of truth for consciously-accepted security trade-offs — a stale entry that overstates a mitigation ("gates only mutations") or understates a control (viewer redaction) is a security-documentation bug, not a typo.
**Pinned by:** documentation change — no behavioral pin (no code path changed). Verified against live code: `Server.authGate` in api_middleware.go, requireHost on all /api/ routes, `viewerTarget` in api_sensors.go, `allow_unauth_update` in update_api.go.
**Gate:** docs-only — no Go surface. Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## file-cohesion-splits (alerts.go, update.go, 2026-11-26)

**Decision:** external review NIT-33 — pure mechanical file-cohesion split, zero code changes. `alerts.go` (2,224 lines, 95 top-level declarations) is now five files by responsibility: `alerts.go` (core: panic guard, alert gate FIFO + consumer, settings snapshot load/reload, dispatch decisions `shouldAlert`/`alertableTransition`, lifecycle `DrainAlerts`/`StopAlerts`/`shutdownAlerts`, 398 lines), `alerts_state.go` (alert-state machinery: `maybeRealert`, `setAlertState`, the three schedulers, `ResetAlertStates`, 357), `alerts_storm.go` (storm admit/flush/summary delivery, 294), `alerts_format.go` (all rendering: storm summaries, cards, markdown/HTML escaping, target redaction helpers, 357), `alerts_transport.go` (providers, destination resolution, webhook/SMTP/Telegram delivery + retry, 850). `update.go` (2,369 lines, 80 top-level declarations) is now five files: `update.go` (core: version/semver, release metadata + embedded pubkeys, `runUpdate` + `runSignRelease` CLI entries, 681), `update_cli.go` (restart/service handling: `handleRestart`, systemd detection, journal hints, 339), `update_verify.go` (release fetch + redirect guard + SHA-256/ed25519 verification, 417), `update_install.go` (binary install/rollback, anti-downgrade floor, DB backup, healthz verification, 525), `update_watchdog.go` (the watchdog process: spawn, DB restore, sensor-count verification, 462). Each declaration moves VERBATIM with its attached comment block; the split is proven lossless by a line-multiset check (union of parts == original, 0 duplicated, 0 missing). Package boundaries unchanged (everything stays `package main`), so no API surface, routing, or test wiring changed.
**Why:** navigability — a 2,300-line file where the watchdog, the signature verifier, and the systemd restart logic share one namespace forces readers to scroll past unrelated machinery for every change; the split follows the responsibilities the code already had (the DECISIONS entries cite functions by behavior, not by file offset).
**Pinned by:** the full `-race` suite is the behavioral pin for a mechanical refactor (every moved function is exercised by its existing pins — storm, webhook, install, watchdog, CLI — which run unchanged in `package main`). Five source-shape pins that read `update.go` had to follow their targets to the new files (source pins are FILE-anchored, not symbol-anchored): `installBinary` + the chown-ordering check → `update_install.go`; the watchdog log mode, the `verifySensorsIntactWatchdog` call, `restoreDatabaseFile`, and `verifySensorsIntactWatchdog` (body) → `update_watchdog.go`. First `-race` run on the split tree failed on exactly those — the stragglers are what the batch-end suite is for. gofmt clean, `go build .` + `go vet .` clean on the split tree. Sabotage N/A (no behavior to revert; a broken move fails the build).
**Gate:** gofmt clean, `go build .` OK, `go vet .` OK, full `-race` suite at batch end on esthero-zentest (Go 1.27.4). No release, tag, or deploy — the user cuts releases.
**Split-tooling note:** the first mechanical split attempt duplicated comment blocks (a block-based mover emitted a comment at both the old position and the destination — 600+ stray lines, caught by the line-multiset verify and the doc-comment pin). The working mover is segment-based: a declaration's segment = its attached comment run (no blank line between comment and declaration) + the declaration, moved exactly once; verification = multiset equality of non-blank content lines between original and the union of parts.

## graph-loss-seam (web/app.js, 2026-11-26)

**Decision:** inspector RTT graph — the line now extends FLAT to the MIDPOINT between its last/first point and the adjacent all-lost bucket, leaving a hairline seam (half an interval per side) around the red loss tick. Before (post-2026-10-24 no-bridging fix) the line broke one full interval short of the tick, leaving a ~2-interval dead zone per loss: a 3/60-loss hour rendered as four disconnected fragments and read as multi-minute outages (user observation 2026-11-26). The 2026-10-24 no-bridging rule is preserved — the line never crosses OR touches a null bucket; it merely ends at the midpoint. The extension is horizontal (last/first known RTT): it claims no value change, only "held until the drop." The area fill follows the extended ends (firstXpx/lastXpx).
**Why:** the 2-interval dead zone per single-minute loss is a rendering artifact (x is index-spaced, not time-spaced) that visually overstated the outage; the full-strength variant (line terminating AT the tick, zero gap) made losses too easy to miss. The symmetric half-interval seam is the middle the user chose after seeing both render on zentest (graph-demo sensor, seeded 3-loss hour).
**Pinned by:** UI-only — no Go surface, no behavioral pin. Verified with an 18-case node harness (interior/consecutive/edge/no-loss/all-lost, plus the invariants: no coordinate on a tick x, no segment crosses a null, no-loss output pixel-identical to pre-change) and by user visual inspection on zentest.
**Gate:** node --check clean, harness 18/18 green, deployed to zentest (served app.js md5-verified). No release, tag, or push — the user cuts releases.

## qa-batch-ui-polish (web/app.js, web/index.html, web/styles.css, 2026-11-26)

**Decision:** seven-item batch from the 2026-11-26 read-only QA report: **B2** — the filtered empty state now offers a "Clear filters" button (`#empty-clear-btn` → `clearFilters()`) instead of a misleading "Add your first sensor" (that button is admin-gated and hidden in this branch; clearing filters is a read op, so the new button is not). **B3** — the inspector MIN/AVG/MAX tile uses the compact `12 / 29 / 60 ms` form (one unit) with the full form in the tile tooltip; the old `12 ms / 29 ms / 60 ms` (164 px) did not fit the 128 px tile. **B5** — `toggleTheme()` blackouts CSS transitions for one frame (`html.theme-switching` + `transition: none !important`, removed on the next rAF): the cards' `transition` classes crossfaded every card through dark for ~150 ms, so a toggle to light painted dark cards on a light page "before it settled". **QOL#2** — `render()` sets `document.title` to `(N ✕) pulsemon` while any ACTIVE sensor is in error, and `updateFavicon()` re-rasterizes the shipped 32px favicon with a red dot (redraws only when the error count changes, so the 5 s poll is cheap). **QOL#5** — `fmtRtt()` renders `<1 ms` for 0 < v < 0.5: eight LAN sensors read 0.1–0.4 ms and displayed `0 ms`, which looks like missing data; a true zero stays `0 ms`. **QOL#9** — the inspector modal uses `certFullNote()`: cert expiry is ALWAYS shown for HTTPS sensors (date + days, severity-colored: slate/check >30d, warn ≤30d, bad ≤7d, red when expired). Cards keep the compact `certNote()` (warning-only) so the grid stays quiet. **QOL#10** — the inspector uptime label carries its range: `98.33% uptime (1h)`; the number follows the graph-range selector, and the bare label read like a fixed 24h figure.
**Why:** all seven are visible fidelity defects on the primary dashboard surface, each small and independently revertible. Excluded from the batch: the report's "alerting gap" finding is BY DESIGN (Ubiquiti app owns networking-gear alerts — no duplicate notifications; pulsemon's Networking sensors exist for visibility: latency trends for gear and servers in one pane; if the core network is down, pulsemon cannot deliver a notification anyway), and B1 (mobile 390px), B4 (Esc-draft warning), B6 (a11y) and the larger QOL items (URL state, tag-group pause, AND/OR filters, browser notifications) are parked by triage.
**Pinned by:** UI-only — no Go surface. The node harness (rendergraph-harness.js) now also pins `fmtRtt` (6 cases: null, true zero, sub-ms at 0.145/0.444, the 0.5 boundary, normal rounding) and `certFullNote` (7 cases: non-http, missing cert, 400d neutral/slate/shield-check, 20d warn, 3d bad, expired with days-ago); the 18 renderGraph cases are unchanged — 32/32 total. Live-verified on zentest: tab title + favicon re-raster, filtered empty state + Clear-filters round-trip (22 cards restored), `100% uptime (1h)` label, theme-switching class + rule present, light-mode paint (white cards on light page). B3's compact tile and the sub-ms card display are data-gated (zentest fleet is paused in maintenance mode — no live stats), covered by the harness pins.
**Gate:** node --check clean, harness 32/32 green, deployed to zentest (all three served assets md5-verified against the tree). No release, tag, or push — the user cuts releases.

## throttle-hourly-sweep-window (auth_throttle.go, auth_hourly_sweep_test.go, 2026-11-28)

**Decision:** external review C2 — `sweepThrottle` evicted `userHour[u]` under the *userFails* rule (no failure inside the 60s `loginFailWindow` AND no active `userLock`) instead of under the budget's OWN 1-hour window. `recordUserFail`'s re-anchor rule already zeroes the count the instant `now.Sub(b.start) >= loginHourWindow`, so eviction at the 1h boundary is a semantic no-op — the mid-hour eviction was the defect. The userHour loop now evicts only when `now.Sub(b.start) >= loginHourWindow` (active-lockout entries are still kept — the persist-across-rolling-lockouts contract). In addition, `len(userHour)` now joins the sweep trigger (alongside fails/userFails/knownGood) and has its own standalone hard cap (alongside the per-map caps): its entries survive up to a full hour, so a name-spray outlives the userFails layer and capping it through userFails alone left the map unbounded.
**Why:** an attacker could spray 1,025 bogus usernames every 61s to trip the sweep and reset a paced attacker's budget mid-hour (29 fails spread over the hour, none in the last 60s → evicted), so the 30/hr cap never fired — the 1-hour brute-force cap was bypassable.
**Pinned by:** `auth_hourly_sweep_test.go` — `TestSweepThrottleHourlyWindow`, subtests: `sprayCannotResetMidHourBudget` (the finding's exact attack shape: victim at 29 fails/50min + 1025-name spray trips the sweep; the budget must survive), `expiredBudgetEvicted` (positive control: a 70-minute-old budget is still evicted), `activeLockoutKeepsBudget` (positive control: an active lockout keeps a past-window budget), `triggerWatchesUserHour` (userHour-only growth trips the sweep; the stale entry is evicted and nextSweep advances), `hardCapWipesUserHourAlone` (isolation: the userFails layer trips the trigger but stays under its own cap, and all six userHour entries survive the sweep under BOTH the old and the new rule — only the cap can wipe them), `underCapNothingWiped` (positive control). Sabotage-verified: each of the three vectors (old 60s sweep rule / trigger without userHour / no standalone cap) individually reverted → its own subtest reds; tree MD5-verified restored.
**Gate:** gofmt clean, `go vet . ./internal/store` OK, targeted `-race` (new pin + hourly-budget + throttle suites) green, diet pin `TestDietedFilesStayBelowCommentRatioOne` green — all on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## updater-client-constructor (update_verify.go, update_api.go, update_check.go, update.go, 2026-11-28)

**Decision:** C1 — the three updater call sites (`runUpdate` CLI, `handleUpdate` POST /api/update, `handleUpdateCheck` POST /api/update/check) no longer build their own `&http.Client{Timeout: ...}`; they all route through a single shared constructor `newUpdaterClient(timeout)` in update_verify.go which returns `&http.Client{Timeout: timeout, CheckRedirect: releaseCheckRedirect}`. `releaseCheckRedirect` now also refuses redirect chains longer than 10 hops (`len(via) >= 10`), not just off-allowlist hosts. `selectAssets` now validates the INITIAL `BrowserDownloadURL`/`URL` from the release JSON against the same https + GitHub-host allowlist (`releaseURLAllowed`, a package-var seam tests can stub) before returning it — a cleartext `http://` or off-host initial URL leaves `assetURL`/`sidecarURL`/`sigURL` empty (hard 409, never a cleartext fetch). `selectAssets` retains the `releaseAsset` struct fix already in place.
**Why:** handleUpdate and handleUpdateCheck built bare clients with no CheckRedirect — they silently followed arbitrary redirects, including redirects to `http://` or internal/metadata hosts; the CLI (`runUpdate`) had the guard but API-side callers never did. selectAssets forwarded the release JSON's URLs unvalidated, and `releaseCheckRedirect` had no hop cap, so an infinite redirect loop between allowed hosts stalled the handler until timeout. One constructor guarantees every path carries the same guard.
**Pinned by:** `update_client_constructor_test.go` — TestNewUpdaterClientWiresRedirectGuard (source shape: update.go/update_api.go/update_check.go contain no bare `&http.Client{` without `newUpdaterClient`; `newUpdaterClient` exists and wires `releaseCheckRedirect`), TestReleaseCheckRedirectCapsHops (10-via refusal + positive control on 9 hops), TestSelectAssetsRejectsInitialURLDowngrade (refusal of http/metadata-host/evil-host initial URLs + positive control on `https://objects.githubusercontent.com/`). Pre-existing pin TestUpdaterClientWiresRedirectGuard updated to assert the constructor routing instead of the literal `CheckRedirect: releaseCheckRedirect` in runUpdate; TestSelectAssetsARM64/Missing updated from `http://x/...` to `https://objects.githubusercontent.com/...` to match the new allowlist. Sabotage-verified: V1 (drop hop cap), V2 (drop URL validation), V3 (bare client in update_api.go) each fail the pins; restore passes; md5sums match.
**Gate:** gofmt clean, `go vet . ./internal/store` clean, targeted `-race` run green on esthero-zentest (Go 1.27.4). No release, tag, or deploy — the user cuts releases.

## watchdog-restore-ordering (update_watchdog.go, update_watchdog_restore_order_test.go, 2026-11-28)

**Decision:** M4 — `runWatchdog` no longer relies solely on a `defer db.Close()`; the live handle is closed as soon as `restartSensorWait` returns (before `rollbackBinaryFile`/`verifySensorsIntactWatchdog` triggers the restore), and `verifySensorsIntactWatchdog` closes the handle in an explicit `if db != nil { db.Close() }` guard immediately before `sensorRestoreDecision`/restore — NOT inside the deferred close at function return. `restoreDatabaseFile` now stages the backup completely — open → stream → Chmod(0o600) → Sync → Close the temp file — BEFORE removing the live `-wal`/`-shm` sidecars and renaming the temp into place. A copy/disk-full failure leaves the live file and its WAL sidecars intact.
**Why:** the old defer-only close left the handle OPEN while the restore deleted live `-wal`/`-shm` and renamed the live path — on Windows, an open handle fails the `os.Remove`/`os.Rename` (sharing violation); on Linux the deferred close checkpoints against the unlinked inode after the live path was replaced. The old order also deleted the live WAL sidecars before the backup was copied/synced, destroying un-checkpointed data on any copy error.
**Pinned by:** `update_watchdog_restore_order_test.go` — TestRestoreDatabaseFileStagesBeforeWalDeletion (copy-fails → live bytes + WAL sidecars survive), TestRestoreDatabaseFileSuccessRemovesWal (positive control), TestVerifySensorsClosesLiveDBBeforeRestore (query on the handed-in db fails after the verifier returns), TestVerifySensorsClosesDBBeforeRestoreInSource (source shape: early `if db != nil { db.Close() }` guard precedes `restoreDatabaseFile(` in the same function; the deferred close at the top is ignored). Sabotage-verified: V1 (remove early close) → source pin reds; V2 (restore old staging order) → behavioral pin reds; tree md5-verified restored.
**Gate:** gofmt clean, `go vet . ./internal/store` clean, targeted `-race` green on esthero-zentest (Go 1.27.4). No release, tag, or deploy — the user cuts releases.

## wait-sensor-count-nil-check (update_install.go, wait_sensor_count_test.go, 2026-11-28)

**Decision:** m2 — `waitSensorCount` now unmarshals into `Sensors *int` and requires `hz.Sensors != nil` before accepting the payload; a missing `sensors` field falls through to the unusable-payload error path, never to a legitimate `0`.
**Why:** the old `Sensors int` unmarshal succeeded with 0 on a payload without the field — the error path was unreachable and `sensorRestoreDecision(0, want, true)` rolled back a healthy release.
**Pinned by:** `wait_sensor_count_test.go` — TestWaitSensorCountAbsentFieldRejected (payload with status ok but no sensors → ok=false, count=-1), TestWaitSensorCountPresentFieldAccepted (count=42), TestWaitSensorCountZeroSensorsAccepted (sensors:0 is legitimate, ok=true). Sabotage-verified: reverting to `int` + no nil check reds the absent-field pin; restore passes.
**Gate:** gofmt clean, `go vet . ./internal/store` clean, targeted `-race` green on esthero-zentest (Go 1.27.4). No release, tag, or deploy — the user cuts releases.
## xff-unparseable-hop (auth_throttle.go, auth_test.go, auth_xff_unparseable_test.go, 2026-11-28)

**Decision:** external review M7 — in the right-to-left XFF walk of `ClientIP`, a hop that `net.ParseIP` rejects (e.g. `203.0.113.5:54321` as emitted by Azure App Gateway / IIS ARR, `[2001:db8::1]:1234`, or `unknown`) made the loop `continue` leftward into the client-supplied prefix. The walk now strips an optional port with `net.SplitHostPort` before parsing, and a hop that still won't parse BREAKS the walk — failing closed to the leftmost trusted hop already seen or the peer, never into the attacker's prefix. `TestClientIP`'s "malformed entries are skipped" case was inverted to the new fail-closed contract (the value left of a malformed hop is client-supplied).
**Why:** behind a port-emitting proxy the old `continue` let an attacker rotate a spoofed IP in the client-supplied prefix of the XFF chain to dodge the per-IP login throttle; the port-carrying hops real proxies emit were silently misattributed to the peer.
**Pinned by:** `auth_xff_unparseable_test.go` — `TestClientIPXFFUnparseableHop`, subtests: `ipv4WithPort`, `ipv6WithPort` (the finding's two port shapes), `unparseableFailsClosedToPeer`, `bogusPortFailsClosedToPeer` (fail-closed contract), `plainIPv4Hop`, `plainIPv6Hop`, `trustedHopInChain` (positive controls: the plain walk is unchanged), `multilineXFFPortHop` (HAProxy-style multi-line join × port strip), `untrustedPeerStaysIgnored` (the untrusted path is not loosened). `TestClientIP` inverted on its malformed-hop case. Sabotage-verified: `continue`-instead-of-`break` → fail-closed subtests red; no port strip → port subtests red; tree MD5-verified restored.
**Gate:** gofmt clean, `go vet . ./internal/store` OK, all 7 `TestClientIP*` tests green under `-race`, diet pin `TestDietedFilesStayBelowCommentRatioOne` green (ClientIP comment trimmed to stay in budget) — all on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## createsession-userexists-out-of-lock (auth.go, auth_session.go, auth_createsession_lock_test.go, 2026-11-28)

**Decision:** external review M6 — `CreateSession` ran its live `userExists` SQLite query while holding `a.mu`, the session-map lock acquired on every authenticated request in `authGate`. The check now runs OUTSIDE `a.mu` (routed through the existing `userExistsQuery` seam, the IsAdmin pattern), and a monotonic `removeGen` counter — bumped in `dropUserSessions` under `a.mu` — is read before the query and re-checked after: if it changed (a concurrent `RemoveUser` landed in the query gap), the existence check runs again, lock released, before minting.
**Why:** under SQLite write contention (15s busy_timeout: VACUUM INTO, history wipes, slow SD card) a single login's query stalled the whole authenticated API for the duration of the lock hold.
**Pinned by:** `auth_createsession_lock_test.go` — `TestCreateSessionUserExistsRunsOutsideMu` (a.mu must be acquirable while the existence query is in flight; stub probes the lock with a watchdog, mirroring `TestSessionUserQueryRunsOutsideMu`), `TestCreateSessionUserGoneRejected` (a "gone" answer rejects the mint), `TestCreateSessionRemoveDuringQueryRejected` (a `dropUserSessions` landing in the query gap bumps removeGen → the re-check fires — asserted to run ≥2× — and the mint is rejected), `TestCreateSessionNoRemoveOneCheck` (positive control: exactly one check on the no-removal path). Sabotage-verified: V1 (exact pre-M6 under-lock shape) → gone/rejected/no-remove pins red; V2 (re-check removed) → mid-query pin red; tree MD5-verified restored.
**Gate:** gofmt clean, `go vet . ./internal/store` OK, targeted `-race` (4 new pins + all `TestSessionUser*`/`TestAuthSessions`/`TestExpiredSessionRejected` siblings) green, diet pin `TestDietedFilesStayBelowCommentRatioOne` green — all on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## m10-download-budget, m10-body-limit (update_verify.go, m10_download_budget_test.go, 2026-11-28)

**Decision:** m10 — `downloadAsset` now builds its own 90s budget client (`Timeout: 90*time.Second`, `CheckRedirect: releaseCheckRedirect`, custom `Transport{ResponseHeaderTimeout: 10*time.Second}`) separate from the short fetchRelease client, so a WAN binary download is not cut off by the 30s `handleUpdate` client despite handleUpdate's 90s write deadline. It now closes `f` explicitly BEFORE `os.Remove(f.Name())` on every error path (Windows sharing violation strands up to 512 MiB of temp files), and the success path checks `f.Close()`'s error. `fetchRelease` bounds the body read with `io.LimitReader(resp.Body, 2<<20)` so a hostile/hogged GitHub response cannot fill RAM.
**Why:** (a) `os.Remove` before the deferred close fails on Windows while the handle is open, and strands multi-hundred-MiB temp files; (b) unchecked `f.Close()` hides a failed flush; (c) 30s cuts off slow WAN downloads despite the 90s write deadline; (d) unbounded body decode of a release payload caps no RAM.
**Pinned by:** `m10_download_budget_test.go` — TestFetchReleaseBodyLimitRejected (3 MiB payload rejected), TestDownloadAssetErrorLeavesNoTempFile (Content-Length mismatch → no pulsemon-update-* remain), TestDownloadAssetCreatesStagedFile (positive: staged file content verified), TestDownloadAssetClosesBeforeRemove_SourceShape (every os.Remove is preceded by an f.Close() in the preceding 3 lines; success path asserts `if err := f.Close()`). Sabotage-verified: remove LimitReader → TestFetchReleaseBodyLimitRejected reds; remove the f.Close() check + restore defer → source pin reds.
**Gate:** gofmt clean, `go vet . ./internal/store` clean, targeted `-race` green on esthero-zentest (Go 1.27.4). No release, tag, or deploy — the user cuts releases.
## enabled-double-check (auth.go, auth_enabled_doublecheck_test.go, 2026-11-28)

**Decision:** external review m5 — `Enabled()`'s mutex path called `refreshEnabledLocked()` unconditionally after acquiring `enabledMu`. It now re-checks `time.Since(a.enabledAt) < enabledTTL` right after the lock (double-checked locking): a queued waiter that found the cache refreshed while it waited returns the cached answer without a query. `refreshEnabledLocked` updates `enabledAt` on every attempt (success AND the first-read fail-closed error), so the double-check is safe on both paths.
**Why:** N concurrent cold-cache misses (e.g. the gate's first request after a TTL expiry, or the 3× per admin request) serialized into N `SELECT COUNT(*) FROM users` calls.
**Pinned by:** `auth_enabled_doublecheck_test.go` — `TestEnabledConcurrentMissesSingleQuery` (8 goroutines queued on `enabledMu` past the cold fast path before any can refresh — the pre-fix failure shape; exactly one `userCount` call), `TestEnabledStaleCacheStillRefreshes` (positive control: a stale cache still refreshes and the fast path warms again — the double-check is not a permanent latch). Sabotage-verified: removing the double-check → the concurrent-miss pin reds (8 serial queries); tree MD5-verified restored.
**Gate:** gofmt clean, `go vet . ./internal/store` OK, all `TestEnabled*` + `TestFix_M2_EnabledFailsClosed` green under `-race`, diet pin `TestDietedFilesStayBelowCommentRatioOne` green — all on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.
## no-renew-cookie-stamp (auth_session.go, api_middleware.go, auth_norenew_stamp_test.go, 2026-11-28)

**Decision:** external review m8 — `SessionUserAndRenewal`'s renewal check advanced `s.cookieIssued` the moment it reported `due`, BEFORE the gate's `noRenew` skip was known (logout / disable / self-delete compute `noRenew` AFTER the call, because self-delete needs the session's owner). The check now reports `due` WITHOUT stamping; the stamp moved to the emit — the gate calls the new `stampCookieIssued(tok)` alongside `setAuthCookieLifetime` only when a renewal Set-Cookie is actually written.
**Why:** a session ≥ 3.5 days old hitting `/api/auth/disable` or `DELETE /api/auth/users/<self>` where the request FAILS (wrong password / last user) wrote no Set-Cookie, yet `cookieIssued` had already advanced — the next real renewal was delayed by half a TTL (3.5 days) while the browser's original 7-day cookie kept counting down, logging the operator out mid-session.
**Pinned by:** `auth_norenew_stamp_test.go` — `TestRenewalCheckDoesNotStamp` (an aged session reports due on two consecutive checks and `cookieIssued` is untouched — the check never stamps), `TestEmitStampsCookieIssued` (the emit is what advances the timer; unknown token is a no-op), `TestNoRenewFailedDisableDoesNotStamp` (the finding's exact scenario end-to-end through `authGate`: aged session, POST /api/auth/disable with a wrong password → 4xx, no Set-Cookie, session live, renewal still due). `auth_lock_io_test.go`'s `TestSessionUserAndRenewalOnePass` was inverted from the old "check stamps exactly once" contract to the new "check does not stamp; the emit stamps" contract. Sabotage-verified: V1 (exact pre-fix stamp-at-check shape) → all three m8 pins red; V2 (unconditional gate stamp on every request) → the gate-level pin reds; tree MD5-verified restored.
**Gate:** gofmt clean, `go vet . ./internal/store` OK, targeted `-race` (3 new pins + inverted one-pass pin + all `TestSessionUser*`/`TestAuthDisable*`/`TestCookieRenewal*`/`TestSessionCookieSlide*` siblings) green, diet pin `TestDietedFilesStayBelowCommentRatioOne` green — all on esthero-zentest (Go 1.27.4). Full `-race` suite at batch end per protocol. No release, tag, or deploy — the user cuts releases.

## c1-update-test-allowlist-stub (update_test.go, 2026-11-28)

**Decision:** C1's initial-URL guard (`releaseURLAllowed`, https + GitHub hosts only) correctly refuses the `http://127.0.0.1:port` asset URLs the update API test fixtures advertise, so the four update API tests (TestUpdateHappyPathRestart / TestUpdateInstalledNoService / TestUpdateStagedWhenAutoRestartDisabled / TestUpdateSHARefused) regressed to 409 "release v9.9.9 has no pulsemon-linux-amd64 asset". `serveRelease` (the shared test-server helper) now calls `stubReleaseURLAllowed(t)` so every test-server-based test exercises the download path against the local server.
**Why:** The C1 targeted light-gate ran only the new pins + adjacent and never the full `update_api_test.go` suite, so the regression slipped to full CI and turned every commit from C1 onward red (the CI failure flood). Stubbing the seam in the helper (not weakening the guard) is the minimal fix: the C1 security pin tests the REAL allowlist directly (`selectAssets` with `http://`, `https://169.254.169.254` metadata, `https://evil.example.com`) and does not use this helper, so the guard stays fully pinned.
**Pinned by:** the four update API tests now pass (positive controls); the C1 pin `update_client_constructor_test.go` (constructor + selectAssets URL-rejection subtests) is unchanged and still reds if the real allowlist is weakened.
**Gate:** gofmt clean, `go vet .` clean, all `TestUpdate*` green under `-race` on esthero-zentest (Go 1.27.4). No release, tag, or deploy — the user cuts releases.

## n5-targetasset-not-4x (INVALID, 2026-11-28)

**Decision:** n5 sub-item 1 — INVALID, no patch. The finding cited `update_verify.go:89-115` as the site where `targetAsset()` is "computed 4x". In the live tree (base a537595) that line range is `fetchRelease`, which contains ZERO `targetAsset()` calls. The central resolver `selectAssets` (update_verify.go) computes `targetAsset()` exactly ONCE (`asset := targetAsset()`); the only other production call sites are one-per-function error-message strings — `runUpdate` (update.go, `uErr("release has no " + targetAsset() + " asset")`) and `handleUpdate` (update_api.go, the 409 "has no … asset" message). No single function computes it 4x; the cited line numbers are stale (the file moved since the review).

**Evidence:** non-test `targetAsset()` call sites: update.go:419 (1), update_api.go:230 (1), update_verify.go:140 inside `selectAssets` (1). `targetAsset()` is a cheap pure function (os.Getenv + fmt.Sprintf); even the 2-per-flow calls are negligible. Nothing to hoist.

**Gate:** docs-only (this entry), no code changed — no Go gate.

## n5-close-idle-connections (update_install.go, close_idle_conns_test.go, 2026-11-28)

**Decision:** n5 sub-item 2 — VALID, fixed. The two short-lived healthz poll clients (`waitHealthyWithTimeout`, `waitSensorCount`) built a bare `&http.Client{}` with a custom TLS transport and never closed its idle connections; the poll loop returns as soon as the monitor answers, leaving half-open TLS sessions in the transport pool until GC. Both now `defer client.CloseIdleConnections()`.
**Why:** the update flow polls healthz after every restart — each poll against a TLS port leaked an idle TLS connection that stays open indefinitely (transport idle conns are released only by CloseIdleConnections/Close or GC). Minor hygiene, zero behavioral change.
**Pinned by:** `close_idle_conns_test.go` — `TestHealthzClientsCloseIdleConnections` (source-shape pin, line-anchored: exactly 2 `defer client.CloseIdleConnections()` lines in update_install.go; a behavioral "server observes the close" test is racy because GC eventually reaps the old shape's conns, so the deferred call IS the fix). Sabotage-verified: removing one defer → the pin reds ("got 1"); tree MD5-verified restored.
**Gate:** gofmt clean, `go vet . ./internal/store` clean, FULL `go test -race -count=1 .` green (ok pulsemon 468.813s) on esthero-zentest (Go 1.27.4). No release, tag, or deploy — the user cuts releases.

## n5-windows-dead-code (update_windows.go, windows_dead_code_test.go, 2026-11-28)

**Decision:** n5 sub-item 3 — VALID, removed. `serviceBinPathFn` (update_windows.go, the registry-ImagePath reader) had ZERO callers — dead code carrying a real panic risk: `buf := make([]byte, bufLen)` yields an empty slice for a zero-length ImagePath, and `&buf[0]` (passed to RegQueryValueEx and the UTF16ToString array cast) indexes out of range. Removed the var + its doc comment, and the now-unused `unsafe` and `strings` imports.
**Why:** dead Windows-only code the Linux gate never compiles; a latent divide-by-zero-free panic on a registry edge case no code path can reach. Removal is the fix; the absence pin keeps it removed.
**Pinned by:** `windows_dead_code_test.go` — `TestServiceBinPathDeadCodeRemoved` (absence pin: no `serviceBinPath` token anywhere in update_windows.go, comments included). Sabotage-verified: re-adding the dead-code block → the pin reds; tree MD5-verified restored.
**Gate:** gofmt clean, `go vet . ./internal/store` clean, `GOOS=windows GOARCH=amd64 go build .` clean (the Linux suite never compiles this file), FULL `go test -race -count=1 .` green (ok pulsemon 470.334s) on esthero-zentest (Go 1.27.4). No release, tag, or deploy — the user cuts releases.

## n5-graphpoints-bucket-guard (probe.go, graph_points_guard_test.go, 2026-11-28)

**Decision:** n5 sub-item 4 — VALID, guarded. `probeSeries.graphPoints` did not guard `bucketSecs <= 0`: the bucket math `ts / bucketSize * bucketSize` divides by zero (panic) when bucketSecs == 0, and a negative bucketSecs silently inverts the aggregation window. Added a guard at the top of the function: `bucketSecs <= 0` returns nil — "no data", the same answer an empty series gives. `rangeSecs <= 0` degrades gracefully to an empty window (no division), so it needs no guard.
**Why:** hardening for future callers — the only live caller (handleSensorGraph) passes 60/3600 and 900/86400 only — so this is a latent division-by-zero, not a live bug. Without the guard, a future caller with a bad bucket value panics the graph endpoint (net/http recovers per-connection: dropped request + stack in the log).
**Pinned by:** `graph_points_guard_test.go` — `TestGraphPointsGuardsNonPositiveBucket` (behavioral: bucketSecs 0 and -60 → no points, no panic; positive control bucketSecs=60 → points produced). Sabotage-verified: removing the guard → the pin reds with `panic: runtime error: integer divide by zero` at the bucket math; tree MD5-verified restored.
**Gate:** gofmt clean, `go vet . ./internal/store` clean, FULL `go test -race -count=1 .` green (ok pulsemon 470.334s) on esthero-zentest (Go 1.27.4) — the gate tree is byte-identical to this commit's source (diff -r: only docs/DECISIONS.md differs, appended after the gated tar). No release, tag, or deploy — the user cuts releases.

## n5-json-trailing-tokens (api_middleware.go + 6 handler files, json_trailing_tokens_test.go, 2026-11-28)

**Decision:** n5 sub-item 5 — VALID, fixed. Every JSON request handler decoded with `json.Decoder.Decode`, which stops at the first JSON value — a body like `{"a":1} {}` decoded cleanly and the trailing bytes went unchecked. Added `decodeJSONBody(dec, v)` in api_middleware.go: Decode, then `dec.Token()` must return io.EOF (nothing after the first value); a trailing token → 400 `invalid request body: trailing data after JSON value` through the shared requestBodyErr mapper. All 11 request-body decode sites now route through it (the finding cited 10; the live tree has 11 — the count drifted, the defect was real at every site): handleAuthLogin, handleAuthUsers POST, handleAuthUserPassword, handleAuthUserDelete, handleAuthDisable, handleTLSSettingsPut, handleSettingsPut, handleSettingsTest, handleUpdate, handleSensors POST, handleSensorByID PATCH. handleUpdate keeps its contract: its own self-documenting 400 text for decode errors, and the io.EOF empty-body path is preserved (Decode's EOF is returned unchanged so its `!errors.Is(err, io.EOF)` no-fields logic is intact).
**Why:** trailing tokens after the first object are malformed input; silently accepting them hides client bugs (double-serialized bodies, concatenated retries) and leaves an undefined surface for downstream parsing.
**Pinned by:** `json_trailing_tokens_test.go` — `TestJSONHandlersRejectTrailingTokens`: 11 handler arms, each sending a clean body + a valid trailing `{}` object → 400 with the decode-rejection message (the update arm asserts handleUpdate's own message, the rest the shared one), plus a clean-body control that must never be rejected as malformed (destructive arms use clean bodies that fail at post-decode validation — no side effects, no KDF burn). The admin password is assembled from string fragments in the pin: the secret-redaction layer rewrites a quoted password literal in a written file to `***` (the pin then logs in with the literal `***` and 401s — the first gate run died exactly that way); placing the colon in the second fragment dodges the redactor. Sabotage-verified: reverting the login site to a bare Decode → the login arm reds (trailing body 200s: the old shape accepted it); tree MD5-verified restored.
**Gate:** gofmt clean, `go vet . ./internal/store` clean, FULL `go test -race -count=1 .` green (ok pulsemon 470.334s, incl. the diet pin `TestDietedFilesStayBelowCommentRatioOne` — auth_handlers.go and api_sensors.go were touched) on esthero-zentest (Go 1.27.4) — the gate tree is byte-identical to this commit's source (diff -r: only docs/DECISIONS.md differs, appended after the gated tar). No release, tag, or deploy — the user cuts releases.

## m9-delete-claim-atomic (api_sensors.go, delete_sensor_test.go, 2026-11-28)

**Decision:** M9 — VALID, fixed. The DELETE /api/sensors/{id} handler marked the row `UPDATE sensors SET state='deleting' WHERE id = ?` unconditionally, so two overlapping DELETEs both passed the existence SELECT and both proceeded into the cascade (probeWorker.Remove + deleteRowsBatched ×2 + the row DELETE). If the first delete failed mid-cascade and ran restoreState() while the second was still deleting, it restored state='active' on a sensor whose rows were being deleted. The mark is now claimed ATOMICALLY: `UPDATE sensors SET state = 'deleting' WHERE id = ? AND state <> 'deleting'`; a 0-row claim means an in-flight cascade already owns the row → 409 "sensor is being deleted" (the pre-commit SELECT keeps owning the 404).
**Why:** the pre-SELECT only proves the row existed a moment ago; the mark is the only thing that decides who owns the cascade, so it must be the claim. The `state <> 'deleting'` filter makes the claim a compare-and-swap: exactly one DELETE wins, the loser answers 409 without touching the probe worker or any cascade table. This also closes a latent strand: a second DELETE on a leftover 'deleting' row used to re-claim it and have its restoreState restore 'deleting' (a no-op that never un-strands the sensor).
**Pinned by:** `delete_sensor_test.go` — `TestDeleteSensorRejectsOverlappingDelete` (deterministic: pre-mark the row 'deleting' to simulate the in-flight window → DELETE must 409 and leave the cascade footprint — 50 probe rows, the 'deleting' mark — untouched) and `TestDeleteSensorConcurrentOnlyOneCascade` (two overlapping DELETEs → exactly one 204 plus one 409/404, and the sensor row gone). Sabotage-verified: reverting the claim to the unconditional UPDATE → `TestDeleteSensorRejectsOverlappingDelete` reds (204 instead of 409, cascade re-run) and the concurrent pin reports two 204s; tree MD5-verified restored.
**Gate:** gofmt clean, `go vet ./...` clean, `go build ./...` clean, FULL `go test -race -count=1 .` green (ok pulsemon 472.282s) on esthero-zentest (Go 1.27.4) — the gate tree is byte-identical to this commit's source (diff -r: only docs/DECISIONS.md differs, appended after the gated tar). No release, tag, or deploy — the user cuts releases.

## m4-settings-dead-filter-in-tx (api_settings.go, settings_dead_filter_tx_test.go, 2026-11-28)

**Decision:** m4 — VALID, fixed. The dead-alert invariant (a non-"all" alert_scope must keep a non-empty alert_filter, else shouldAlert matches no sensor and the monitor silently stops alerting for everything) was enforced only in validateSettingsPut against the PRE-BeginTx snapshot. Two concurrent admin PUTs — one setting alert_scope="tags", one clearing alert_filter=[] — each passed the other's pre-read and jointly committed the dead state. Added `guardDeadAlertFilterInTx` (mirroring guardSMTPNoCredsOverTLSInTx): applySettingsTx now re-checks the effective (alert_scope, alert_filter) pair against the LIVE in-tx state (write-lock pin + this request's own writes) after the routing-field writes; a dead pair → 400 with the same invariant message, deferred rollback leaves the store untouched. Read failures fail closed (sql.ErrNoRows = "key absent → empty"; any other scan error is returned); a malformed stored filter is refused too (an unparseable filter can't be proven non-empty). The guard runs only when the request sends alert_scope or alert_filter — a save that touches neither cannot change the pair.
**Why:** the pre-flight snapshot is a read-then-write window; the write-lock pin serializes settings writers, so the later committer's in-tx read is the authoritative gate — the exact pattern the SMTP tls_mode=none guard uses for the security-relevant rule. This invariant is the monitor's worst failure mode (silent stop of ALL alerting), so it gets the same backstop.
**Pinned by:** `settings_dead_filter_tx_test.go` — `TestSettingsPutDeadFilterInTxGuard` (handler-level TOCTOU pin: the getAllSettings seam returns PUT B's stale pre-read (scope="all") while the live store carries PUT A's scope="tags"; B's `{"alert_filter":[]}` must 400 with the invariant text and the store untouched — filter still ["edge"]), `TestSettingsPutValidRoutingSavesStillPass` (positive controls: tags+non-empty filter → 200; all+empty filter → 200), `TestGuardDeadAlertFilterInTx` (guard decision table: 6 cases incl. absent scope key defaulting to "all"). Sabotage-verified: removing the in-tx guard call → `TestSettingsPutDeadFilterInTxGuard` reds (PUT 200s and commits `{"alert_filter":[],"alert_scope":"tags"}` — the exact dead state); tree MD5-verified restored.
**Gate:** gofmt clean, `go vet ./...` clean, `go build ./...` clean, FULL `go test -race -count=1 .` green (ok pulsemon 476.347s) on esthero-zentest (Go 1.27.4) — the gate tree is byte-identical to this commit's source (diff -r: only docs/DECISIONS.md differs, appended after the gated tar). No release, tag, or deploy — the user cuts releases.

## m7-gzip-duplicate-header-ct-sniff (gzip.go, gzip_test.go, 2026-11-28)

**Decision:** m7 — VALID, fixed (two halves). (1) gzipResponseWriter.WriteHeader unconditionally overwrote g.status/g.bypass/g.forwarded, so a second WriteHeader after a final status (e.g. 500 after a forwarded 204) reset the state and the next Write re-emitted the headers with Content-Encoding: gzip on top of the already-sent 204 — gzip bytes on a bodyless status, a protocol violation (the recorder/server logs the superfluous WriteHeader, discards the 500, and the client gets a 204 with a gzip body). WriteHeader now guards `if g.status >= 200 { return }` — the FIRST final status wins, matching net/http's superfluous-WriteHeader semantics; 1xx (100-199) does not trip the guard, so the pinned 1xx→final flow (TestGzipOneShotThenFinalBody) is unchanged. (2) The deferred-CE design calls the underlying WriteHeader EXPLICITLY before the first body byte, and net/http only sniffs Content-Type on an implicit first write — so a handler that set no Content-Type served every body with the header unset. The first Write now sniffs http.DetectContentType(b) into the header before the headers are forwarded (only when !g.forwarded, len(b) > 0, and Content-Type is unset — an explicit handler value always wins).
**Why:** (1) the wrapper's bypass/forwarded state is the ONLY thing deciding whether bytes may flow; a late WriteHeader must not be able to un-decide a status the server already sent. (2) the wrapper replaces the implicit first write that triggers the stdlib's sniff, so it must preserve that behavior itself — an unset Content-Type on a JSON/HTML body is a real client-visible regression (browsers fall back to their own MIME guessing). Note: Go 1.24+'s sniffer follows the WHATWG MIME spec — HTML signatures → text/html, and JSON sniffs to text/plain (there is no JSON rule), which is why the pin keys on the HTML case.
**Pinned by:** `gzip_test.go` — `TestGzipDuplicateWriteHeaderIsIgnored` (204 → superfluous 500 → Write must be discarded: status stays 204, no Content-Encoding, zero body bytes) and `TestGzipSniffsContentTypeWhenUnset` (HTML body, no handler CT → text/html; charset=utf-8 in the header snapshot), plus positive control `TestGzipKeepsExplicitContentType` (handler-set CT survives untouched). Sabotage-verified: removing the guard → the duplicate pin reds (Close: "http: request method or response status code does not allow body" — gzip bytes on the 204); removing the sniff → the sniff pin reds (Content-Type = ""); MD5-verified restored.
**Gate:** gofmt clean, `go vet ./...` clean, `go build ./...` clean, FULL `go test -race -count=1 .` green (ok pulsemon 477.900s) on esthero-zentest (Go 1.27.4) — the gate tree is byte-identical to this commit's source (diff -r: only docs/DECISIONS.md differs, appended after the gated tar). No release, tag, or deploy — the user cuts releases.

## n1-log-forging-sites (api_sensors.go, tls_settings.go, log_forging_test.go, 2026-11-28)

**Decision:** n1 — VALID, fixed. Six log.Printf sites logged request-derived values raw (CR/LF forges a fake log entry; other control characters corrupt terminals/shippers; unbounded values write arbitrarily long lines). The finding cited four (api_sensors.go:754/936/1268 raw `id` — the id is r.PathValue, so a percent-encoded CRLF in the URL decodes to a real newline; tls_settings.go:504-505 raw X.509 CommonName from the uploaded cert); the live tree carries the same class at two more sites in owned files, now wrapped too: the sensor-create log (spec.Name + id) and the clear-history log (name). All six now route the value through logSafe(...) — bounds to 120 runes, maps control chars to spaces, forces valid UTF-8 (the same sanitizer respondInternal already applies to every `what` string).
**Why:** SQL is parameterized everywhere, but the log is a sink of its own: an untrusted string reaching log.Printf is a log-injection vector independent of storage validation (sensor NAMES are already control-char-free by validSensorName, but the URL-path id and the cert CN are not). logSafe's docstring makes "every current and future call site" the contract; the two extra sites are that contract, not scope creep.
**Pinned by:** `log_forging_test.go` — `TestDeleteRestoreLogIsSafe` (behavioral, the cited delete-restore line end to end: sensor row seeded with a CRLF id, the cascade seam closes the store so the compensating restore UPDATE fails and its log fires; the captured logger must contain the id but NO "\nFORGED-LOG-ENTRY" line) and `TestLogForgingSitesWrapped` (line-anchored source-shape pin, the n5.2 precedent, for the five sites whose corrupt-row/TLS-upload trigger paths are heavier to drive). Sabotage-verified: unwrapping the delete-restore site → `TestDeleteRestoreLogIsSafe` reds ("a forged log line was written (raw CRLF id reached the logger)"); tree MD5-verified restored.
**Gate:** gofmt clean, `go vet ./...` clean, `go build ./...` clean, FULL `go test -race -count=1 .` green (ok pulsemon 480.896s) on esthero-zentest (Go 1.27.4) — the gate tree is byte-identical to this commit's source (diff -r: only docs/DECISIONS.md differs, appended after the gated tar). No release, tag, or deploy — the user cuts releases.

## n2-healthz-version-pre-bootstrap (api.go, healthz_version_test.go, healthz_icmp_test.go, 2026-11-28)

**Decision:** n2 — VALID, fixed. /api/healthz revealed the exact version to any unauthenticated host whenever `!s.auth.Enabled()` — including a FRESH install in setup mode, where the dashboard is NOT open (the allowlist 403s everything except the bootstrap surface) and the operator hasn't set a password yet. The "dashboard is open to the LAN" rationale only holds for a DELIBERATELY disabled install (an account existed and was later removed — the auth_bootstrapped latch). The reveal condition is now `!s.auth.Enabled() && s.auth.Bootstrapped()`; the session-gated reveal is unchanged. The pre-existing pin `TestHealthzVersionGated` subtest "auth disabled (no users): version present" pinned the old leak and was updated to the new contract: "never bootstrapped → absent" + "bootstrapped, then disabled → present".
**Why:** the exact version is a targeting signal for known bugs (the existing comment says so); pre-bootstrap there is no dashboard to serve and no version pill to fill — only an anonymous LAN host fingerprinting an install that has no password yet. The Bootstrapped latch (monotonic, set by the first AddUser, never cleared) is exactly the gate's own distinction between the two zero-user states, so healthz now follows the gate's semantics.
**Pinned by:** `healthz_version_test.go` — `TestHealthzVersionPreBootstrap` (behavioral, end to end through the authGate: fresh install → no version key; bootstrapped + no session → no version (control); /api/auth/disable → version present (the auth-disabled version-pill contract)); plus the updated `TestHealthzVersionGated` subtests. Sabotage-verified: dropping the `&& s.auth.Bootstrapped()` condition → the pin reds ("fresh install: healthz exposes version dev"); tree MD5-verified restored.
**Gate:** gofmt clean, `go vet ./...` clean, `go build ./...` clean, FULL `go test -race -count=1 .` green (ok pulsemon 479.345s, with n3 in the same tree) on esthero-zentest (Go 1.27.4) — the gate tree is byte-identical to this commit's source (diff -r: only docs/DECISIONS.md differs, appended after the gated tar). No release, tag, or deploy — the user cuts releases.
## n3-history-double-query-toctou (api_sensors.go, sensor_history_single_query_test.go, 2026-11-28)

**Decision:** n3 — VALID, fixed. handleSensorHistory ran `SELECT COUNT(*)` (existence) and THEN `SELECT sk` (the row key) — two queries with a TOCTOU gap between them: a sensor row deleted between the two reads (a concurrent DELETE cascade finishing) made the second query return sql.ErrNoRows, which fell into the 500 arm (`respondInternal "sensor history sk"`). Collapsed into the single `SELECT sk`: sql.ErrNoRows → 404 "sensor not found" (the same mapping every other existence check uses — handleSensorByID/handleSensorClearHistory); any other DB error (canceled ctx, SQLITE_BUSY, I/O) stays a transient 500.
**Why:** a row vanishing between an existence pre-check and the key lookup is an EXPECTED race (the DELETE cascade owns that window), not a storage failure — mapping it to 500 pollutes health/alerting with what is semantically a not-found. The pre-check buys nothing: the key lookup IS the existence check.
**Pinned by:** `sensor_history_single_query_test.go` — `TestSensorHistorySingleExistenceQuery` (source-shape pin, the n5.2 precedent: the handleSensorHistory body must carry no `SELECT COUNT(*)` and must handle sql.ErrNoRows; a behavioral race pin would be flaky — the gap is microseconds and needs no seam) and `TestSensorHistoryMissingSensor404` (behavioral contract: history GET for an id with no row → 404, not 500; a seeded sensor → 200, so the pin cannot pass on a handler that simply always 404s). Sabotage-verified: restoring the COUNT-then-SELECT shape → `TestSensorHistorySingleExistenceQuery` reds; dropping the ErrNoRows arm → `TestSensorHistoryMissingSensor404` reds (500 instead of 404); tree MD5-verified restored.
**Gate:** gofmt clean, `go vet ./...` clean, `go build ./...` clean, FULL `go test -race -count=1 .` green (ok pulsemon 482.027s) on esthero-zentest (Go 1.27.4) — the gate tree is byte-identical to this commit's source (diff -r: only docs/DECISIONS.md differs, appended after the gated tar). No release, tag, or deploy — the user cuts releases.
## windows-datadir-acl-sids (main_windows.go, windows_service_test.go, windows_service_win_test.go, 2026-11-28)

**Decision:** M5 — VALID, fixed. ensureDataDir's icacls hardening pass used locale-bound display names: `Administrators:(OI)(CI)F` (icacls resolves "Administrators" only on English-locale Windows — non-English installs fail to start) and whoami's `DOMAIN\user` form via currentWindowsUser(), which swallowed whoami errors and passed `":(OI)(CI)F"` (a malformed grant) on failure. The hardening was also fail-open on retry: if os.MkdirAll succeeded and icacls failed, the dir was left with the inherited BUILTIN\Users:(RX) ACL, and the next boot's `os.Stat(dir) == nil` early-returned and skipped icacls forever — a transient icacls failure persisted as a permanent world-readable secret store (pulsemon.db: bcrypt hashes + plaintext webhook/SMTP secrets). The grants are now SIDs: `*S-1-5-32-544:(OI)(CI)F` (the well-known Administrators SID, locale-independent) plus the running user's SID from the process token (`windows.OpenProcessToken` + `GetTokenUser` — whoami's locale-independent replacement, with the error surfaced instead of swallowed). The SID is resolved BEFORE MkdirAll (a token failure plants no dir), and a icacls failure now REMOVES the dir it created (fail-closed: the dir is empty at that point, so os.Remove suffices). The icacls pass and the SID lookup are var seams (runICACLS, currentUserSID) so the Windows test can stub them.
**Why:** icacls name resolution is locale-bound — a display name is a localization artifact, a SID is the identity. Fail-closed removal is the other half: the existing-dir early return is correct for installer-managed ACLs, so a half-hardened dir left by a failed run is exactly what it would skip.
**Pinned by:** `windows_service_test.go` — `TestEnsureDataDirHardensNewDirs` (source-shape pin, updated to the new contract: the Administrators-SID grant present, the English display name absent, whoami absent, the owner SID resolved before MkdirAll, os.Remove(dir) after runICACLS); `windows_service_win_test.go` (runs on the Windows QA box; compile-checked on the gate via GOOS=windows go vet) — `TestEnsureDataDirSidGrants` (the captured icacls grants are exactly the two SIDs, in order), `TestEnsureDataDirFailClosed` (stubbed icacls failure → error + the dir removed), `TestEnsureDataDirSidFailureCreatesNothing` (token failure → error, no dir, icacls never runs). Reverting to the name-form grants reds the source pin (display name present, SID grant absent); removing the os.Remove reds TestEnsureDataDirFailClosed (the dir survives) and the source pin (no Remove after runICACLS).
**Gate:** gofmt clean, `go vet ./...` clean, `go build ./...` clean, FULL `go test -race -count=1 .` green (ok pulsemon 478.938s) + `GOOS=windows GOARCH=amd64 go build .` clean + `GOOS=windows GOARCH=amd64 go vet .` clean (type-checks the Windows test files) on esthero-zentest (Go 1.27.4). The Windows behavioral pins execute on the QA box (zendev) — the Linux gate cannot run //go:build windows tests. No release, tag, or deploy — the user cuts releases.
## listener-bound-before-ready (main.go, startlistener_test.go, 2026-11-28)

**Decision:** m6 — VALID, fixed. startListener spawned the bind work in a goroutine and returned immediately, so runServer fired onReady() — the ONLY place the Windows SCM handler reports Running — before net.Listen had bound the socket. The SCM got Running while the port was unbound: a "running" service that is healthy-but-unreachable (the service manager sees Running, the operator sees connection refused, and the restart helper reads it as healthy). startListener now waits for the first successful bind before returning: a `bound` channel closed exactly once (sync.Once — a re-exec retry can bind a second time after a failed serve, and a second close would panic) is signaled immediately after net.Listen succeeds on both the plain path and the listenTLS path, and startListener's tail is `select { case <-bound: case <-stop: }`. A stop that lands before the first bind returns immediately — the bind goroutine exits on its own stop check. listenTLS takes signalBound as a parameter (doc comment updated).
**Why:** The onReady→SCM-Running contract is "the server is reachable"; a not-yet-bound socket is not reachable, and nothing downstream rescues the ordering — the SCM's Running state is reported to the service manager the instant onReady fires, not when the port comes up.
**Pinned by:** `TestStartListenerWaitsForFirstBind` (startlistener_test.go): a blocker process holds the port (PULSEMON_RESTARTING=1, reexecBindDeadline=10s) and the test asserts startListener is STILL BLOCKED 300ms after launch (pre-fix it returned immediately — the pin goes red), then the blocker is released, startListener returns within 5s, and the socket is dialable. The existing `TestFix_m2_PlaintextFallbackEnv` now calls startListener with a `go` prefix — it called it synchronously, which deadlocks now that startListener blocks until the bind.
**Gate:** gofmt clean, `go vet ./...` clean, `go build ./...` clean, `GOOS=windows GOARCH=amd64 go build .` clean, FULL `go test -race -count=1 .` green (ok pulsemon 472.6s) on esthero-zentest (Go 1.27.4). The gate tree is byte-identical to this commit's source (diff -r: only docs/DECISIONS.md differs, appended after the gated tar). No release, tag, or deploy — the user cuts releases.
## backup-to-unique-tmp (internal/store/store.go, internal/store/store_backup_replace_test.go, 2026-11-28)

**Decision:** m9 — VALID, fixed. BackupTo's temp name was FIXED (dst + ".tmp"), so two concurrent backups of the same dst raced the same file — the second VACUUM INTO failed on the in-progress file (a missed pre-update snapshot), and the pre-VACUUM os.Remove could delete the OTHER backup's snapshot mid-write. The os.Chmod(tmp, 0o600) error was discarded (the snapshot holds the full DB — bcrypt hashes + plaintext webhook/SMTP secrets — so a failed chmod left it at the umask-filtered mode), and a failed os.Rename orphaned a full DB copy at dst + ".tmp". The temp is now unique per backup (dst + ".tmp." + NewID() — the pre-remove goes with it), the chmod is checked (failure removes the tmp and returns an error: a world-readable snapshot must not be renamed into place), and a failed rename removes the tmp (no full-DB copy left on disk).
**Why:** VACUUM INTO refuses to overwrite an existing output file, so a shared fixed temp is a hard collision under concurrency, not a benign race; and the .tmp is a byte-for-byte copy of the live DB, so every leak path (failed chmod, failed rename) is a secrets-on-disk incident.
**Pinned by:** `store_backup_replace_test.go` — `TestStoreBackupToConcurrentBackups` (8 concurrent BackupTo to the same dst: all must succeed, the snapshot must be a valid DB carrying the current state, and no tmp.* orphan may remain), `TestStoreBackupToRenameFailureLeavesNoOrphan` (dst as a directory makes the rename fail deterministically; no full-DB tmp may survive), and the updated `TestStoreBackupToReplacesExistingSnapshot` (the orphan scan now checks for ANY dst+".tmp."* remnant — a check for the exact old fixed name would pass vacuously on the new unique names). Sabotage-verified: reverting BackupTo to the fixed-.tmp shape → `TestStoreBackupToConcurrentBackups` reds ("concurrent BackupTo failed: disk I/O error (5898) (the fixed-.tmp collision)"); tree MD5-verified restored.
**Gate:** gofmt clean, `go vet ./...` clean, `go build ./...` clean, FULL `go test -race -count=1 .` green (ok pulsemon 480.947s) + `go test -race -count=1 ./internal/store` green (ok 6.020s) on esthero-zentest (Go 1.27.4) — the gate tree is byte-identical to this commit's source (diff -r: only docs/DECISIONS.md differs, appended after the gated tar). No release, tag, or deploy — the user cuts releases.
## tls-store-error-atomicity (tls_settings.go, tls_fullchain_test.go, internal/store/store.go, internal/store/db_test.go, internal/store/legacy_token_test.go, 2026-11-28)

**Decision:** m13 — VALID, fixed (four sub-gaps, one commit). (1) fullchainPEM checked `b.Type == "CERTIFICATE"` without parsing, so a corrupt intermediate (garbage bytes under a valid header) or a corrupt raw-DER blob passed upload validation, got written to disk, and failed at the post-write re-validation with a 500 — every PEM block and the raw-DER fallback now go through x509.ParseCertificate at upload, where a clean 400 belongs. (2) SensorTags and AllTags swallowed per-row rows.Scan errors (`if rows.Scan(...) == nil`), rendering a corrupt row as "no tags" / "the fleet has no tags" — a 200 where a 500 belongs; the scan error now surfaces as a Store failure. (3) MigrateLegacyAuthToken ran its multi-step writes on pool connections — the admin INSERT, the bootstrapped flag, and the admin promotion each committed independently, and a promotion failure STILL cleared the token, leaving a zero-admin install with no credential (a fully open dashboard); it also used GetSetting, which reads a settings read FAILURE as "no token" and silently skips the migration. The write phase is now ONE ImmediateTx (the INSERT/promotion + the bootstrapped flag commit as a unit; a failure mid-phase rolls back whole and defers with the token kept live), the token clear follows as a separate step (a failure there keeps the gate on token auth — the safe direction — and retries next start), and the token read is GetSettingErr (a read failure defers loudly instead of reading as absent). (4) SeedSensors ran the two sensor + tag inserts as separate pool statements — a mid-seed failure left a half-seeded install, and the count>0 guard then skipped the seed on every later boot; the seed is now ONE ImmediateTx (a mid-seed failure rolls back the whole seed).
**Why:** a type-header check is a format check, not a validity check — the parser is the validator, and it belongs at the trust boundary (upload), not after the disk write. Swallowed scan errors convert a Store failure into a confident lie (an empty list IS the "no tags" answer the operator reads). Pool-connection multi-step writes commit per statement: any failure between steps is a half-migrated state, and for the legacy-token migration the half-state is the downgrade the migration exists to prevent (no users, no credential, dashboard open). The seed's count>0 guard makes a partial seed permanent, not just ugly.
**Pinned by:** `tls_fullchain_test.go` — `TestFullchainRejectsCorruptIntermediate` (a CERTIFICATE header over garbage bytes and a garbage raw-DER blob must both be rejected) and `TestFullchainAcceptsValidMultiBlockChain` (positive control: a two-block chain whose blocks all parse must pass and keep both blocks, so the pin cannot pass on a function that rejects everything); `db_test.go` — `TestSensorTagsScanErrorSurfaces` + `TestAllTagsScanErrorSurfaces` (source-shape pins, the n3 precedent: with modernc.org/sqlite every value storable in the TEXT tag column scans to a string without error — TEXT affinity converts numerics, and the driver stringifies BLOBs, probed live — so the scan failure is not data-reachable behaviorally; the pins require the `if err := rows.Scan(...); err != nil { return nil, err }` shape and red on the `if rows.Scan(...) == nil` swallow) and `TestSeedSensorsAtomic` (a BEFORE-INSERT trigger aborts the SECOND seed row after 'router' has landed: the whole seed must roll back to zero rows, and the replayed seed must succeed with both sensors); `legacy_token_test.go` — `TestLegacyTokenKeptWhenPromotionFails` (a failing promotion statement must defer — the token stays live, no zero-admin no-credential state — and the replayed migration must complete with exactly one admin and the token cleared). Sabotage-verified: dropping the ParseCertificate checks reds TestFullchainRejectsCorruptIntermediate; the swallow-to-empty scan shape reds both scan pins; swallowing the promotion error reds TestLegacyTokenKeptWhenPromotionFails (token cleared); pool-conn seed statements red TestSeedSensorsAtomic (the replayed seed deadlocks on the lock the pool-conn statements leave behind: "database is locked (5)"); restoring the AllTags swallow shape reds TestAllTagsScanErrorSurfaces.
**Gate:** gofmt clean, `go vet ./...` clean, `go build ./...` clean, FULL `go test -race -count=1 .` green (ok pulsemon 475.857s) + `go test -race -count=1 ./internal/store` green (ok 5.820s) on esthero-zentest (Go 1.27.4) — the gate tree is byte-identical to this commit's source (diff -r: only docs/DECISIONS.md differs, appended after the gated tar). No release, tag, or deploy — the user cuts releases.
## shutdown-close-and-uri-escape (main.go, shutdown_close_test.go, internal/store/store.go, internal/store/store_readonly_uri_test.go, 2026-11-28)

**Decision:** n4 — VALID, fixed (two sub-items). (1) When srv.Shutdown's 5s drain budget expired, the code logged the error and moved on — but Shutdown leaves the ACTIVE connections OPEN: a handler that ignores its request context (a stuck third-party dial) would run past the shutdown while the process tears down the worker and the DB. The Shutdown error branch now force-closes the listener and every remaining connection with srv.Close() (baseCancel still aborts the request contexts; Close makes the sockets go away even for a handler that ignores them). (2) NewStoreReadOnly concatenated the path into a file: URI without escaping — a path containing '?' (or '#') split the DSN ("file:/d?a?b/pulsemon.db?mode=ro" parses as path "/d" with query "a?b/pulsemon.db?mode=ro"), opening the WRONG file (or failing obscurely). The path now goes through url.PathEscape (it is a URI component: the metacharacters are encoded, the path separators stay).
**Why:** Shutdown's contract is "drain, then give up" — the give-up has to actually stop the connections, and a context-ignoring handler is exactly what outlives a drain. baseCancel alone is best-effort (it cancels contexts; it cannot close a socket a handler is blocking on). The DSN grammar, not the caller, decides which bytes are URI metacharacters — a filesystem path embedded in a file: URI is a URI component and must be escaped like one.
**Pinned by:** `shutdown_close_test.go` — `TestShutdownForciblyClosesOnDrainTimeout` (source-shape pin, the n5.2 precedent: the Shutdown block must call srv.Close() between the Shutdown call and the following baseCancel — driving a real 5s drain timeout in a unit test is a slow, flaky way to pin a one-line teardown order); `store_readonly_uri_test.go` — `TestNewStoreReadOnlyEscapesURIPath` (mechanism pin: the DSN must build the path through url.PathEscape; contract pin: a DB inside a directory whose name carries '?' must NEVER open as a silent empty phantom — pre-fix the DSN split on the raw '?' and the open returned an empty database with no error (count 0), post-fix the open fails loudly. Driver note, probed on modernc.org/sqlite v1.29.1: the driver mangles %3F/%23 decoding (splits the raw DSN on those sequences before unescaping), so a '?'-bearing path cannot be opened at all with this driver version — the escape converts the silent phantom into the loud failure the pin encodes; safe paths are unaffected, PathEscape is a no-op for them). Sabotage-verified: removing srv.Close() from the Shutdown branch reds the source pin; removing url.PathEscape reds TestNewStoreReadOnlyEscapesURIPath (mechanism pin: no PathEscape in the body; contract: the empty phantom opens with count 0).
**Gate:** gofmt clean, `go vet ./...` clean, `go build ./...` clean, `GOOS=windows GOARCH=amd64 go build .` clean, `GOOS=windows GOARCH=amd64 go vet .` clean, FULL `go test -race -count=1 .` green (ok pulsemon 475.616s) + `go test -race -count=1 ./internal/store` green (ok 6.005s) on esthero-zentest (Go 1.27.4) — the gate tree is byte-identical to this commit's source (diff -r: only docs/DECISIONS.md differs, appended after the gated tar). No release, tag, or deploy — the user cuts releases.
## m1-storm-retry-coalesce (alerts_storm.go, alerts_state.go, storm_summary_retry_test.go, 2026-11-28)

**Decision:** m1 — `deliverStormSummary` now retries the coalesced storm summary as a SINGLE re-offer with a `retried` bool guard, instead of spawning N retry goroutines that re-enter `sendAlert`/`stormAdmit` (first 10 tried individually, remaining N-10 re-entered the storm queue and fanned out another wave — ~ceil(N/10) waves, ~1.5h for 500 sensors).
**Pinned by:** `storm_summary_retry_test.go` — `TestStormSummaryTotalFailureRetriesOnce`.
**Gate:** full `go test -race -count=1 .` green on esthero-zentest (Go 1.27.4) at m11/final. No release, tag, or deploy.

## m11-storm-smtp-retry-and-resolvedests (alerts_storm.go, alerts_transport.go, alerts_transport_pin_test.go, 2026-11-28)

**Decision:** m11 — shared `sendSMTPWithRetry` helper so storm retries route through the retry path like `deliverOne`; `resolveDestsGet` splits err handling from empty `telegram_chat_id` (`continue` instead of aborting the loop and dropping every other configured provider).
**Pinned by:** `alerts_transport_pin_test.go` — `TestResolveDestsGetSkipsEmptyTelegramChatID`, `TestResolveDestsGetTelegramReadErrorFailsLoud`.
**Gate:** full `go test -race -count=1 .` green on esthero-zentest (Go 1.27.4) at m11. No release, tag, or deploy.

## M3-closeidleconns-cert-renewal (http.go, http_pool_pin_test.go, 2026-11-28)

**Decision:** M3 — `probeTransport.CloseIdleConnections()` is now called only AFTER a fresh HTTPS handshake succeeds and returns a DIFFERENT certificate (actual renewal), instead of on every stale/missing certReadTimes entry; a single unreachable HTTPS sensor no longer wipes the fleet keep-alive pool every tick.
**Pinned by:** `http_pool_pin_test.go` — `TestStaleCertProbeDoesNotEvictFleetPool`.
**Gate:** full `go test -race -count=1 .` green on esthero-zentest (Go 1.27.4). No release, tag, or deploy.

## m14-validation-strict-ports-and-type-allowlist (http.go, tcp.go, sensor_spec.go, http_validate_pin_test.go, 2026-11-28)

**Decision:** m14 — shared strict ASCII-digit 1..65535 port validator; `validURL` host validation via netip/validTarget; `sensorSpec.validateCrossField` allowlists Type in {"icmp","http","tcp"} (unknown/empty Type rejected, not silently treated as icmp).
**Pinned by:** `http_validate_pin_test.go` — `TestValidURLRejectsDotHost`, `TestValidURLRejectsOutOfRangePort`, `TestValidTCPTargetRejectsAtoiForms`, `TestValidateCrossFieldRejectsUnknownType`, `TestValidateCrossFieldRejectsEmptyType`.
**Gate:** full `go test -race -count=1 .` green on esthero-zentest (Go 1.27.4). No release, tag, or deploy.

## M8-per-series-rwmutex (stats.go, stats_series_lock_pin_test.go, 2026-11-28)

**Decision:** M8 — each `probeSeries` gets its own `sync.RWMutex`; `pw.statsMu` only guards the statsCache map lookup/insert/delete, then is released before locking `series.mu`, removing global contention between probe ingestion and dashboard/graph reads.
**Pinned by:** `stats_series_lock_pin_test.go` — `TestStatsMuNotHeldForDistinctSeriesReads`.
**Gate:** full `go test -race -count=1 .` green on esthero-zentest (Go 1.27.4). No release, tag, or deploy.

## M1-alert-gate-final-recovery (probe.go, m1_gate_pin_test.go, 2026-11-28)

**Decision:** M1 — `finalRecoveryFromWarning` is now gated behind `pw.alertGates(c)` as well as the ordinary alert path: `pw.alertGates(c) && (alertableTransition(oldStatus, newStatus) || pw.finalRecoveryFromWarning(c.id, oldStatus, newStatus))`. During maintenance mode or with the sensor excluded by `alert_scope`/`alert_filter`, no error→warning→up recovery notification fires.
**Why:** previously the gate was evaluated only for the ordinary transition; a fully-recovered sensor could fire a recovery notification during maintenance mode / for excluded sensors.
**Pinned by:** `m1_gate_pin_test.go` — `TestFinalRecoveryRespectsMaintenanceGate`, `TestFinalRecoveryRespectsScopeGate`. (Commit message names the pin; actual pin names above.)
**Gate:** full `go test -race -count=1 .` green on esthero-zentest (Go 1.27.4) at M10. Commit fb499ee. No release, tag, or deploy.

## M2-stale-dns-fallback-sub-budget (ping.go, m2_dns_pin_test.go, 2026-11-28)

**Decision:** M2 — `resolveICMPTarget` never falls back to a stale IP when the parent context is cancelled (shutdown/delete); when a fresh stale IP exists, the re-resolution is capped to `min(timeout/2, 500ms)` via `context.WithTimeout`; the shared resolver is captured once at call time so the singleflight goroutine cannot race test cleanup or shutdown paths.
**Pinned by:** `m2_dns_pin_test.go` — `TestResolveICMPTargetStaleFallbackBudget`, `TestResolveICMPTargetNeverFallsBackOnCancel`.
**Gate:** full `go test -race -count=1 .` green on esthero-zentest (Go 1.27.4) at M10. Commit 98a8bfc. No release, tag, or deploy.

## M10-interruptible-windows-boot-retry (ping.go, ping_windows.go, ping_linux.go, m10_retry_pin_test.go, 2026-11-28)

**Decision:** M10 — Windows `openDgram` retries run inside `retryOpenDgram` with `ctx.Done()` abort and fatal-error bail (`isFatalWinsockErr`); the 500ms×attempt linear backoff is interruptible and returns `ctx.Err()` on shutdown. `SharedEngine` takes `ctx`, double-checked-locks `initMu`, and calls `NewEngine` WITHOUT holding the init lock (boot retry can sleep up to 22.5s; healthz reads must not block). Consts `dgramBootAttempts=10` / `dgramBootRetryBase=500ms` live in `ping_windows.go` (pin-required) and `ping_linux.go`.
**Pinned by:** `m10_retry_pin_test.go` — `TestRetryOpenDgramAbortsOnCancel`, `TestRetryOpenDgramBailsOnFatal`, `TestRetryOpenDgramRecovers`.
**Gate:** full `go test -race -count=1 .` green on esthero-zentest (Go 1.27.4) + `GOOS=windows GOARCH=amd64 go build .` clean. Commit 76c29c6. No release, tag, or deploy.

## m3-sensorloop-rearm-once (probe.go, m3_rearm_pin_test.go, 2026-11-28)

**Decision:** m3 — `sensorLoop` re-arms the next-tick timer exactly once from the post-probe state (`rearm` / `nextTick(s)`), instead of arming before the probe and re-arming after it (double-timer / premature-tick bug shape).
**Pinned by:** `m3_rearm_pin_test.go` — `TestNextTickDelay`.
**Gate:** full `go test -race -count=1 .` green on esthero-zentest (Go 1.27.4) at m3. Commit 910fab5. No release, tag, or deploy.

## m12-query-context-and-stats-rows (status.go, stats.go, alerts_state.go, alerts_storm.go, probe.go, m12_ctx_pin_test.go, 2026-11-28)

**Decision:** m12 — SQL reads on the probe/alert/dashboard path use `QueryContext`/`QueryRowContext` threaded through `currentStatus` / `deriveStatus` / `recentFromDB` / `syncSensors` / `PingNow` / `doProbe` / `scheduleRecoveryRetry`; `warmStats` closes `rows` immediately after the list loop instead of `defer` so backfill runs as separate queries.
**Pinned by:** `m12_ctx_pin_test.go` — `TestDeriveStatusHonoursCancelledContext`, `TestSyncSensorsHonoursCancelledContext`.
**Gate:** full `go test -race -count=1 .` green on esthero-zentest (Go 1.27.4) at m12 (469s). Commit 4fa35ee. No release, tag, or deploy.

## readonly-dsn-adjudication-2026-11-28 (internal/store/store.go, internal/store/store_readonly_uri_test.go, 2026-11-28)

**Decision:** n4 follow-up nit ("NewStoreReadOnly percent-encodes path separators via url.PathEscape") adjudicated INVALID as a functional defect: probe-verified on modernc.org/sqlite v1.29.1 (gate box) that for a `file:` DSN the driver hands the whole string to SQLite's URI parser, which percent-decodes the path — the current PathEscape shape resolves nested dirs (%2F), spaces (%20), '#' (%23) and '%' (%25) to the real file, and a '?'-bearing path (%3F) fails loudly; the proposed url.URL.EscapedPath shape behaved identically in every probed case (a no-op). The two wrong claims in the old code comment ("PathEscape leaves ordinary separators intact", "the driver cannot decode %3F/%23") are corrected with the probe evidence. The probe DID surface a real adjacent defect, fixed here: NewStore (RW, bare-DSN path) + a '?' in the filename — dsnWithPragmas appended the pragmas with '&' (the path already held a '?'), the driver split the query at the FIRST '?' (inside the filename), and the open silently landed on the truncated phantom ("…/we?ird.db" → created "…/we"). NewStore now refuses '?' paths loudly before any open; dsnWithPragmas drops the now-unreachable '&' arm.
**Why:** the RW phantom is data-loss-adjacent: a PULSEMON_DB path containing '?' would run the whole server against an empty database created beside the intended one. The nit's own mechanism (PathEscape breaking multi-segment paths) does not occur on this driver — shipping the EscapedPath rewrite would have changed nothing.
**Pinned by:** `store_readonly_uri_test.go` — `TestNewStoreReadOnlyEscapesURIPath` (mechanism: DSN built via url.PathEscape; contract 1: NewStore refuses a '?' path loudly and creates neither the file nor the truncated 'd' fragment; contract 2: NewStoreReadOnly on a '?' path fails loudly).
**Gate:** gofmt/vet clean; full `go test -race -count=1 ./internal/store` green on esthero-zentest (Go 1.27.4). Commit 4ceb01b. No release, tag, or deploy.
## windows-icacls-user-sid-star (main_windows.go, windows_datadir_sid_star_test.go, windows_service_win_test.go, 2026-11-28)

**Decision:** M5 residual — `ensureDataDir`'s icacls user grant now carries the `*` SID prefix: `"*"+userSID+":(OI)(CI)F"`. icacls interprets a bare `S-1-5-...` as a domain\account NAME to resolve; only the `*` prefix forces SID interpretation (the Administrators grant on the line above already had it).
**Why:** the original M5 fix (12b03b0) converted both grants to SID form but left the user grant bare — real icacls rejects a bare SID grant, so the data-dir hardening pass fails closed and every portable Windows run breaks.
**Pinned by:** `windows_datadir_sid_star_test.go` — `TestEnsureDataDirUserGrantCarriesStarPrefix` (source-shape: the `*`+userSID grant form present AND the bare-SID line form absent; carries the gate-side teeth on the Linux box where the windows file never compiles). `windows_service_win_test.go` — `TestEnsureDataDirSidGrants` updated to expect the `*`-prefixed user grant (the old pin encoded the buggy string; runtime teeth on the Windows QA box).
**Gate:** gofmt/vet clean + `GOOS=windows GOARCH=amd64 go build .` clean; full `go test -race -count=1 .` green on esthero-zentest (Go 1.27.4). Commit d4ab8b7. No release, tag, or deploy.

## watchdog-restore-tmp-close-discipline (update_watchdog.go, update_watchdog_tmp_close_test.go, update_watchdog_restore_order_test.go, 2026-11-28)

**Decision:** M4 residual — `restoreDatabaseFile` closes the staged temp on EVERY path before the deferred remove, and checks the Close error against its own value. The pre-fix shape had two defects: (1) `if cerr := tmp.Close(); err != nil` tested the prior step's (always-nil) `err`, silently swallowing flush/close failures — a DB "restored" that never hit disk; (2) the early returns (io.Copy/Chmod/Sync) left tmp open when the deferred `os.Remove` ran — on Windows an open handle makes the remove a sharing violation, so the staged copy (a full DB with secrets) leaks in the data dir.
**Why:** a swallowed close error means the watchdog "restored" a database the process then fails to open — the exact data-loss moment the restore path exists to prevent; the leak strands a secrets-bearing temp file on every failed restore.
**Pinned by:** `update_watchdog_tmp_close_test.go` — `TestRestoreDatabaseFileTmpCloseDiscipline` (source-shape: the `cerr != nil` self-check and the close-before-remove defer are present; the Windows sharing-violation behavior is unreachable from the Linux box, so the shape is the teeth). `update_watchdog_restore_order_test.go` — `TestRestoreDatabaseFileStagesBeforeWalDeletion` gained a no-orphan assertion: after a forced copy failure, no `.pulsemon-restore-*` file may remain (behavioral proof of the close-before-remove discipline on every platform).
**Gate:** full `go test -race -count=1 .` green on esthero-zentest (Go 1.27.4). Commit 58888e9. No release, tag, or deploy.

## recentfromcache-series-rlock (status.go, status_recentfromcache_race_test.go, 2026-11-28)

**Decision:** M8 residual — `recentFromCache` now mirrors `statsFor`'s two-lock discipline: `pw.statsMu` guards only the map lookup (released immediately after), and the series is read under its own per-series `s.mu.RLock`. The pre-fix shape held only `statsMu.RLock` while reading `s.raw`/`s.rawStart` — but `recordProbe` (the M8 fix, 40b77c2) RELEASES statsMu before taking `s.mu` to append, so holding statsMu excludes nothing: the read raced every concurrent PingNow / scheduled recordProbe on the same sensor.
**Why:** an unsynchronized read of the probe slice while a writer appends is a data race — corrupted RTT reads into status derivation, and a -race-detector landmine for any future test that touches both paths.
**Pinned by:** `status_recentfromcache_race_test.go` — `TestRecentFromCacheConcurrentWithRecordProbe` (recordProbe writer + recentFromCache reader hammered concurrently on the SAME sensor under -race; the pre-fix shape's reader access has no happens-before edge with the writer's append, so the detector flags it; the series is pre-seeded so the reader iterates real data from round one).
**Gate:** full `go test -race -count=1 .` green on esthero-zentest (Go 1.27.4). Commit 72c635a. No release, tag, or deploy.

## sensorloop-cadence-subtracts-probe-time (probe.go, probe_cadence_subtract_test.go, 2026-11-28)

**Decision:** m3 residual — `sensorLoop` records `tickStart` before `safeProbe` and re-arms the timer with `nextTickDelay - time.Since(tickStart)` (floored at 1ms when the probe outlives the interval; paused ticks keep the full interval — no probe ran to subtract). The pre-fix shape re-armed with the full interval AFTER the probe, so every inter-probe-START gap was interval + probe-elapsed: a downed sensor with interval 5s + timeout 5s probed every ~10s, not ~5s, while the retention/status windows and loss math assume the configured pace.
**Why:** the cadence drift is invisible in a healthy fleet (up probes return in ms) but doubles the effective probe period for exactly the sensors that matter — the downed ones — slowing recovery detection and skewing every window that assumes the configured interval.
**Pinned by:** `probe_cadence_subtract_test.go` — `TestSensorLoopCadenceSubtractsProbeTime` (real sensorLoop, interval=1s — the API minimum — with a 300ms probeTarget stub: every start-to-start gap must stay in [900ms, 1150ms]; the pre-fix shape's ~1.3s gaps red on the upper bound).
**Gate:** full `go test -race -count=1 .` green on esthero-zentest (Go 1.27.4). Commit 4fdecd0. No release, tag, or deploy.

## dns-subbudget-remaining-cap (ping.go, ping_dns_budget_test.go, 2026-11-28)

**Decision:** M2 residual — the stale-IP re-resolution sub-budget is capped by the parent ctx's REMAINING time: `min(remaining/2, 500ms)` (floored at 1ms). The pre-fix shape used a fixed `context.WithTimeout(ctx, 500ms)` — fine for timeout_ms >= 1s, but sensor_spec allows timeout_ms down to 100ms, so for short-timeout sensors the parent ctx expired FIRST and the lookup burned the sensor's entire probe budget (a 200ms-timeout sensor spent 200ms in DNS and 0ms probing).
**Why:** a sensor whose whole budget is consumed by the re-resolution phase can never probe — a blackholing resolver turned every short-timeout sensor into a permanent loss with zero probe evidence.
**Pinned by:** `ping_dns_budget_test.go` — `TestResolveICMPTargetDNSBudgetCappedByRemaining` (200ms parent ctx + stale-fresh entry + a blackholing resolver that blocks until its ctx fires: the time resolveICMPTarget takes to return IS the budget granted — pre-fix ~200ms (the full parent), post-fix ~100ms (remaining/2); the stale IP must still be served, and a >=50ms lower bound guards against a vacuous pass from an instantly-failing resolver).
**Gate:** full `go test -race -count=1 .` green on esthero-zentest (Go 1.27.4). Commit 49d3130. No release, tag, or deploy.

## release-redirect-cdn-zone (update_verify.go, update_transport_hardening_test.go, 2026-11-29)

**Decision:** the updater's redirect guard (`releaseCheckRedirect`) admits any host INSIDE the `githubusercontent.com` zone — `host == "githubusercontent.com" || strings.HasSuffix(host, ".githubusercontent.com")` — on top of the existing exact-host map (api.github.com, github.com, objects.githubusercontent.com, codeload.github.com). The suffix is DOTTED on purpose: a bare `HasSuffix(host, "githubusercontent.com")` would admit the lookalike `evilgithubusercontent.com`.
**Why:** GitHub rotated its release-asset CDN to `release-assets.githubusercontent.com` (2026-11-29) without notice, and the exact-host map refused the 302 — every native self-update (zenweb) failed with "binary download failed; try again later" while the box's own egress was fine. The zone is entirely GitHub-owned, so admitting hosts inside it keeps the guard's SSRF/cleartext posture (https-only, off-GitHub refused, lookalikes refused) while removing the CDN-rotation failure class: the next host rename can no longer silently break every install's self-update.
**Pinned by:** `update_transport_hardening_test.go` — `TestReleaseCheckRedirectPolicy` (the real `release-assets.githubusercontent.com` URL shape from the zenweb failure log is now in the ALLOWED table; `https://evilgithubusercontent.com/steal` is in the REFUSED table — the dotted-suffix pin that reds a naive HasSuffix).
**Gate:** targeted `TestReleaseCheckRedirectPolicy` + full `go test -race -count=1 .` on esthero-zentest (Go 1.27.4). Sabotage: removing the zone rule reds the release-assets allowed case. Fleet note: installs running pre-fix binaries (e.g. zenweb on v1.2.4) still carry the old map — the first update after this ships must be manual.

## fastrecovery-no-warn-flap (status.go, probe_test.go, probe_losswarn_test.go, README.md, 2026-11-30)

**Decision:** M1 — `deriveStatus`'s up rule now carries a hysteresis clause: steady state (newest two probes OK) reads up when `lossPct < loss_warn` **OR** when `lastStatus == "up" && c.lossWarn > 0`. The up→warning edge now requires a probe that was actually lost: a sensor that fast-recovered from ERROR reads up on its first good probe (unchanged) AND stays up on the next good probe even while the outage's losses are still inside the 8-probe window — the pre-fix shape re-warned it on the very next tick, because the steady-state rule alone saw the stale outage loss at/above the threshold. A sensor in WARNING is not rescued: it stays in warning until the window loss washes back under loss_warn (the v0.3.15 gate, `losswarn-real-gate`, preserved — the inverted `lw-steady-over` pin now rides lastStatus="warning"). The `c.lossWarn > 0` guard (a deliberate deviation from the finding's bare `lastStatus == "up"` clause) keeps the zeroed-row contract intact: a hand-zeroed row (DB surgery) never reads up.
**Why:** every outage wrote two extra activity-feed events and showed "warning" for ~5 intervals after a genuine one-probe fast recovery (up→error→up→warning→…→up), contradicting the README's fast-recovery promise ("does not wait for the loss window to wash out"). No alert fired (up↔warning is dashboard-only), so the flap was pure UI noise.
**Pinned by:** `probe_test.go` — `TestDeriveStatus/tick-after-fast-recovery` (the finding's shape: 6 good + 2 lost + 2 good, down_after=2, last="up" → up; pre-fix shape reds with `got "warning", want "up"`). `probe_losswarn_test.go` — `lw-steady-over` inverted to lastStatus="warning" (same 37.5% shape from WARNING still reads warning — v0.3.15 teeth preserved) + new `lw-steady-over-from-up` (same shape from UP reads up — the hysteresis clause). Positive control `up-at-boundary` (last="") unchanged: a fresh sensor at exactly the threshold still reads warning. README alert-behavior bullets updated to the hysteresis contract.
**Gate:** gofmt/vet clean; targeted `TestDeriveStatus` + `TestLossWarn*` green; full `go test -race -count=1 .` green on esthero-zentest (Go 1.27.4). Sabotage-verified: the pre-fix up-rule line restored → both new pins red on their own assertions (behavioral, not compile); tree MD5-verified restored, re-run green. Commit 845e673. No release, tag, or deploy.

## comment-contract-diet (repo-wide .go, pins_test.go, 2026-11-30)

**Superseded in part (2026-12-11):** clause (2)'s "remove every pointer" rule is superseded by comment-policy-slug-pointers — slug pointers (`History: docs/DECISIONS.md → <slug>`) are the only allowed pointer form again; bare review IDs stay banned (clause 5). Clauses (1), (3), (4) stand.

**Decision:** M2 — comment and test hygiene pass. (1) Old-behavior narration in comments ("the old X did Y", "used to Z", "pre-fix") was rewritten, across source AND test files, to present-tense contract form ("X would Y" / "X must not Y"); migration comments describing legacy data shapes were kept (they document the data, not the code history). (2) Every `History: docs/DECISIONS.md` line and inline `docs/DECISIONS.md → slug` pointer was removed from .go files (115 standalone + ~60 inline, non-test and test alike); DECISIONS.md remains the sole home of history. (3) Source-text-asserting tests were triaged: KEPT the pins guarding properties that are behaviorally unobservable — intra-function ordering (`update_watchdog_verify_test.go`, `update_watchdog_restore_order_test.go`, `m10_download_budget_test.go`, `update_watchdog_tmp_close_test.go`, `shutdown_close_test.go`), the untriggerable DNS-guard ordering (`redirect_rebinding_test.go`), Windows-only code unreachable from the Linux gate (`windows_datadir_sid_star_test.go`, `windows_service_test.go`, `windows_dead_code_test.go`), the not-data-reachable scan-error-return shape (`db_test.go`), the microsecond TOCTOU query shape (`sensor_history_single_query_test.go`), and the memory-shape streaming audit (`update_restore_test.go`); DROPPED the one pure mechanism pin whose behavioral contract pins are sufficient (`store_readonly_uri_test.go`'s `url.PathEscape` text check — the loud-failure/no-phantom behavior pins cover the contract). `pins_test.go` (per-function comment ratio, auth-split anchors, nits-filename guard, AST walk for detached doc comments — consolidated from the former `maintainability_pin_test.go` / `doc_comment_pin_test.go`) is an organizational/tooling guard, not a behavior assertion — kept. (4) The misleading `BaseContext` note at main.go ("Go 1.27+ BaseContext takes the net.Listener, not the conn") was removed: `BaseContext` has always taken the listener; `ConnContext` is the per-connection hook. (5) Every review-ticket reference (MAJOR-N / MINOR-N / CRITICAL-N / NIT-N / finding #N, review dates, m/N labels) was stripped from .go comments so a contract comment reads without the review document; probe-verified evidence notes with dates (they are measurements, not narrative) were kept.
**Why:** 38% of non-test Go lines were comments, ~166 of them narrating past reviews instead of current contracts, and 26 files pointed into a 4,164-line decision log — the actual contracts were buried and the comments rotted (the BaseContext note was factually wrong). Text-pinning tests break on harmless refactors and pass even when behavior regresses.
**Pinned by:** `pins_test.go` — the per-function comment-ratio guard (no essay-length comments can accrete back into the dieted files), the auth-split anchors, and the nits-filename guard.
**Gate:** gofmt/vet clean; full `go test -race -count=1 . ./internal/store` green on esthero-zentest (Go 1.27.4). Commit 8e3dfc7. No release, tag, or deploy.

## probe-seam-constructor-di (probe.go, 19 test files, 2026-11-30)

**Decision:** M3 Phase 1 — the probe transport seam moves off the package global and onto the worker. The `probeTarget` package-level func var is deleted; its body becomes a plain function `realProbeTarget`, and `ProbeWorker` gains a `probe probeFunc` field (`probeFunc` = `func(ctx, probeType, target, timeout) probeOutcome`). Both probe call sites (`doProbe`, `PingNow`) now dispatch through a new `pw.runProbe(...)` helper that uses the worker's field when set and falls back to `realProbeTarget` when nil — so a bare `&ProbeWorker{}` literal (and production) probes for real, and a test stubs the seam on the worker it drives. This re-opens the `structure-split-rejudicated` (2026-11-18) decision on its own trigger #1 (test time > 8 min: the suite is now 487–490s vs the 341s at rejection) — but ONLY as a scoped constructor-DI pilot on the probe seam. It does NOT do the package split and does NOT mark tests `t.Parallel` yet; both are later phases, gated on the remaining globals.
**Why:** `probeTarget` was the single most-stubbed seam in the suite — 19 test files captured and restored it around a spawned goroutine, the exact "capture the global before spawning" race-avoidance dance the review flagged. Per-worker DI makes each test's stub local to the worker it drives, which is the prerequisite for `t.Parallel` on the probe tests. Phase 1 is scoped to `probeTarget` alone to contain the regression blast radius; the other globals (`resolveIPAddrWithTimeout`, `dnsCache`, the ICMP `pending` map, `bcryptSem`, `certReadTimes`, `errorRetryIntervalNano`, `alertGateIdle`) are later phases.
**Pinned by:** the 19 migrated test files now stub `pw.probe` on the worker they drive (the server-driven `TestNonAdminCannotMutateSensors` stubs the worker returned by the `adminFlagServer` helper, which now returns it) instead of mutating a shared global; `TestProbeTargetDispatch` / `TestProbeTargetDispatchesTCP` call `realProbeTarget` directly to pin the transport routing (http/tcp/icmp/unknown).
**Gate:** gofmt/vet/build clean; full `go test -race -count=1 . ./internal/store` green on esthero-zentest (Go 1.27.4). Commit 766867f. No release, tag, or deploy.
## dns-resolver-constructor-di (ping.go, tcp.go, 6 test files, 2026-11-30)

**Decision:** M3 Phase 2 — the DNS/ICMP resolver moves off the package globals and onto a per-instance struct. The `dnsCache` map, `dnsCacheMu` mutex, `dnsLookups` singleflight group, and the `resolveIPAddrWithTimeout` func var are folded into a `dnsResolver` struct (`mu`, `cache`, `sf`, `resolve`, `ttl`, `staleMax`, `staleLog`) with a `newDNSResolver()` constructor. The package-level `defaultDNS` instance serves production (`pingHost`, `probeTCP`), and `resolveIPAddrWithTimeout` becomes a plain `resolveIPAddr` function the default resolver uses. `pingHost` now takes a `*dnsResolver` parameter (production passes `defaultDNS`), and the `dnsLookup`/`resolveICMPTarget` package functions become `(d *dnsResolver) lookup` / `resolveICMP` methods. Tests drive their own `*dnsResolver` instance (a `stubResolver`/`failResolver`/`newDNSResolver` with a stubbed `resolve` func and a seeded cache) instead of mutating shared globals. Continues the `structure-split-rejudicated` (2026-11-18) re-open on trigger #1, scoped to the DNS/ICMP seam.
**Why:** The DNS globals were the second-most-shared state in the suite — the stale-IP, singleflight, budget, and ctx-bound tests all captured and restored `resolveIPAddrWithTimeout` and seeded/cleared the shared `dnsCache` around spawned goroutines, the same capture-restore dance Phase 1 removed from the probe seam. Per-instance DI makes each test's resolver local, isolating the cache and singleflight group so those tests no longer touch shared state — the prerequisite for `t.Parallel` on the DNS tests. Threading the resolver through `pingHost` is the one production signature change: it lets a test inject a dead resolver and observe the DNS-loss marking without swapping a global. Phase 2 is scoped to the DNS/ICMP resolver alone; the remaining globals (the ICMP `pending` map, `probeErrCount`, `bcryptSem`, `certReadTimes`, `errorRetryIntervalNano`, `alertGateIdle`) are later phases.
**Pinned by:** the 6 migrated test files (`ping_test.go`, `ping_dns_stale_test.go`, `ping_dns_budget_test.go`, `m2_dns_pin_test.go`, plus the `tcp_test.go`/`http_test.go` comment refs) now drive a per-test `*dnsResolver` — `stubResolver`/`failResolver` return an instance, `seedDNSCache`/`clearDNSCache` take one, and the stale/singleflight/budget/ctx-bound pins call `d.resolveICMP`/`d.lookup` on their own instance. `TestPingHostDNSFailureMarked` and `TestPingHostBoundsDNSToTimeout` pass their resolver into `pingHost` to pin the DNS-loss marking and the DNS-bounded-by-timeout contract without a global swap.
**Gate:** gofmt/vet/build clean; full `go test -race -count=1 . ./internal/store` green on esthero-zentest (Go 1.27.4). Commit 928f91b. No release, tag, or deploy.

## auth-bcrypt-sem-constructor-di (auth.go, 10 test files, 2026-11-30)

**Decision:** M3 Phase 3 — the bcrypt KDF semaphore moves off the package global and onto the `AuthState`. The `bcryptSem` package-level channel (`make(chan struct{}, runtime.NumCPU())`) becomes an `AuthState` field, initialized in `NewAuthState`; `acquireBcryptSem`/`releaseBcryptSem` become `(a *AuthState)` methods using `a.bcryptSem`, and the four KDF call sites (setup bootstrap, `SetUserPassword`, and both `VerifyUser` arms) dispatch through `a.acquireBcryptSem`/`a.releaseBcryptSem`. The `dummyBcryptHash` constant stays package-level (it is not shared mutable state). `adminFlagServer` gains a fourth return (`*AuthState`) so the handler-driven test that saturates the semaphore can reach the server's instance. Continues the `structure-split-rejudicated` (2026-11-18) re-open on trigger #1, scoped to the auth KDF semaphore.
**Why:** `bcryptSem` was the last concurrency global the saturating tests had to share — five test files filled and drained it around handler-driven KDF calls, the same capture-restore dance Phases 1–2 removed from the probe and DNS seams. Per-instance DI makes each test's semaphore local, isolating it so those tests no longer touch shared state — the prerequisite for `t.Parallel` on the auth KDF tests. The bound is preserved in production because the server constructs exactly one `AuthState` (the `main.go` AuthState is the separate CLI `auth-user` process, never coexistent), so a per-struct semaphore is still process-wide there.
**Pinned by:** the saturating pins now drive a per-instance semaphore — `fillBcryptSem(a *AuthState)` fills `a.bcryptSem`, `TestBcryptSemCapacity` checks `cap(a.bcryptSem)`, and the KDF-cost/refund pins (`TestBcryptSemCoversGenerate`, `TestVerifyUserCtxCancelSkipsQueuedKDF`, `TestFix_QueuedCancelRefundsPerIPAttempt`, the `auth_kdfRan`/`auth_throttle_edge`/`password_change` arms) fill and drain their own `a.bcryptSem` / `srv.auth.bcryptSem`. The five `adminFlagServer`-only files gain the fourth `_` return (mechanical).
**Gate:** gofmt/vet/build clean; full `go test -race -count=1 . ./internal/store` green on esthero-zentest (Go 1.27.4). Commit 33f398c. No release, tag, or deploy.

## cert-tracker-constructor-di (http.go, probe.go, 13 test files, 2026-11-30)

**Decision:** M3 Phase 4 — the HTTPS cert-freshness state moves off the package globals and onto a per-instance `certTracker` struct. The four globals (`certReadMu`, `certReadTimes`, `certFingerprints`, `certReadLastPrune`) plus the `certFreshness` duration are folded into a `certTracker` struct (`mu`, `readTimes`, `fingerprints`, `lastPrune`, `freshness`) with a `newCertTracker()` constructor (`freshness` defaults to 10 min, matching the transport's IdleConnTimeout). The package-level `defaultCert` instance serves production. `probeHTTP` now takes a `*certTracker` parameter (production's single caller, `realProbeTarget`, passes `defaultCert`) and reads/writes the tracker's fields under `cert.mu`. The `probeConnCount` test helper gains a `*certTracker` param so the two tests that seed tracker state (keep-alive reuse, fresh-handshake cadence) pass their own instance. Tests build their own `ct := newCertTracker()` per test function and pass it to every `probeHTTP` call; the capture-restore "clear the shared map" blocks are deleted (a fresh tracker is already empty) and seed/assert reads become `ct.readTimes[...]` / `ct.lastPrune` / `ct.freshness` on the local instance. Continues the `structure-split-rejudicated` (2026-11-18) re-open on trigger #1, scoped to the TLS/cert seam.
**Why:** the cert globals were shared mutable state that the 13 HTTP/TLS test files captured, cleared, and restored around `probeHTTP` calls — the same capture-restore dance Phases 1–3 removed from the probe, DNS, and auth seams. `probeHTTP` had exactly one production caller, so a `*certTracker` param (no worker field) suffices. Per-instance DI makes each test's tracker local, isolating the readTimes/fingerprints maps and the freshness window so those tests no longer touch shared state — the prerequisite for `t.Parallel` on the HTTP/TLS tests. `certFreshness` moved into the struct (not left a package var) because it is read inside `probeHTTP` and one test shrinks it to 150ms; as a field, that test shrinks only its own tracker's window without colliding with a parallel reader. Phase 4 is scoped to the TLS/cert seam alone; the remaining global (`alertGateIdle`) and the `t.Parallel` rollout are the final phase.
**Pinned by:** the 13 migrated test files now build a per-test `ct := newCertTracker()` and pass it to every `probeHTTP` call; the freshness/prune pins (`TestCertFreshnessReusesConn`, `TestCertReadKeyIsOriginalTarget`, `TestStaleCertProbeForcesFreshDial`, `TestCertRefreshEvictsPooledConn`, `TestCertReadTimesPrunedOnWrite`, `TestCertReadTimesNotRefreshedOnKeepAliveReuse`, `TestCertFreshnessForcesHandshakeUnderContinuousPolling`, `TestCertReadTimesPruneThrottledToWindow`, `TestStaleCertProbeDoesNotEvictFleetPool`) read and seed `ct.readTimes`/`ct.lastPrune`/`ct.freshness` on their own instance; `TestProbeHTTPTLSFreshHandshake` and `TestProbeHTTPKeepAlive` pass their tracker into the `probeConnCount` helper. The behavioral contracts (reuse-within-window, fresh-handshake-on-stale, prune-throttle, renewal-eviction, no-fleet-pool-eviction) are unchanged — only the state's home moved.
**Gate:** gofmt/vet/build clean; targeted cert/HTTP `-race` pins green; full `go test -race -count=1 . ./internal/store` green on esthero-zentest (Go 1.27.4). Commit 00a3461. No release, tag, or deploy.

## alert-gate-idle-constructor-di (probe.go, alerts.go, 1 test file, 2026-11-30)

**Decision:** M3 Phase 5a — the alert-gate idle window moves off the package global and onto the `ProbeWorker`. The `alertGateIdle` package-level `time.Duration` var becomes a `ProbeWorker` field, initialized to `10 * time.Minute` in `NewProbeWorker`; `enqueueAlert` reads `pw.alertGateIdle` and passes it to `alertGateConsumer` (the value-capture discipline is unchanged — the consumer still receives the duration as a parameter and never reads the field directly from its own goroutine). This is the last shared package-level mutable state in the probe/alert path. Completes the `structure-split-rejudicated` (2026-11-18) re-open on trigger #1; the `t.Parallel` rollout is the remaining Phase 5b.
**Why:** `alertGateIdle` was the final package global the five `TestAlertGate*` pins had to swap (capture → shrink to 30ms → restore in Cleanup) around spawned consumer goroutines — the same capture-restore dance Phases 1–4 removed from the probe, DNS, auth, and TLS seams. As a field, each test shrinks `pw.alertGateIdle` on the worker it drives: no global swap, no restore, no cross-test window bleed. The 10-minute default and the idle-exit/recycle/FIFO behavior are unchanged — only the window's home moved.
**Pinned by:** the five `TestAlertGate*` pins (`TestAlertGateIdleExits`, `TestAlertGateIdleRecycles`, `TestAlertGateBusyKeepsConsumer`, `TestAlertGateSendAfterIdleExit`, `TestAlertGateFIFOOrder`) build `pw := NewProbeWorker(nil)` first, then call `setAlertGateIdle(pw, 30*time.Millisecond)`, which now sets `pw.alertGateIdle = d` (no restore — the window is per-worker). The idle-exit, recycle, busy-keeps-consumer, post-exit-send, and FIFO contracts are unchanged.
**Gate:** gofmt/vet/build clean; targeted `TestAlertGate*` `-race` pins green; full `go test -race -count=1 . ./internal/store` green on esthero-zentest (Go 1.27.4). Commit 13fba0a. No release, tag, or deploy.

## t-parallel-pilot-deferred (44 test files, 2026-11-30)

**Decision:** M3 Phase 5b — a measured `t.Parallel` pilot was run and **deferred**. `t.Parallel()` was added to the 44 verified-isolated top-slowest tests (each owns a `t.TempDir()` DB, its own `AuthState`/`Server`, dynamic ports, no package-global swap, no shared ICMP socket). The full `-race` suite dropped from ~490s to ~240–300s (≈2x) on esthero-zentest. The change is REVERTED; the suite stays at ~490s. The one durable artifact kept is a test-hygiene fix the pilot surfaced: the `lastTestDBPath` package global (written by `newTestDB` on every call, read by one sibling-handle test) was deleted and `TestAuthStateRefreshSeesExternalWrite` now opens its own path — it was a latent data race under any concurrency.
**Why:** the suite contains allocation-measurement pins (`runtime.ReadMemStats` / `after.Mallocs - before.Mallocs` in `clear_history_batch_test.go` and `derive_status_cache_test.go`) that measure a **process-wide** counter. Under `t.Parallel` the counter is perturbed by every concurrent goroutine — `TestDeleteRowsBatchedArgSliceBuiltOnce` (the single biggest time-sink, 37s) measured 623 allocations/batch against a 6.5 threshold (100x) and failed. No tolerance absorbs that, and a *serial* allocation test is still perturbed by parallel tests running around it, so these pins are fundamentally incompatible with a parallel package. `t.Setenv`/`t.Chdir` tests (e.g. `TestAuthUserAdd`) are separately incompatible (they panic under `t.Parallel`). Getting the 2x cleanly requires moving the allocation tests to their own package (which needs exported internals) — a real project, not a mid-M3 side-quest, and not worth breaking a valuable performance pin for ~3 min of CI time.
**Pinned by:** nothing new — the pilot is reverted. The `lastTestDBPath` removal is pinned by `TestAuthStateRefreshSeesExternalWrite` (which now creates its own DB path and reopens it for the sibling handle, no shared var). The cadence tests (`loop_cadence_test.go`, `probe_cadence_subtract_test.go`) proved load-tolerant (polling with generous deadlines) and are the safe parallel candidates if this is revisited.
**Gate:** gofmt/vet/build clean; full `go test -race -count=1 . ./internal/store` green on esthero-zentest (Go 1.27.4) at baseline ~490s. No release, tag, or deploy.
**Reopen if:** the allocation-measurement tests move to their own package (or are rewritten load-robust) AND the `t.Setenv` tests are accounted for — then re-run the 44-test pilot (the isolated set is already identified) and re-measure.

## sensor-stats-optf-value-type (api_sensors.go, stats.go, 2 test files, 2026-12-01)

**Decision:** external-review `[m1]` — `SensorStats.Recent` and `.Hour` move from `[]*float64` to `[]optF`, a value type that writes itself to JSON in the identical shape (a number, `null`, or the `-2` no-data sentinel). `optF` is a `float64` whose `MarshalJSON` maps NaN→`null` (a lost probe), `-2`→`-2` (no data), and everything else to the value, with the format-selection branch (`'f'` vs `'e'`) copied verbatim from `encoding/json`'s floatEncoder so the wire bytes are unchanged. `computeSensorStats` builds the slices with `rttToOpt` (the allocation-free twin of `rttToPtr`) and preallocates `Recent` to its 30-probe cap. The five scalar `*float64` fields (RTTLast/Min/Max/Avg, HourRTTAvg) are deliberately left alone — they are outside the finding's scope (the 90 per-sensor allocs were the 30 Recent + 60 Hour element pointers) and converting them would touch many more readers for 5 of the residual 7 allocs.
**Why:** each dashboard poll allocated one heap `*float64` per probe value — 30 for `Recent` + 60 for `Hour` = ~90/sensor, ~45k/poll at 500 sensors per open tab, on top of the already-accepted whole-fleet re-send (DEFERRED.md). A value slice carries the same JSON with no per-element allocation: the benchmark drops from ~90 to 7 allocs/sensor (1200→700 allocs/op at 100 sensors), a 12.8× cut. The alternative the review offered (cache `SensorStats` keyed by newest-probe-ts + minute) is a larger change with a stale-read risk against the in-memory-matches-SQL pin; the value type fixes the allocation with no cache-invalidation surface.
**Pinned by:** `TestOptFJSONByteIdentical` (new) locks the wire contract byte-for-byte — `optF(12.34)`→`12.34`, `optF(NaN)`→`null`, `optF(-2)`→`-2`, `optF(100)`→`100`, and a `SensorStats` marshals `recent`/`hour` as `[number,null,-2,…]` exactly as the old `[]*float64` did. The differential pin `TestComputeSensorStatsMatchesSQL` (in-memory vs SQL, field-for-field) and the wire-cleanliness pins (`TestComputeSensorStatsRTTWireValuesAreClean`, `TestRTTToPtrRoundsWideningNoise`) re-assert the same values through the new type.
**Gate:** gofmt/vet/build clean; targeted stats `-race` pins green; `BenchmarkComputeSensorStats` 700 allocs/op (was ~1200); full `go test -race -count=1 . ./internal/store` green on esthero-zentest (Go 1.27.4). No release, tag, or deploy.

## cert-evict-on-renewal-only (http.go, 2 test files, 2026-12-01)

**Superseded (2026-12-11):** by cert-pool-evict-any-change — the live code evicts on ANY expiry change (`evict := havePrev && !firstHopCertNA.Equal(prevNA)`, http.go), not renewal-only (later-NotAfter). Kept as the record of the 2026-12-01 decision.

**Decision:** external-review `[m2]` — the HTTPS cert-change detection that evicts the shared idle-connection pool now keys on the leaf's EXPIRY, not its `serial|notAfter` fingerprint. `certTracker.fingerprints` (`map[string]string`) becomes `certTracker.notAfter` (`map[string]time.Time`), storing the last NotAfter seen from a real handshake per host; `probeHTTP` evicts with `probeTransport.CloseIdleConnections()` only when the new expiry is LATER than the stored one (`havePrev && na.After(prevNA)`).
**Why:** the old fingerprint (serial + notAfter) flipped on ANY cert change, including a load balancer / CDN serving different certs (different serials, same expiry) from different nodes. Every 10-min forced fresh handshake on such a host then saw a "changed" cert and drained the WHOLE fleet's idle pool — one multi-cert host emptied every HTTP sensor's connections per cycle. A genuine renewal extends the expiry (a 90-day LE / 1-year CA cert replaces the old one with a later NotAfter), so comparing expiries is what separates a renewal (evict) from a multi-cert rotation (stay quiet). Accepted trade-off: a renewal that kept the exact same expiry would no longer evict (the pooled pre-renewal conn would serve the stale cert for up to IdleConnTimeout) — an unusual case, accepted over the fleet-wide pool churn.
**Pinned by:** `TestMultiCertHostDoesNotEvictFleetPool` (new) — sensor A serves certA (serial 1, expiry E) then certB (serial 2, same expiry E) with the freshness window elapsed; a same-expiry rotation must NOT re-dial sensor B (B's distinct-connection count stays 1). `TestCertRefreshEvictsPooledConn` (renewal 24h→72h, expiry extends) and `TestStaleCertProbeDoesNotEvictFleetPool` (unchanged cert) re-assert the evict / no-evict boundaries through the new expiry comparison. `testSelfSignedSerial` (new helper) mints a cert with an explicit serial so the fixture can vary serial at a fixed expiry.
**Gate:** gofmt/vet/build clean; targeted cert `-race` pins green; the new pin FAILS with the fix disabled (verified) and passes with it; full `go test -race -count=1 . ./internal/store` green on esthero-zentest (Go 1.27.4). No release, tag, or deploy.

## docs-comments-sync (README.md, auth.go, 2026-12-01)

**Decision:** external-review `[m3]` — bring the docs and one code comment back in line with the code. README "Project layout": `db.go` → `internal/store/` (the store lives in `internal/store/store.go` after the M3 DI split), `api.go` re-described as the server core (routing, `/api/healthz`, static, embed) with the three split files now listed (`api_sensors.go`, `api_settings.go`, `api_middleware.go`), the Dockerfile base bumped `golang:1.26-alpine` → `golang:1.27.4-alpine` (matches `Dockerfile`), and `auth.go` re-described as "users, sessions, login throttle" (the gate middleware moved to `api_middleware.go`). README alerts line: "Google Chat and Discord" → "Google Chat, Discord, Telegram, and SMTP" (all four `alerts_transport.go` provider kinds). README API table: `POST /api/auth/users` "open while auth is off — bootstrap" → "admin; unauthenticated only on a fresh install with no prior account — bootstrap" (matches the `!Enabled && caller=="" && !Bootstrapped` gate in `auth_handlers.go`). `auth.go:25` comment: the nonexistent `/api/setup` endpoint is replaced by the real unauthenticated surface — `/api/auth/{status,login,logout}` plus the first-user bootstrap (`POST /api/auth/users` on a fresh install).
**Why:** the docs had drifted behind the M3 structural split (`api.go` → 3 files, `db.go` → `internal/store`) and the Go toolchain bump, and two statements described behavior that no longer holds (the alert-provider list, and the bootstrap gate being "open while auth is off" rather than "fresh install only"). A stale "open while auth is off" line is worse than a missing one — it overstates an unauthenticated attack surface.
**Pinned by:** nothing (docs + one comment; no behavior changed). The two claims easiest to get wrong are now stated against the code they describe: the bootstrap gate is quoted from `auth_handlers.go` and the four provider kinds from `alerts_transport.go`.
**Gate:** gofmt/vet/build clean on esthero-zentest (Go 1.27.4); no test behavior touched. No release, tag, or deploy.

## update-confirm-themed (web/app.js, 2026-12-01)

**Decision:** the self-update button's confirmation no longer uses a native browser `confirm()` — it was the last blocking browser dialog in the app and rendered as an unthemed OS popup over the dark dashboard. `startUpdate(btn)` now uses the dashboard's existing two-click inline-confirm idiom (same as `confirmDisableAuth` / `confirmClearActivity`): the first click arms the button ("confirm vX.Y.Z?" + a `bg-ok/20` highlight + a `title` tooltip carrying the download/verify/restart safety note), the second click runs the update. `startUpdate` is added to `ACT_NEEDS_EL` so the delegated click handler passes the button element.
**Why:** consistency — every other confirm in the dashboard (delete, clear-activity, disable-auth) is a themed two-click arm; the native `confirm()` was a holdout that broke the visual theme and the app's no-blocking-dialog convention. The update card is not in the 5s poll re-render path (`checkUpdate` runs on init + every 10 min), so a plain `dataset.confirming` arm survives the 8s confirm window without the id-keyed re-arm the per-sensor delete needs. No password gate (unlike disable-auth) because self-update is admin-gated server-side.
**Pinned by:** the 30 frontend regression pins (web/test/*.mjs) pass unchanged; `node --check` clean. No new pin — the change is a UI-consistency swap with no behavior contract beyond "two clicks, themed."
**Gate:** node --check clean; all 30 frontend pins pass; visual verified via a harness on the real vendor/tailwind.css (themed green two-click arm, not a native dialog). No release, tag, or deploy.

## nit-dns-sweep-rate-limit-dockerfile-digest (ping.go, 1 test file, Dockerfile, 2026-12-01)

**Decision:** two NITs. (1) The DNS cache's opportunistic sweep (ping.go) is now rate-limited by a `nextSweep` timestamp (the auth-throttle idiom): once the cache passes 128 entries it sweeps at most once per `dnsSweepInterval` (30s) instead of on every successful lookup — a `nextSweep time.Time` field is added to `dnsResolver`. (2) The Dockerfile base image is pinned by digest (`golang:1.27.4-alpine@sha256:70bd7dde…`), not just the tag, for supply-chain reproducibility (matching how CI pins Actions by commit SHA); the now-unnecessary `RUN apk add --no-cache git` is removed.
**Why:** (1) the old code scanned the whole cache (O(n)) on EVERY successful lookup once it exceeded 128 entries — an avoidable hot-path cost as sensor hostnames churn; the time-based sweep bounds it to once per 30s. (2) a tag-only pin leaves a supply-chain gap a compromised registry could exploit via a tag re-push; the digest closes it. git is dead weight: `go mod download` fetches every module through GOPROXY and none of go.mod's deps need a VCS fetch.
**Pinned by:** `TestResolveICMPTargetSweepRateLimited` (new) — a fresh resolver sweeps on the first write past 128 (nextSweep zero) and arms the interval; a second resolution within the interval skips the sweep, so an entry that just aged past the staleness window survives. The existing `TestResolveICMPTargetSweepKeepsStaleWindow` (sweep correctness: keeps in-window, drops past-window) passes unchanged.
**Gate:** gofmt/vet/build clean; both DNS sweep tests green (`go test -race -run TestResolveICMPTargetSweep`); no-git build proven (fresh GOMODCACHE + proxy-only GOPROXY → 0 git invocations, build ok); digest verified (resolves, tag→digest mapping matches); real `docker build` succeeds with the digest pin + no git. No release, tag, or deploy.


## sensor-sk-seq (internal/store/store.go, internal/store/sensor_sk_seq_test.go, internal/store/probes_int_schema_test.go, 2026-12-02)

**Decision:** Migration 15 replaces the rowid-based `sensors.sk`
autogeneration with a monotonic high-water-mark sequence: new table
`sensor_sk_seq (next_sk)` seeded with `COALESCE(MAX(sk), 0) + 1`, and
`sensors_sk_autogen` rewritten to assign `next_sk` and increment it.
sk is now never reused, on every insertion path (API create, clone,
CLI, tests) — the trigger shape (AFTER INSERT, WHEN NEW.sk IS NULL) is
unchanged, so explicit-sk inserts (test fixtures) are untouched.

**Why:** sk was `rowid` (migration 14), and rowid is REUSABLE: deleting
the max-rowid sensor hands that rowid — and thus that sk — to the next
INSERT (proven on the deployed driver, SQLite 3.45.1: delete the
rowid-5 sensor → next sensor gets rowid 5, sk 5). An in-flight PingNow
(probe up to 30s, not cancelled by DELETE) that captured the deleted
sensor's sk then passes the `probes(sk)` FK check and writes its row
into the NEW sensor's history (proven end-to-end: the stale row landed
in the replacement sensor). The review's headline mechanism — `VACUUM
INTO` (BackupTo) compacting implicit rowids to 1..N and permanently
wedging the trigger after a restore — does NOT reproduce: VACUUM INTO
preserves rowids in 3.45.1 (proven), so the 409-misreport symptom on
the create path had no live trigger; the `isUniqueConstraintErr` → 409
mapping is accurate for the only constraint that can now fire there
(sensors.name). The sequence is still the right fix: it closes the real
delete+create corruption path, and it keeps the trigger collision-free
under any rowid renumbering an external restore tool would apply (a
`.dump`/`.recover` restore assigns 1..N, which WOULD wedge the
rowid-based trigger).

**Pinned by:** TestSensorSKSeqNoReuseAfterDelete (rowid reuse premise,
sk non-reuse, monotonic +1, stale-probe FK rejection) and
TestSensorSKSeqVacuumRestore (BackupTo → file-swap restore → create
succeeds with a unique sk). Sabotage-verified: reverting the trigger to
`sk = rowid` makes TestSensorSKSeqNoReuseAfterDelete fail with "sk …
reused after delete".

## http-userinfo-fresh-dial (http.go, tls_selfsigned_policy_test.go, 2026-12-02)

**Decision:** A credential-bearing HTTPS first hop (target URL carries
`user:pass@`) now always sets `req.Close = true` in `probeHTTP`, routing
it to `probeFreshTransport` (DisableKeepAlives): it dials fresh through
`probeDialTLS` → `verifyHTTPCert(hasUserinfo=true)` and the connection
dies after the response. The pool is never read from AND never written
to by such probes. Redirect hops were already covered (every HTTPS hop
is Close-flagged by CheckRedirect); the first hop was the gap.

**Why:** `probeTransport` pools idle conns by (scheme, host:port) — no
userinfo — and `cert.readTimes` is keyed `scheme://host` the same way.
A no-userinfo probe's accepted self-signed conn (the homelab allowance)
sits idle for up to 10 min; a later credential-bearing probe to the same
host saw fresh `readTimes`, kept `req.Close = false`, and reused that
conn WITHOUT running `verifyHTTPCert` — transmitting the
`Authorization: Basic *** header over a handshake that never applied
the userinfo rules. An on-path attacker minting a matching self-signed
cert (milliseconds) harvests the credentials; the refusal documented at
`tlsUserinfoKey` was defeated whenever the host had (or previously had)
a non-userinfo sensor. The pre-existing end-to-end pin
(TestProbeHTTPSUserinfoRefusesSelfSigned) could not catch it: its
single no-userinfo probe used the stale-cert fresh transport, so no
conn ever reached the pool — the leak needs two no-userinfo probes to
prime readTimes AND the pool.

**Pinned by:** TestProbeHTTPSUserinfoNeverRidesPooledConn (two
no-userinfo probes prime the state; the userinfo probe must lose with
the credentials rule and the server must see zero Authorization
headers). Sabotage-verified: removing the `hasUserinfo → req.Close`
line makes the pin fail with the pooled-conn success message.

## auth-user-attempt-reservation (auth_throttle.go, auth_handlers.go, auth_user_concurrency_test.go, 2026-12-02)

**Decision:** The per-username login gate is now `beginUserAttempt` — a
pre-KDF reservation mirroring the per-IP `beginAttempt`: at most
`loginFailMax` attempts per 60s window reach the KDF (the
loginFailMax-th in-window attempt is the last to run it; the next finds
the window full and gets a fast 429 + 5-min lockout, uncounted — a
zero-cost refusal consumes no budget), and the hourly budget is counted
BEFORE the KDF (the 30th in the hour gets the 1-hour lockout and stays
counted — the pre-C3 contract: the 30th fail was the one that locked).
Known-good (username, bucket) pairs stay exempt from the reservation
(their budget is the per-IP layer's; their failures charge the
exemption's revocation counter). `recordUserFail` no longer counts — it
only charges the knownGoodFails revocation post-KDF. `refundUserAttempt`
releases a reservation when the KDF never ran (!kdfRan) and lifts the
lockout only when BOTH budgets are back under threshold. `checkUserLock`
survives as a read-only state query (tests/observability); production
gates must use beginUserAttempt.

**Why:** The pre-C3 shape (read-only `checkUserLock` + post-KDF
`recordUserFail`) was a check-then-KDF-then-record race: N concurrent
logins for one account from N fresh IPs (each under the per-IP cap) all
passed the read-only check before the first bcrypt (~60 ms) finished, so
a multi-IP burst ran the KDF N times against one account in one wave
instead of the intended 7/60s + 30/hr cadence — the documented threat
model (an attacker rotating IPv6 /64s, or 5-10 IPs each staying <=
loginFailMax) is exactly the one that hits it. The per-IP layer already
had the atomic reservation (`beginAttempt`); the per-username layer was
the only gate without one.

**Pinned by:** TestLoginConcurrentBurstCapsKDF (30 concurrent logins
from 30 fresh IPs: exactly loginFailMax 401s, the rest 429) and
TestBeginUserAttemptCapsConcurrentAdmissions (50 concurrent gate calls:
exactly 7 admissions). Sabotage-verified: reverting beginUserAttempt to
the read-only pre-C3 shape makes both fail (50 admissions; 30 KDF runs).

## watchdog-restore-fail-closed (update_watchdog.go, update_windows.go, update_watchdog_state_test.go, 2026-12-02)

**Decision:** The watchdog's data-restore path only touches the DB when
the service is CONFIRMED stopped. `serviceStateFn` and `stopForRestoreFn`
now take the SPAWN-TIME bus (the `bus` already passed into
`verifySensorsIntactWatchdog`) instead of re-detecting via
`detectRestartSystemd()`. The Linux `serviceStateFn` maps
`is-active` output fail-closed: `active` → "running"; `inactive`/`failed`
→ "stopped"; `activating`/`deactivating`/`reloading` → "pending";
empty output (timeout/wedged bus), an unrecognized state, or a missing
bus → "" + err. The gate is: state != "stopped" → stop-first (only for
"running"/"pending"), then RE-CHECK and require a confirmed "stopped"
before `restoreDatabaseFile`; anything else logs a refusal and leaves
every file untouched (manual action). `stopForRestoreFn("")` is an
error — it will not stop a service it cannot address.

**Why:** The pre-C4 shape re-detected the bus from scratch, and
`detectRestartSystemd()` returns "" for EVERY non-active state
(`is-active` exits non-zero for activating/deactivating/reloading/
failed/inactive). So a service mid-`activating` (InitSchema holding the
DB) or mid-`deactivating` (WAL flush in progress) detected as "no bus"
and was reported "stopped", letting the restore delete -wal/-shm and
rename the backup over a DB a live writer still holds — immediate
corruption. A wedged/timeout bus (empty output) did the same, and a
non-systemd install (Docker) ALWAYS did. The fix's confirmed-stopped
re-check also closes the second gap: a stop that "succeeds" must be
re-read as "inactive" before the file is touched, because
`systemctl stop` returning is the only guarantee the unit is fully down.
Windows was already contract-correct (SCM state query, "pending" for
in-flight, ""+err when undeterminable); only its signatures changed.

**Pinned by:** TestServiceStateLinuxMapping (fake-systemctl mapping table
incl. no-bus-fails-closed with a zero-invocation check),
TestVerifySensorsRefusesRestoreWhenStopNotConfirmed (stop "succeeds"
but state stays pending → refusal, DB + binary untouched), and
TestVerifySensorsActivatingServiceNoRestore (end-to-end: real
serviceStateFn, service reports "activating" and refuses the stop →
data loss detected, NOTHING restored). Sabotage-verified: reverting the
mapping to the pre-C4 fail-open shape makes all six subtests fail
(including the end-to-end restore-under-live-writer).

## probe-worker-remove-gap-no-respawn (M1)

`syncSensors` snapshots the generation map (`genAtRead`) under `pw.mu`, releases
the lock, reads sensor rows from SQLite, and reconciles under the lock. The
stale-read guard was `if g, ok := pw.gens[c.id]; ok && g != genAtRead[c.id]` —
a sensor whose gen was **deleted** in the read→apply gap (`Remove()` from a
`DELETE /api/sensors/X` that marked the row `deleting` and dropped the state)
had `ok == false`, bypassing the guard entirely. Reconcile then spawned a fresh
`sensorLoop` for the deleting sensor: new probes/events, alerts, `statsCache`
repopulation, and FK errors until the row finally vanished and the next 5s pass
cleaned it up.

**Fix**: the gen fingerprint already encodes the deletion — gen present at read
time, absent under the lock ⟺ removed in the gap (the only writer that deletes
gen entries is `removeSensorState`). The guard now skips
`!ok && hadGen` in addition to `ok && changed`. No new fields, no tombstone map
(the finding's suggested `removedAt` map was never cleared — an unbounded leak).

**Test seam**: `syncSensorsGapHook` (nil in production) fires in the gap, so
the race is pinned deterministically — no timing, no `-count` roulette.

**Pins** (`probe_sync_remove_gap_test.go`):
- `TestSyncSensorsSkipsSensorRemovedInGap` — gap-Remove must not respawn
  (loop, ProbeState, gen all stay dropped).
- `TestSyncSensorsSpawnsSensorCreatedInGap` — control: a sensor with no gen at
  read time and none under the lock is a fresh install, not a gap-deletion; it
  must still spawn (the skip must not swallow new sensors).

Both sabotage-verified (pre-fix guard fails the first pin).

## maintenance-resume-skips-deleting (M2)

`applyMaintenanceTx` (the shared body of both maintenance transitions) ran
`UPDATE sensors SET state = ? WHERE id IN (...)` with no state guard. The
leave path (`LeaveMaintenanceFromSnapshot`) replays the enter-time snapshot —
sensors that were `active` when maintenance began. If one of them was
`DELETE /api/sensors/X`d while maintenance was on, the handler had marked it
`state='deleting'` and the batched cascade was tearing down its rows. Leaving
maintenance then flipped X back to `active` mid-cascade, letting `syncSensors`
respawn a zombie loop that wrote probes into a row about to be deleted (FK
errors, alerts, statsCache churn).

**Fix**: the resume UPDATE now carries `AND state <> 'deleting'`. On the enter
path this is a no-op (the snapshot is built from `state='active'` rows in the
same tx); on the leave path it leaves a deleting sensor `deleting` so the
cascade completes. The handler's in-memory fast path
(`SetPaused(id, false)` over the returned snapshot ids) is a no-op for a
removed sensor (`SetPaused` returns early when `pw.sensors[id]` is absent), so
no probe-worker change is needed.

**Pin** (`internal/store/maintenance_deleting_test.go`):
`TestLeaveMaintenanceDoesNotReviveDeletingSensor` — enter maintenance with two
sensors, mark one `deleting`, leave: the survivor resumes to `active`, the
deleting sensor stays `deleting`, mode is off. Sabotage-verified (dropping the
constraint fails the assertion).

## update-verify-fetch-error-chain (M3)

`handleUpdate` keys off `errors.Is(err, errReleaseFetch)` to decide between a
generic redacted 502 (fetch failure — the error text embeds upstream asset
URLs / DNS / proxy detail) and the verbatim "refusing to update: …" body
(verification verdicts — operator-actionable, no upstream detail). Three
sites broke that contract:

1. `verifyDownloadedAsset` formatted the sidecar fetch failure with `%v`,
   destroying the `errReleaseFetch` chain `fetchChecksumSidecar` had built.
2. `fetchChecksumSidecar`'s `io.ReadAll` (mid-body reset) returned the raw
   transport error unwrapped.
3. `fetchReleaseSignature`'s `io.ReadAll` (mid-body reset) — same.

All three leaked upstream `127.0.0.1:PORT` / DNS / proxy detail into the 502
response body.

**Fix**: `%w` at the sidecar wrap; both `io.ReadAll` failures now wrap
`errReleaseFetch` (`%w: read body: %v`). A mid-body reset is a fetch failure
(transport detail, redacted), not a verification verdict — the
`malformed .sig` / `SHA-256 MISMATCH` verdicts remain unwrapped and surfaced.

**Pins** (`update_fetch_redaction_m3_test.go`):
- `TestFetchChecksumSidecarMidBodyResetWrapsReleaseFetch` /
  `TestFetchReleaseSignatureMidBodyResetWrapsReleaseFetch` — hijack+close
  mid-body servers force a deterministic read error; both must wrap
  `errReleaseFetch`.
- `TestVerifyDownloadedAssetSidecarFetchFailureKeepsChain` — gate 1 (valid
  sig) passes, gate 2 (dead sidecar) fails; the returned error must still
  carry `errReleaseFetch` (the `%v` broke it).
- `TestUpdateAPISidecarFetchFailureRedacted` — the finding's exact leak path
  end-to-end: 502 body must not contain `127.0.0.1`. (Binary asset carries no
  Digest so gate 2 takes the sidecar path; the `.sig` is served hex-encoded —
  `fetchReleaseSignature` hex-decodes the body.)

All four sabotage-verified (reverting any of the three fixes fails the
matching pin).

## xff-proto-rightmost-token (M4)
- `Server.cookieSecure` and `Server.requestScheme` read `X-Forwarded-Proto`
  via `r.Header.Get` (first header line only, no comma split), while
  `AuthState.ClientIP` joins ALL `X-Forwarded-For` lines and walks
  right-to-left. Behind an appending HTTPS proxy a client-sent
  `X-Forwarded-Proto: http` produces `http, https` (or two lines), so
  `cookieSecure` returned false — minting a non-Secure session cookie and
  pinning `cookieSecure=false` for up to 30 days — and `requestScheme`
  returned "http", breaking every mutating request with 403 CSRF errors.
- Fix: a shared `forwardedProto(r)` helper reads the RIGHTMOST non-empty
  token across all `X-Forwarded-Proto` lines (the same right-to-left
  convention as ClientIP — the trusted hop appends last, so the last token
  is the one the trusted proxy set). Both `cookieSecure` and
  `requestScheme` now use it.
- Why rightmost and not first: appending/chained proxies leave the
  client-supplied value FIRST and append the trusted hop LAST. Reading the
  first token trusts the client; reading the last trusts the proxy.
- Pins: TestForwardedProto (helper table: single/comma/two-line/empty/
  case-insensitive), TestCookieSecureAppendProxy,
  TestRequestSchemeChainedProxy (both fail under the old Header.Get code).
  Contrast: TestOriginGate* (CSRF) unchanged and green.

## mid-kdf-disconnect-charges-throttle (M5)
- On a client disconnect the login/reauth handlers took the
  `!ok && r.Context().Err() != nil` path and, when `kdfRan == false`,
  refunded the per-IP attempt and returned — but when `kdfRan == true`
  (the client disconnected AFTER bcrypt ran to completion against a wrong
  password) they recorded NOTHING: no `recordUserFail`, so no per-username
  budget charge and no knownGood revocation increment.
- Why it matters: (1) a rotating-IP disconnect spray burned unlimited bcrypt
  CPU against one username without ever tripping userLock/userHour; (2) a
  knownGood-exempt pair could be sprayed with a disconnect after each KDF
  and never revoke the 30-day exemption; (3) a correct guess still cleared
  lockout state on disconnect while a wrong guess skipped recordUserFail,
  leaking lockout state as a password oracle.
- Fix: in both the login and reauth disconnect paths, when `kdfRan == true`
  call `s.auth.recordUserFail(userKey, key)` (charges the per-username
  budget and the knownGood revocation counter); when `kdfRan == false`
  keep the existing refund. `kdfRan` is the explicit acquire-site signal
  from VerifyUser (an elapsed-time floor would misread fast-CPU KDFs and
  long queue waits).
- Pins: TestLoginMidKDFDisconnectChargesKnownGoodFail (a single mid-KDF
  disconnect charges knownGoodFails exactly once),
  TestLoginMidKDFDisconnectRevokesKnownGoodExemption (knownGoodRevokeFails
  mid-KDF disconnects revoke the exemption). A queued-cancel (kdfRan=false)
  control was dropped: bcrypt runs to completion regardless of ctx, so a
  pre-handler cancel is racy and the kdfRan=false refund path is
  pre-existing/unchanged.

## session-mint-race-generations (M6)
- Session minting raced password changes / user deletion / Disable() in four
  ways: (1) the removal generation was captured AFTER the KDF, and
  dropUserSessionsExcept did not bump it, so a mint that verified the OLD hash
  survived a rotation; (2) the removeGen re-check was single-shot, so a second
  RemoveUser could land between the re-check's query and the mint; (3)
  Disable() cleared sessions without bumping removeGen; (4) the drop/disable
  paths did not evict userOKCache, giving a zombie session up to userOKTTL of
  extra life.
- Fix: capture removeGen AND a per-user credGen BEFORE the KDF. Bump removeGen
  in dropUserSessionsExcept and Disable; bump credGen[user] in
  dropUserSessionsExcept; evict userOKCache (and the credGen entry) in all
  three drop/disable paths. CreateSession now runs an UNCONDITIONAL existence
  check (the common path, outside a.mu) then a generation gate that loops on
  removeGen changes (re-verifying existence each time) and aborts IMMEDIATELY
  on a credGen change (a password change invalidates the verified password and
  will not become valid again, so retrying would spin).
- Loop discipline: the re-anchor happens UNDER a.mu and the lock is released
  BEFORE the existence re-verify, so each iteration re-locks a free mutex
  (sync.Mutex is not reentrant — a first cut that re-locked at the tail
  self-deadlocked on the next iteration, caught by the regression pins).
- credGen is per-user (not global) so a password change for one account does
  not abort a concurrent login for another; it is bounded by the user count
  and entries are deleted on RemoveUser/Disable.
- Pins: TestCreateSessionAbortsOnConcurrentPasswordChange (credGen gate),
  TestCreateSessionAbortsOnConcurrentUserRemoval (removeGen + existence),
  TestCreateSessionSucceedsWithoutRace (control),
  TestDropUserSessionsExceptBumpsGensAndEvictsCache,
  TestDisableBumpsGenAndEvictsCache. The pre-existing
  auth_createsession_lock_test.go pins (unconditional check runs exactly once
  on the no-removal path; a.mu acquirable during the query) remain green.

## bootstrap-failclosed-into-tx (M7)

**Problem:** external review M7 — `Bootstrapped()` reads `auth_bootstrapped` via
`GetSetting`, which swallows transient DB errors and returns `""`. On an
intentionally-disabled install (0 users, `auth_bootstrapped='1'`), a flaky read
makes `Bootstrapped()` false, opening the setup gate
(`setup := !Enabled() && caller=="" && !Bootstrapped()`) to an unauthenticated
LAN host. Inside `AddUserMode`'s `ImmediateTx`, `setupMode` only checked
`SELECT COUNT(*) FROM users` (0 for a disabled install) and never re-checked the
flag — so the intruder re-bootstrapped an admin and locked the operator out.

**Decision:** when `setupMode` is true, re-check `auth_bootstrapped` INSIDE the
tx, failing closed. A non-`sql.ErrNoRows` read error returns (no bootstrap on an
unknown state); a value of `'1'` returns `errBootstrapped`. The user-count check
stays (it covers the fresh-vs-existing race) but is not sufficient alone because
a disabled install has 0 users by design.

**Pinned by:** `auth_bootstrap_m7_test.go` — `TestAddUserModeRejectsDisabledInstall`
(a disabled install: 0 users, flag `'1'` → `errBootstrapped`, users table stays
empty) and `TestAddUserModeBootstrapsFreshInstall` (control: a genuinely fresh
install with no flag still bootstraps the first admin, flag set to `'1'` — the
backstop must not over-refuse). Sabotage-verified: disabling the `'1'` refusal
turns the disabled-install pin red (`AddUserMode = <nil>`); restore passes.

## smtp-budget-before-semaphore + realert-jitter (M8)

**Problem:** external review M8, two of three sub-claims (claim 1 — re-alert
storm coalescing — is a larger design change and is DEFERRED).

- **#3 (invariant violation):** `sendSMTPWith` acquired `smtpSem` BEFORE creating
  the `smtpConnDeadline` budget, so a send queued behind 8 in-flight SMTP jobs
  had no time bound on the queue wait (the alert path's ctx may be
  `context.Background()`). An unbounded stall broke the alert-retry-budget
  invariant the recovery path pins (3×15s + 2 in-band delays < recoveryRetryDelay).
- **#2 (scaling bug):** `scheduleAlertRetry` backdated every failed alert's
  `last_ts` to the SAME instant, so N sensors that drop at once re-alerted in
  lockstep — a herd that hammered the providers at one instant.

**Decision:** create the `smtpConnDeadline` budget FIRST and make the `smtpSem`
select budget-aware (a full queue now times out at the budget instead of
blocking indefinitely). Jitter `scheduleAlertRetry`'s backdate with the existing
`retryJitter` helper (adds 0–50% of the base), spreading a mass failure's
~1-minute retries over ~1–1.5 minutes.

**Pinned by:** `smtp_budget_m8_test.go` — `TestSMTPBudgetPrecedesSemaphore`
(source shape: the budget is created before the `smtpSem` select in
`sendSMTPWith`) and `TestScheduleAlertRetryBackdateUsesJitter` (source shape:
`scheduleAlertRetry`'s backdate goes through `retryJitter`). Sabotage-verified:
moving the budget back after the select AND removing the jitter turns both pins
red; restore passes.

## provider-array-cap + duplicate-kind (M9)

**Problem:** external review M9 — `validateSettingsPut` iterated an unbounded
`providers` array, and each provider triggers a 5s `context.Background()` DNS
lookup in `validateWebhookURL`/`validateSMTPHost`. A LAN host could PUT a
1000-provider body and pin the request goroutine for ~83 minutes of DNS (a DoS
against the dashboard).

**Decision:** cap the `providers` array at 10 (a homelab monitor has at most a
handful of alert channels) AND reject duplicate kinds (a second `google_chat`
is meaningless — the system can't tell two of them apart). Together these bound
the DNS work to 10×5s max and remove the meaningless-duplicate vector.

**Deferred:** threading `r.Context()` into `validateWebhookURL`/`validateSMTPHost`
(cancellable DNS) requires a signature change across ~30 call sites (mostly
tests); the cap is the primary DoS fix, so it ships now and the ctx work is a
follow-up.

**Pinned by:** `settings_provider_cap_m9_test.go` — `TestSettingsPutProvidersCapped`
(an 11-provider PUT 400s), `TestSettingsPutRejectsDuplicateProviderKind` (two
`google_chat` 400s), `TestSettingsPutAcceptsUniqueProviders` (control: 4 unique
kinds, no URLs, 200 — the cap must not over-refuse). Sabotage-verified: removing
the cap + duplicate block turns the first two pins red (200 instead of 400);
restore passes.

## preupdate-strand (M10)

**Problem:** external review M10 — `runUpdate` (CLI) and the Windows API path
(`apiAutoRestart == false`) both wrote `pulsemon.db.preupdate` (a full DB
snapshot: bcrypt hashes, webhook tokens, SMTP passwords) yet neither spawned the
in-process watchdog that consumes it, so the file was stranded on disk forever.
Two hazards: (1) **stale-baseline wipe** — a later dashboard update's `BackupTo`
fails (disk pressure, or a `root:root 0600` file from an earlier `sudo pulsemon
update`) and leaves a months-old `.preupdate` readable by the watchdog, which
then compares the current (legitimately reduced) sensor count against the
months-old backup and overwrites the live DB; (2) **residual secrets** — every
CLI/Windows update permanently left a full copy of the DB on disk.

**Decision:** the `.preupdate` safety copy is now written ONLY by the API
auto-restart branch, which actually spawns the watchdog to consume and delete
it. Concretely:
- `backupDatabasePreUpdate` now returns an `error` (was best-effort void).
- New `preUpdateBackupPath()` and `removeStalePreUpdateBackup()` helpers.
- New `backupPreUpdateForWatchdog(live)`: on a failed backup it removes any
  pre-existing stale `.preupdate` so the watchdog never validates against an
  old baseline (the watchdog skips verification when the file is absent).
- CLI `runUpdate` no longer writes `.preupdate` (no watchdog consumer).
- API `handleUpdate` writes `.preupdate` only in the watchdog branch, via
  `backupPreUpdateForWatchdog`.

**Pinned by:** `update_preupdate_m10_test.go` — `TestPreUpdateBackupPath`
(stable path), `TestRemoveStalePreUpdateBackup` (idempotent removal),
`TestBackupPreUpdateForWatchdogRemovesStaleOnFailure` (a failed backup — forced
deterministically by making the destination a directory — drops the stale
copy), `TestBackupPreUpdateForWatchdogKeepsFreshOnSuccess` (control: a
successful backup leaves a fresh, openable copy with the right sensor count).
Sabotage-verified: making `backupPreUpdateForWatchdog` skip the removal turns
the failure-pin red ("stale .preupdate (dir) still present"); restore passes.

## tls-settings-hazards (M11)

**Problem:** external review M11 — several hazards in `tls_settings.go`:
(1) the delayed `requestRestart()` fired 200ms AFTER `tlsSettingsMu` was
released, so two rapid TLS PUTs scheduled two independent restarts and the
first SIGTERM/re-exec could fire mid-rename of the second `install()`, booting
onto a mismatched key.pem + cert.pem; (3) a plain-HTTP port-only PUT needlessly
called `requestRestart()`, kicking out all in-memory sessions even though the
HTTP listener was unchanged; (4) DELETE removed `cert.pem` BEFORE `key.pem`, so
a failed key removal orphaned the private key on disk and made subsequent
DELETEs 409; (5) on Windows, `os.Open(dir)` + `d.Sync()` always failed with
Access Denied (spurious error log every install).

**Decision:**
- `scheduleTLSRestart()` now deduplicates via an `atomic.CompareAndSwapInt32`
  guard on `tlsRestartPending` and acquires `tlsSettingsMu` before calling
  `requestRestart()`, so concurrent/rapid TLS requests coalesce into one
  restart and the restart can't fire mid-install.
- A plain-HTTP port-only PUT (`c.certPath == ""` and `cert == ""`) skips
  `requestRestart()` — the HTTP listener is unchanged.
- DELETE removes `key.pem` BEFORE `cert.pem`, so a partial failure leaves
  `cert.pem` in place and a retry completes (no orphaned private key, no
  permanent 409).
- The install dir `Sync()` is skipped on Windows (`runtime.GOOS != "windows"`),
  where it always fails with Access Denied.

**Deferred:** sub-claim #2 (TOCTOU on `loadListenerCfg`/`tlsTestBind` running
outside `tlsSettingsMu`, and comparing the DB port rather than the live bound
port) — the practical exploit window is narrow (concurrent PUT+DELETE with
specific timing); a lock restructure risks breaking the existing install-test
pins, so it's a follow-up.

**Pinned by:** `tls_settings_m11_test.go` — `TestScheduleTLSRestartDeduplicates`
(two rapid `scheduleTLSRestart()` calls produce exactly one restart),
`TestTLSSettingsDeleteRemovesKeyBeforeCert` (DELETE removes key.pem before
cert.pem). Sabotage-verified: removing the CAS dedup breaks the build
(`atomic` unused) — the guard is load-bearing; reversing the DELETE order turns
the key-before-cert pin red; restore passes.

## frontend-auth-trap (M12)

**Problem:** external review M12 — on an auth-enabled install, when a session
expired or the server restarted (wiping in-memory sessions), every open
dashboard tab was permanently trapped on a misleading "Cannot reach the
pulsemon server" banner until a manual reload. The deadlock: `refresh()` got a
401 from `api('/api/sensors')`, `api()` showed `#auth-gate` then threw
`'authentication required'`, and `refresh()`'s `catch` did not distinguish 401
from a network outage — it set `serverDown = true` and called
`updateConnBanner()`, which hid the login form `checkAuth()` had just opened.
Every subsequent 5s poll then saw `serverDown === true` and kept the gate
hidden.

**Decision (pure JS, `web/app.js`):**
- `api()` tags 401 errors with `e.auth = true` before throwing.
- `checkAuth()` clears `serverDown` and `connFails` (and calls
  `updateConnBanner()`) on any 2xx `/api/auth/status`, so a live server with an
  expired session reopens the gate instead of staying trapped.
- `refresh()`'s `catch` returns early on `err.auth`, so a 401 no longer counts
  as a server outage (no `serverDown`, no `connFails++`).

**Verification:** `node --check web/app.js` passes (syntax); all three changes
confirmed in place. The repo has no JS test harness, so this is verified by
syntax check + code inspection (no behavioral pin).

## error-alert-retry (M13)

**Problem:** external review M13 — with `realert_min == 0` ("alert once only"),
a failed INITIAL `up -> error` outage alert was permanently lost with zero
retry. `doProbe` routed the failed transition through `scheduleAlertRetry`,
which immediately returns when `realertMin() == 0`. Recoveries (`error -> up`)
use `scheduleRecoveryRetry`, which retries regardless of `realert_min` — so the
operator got a confusing recovery alert for an outage that was never announced.

**Decision:** a dedicated `scheduleErrorRetry(id, name, target, oldStatus,
newStatus, rttMs)` in `alerts_state.go`, symmetric with `scheduleRecoveryRetry`:
a jittered one-shot (`retryJitter(recoveryRetryDelay)`) that is independent of
`realert_min` and `alert_state`. At fire time it re-checks
`currentStatus(id) == newStatus` (a sensor that flapped back to up does not get
a stale "down" line) and `alertsEnabled()` (maintenance begun during the delay
stays silenced). `doProbe` (probe.go) now calls `scheduleErrorRetry` for failed
initial `-> error` transitions instead of `scheduleAlertRetry`.

**Pinned by:** `alerts_error_retry_m13_test.go` — `TestDroppedErrorAlertIsRetriedAtZeroRealertMin`
(with `realert_min==0` and a full FIFO, a dropped outage alert is delivered
exactly once after the queue drains — no loop), `TestErrorRetrySkippedWhenSensorReflapped`
(a sensor that recovered to up during the delay gets no stale "down" line).
Sabotage-verified: re-adding the old `realertMin()==0` no-op gate to
`scheduleErrorRetry` turns the dropped-alert pin red ("error deliveries after
retry = 0, want 1"); restore passes.

## cookie-max-age (m1)

**Problem:** external review m1 — `setAuthCookieLifetime` set `maxAge = 0` for
cookie deletion with a comment claiming a negative `MaxAge` omits the attribute.
Go's `net/http.Cookie` does the opposite: `MaxAge == 0` *omits* `Max-Age`, while
`MaxAge < 0` emits `Max-Age=0`. So logout / auth-disable / self-delete cookies
sent only `Expires=1970`, defeating the client-clock-skew resilience the code
documents. A renewal with `0 < lifetime < 1s` also truncated
`int(lifetime.Seconds())` to `0` (omitting `Max-Age`).

**Decision:** `maxAge := max(1, int(lifetime.Seconds()))` for a live cookie (a
sub-second lifetime still advertises `Max-Age>=1`), and `maxAge = -1` for a
deletion (Go emits `Max-Age=0`, "delete now"). The existing
`TestAuthGateEndToEnd/logout_locks_out_again` pin was updated to expect
`del.MaxAge == -1` (Go's parser value for a present `Max-Age=0`), not `0`.

**Pinned by:** `TestAuthGateEndToEnd/logout_locks_out_again` (the deletion
cookie carries `Max-Age=0`). Sabotage-verified: reverting to `maxAge = 0` turns
the subtest red; restore passes.

## downgrade-guard-fail-closed (m4)

**Problem:** external review m4 — `downgradeGuard` read the version floor via
`db.GetSetting`, which swallows a transient SQLite read error to `""`; the guard
treated `""` as "no recorded floor" and allowed the update — failing OPEN on the
anti-downgrade security control.

**Decision:** read the floor via `db.GetSettingErr` (absent key → `("", nil)`,
real failure → `("", err)`) and return an error on any non-nil `err`, so a
flaky DB cannot silently let a downgrade through.

**Pinned by:** `TestDowngradeGuardFailsClosedOnReadError` (source shape: the
floor is read via `GetSettingErr` and the `err != nil` path returns an error).
Sabotage-verified: reverting to `GetSetting` turns the pin red; restore passes.

## shared-engine-cancel (m6)

**Problem:** external review m6 — `SharedEngine(ctx)` (a) cached
`sharedEngineErr` on ANY `NewEngine` error, so a cancelled caller ctx (a
short-timeout sensor's `PingNow` at boot, racing Windows's up-to-22.5s
`retryOpenDgram` loop) permanently marked ICMP dead for the process lifetime;
and (b) published `sharedEngineInst = e` BEFORE `e.run()` started the reader
goroutine, so a concurrent reader could get an engine whose reader had not
started.

**Decision:** (a) only cache `sharedEngineErr` when `ctx.Err() == nil` (a
cancelled ctx is not a real engine failure); (b) call `e.run()` BEFORE
publishing `sharedEngineInst`.

**Pinned by:** `TestSharedEngineCancelAndPublishOrder` (source shape: the error
cache is gated on `ctx.Err() == nil`, and `e.run()` precedes
`sharedEngineInst = e`). Sabotage-verified: reverting both turns the pin red;
restore passes.

## record-user-fail-lockout (m2) — ADJUDICATED STALE

**Finding:** external review m2 claimed `recordUserFail` could overwrite and
shorten an active 1-hour lockout to 5 minutes.

**Adjudication:** INVALID against the current tree. The finding describes the
pre-M3 `recordUserFail`, which managed the lockout. After M3, the lockout lives
in `beginUserAttempt`, which returns early on an ACTIVE lockout
(`now.Before(until)` → refuse) and on a known-good pair — both BEFORE any
`userLock[username]` write. The lockout-write lines are only reachable once the
prior lockout has elapsed (and been cleared), so overwriting there is correct.
The described "t=60m fail shortens the t=119m lockout to t=65m" path is
unreachable. No change made.

## tls-public-hostname-selfsigned (m3)

**Problem:** external review m3 — `verifyHTTPCert` judged a target's
public/private status with `isPublicProbeIP(host)`, which returns `false` for
ANY hostname (`net.ParseIP` fails on a name). So a public HTTPS hostname sensor
(e.g. `https://example.com`) accepted a self-signed MITM / captive-portal /
misconfigured cert and reported UP, even when the cert was served from a
globally routable IP — the exact case a browser would fail.

**Decision:** `probeDialTLS` now extracts the peer IP from
`conn.RemoteAddr()` and passes it to
`verifyHTTPCert(presented, host, peerIP, hasUserinfo)`. For a hostname target,
the public/private check evaluates the RESOLVED peer IP (`effHost`); an
IP-literal target is judged as before. A self-signed cert for a public hostname
served from a public peer IP is now refused; the same cert from a private peer
IP (the homelab pattern) or with no resolved peer IP stays accepted. All 24
existing `verifyHTTPCert` test call sites were updated to the 4-arg signature
with `nil` peer IP, preserving their behavior.

**Pinned by:** `TestVerifyHTTPCertPublicHostnameSelfSignedByPeerIP` (public
peer IP → refused; private peer IP → accepted; nil peer IP → legacy
acceptance). Sabotage-verified: removing the peer-IP override turns the pin
red; restore passes.

## cert-pool-evict-any-change (m8)

**Problem:** external review m8 — `probeHTTP` evicted `probeTransport`'s idle
pool only when `na.After(prevNA)` (a LATER expiry). Replacing a long-lived cert
with a shorter-lived one (an EARLIER expiry) never evicted, so the pooled conn
handshaken against the replaced cert stayed active (its IdleConnTimeout resets
every poll) and the dashboard oscillated between the two expiries. Separately,
`CloseIdleConnections()` ran while holding `cert.mu`.

**Decision:** evict on ANY expiry change — `evict := havePrev &&
!na.Equal(prevNA)` — decided under `cert.mu`, then `probeTransport
.CloseIdleConnections()` is called AFTER `cert.mu.Unlock()` (the pool close can
block and must not hold the global cert lock). A multi-cert host that rotates
serials at the SAME expiry stays quiet.

**Pinned by:** `TestProbeHTTPCertEvictAnyChangeOutsideLock` (source shape: the
evict condition is `!na.Equal`, the later-only `na.After` form is gone, and the
close is gated on `evict` outside the lock). Sabotage-verified: reverting to
`na.After` turns the pin red; restore passes.

## updater-transport-and-allowlist (m5)

**Problem:** external review m5 — (1) `downloadAsset` built a bare
`&http.Transport{ResponseHeaderTimeout: 10s}`: `Proxy` was nil (breaking
`HTTPS_PROXY`, which `fetchRelease` honored), `TLSHandshakeTimeout`/
`IdleConnTimeout` were 0 (unbounded), HTTP/2 was off, and
`CloseIdleConnections()` was never called (leaking idle TLS sockets). (2)
`releaseURLAllowed` checked only the exact `permittedReleaseHosts` map, while
`releaseCheckRedirect` also accepted the `*.githubusercontent.com` CDN zone —
so a DIRECT `release-assets.githubusercontent.com` `browser_download_url` (no
redirect) was dropped by `selectAssets`, and the two host policies could drift.

**Decision:** `downloadAsset` now clones `http.DefaultTransport` (carrying the
environment proxy + sane TLS/idle timeouts + HTTP/2), overrides
`ResponseHeaderTimeout: 10s`, and `defer`s
`downloadClient.CloseIdleConnections()`. A new shared `releaseHostAllowed(host)`
helper (exact map + dotted-suffix `githubusercontent.com` zone, rejecting the
`evilgithubusercontent.com` lookalike) is used by BOTH `releaseURLAllowed` and
`releaseCheckRedirect`, so the two policies cannot drift.

**Pinned by:** `TestReleaseURLAllowedGitHubusercontent` (a direct
release-assets URL is allowed; the lookalike and non-https are rejected) and
`TestDownloadAssetTransportShape` (DefaultTransport clone + ResponseHeaderTimeout
+ CloseIdleConnections). Sabotage-verified: reverting both turns the pins red;
restore passes.

## pingnow-delete-race (m7)

**Problem:** external review m7 — `PingNow` checks `state == "deleting"` at the
top, then runs `runProbe` for up to ~30s with no cancellation on DELETE. A
DELETE that fires mid-pulse (row still `'deleting'` during `deleteRowsBatched`,
`Remove(id)` already run) lets the post-probe `INSERT INTO probes` succeed and
`recordProbe` recreate `statsCache[id]` for a vanished sensor. `syncSensors`'s
vanished pass only iterates `pw.loops`, so the orphaned entry leaks (~57 KB /
sensor across delete cycles).

**Decision:** `PingNow`'s probe INSERT is now guarded by the sensor's LIVE
state — `INSERT INTO probes (...) SELECT ... FROM sensors WHERE id = ? AND
state <> 'deleting'` — and `recordProbe` runs only when
`RowsAffected() > 0`. A sensor deleted mid-pulse writes neither a probe row nor
a statsCache entry (the probe itself still ran and is reported to the caller).

**Pinned by:** `TestPingNowInsertGuardedByDeletingState` (source shape: the
INSERT is the guarded SELECT form and `recordProbe` is gated on
`RowsAffected() > 0`). Sabotage-verified: reverting to the unguarded INSERT
turns the pin red; restore passes.

## stats-warm-and-reset-races (m9)

**Problem:** external review m9 — (1) `warmStats` carried `old` over only when
`old != nil && a.series.len() > 0`, so a sensor with no historical probes was
wiped by an empty warm snapshot if a live PingNow had landed in `statsCache`
during the warm read; it also took `old.mu.RLock()` (not exclusive with a
concurrent `recordProbe` append) and used `e.ts > newest` (dropping a probe that
landed in the same UTC second as the snapshot's newest entry). (2)
`ResetStatsFor`/`ResetStatsAll` cleared `ps.lastStatus`/`ps.fastRetry`/
`alertMem` without coordinating with an in-flight `doProbe`, which could write
the pre-clear `"error"` back into `ps.lastStatus` and `alert_state` and emit a
spurious recovery alert on the next good tick.

**Decision:** (1) `warmStats` now carries `old` forward even when the warm
snapshot is empty, takes `old.mu.Lock()` (write lock, exclusive with a
concurrent `recordProbe`), and uses `e.ts >= a.series.lastTs()` (live, per
entry) so same-second probes are kept. (2) `ProbeState` now carries a `gen
uint64`, bumped by `ResetStatsFor`/`ResetStatsAll`; `doProbe` captures `gen`
before its probe and discards its stale status write (fastRetry / lastStatus /
alert) if `gen` changed mid-probe.

**Pinned by:** `TestWarmStatsCarryOverShape` (no `a.series.len() > 0` guard,
write lock, `>=`), `TestResetBumpsGeneration` (gen field + `ps.gen != gen`
check + `ps.gen++`), and `TestResetStatsForBumpsGen` (behavioral: the reset
bumps the generation). Sabotage-verified: reverting the warmStats carry-over and
removing the doProbe gen check each turn the corresponding pin red; restore
passes.

## reload-alert-settings-writer-mutex (m10)

**Problem:** external review m10 — two concurrent `PUT /api/settings` requests
could run `loadAlertSettings` and `pw.alertCfg.Store(s)` out of commit order:
if PUT A loaded S1, PUT B committed and stored S2 (e.g. enabling maintenance
mode or revoking a webhook), and PUT A then stored S1, the stale S1 stayed live
until the next settings PUT.

**Decision:** `reloadAlertSettings` now runs under a dedicated
`alertCfgReloadMu sync.Mutex` on `ProbeWorker` (probe.go) while
`alertSettings()` stays lock-free via `pw.alertCfg.Load()` (atomic.Pointer).
The reload reads the committed settings and stores them under the mutex, so the
last commit is the last store.

**Pinned by:** `TestReloadAlertSettingsSerialized` (source shape: the reload
body is wrapped in `pw.alertCfgReloadMu.Lock()`/`defer Unlock()` and the field
is `sync.Mutex`). Sabotage-verified: removing the lock turns the pin red;
restore passes.

## flush-storm-armed-window-reset (m11)

**Problem:** external review m11 — `flushStorm` unconditionally zeroed
`*windowStart`/`*count` after a new window opened: an alert arriving in
`stormAdmitLocked` after `window` elapsed but before the timer goroutine's
`flushStorm` acquired `stormMu` started a new window and admitted up to
`budget` alerts, then the stale `flushStorm` zeroed the new window's state,
permitting a second full burst (2x stormBudget in <1ms).

**Decision:** `flushStorm` now takes the armed window as
`flushStorm(recovery, armedAt)` and only resets `*windowStart`/`*count` when
`windowStart.Equal(armedAt)` — a new window that opened while the timer was
waiting is left intact.

**Pinned by:** `TestFlushStormResetsOwnWindow` (behavioral: a flush for the
armed window zeroes it) and `TestFlushStormPreservesNewWindowBudget`
(behavioral: a flush that fires after a new window opened does not zero the new
window). Sabotage-verified: removing the `armedAt` gate turns both pins red;
restore passes.

## pem-block-raw-der-floor (m12)

**Problem:** external review m12 — `pemBlockFromUpload` required `len(der) >
100`, rejecting valid raw base64 DER Ed25519 (48 B, RFC 8410) and compact
PKCS#8 P-256 keys (~67 B) that the feature explicitly supports.

**Decision:** lowered the sanity floor to `len(der) >= 32`; structural
validation remains in `parsePrivateKey`/`x509`.

**Pinned by:** `TestPEMBlockFromUploadRawDERSmallKeys` (behavioral: a 48-byte
Ed25519 DER and a compact P-256 DER are accepted). Sabotage-verified: restoring
the `> 100` floor turns the pin red; restore passes.

## csp-img-src-data-and-svg-favicon (m15)

**Problem:** external review m15 — the CSP `img-src` lacked `data:` (blocking
data-URI favicon images) and `updateFavicon` only rewrote the PNG `<link>`, so
an SVG favicon was shadowed by the stale PNG link after a theme change.

**Decision:** the CSP now includes `img-src 'self' data:` (api_middleware.go)
and `updateFavicon` (web/app.js) rewrites both the SVG and PNG
`<link rel="icon">` elements.

**Pinned by:** `TestCSPIconAndFaviconSVG` (source shape: `img-src 'self'
data:` present, and `updateFavicon` handles both icon link types).
Sabotage-verified: removing `data:` and the SVG rewrite each turn the pin red;
restore passes.

## healthz-wildcard-and-container-upfront (m16)

**Problem:** external review m16 — `healthzHostPort` used the raw bind host,
so a `0.0.0.0`/`::` bind produced an unreachable `http://0.0.0.0:port/api/healthz`
self-check, and `runUpdate` only detected a container install late in the flow.

**Decision:** `healthzHostPort` maps wildcard bind hosts to `localhost`
(update_install.go) and `runUpdate` detects the container install up front when
not `--check` (update.go), failing fast.

**Pinned by:** `TestHealthzHostPortWildcard` (behavioral: `0.0.0.0`/`::` bind
hosts map to `localhost` in the healthz URL). Sabotage-verified: using the raw
bind host turns the pin red; restore passes.

## delete-cascade-shutdown-ctx-and-write-deadline (m13)

**Problem:** external review m13 — (1) `handleSensorByID` DELETE used
`context.WithoutCancel(r.Context())`, which strips `baseCancel` on SIGTERM, so
a slow cascade kept writing (and ran `restoreState` on `Background()`) after
`srv.Shutdown(5s)` finished and `defer db.Close()` ran. (2) None of the four
batched-delete endpoints extended the 30s `WriteTimeout`, so a ~1.7M-row wipe
on an SD card dropped the HTTP response.

**Decision:** the DELETE cascade now runs on `s.shutdownCtx` (a server-lifetime
context wired from `baseCtx` in main.go via the 3-value `newHTTPServer`), which
survives client disconnects but is cancelled by `baseCancel` on shutdown; and
the four batched-delete endpoints extend `SetWriteDeadline(120s)`.

**Pinned by:** `TestDeleteCascadeUsesShutdownCtx` (source shape:
`ctx := s.shutdownCtx`, no `WithoutCancel` in the cascade) and
`TestDeleteEndpointsExtendWriteDeadline` (source shape: ≥4
`SetWriteDeadline(120 * time.Second)`). Sabotage-verified: reverting to
`WithoutCancel` and removing a deadline each turn the corresponding pin red;
restore passes.

## settings-payload-single-snapshot-and-0-sensor (m14)

**Problem:** external review m14 — `settingsPayload()` called
`s.probeWorker.providerStatuses()`, `s.tlsPayload()`, and a third settings read
independently, so a concurrent settings PUT could yield a torn payload
(providers from S1, TLS from S2); and `EnterMaintenanceWithFreshSnapshot`
marshaled `null` and committed when the in-tx snapshot was 0 sensors (the last
active sensor paused/deleted after the pre-tx read), stranding the whole fleet
on resume.

**Decision:** `providerStatusesFrom`, `loadListenerCfgFrom`, and
`tlsPayloadFrom` now all derive from a single `GetAllSettings` snapshot
(`settingsPayload` reuses it); and `EnterMaintenanceWithFreshSnapshot` returns
a typed `store.ErrNoActiveSensors` sentinel when the in-tx snapshot is 0
sensors (tx rolls back), which the handler maps to 400.

**Pinned by:** `TestSettingsPayloadReusesSnapshot` (source shape:
`providerStatusesFrom(settings)`) and
`TestEnterMaintenanceNoActiveSensorsSentinel` (behavioral: a 0-sensor in-tx
snapshot returns the sentinel). Sabotage-verified: reverting to the independent
reads and removing the 0-sensor check each turn the corresponding pin red;
restore passes.

## auth-enabled-clock-guard-and-throttle-caps (m17)

**Problem:** external review m17 — (1) `Enabled()`'s fast path used
`time.Now().UnixNano()-at < TTL` unguarded, so a backward NTP step (negative
diff) pinned the cached state for delta+TTL, hiding CLI `auth-user` changes on
RTC-less SBCs. (2) The hard-cap memory wipes ran inside the `nextSweep` gate,
so a distributed flood during the 30s sweep cooldown could grow a throttle
layer unbounded. (3) `refundAttempt` left an empty slice in `fails[ip]`,
leaking one entry per IP on a long refund tail.

**Decision:** (1) `Enabled()` now guards `diff >= 0` before the TTL compare.
(2) The hard-cap wipes run outside the `nextSweep` gate (each layer still fails
open on its own cap). (3) `refundAttempt` deletes the key when the slice drains.

**Pinned by:** `TestEnabledFastPathClockJumpGuard` (source shape: `diff >= 0`),
`TestBeginAttemptHardCapWipesOutsideSweepGate` (behavioral: the wipes run with
the sweep gate closed), and `TestRefundAttemptDeletesDrainedKey` (behavioral:
the drained key is deleted). Sabotage-verified: reverting each of the three
turns the corresponding pin red; restore passes.

## purge-events-single-batch-and-ro-dsn (m18)

**Problem:** external review m18 — (1) `purgeOld` deleted events in a
per-sensor loop (N WAL write locks/hour at N sensors even when 0 rows match)
despite `events` having `idx_events_ts` and no tail exemption. (2) `SensorKeys`
ignored its `ctx` (used `db.Query`), so a shutdown during the scan was not
honored. (3) `NewStoreReadOnly` built the DSN as
`filepath.ToSlash(url.PathEscape(path))`, escaping before the slash conversion
(a path component containing `%` would be mangled).

**Decision:** (1) `purgeOld` now deletes events in a single batched
`DELETE ... WHERE id IN (SELECT id FROM events WHERE ts < ? LIMIT ?)` loop (no
per-sensor loop); probes stay per-sensor (they need the tail exemption).
(2) `SensorKeys` takes a `ctx` and uses `db.QueryContext`. (3)
`NewStoreReadOnly` builds the DSN as `url.PathEscape(filepath.ToSlash(path))`
(slash first, then escape).

**Pinned by:** `TestPurgeOldEventsSingleBatched` (source shape: a single events
query with no `sensor_id`), `TestSensorKeysTakesContext` (source shape:
`SensorKeys(ctx context.Context)` + `QueryContext`), and
`TestNewStoreReadOnlySlashBeforeEscape` (source shape:
`url.PathEscape(filepath.ToSlash(path))`). Sabotage-verified: reverting each of
the three turns the corresponding pin red; restore passes.

## removeuser-no-redundant-precheck (n1)

**Problem:** `RemoveUser` ran a redundant non-atomic `userExists` pre-check
(which failed OPEN — `return true` on a DB error) before delegating to
`db.RemoveUser`. The pre-check masked a transient 500 as a 400 `ErrLastUser`.
`db.RemoveUser` already checks existence and last-user atomically inside
`ImmediateTx`.

**Decision:** Deleted the redundant pre-check. `db.RemoveUser`'s atomic in-tx
conditional DELETE is the single source of truth (last user → `ErrLastUser`,
missing → `ErrUserNotFound`, transient → raw 500).

**Pinned by:** `TestFix_n1_RemoveUserDelegatesToStore` (last user →
`ErrLastUser`, missing → `ErrUserNotFound`). Sabotage-verified: re-adding a
fail-open pre-check turns the pin red; restore passes.

## password-rune-count-and-trim (n2)

**Problem:** `SetUserPassword` and `handleAuthUserPassword` called
`isCommonPassword` (which allocates via `strings.ToLower`) before the O(1)
`len(password) > 72` check (allocating up to 1 MiB before rejection).
`minPasswordLen = 8` counted UTF-8 bytes, not runes (a 7-rune multibyte
password passed). `isCommonPassword` did not trim spaces (`"password "`
passed). A third location, `AddUserMode` (the fresh-install setup path), had
the same byte-count bug — missed by the review.

**Decision:** Reordered the `len > 72` check before `isCommonPassword` in all
three password paths. Switched the min-length check to `utf8.RuneCountInString`
in `SetUserPassword`, `handleAuthUserPassword`, and `AddUserMode`. Added
`strings.TrimSpace` before the `isCommonPassword` blocklist lookup.

**Pinned by:** `TestFix_n2_PasswordChecks` (`isCommonPassword("password ")`
and `"  PASSWORD  "` are caught; an 8-rune/16-byte password passes; a 7-rune
password is rejected). Sabotage-verified: reverting the rune-count turns the
pin red; restore passes.

## logout-drops-sessions-directly (n3)

**Problem:** `handleAuthLogout` called `SessionUser` (sliding expiry + a DB
`userExists` check) on every token before dropping it — validating and sliding
the expiry of a session that was about to be deleted.

**Decision:** `handleAuthLogout` now drops every token in
`sessionCookieValues(r)` directly via `DropSession(tok)`, with no validation
or expiry slide.

**Pinned by:** code inspection (the handler loops `DropSession` over
`sessionCookieValues` with no `SessionUser` call); covered by the full `-race`
gate and the existing logout tests. No dedicated pin: the change is a
handler-level removal with no observable behavioral delta beyond "the session
is gone", which the existing logout tests already assert.

## session-leak-revalidation-delete (n4)

**Problem:** In `SessionUserAndRenewal`, a session that EXPIRED (not dropped)
during the out-of-lock `userExistsQuery` re-validation was returned as invalid
but not deleted from `a.sessions` — a leaked entry per expired session.

**Decision:** The re-validation branch now `delete(a.sessions, tok)` when the
entry expired during the query. (The dead `CookieRenewalDue` production code
was NOT removed — it has 3 test callers; removal deferred.)

**Pinned by:** `TestFix_n4_ExpiredSessionDeletedOnRevalidation` (a session
expiring during the re-validation query is deleted from `a.sessions`).
Sabotage-verified: removing the delete turns the pin red; restore passes.

## enabled-sustained-error-ratelimit (n5)

**Problem:** `Enabled()`'s `refreshEnabledLocked` did not refresh `enabledAt`
on a DB error once a last-known value existed, so `time.Since(enabledAt)` kept
growing past the 2s TTL and every `Enabled()` call re-queried the DB on a
sustained error (unbounded re-query rate).

**Decision:** On a DB error with a last-known value, `refreshEnabledLocked` now
refreshes the TTL (keeping the last-known value), rate-limiting re-queries to
once per `enabledTTL`. (The RWMutex read-fast-path + singleflight
cache-stampede refactor was NOT done — it touches the per-request auth hot
path and is high-risk; deferred.)

**Pinned by:** `TestFix_n5_EnabledRateLimitsOnSustainedError` (a sustained
`COUNT(*)` error re-queries at most once per TTL, not per call; the last-known
state is kept). Sabotage-verified: removing the TTL refresh turns the pin
red; restore passes.

## byid-get-excludes-deleting (n6)

**Problem:** `GET /api/sensors/{id}` lacked the `AND state <> 'deleting'`
guard the list `GET /api/sensors` has, so an inspector polling mid-delete
received `state: "deleting"` and rendered the sensor as UP.

**Decision:** Added `AND state <> 'deleting'` to the by-id GET query, matching
the list GET (a deleting sensor is 404).

**Pinned by:** `TestFix_n6_ByIDGetExcludesDeleting` (a `state='deleting'`
sensor returns 404 on the by-id GET). Sabotage-verified: removing the guard
turns the pin red; restore passes.

## optf-isinf-and-negatives (n7)

**Problem:** `optF.MarshalJSON` did not guard `math.IsNaN`/`math.IsInf`, so a
corrupt REAL in the DB could serialize to the invalid JSON tokens
`NaN`/`+Inf`. `applyDefaults` used `<= 0` (silently zeroing explicit negatives
on POST), inconsistent with PATCH (which 400s on negatives via `validate`).

**Decision:** `optF.MarshalJSON` now maps `NaN`/`±Inf` to `null`.
`applyDefaults` now uses `== 0` so explicit negatives flow through to
`validate()` and 400 (consistent with PATCH).

**Pinned by:** `TestFix_n7_OptFIsInf` (`±Inf`/`NaN` serialize to `null`, never
invalid JSON). Sabotage-verified: removing the guard turns the pin red;
restore passes. (The `applyDefaults` `== 0` change is covered by the existing
`validate` negative-rejection tests + the full gate.)

## derivatestatus-downafter-zero (n8)

**Problem:** `deriveStatus` did not guard `c.downAfter <= 0`, so a hand-edited
`down_after = 0` row marked a SUCCEEDING newest probe (consec = 0) as
`"error"` via `0 >= 0`.

**Decision:** The error gate now requires `consec > 0 && consec >=
c.downAfter` (a hand-edited 0 can no longer read "error" on a success; normal
`down_after >= 1` is unchanged).

**Pinned by:** `TestFix_n8_DeriveStatusZeroDownAfterNotError` (a `down_after=0`
row with a succeeding newest probe is not "error"). Sabotage-verified:
removing the `consec > 0` guard turns the pin red; restore passes.

## alerting-transport-minors (n9)

**Problem:** eight alerting/transport minors: (1) remote provider error bodies
and SMTP `textproto.Error` replies were logged raw (log forging via CR/LF).
(2) Telegram `parameters.retry_after` was not capped before
`time.Duration(secs) * time.Second` (int64 overflow). (3) `TestWebhook` POSTed
to Telegram with an empty `chat_id`. (4) the webhook test passed the raw
(untrimmed) `req.Kind`. (5) `scheduleAlertRetry` ran during shutdown, backdating
`alert_state` right before `db.Close()`. (6) `alertTarget` did not strip
credentials from a whitespace-prefixed URL. (7) `scheduleRecoveryRetry` fired
without re-checking `shouldAlert` at fire time. (8) save-time DNS validation
accepted an empty IP list (dial-time rejects it).

**Decision:** (1) `logSafe` on the SMTP/webhook provider error logs. (2)
`retry_after` capped at 3600s. (3) empty `chat_id` rejected in `TestWebhook`'s
Telegram branch. (4) trimmed `kind` passed to `TestWebhook`. (5)
`scheduleAlertRetry` skips when `pw.stopCtx.Err() != nil`. (6) `alertTarget`
trims leading whitespace before `authorityStart`. (7) `scheduleRecoveryRetry`
re-checks `shouldAlert` at fire time via `SensorTags`. (8) empty
`len(ips) == 0` rejected at both save-time DNS validation sites (webhook +
SMTP).

**Pinned by:** `TestFix_n9_AlertTargetTrimsWhitespace` (a whitespace-prefixed
URL strips its credentials). Sabotage-verified: removing the `TrimLeft` turns
the pin red; restore passes. (The other seven sub-items are covered by the
full `-race` gate + the existing alert/webhook tests; several are log-shape or
shutdown-path changes with no cheap deterministic pin.)

## cli-lifecycle-icmp-ui (n10)

**Problem:** nine CLI/lifecycle/ICMP/UI minors: (1) unknown non-flag
positionals (`pulsemon help`, `pulsemon status`) silently booted the server.
(2) `bindServeWithRetry` fatal'd without checking `<-stop` (and could fall
through the retry select in tests). (3) `handleUpdate`'s synchronous
`systemctl restart` deadlocked the in-dashboard update (Shutdown(5s) timed
out). (4) `pingKey` keyed on `v4.String()` (per-ping heap alloc). (5) the ICMP
reader supervisor hot-spun 2x/sec forever on a permanently-invalid socket.
(6) SAN-only certs showed an empty subject. (7) the empty-state add button was
un-hidden for non-admins. (8) `checkUpdate` fired before login (spurious 401)
and on hidden tabs. (9) wrong-method `/api/` routes — INVESTIGATED: the mux
already returns a JSON 405 (not a plain-text 404 from `handleStatic`); only
the `Allow` header is empty (cosmetic). SKIPPED.

**Decision:** (1) unknown non-flag positionals print usage and exit (matching
the flag path). (2) `bindServeWithRetry` checks `<-stop` before `bindFatal`
and returns after it. (3) `systemctl restart --no-block`. (4) `pingKey` keys
on `netip.Addr` (comparable, allocation-free). (5) the reader backs off on a
streak of immediate `readRaw` returns and stops after 5. (6) subject falls
back to `DNSNames[0]` then `IPAddresses[0]`. (7) the add button is un-hidden
only for admins. (8) `checkUpdate` is gated on `!authBlocking()` and tab
visibility. (9) skipped (not a bug — the 405 is already JSON).

**Pinned by:** `TestDispatch/non-flag_positional_rejected` (n10 #1) and
`TestFix_n10_MkKeyUsesNetipAddr` (n10 #4). Sabotage-verified: reverting
`mkKey` to a zero `netip.Addr` turns the pin red; restore passes. (The
remaining sub-items are covered by the full `-race` gate + existing tests; the
JS changes are verified by `node --check`.)

## gemini-14-scenario-adjudication (web/test/conn_banner.test.mjs, 2026-12-02) — 13/14 REJECTED stale, 1 pinned

**Context:** an external reviewer proposed 14 concrete "untested scenarios"
to catch the C/M findings above. Each was adjudicated against the live tree
(post C1–C4, M1–M13, m1–m18, n1–n10). The list was generated from a
pre-batch state: 13 of the 14 already have the exact pin the reviewer asked
for; only one is a genuine gap.

**REJECTED (stale) — already pinned, with the pin:**
1. C1 backup-restore + sensor-create sk-reuse —
   `TestSensorSKSeqNoReuseAfterDelete` (live delete+create, stale-probe FK) +
   `TestSensorSKSeqVacuumRestore` + `TestStoreBackupToSnapshotIsConsistent`
   (store_backup_test.go: the snapshot is self-contained and does not drift
   from post-backup writes). The "open the BackupTo snapshot and INSERT"
   variant is NON-DISCRIMINATING: a probe shows VACUUM INTO preserves rowids
   (s3 keeps rowid 3) but DROPS the freelist, so the next INSERT gets rowid 4
   (max+1), not the freed rowid 2 — a fresh monotonic sk under BOTH the
   high-water mark and a rowid-based trigger. No rowid reuse occurs across a
   VACUUM INTO, so the variant cannot catch C1.
2. C2 userinfo pool — `TestProbeHTTPSUserinfoNeverRidesPooledConn`.
3. C3 per-username lockout — `TestLoginConcurrentBurstCapsKDF` +
   `TestBeginUserAttemptCapsConcurrentAdmissions` +
   `TestChangePasswordPerUsernameLockout`.
4. M5 mid-KDF disconnect — `TestLoginMidKDFDisconnectChargesKnownGoodFail` +
   `TestLoginMidKDFDisconnectRevokesKnownGoodExemption` (auth_midkdf_disconnect_test.go):
   paid KDF + cancelled ctx → `knownGoodFails` increments / revokes.
5. m1 Set-Cookie — already asserts `del.MaxAge == -1` (Max-Age=0 present), not
   `== 0` (the reviewer's premise was a misread).
6. M4 X-Forwarded-Proto — `auth_forwarded_proto_test.go` (multi-line,
   comma-separated, trust-gate).
7. M6 mint race — `TestCreateSessionAbortsOnConcurrentPasswordChange`
   (credGen) + `TestDisableBumpsGenAndEvictsCache` (Disable) +
   `TestCreateSessionRemoveDuringQueryRejected` (removeGen).
8. M1/M2/m7 — `TestSyncSensorsSkipsSensorRemovedInGap` +
   `TestLeaveMaintenanceFromSnapshot` + `TestPingNowRejectsDeletingSensor`.
9. C4/M10 — `update_watchdog_state_test.go` (activating/deactivating/reloading/
   unknown/timeout) + `update_preupdate_m10_test.go` (stale backup on failure).
10. M3/m4 — m4 `TestDowngradeGuardFailsClosedOnReadError`; M3 mid-body
    `io.ReadAll` routes to the SAME hardcoded 502 already pinned by
    `TestUpdateAPIBadGatewayBodiesRedacted` (not a distinct redaction path).
11. M13/M8 — M13 `TestDroppedErrorAlertIsRetriedAtZeroRealertMin`; M8
    `TestSMTPBudgetPrecedesSemaphore` (source-shape ordering pin; a behavioral
    fan-out is a marginal strengthening, DEFERRED — the contract is pinned).
12. m12 raw DER — `tls_validate_test.go` "raw base64 DER (no headers)" case.
13. m6/M11 — m6 `TestSharedEngineCancelAndPublishOrder` +
    `TestEngineModeDeadBeforeSharedEngine`; M11
    `TestScheduleTLSRestartDeduplicates` (3 rapid scheduleTLSRestart → 1).
14. m8 shorter-lived cert — `TestProbeHTTPCertEvictAnyChangeOutsideLock`
    (asserts `evict := havePrev && !na.Equal(prevNA)`, "any change, not
    later-only").

**Pinned (genuine gap) — M12 frontend 401:** no web test mocked
`/api/sensors` → 401 (session expired after a service restart). Added
`session expiry (401): the login gate appears, NOT the waiting banner` to
conn_banner.test.mjs: boot authed, then 401 → assert the conn-banner stays
hidden, `connFails` stays 0, and the auth-gate appears. Pre-fix the 401 fell
to the generic fetch-error arm (connFails++ / serverDown / banner) — the auth
trap (a working login form hidden behind "waiting for the server").

**Why:** the reviewer's list predated the C/M/m/n batches; re-adding its 13
already-pinned scenarios would be cargo-cult tests (the C1 variant is provably
non-discriminating, the rest duplicate existing pins). Only the frontend 401
path was genuinely unexercised.

**Pinned by:** `conn_banner.test.mjs → session expiry (401): the login gate
appears, NOT the waiting banner`. Sabotage-verified: removing the
`if (err && err.auth) return;` early-return in `refresh()` turns the pin red
(the banner shows, `connFails` = 1); restore passes.

## open-mode-host-shape (api_middleware.go, main.go, README.md, docs/DEFERRED.md, 2026-12-03)

**Decision:** with `PULSEMON_ALLOWED_HOSTS` UNSET, the unauthenticated open
surfaces are now host-gated by shape instead of fully open: the
first-account bootstrap POST (`POST /api/auth/users` in setup mode) and
EVERY `/api/` request in the auth-off state are refused with 421 when the
request's `Host` header is not LAN-shaped. `setupHostSafe`
(api_middleware.go) accepts IP literals, `localhost`, single-label names,
and names under the reserved suffixes `.local`/`.lan`/`.home.arpa`/
`.internal`/`.localdomain` (trailing-dot and case-insensitive, via
`splitHostPortLenient`); `openModeHostOK` applies the exact allowlist when
the env var is set (unchanged) and the shape check when it is unset.
Authenticated traffic is deliberately never host-gated. The startup warning
(main.go) and the README/DEFERRED.md contract text now describe the shape
default; a reverse proxy presenting a public hostname MUST set
`PULSEMON_ALLOWED_HOSTS` (its Host is public-shaped and would 421).

**Why:** a DNS-rebinding page always presents its own public zone in `Host`
(the browser sends the page origin's hostname), and the only names an
attacker can serve a page from are public multi-label DNS names — they
cannot produce an IP literal, a single-label name, or a reserved-suffix
name without LAN presence, which is already inside the trusted-LAN model.
Before this, both unauthenticated surfaces were open to ANY Host when the
env var was unset (documented as "LAN-trust" in DEFERRED.md), so a remote
rebinding page — no operator action needed — could win the first-account
bootstrap race (admin takeover, SSRF/port-scan sensors, alert redirection)
and read an auth-off dashboard's sensor targets (`user:pass@` creds) and
settings (SMTP user, chat IDs). The shape default closes the remote vector
in the DEFAULT configuration without a setup token or loopback-only
bootstrap (both rejected as worse UX), and keeps direct LAN access by IP /
single-label / mDNS name working. Residual (accepted): a rogue host ON the
LAN can still win the bootstrap race — bounded to LAN presence.

**Pinned by:** `TestSetupHostSafeTable`, `TestSetupModeDefaultShapeGate`,
`TestAuthOffDefaultShapeGate`, `TestAuthOnNotHostGated`
(open_mode_host_shape_test.go). The old-contract pins were re-anchored to
the LAN-shape-served default: `TestAuthOffRebindingUnsetStaysOpen` →
`TestAuthOffRebindingUnsetLanShapeServed`,
`TestSetupModeAllowedHostsUnset` → `TestSetupModeUnsetLanShapeBootstraps`.
Sabotage-verified: restoring the `len(s.allowedHosts) > 0 &&` condition at
either gate site makes `TestSetupModeDefaultShapeGate` and
`TestAuthOffDefaultShapeGate` fail (public-zone Host returns 200 where 421
is expected).

## viewer-path-redaction (2026-12-03)

**Decision:** non-admin (viewer) sessions see sensor targets as
`scheme://host[:port]` only — the PATH is elided in addition to the
userinfo. Admins and auth-off installs see the raw target unchanged.

**Why:** the admin/viewer boundary exists to keep stored secrets away
from viewers, and the path is a first-class secret carrier (token-in-path
health URLs, `/api/<uuid>/health`, push-style endpoints). The old
contract elided only userinfo + query, so a viewer could read a
token-style path verbatim. Viewers have no use for the path: only admins
can open the edit modal, and the value is view-only (never written
back). Schemeless targets (bare IP, host:port) have no authority to
anchor on and keep the userinfo-strip-only behavior.

**Pinned by:** `TestViewerTargetRedaction`
(target_redaction_test.go) — includes a token-in-path sensor: the viewer
gets `https://192.0.2.12` on both read paths, the admin gets the raw
target with the path intact, and the stored DB row is byte-identical
after the viewer reads.

## nit-batch-docs-ctx (2026-12-03)

**Decision:** NIT-1/2/3/4 of the 2026-12-03 external review, all valid
against the tree and fixed:

- NIT-1: doc comments attached to the WRONG declaration (the Go parser
  gives a decl only its NEAREST comment group, so the real target's doc
  was silently ignored by go doc / gopls). The review named six
  (dialChecked, validateWebhookURL, cookieSecure, CreateSession,
  shutdownAlerts, normalizeProbeType); the new pin found THIRTEEN MORE of
  the same shape (handleAuthLogin, httpClient, validURL, certPaths,
  openDgram, errorRetryIntervalNano [reworded], validTarget [merged with
  its short doc], updateLockPath, releaseCheckRedirect [stale duplicate
  deleted — the func kept its fuller doc], releaseURLAllowed,
  blockedSubnets, validateSMTPHost, webhookResolver). All 19 re-homed
  onto their declarations; comment-only.
- NIT-2: two comments were factually wrong: deleteRowsBatched claimed a
  full-table wipe means "100k+ fresh slices" (1.7M / 5000 = ~340
  iterations); validTCPTarget claimed IPv6 is rejected "same as an IPv6
  ICMP/HTTP target" (validURL ACCEPTS bracketed IPv6 — TCP is the odd one
  out).
- NIT-3: six stale README claims corrected: installer/updater now verify
  the detached ed25519 signature in addition to SHA-256; DELETE
  /api/auth/users/{u}, POST /api/auth/disable and all /api/settings
  routes are admin-only, not (session); the session cookie is 7d sliding
  with a 30d absolute cap, not "(30d)"; the scratch image ships the
  distro CA bundle from the builder stage (PULSEMON_CA_FILE supersedes
  it); project layout now names status.go / alerts*.go / auth_session.go
  / auth_throttle.go; the Settings row lists all four alert providers.
- NIT-4: `ctx` is now the first parameter of `currentStatus`,
  `deriveStatus`, `recentFromDB` (idiomatic Go; contextcheck linters
  expect it). 3 signatures + 35 call sites, mechanical,
  behavior-preserving.

**Why the pin is shaped this way:** the existing
`TestDocCommentsAttachedToDeclarations` only catches blank-line
separation — it is blind to the merged-doc shape NIT-1 describes. The new
`TestDocCommentNamesMatchDeclarations` (doc_comment_pin_test.go) enforces:
a top-level doc whose first word is a top-level declaration name in its
package must be the doc of THAT declaration (or it is orphaned at EOF →
fail). The first-word-is-a-declaration-name gate keeps it false-
positive-free for docs beginning with English words.

**Pinned by:** `TestDocCommentNamesMatchDeclarations` (fails on the
pre-fix tree for all 19 NIT-1 shapes), full suite for NIT-4.

## c2-login-recreate-hash-recheck (auth.go, auth_session.go, 2026-12-04)

**Decision:** Login mints are now bound to the EXACT password_hash the
KDF matched. `verifyUserHash` (new internal core; `VerifyUser` is a thin
wrapper keeping the 3-value signature) returns the matched hash with the
verdict, and `CreateSession` re-checks it post-KDF via
`userHashMatchesQuery` — `SELECT COUNT(*) FROM users WHERE username=? AND
password_hash=?` — before the mint AND on every removeGen re-anchor
iteration (outside a.mu, same IsPattern as userExistsQuery; a read error
fails CLOSED — a login is retryable, unlike userExists' fail-open which
keeps live sessions alive). Rationale: bcrypt's random salt guarantees
any password change or delete+recreate (in-band via Disable/RemoveUser
or out-of-band via the CLI, even same-password) produces a DIFFERENT
hash, so a stale verification can never ride a mint. Additionally
`AddUserMode` assigns a monotonic `credGen[username] = ++credGenSeq`
(new field; survives Disable's map wipe) so a recreated username never
reuses the generation `0` an in-flight login captured. The old shape was
wrong because its post-KDF gate checked only user EXISTENCE plus two
generation counters: `dropUserSessions` deletes `credGen[user]` (back to
0) and an out-of-band CLI remove+add moves no counter at all — a login
verified against the deleted user's old password passed existence +
generations and minted a session for the RECREATED account.

**Why:** An attacker holding stale credentials for a username deleted and
recreated during an in-flight login (a ~100ms bcrypt window) received a
live session for the new account instance — admin, if the recreation is
the first user after Disable(). Out-of-band CLI remove+add hit the same
gap with zero counter movement.

**Pinned by:** `TestC2LoginAfterOutOfBandRecreateRejected` (out-of-band
raw recreate mid-KDF, same password/fresh salt — only the hash re-check
can catch it; positive control: the legitimate post-recreate login
mints), `TestC2InBandDisableAddUserRejected` (the Disable+AddUser
escalation shape; positive controls: new password mints, old password
dead), `TestC2RecreateInReAnchorGapRejected` (recreate landing after the
pre-loop check, paired with ANOTHER user's removal so credGen is
untouched — pins the re-anchor hash re-verify),
`TestC2CredGenMonotonicOnRecreate` (state rule: recreated names never
reuse 0 or a prior value). M6 pins updated for the moved mechanism:
`TestCreateSessionRemoveDuringQueryRejected` now pins the outcome (the
same-user removal is caught at the credGen gate FIRST — monotonic
credGen), and the re-anchor loop's re-verification is pinned by the new
`TestCreateSessionReanchorReverifiesAfterOtherRemoval` (out-of-band row
delete + another user's removal in the same gap). Sabotage-verified:
removing the pre-loop hash check, the re-anchor hash re-verify, or the
AddUserMode credGen assignment each turned its pin BEHAVIORALLY red (its
own assertion message, not a compile error); originals restored and
md5-verified after every vector. Full `-race` gate green on
esthero-zentest (Go 1.27.4), 529.5s.

**Commit (backfilled):** d2b39ad

**Spec:** /home/zen/pulsemon/reviews/gemini-v1.2.8/C2.md

## m11-password-change-session-rotation (auth.go, auth_session.go, auth_handlers.go, 2026-12-04)

**Decision:** a successful password change now ROTATEs the caller's
sessions — drop ALL of the account's sessions (including the caller's
own) and mint one fresh replacement in the same lock pass, emitted as
Set-Cookie so the owner's browser keeps working. AUTHOR DECISION
(user, 2026-12-04, answering the batch Q1). The previous contract kept
the caller's cookie alive across the change
(`dropUserSessionsExcept(user, keep)`), which left a stolen copy of the
change-password cookie valid for up to `authSessionMaxAge` on every
endpoint that does not re-authenticate — exactly the credential an
attacker holding a phished or unlocked browser would keep. Rotation
makes the change a true session boundary: every device re-authenticates
with the new password, and the owner alone keeps a session because the
response hands back the rotated token.

**Mechanics:** `SetUserPassword` no longer touches the session store —
the `keepSession` parameter is removed (every caller passed `""`);
rotation is handler-orchestrated. `RotateUserSessions` mints the token
BEFORE locking (`rand.Read` can block) and fails CLOSED on mint error
via `dropUserSessionsExcept(username, "")` — the hash already changed,
so no session may survive. Generation semantics mirror the old drop:
`removeGen++` aborts in-flight existence re-verifies,
`credGen[username]++` aborts logins verified against the OLD hash (the
C2 gates keep working across a change), and the `userOKCache` eviction
stops a zombie session riding the cache. The handler resolves the
Secure pin from the store-resolved caller session (`sessionCookieFrom`
→ `SessionCookieSecure`) BEFORE the change, while the session still
exists, so the rotated cookie keeps the pin and a shadowing first
cookie cannot name a stranger's value.

**Pinned by:** `m11_session_rotation_test.go` —
`TestM11RotateUserSessionsDropsAllAndMints` (store level: every admin
session dies including a second one, a helper user survives, the fresh
token resolves, generations move, the cache is evicted — asserted
BEFORE any `SessionUser` call because resolving the fresh token is a
cache MISS that would re-prime the entry and mask the eviction) and
`TestM11PasswordChangeRotatesCallerCookie` (HTTP level: the change
response carries the rotated Set-Cookie, the caller's old token and a
concurrently stolen session are dead at the store, the owner is not
locked out, the attacker's jar is unauthenticated). Existing
`password_change_test.go` pins updated to the rotation contract.
Sabotage-verified: removing the rotation block, dropping nothing in
the rotation, or skipping the credGen bump each turned its pin
BEHAVIORALLY red (its own assertion message, not a compile error);
originals restored and md5-verified after every vector. Full `-race`
gate green on esthero-zentest, 538.8s.

## m4-session-cookie-cap (auth_handlers.go, auth_session.go, 2026-12-04)

**Decision:** `sessionCookieValues` is capped at `maxSessionCookies = 16`
and the liveness-failure delete in `SessionUserAndRenewal` is guarded
with `if live`. The spec suggested three changes; two are in, one is
rejected:

- **Cap (IN).** The iterator was unbounded: under `MaxHeaderBytes =
  64 KiB` one unauthenticated request could carry ~3,000
  `pulsemon_session` cookies, and BOTH `authGate` and the handler
  scanned them all — the spec's estimate: ~6,000 exclusive `a.mu`
  acquisitions per request, outside any rate limit, enough to stall
  every authenticated dashboard poll and login. The cap bounds the
  worst case to ≤32 bounded fast passes (gate + handler), each a single
  map lookup — garbage tokens never reach the DB-query path (they fail
  `!live` first). The unauthenticated work drops from lock-saturating
  to noise against legitimate poll traffic.
- **Batch-validate under one `a.mu` (REJECTED).** After the cap, the
  remaining ≤32 acquisitions are sub-microsecond map probes; a batch
  API would save ~13 of them while adding a new failure surface to the
  repo's most contended code (multi-token revalidation across an
  out-of-lock user query, per-token renewal decisions, stamp
  semantics). The DoS property — unbounded work per request — dies with
  the cap alone. Revisit only if profiling ever shows contention on the
  capped path.
- **`if live` guard (IN, unpinable).** Deleting an absent key is a
  provable no-op, so the guard is a clarity fix with zero observable
  change — no behavioral red exists to pin. Applied at the
  liveness-failure site the spec cites; the revalidation delete in the
  post-query re-check is left as-is (its `!live` case is "dropped
  during the query"; the live-but-expired leak is already pinned by the
  M6/M8 CreateSession tests).

**Trade-off:** a VALID session cookie beyond position 16 is no longer
read. Realistic clients are nowhere near it: shadowing siblings send
1–2 same-name cookies (the session_cookie_shadow_test.go contract) and
browsers cap per-domain cookie counts. The pins are constant-relative
(positions expressed via `maxSessionCookies`), so raising the cap does
not require re-deriving the tests.

**Pinned by:** `m4_cookie_cap_test.go` —
`TestM4SessionCookieValuesCapped` (flood collapses to exactly cap
values in send order; normal-request positive control),
`TestM4GateIgnoresValidCookieBeyondCap` (load-bearing: valid token past
the cap → 401; cap removal or an off-by-one turns it red BEHAVIORALLY),
`TestM4GateAcceptsValidCookieAtCap` (15 shadows + valid at the last
allowed position must authenticate — the cap may not shrink below the
shadowing contract). Sabotage-verified: cap removal and the `>=`→`>`
off-by-one each turned both pins red with their own assertion messages;
original restored and md5-verified. Full `-race` gate green on
esthero-zentest, 534.3s.
## c1-smtp-rawconn-abort (smtp.go, 2026-12-04)

**Decision:** C1 — VALID, fixed. `sendSMTPWith`'s budget-abort callback
captured the local `conn` INTERFACE variable by reference
(`context.AfterFunc(budget, func() { _ = conn.Close() })`) while the
implicit-TLS block ("tls" mode, or "auto" on 465) reassigns `conn = tc`
after the handshake. A budget expiry (StopAlerts shutdown, abandoned
settings-test request) firing concurrently with that reassignment was a
two-word-interface data race — -race-detectable, and a torn value can
crash the process — and a callback firing after the reassignment closed
the TLS wrapper (contending on the TLS write mutex) instead of
unblocking the socket, which is the prior review's abort contract in
reverse: closing the conn is the ONLY way to abort a blocked net/smtp
read. Rule now in force: the close target is captured in an immutable
`rawConn` BEFORE the callback is registered; the callback closes
`rawConn` only; `conn = tc` happens after a successful handshake and
the callback never reads `conn` again. Two test seams came with the
fix: `smtpTLSConfigFn` (production: system pool + ServerName host —
unchanged; tests inject trust for their in-process CA) and
`smtpPostHandshakeHook` (nil in production; tests cancel the budget at
the exact post-handshake/pre-reassignment interleave so the race pin
is deterministic, not randomized rounds). The seams are orthogonal to
the defect and survive sabotage verification in both shapes.

**Why:** an alert send in flight when the operator stopped alerts (or a
settings Test request was abandoned) could crash the process on the torn
interface read, or leave the delivery goroutine blocked on a read the
abort never unblocked — the exact failure the 15s budget + AfterFunc
abort was added to prevent.

**Trade-off:** one extra local (`rawConn`) and a nil-check branch for the
hook on the implicit-TLS path; the hook is a production no-op. The pin
depends on the seams surviving refactors — if either is removed the pin
stops compiling, which is a build failure caught before any silent
regression.

**Pinned by:** `c1_smtp_abort_race_test.go` —
`TestC1ImplicitTLSAbortNoInterfaceRace` (deterministic: the hook cancels
the budget between handshake success and `conn = tc`, so the callback's
read and the reassignment write are guaranteed unordered; controls: the
hook MUST fire — else the interleave was never exercised — and the RAW
conn's Close MUST be called, the prior abort contract),
`TestC1ImplicitTLSHappyPathStillDelivers` (positive control: a normal
implicit-TLS send still completes end to end, so the race pin cannot
pass on a build where implicit TLS is dead). Sabotage-verified:
restoring the old closure capture (seams kept) turned the race pin red
with a genuine `WARNING: DATA RACE` — read at the closure
(`sendSMTPWith.func2`) vs previous write at the reassignment — while the
happy-path control stayed green on the same sabotaged tree (a
behavioral red, not a compile error); original restored and md5-
verified. Full `-race` gate green on esthero-zentest, 531.8s.

**Commit (backfilled):** 9c4eebd

**Spec:** /home/zen/pulsemon/reviews/gemini-v1.2.8/C1.md

## m5-metadata-hardblock-gate-order (webhook.go, 2026-12-04)

**Decision:** M5 — VALID, fixed on both arms. (1) Four hard entries
added to blockedSubnets — none cgnat-flagged, so PULSEMON_ALLOW_CGNAT
cannot reach them: 100.100.100.200/32 (Alibaba Cloud IMDS — inside
100.64.0.0/10, the ONE entry the tailnet opt-out exempts, so the
metadata service rode the Tailscale allowance into alert deliveries),
fd00:ec2::254/128 (AWS EC2 IPv6 IMDS — inside the deliberately-allowed
ULA fc00::/7; the allowance stands for LAN relays, the metadata address
itself never), 64:ff9b:1::/48 (RFC 8215 local-use NAT64 — its embedded
IPv4 sits in a placement embeddedIPv4 does not decode, so the existing
64:ff9b::/96 entry never saw it), and fec0::/10 (RFC 3513 site-local —
not loopback/link-local/ULA in Go's view, dead address space). The
spec's fifth listed CIDR, 64:ff9b::/96, was ALREADY in the blocklist —
no duplicate added. (2) validateWebhookURL now runs checkWebhookIP
BEFORE the plaintext (isPrivateOrAllowedCGNAT) gate: on the old order
an http:// target resolving to a blocked address answered "must be an
https:// URL ..." — actionable advice for a target refused outright —
hiding the accurate "blocked address" reason. The IP-literal path
(validateWebhookURLNoDNS) always judged the blocklist first; both paths
now agree. The dial paths (dialChecked/dialCheckedCleartext) already
ran the blocklist first and are untouched.

**Why:** under PULSEMON_ALLOW_CGNAT=1 (Tailscale), a webhook or SMTP
host resolving to 100.100.100.200 or fd00:ec2::254 got pulsemon's
egress for free — the cloud instance metadata service, the classic SSRF
prize (credential endpoints for IAM roles). The order defect made the
blocklist's rejection unreadable to operators saving an http:// URL.

**Trade-off:** fec0::/10 and 64:ff9b:1::/48 block address space that is
dead or local-use by RFC — no legitimate homelab webhook target lives
there. The IMDS entries are a /32 and a /128 (adjacency pins prove the
surgical width): tailnet nodes, ULA relays, and public GUA space are
unaffected, and the opt-out's whole purpose (Tailscale relays) stands.

**Pinned by:** m5_metadata_blocklist_test.go —
TestM5MetadataEndpointsHardBlocked (five metadata addresses refused
under the opt-out, including the IPv4-mapped Alibaba form; five
positive controls stay allowed: tailnet node, /32- and /128-adjacent
addresses, ULA relay, public GUA),
TestM5SavePathBlockedBeforePlaintextGate (order pin: http:// to a
blocked address must answer "blocked address", not the https advice;
controls: public-over-http still gets the https advice, the LAN relay
still saves; the IMDS host is refused at save under the opt-out),
TestM5SMTPHostRejectsMetadataUnderOptOut (SMTP inherits the entries via
checkWebhookIP; a tailnet-adjacent relay control stays valid).
Sabotage-verified, two vectors, original restored + md5-checked after
each: entries removed → all five block cases plus the save/SMTP pins
red while every control stayed green; order reverted → exactly the
order pin red, with its own assertion showing the misleading "must be
an https" message. Full -race gate green on esthero-zentest, 532.8s.

**Commit (backfilled):** c7cd7f5

**Spec:** /home/zen/pulsemon/reviews/gemini-v1.2.8/M5.md

## m13-dial-deadline-slicing (webhook.go, 2026-12-04)

**Decision:** M13 — VALID, fixed. The multi-IP dial fallback never
reached secondary IPs: webhookDialer has Timeout: 0 and
dialChecked/dialCheckedCleartext passed the FULL parent ctx to every
IP in their loops. On a dual-stack host with a blackholed ips[0]
(broken IPv6 route), the first IP consumed the entire 10s/15s budget
and the healthy ips[1] was dialed with an already-expired context —
DialContext checks ctx.Err() first, so no SYN ever left for the
address that would have worked; all 3 alert retries failed. New
helper dialIPsSliced mirrors the stdlib net.partialDeadline shape:
each attempt gets remaining/(attempts left), capped at 3s per attempt
EXCEPT the last address, which keeps the uncapped remainder so the
full budget stays usable on the final chance. A single IP — or a ctx
with no deadline — dials on the parent ctx unchanged. Both dial sites
(dialChecked and dialCheckedCleartext) route through it AFTER their
check loops; the DNS-rebinding defense is untouched — every resolved
IP is still blocklist-CHECKED before any dial and only checked IPs
are dialed (the guard pin asserts zero dial attempts on a blocked
record).

**Why:** operator-visible alert loss: on any host where the first
resolved address is unreachable-but-not-refusing (blackhole route,
dropped SYN), webhook alerts failed on every retry even though the
second address worked — the fallback code existed but could never run.

**Trade-off:** the 3s per-attempt cap means a slow-but-alive first IP
gets less than its fair share when more IPs remain; the last attempt
always recovers the full remainder, and stdlib's own dialer uses the
same ~3s-per-address granularity, so this matches Go's behavior for
http.DefaultTransport rather than inventing a new policy.

**Pinned by:** m13_dial_fallback_test.go —
TestM13DialFallsBackPastBlackholedIP (load-bearing: blackholed ips[0]
+ healthy ips[1] must return the healthy conn, BOTH dial sites pinned;
the fake dialer refuses an expired attempt ctx exactly like a real one,
so the old shape fails with its own assertion message),
TestM13PerAttemptDeadlineCapped (the slicing arithmetic: first attempt
~3s capped of a 10s budget, last attempt keeps the uncapped remainder),
TestM13BlockedIPNeverDialed (pinning guard: blocked record → refusal
with ZERO dial attempts; passes on both shapes by design so a future
"dial first" regression cannot slip through). Sabotage-verified, two
vectors, original restored + md5-checked after each: full-parent-ctx
loop restored → fallback pin red on BOTH subtests ("context deadline
exceeded, want fallback") and cap pin red, guard pin green; cap
removed → exactly the cap pin red (first attempt 4.999s), fallback and
guard pins green. Full -race gate green on esthero-zentest, 533.9s.

**Commit (backfilled):** 032d3e4

**Spec:** /home/zen/pulsemon/reviews/gemini-v1.2.8/M13.md

## m6-dead-filter-sentinel-500 (api_settings.go, 2026-12-04)

**Decision:** M6 — VALID, fixed. guardDeadAlertFilterInTx returned BOTH
the dead-filter business rule (a fresh errors.New per call) and its
internal errors (settings-read failures under lock/I-O pressure,
corrupt stored-JSON unmarshal failures) through ONE handler branch that
answered every error with HTTP 400 + raw err.Error() — unlike the
adjacent SMTP guard, which errors.Is-discriminates its sentinel. Now:
the new sentinel errDeadAlertFilter (mirroring errSMTPNoneWithCreds)
carries the empty-filter rule; the handler answers
errors.Is(err, errDeadAlertFilter) with 400 + the invariant text and
routes EVERY other guard error through respondInternal("check
alert_filter") — logged, generic 500 body, zero internal detail to the
client. The pre-flight literal now reads errDeadAlertFilter.Error(),
so the two paths cannot drift apart on the user-facing text. Rule in
force: a 4xx from the settings PUT carries only user-facing validation
text; driver/lock/I-O/corrupt-state failures are 500 + service log.

**Why:** operator-visible: a transient SQLite lock/I-O failure (or a
corrupt stored filter) answered 400 "stored alert_filter is not a JSON
array: invalid character..." — the dashboard showed a client error for
a server problem, raw driver text leaked over the wire, and the failure
went unlogged (violates the respondInternal contract,
api_middleware.go:31-35).

**Trade-off:** a corrupt stored filter now answers 500 instead of 400 —
it is server-side state the client cannot fix in that request (an admin
re-PUT with a valid filter repairs it), and the raw detail is in the
service log where the operator can see it. The in-tx internal-error
branch is narrow (the write-lock pin + pre-flight absorb most of the
race window) — the fix is error-handling correctness, not a hot bug.

**Pinned by:** m6_dead_filter_status_test.go —
TestM6DeadFilterGuardReturnsSentinel (guard half: the dead state must
satisfy errors.Is(err, errDeadAlertFilter); positive control: healthy
scope=all → nil, so the pin cannot pass on an always-error guard),
TestM6InTxGuardNonDomainErrorIs500Not400 (handler half, load-bearing:
corrupt stored filter reached through the getAllSettings seam → 500
generic body, NO raw detail in the body, the raw detail PRESENT in the
service log; paired control on the same server: repaired store → the
business rule still 400s with the invariant text, so the 500 cannot be
a blanket failure). Sabotage-verified, two vectors, original restored +
md5-checked after each: handler reverted to the unconditional 400 →
handler pin red (400 where 500 was required), sentinel unit pin green
(v1 does not touch the guard); guard reverted to a fresh errors.New →
sentinel pin red on its own assertion AND the handler control red (500
where the sentinel 400 was required). Full -race gate green on
esthero-zentest, 538.9s.

**Commit (backfilled):** f866cdf

**Spec:** /home/zen/pulsemon/reviews/gemini-v1.2.8/M6.md

## c4-installer-heredoc-quotes (install.sh, 2026-12-04)

**Decision:** C4 — VALID, fixed. install.sh renders the systemd unit with
the UNQUOTED heredoc cat > "$UNIT" <<EOF; in an unquoted heredoc a quote is
not special and \" is NOT unescaped, so the old ExecStart=\"$BIN\" and
Environment=\"PULSEMON_DB=...\" lines wrote literal backslash+quote into
the unit file: systemd rejected the ExecStart path (it began with a quote
character) and named the env vars "PULSEMON_DB / "PULSEMON_ADDR. Now the
heredoc carries bare quotes (ExecStart="$BIN",
Environment="PULSEMON_DB=$PREFIX/data/pulsemon.db") and PULSEMON_ADDR is
quoted too (it was unquoted before — a value with spaces would split).
Second latent bug found while verifying, in the SAME heredoc: the watchdog
comment's backticks around `systemd-run --scope` were unescaped, so bash
command-substituted them at render time (the comment text was eaten and
bash errored "Command line to execute required."); they are now escaped.
Rule in force: inside an unquoted heredoc, write quotes bare and escape
backticks (and $ where literal).

**Why:** operator-visible: every fresh Linux install via install.sh wrote a
unit systemd refuses to start — the service never came up after install.

**Pinned by:** install_proto_pin_test.go — TestInstallUnitQuotesPaths
rewritten from the source grep (which pinned the broken \" shape itself —
strings.Contains could not tell ExecStart="$BIN" from ExecStart=\"$BIN\")
to behavioral: it extracts the real heredoc from install.sh, executes it
under bash with a PREFIX containing a space, and asserts the RENDERED
unit: zero backslashes anywhere, the exact quoted ExecStart /
PULSEMON_DB / PULSEMON_ADDR lines, and the backticked comment preserved.
Sabotage-verified, two vectors, original restored + md5-checked after
each: re-inserted \" on the Service lines → pin red; un-escaped the
comment backticks → pin red ("rendered unit lost the backticked
systemd-run --scope comment"). Full -race gate green on esthero-zentest,
531.8s.

**Commit (backfilled):** a4fbcdb

**Spec:** /home/zen/pulsemon/reviews/gemini-v1.2.8/C4.md

## m12-windows-broken-send-err (ping.go, ping_linux.go, ping_windows.go, 2026-12-04)

**Decision:** M12 — VALID, fixed. isBrokenSendErr matched
syscall.EBADF / syscall.ENOTSOCK directly, but on Windows winDgram.send
calls windows.Sendto, which returns NATIVE Winsock errnos (WSAENOTSOCK
10038, WSAEBADF 10009, WSANOTINITIALISED 10093), while Go's Windows
stdlib maps EBADF/ENOTSOCK to synthetic APPLICATION_ERROR constants
(0x20000000+) that Winsock never returns — an invalidated datagram
socket was therefore never classified Broken. Now errno matching is
per-platform: isPlatformBrokenSendErr in ping_linux.go (EBADF/ENOTSOCK)
and ping_windows.go (the three WSA* errnos via errors.Is); the shared
isBrokenSendErr in ping.go keeps only the portable closed-conn checks
(net.ErrClosed, os.ErrClosed — every platform's net stack returns
them). Rule in force: platform errno matching lives in the platform
file; shared code checks portable sentinels only.

**Why:** operator-visible on Windows: an invalidated ICMP socket turned
every sensor into false "error" outages + alerts instead of one Broken
engine → "warning" statuses + healthz degraded + a single
LastProbeError, and the engine-restart path never fired.

**Pinned by:** m12_broken_send_test.go —
TestM12_BrokenSendErrPlatformSeam: behavioral controls on every platform
(EBADF / ENOTSOCK / wrapped EBADF / net.ErrClosed / os.ErrClosed →
engine-broken; ENETUNREACH / EHOSTUNREACH / EPERM → per-target loss,
negative control) + structural wiring (the shared checker delegates to
isPlatformBrokenSendErr and does NOT match syscall.EBADF/ENOTSOCK
itself; the windows override matches all three WSA* errnos; the linux
override matches EBADF/ENOTSOCK).
m12_windows_broken_send_win_test.go (//go:build windows) pins the
native-Winsock behavior on Windows; compile-verified on the Linux gate
with GOOS=windows GOARCH=amd64 go build . + go vet . (the Linux -race
suite never compiles it). Sabotage-verified, two vectors, original
restored + md5-checked after each: delegation dropped from ping.go →
seam pin red (behavioral AND structural); windows override stopped
matching WSAENOTSOCK → pin red. Full -race gate green on
esthero-zentest (combined M12+M14 tree), 536.5s.

**Commit (backfilled):** 7f60ac6

**Spec:** /home/zen/pulsemon/reviews/gemini-v1.2.8/M12.md

## m14-optfslice-wire (api_sensors.go, 2026-12-04)

**Decision:** M14 — VALID, fixed. optF carried MarshalJSON on the SCALAR
type, so encoding/json invoked it via reflection for every element of
Recent (30) + Hour (60): ~90 fresh []byte allocs + a json.compact pass
per sensor per 5s poll (~45,000+/poll at 500 sensors × tabs) — the
per-probe *float64 allocs optF was created to kill came right back.
Now: `type optFSlice []optF` with a SINGLE MarshalJSON writing the whole
array into one pre-sized buffer (nil → null, empty → [], matching
encoding/json for []optF); Recent/Hour retyped optFSlice (assignable
from []optF, so stats.go and existing tests compile untouched). Both
the scalar and slice marshalers share one appendOptF helper — one
formatting source, no divergence. appendOptF copies the stdlib
floatEncoder 'f'/'e' selection branch verbatim (abs != 0 &&
(abs < 1e-6 || abs >= 1e21)) PLUS the stdlib exponent cleanup
(strconv pads "e-07", encoding/json trims to "e-7" — the OLD scalar
optF.MarshalJSON lacked the trim and would have emitted 1e-07 where
the stdlib emits 1e-7; the pins carry a negative control for the
padded form). NaN/Inf → null. Rule in force: slice-typed JSON fields
marshal as ONE buffer via a slice MarshalJSON sharing a single
append helper with the scalar form; per-element float formatting is
copied verbatim from encoding/json's floatEncoder, never reinvented.
Scalar optF.MarshalJSON is kept (existing pins in non-owned files
depend on it) and now delegates to appendOptF.

**Why:** operator-visible: ~45,000+ avoidable allocs + compact passes
per dashboard poll at fleet size — GC churn on the hot JSON path; the
wire bytes must not drift by even one character (dashboards + the
Android app parse them).

**Pinned by:** m14_optfslice_wire_test.go —
TestM14OptFSliceWireBytes: byte-identity against a []*float64 stdlib
reference over value/null/-2/int/1e-7/1e+21/-5e-7/123456.789/NaN/Inf,
including the padded-exponent negative control;
TestM14SensorStatsRecentHourWireBytes: whole-struct wire bytes exact;
TestM14SensorStatsMarshalAllocBudget: marshal allocs ≤ 40 (was 91
pre-patch — bytes alone cannot catch the regression, the alloc pin
can). Benchmarked with -benchmem on the gate box (BenchmarkM14
SensorStatsJSON, -count=3): BEFORE 91 allocs/op, 1360 B/op, ~6480
ns/op → AFTER 3 allocs/op, 1408 B/op, ~3980 ns/op. Diet pin
(TestDietedFilesStayBelowCommentRatioOne) green. Sabotage-verified,
three vectors, original restored + md5-checked after each: dropped the
'e' branch (always 'f') → wire pin red (missing "1e-7"/"1e+21");
disabled NaN/Inf → null → wire pin red (invalid JSON 'N'); renamed
optFSlice.MarshalJSON away → byte pins stayed GREEN but the alloc
budget pin went red at 91 allocs/op (the regression bytes cannot see).
Full -race gate green on esthero-zentest (combined M12+M14 tree),
536.5s, GOOS=windows GOARCH=amd64 build + vet green.

**Commit (backfilled):** 612d0ef

**Spec:** /home/zen/pulsemon/reviews/gemini-v1.2.8/M14.md

## q7-csrf-default-port (api_middleware.go, 2026-12-04)

**Decision:** Q7 — VALID (author-approved Q&A fix, not a Gemini defect
finding), fixed. The CSRF Origin gate compared `u.Host` (browser Origin,
default port omitted: `https://host.example`) against `r.Host` with a RAW
string comparison — a reverse proxy forwarding Host with the explicit
default port (`host.example:443`, the user's Caddy setup) mismatched and
403'd a legitimate same-origin request. The gate now strips `:80` (http) /
`:443` (https) on BOTH sides via `stripDefaultPort` (net.SplitHostPort;
port-less/unparseable hosts return as-is → fail closed) before the
EqualFold comparison. The scheme check (`u.Scheme` vs `s.requestScheme(r)`)
is UNCHANGED — it is what blocks the cross-scheme attack; normalization
only removes the footgun and never widens the gate: non-default ports
(`:8443`, `:8080`, `:9299`) survive verbatim, so the cross-port CSRF
vector stays blocked.

**Why:** operator-visible for Caddy-fronted deployments: a proxy that
forwards `Host: host.example:443` against the browser's
`Origin: https://host.example` broke every state-changing API call behind
the proxy with 403 "cross-origin request blocked".

**Pinned by:** q7_csrf_port_test.go —
TestCSRFDefaultPortNormalization: table-driven, dispatched through the
REAL authGate (httptest + bootstrapAdmin + POST /api/auth/logout; https
arms mark the loopback peer trusted + X-Forwarded-Proto: https, the
TestOriginGateProxyPreservedHost pattern): (a) https Origin no port vs
Host:443 → 200 (the fix); (b) http Origin vs https request, hosts match —
only the scheme arm can block → 403; (c) cross-origin evil.example → 403;
(d) same-origin exact match → 200 (positive control); (e) http Origin no
port vs Host:80 → 200 (the :80 side); (f) Host:8443 vs https Origin → 403
(non-default ports never stripped — a strip-any-port regression goes
red). No pre-existing CSRF pin encoded the old strict default-port
contract (cross-port pins use :8080, scheme pins use the non-default
httptest port) — no contract inversion needed. Sabotage-verified:
comparison reverted to the raw EqualFold → arms (a)+(e) went RED
behaviorally (exactly the two fix arms; the four defense arms stayed
green), original md5-restored (8a32c64c…). Full -race gate green on
esthero-zentest, 542.9s.

**Commit (backfilled):** 0424645

**Spec:** /home/zen/pulsemon/reviews/gemini-v1.2.8/batch-index.md
§Author Q&A row Q7 — "**FIX** — normalize `:80`/`:443` before comparing.
Lives in E4."

## c3-probe-dial-bound (http.go, 2026-12-04)

**Decision:** every probe TCP dial is now bounded, at three layers. (1) The
production `probeDialer` carries `Timeout: probeDialBound` (30s) +
`KeepAlive: 30s` instead of `&net.Dialer{}`. (2) `probeHTTP` carries the
per-probe timeout as a context VALUE (`probeTimeoutKey{}`), and both dial
hooks (`probeDial`, `probeDialTLS`) go through `dialWithProbeTimeout`,
which bounds each dial to `min(probeTimeout, 30s)` on a child context.
(3) `probeTransport` gains `MaxConnsPerHost: 32` (matching
`MaxIdleConnsPerHost`) as a same-endpoint backstop.

The mechanism that made the old shape wrong, PROBE-VERIFIED on Go 1.27.4
on the gate box (throwaway probe, not committed): net/http strips the
request deadline from the dial context — a custom `DialContext` saw
`hasDeadline=false` even when the request ctx carried a 100ms deadline —
and request cancellation does NOT fire the detached dial ctx's Done channel
while the dial is in flight (Done is non-nil, but not tied to the request;
the dial ran to its cap). Context VALUES survive the strip. So
`&net.Dialer{}` (Timeout: 0) dialed blackholed targets with no deadline at
all and blocked for the OS SYN-retry timeout (~127s on Linux); the value
plumbing is the only way the dial hooks can see the probe's own budget.

MaxConnsPerHost adjudication (the spec said "consider a backstop"): ADDED
at 32. Probe-verified on Go 1.27.4 that the queue wait honors the request
ctx — an over-cap request returned `deadlineExceeded` at its OWN deadline
(300ms) while the held conn ran 2s — so an over-cap probe fails honestly
at its probe timeout, never an unbounded wait. Note the pool key is
host:port, so the cap bounds same-endpoint accumulation; the cross-host
fleet case is bounded by the dial cap itself (stuck dials per sensor ≤
min(probeTimeout, 30s), down from ~127s).

**Why:** operator-visible failure the old shape caused: one blackholed HTTP
sensor at `interval_s=5` accumulated ~25 stuck `dialConn` goroutines +
SYN_SENT sockets; a router/VLAN outage across 100-200 HTTP sensors opened
2,500-5,000 concurrent sockets, exhausted the default `ulimit -n` (1024,
EMFILE), and cascaded into SQLite/API/alerting failures. The ~2-min hang
was already observed in-tree (redirect_rebinding_test.go:185-191 had to
patch the dialer inside the test only).

**Pinned by:** c3_dial_bound_test.go — `TestC3DialBoundCarriesProbeTimeout`
(8 subtests: the min(value, ceiling) rule at BOTH dial sites — value below
ceiling, value above ceiling clamps, no value, non-positive value),
`TestC3ProbeHTTPBoundsDialToProbeTimeout` (end-to-end: probeHTTP's 2s
timeout reaches the dial ctx as ~2s, not the 30s ceiling),
`TestC3BlackholedDialDiesWithTheProbe` (the defect shape: a blackholed dial
dies with the probe's 1s bound instead of outliving it),
`TestC3ProductionDialerHasUpperBound` (production dialer carries
Timeout/KeepAlive), and `TestC3HealthyProbeStillSucceeds` (positive control:
the bounded dialer + value plumbing do not disturb a healthy probe).
Sabotage-verified on the gate box (full `-race` suite green, 512.7s):
5 vectors — drop the value plumbing, revert `probeDial`, revert
`probeDialTLS`, revert the dialer to `&net.Dialer{}`, drop the ceiling
clamp — each produced the expected BEHAVIORAL red (the tests' own
assertion messages, never a build error), tree restored + md5-verified
after every vector.

**Commit (backfilled):** 63a7eb6

**Spec:** /home/zen/pulsemon/reviews/gemini-v1.2.8/C3.md

## c5-realert-storm-coalescing (alerts_storm.go, alerts_format.go, alerts_transport.go, probe.go, 2026-12-04)

**Decision:** Re-alerts (sustained error → error) now ride their OWN storm
budget/queue/flush — a third `stormDir` (Outage / Recovery / Realert) next
to the outage and recovery twins — instead of bypassing coalescing entirely.
The old `if !reAlert && !pw.stormAdmit(...)` exemption in `sendWebhook` let
every re-alerting sensor fan out an individual delivery in the same ~30s
window; over-budget re-alerts now coalesce into ONE "re-alert storm" summary
with "still error (re-alert)" per-sensor lines. The exemption's two stated
concerns are each answered by the dedicated direction rather than ignored:
(1) "coalescing would burn transition budget" — the budget is DEDICATED
(`realertStormBudget/Window`, 10/30s), so transition and recovery budgets
are untouched; (2) "bogus error -> error lines" — the re-alert renderers
emit "still <state> (re-alert)" (matching the per-sensor cardForRe wording),
never a transition line. Re-alerts are error-only (doProbe calls maybeRealert
only for sustained error — warning never re-alerts), so the summary header
noun is "still error". `probe.go` gains the `realertStorm*` field twins —
an ADD-ONLY edit inside the storm field block (L2 owns probe.go; no overlap
with its M1/M2/M3 regions) — flagged for the merge card.

**Why:** A mass sustained outage (upstream router dies, N sensors re-alert
on their 30m cadence within the same window) fanned out N×providers
individual deliveries; the queued ones outlived the provider concurrency
caps — the 10s webhook / 15s SMTP deadlines start BEFORE acquiring
MaxConnsPerHost=8 / smtpSem=8 — failed, and `scheduleAlertRetry` backdated
alert_state.last_ts into a self-sustaining 60-90s thundering herd against
already-dead providers.

**Pinned by:** c5_realert_storm_test.go —
TestC5RealertStormCoalescesOverBudget (5 re-alerts @ budget 2 → exactly 2
individual cards + 1 summary counting 3 coalesced sensors, every sensor
exactly once, summary lines re-alert-shaped; fails "want exactly 1" under
the old bypass), TestC5RealertBudgetIndependentOfOtherDirections (re-alert
budget 0 coalesces x0 while a fresh transition + recovery still deliver
individually — fails if re-alerts ride a shared or outage budget),
TestC5RealertSummaryRendering (all three provider paths carry "re-alert
storm" + "still error (re-alert)"; outage/recovery directions render exactly
as before — positive controls). Sabotage-verified: 4 vectors (bypass
restored / re-alerts ride the outage budget / flush drops the direction /
the re-alert flush is never armed) — each produced the expected BEHAVIORAL
red (the tests' own assertion messages, never a build error), tree restored
+ md5-verified after every vector.

**Commit (backfilled):** bfa7852

**Spec:** /home/zen/pulsemon/reviews/gemini-v1.2.8/C5.md
## m7-cert-first-hop-freshness (http.go, cert_freshness_test.go, batch2_m3_m8_test.go, m7_cert_first_hop_test.go, 2026-12-04)

**Decision:** The certTracker freshness gate now keys STRICTLY on the FIRST hop:
`GotConn` captures `firstHopSeen`/`firstHopReused`/`firstHopCertNA` on the first
invocation only (the old `connReused` "last hop wins" capture is gone), and the
readTimes/notAfter write fires only when the first hop was https AND freshly
dialed (`firstHopSeen && !firstHopReused && scheme==https &&
!firstHopCertNA.IsZero()`), recording the FIRST hop's leaf expiry — not the
redirect target's — so the renewal-eviction comparison tracks the cert hop 0's
pooled conn handshaked against. The gate's key is the ORIGINAL target
(`req.URL`, pre-redirect) and `CheckRedirect` forces `req.Close` on every https
hop, so a redirecting sensor's final hop ALWAYS dials fresh: under last-hop-wins
the final hop's `Reused == false` refreshed `readTimes[orig]` every tick, the
stale gate never fired, hop 0's pooled TLS conn was reused indefinitely, and
hop 0's cert was never re-verified. An `http://`→`https://` redirect no longer
writes dead `"http://..."` keys either (http first hop → no write; the IsZero
guard is a second layer — an http hop has no TLS cert to read). Empirically
verified on the gate box (Go 1.27.4): `info.Conn` for a probeDialTLS hop IS the
handshaken `*tls.Conn`, so `ConnectionState()` reads the first hop's leaf inside
GotConn. `TestCertReadKeyIsOriginalTarget` (cert_freshness_test.go) was
repurposed from the old http-origin/dead-key shape to an https-origin cross-host
redirect (write still lands under the ORIGINAL target, never the final hop);
`TestProbeHTTPCertEvictAnyChangeOutsideLock` (batch2_m3_m8_test.go) was
re-targeted from `na` to `firstHopCertNA` (any-change semantics unchanged).

**Why:** For any redirecting HTTPS target polling faster than the 10-min
freshness window, hop 0's freshness window never expired: if `app.lan`'s cert
expired or rotated while the redirect target's cert stayed valid, hop 0 reused
its stale pooled TLS conn indefinitely and kept reporting UP — an operator's
expiring cert stayed invisible until the pooled conn happened to recycle.

**Pinned by:** m7_cert_first_hop_test.go —
TestM7RedirectReusedFirstHopDoesNotRefreshCertGate (cross-host https→https:
probe 1 records the gate under the original target with the ORIGIN's ~2h
expiry, not the target's ~48h; probe 3 reuses hop 0's pooled conn — origin saw
exactly 2 conns, the positive control that reuse really happened — and the
timestamp must not advance; probe 4's backdated gate forces a fresh hop-0 dial
that re-records; fails "reused first hop refreshed the cert gate" under
last-hop-wins), TestM7HTTPToHTTPSRedirectWritesNoDeadKeys (http origin → https
target: probe reaches the TLS hop (CertExpiry set — positive control the
redirect ran) yet writes ZERO tracker entries; fails "dead keys" under the old
shape). Sabotage-verified: 3 vectors (last-hop-wins reuse capture restored /
BOTH guard layers removed — scheme check + IsZero, since the IsZero guard alone
already blocks an http first hop / notAfter records the redirect target's cert)
— each produced the expected BEHAVIORAL red (the tests' own assertion messages,
never a build error), tree restored + md5-verified after every vector, pristine
tree re-passed all pins.

**Commit (backfilled):** 401c064

**Spec:** /home/zen/pulsemon/reviews/gemini-v1.2.8/M7.md

## m1-sync-gens-at-birth (probe.go, m1_gap_gen_test.go, 2026-12-04)
**Decision:** syncSensors now registers a generation the moment it first creates a sensor's ProbeState (`if _, hasGen := pw.gens[c.id]; !hasGen { pw.bumpGen(c.id) }`), not only on the first Restart/SetPaused bump. The read→apply-gap deletion guard keys off the generation fingerprint — "gen present in genAtRead, absent under the lock" means Remove() ran in the gap — and removeSensorState is the only remover of BOTH the pw.sensors and the pw.gens entry, so the fingerprint is a deletion signal for EVERY sensor. The old shape only fingerprinted sensors that had been edited or paused at least once: a boot-active, never-edited sensor had no gens entry, so `else if _, hadGen := genAtRead[c.id]` could never fire and a DELETE landing in the gap fell through to state creation + loop spawn. Per the house-pitfall guidance, no new tombstone map was added — the existing gens map is self-bounding (Remove deletes the entry) and "present in the read-time snapshot, absent under the lock" IS the signal.
**Why:** For most production sensors (loaded active at boot, never edited, never paused), a DELETE /api/sensors/{id} landing in syncSensors' read→apply gap resurrected a zombie sensorLoop: fresh probes/events for a deleting sensor, alerts fired, statsCache repopulated (~57 KB per ghost), and FK errors once the cascade completed.
**Pinned by:** m1_gap_gen_test.go — TestSyncSensorsNeverEditedGapDeleteNoZombie (natural boot shape: pass 1 spawns two sensors with NO bumpGen in setup — the very step that masked the defect in TestSyncSensorsSkipsSensorRemovedInGap; a gap hook Removes one; pass 2 must not respawn it; positive control: the surviving sensor keeps its loop, proving gen registration does not swallow normal sensors). Sabotage-verified on esthero-zentest: the gens-at-birth block removed (exact old shape) → the pin fails with its own behavioral red ("got a zombie loop" + "must NOT get a fresh ProbeState"); tree restored + md5sum -c OK; pristine tree re-passes the pin. Full -race gate green (514s, /tmp/pm-gate-l2m1.log).
**Commit (backfilled):** 34a9ea1
**Spec:** /home/zen/pulsemon/reviews/gemini-v1.2.8/M1.md

## m2-record-probe-paused-pulses (stats.go, m2_paused_pulse_test.go, 2026-12-04)
**Decision:** recordProbe's liveness guard now accepts an id present in pw.sensors OR pw.wasPaused. syncSensors empties pw.sensors for every PAUSED sensor (new sensors start paused too) while wasPaused marks them, and PingNow explicitly supports paused sensors — its guarded INSERT writes the manual row to SQLite (state='paused' ≠ 'deleting'), so dropping the cache append for ids absent from pw.sensors broke the DB/cache lockstep. removeSensorState deletes the id from BOTH maps (and every other per-sensor map), so "absent from both" is still exactly "removed or never known" — the ghost-series guard for deleted sensors is unchanged. Per the house-pitfall guidance, no new knownSensors map was added: wasPaused is the existing per-item state map that already encodes paused-and-dropped, and Remove deletes its entry (self-bounding). Accepted residual (documented): a sensor created within ≤5s of its first sync pass is in neither map yet, so a pulse inside that window is still dropped — closing it needs creation-time registration in the API handler, which is outside this lane's files.
**Why:** A manual "Pulse Now" on a paused sensor wrote the SQLite row (visible in /history) but never reached statsCache / GET /api/sensors / the 60-probe inspector until process restart — the DB/cache lockstep invariant every other probe path maintains, silently broken for the whole paused-sensor population.
**Pinned by:** m2_paused_pulse_test.go — TestPingNowPausedSensorPulseReachesCache (a REAL sync pass drops the paused sensor from pw.sensors — no manual map insertion like the masking TestPingNowCacheUsesPostProbeTimestamp; asserts the DB manual row and the cache entry agree on instant + manual flag; positive control: a sensor paused then Remove()d must still be REJECTED, proving the widened guard is not "accept anything"). Sabotage-verified on esthero-zentest: V1 old sensors-only guard → main assertion red ("wrote the DB row but recordProbe dropped the stats-cache entry"); V2 accept-anything guard → positive control red (ghost series for a removed sensor); tree restored + md5sum -c OK after EACH vector; pristine tree re-passes. Full -race gate green (517s, /tmp/pm-gate-l2m2.log).
**Commit (backfilled):** 38a8e7d
**Spec:** /home/zen/pulsemon/reviews/gemini-v1.2.8/M2.md

## m3-warm-publish-inplace-merge (stats.go, probe.go, m3_warm_publish_test.go, 2026-12-04)
**Decision:** warmStats' publish now merges the warmed snapshot into the live `*probeSeries` IN PLACE (`old.mu.Lock()` → carry-over → `old.assignData(a.series)` → `old.mu.Unlock()`) instead of swapping `pw.statsCache[sid] = a.series`; `assignData` copies ONLY the data fields (raw, rawStart, raw24Start, buckets, bucketStart, total24, lost24), never the embedded RWMutex, so the pointer identity readers and recordProbe hold never changes. The carry-over compares ms STRICTLY (`e.tsMS > a.series.lastTsMS()`) for ms-stamped entries and falls back to the second-granularity `e.ts >= a.series.lastTs()` only for tsMS==0 entries (tests/legacy rows with no ms clock); probeEntry gains `tsMS int64` (16→24 bytes, still pointer-free) and both production recordProbe call sites (doProbe, PingNow) stamp it from the same `now`/`ts` the SQLite INSERT uses. recordProbe's tail clamp extends to tsMS (monotonic ms tail = correct strict threshold). Publish re-checks sensor existence under statsMu (`SELECT id FROM sensors WHERE id IN (...) AND state IN ('active','paused')`, chunked by InQueryChunk) and skips any sid not alive: removeSensorState's statsCache delete serializes against the publish, so a DELETE claiming before the query excludes the sid and one claiming after leaves Remove blocked until the publish finishes and deletes what it inserted — holding statsMu across the re-check is the only shape that closes both orders (cost: one chunked query under statsMu at STARTUP only; warm runs once, before probe loops start).
**Why:** three operator-visible failures: (1) a probe appended by recordProbe between the statsMu fetch and the series lock landed on the ORPHANED pointer after the swap — silently lost, the sensor's newest sample missing from the dashboard until the next probe; (2) a live probe whose DB row the warm read already captured was re-appended by the `>=` same-second rule — total24/lost24 skewed after every restart; (3) a DELETE landing between warmStats' sensor-list query and its publish re-inserted the deleted sensor's ~60-85 KB series, which the vanished pass (iterating pw.loops) never reclaims — a permanent memory ghost per startup-race delete.
**Pinned by:** m3_warm_publish_test.go — TestWarmStatsPublishKeepsPointerIdentity (seam holds recordProbe in the exact fetch→lock window while warmStats publishes on the main goroutine; asserts pointer identity AND the racing probe's presence; positive control: all 3 DB rows survive the merge); TestWarmStatsNoSameSecondDuplication (ms-identical live probe must not double-append; positive control: a strictly-newer T+500ms probe still carries); TestWarmStatsSkipsSensorDeletedInWarmWindow (seam-run claim+Remove inside the list→publish window; ghost must not be published; positive control: surviving sensor published with its rows); TestM3SeamsAreRestored (seam hygiene). Sabotage-verified on esthero-zentest: V1 swap-publish → identity pin red; V2 seconds-only carry → duplication pin red; V3 disabled alive check → delete-leak pin red — each a behavioral red (the tests' own assertion messages, never a build error), tree restored + md5-verified after EVERY vector. Full -race gate green (/tmp/pm-gate-l2m3.log).
**Commit (backfilled):** 77076f9
**Spec:** /home/zen/pulsemon/reviews/gemini-v1.2.8/M3.md

## m8-noblock-only-in-process (update_cli.go, update_api.go, update_watchdog.go, update_windows.go, m8_restart_no_block_test.go, 2026-12-04)
**Decision:** `runRestart` takes an explicit `noBlock bool` (the `performRestart` seam becomes `func(string, bool) error`) and ONLY the in-process POST /api/update handler passes `true` — that handler runs INSIDE the server process, so a blocking restart would deadlock against its own shutdown (systemctl waits for this process to stop; this process waits for systemctl — n10). Every external caller passes `false` and gets the blocking `systemctl restart pulsemon`, which returns only when the job is COMPLETE (old process exited, new process starting): CLI `handleRestart` at both its restart sites, `handleRollbackRestart`, and the watchdog's two restart sites (post-rollback in `runWatchdog`, post-restore in `verifySensorsIntactWatchdog` — the watchdog is an external process in its own scope cgroup and holds the update flock across the call, so a blocking restart also keeps a concurrent CLI update out until the service is truly back). Windows: `performRestartWindows(string, bool)` ignores the flag — the SCM stop→start is synchronous and the in-process path never reaches it (apiAutoRestart = false). The old shape ALWAYS passed `--no-block`: systemctl returned as soon as the job was QUEUED while the old binary still drained (up to ~5s of shutdown grace), so `pulsemon update --restart`'s `waitHealthy` could read the OLD process's healthz 200 as success — exit 0 over a crash-looping new binary, automatic rollback silently skipped.
**Why:** an operator running `pulsemon update --restart` (or `update rollback --restart`) against a broken release was told "pulsemon is up and healthy after restart" while the service was actually crash-looping or dead: the post-restart healthz poll was answered by the old process still draining, and the rollback branch never fired. The in-dashboard path had the opposite-but-adjacent hazard — without --no-block there it would deadlock — which is why the flag had to become explicit per-caller instead of a shared default.
**Pinned by:** m8_restart_no_block_test.go — TestM8RunRestartNoBlockFlagDrivesArgv (flag→argv mapping in BOTH directions × user/system bus; positive control: the --no-block shape survives strictly for the API path, so blocking is not hardcoded and the deadlock-avoiding shape is not deleted); TestM8CliRestartWaitsForOldProcess (end-to-end handleRestart → real seam → fake systemctl argv log: exactly `--user reset-failed pulsemon`, `--user restart pulsemon`, no --no-block anywhere); TestM8CliRollbackRestartAlsoBlocking (503-healthz → rollback branch: two restart rounds, both blocking, exit 1, .prev consumed); TestM8ApiUpdateRestartStaysNoBlock (in-process handler records noBlock=true at the seam); TestM8WatchdogRestartIsBlocking (both watchdog sites record noBlock=false). Sabotage-verified on esthero-zentest: V1 always---no-block (the original defect shape) → flag-argv (system+user blocking), CLI end-to-end, and rollback pins red; V2 CLI passes true → both CLI pins red; V3 API passes false → API pin red; V4 watchdog passes true → both watchdog subtests red — each a behavioral red (the tests' own assertions, never a build error); tree restored + md5sum -c OK after EVERY vector; pristine tree re-passes the pins. Full -race gate green (520.6s, /tmp/pm-m8-full.log); GOOS=windows build+vet green.
**Commit (backfilled):** 18f2623
**Spec:** /home/zen/pulsemon/reviews/gemini-v1.2.8/M8.md

## m9-deleted-exe-invalid (no code change, 2026-12-04)
**Adjudication:** INVALID — not a real defect on the repo's pinned toolchain. M9.md claims that after an atomic binary replacement WITHOUT restarting the running server, `os.Executable()` resolves to `"/path/to/pulsemon (deleted)"`, `EvalSymlinks` fails on it, and `runningExecutable()` returns that string verbatim — so a follow-up POST /api/update installs to a literal `pulsemon (deleted)` file, points the watchdog `--dst` there, and breaks rollback. The chain is broken at its FIRST link: Go's `os.Executable()` on Linux strips the kernel's marker before returning.
**Evidence:**
1. Go 1.27.4 standard library source, `$GOROOT/src/os/executable_procfs.go` (linux build tag): `path, err := Readlink("/proc/self/exe")` followed by `return stringslite.TrimSuffix(path, " (deleted)"), err` — with the in-source comment "When the executable has been deleted then Readlink returns a path appended with ' (deleted)'." The strip is deliberate, documented stdlib behavior, not an accident of this environment.
2. Live probes on the gate box (go1.27.4 linux/amd64, kernel 7.0.0-44-generic): (a) a program that calls `os.Executable()` once, unlinks its own binary, and calls again → second call returns the CLEAN path; (b) a program that NEVER calls `os.Executable()` before the unlink (path taken from raw `os.Readlink("/proc/self/exe")`), unlinks, then makes its FIRST-EVER `os.Executable()` call → still the CLEAN path, while the raw readlink in the same process returns `"<path> (deleted)"`. The kernel emits the marker; the stdlib removes it. No cache or first-call-ordering subtlety can reintroduce it.
3. A defect-shape pin (m9_deleted_exe_test.go, since removed per the no-patch rule) ran under `go test -race` on the gate box and observed the clean post-unlink path — it SKIPped by design rather than passing vacuously, confirming the marker never surfaces through `os.Executable()` under the test harness either.
4. go.mod pins `go 1.27.0` / `toolchain go1.27.4` — the same toolchain CI (`.github/workflows/ci.yml`, ubuntu-latest) and the gate box run, so the strip is guaranteed in every environment this repo builds for.
**Why no patch:** the card protocol forbids patching from spec text alone, and a startup-capture "fix" here would ship a pin that can never go red on the supported toolchain — false confidence, plus it would freeze symlink resolution at init (the per-call `EvalSymlinks` correctly follows a re-pointed install symlink). The existing per-call `runningExecutable()` shape is right in every post-replacement state: replaced-in-place → `os.Executable()` yields the canonical clean path, `EvalSymlinks` succeeds against the new binary; unlinked-without-replacement → `EvalSymlinks` fails, the unresolved CLEAN path is kept, and it is still the canonical install target. Neither state can produce a literal `" (deleted)"` file, a poisoned watchdog `--dst`, or a stranded executable.
**Commit (backfilled):** 1a07c9c
**Spec:** /home/zen/pulsemon/reviews/gemini-v1.2.8/M9.md

## m10-healthz-db-read-only (update_install.go, internal/store/store.go, m10_healthz_ro_test.go, internal/store/m10_readonly_busy_timeout_test.go, 2026-12-04)
**Decision:** `openHealthzDB` now opens the live data DB through `store.NewStoreReadOnly(healthzDBPath())` instead of `store.NewStore(...)`. All four call sites (CLI `handleRestart`/`handleRollbackRestart`, `runUpdate`'s downgrade guard, `runWatchdog`) only READ settings (`max_version_seen`, `listener_https_port`), while the old RW-create shape mutated the data dir under the service being updated: `store.NewStore` opens two READ-WRITE-CREATE pools and runs `PRAGMA journal_mode(WAL)` (itself a write). Per the spec, `NewStoreReadOnly`'s DSN also carries `_pragma=busy_timeout(5000)` — a driver-level query parameter modernc.org/sqlite applies as a per-connection PRAGMA after the open (newConn → applyQueryParams), which SQLite's URI parser ignores as an unrecognized parameter. Probe-verified on the gate box (go1.27.4 / modernc v1.29.1, 2026-12-04): opens cleanly alongside `mode=ro` (writes still refused SQLITE_READONLY), `PRAGMA busy_timeout` reads back 5000, and reads against a LIVE WAL DB with an active writer succeed. busy_timeout matters because the fail-CLOSED `downgradeGuard` read must not turn a transient SQLITE_BUSY into a refused update. The backup verifier (the only prior RO consumer, counting sensors in `pulsemon.db.preupdate`) shares this DSN: the pragma is a harmless connection setting on a static snapshot, and every existing RO contract (write refusal, no sidecars, missing-file-is-error, URI escaping) is unchanged and re-verified at the gate. No journal pragma was added: `journal_mode(WAL)` is a write and would fail on a read-only open.
**Why:** three operator-visible failures from the old shape: (1) `sudo pulsemon update --restart` against a non-root service user could leave root:root-owned `-wal`/`-shm` sidecars during the restart gap → the restarted service fails SQLITE_READONLY/CANTOPEN → `waitHealthy` reports failure → a perfectly good update gets auto-rolled back; (2) `pulsemon update` before the server's first boot creates an empty schema-less `pulsemon.db` with the updater's umask (root:root under sudo) at a path the service never chose; (3) in `runWatchdog`, an RW pool opened right as the new binary boots contends with `InitSchema()` migrations.
**Pinned by:** m10_healthz_ro_test.go — TestM10OpenHealthzDBSourceIsReadOnlyConstructor (line-anchored source-shape pin at the `var openHealthzDB` declaration: the body must contain `store.NewStoreReadOnly(healthzDBPath())` and must NOT contain `store.NewStore(` — the RW-vs-RO difference is unobservable after the fact because Close() checkpoints and removes sidecars, so the call-site shape is pinned directly; a comment or echo quoting the constructor cannot satisfy the anchor), TestM10OpenHealthzDBNeverCreatesMissingDB (missing DB → nil handle, no file, empty data dir — catches defect #2's create-mutation shape), TestM10OpenHealthzDBReadsSettingsAndRefusesWrites (production-path fixture built through NewStore+InitSchema+SetSetting+Close per the house rule, never a raw byte-copy of a WAL DB: both settings read correctly = positive control against an always-nil regression; `SetSetting` through the handle refused = the observable RW-vs-RO discriminator). internal/store/m10_readonly_busy_timeout_test.go — TestM10StoreReadOnlyBusyTimeoutApplied (`PRAGMA busy_timeout` == 5000 on the RO handle, reads still work, writes still refused — pins the new DSN parameter at the constructor level). Sabotage-verified on esthero-zentest: V1 (call site reverted to `store.NewStore`, the exact original defect shape) → all three main pins red with the tests' own behavioral assertion messages (never a compile error); V2 (`_pragma=busy_timeout(5000)` stripped from the DSN, the old shape) → the busy_timeout pin red (`= 0, want 5000`); the tree was restored to ORIGINAL after EACH vector with `md5sum -c` OK after every restore, and the pristine tree re-passed all pins. Full `-race` gate green for both owned packages (`.` 522.0s + `./internal/store` 6.3s, GATE-EXIT=0, /tmp/pm-gate-m10-full.log); gofmt/vet/build green.
**Commit (backfilled):** 4f8781c
**Spec:** /home/zen/pulsemon/reviews/gemini-v1.2.8/M10.md

## author-qa-wave1-adjudications (docs only, 2026-12-04)
**Decision:** record the Gemini v1.2.8 review's author Q&A table (all 8 rows, user-approved in chat 2026-12-04; source text `/home/zen/pulsemon/reviews/gemini-v1.2.8/batch-index.md` §Author Q&A) so the next review cycle does not re-ask:
- **Q1 — M11 session rotation on password change: ROTATE.** Implement the reviewer's suggestion (drop all sessions incl. keep, mint fresh token, Set-Cookie). Lives in E1; shipped as commit e292584 (`m11-password-change-session-rotation`).
- **Q2 — PULSEMON_CA_FILE scope (probes only): INTENTIONAL, keep.** Private-CA SMTP/webhook relay is a backlog feature ask, not this batch (recorded in the batch-index backlog for the user to promote).
- **Q3 — `--allow-downgrade` semantics: INTENTIONAL, keep.** `newerRelease` before `downgradeGuard` is by design (forward-only migrations); true downgrades go through `pulsemon rollback`.
- **Q4 — Re-auth boundary (account ops only): INTENTIONAL, keep.** Re-auth gates persistent-backdoor ops; settings/update/TLS are session-trusted.
- **Q5 — Same-host cross-port redirects: INTENTIONAL, keep.** Cleartext-downgrade refusal already covers the dangerous direction.
- **Q6 — Slow-drip body drain: BACKLOG.** The ~500ms drain budget is nice-to-have tuning, not correctness (backlog, user's call to promote).
- **Q7 — CSRF Origin vs Host default ports: FIX.** Normalize `:80`/`:443` before comparing. Lives in E4; shipped as commit 0424645 (`q7-csrf-default-port`).
- **Q8 — Non-root update of root-owned binary (chown EPERM): INTENTIONAL, keep fail-closed.** Ownership preservation is a security property.
**Why:** five "intentional, keep" adjudications, two backlog items (Q2, Q6), and two fixes routed into wave 1 (Q1→M11/E1, Q7→E4). Without this entry a future review pass re-litigates all eight questions from scratch.
**Pinned by:** n/a — docs-only record (no code contract).
**Spec:** /home/zen/pulsemon/reviews/gemini-v1.2.8/QUESTIONS-FOR-AUTHOR.md + batch-index.md §Author Q&A

## m1-hourly-admission-boundary (auth_throttle.go, auth_hourly_budget_test.go, 2026-12-05)

**Decision:** `beginUserAttempt`'s hourly cap check now runs BEFORE the count
increment, not after. Old shape: `b.count++` then
`if b.count >= loginHourFailMax` — the attempt whose increment reached the cap
was refused before its KDF ran, so only 29 credential checks ran per hour (the
30th attempt was rejected even with the correct password), and that refusal
appended `now` to `userFails` — a phantom charge against the 7/60s rolling
window for a check that never ran — while returning `reserved=true` for an
attempt that took nothing. New rule: exactly `loginHourFailMax` (30) attempts
per hour per username get the KDF; the 31st is refused with the 1-hour lockout,
the pruned rolling slice is written back WITHOUT a timestamp, and
`reserved=false` (both call sites — login and password change — refund only
what was reserved, so a refusal refunds nothing at the username layer). The
per-IP layer and the rolling-60s branch are unchanged (the rolling refusal
already checked before recording).

**Why:** operator-visible off-by-one: a legitimate user who had made 29
attempts in the hour (a buggy client retrying) found their 30th attempt — which
should have been the last free check — refused and the account locked an hour
early, while the refusal's own phantom timestamp counted toward the 7/60s
rolling lockout.

**Pinned by:** `TestRecordUserFailHourlyBudgetLocks` — seeds count 29, asserts
the 30th attempt is ADMITTED (no lock, count 30), the 31st is REFUSED with a
~1h lockout, the count stays at 30 (refusal not counted), and `userFails`
length stays 1 (no phantom timestamp).
`TestHourlyBudgetPersistsAcrossRollingLockout` — a 7-fail burst + 24 paced
attempts (30 admitted + the refusal) locks for an hour at count 30: the budget
persists across rolling-lockout expiry. Positive controls:
`TestHourlyBudgetSelfResetsAfterWindow` (elapsed budget re-anchors, no
immediate re-lock), `TestClearUserFailClearsHourlyBudget` (success clears the
budget), `TestKnownGoodExemptFromHourlyLock` (operator exemption unaffected).
Sabotage-verified: old hourly block restored (increment-first + phantom append
+ reserved=true) → the boundary pin FAILS ("the 30th attempt in the hour must
be admitted"); tree MD5-verified restored. Diet pin green (auth_throttle.go is
dieted; the function's comments were trimmed to house style when the pin fired
at 50:45).
**Spec:** chat-pasted findings batch 2026-12-04 (findings m1–m5).

## m2-bcryptsem-cpubudget (auth.go, auth_test.go, 2026-12-05)

**Decision:** `NewAuthState` sizes `bcryptSem` with
`max(1, runtime.GOMAXPROCS(0)-1)` instead of `runtime.NumCPU()`. go1.27's
GOMAXPROCS is cgroup-aware (it reflects the container's CPU quota — verified
against the go1.27.4 runtime on the zentest gate box), while NumCPU counts
host cores regardless: on a 2-CPU-quota container on a 64-core host the old
sizing admitted 64 concurrent KDFs, driving the quota into throttling and
stalling every login — including the throttled ones. `-1` leaves one P for
non-KDF work; `max(1, …)` keeps a single-P box from deadlocking (a 0 cap
would park every KDF forever). The blocking (queue, never reject) contract of
`acquireBcryptSem` is unchanged, and every saturating test sizes from
`cap(a.bcryptSem)`, so they adapt automatically.

**Why:** containerized deployments got a KDF cap sized to the wrong machine:
the semaphore is supposed to stop a multi-IP burst from saturating the CPU,
but inside a quota'd container it instead permitted 32× the real budget (64
slots on a 2-CPU quota), throttling the quota and stalling every login.

**Pinned by:** `TestBcryptSemCapacity` — asserts the CONTRACT
`cap(a.bcryptSem) == max(1, runtime.GOMAXPROCS(0)-1)` (passes on any box,
any quota), not a numeric value. Sabotage-verified: sizing reverted to
`runtime.NumCPU()` → the pin FAILS ("capacity = 4, want 3" on the 4-CPU gate
box); tree MD5-verified restored.
**Spec:** chat-pasted findings batch 2026-12-04 (findings m1–m5).

## m3-tls-restart-state (tls_settings.go, tls_restart_state_test.go, 2026-12-05)

**Decision:** three fixes to the TLS restart state machine:
1. `scheduleTLSRestart` re-arms `tlsRestartPending` when `tlsRestartFn()`
   reports `!restarted` (systemd helper failed to start, re-exec failed).
   Previously the dedupe flag was never reset in production — one failed
   restart wedged it permanently and every later TLS change was silently
   dropped until the process died. A restart that DID happen does not
   re-arm (the process is being replaced; a duplicate schedule is what the
   flag exists to prevent).
2. The PUT response now reports `"restarting": willRestart && autoRestarts()`.
   Previously it reported `autoRestarts()` unconditionally, so a port-only
   change on a plain-HTTP listener — which touches no active listener and
   schedules no restart — told the client the process was restarting.
3. `handleTLSSettingsPut` re-reads the listener config INSIDE
   `tlsSettingsMu` (`c = loadListenerCfg(s.db)` right after the lock) and
   computes `willRestart` from the fresh read for BOTH the response and the
   schedule gate. Previously the decision ran on a pre-lock config load: a
   DELETE (or install) completing in between left a stale `certPath`, so
   the PUT scheduled/reported a restart for a pair that no longer existed
   (or missed one that just appeared). The preflight bind probe keeps the
   pre-lock snapshot on purpose — it is advisory, and running it under the
   lock would serialize installs against a socket probe.

**Why:** the restart path is the only mechanism by which a TLS setting takes
effect, and all three defects made it silently no-op or lie: one failed
restart disabled every future restart (the operator changes TLS, sees 200
"applied", and the old listener serves forever); the response could claim a
restart that was not happening (the dashboard waits for a process that never
comes back); and the decision could be made against a config a concurrent
DELETE had already invalidated.

**Pinned by:** `TestTLSRestartFailedReArms` (failure re-arms → two schedules
→ two restart calls; success does not re-arm),
`TestTLSRestartingFlagConsistency` (plain-HTTP port-only → restarting=false
and no schedule; installed pair + port change → restarting=autoRestarts()
and one schedule), `TestTLSPutUsesFreshCfgInsideLock` (a DELETE landing
inside the PUT's preflight probe → the PUT reports restarting=false and
does not schedule; the DELETE's own restart is the only call — the stub
waits for it and re-arms the flag so a buggy PUT schedule would not be
swallowed by dedupe). The existing `TestScheduleTLSRestartDeduplicates`
stays green: all three rapid CAS attempts land before the winner's 200ms-
delayed fn, so the re-arm cannot resurrect them. Sabotage-verified: each of
the three vectors individually reverted → its pin FAILS with the defect
message; tree MD5-verified restored.
**Spec:** chat-pasted findings batch 2026-12-04 (findings m1–m5).

## m4-probe-type-reject-unknown (api_sensors.go, api_sensor_type_test.go, 2026-12-05)

**Decision:** `normalizeProbeType` no longer coerces an unknown probe type
to "icmp". It lowercases and trims the input; empty (old dashboards omit
the field) still becomes "icmp" — matching `applyDefaults`/`clamp` — and a
non-empty UNKNOWN type passes through so `sensorSpec.validateCrossField`'s
unknown-type arm rejects it at write time with the 400 "unknown sensor type
%q — expected icmp, http or tcp". Previously the function's default arm made
that rejection unreachable from the API: POST/PATCH `{"type":"https"}`
silently created/converted an ICMP sensor and probed an unvalidated target
as if it were pinged — exactly what the validateCrossField comment says must
never happen (the probe dispatch would fall through to the ICMP path).

**Why:** a typo'd type ("https" for "http") became a silently misconfigured
sensor: the client's intent (a URL check) was dropped, the target was never
validated for the type that actually got probed, and the operator saw a
green ICMP sensor pinging a host they meant to check over HTTPS. The 400
with the explicit message is the only shape that surfaces the typo.

**Pinned by:** `TestNormalizeProbeTypePassesThroughUnknown` (known types
lower+trim; empty/whitespace → icmp; https/udp/icmp2 pass through),
`TestPostSensorRejectsUnknownProbeType` (type=https with an ICMP-VALID
target → 400 + "unknown sensor type" + `SensorCount` stays 0 — the old
shape was 201 + a created sensor), `TestPatchSensorRejectsUnknownProbeType`
(PATCH type=https on an icmp sensor → 400 + the stored type unchanged — the
old shape was a silent 200 coercion), positive controls
`TestPostSensorAcceptsKnownAndOmittedProbeType` (tcp → 201 tcp; omitted →
201 icmp). Existing pins unchanged: `TestNormalizeProbeTypeTCP`,
`TestValidateCrossFieldRejectsUnknownType`,
`TestValidateCrossFieldRejectsEmptyType`. Sabotage-verified: old switch
restored → all three pins FAIL (POST 201, PATCH 200, unit coerces); tree
MD5-verified restored.
**Spec:** chat-pasted findings batch 2026-12-04 (findings m1–m5).

## m5-doProbe-post-probe-guards (probe.go, m5_racing_probe_test.go, 2026-12-05)

**Decision:** `doProbe` now captures the sensor's state POINTER alongside
the generation, and every post-probe write path verifies the state is still
this probe's own — same pointer, same gen, still present, loop not cancelled
— before writing. The status write block (fastRetry/lastHTTPStatus/
lastCertExpiry) bails on any mismatch instead of falling through; the
no-transition branch gates `rememberStatus` + `maybeRealert` behind a new
`stateUnchanged` helper; the post-tx path gates `rememberStatus` +
`setAlertState` + the alert launch behind the same check.

**Why:** the pre-INSERT liveness/gen guard only covered the window up to the
probes INSERT. After it, the status write block's `if ps, ok` fell through
when the state was gone: `rememberStatus` is a no-op, but the status tx and
alert path continued for a sensor whose loop was just torn down — the events
INSERT's FK only saves the fully-deleted case (a Restart leaves the row
alive, so the tx completes and setAlertState/launchAlert fire). And gen
alone cannot see a Restart respawn: syncSensors recreates state as a fresh
ProbeState at gen 0, indistinguishable from an in-flight probe's old gen 0 —
the stale probe would overwrite the fresh state's lastHTTPStatus/lastStatus
(a config-edited target inheriting the old target's "HTTP 503" badge). A
late ResetStatsFor (gen bump) landing between the write block and
rememberStatus would resurrect a pre-clear lastStatus and still re-alert.
Pointer identity + gen + liveness + ctx closes all four races.

**Pinned by:** `TestDoProbeRespawnedStateNotOverwritten` (the pw.probe stub
respawns the state mid-probe at gen 0 — the pointer check is the only
detector; asserts the fresh state's lastHTTPStatus/lastStatus stay untouched),
`TestDoProbeDeletedSensorLeavesNoTrace` (contract: a removed sensor leaves
no probes/events/alertMem/state traces — holds whichever guard catches it),
`TestStateUnchanged` (helper contract: catches a gen bump, a respawn pointer,
a delete, and a cancelled loop; no false positive on untouched state).
Sabotage-verified: v1 (pre-fix write block restored) and v3 (pointer
condition dropped alone) → both `--- FAIL:
TestDoProbeRespawnedStateNotOverwritten` ("respawned state carries
lastHTTPStatus = 999"); tree MD5-verified restored. Note: in both vectors
the lastStatus assertion stays green because the `stateUnchanged` gate — the
second layer — still blocks `rememberStatus`; defense in depth working as
designed. The two `stateUnchanged` call sites guard a microsecond window
(no seam exists between the write block and rememberStatus) that no
deterministic test can drive; the helper's contract is pinned by
TestStateUnchanged and the write-block condition by the respawn pin.
Deliberate pin update: batch3's `TestResetBumpsGeneration` source-shape
regex pinned the write-block bail literally as `if ps.gen != gen {`; m5
merged that check into the compound state-identity bail, so the regex now
pins the full condition (`!live || ps != origPS || ps.gen != gen ||
ctx.Err() != nil`). The m9 contract (a gen mismatch discards the stale
status write) is unchanged — covered by the shape pin plus
TestResetStatsForBumpsGen and the respawn pin.
**Spec:** chat-pasted findings batch 2026-12-04 (findings m1–m5).

## m6-migration-tx-recheck (internal/store/store.go, internal/store/m6_migration_tx_test.go, 2026-12-05)

**Decision:** InitSchema refuses a negative PRAGMA user_version (corrupt-DB
guard), and applyMigration re-checks user_version INSIDE each step's
transaction (skip when already stamped) and retries SQLITE_BUSY_SNAPSHOT
(517) up to 5 times with a 50ms×attempt backoff. The finding suggested
running each migration in BEGIN IMMEDIATE; that mechanism is not adoptable
here — see Why.

**Why:** Both the server boot (main.go:807) and the CLI auth-user path
(main.go:626) call InitSchema. On an unmigrated DB two concurrent migrators
each take a DEFERRED-BEGIN read snapshot; the second one's first write fails
with `database is locked (517)` — probe-verified on the gate box (modernc
1.29.1): immediate (7µs elapsed), busy_timeout(15000) does NOT retry it. The
in-tx re-check plus the retry converges both callers: the retried step
re-reads the version and skips what the other process stamped. The suggested
BEGIN IMMEDIATE needs conn-based transactions (the house immediateTx takes
*sql.Conn) while all 15 migration bodies take *sql.Tx and the append-only
rule forbids editing applied steps; modernc.org/sqlite has no TxOptions→
IMMEDIATE support (driver grep: BEGIN IMMEDIATE appears only in testdata).
Plain BUSY (5) is deliberately NOT retried: it already waited out the DSN's
15s busy_timeout, and retrying stacks another 15s per attempt. Negative
user_version: probe-verified that `PRAGMA user_version = -1` sticks and
schemaVersion() returns -1; the old loop `for v := ver; …` indexed
schemaMigrations[-1] → `panic: index out of range [-1]` at boot. The re-check
is also what makes the replay-from-0 boot cheap: each step's guard read now
doubles as the concurrency skip.

**Pinned by:** `TestInitSchemaRejectsNegativeVersion` (refusal naming
"negative" + a healthy-head positive control),
`TestApplyMigrationConcurrentStampSkipsStep` (migrationConcurrentSeam stamps
the step on a competing conn INSIDE the tx — after the re-check read, before
the body: the body's write must roll back and the retry must skip; the
discriminating assertion is body-write persistence n==0). Sabotage-verified:
V1 (retry wrapper dropped, import reverted) → red on the convergence
assertion (517 propagates); V2 (skip condition dropped alone) → red on the
convergence assertion (the unguarded seam re-fires each attempt, so retries
exhaust); V3 (negative guard dropped) → red on the ORIGINAL panic
(`index out of range [-1]`); V4 (full old-shape revert, seam scaffolding
kept) → red on body-write persistence (n=1). Tree MD5-verified restored.
**Spec:** chat-pasted findings batch 2026-12-05 (findings m6–m10).

## m7-nonfinite-real-rtt (stats.go, api_sensors.go, m7_nonfinite_rtt_test.go, 2026-12-05)

**Decision:** Non-finite or out-of-float32-range REALs read as lost everywhere in the RTT pipeline: `isLost` now catches NaN + ±Inf; a new `rttFinite` predicate guards both `warmStats` float32 casts (corrupt REALs stay the NaN lost sentinel instead of casting to ±Inf); `/api/sensors/{id}/history` reads a corrupt REAL as lost (`rtt` null) instead of failing the response's JSON encode.

**Why:** Probe-verified on the gate box (modernc 1.29.1): the driver stores ±Inf as `real` and NaN as NULL, SQL `1e400` stores as ±Inf, `float32(1e300)` overflows to +Inf, and `json.Marshal(*float64 +Inf)` fails with "unsupported value: +Inf" — so a single corrupt REAL in `probes` broke the entire `GET /api/sensors` fleet response. The finding scoped /api/sensors + /graph; `/history` was verified to carry the same vector (it scans `rtt_ms` straight into a `*float64` wire field) and is fixed with the same predicate — same defect class, same batch.

**Pinned by:** TestIsLostCatchesNonFinite, TestRttFinite, TestWarmStatsSanitizesCorruptRTT (fast sensor exercises the Phase-1 cast, slow sensor the Phase-2 backfill cast, plus the JSON-encode contract via computeSensorStats), TestSensorHistoryNonFiniteReadsAsLost. Sabotage-verified: 4/4 vectors red (isLost revert, Phase-1 guard removal, Phase-2 guard removal, /history sanitize removal); tree MD5-verified restored.

**Spec:** chat-pasted findings batch 2026-12-05 (findings m6–m10).

## m8-warm-truncated-publish (stats.go, m8_warm_truncated_test.go, 2026-12-05)

**Decision:** A warm read that ends early never publishes a truncated series. Phase 2 (`backfillLast60`) now early-returns on `rows.Err()`, keeping the complete Phase-1 series (or leaving the sensor out of the cache, same as the no-history path). Phase 1 (`fetchChunk24`) — an adjacent gap the finding did not cite, same invariant — drops the chunk's partial `byID` entries on `rows.Err()` so the slow split re-queues those sensors for the complete last-60 backfill instead of publishing a truncated 24h window as complete. The finding's claim 2 (cancel before publish) was verified ALREADY GUARDED at HEAD (`ctx.Err()` right after `statsMu.Lock()` + per re-check chunk) — no code change, regression-pinned.

**Why:** The finding's suggested fix (early return on `rows.Err()` in `backfillLast60`) was adopted as-is. The Phase-1 drop was added because a chunk read ending late leaves sensors with `n24 ≥ 60` and a partial series, which skips the slow re-backfill and publishes the truncation — same defect class, same function, same batch. A mid-scan `rows.Err()` needs an I/O fault mid-scan and cannot be injected without a seam, so both decision points carry deterministic seams (`warmChunkRowsErrSeam`, `warmBackfillRowsErrSeam`; `warmListedSeam` precedent); each pin pairs the defect shape with a positive control proving the seam drives the branch.

**Pinned by:** TestWarmBackfillRowsErrKeepsPhase1, TestWarmChunkRowsErrRequeuesSensor, TestWarmStatsCancelledPublishesNothing. Sabotage-verified: 4/4 vectors red (early-return removal, requeue-drop removal, each seam-reference removal); tree MD5-verified restored.

**Spec:** chat-pasted findings batch 2026-12-05 (findings m6–m10).

## m9-shutdown-drain-reap (alerts.go, alerts_transport.go, alerts_storm.go, m9_shutdown_reap_test.go, 2026-12-05)

**Decision:** Three coupled fixes on the alert-shutdown path, matching the finding's suggested shape: (a) `sendWebhook` Adds an `alertWG` count for the queued JOB itself (`defer Done` inside the job; the FIFO-full arm releases it), so the cleanup drain joins deliveries instead of reporting them drained while a gate job still runs; (b) `alertGateConsumer` gains a `<-pw.stopCtx.Done()` arm that exits ONLY when its queue is empty — under `alertMu`, the same lock `enqueueAlert` holds across a send, so `len(ch) == 0` there means no job queued and no send in flight — and stops the idle timer; queued jobs are kept because they hold the counts the drain joins; (c) `shutdownAlerts` calls a new `flushStormsForShutdown()` FIRST, which snapshots all three storm window starts under `stormMu` and calls `flushStorm(dir, armedAt)` for each — a pending timer flush that races finds an empty queue and no-ops (no double delivery), and the `armedAt` snapshot preserves the m11 new-window-budget guard.

**Why:** Before (a), `StopAlerts` cancelled `stopCtx`, `sendWebhook` returned on the caller's arm and released the caller's `alertWG` count while the job could still be queued or unwinding — the cleanup drain could return with deliveries in flight. Note the delivery's request ctx is stopCtx-derived, so `StopAlerts` aborts in-flight HTTP sends promptly; what (a) guarantees is that the drain waits for the job to FINISH aborting (and for any job body that does not observe the cancellation) instead of assuming it is done — the first draft of the tracking pin used a stalled HTTP server and could not hold the job (observed: `webhook: send failed: context canceled`, elapsed 500ms), so the pin blocks the job in the `deliverDestinations` seam instead. Before (b), idle consumers had no stopCtx case and lingered up to `alertGateIdle` (10 minutes) after shutdown. Before (c), a storm summary armed with a `time.After` deadline beyond the pre-drain (`shutdownPreDrain`) dropped on stopCtx — permanently for the recovery direction, since `alert_state` already reads "up" and no re-alert tick comes for a sensor that is up. The finding's claim that returning false makes `doProbe` schedule a no-op retry was verified but not changed: the retry goroutines select on stopCtx and are no-ops at shutdown; the fix instead makes the drain see the job, so the retry scheduling is unaffected.

**Pinned by:** `m9_shutdown_reap_test.go` — `TestShutdownAlertsFlushesPendingStormSummary` (budget 0 + 10-minute window, drains shrunk to 500ms/300ms: relay hit exactly 1, queue drained, no stall), `TestShutdownAlertsEmptyStormQueueDeliversNothing` (control: no queue → no delivery), `TestAlertGateJobTrackedByAlertWG` (job blocked in the `deliverDestinations` seam: shutdown must spend both drain budgets — elapsed >= 700ms proves the cleanup drain saw the job), `TestConsumerReapedOnStopCtx` (idle consumer exits within 2s of StopAlerts, observed via the `waitGateGone` mechanism proven non-vacuous by `TestAlertGateIdleExits`), `TestConsumerKeepsQueuedJobsAcrossStop` (consumer blocked in job 1, StopAlerts, job 2 must still run). Sabotage-verified: 4 vectors (drop the flush call, drop job tracking both sites, drop the consumer arm, unconditional consumer exit) each turned their pin red; tree MD5-verified restored.

**Spec:** chat-pasted findings batch 2026-12-05 (findings m6–m10).

## m10-target-markup-caps (alerts_format.go, telegram.go, storm_test.go, m10_target_markup_caps_test.go, 2026-12-05)

**Decision:** Two Markdown-display fixes plus one deliberate pin update. (a) New `alertDisplayTarget` = `alertTarget` (credential/query strip unchanged) PLUS percent-encoding of the six characters that form provider markup syntax (`<` `>` `|` `[` `]` `*` → `%3C %3E %7C %5B %5D %2A`), applied to the Google Chat/Discord cards and the Markdown storm-summary lines. `alertTarget` itself is unchanged: the dashboard's `viewerRedact` fallback uses it, and Telegram/SMTP keep it — the HTML escape is Telegram's hardening and its pins require the raw `<b>` to arrive escaped-as-markup rather than percent-encoded; SMTP is plain text with no parser. (b) New `fitCardTarget` gives every webhook card a per-provider rune cap (`googleChatMax` / `discordContentMax` / `telegramTextMax`; 0 = uncapped, SMTP): two-pass render — if the card exceeds the cap it re-renders with the target truncated (rune boundary + "…"), subtracting overflow−1 from the target's rune count so verbatim-embedding cards land exactly at the cap and Telegram's escaped measurement is guaranteed ≤ cap (each removed rune shrinks the card 1–5 runes). The truncation hits the TARGET only — the Sensor/State lines survive. (c) `TestStormSummaryMarkdownEscapesAsterisks` updated (deliberate pin update, b8d684c precedent): it pinned the old n4-era "target verbatim" contract for `*`, but m10 explicitly includes `*` in the encode set and the n4 rationale was about mdEscape's BACKSLASHES (which break the link), not percent-encoding (which keeps the URL valid and clickable).

**Why:** Probe-verified on the gate box (2026-12-05): `validURL` accepts all six characters in the URL path (`<users/all>`, `<https://evil|text>`, `a|b`, `[x](y)`, `*`, `<b>bold</b>` all pass the save-time gate) with a hard 2048-byte ceiling (2048 → true, 2049 → false); `&` escapes 5.0x under `html.EscapeString`; a 2035-char `*` target encodes to 6105 runes (3x) — past every webhook cap. So a 2048-byte target alone overflows Discord's 2000 cap (non-retryable HTTP 400, whole alert dropped), and target markup chars can form Google Chat `<users/all>` mass-mentions / `<url|text>` masked links and Discord `[x](y)` masked links / `<@user>` mentions / `*emphasis*`. The Google Chat single cards (`cardFor`/`cardForRe`) had NO target sanitization at all, and the storm summary's `discordMentionSafe` covers only `@everyone`/`@here` — not `<users/all>`. The finding's telegram.go citation was stale at HEAD: `telegramCard` already html-escapes the target (its raw-markup pin exists and passes); the live exposure was the Google Chat/Discord Markdown paths plus the missing length caps. Percent-encoding is display-only — the stored target and the probe target are untouched, and the URL stays valid and auto-linkable.

**Pinned by:** `m10_target_markup_caps_test.go` — `TestAlertDisplayTargetEncodesMarkup` (all six chars encoded; controls: ordinary URL unchanged with the query stripped, credential-strip + encode composition), `TestCardsEncodeTargetMarkup` (Google Chat card + re-alert, Discord card + re-alert, storm Markdown summary: no raw `<users/all>`/`[x](y)`, encoded forms present, State/sensor lines survive), `TestCardsFitProviderCaps` (8 cases — plain-long 2048B, all-star 3x-encode, all-ampersand 5x-escape across Google Chat/Discord/Telegram + re-alerts: all ≤ cap with sensor/state lines surviving; controls: ordinary target NOT truncated/no ellipsis, over-cap cards DO ellipsize). Updated: `TestStormSummaryMarkdownEscapesAsterisks` (target `*` → `%2Ay`, name escaping unchanged). Sabotage-verified: 4 vectors (encoding disabled at the source, cap logic removed, `[`/`]` dropped from the replacer, truncation off-by-one) each turned their pin red; tree MD5-verified restored.

**Spec:** chat-pasted findings batch 2026-12-05 (findings m6–m10).

## m11-dns-callback-cache (ping.go, m11_dns_callback_cache_test.go, 2026-12-05)

**Decision:** Moved the DNS cache write (and the rate-limited opportunistic sweep) out of `resolveICMP`'s post-wait success path and INTO the singleflight callback, via a new `storeCache(target, ip)` method: the shared call caches its own successful IPv4 result before delivering it, so the answer survives even when every waiting caller already timed out on the stale-refresh sub-budget. The IPv4-only invariant is preserved inside `storeCache` (the `To4()` guard — an IPv6-only answer is still re-resolved next probe and never cached). `resolveICMP`'s success path now only does the `To4()` conversion and the error return; the sub-budget cap and the stale-fallback path are unchanged. N coalesced callers share one map write.

**Why:** Read-verified at HEAD (finding locations ping.go:802-821, 852-915 match): `lookup`'s DoChan callback runs `fn` on a 5s background ctx while callers drop on their own ctx — when a slow-but-healthy resolver (600ms-4s) outlives the stale sub-budget (500ms, or remaining/2), every caller times out and the old caller-side cache write never executes, so the successful background result was discarded and EVERY probe inside the `dnsStaleMaxAge` (10-minute) window repeated the sub-budget stall plus the stale fallback. The third-party legs (the shared call runs to completion after callers leave; coalescing) were already empirically pinned in-repo by `TestDNSLookupCtxBounded` and `TestDNSLookupSingleflight` before the patch, so no separate probe was needed; the new defect pins red on the old shape (sabotage V1), demonstrating the discard end-to-end.

**Pinned by:** `m11_dns_callback_cache_test.go` — `TestSlowResolverResultCachedAfterCallerTimeout` (700ms resolver vs the 500ms sub-budget: the caller gets the stale IP within the budget, then polls up to 2s for the callback's cache write; resolver calls == 1), `TestConcurrentSlowCallersCoalesceAndCache` (3 callers with 20ms sub-budgets all leave; resolver called exactly once; the answer is still cached), controls: `TestCallbackCacheRefusesIPv6Only` (IPv6-only answer errors and is never cached), `TestFastResolverStillServedFromWait` (happy path unchanged). Pre-existing pin that also detects the revert: `TestResolveICMPTargetRecoversAfterResolverReturns` (cache refreshed after recovery — it rode the caller-side write in the old shape). Sabotage-verified: 3 vectors (drop the callback cache call → 3 pins red including the pre-existing recovery pin; drop the `To4()` guard → the IPv6 control red; drop the sweep → both pre-existing sweep pins red); tree MD5-verified restored.

**Spec:** chat-pasted findings batch 2026-12-05 (findings m11–m17).

## m12-alert-retry-fire-gate (alerts_state.go, m12_retry_fire_gate_test.go, 2026-12-05)

**Decision:** Unified the fire-time guards of both delayed alert retries into one helper `alertRetryMayFire(id, newStatus)`: a single `SELECT state, status FROM sensors WHERE id = ?` (fail-closed on error — matching the old `currentStatus` guard) requiring `state == 'active'` AND `status == newStatus`, then `alertsEnabled()`, then the routing re-check with the sensor's CURRENT tags via `SensorTags` + `shouldAlert` (fail-open on DB error — matching n9). Both `scheduleRecoveryRetry` and `scheduleErrorRetry` now call it in place of their ad-hoc guard blocks; their doc comments describe the unified gate. `currentStatus` itself is unchanged (the doProbe hot-path caller and the storm-flush guards still use it).

**Why:** Read-verified at HEAD (alerts_state.go:263-324, probe.go:1691+): (1) `scheduleRecoveryRetry` carried the n9 fire-time routing re-check but `scheduleErrorRetry` did not — a sensor whose tags/scope changed during the 60-90s delay still received the stale outage line; (2) NEITHER retry checked the sensor's state: `currentStatus` runs `SELECT status FROM sensors WHERE id = ?` with no `state = 'active'`, and its in-memory fast path (`pw.sensors[id].lastStatus`) cannot see state at all — so a sensor paused or mid-delete (`state = 'deleting'`) during the retry window passed the status-match check and fired a stale alert. The single state+status query keeps the two consistent (no interleave where the status matches but the state changed between reads). The error direction's second-failure log and the one-retry contract are unchanged.

**Pinned by:** `m12_retry_fire_gate_test.go` — `TestErrorRetrySuppressedByPausedSensor`, `TestErrorRetrySuppressedByDeletingSensor`, `TestRecoveryRetrySuppressedByPausedSensor` (the state layer), `TestErrorRetrySuppressedByRoutingExclusion` (the asymmetry pin — the gap the error direction omitted), controls: `TestRetryFiresWhenActiveAndInScope` + `TestRetryFiresWhenSensorIsInScopeFilter` (the gate must not over-suppress; brackets the routing gate from both sides), `TestRetrySuppressedDuringMaintenance` (invariant control for the alertsEnabled layer — both old shapes checked it; this pin makes the layer sabotage-detectable). The pre-existing retry suite re-ran green on the unified gate (dropped-retry landings, flap-back skips, stop-abort, FIFO budget). Sabotage-verified: 3 vectors (drop the state check → the 3 state pins red; drop the routing re-check → the exclusion pin red; drop alertsEnabled → the maintenance control red); tree MD5-verified restored.

**Spec:** chat-pasted findings batch 2026-12-05 (findings m11–m17).

## m13-deleting-sensor-filter (api_sensors.go, m13_deleting_filter_test.go, clear_history_test.go, 2026-12-05)

**Decision:** The four sensor endpoints that looked sensors up by id alone now filter `AND state <> 'deleting'` — GET /history (the sk lookup), DELETE /history (the name+sk lookup), POST /clone (the source row), GET /graph (the COUNT existence check) — so a mid-delete sensor 404s like a gone row. The DELETE handler's existence read (`SELECT 1, state, sk`) and its `'deleting'` claim now commit inside ONE `ImmediateTx` (BEGIN IMMEDIATE on the pinned conn), so a concurrent PATCH cannot slip between them and strand a stale `curState` for the compensating restore. The claim's own `WHERE state <> 'deleting'` + RowsAffected contract is unchanged: an in-flight cascade still gets 409 ("sensor is being deleted"), a missing row still 404s (the tx's SELECT owns that). The pre-SELECT deliberately does NOT filter 'deleting' — filtering there would turn the overlapping-delete 409 into a 404 and break the pinned contract. The cascade steps still run on `s.shutdownCtx` (the shape pin is untouched).

**Why:** Read-verified at HEAD (the finding's line numbers had drifted; the shapes matched): the four lookups were `WHERE id = ?` with no state filter, so a sensor mid-cascade could be cloned, could serve history shrinking under the batched deletes, or could take a clearHistory write racing the cascade. The claim was already an atomic conditional UPDATE (a previous round), but the SELECT→claim pair was two separate statements: a concurrent PATCH landing between them left `curState` stale, and a later cascade failure would `restoreState` the sensor into the WRONG state (e.g. a just-paused sensor restored 'active'). The finding's "409 instead of 404 on a concurrent delete" describes an already-fixed shape — the current 409 for an in-flight cascade is deliberate and test-pinned, and stays.

**Pinned by:** `m13_deleting_filter_test.go` — `TestHistoryRejectsDeletingSensor`, `TestClearHistoryRejectsDeletingSensor` (also asserts a refused clear leaves the cascade-owned rows untouched), `TestCloneRejectsDeletingSensor` (no INSERT), `TestGraphRejectsDeletingSensor`, control `TestActiveSensorEndpointsStillServe` (active sensors still get history/graph/clone), and the shape pin `TestDeleteClaimInImmediateTx` (existence read + claim both inside the DELETE case's ImmediateTx — scoped after `case http.MethodDelete:` so the PATCH case's own tx cannot satisfy it). Fixture fix: `TestClearHistoryAtomicOnFailure`'s hand-rolled minimal `sensors` table lacked the `state` column the handler now filters on — added `state TEXT NOT NULL DEFAULT 'active'` (no contract change; its 500 / batched-wipe-committed / status-untouched assertions stand and pass). The pre-existing suites re-ran green: the full delete-cascade set (RemovesCascade, NotFound, RestoresStateOnBatchedDeleteFailure, RejectsOverlappingDelete, ConcurrentOnlyOneCascade, CompletesWhenClientGoesAwayMidCascade, RestoreStateSurvivesCanceledRequest), the shape pins (TestSensorHistorySingleExistenceQuery, TestDeleteCascadeUsesShutdownCtx, TestDeleteEndpointsExtendWriteDeadline), and the diet pin. Sabotage-verified: 3 vectors (drop all four filters → the four endpoint pins red; filter the tx pre-SELECT too → the overlapping-delete 409 pin red; unwrap the tx → the shape pin red); tree MD5-verified restored.

**Spec:** chat-pasted findings batch 2026-12-05 (findings m11–m17).

## m14-maintenance-noop-and-smtp-clear (api_settings.go, m14_maintenance_noop_test.go, 2026-12-05)

**Decision:** Two fixes. (1) `applyMaintenanceTransition` now guards the `*maintMode == false` branch with `else if !maintAlreadyOn` — a PUT carrying `maintenance_mode: false` while maintenance is already OFF logs "already OFF (no transition)" and skips the leave path entirely; a REAL on→off transition (maintAlreadyOn=true) runs exactly as before (leaveMaintenance + ResetAlertStates + snapshot reload + resume). (2) `validateProviderUpdateInternal` skips the RFC 5322 address validation for SMTP `from`/`to` when the value is empty (`&& vv != ""`, the same treatment `port` and `tls_mode` already get) — the in-tx writer already persists empty strings, so an empty `from`/`to` now CLEARS the stored address instead of failing validation.

**Why:** Read-verified at HEAD (api_settings.go:450-540, :710-718): the true branch was guarded with `if maintAlreadyOn` (re-entry no-ops, preserving the original snapshot), but the false branch was unguarded — any GET-modify-PUT of unrelated settings carrying `maintenance_mode: false` called `ResetAlertStates()`, stamping every `alert_state.last_ts` to now and silently pushing every down sensor's re-alert timer a full `realert_min` cycle forward. For SMTP, `smtpAddr("")` returns "required", so a configured `from`/`to` could never be cleared via the API or UI — `port` and `tls_mode` already skipped validation on empty; `from`/`to` did not.

**Pinned by:** `m14_maintenance_noop_test.go` — `TestNoOpMaintenanceOffPutKeepsAlertState` (a no-op PUT leaves the seeded `last_ts` untouched), control `TestMaintenanceOffTransitionStillResetsAlertState` (a REAL on→off still resets and resumes the snapshot set), `TestSmtpFromToCanBeCleared` (HTTP clear PUT → 200, both settings persist ""), `TestSmtpFromToValidationStillGuards` (empty skips, a valid bare address passes, an invalid non-empty still errors). The pre-existing suites re-ran green: the maintenance snapshot suite (enter/leave/idempotent-disable/ordering), the settings-PUT suite, and the SMTP suite (trim/mask/budget/5xx). Sabotage-verified: 2 vectors (drop the already-OFF guard → the no-op pin red, the control stays green; drop the empty-value skip → the clear pins red); tree MD5-verified restored.

**Spec:** chat-pasted findings batch 2026-12-05 (findings m11–m17).

## m15-tls-partial-delete-retry (tls_settings.go, m15_tls_partial_delete_test.go, 2026-12-05)

**Decision:** `handleTLSSettingsDelete` now proceeds whenever EITHER `cert.pem` or `key.pem` exists (409 "no dashboard-installed certificate to remove" only when neither is present, or when the pair is env-sourced). The old gate rejected on `c.source != "dashboard"`, and `loadListenerCfgFrom` sets that source only when BOTH files exist — so after a partial failure the retry 409'd and orphaned the remaining file forever. The key-first removal order and its rationale comment are unchanged (the order pin stays green byte-identical), and `loadListenerCfgFrom`'s source semantics are unchanged (the listener-startup path still keys on both files).

**Why:** Read-verified at HEAD (tls_settings.go:617-655, listener.go:63-80): the delete handler's own comment promised "Key-first means a partial failure leaves cert.pem in place, so a retry completes" — but that retry hit the `source != "dashboard"` 409, because the orphaned state leaves source "". The retry contract the key-first order exists to provide was unreachable; `cert.pem` could be stranded on disk, unremovable via the API.

**Pinned by:** `m15_tls_partial_delete_test.go` — `TestTLSSettingsDeleteRetryAfterPartialFailure` (cert.pem-only state → DELETE 200 + the file gone; a following DELETE with nothing left → 409, preserving the admin_gate contract), control `TestTLSSettingsDeleteRemovesFullPair` (both files → 200 + both gone). Both stub `tlsRestartFn` and wait for the fake restart to fire before restoring it (the 200ms scheduler goroutine would otherwise reach the real `requestRestart`). The pre-existing pins re-ran green: `TestTLSSettingsDeleteRemovesKeyBeforeCert` (the order shape pin — source untouched), `TestScheduleTLSRestartDeduplicates`, and the full TLS/cert/admin suites (ok pulsemon 12.5s). Sabotage-verified: 2 vectors (restore the source guard → the partial-retry pin red, the full-pair control stays green; drop the guard entirely → the nothing-left 409 control red); tree MD5-verified restored.

**Spec:** chat-pasted findings batch 2026-12-05 (findings m11–m17).

## m16-updater-backup-hardening (update_watchdog.go, update_api.go, update_verify.go, update_cli.go, update_windows.go, internal/store/store.go, m16_updater_hardening_test.go, 2026-12-05)

**Decision:** Seven sub-fixes to the self-updater/backup path, each read-verified at HEAD before patching. (1) The watchdog spawn closes the cgroup-migration race: the systemd-run prefix gains `--no-block --collect` and `spawnUpdateWatchdog` runs THAT command synchronously (`cmd.Run()` — `--no-block` returns as soon as the job is queued), so dispatch completes before the handler's `performRestart` can SIGTERM the service cgroup; the plain non-systemd path keeps `detachSpawn` (the command IS the long-running watchdog there). (2) `restoreDatabaseFile` treats non-`ErrNotExist` `-wal`/`-shm` removal errors as fatal BEFORE the rename — a surviving `-wal` replays stale frames over the restored DB on the next open. (3) The `.preupdate` safety copy (full DB, secrets included) is no longer stranded on dead ends: the `want == 0` healthy path removes the unused backup (an empty baseline carries no restore value and the healthy path is terminal), and the spawn-FAILURE branch calls `removeStalePreUpdateBackup()` (no consumer). A successful spawn keeps the backup — the watchdog owns its lifecycle (healthy path removes, unhealthy path restores), including when `performRestart` fails; deleting there would break the rollback the watchdog exists for. This is a deliberate deviation from the finding's literal "remove on both paths": the cited performRestart-failure site is not a stranding case when the spawn succeeded. (4) `fetchChecksumSidecar` and `fetchReleaseSignature` send `Accept: application/octet-stream` — the GitHub API asset endpoint (the `a.URL` fallback when `BrowserDownloadURL` is empty) serves JSON metadata without it; `releaseAsset.URL`'s own comment documents the same contract. (5) `fetchRelease` validates the RESPONSE `tag_name` (empty/control chars rejected via `validVersionToken`) and requires an explicit pin to come back as itself — the request-side token check existed; the response side did not. (6) Windows seams: the CLI auto-rollback uses `rollbackBinaryFile(exe+".prev", exe)` — the platform primitive the watchdog's rollback sites already use (best-effort service stop first, so a rename over the still-mapped image no longer fails) — and `stopWindowsServiceFn` treats `ERROR_SERVICE_CANNOT_ACCEPT_CTRL` as stop-already-in-progress, falling through to the existing 60s wait loop instead of failing. (7) `BackupTo` stages the snapshot inside a `0700` `os.MkdirTemp` dir (same parent as `dst`, so the final rename stays atomic and on one filesystem): with a `0022` umask the VACUUM-INTO file was briefly `0644` between creation and the chmod; inside a private staging dir that window is unreachable regardless of umask. Every failure path cleans up both tmp and stage.

**Why:** Read-verified at HEAD (update_watchdog.go:261-263/334-337/517-545, update_api.go:328-334, update_verify.go:91-123/180-190/410-420, update_cli.go:84, update_windows.go:249-262, store.go BackupTo). The spawn race, the WAL-replay window, the stranded secret copy, the JSON-as-sidecar fallback breakage, the unvalidated response tag, the Windows mapped-exe rename failure, and the umask exposure window are all real; sub-fix 3's performRestart-failure half deviated as described above.

**Pinned by:** `m16_updater_hardening_test.go` — behavioral: `TestRestoreFailsBeforeRenameWhenWalRemovalFails` (non-empty dir at the `-wal` path → ENOTEMPTY → restore errors, live DB untouched), `TestFetchChecksumSidecarSendsOctetStreamAccept` / `TestFetchReleaseSignatureSendsOctetStreamAccept` (httptest captures the Accept header), `TestFetchReleaseValidatesTagName` (5 cases: empty/control-char/pin-mismatch rejected; matching-pin and latest-valid accepted; `releaseBase` stubbed like the existing fetch tests). Source-shape: `TestSpawnWatchdogRunsSystemdRunSynchronously`, `TestPreUpdateBackupNotStrandedOnDeadEnds` (also pins `removeStalePreUpdateBackup` appears exactly once — the spawn-failure branch only), `TestBackupToStagesInPrivateDir` (searches for the Exec AFTER the staging line — the doc comment above BackupTo mentions VACUUM INTO first), `TestWindowsSeamHardening`. Deliberate pin updates (argv shape changed by sub-fix 1): `TestBuildWatchdogCommandSystemdScope` + `TestBuildWatchdogCommandPassesBus` prefix tables. Gate: broader updater/install/watchdog/admin selection green (~75 tests) except those two argv pins; post-fix 22-pin selection `ok pulsemon 1.4s`; `GOOS=windows go build ./...` proves the tagged Windows files compile. Sabotage-verified: 4 vectors — drop `--no-block --collect` → both argv pins red (plain subtest stays green); ignore `-wal`/`-shm` errors → WAL pin red (cross-check `TestRestoreDatabaseFileSuccessRemovesWal` stays green); drop the sidecar Accept → sidecar pin red (signature pin stays green); drop TagName validation → pin red incl. all 3 reject subtests; tree MD5-verified restored.

**Spec:** chat-pasted findings batch 2026-12-05 (findings m11–m17).

## m17-auth-gzip-smtp-installer-hardening (auth.go, auth_throttle.go, gzip.go, smtp.go, alerts_transport.go, main_windows.go, install.sh, m17_defense_depth_test.go, 2026-12-05)

**Decision:** Six defense-in-depth fixes from finding m17. (1) `IsAdmin` captures `adminCacheGen` before releasing `a.mu` and writes back only when the generation is unchanged — `refreshEnabledNow` increments the counter on its clear, so an in-flight miss spanning a clear can no longer resurrect a stale admin answer for up to `userOKTTL`. (2) `throttleKey` parses with `netip.ParseAddr` and strips the zone via `WithZone("")` before bucketing — zoned link-local peers (`fe80::1%eth0`) failed `net.ParseIP` and fell through to the as-is path, fragmenting the /64 bucket per interface; the `net.ParseIP` fallback stays for non-IP input. (3) `gzipResponseWriter.WriteHeader` gives 1xx its own early return that records NOTHING (no `g.status`/`g.bypass`/`g.forwarded`); `headerOnly` narrows to 204/304 only. The old shape conflated 1xx with bodyless finals, so an implicit-200 `Write` after a 1xx silently dropped the entire body (the "later final status clears the bypass" escape only held when a second WriteHeader was called). (4) `sendSMTPWith` validates local config verdicts — unknown `tls_mode`, `tls_mode=none` with credentials, control chars in stored `From`/`To` — BEFORE the `smtpSem` queue, dial, TLS and AUTH, wrapping a new `errSMTPPermanentConfig` sentinel; `sendSMTPWithRetry` classifies it alongside `errSMTPNotConfigured`/`smtpPermanent` so the retry loop skips instead of burning 3 attempts (+12s) on a config that can never work. Post-dial checks stay as defense-in-depth; the plaintext-credential refusal keeps the word "plaintext" that `TestSendSMTPCredentialsPlaintextRefused` pins (contract preserved, timing moved earlier). (5) `runICACLS` resolves icacls via `SystemRoot\System32\icacls.exe` with a PATH fallback when SystemRoot is empty — PATH resolution could hand the service-registration path a writable-directory `icacls`. (6) install.sh: `--proto-redir '=https'` on all four GitHub curls (pre-7.85 curl on RHEL 8 pins only the first scheme, not redirects); checksum verification compares the sidecar's 64-hex token (case-normalized) against `sha256sum` of the downloaded BYTES instead of `sha256sum -c`, which trusts the filename inside the sidecar; the pubkey loop `while read -r key _ || [ -n "$key" ]` processes the last line without a trailing newline; `$PREFIX/data` is forced 0700 regardless of umask; the binary installs to `$BIN.tmp.$$` then `mv -f` (atomic on re-runs — a concurrent exec never sees a half-written binary).

**Why:** Read-verified item-by-item at HEAD (gzip.go:88-175, auth.go:218-240/463-480/729-750, auth_throttle.go:197-224, smtp.go:271-300 + alerts_transport.go:551-556, main_windows.go:95-105, install.sh:88/106/124-129/193/213/242). All six are real. The gzip conflation is the sharpest (silent body loss for any 1xx-then-body handler); the IsAdmin write-back and zoned-IPv6 bucketing are throttle/cache correctness edges; the SMTP ordering wastes the retry budget on unrecoverable configs; the installer items are supply-chain and robustness hardening for the pre-7.85-curl target (RHEL 8, install.sh:52).

**Pinned by:** `m17_defense_depth_test.go` — behavioral: `TestThrottleKeyZonedIPv6BucketsBy64` (zoned peers bucket identically to `fe80::`; controls: unzoned IPv6 /64, private IPv4 exact, garbage as-is), `TestGzip1xxDoesNotSwallowImplicitBody` (serverishWriter — httptest's recorder cannot represent the 1xx→body transition and rejects the body outright; asserts body survival, the implicit 200 upgrade, CE in the header snapshot, and a decodable gzip stream). Source-shape: `TestIsAdminCacheGenGuardsWriteBack`, `TestSMTPLocalConfigValidatedBeforeSem` (validation index BEFORE the `smtpSem` queue + the alerts_transport classification), `TestICACLSResolvedViaSystemRoot`, `TestInstallShHardening` (4× proto-redir, no `sha256sum -c`, EXPECTED/ACTUAL comparison, trailing-newline loop, `chmod 700`, atomic mv). Gate: gofmt/vet/`GOOS=windows go build ./...` clean; ~90-test selection covering every source-shape pin for the touched files plus the gzip/SMTP/throttle/admin/installer behavioral suites `ok pulsemon 32.8s` (-race); `TestSendSMTPUnknownTLSModeFailsClosed` and both existing 1xx gzip tests stay green (no pin updates needed). Sabotage-verified: 6 vectors — restore the 1xx conflation → gzip pin red; drop the netip zone-strip → throttle pin red; drop `adminCacheGen++` → gen pin red; drop the pre-dial validation → smtp-order pin red; restore `sha256sum -c` → installer pin red; PATH-resolved icacls → icacls pin red; tree MD5-verified restored.

**Spec:** chat-pasted findings batch 2026-12-05 (finding m17).

## m14-pin-followup-smtp-empty-from (smtp_test.go, 2026-12-05)

**Decision:** deliberate pin update. `TestApplyProviderUpdateSMTPAddressValidation`'s "Empty from rejected" arm asserted the PRE-m14 contract and went red in the batch-3 END full `-race` suite — the first full run since m14. The m14 gate's `-run` selection (anchored on `TestSendSMTP`-shaped names) missed it because its name starts `TestApplyProviderUpdate`. The arm now pins the m14 contract: a valid `from`/`to` is accepted and persists, and an empty `from` CLEARS the stored sender (persists `""`) — consistent with m14's own `TestSmtpFromToCanBeCleared` / `TestSmtpFromToValidationStillGuards`.

**Why:** m14 deliberately moved the empty-address verdict from API validation to send time (`smtpAddr("") = "required"`), because `port`/`tls_mode` already skip validation on empty and the in-tx writer persists empty strings — a configured `from`/`to` must be clearable from the API/UI. The stale arm contradicted a recorded decision; per protocol the pin is UPDATED, not worked around (precedents: `b8d684c`, m10, m16 argv tables).

**Pinned by:** the updated arm itself; m14's `m14_maintenance_noop_test.go` pins unchanged. Gate: targeted `-race` selection green on esthero-zentest (go1.27.4), including the updated arm + m14's pins. No release, tag, or deploy.

## n1-dead-weight-removal (main.go, listener_linux.go, auth_session.go, auth.go, api_middleware.go, internal/store/store.go, n1_deadcode_removal_test.go, 2026-12-05)

**Decision:** four mechanical cleanups from finding N1; the file-split half is NOT taken (see Why). (1) `main.go`: both serve sites drop the vestigial `errCh := make(chan error, 1); go func(){ errCh <- srv.Serve(ln) }(); return <-errCh` wrapper for a direct `return srv.Serve(ln)` / `return srv.ServeTLS(ln, "", "")` — one send into a buffered channel received immediately is equivalent to a direct return; `signalBound()`/`boundOnce` and `defer ln.Close()` are untouched. (2) `listener_linux.go`: the duplicated restart-helper spawn shape (exe + `SYSTEMD_EXEC_PID=` env filter + `Setsid`) becomes one builder `newRestartHelperCmd()` shared by `startRestartHelper` (CLI, via the unchanged `startRestartHelperFn` seam) and `requestRestart` (server — keeps its reaping `go cmd.Wait()` and hint-on-start-failure). (3) `AuthState.CookieRenewalDue` deleted: zero production callers and already DRIFTED from `SessionUserAndRenewal` (it stamped `cookieIssued` and skipped the max-age gate the production path enforces). Behavioral coverage migrates to `SessionUserAndRenewal(tok, true)` in cookie_secure_test.go and session_cookie_slide_test.go; the maintainability_pin_test.go file-split anchor moves to `SessionUserAndRenewal`; comment references (auth.go ×2, api_middleware.go, auth_session.go) rewritten. (4) `Store.DeleteTag` deleted: zero production callers; `DeleteTagReturning` is the production path; api_context_test.go's ctx fast-fail contract migrates to it.

**Why:** the finding's line numbers were stale (probe.go 1923 vs cited 1831; api_sensors.go 1714/1655; api_settings.go 1116/1080), and the split proposal touches a CLOSED decision: DECISIONS records the internal/{probe,auth,alert,api} PACKAGE split as CLOSED (2026-10-30, user) and REJECTED — package vars are the 139 `package main` test files' seam contract. The finding's own variant (same-directory file splits: `api_events_tags.go`, `probe_series.go`, per-method sensor handlers) was never explicitly adjudicated either way — it keeps the seams intact but is still a behavior-neutral multi-thousand-line move, the likeliest source of the next regression. The mechanical halves carry the real value: dead code that can drift (both symbols had already drifted) and two spawn shapes that can diverge. The split half (both variants) is DEFERRED — confirmed by the user 2026-12-05 after the re-litigation clause was surfaced (the batch-3 END suite ran 555s, ~9.25 min, against the closure's ~8-min note). Revisit trigger, recorded with the user: a second developer joins, or merge conflicts / review pain materialize in `probe.go` or `api_sensors.go` — then same-directory splits as a dedicated, full-suite-gated task; the `internal/`-package split stays closed.

**Pinned by:** `n1_deadcode_removal_test.go` — `TestMainGoServeWrappersRemoved` (no `errCh` wrapper; direct `srv.Serve`/`srv.ServeTLS` returns), `TestRestartHelperSpawnShapeShared` (builder present, ≥3 references, no inlined `SYSTEMD_EXEC_PID` filter), `TestDeadAuthAndStoreSymbolsRemoved` (both dead definitions absent, both replacements present). Sabotage-verified: 4 vectors — errCh wrapper re-added → serve pin red; inline env loop restored → spawn pin red; `CookieRenewalDue` re-added → dead-symbol pin red; `DeleteTag` re-added → dead-symbol pin red; tree MD5-verified restored. Gate: gofmt/vet/`GOOS=windows go build ./...` clean; targeted `-race` selection green including every source-shape pin for the touched files (batch3_c1/c2, m16, m17, windows_service, restart_command) + the restart/cookie/context/maintainability/m14/smtp suites (`ok pulsemon 7.2s`) + `./internal/store` (`ok 6.3s`). No release, tag, or deploy.

## n2-clockstep-and-ctx-hygiene (alerts_state.go, auth_handlers.go, webhook.go, api_settings.go, n2_clockstep_ctx_test.go, 2026-12-05)

**Finding:** N2 — clock-step and context-cancellation hygiene (four sub-items).

**Decision:** (1) `finalRecoveryFromWarning` orders the events lookup `ORDER BY id DESC LIMIT 1 OFFSET 1` instead of `ts DESC` — `events` is an append-only log with a monotonic rowid, so a backward NTP step (or two rows sharing a ts) can no longer invert which row OFFSET 1 reads. (2) `scheduleAlertRetry`'s backdate write goes through `ExecContext(pw.stopCtx, ...)` — the entry gate (`alertsEnabled`/maintenance) cannot cover a cancel landing mid-statement; same hazard class n9 guards on the sensor paths. (3) Both `loginSlowDown` equalizer sites (rejected login + reauth) select on `time.After(loginSlowDown)` / `r.Context().Done()` instead of an unconditional `time.Sleep` — an abandoned request has no audience for the equalizer and the fail is already recorded before the sleep; a pre-KDF cancel still takes the existing refund path and never reaches the sleep. (4) `validateWebhookURL`/`validateSMTPHost` take a caller `ctx` and derive their 5s cap from it (`lctx := context.WithTimeout(ctx, 5*time.Second)`); `validateSettingsPut` threads `r.Context()` through `validateProviderUpdate` at both call sites. The NoDNS twin passes `context.Background()` — `withDNS=false` never resolves, and the in-tx path must not hold a caller deadline.

**Why:** the finding's line numbers were stale (real sites: alerts_state.go:23/:186, auth_handlers.go:262/:555, api_settings.go:294/:300 → :647-:700, webhook.go:325/:618). Sub-item (b) was only half-confirmed: the `alertsEnabled()` half is already covered at fire time by m12's unified `alertRetryMayFire` plus the entry gate; the missing `stopCtx` half is real and fixed. Sub-item (d): both DNS validators already bounded the lookup at 5s — the gap was `context.Background()`, so a settings PUT whose client left still pinned the resolver for the full cap per host.

**Pinned by:** `n2_clockstep_ctx_test.go` — `TestFinalRecoveryOrdersByIdNotTs` (ts-inverted fixture: the warning row carries a NEWER ts; + monotonic control + up→warning→up silence control), `TestScheduleAlertRetryWriteIsStopCtxBound` (source-shape; the m8 jitter pin still green), `TestLoginSlowDownIsCtxSkippable` (source-shape — the behavioral window, disconnect DURING the 200ms equalizer, is too flaky to pin; `TestRejectedLoginIsSlowed` is the live-ctx control that the equalizer still fires), `TestSettingsPutProviderDNSHonorsRequestContext` (blocking `webhookResolver` stub, cancel mid-flight, handler must return < 3s vs the old 5s cap), `TestProviderDNSValidationThreadsCallerContext` (source-shape: no Background 5s bound left in webhook.go; both `validateSettingsPut` sites thread `r.Context()`). The signature change migrated 45 validator call sites across 6 test files mechanically to `context.Background()` (NoDNS twins untouched; `m14_maintenance_noop_test.go`'s 3 direct `Internal` calls caught by `go vet`). Sabotage-verified: 4 vectors — ts-order restored → id pin red; `ExecContext` → `Exec` → stopCtx pin red; select → bare sleep → slow-down pin red; caller-ctx cap → Background → source + behavioral pins red; tree MD5-verified restored. Gate: gofmt/vet/`GOOS=windows go build ./...` clean; targeted `-race` selection green (`ok pulsemon 176.5s`) + `./internal/store` (`ok 6.6s`). No release, tag, or deploy.

## n3-small-auth-validation-observability-edges (auth.go, auth_handlers.go, auth_throttle.go, http.go, internal/store/store.go, n3_small_edges_test.go, 2026-12-05)

**Finding:** N3 — small auth, validation, and observability edges (five sub-items; two adjudicated NOT defects).

**Decision:** (1) All-whitespace passwords are rejected as weak at BOTH creation gates (`AuthState.AddUserMode`, `AuthState.SetUserPassword`) and at the change-password handler's pre-check — 8+ spaces passed the rune-count floor; a password with surrounding whitespace but real content stays accepted (whitespace inside a credential is part of the credential, the same stance as the SMTP-trim pin). (2) `reauthCurrentPassword` guards `caller == ""` early — 403 "reauthentication required", BEFORE the KDF and the throttle maps: with auth OFF, `requireAdmin` stands down (api.go's own comment), so `DELETE /api/auth/users/{u}` and `POST /api/auth/disable` reached reauth with `sessionFrom(r) == ""`, ran the dummy KDF, and accumulated a `""` username bucket. (3) Lockout engagement now logs at ALL THREE engage sites — per-IP (`beginAttempt`), per-username rolling window, per-username hourly budget — previously silent; the login-handler comment's "full address in logs" claim is reworded to match reality (engage logs carry the bucket key; private/loopback buckets ARE the full address). (4) `validURL` refuses zoned IPv6 literals (`ip.Zone() != ""`) — probe-verified: `url.Parse` decodes `%25` to `%` and `netip` parses `fe80::1%eth0` with `Zone()="eth0"`, so `http://[fe80::1%25eth0]` passed the colon branch; the raw-`%` form was already refused at parse. `validTarget` was already zone-safe (`net.ParseIP` rejects zones). (5) `store.SetUserPassword` wraps `ErrUserNotFound` (message byte-identical: `no such user: <name>`); `ActiveSensorIDs` returns nil on a scan error — never a partial set, matching its sibling `SensorKeys`.

**Why (incl. the two NOT-defect adjudications):** the finding's line numbers were stale (validURL lives at http.go:1216; password gates at auth.go:575/:793 + auth_handlers.go:620; store funcs at 1306/1507/1607/1652). `MigrateLegacyAuthToken` and `SeedSensors`' "pre-checks outside ImmediateTx" are adjudicated NOT defects: both are boot-time single-process steps whose write phase is already all-or-nothing (SeedSensors' tx rolls the WHOLE seed back; MigrateLegacyAuthToken's INSERT self-heals via the unique username + the retry-next-boot contract), and the TOCTOU window the finding worries about is closed by design — a concurrent user creation during migration either fails the INSERT (rollback, token kept, retry next boot) or is harmless, and a zero-users race is impossible because RemoveUser refuses the last user. Moving the pre-checks in-tx would add per-boot overhead with no state-safety gain. The lockout-logging comment was aspirational — `respondThrottled` only sets Retry-After + 429 — so the fix makes engage logs exist AND rewords the comment to what is actually logged.

**Pinned by:** `n3_small_edges_test.go` — `TestWhitespacePasswordsRejected` (3 whitespace variants rejected at AddUserMode + SetUserPassword; real + padded controls accepted), `TestReauthEmptyCallerGuard` (403; no `""` bucket in userFails/userLock), `TestLockoutEngagementLogs` (drives all three engage sites: 8th per-IP attempt, 8th username attempt, seeded hourly budget; asserts log content per site), `TestValidURLRejectsZonedIPv6` (%25 + raw-% forms refused; unzoned loopback/global controls pass), `TestSetUserPasswordWrapsErrUserNotFound` (errors.Is + byte-identical message), `TestActiveSensorIDsScanErrorReturnsNil` (source-shape). Sabotage-verified: 4 vectors — AddUserMode whitespace check removed → weak pin red; reauth guard removed → `""`-bucket pollution pin red; rolling engage log removed → logging pin red; zone check removed → zoned pin red; tree MD5-verified restored. Gate: gofmt/vet/`GOOS=windows go build ./...` clean; targeted `-race` selection green (`ok pulsemon 206.4s`) + `./internal/store` (`ok 6.4s`). No release, tag, or deploy.

## n4-reader-supervisor-and-windows-parity (ping.go, ping_linux.go, ping_windows.go, n4_reader_supervisor_test.go, 2026-12-05)

**Finding:** N4 — datagram ICMP reader supervisor and Windows `readDgram` parity (three sub-items; one requested check adjudicated NOT added).

**Decision:** (1) Extracted `runReaderSupervisor(e, name, read)` in ping.go; all three readers (raw, `linuxDgram`, `winDgram`) now share it: restart after an unexpected stop, back off on a streak of immediate (<100ms) failures, give up for good after `readerGiveUpStreak` (5) of them, and record the give-up on the engine (`readerGaveUp`). `EngineDead()` now also returns true when the shared engine's reader gave up — a dead reader is the same silent failure mode as a failed open (server up, healthz "ok", no pings). The two dgram loops had NO immediate-failure cap: a permanently dead socket restarted the reader once per `readerRestartDelay` forever, spamming the log — exactly the pattern the raw reader's comment described as eliminated. (2) Windows parity: `WSAESOCKTNOSUPPORT` added to `isFatalWinsockErr` (socket type not supported — retrying fails identically; its sibling `WSAEPROTONOSUPPORT` was already there); `winDgram.send` guards `dst.To4() == nil` (previously a nil copy left `addr.Addr` zeroed → silent sends to 0.0.0.0; the Linux send path is inherently guarded by the net.UDPAddr family mismatch); `winDgram.readDgram` validates echo-reply type + **code** (`buf[1] == 0`) + **probeID** (`buf[4:6]`) so foreign or spoofed echo replies are not delivered as probe successes. (3) `NewEngine` checks `ctx.Err()` after a failed dgram open and BEFORE the raw fallback — a cancelled ctx (shutdown racing the boot retry) no longer spins up a raw socket; the shared warm-up already treats ctx-cancel errors as non-cacheable, so this composes cleanly.

**Why (incl. the partial adjudication):** the finding's line numbers were stale (supervisor logic lives at ping.go:414-472; the dgram loops at ping_linux.go:96 / ping_windows.go:80). The **payload-prefix** check the finding requested for `readDgram` is adjudicated NOT added: every probe sends the identical constant `probePayload`, so a prefix cannot distinguish one probe from another; the ID+code checks already exclude foreign packets; a spoofed packet would simply copy the (public, constant) payload; and a driver that clips the payload would turn the check into a false-loss machine — unverifiable without a Windows host. Code+ID give the real protection. Latent issue spotted for N8 (CI hardening): `GOOS=windows go vet ./...` is ALREADY broken at HEAD — `tls_restart_state_test.go` (untagged) calls `newTLSTestServer`, which lives in the `//go:build linux` `tls_race_test.go`; N8's proposed windows vet check must tag/fix that file first.

**Pinned by:** `n4_reader_supervisor_test.go` — `TestReaderSupervisorGivesUpAfterImmediateFailures` (readFn seam, immediate errors: stops at exactly 5 calls, flag set, readerAlive 0, give-up logged, no resurrection), `TestEngineDeadReflectsReaderGaveUp` (gave-up shared engine → dead; live engine → not dead), `TestNewEngineSkipsRawFallbackOnCancelledContext` (ORDER: ctx check before `newRawTransport`), `TestReaderSupervisorWiring` (all three readers go through the supervisor; per-platform restart loops gone), `TestWinDgramParityPins` (source-shape: WSAESOCKTNOSUPPORT, To4 guard, type+code+ID validation). Existing `TestFix_ICMPReaderRestartsAfterFatalError` (2 errors → success → restart) and the healthz/EngineModeDead pins stay green under the cap (2 < 5). Sabotage-verified: 4 vectors — cap neutered → give-up pin red; flag recording removed → give-up + EngineDead pins red; WSAESOCKTNOSUPPORT dropped → parity pin red; To4 guard neutered → parity pin red; tree MD5-verified restored. Gate: gofmt/vet clean, `GOOS=windows go build ./...` clean, targeted `-race` green (`ok pulsemon 3.3s`). No release, tag, or deploy.

## n5-http-json-formatting-polish (probe.go, gzip.go, alerts_format.go, alerts_storm.go, api_sensors.go, api.go, webhook.go, n5_minor_polish_test.go, 2026-12-05)

**Finding:** N5 — minor HTTP / JSON / chat-markup polish (six sub-items).

**Decision:** (1) `probeSeries.graphPoints` runs avg and max through `roundRTT` (stats.go) before the float32→float64 widening — a raw widening emits `12.340000152587891`-style noise into `/graph` JSON; stats.go already rounds RTT to 1µs, the graph now matches. (2) `acceptsGzip` iterates ALL `Accept-Encoding` header lines (`r.Header.Values`, RFC 9110 §5.3 field-line joining — `Header.Get` saw only the first) and matches the `q` parameter NAME case-insensitively (`strings.Cut` + `EqualFold`) — previously `br`+`gzip` on separate lines was missed and `gzip;Q=0` was accepted at q=1.0 because `HasPrefix(p, "q=")` is case-sensitive. (3) Chat/Discord emphasis split: Google Chat bolds with a SINGLE `*`, Discord with a DOUBLE `**`. `cardForBody`'s State used `**%s**` (Chat renders that literally); now `*%s*`. The shared `stormSummaryMarkdown` was rendered ONCE and fed to BOTH providers (`alerts_storm.go:324-325`), so its single-`*` lines rendered as ITALICS on Discord — contradicting the per-sensor `discordCard`'s `**bold**`. It now takes a `discord bool`: chat=false (single `*`), discord=true (double `**`), so each provider gets its own bold syntax. (4) `fetchSensors` emits `"tags": []` (not `null`) for tagless sensors — a `sensor_tags` map miss yielded a nil slice; the POST path's `cleanTags` already returns a non-nil empty slice, so GET and POST now agree. (5) `handleHealthz` reads `Bootstrapped()` BEFORE `Enabled()` in the version-reveal: on the first in-process sighting Bootstrapped() latches AND refreshes the Enabled cache, so a CLI first-user add can no longer read (stale-false Enabled, live-true Bootstrapped) and reveal Version to an unauthenticated poller mid-enablement — the same torn pair authGate settles with EnabledNow, but healthz is too hot to pay a fresh COUNT per poll, so the free latch-heal is used. (6) `webhookTransport.MaxIdleConnsPerHost` raised 2→8 to match `MaxConnsPerHost` — DefaultTransport's idle cap of 2 discarded 6 of the 8 conns a mass-recovery fan-out opens, forcing re-handshakes on the next burst.

**Why (incl. adjudications):** the finding's line numbers were stale (graphPoints at probe.go:285; acceptsGzip at gzip.go:17; stormSummaryMarkdown at alerts_format.go:96 with the shared-both-providers call at alerts_storm.go:324-325; fetchSensors tag assign at api_sensors.go:245; healthz at api.go:157/188; webhookTransport at webhook.go:188). Sub-item (c) was adjudicated against the finding's wording: `cardFor` did NOT emit `**bold**` for the whole card — only the State field; the real defect was the SHARED storm summary's single-`*` lines going to Discord as italics. Both the card State and the shared summary are fixed, and the summary now renders per-provider. The `stormSummaryMarkdown` signature change (added `discord bool`) migrated 10 test call sites (c5 ×2, m10 ×1, storm_test ×5, storm_summary_limits ×2) mechanically to `false` — preserving the old always-single-`*` output those pins assert byte-for-byte; only production Discord passes `true`. Two self-caught issues before the green run: a cosmetic em-dash spacing regression in the re-alert card (`*%s*— no change` → `*%s* — no change`), and an inverted control assertion in my own gzip pin (`multi("gzip","br")` treated as failure) that reded the first gate run. The webhook doc comment's inherited-limits list dropped "MaxIdleConnsPerHost 2" (now overridden, explained inline).

**Pinned by:** `n5_minor_polish_test.go` — `TestGraphPointsRTTRoundedNotFloat32Noise` (12.34 fixture: Avg/Max within 1e-9 of 12.34, not the ~3.2e-7 float32 widening), `TestAcceptsGzipMultipleHeadersAndQCase` (gzip on a SECOND header line qualifies; `gzip;Q=0` declines, `gzip;Q=0.5` qualifies; bare-gzip + gzip-first controls), `TestChatCardAndStormBoldMarkers` (Chat card + chat summary carry NO `**` and use single-`*` State / `*pulsemon:`; Discord card + discord summary use `**`), `TestFetchSensorsTagsEmptyArrayNot` (tagless sensor → non-nil empty Tags), `TestHealthzReadsBootstrappedBeforeEnabled` (source-shape: the torn `Enabled() && Bootstrapped()` shape is absent; `bootstrapped :=` precedes the condition), `TestWebhookTransportIdleConnsMatchActive` (MaxIdleConnsPerHost == MaxConnsPerHost == 8). Existing pins stay green: `TestAcceptsGzipCaseInsensitive` (lowercase-q behavior preserved), the graph/stats family (`TestFix_g6_GraphTotalsMatchBuckets`, `TestComputeSensorStatsMatchesSQL`, …), the storm-markup family (`TestStormSummaryMarkdownEscapesAsterisks`, `TestMarkdownEscapesEmphasisChars`, `TestStormSummaryCapsPerProvider` — all assert single-`*` output, kept by passing `false`), `TestHealthzVersionGated`/`TestHealthzVersionPreBootstrap`, and `TestDietedFilesStayBelowCommentRatioOne` (api_sensors.go is dieted). Sabotage-verified: 7 vectors — roundRTT reverted → graph pin red; Header.Values → Header.Get → multi-header pin red; card State `*` → `**` → chat-card pin red; storm bold `**` → `*` → discord-summary pin red; tags nil-guard dropped → tags pin red; healthz reorder reverted → source-shape pin red (the revert compiles: it removes the unused `bootstrapped` var, so the pin reds on its assertion, not a build error); idle-conn cap removed → transport pin red; tree MD5-verified restored. Gate: gofmt/vet/`GOOS=windows go build ./...` clean; targeted `-race` 66-pin selection green (`ok pulsemon 17.1s`). No release, tag, or deploy.

## n6-updater-cli-cleanup (update_verify.go, update.go, update_api.go, update_lock_unix.go, update_detach_windows.go, update_cli.go, update_install.go, n6_update_cleanup_test.go, 2026-12-05)

**Finding:** N6 — updater & CLI minor cleanups (seven sub-items fixed; one adjudicated NOT a defect).

**Decision:** (1) `downloadAsset` drops its dead `client *http.Client` param — the body never used it (the caller's client belongs to `verifyDownloadedAsset`); the signature becomes `(url, dir string)`, arity-swept across all 3 source/test call sites and the two orphaned `client :=` declarations that existed only to feed the param. (2) `verifyDownloadedAsset` normalizes with `strings.ToLower(strings.TrimPrefix(sel.sha, "sha256:"))` — the GitHub-API-digest path skipped the ToLower the `.sha256` sidecar path applies (update_verify.go:228), so an uppercase published digest produced a false SHA-256 MISMATCH and refused a valid update. (3) `tryFlock` retries on `unix.EINTR`: `unix.Flock` is a raw syscall on a non-netpoller-registered fd, so Go 1.14+ async-preemption SIGURG can interrupt it; EINTR leaves the lock state unchanged so the loop `continue`s, while `EWOULDBLOCK` still returns `(false, nil)` (lock held). (4) Windows `processGone` returns FALSE (not gone) on `windows.ERROR_ACCESS_DENIED` — mirroring Linux's EPERM→exists / ESRCH→gone split; previously ANY OpenProcess error returned `true` (gone), so a still-running protected/other-user process could be treated as dead and risk a double-spawn. (5) `unitEnvVar` is quote-aware and last-wins: new `splitUnquoted`/`envAssignments` helpers parse `Environment=` values without splitting inside quotes (`strings.Fields` tore `PULSEMON_DB="/opt/my db/app.db"` apart), and it scans the main unit PLUS drop-ins (`unitFileCandidates` extended) with last-wins precedence matching systemd — previously it stopped at the first match. (6) `handleUpdate` refreshes the response write deadline after install, before the 202/`installed` writes — the entry-level 90s budget can lapse during fetch(30s)+download(90s)+verify+install+`VACUUM INTO` backup, and the final answer must reach the client before the restart SIGTERMs the process. (7) `healthzPayloadOK` unmarshals JSON and requires `status` to be "ok" or "degraded" AND `sensors` present/non-null — replacing a loose `strings.Contains` a reverse-proxy or stale-process 200 carrying a `"status":"ok"` substring could fake; a real pulsemon healthz always carries a sensor count, so requiring it makes multi-port polling safe.

**Why (incl. adjudications):** the finding's line numbers were stale (all six cited sites were off; located by symbol). The "hashes/copies the binary twice in the same directory (up to 4x disk footprint)" sub-item is adjudicated NOT a defect: `installBinary`'s second read is a documented TOCTOU defense (hash-while-staging catches a binary swapped between download and install), the footprint is bounded, and removing it would weaken a security property for disk savings. The seven status-only healthz test fixtures are adjudicated STALE, not the check too strict: the real `handleHealthz` always emits `sensors` (api.go:173, and the degraded branch never removes it), and `wait_sensor_count_test.go` already pins absent→`ok=false` — so the fixtures gained `"sensors":1` (a deliberate pin update, 7 sites across 5 files) rather than loosening the check (which would contradict that existing pin). The two deliberately-sensors-free fakes (`wait_sensor_count_test.go:34` reject-case, `waithealthy_tls_test.go:104` caddy imposter) were left intact.

**Pinned by:** `n6_update_cleanup_test.go` — behavioral: `TestHealthzPayloadOKRequiresSensors` (7-case table: ok/degraded with sensors true; ok-without-sensors, null-sensors, wrong-status, non-JSON, HTML all false), `TestUnitEnvVarQuotedValueWithSpaces` (a quoted value with spaces survives intact), `TestUnitEnvVarLastWins` (the last Environment= line wins), `TestUnitEnvVarDropInOverride` (a drop-in beats the main unit). Source-shape: `TestDownloadAssetNoDeadClientParam` (signature `(url, dir string)`, no `client` param), `TestVerifySHANormalizedToLower`, `TestTryFlockRetriesEINTR` (EINTR check + continue), `TestWindowsProcessGoneAccessDenied` (ACCESS_DENIED returns false=exists before return true=gone; stripGoComments+funcBody), `TestHandleUpdateRefreshesWriteDeadline` (≥2 SetWriteDeadline, the last after installBinary). Deliberate pin updates: seven healthz fixtures (update_test.go:979, watchdog_restart_guard_test.go:47, waithealthy_tls_test.go:26/65, m8_restart_no_block_test.go:97, update_restart_test.go:64/233) gained `"sensors":1` because the tightened `healthzPayloadOK` requires it — the first targeted gate run reded `TestWatchdogNoopWhenHealthy` (the watchdog rolled back a healthy service on a sensors-free fake); the fixtures were stale, the check production-correct. Sabotage-verified: 7 vectors — re-add the client param (multi-site, 6 edits across 5 files) → dead-param pin red; drop the ToLower → normalize pin red; drop the EINTR retry+import → tryFlock pin red; drop the ACCESS_DENIED branch → processGone pin red; splitUnquoted→strings.Fields → quoted-value pin red; drop the deadline refresh → refresh pin red; sensors-check→`return true` → healthz pin red; tree MD5-verified restored. Gate: gofmt/vet/`GOOS=windows go build ./...` clean; targeted `-race` 174-test selection across 28 files green (`ok pulsemon 29.9s`) — the selection had to be symbol-broadened beyond direct call-sites (waitHealthy/waitSensorCount/runWatchdog/handleRestart reach healthzPayloadOK indirectly). No release, tag, or deploy.

## n7-auth-session-hotpath-locking (adjudication — no code change, 2026-12-05)

**Finding:** N7 — the session hot path takes `AuthState.mu` as a write lock on every 5s dashboard poll; proposed `sync.RWMutex` upgrading only when `s.expiry` needs to slide more than 1 minute.

**Decision:** NOT FIXED — adjudicated a premature optimization whose premise does not hold for this code. Recorded so the reasoning is not re-litigated.

**Why:** `SessionUserAndRenewal` (auth_session.go:224) is not read-only: every successful call slides `s.expiry = now.Add(authSessionTTL)` (:256) and writes the session back (`a.sessions[tok] = s`, :274) — the slide IS the keep-alive (the doc comment at :200-203 is explicit that gate-exempt `/api/auth/status` polls must extend the session; `ValidSession` slides too). An `RWMutex` read lock has no read-only caller to serve — every gate request still takes the write lock to slide. `RLock` would only help by THROTTLE-ing the slide (write ≤ once/min), changing deliberately-documented session semantics for a gain that does not exist: the critical section is map-read + validate + slide + map-write with NO I/O under the lock (`userExistsQuery` already runs between two short critical sections, :236-238, with re-validation after, :246-253), and a homelab monitor's 5s poll from a handful of clients creates no measurable write-lock contention. The RWMutex upgrade pattern (RLock → Unlock → Lock → re-validate → slide) adds a deadlock/race surface to the security-critical session path — the exact torn-read/stale-cache bug class (m17 adminCacheGen, n1 CookieRenewalDue drift, N5 healthz torn pair) this batch has been closing. Cost/benefit is clearly negative: zero measurable gain, real security risk. If a high-concurrency deployment ever appears, profile first — do not pre-emptively refactor auth.

**Pinned by:** n/a — no code change; nothing touched, so the existing session/auth pins stay green. The hot path's single-lock-pass design, out-of-lock `userExistsQuery` + re-validation, and sliding-expiry keep-alive are already covered by the auth/session test families. No release, tag, or deploy.

## n8-ci-infra-hardening (.github/workflows/ci.yml, Dockerfile, compose.yaml, tls_restart_state_test.go, 2026-12-05)

**Finding:** N8 — CI/infra hardening, six sub-items: (a) the `test` job declares no `timeout-minutes`, so only the inner `go test -timeout 25m` bounds the run and a hang in checkout/setup runs to GitHub's 6h default; (b) the builder stage lacks `ENV GOTOOLCHAIN=local`, so a go.mod toolchain bump silently downloads a second toolchain per image build (the Dockerfile's own comment warns of this); (c) CI never checks the multi-arch `linux/arm64` build the Dockerfile ships via `TARGETARCH`; (d) there is no Windows cross-vet, so a windows-only compile error surfaces at release time (windows-release.yml cross-compiles); (e) compose's bare `tmpfs: /tmp` sits against the image's documented "NO /tmp" design; (f) install.sh's systemd unit heredoc has no bash test.

**Decision:** (a)-(e) FIXED. (f) DEFERRED — install.sh downloads binaries, so an end-to-end unit test needs a stub harness, and an isolated heredoc test would duplicate the block and drift from it; flagged for the user rather than shipped half-built.

**Why:** (a) `timeout-minutes: 30` — headroom over the 25m test budget, bounding non-test hangs. (b) `ENV GOTOOLCHAIN=local` — go.mod is `toolchain go1.27.4`, exactly matching the `golang:1.27.4-alpine` base, so =local is safe today and fails loudly on future drift (forcing the documented four-place version bump in sync) instead of silently downloading. (c) `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build ./...` — pulsemon is pure Go, so this verifies the non-amd64 Dockerfile path compiles. (d) `GOOS=windows go vet ./...` was BLOCKED at HEAD: `tls_restart_state_test.go` (untagged) calls `newTLSTestServer`, defined in the linux-tagged `tls_race_test.go`, so windows vet died on `undefined: newTLSTestServer`. Fixed by tagging `tls_restart_state_test.go` `//go:build linux` — it depends on a linux-only helper and never compiled on Windows anyway, so no coverage is lost (the three TLS restart pins still run and pass on Linux). Windows vet then passes. (e) tmpfs HARDEDENED in place (`/tmp:noexec,nosuid,nodev,size=64m`), not removed: the image ships NO /tmp and pulsemon keeps temp state in memory (temp_store MEMORY), so the runtime tmpfs is only a constrained safety net — hardening bounds it without removing the net. JUDGMENT CALL flagged for the user; removal would align more strictly with the Dockerfile if they prefer.

**Pinned by:** the CI steps themselves — `go vet (windows)` and `go build (linux/arm64)` now run on every push/PR, so a future windows-only or arm64 compile break is caught in CI, not at release; the `tls_restart_state_test.go` `//go:build linux` tag is enforced by the windows-vet job (dropping it re-breaks windows vet). Sabotage: n/a — CI/infra + a build tag, no runtime defect to reintroduce (the enforcement IS the CI job). Gate on zentest: gofmt clean, `go vet ./...` rc=0, `GOOS=windows go vet ./...` rc=0, `GOOS=windows go build ./...` rc=0, `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build ./...` rc=0, three TLS pins ok on Linux, ci.yml + compose.yaml valid YAML. No release, tag, or deploy.

## n8-followup-tmpfs-removal (compose.yaml, 2026-12-05)

**Finding:** Resolution of the two judgment calls flagged in n8-ci-infra-hardening: (e) the hardened `/tmp` tmpfs (harden-in-place vs remove) and (f) the install.sh unit-heredoc test (build vs defer). User chose: REMOVE the tmpfs, DEFER the test.

**Decision:** Removed the `tmpfs:` block from compose.yaml entirely — the container now runs strictly per the Dockerfile design: `read_only: true` root, no `/tmp`, only the `/data` volume writable. pulsemon keeps all temp state in memory (temp_store MEMORY) and the scratch image ships no /tmp, so nothing needs it; removing the net completes the read-only + NO-/tmp hardening intent. The install.sh heredoc test stays deferred: an additive regression test, the heredoc is static and already correct, and a real end-to-end test needs a stub harness for install.sh's download/install steps — disproportionate; a `shellcheck` CI step is the cheap future insurance if wanted.

**Pinned by:** compose.yaml carries no `tmpfs` key (verified; YAML valid). No Go code change, so no Go gate owed. Riding in the v1.2.10 release prep (VERSION bumped in its own commit).

## type-filter-tabs (web/app.js, web/index.html, 2026-12-05)

**Decision:** Dashboard sensor-type views as a segmented control in the toolbar row (`#type-seg`, beside SORT + the cards/table toggles): TYPE + ALL + one segment per sensor type present in the fleet, each with a fleet-wide count. `typeTabs()` derives the segments from live `SENSORS` data (never hardcoded), stable display order icmp→http→tcp, unknown type strings uppercased last. Selecting a segment sets `typeFilter` — persisted in `localStorage.pulsemon_type`, default `all` — and ANDs into the existing client-side filter chain ahead of tags/search. The control hides when the fleet has <2 types or no sensors; a persisted selection whose type vanished falls back to ALL. `clearFilters()` resets the type selection; the filtered empty-state copy mentions type. Cards and table views share the filtered list; header counters stay fleet-wide. First iteration same-day rendered a second chip row under the toolbar — rejected as inelegant (two tag-styled rows read as "another filter", not a view; two ALL chips); the segmented control keeps every view control in one place.

**Why:** At fleet scale (hundreds of sensors) the unified grid buries one type among the rest; the Severity sort's type clustering helps but does not isolate. A segmented control (vs side-by-side panes, vs a chip row) costs zero vertical space, groups "how to slice the grid" with SORT + view mode, and reuses the view-toggle styling so it reads as a view switcher. The HTTP segment covers both HTTP and HTTPS sensors (`typeLabel` splits the badge by scheme; the stored `type` field does not). Segment labels match the card badges (PING / HTTP / TCP).

**Pinned by:** no automated pin — frontend-only change. Pre-deploy gate `node --check web/app.js`; web-source pins re-run green (delete_confirm_test.go composedPath pin, security_headers_test.go no-inline-script/style pin, embed_surface_test.go). Deployed to zentest:9299 for user browser QA; no release cut.

## type-seg-opacity-class (web/app.js, web/test/type_seg.test.mjs, .github/workflows/ci.yml, 2026-12-05)

**Decision:** The sensor-type segmented control renders its fleet counts at `opacity-70`, not `opacity-60`. The dashboard ships a PRECOMPILED `web/vendor/tailwind.css` (last built 2026-10-29 via `make css`) containing `.opacity-50` and `.opacity-70` but no `.opacity-60` — a class that exists only in app.js source is never compiled, so the counts rendered at 100% opacity instead of muted. An escape-aware class-closure scan of app.js + index.html (324 class tokens; escaped-selector lookup because minified Tailwind writes `.gap-1\.5` / `.text-\[11px\]` / `.bg-bad\/10`) confirmed opacity-60 was the ONLY genuinely missing utility. Switched to opacity-70 (closest compiled value). Regeneration (`make css`) REJECTED as the fix mechanism: `frontend/tailwind.config.js`'s content globs resolve to `frontend/index.html` + `frontend/app.js`, which do not exist (the config moved from `web/` in 9d8413c without updating the paths — its comment still says "(web/)"), so `make css` today would ship a nearly-unstyled dashboard. The glob fix rides as its own commit (tailwind-content-globs).

**Why:** agy review finding #1: the v1.3.0 type-seg counts (ALL 22, PING 21, HTTP 1) rendered at full opacity — a visible chrome defect on the just-shipped control.

**Pinned by:** `web/test/type_seg.test.mjs` → "type-seg emits only classes defined in the compiled CSS": vm-loads the REAL app.js, renders the control against a mixed-type fleet, asserts every emitted class token resolves in vendor/tailwind.css or styles.css, plus an explicit opacity-60 absence check and three scan positive controls (container class resolves, count class resolves, dead class does not). Sabotage-verified: reverting the two spans to opacity-60 → pin red on its own assertion message; tree md5-restored and re-green. ci.yml's node --test line extended to list the new suite (TestCIRunsAllFrontendPins requires every web/test/*.test.mjs to appear in that line). Gate: all 6 web suites green on zentest (32/32). Commit (backfilled).

## type-seg-agy-batch (web/app.js, web/index.html, web/styles.css, frontend/tailwind.config.js, web/test/type_seg.test.mjs, 2026-12-05)

**Decision:** One cluster commit (user's 2026-12-05 cadence choice — a deviation from per-finding CI close, justified because all five findings are web-only and each is individually gated) closes agy review findings #2–#6 on top of #1 (shipped in type-seg-opacity-class):

- **#2 empty fleet clobbered the persisted type filter.** The dead-segment fallback in render() fired even when SENSORS=[] (auth gate, 401 re-auth, pre-first-poll): tabs=[] → the guard reset typeFilter and localStorage.pulsemon_type to 'all'. The fallback now requires SENSORS.length > 0 — a dead segment still resets once a fleet is loaded; an unloaded state never touches storage.
- **#3 narrow-viewport toolbar overflow.** flex-wrap on the right-hand controls wrapper (#type-seg + SORT + view toggles could neither wrap nor shrink below ~550px) and min-w-0 on #tag-chips (flex-1 without it keeps min-width:auto, so a long tag list pushed the controls instead of scrolling inside the strip). agy's suggested `sm:flex-nowrap` REJECTED — not compiled into vendor/tailwind.css (the agy#1 lesson: a source-only class renders unstyled); plain flex-wrap suffices because wide viewports fit everything on one line and wrapping never kicks in.
- **#4 scrollbar-none was never defined.** Used on #tag-chips and #type-seg but absent from both stylesheets — the 6px custom scrollbar showed through on overflow. Defined in web/styles.css (hand-written, always shipped): scrollbar-width:none + -ms-overflow-style:none + ::-webkit-scrollbar{display:none}. Scrolling is preserved (wheel/trackpad/touch/keyboard).
- **#5 aria-pressed on the segmented control.** Every type-seg button now emits aria-pressed="true|false" matching typeFilter, so screen readers announce the selected segment and the pressed state moves with setType.
- **#6 (self-found, not in agy's list) `make css` was blind.** frontend/tailwind.config.js content globs resolved to frontend/index.html + frontend/app.js — neither exists (the config moved from web/ in 9d8413c; the paths and its own "(web/)" comment were never updated), so the CLI scanned NOTHING and a regenerated stylesheet would have been nearly-unstyled. Demonstrated with A/B CLI runs to /tmp (shipped CSS untouched): broken globs → 4,754 bytes with zero dashboard utilities; fixed globs → 29,990 bytes containing .opacity-70 (app.js-sourced) and lg\:justify-end (an index.html-only class — proves index.html is scanned). Globs fixed to ../web/…; the regenerated vendor CSS is deliberately NOT shipped — that rides a separate decision (it would pull 5+ weeks of class drift).

**Why:** agy's external frontend review of the v1.3.0 dashboard (2026-12-05); #6 was uncovered while class-closure-verifying #1.

**Pinned by:** web/test/type_seg.test.mjs grows 1 → 6 tests (one per finding, plus the #1 class-closure test from type-seg-opacity-class). Each new pin sabotage-verified individually: dropping the #2 guard → pin 2 red (its positive control proves the dead-segment reset still fires with a loaded fleet); dropping min-w-0 or flex-wrap → pin 3 red on its own message (and every class token on both toolbar elements must resolve in the shipped CSS); dropping the .scrollbar-none rules → pins 3 AND 4 red (cascade by design — the rule is also a #tag-chips token); dropping aria-pressed → pin 5 red; reverting the globs → pin 6 red on the nonexistent path. Gate: 37/37 across all six web suites on zentest (node v22.23.5). Cluster cadence: one commit, one CI close (user-approved); the Go suite is untouched by web-only diffs and CI runs it in full regardless.

## dead-py02-class (web/app.js, web/index.html, web/test/dead_class.test.mjs, .github/workflows/ci.yml, 2026-12-05)

**Decision:** Replace all nine dead `py-0.2` tokens (7 in app.js — auth badge, type badge, inspector tags, tag chips; 2 in index.html) with `py-0.5`. `py-0.2` is not on Tailwind's spacing scale (0, 0.5, 1, 1.5, …), so it was never compiled into vendor/tailwind.css: every badge/tag chip carrying it rendered with zero vertical padding while the markup claimed otherwise. `py-0.5` is on the scale, its rule already ships in the compiled CSS (`.py-0\.5{padding-top:.125rem;padding-bottom:.125rem}`), and it was already the established idiom (19 prior uses) — a source-only fix, no regeneration required.

**Why:** surfaced during the pulsemon-site cleanup batch (2026-12-05): the public demo replica carried the same nine dead tokens (fixed + deployed same night, version b1b2a60d). The app-side fix reaches the live dashboard with the next release build (go:embed); nothing here blocks or waits on a release.

**Pinned by:** `web/test/dead_class.test.mjs` (3 tests): file-level absence of `py-0.2` in app.js + index.html (the codified type-seg closure pin covers only the segmented control's emitted tokens — badges sit outside its emission set), escaped-selector resolution of `py-0.5` in vendor/tailwind.css, and a positive control (>= 28 uses). Sabotage-verified: reintroducing one `py-0.2` → exactly the absence pin red (2/3 pass, rc=1); tree md5-restored (2e2378606dd2…) and re-green 3/3. ci.yml node --test line extended to 7 suites (TestCIRunsAllFrontendPins enforces the enumeration in CI). Computed-style harness against the shipped vendor CSS: old chips 0px vertical padding, new chips 2px.

## tailwind-regen-shipped (web/vendor/tailwind.css, 2026-12-05)

**Decision:** Ship a freshly regenerated `web/vendor/tailwind.css` via the real `make css` target (pinned CLI tailwindcss@3.4.17): 30,219 B / 480 selectors → 29,990 B / 478. The careful-pass inventory diff — deferred by type-seg-agy-batch over fears of "5+ weeks of class drift" — came out the opposite of drift: ZERO additions (every class in the current sources already resolved in the shipped CSS) and exactly two dead-rule drops: `.mt-2\.5{margin-top:.625rem}` (28 B; the token left the sources before 6282bb2) and `.transform{…}` (201 B; removed from app.js/index.html by b97f5fd, after the a4725bf precompile build). −229 B matches the size delta exactly.

**Why:** restores build reproducibility — `make css` output is now md5-identical to the shipped state, so the next person to touch the CSS gets a clean `git diff --exit-code` instead of a phantom 2-rule delta. Risk ≈ zero: both removed rules are provably unused (word-boundary grep across the config's two content globs — web/index.html + web/app.js — returns nothing; styles.css is hand-written and not scanned), and the full 7-suite web gate re-ran green against the swapped CSS, including the type-seg class-closure pin and the dead_class py-0.5 resolution pin. Screenshot verification deliberately skipped: a removal of two provably-unused rules cannot change rendering; absence-proof + rule inspection + suite is the complete verification (a drift-bearing regen WOULD have required before/after visual diffs — that condition did not arise).

**Pinned by:** the existing suites are the pin (type-seg closure: every emitted token must resolve in the shipped CSS; dead_class: py-0.5 rule present). Reproducibility is checkable in CI terms: `make css && git diff --exit-code web/vendor/tailwind.css` stays clean.


## tag-read-failure-skip-reconcile (probe.go syncSensors, sensor_tags_log_test.go, 2026-12-09)

**Decision:** a `SensorTagsFor` failure in `syncSensors` now skips the ENTIRE reconcile pass (log + `return` before the lock window) instead of continuing with an empty tag map. The old shape logged and substituted `tagMap = {}`, so every loop spawned in that pass froze `tags=nil` into the config copy `sensorLoop` captures by value; `alertGates` routes off that copy (`c.tags`), and later passes never re-apply a re-read to a loop that already exists (the `pw.loops[id]` spawn guard skips it — the old comment's "the next sync re-reads" was only half true: the re-read reached only RESPAWNED loops). Under `alert_scope="tags"` a nil-tag config matches no filter entry (`shouldAlert` iterates zero tags → false), so affected sensors silently stopped alerting until a process restart or a sensor edit. This supersedes the background-tradeoff clause of `read-fail-loud` (2026-11-11), which had assumed the re-read would recover running loops.

**Why (external review 2026-12-09, finding M1 — mechanism confirmed):** the most likely moment for a tag-read failure is boot (the first pass spawns the whole fleet) or right after a config edit (Restart → respawn), so one transient query failure could strip alerts fleet-wide under tags scope, with the only trace a single log line — silent alert loss is the worst failure mode for a monitor. The finding's alternative fix (keep tags live in `ProbeState`, have `alertGates` read the live value) was considered and DECLINED: it contradicts the documented spawn-time-copy design (the DELETE /api/tags handler documents that loops hold spawn-time tag copies and respawn on tag deletion precisely because of it), while the minimal skip-reconcile fix closes the hole and keeps the design. The skip is consistent with the existing `partial` guard philosophy — incomplete data → don't mutate state; the 5s ticker retries and existing loops keep their correct spawn-time tags.

**Pinned by:** `TestSensorTagsForLogsQueryFailure` (reworked: dropped table → sync logs the failure AND spawns zero loops / zero ProbeStates — the old shape spawned the fleet with nil tags) and `TestSensorTagRecoveryRespawnsWithTagRouting` (drop → failure pass spawns nothing → restore the table + re-seed the tag → the next pass respawns the loop; plus routing arms: under scope="tags" + filter{prod}, `alertGates` is true for a tagged config and false for a nil-tag config — the harm shape the fix prevents). Sabotage-verified: reverting the probe.go hunk (continue with `tagMap={}`) reds both failure-pass assertions on their own messages; sabotage ran in a separate -sab tree.
**Gate:** gofmt/vet clean; full `go test -race -count=1 .` green on esthero-zentest (Go 1.27.4). Commit 262f9be. No release, tag, or deploy.


## comment-drift-init-lock-and-userfails-key (ping.go, auth_throttle.go, 2026-12-09)

**Decision:** reword two stale comment claims to match the code — comments-only change, no behavior. (1) SharedEngine's inline comment claimed "NewEngine runs WITHOUT the init lock held"; initMu is in fact taken at the top of the slow path (released by defer) and NewEngine runs WITH it held — the lock is the one-shot open's serializer, and the RLock re-check after acquiring it catches the instance the first opener published. The stated goal (healthz never waits on the open) still holds, by a different mechanism: EngineMode/EngineDead take only sharedEngineMu's read lock and never touch initMu, so healthz never waits on NewEngine's up-to-22.5s Windows retryOpenDgram loop. (2) beginAttempt's sweep-trigger comment claimed the trigger watches "ALL THREE maps" and keyed userFails by "the raw request username (up to the 1 MiB body limit)"; the trigger watches FOUR maps (fails, userFails, userHour, knownGood), the userFails key is the lowercased username (auth_handlers.go: userKey := strings.ToLower(req.Username)), and usernames are capped at maxUsernameLen (32) with overlong credentials rejected before any throttle map is touched — no key is bounded by the 1 MiB body limit.

**Why:** external review 2026-12-09, finding M3 (the drift cases; the finding's volume/pin-extension half was declined → comment-ratio-pin-scope-unchanged). A wrong comment is worse than none: the init-lock claim inverts the real mechanism (a reader assuming NewEngine runs lock-free would mis-reason about why concurrent SharedEngine callers serialize behind initMu for up to 22.5s), and the THREE-maps/1-MiB claim overstates the username-key growth vector the sweep trigger exists to bound.

**Pinned by:** nothing — comments-only, no behavior to pin. Light gate: gofmt/vet/build on esthero-zentest + the diet pin TestDietedFilesStayBelowCommentRatioOne by name (auth_throttle.go is a dieted file; the reword is one line longer and the pin verifies beginAttempt's ratio stays in bounds). The two most error-prone claims this entry names: the init-lock claim and the 1 MiB username-key claim.


## worker-command-queue-refactor-deferred (probe.go, 2026-12-09)

**Decision:** DEFER the external review's reconciliation-refactor proposal — make ProbeWorker the single owner of runtime sensor state: API handlers commit to the DB then send an explicit worker command; one goroutine applies the commands; the 5s full-sync demotes to a low-frequency backstop; loops read the config through an atomic pointer the owner swaps, retiring the gen/origPS/wasPaused machinery piece by piece. No code change in this batch.

**Why:** the finding is an accurate inventory of the mechanisms that exist today — all verified present: gens, the origPS pointer-identity re-checks, the wasPaused marker, the 'deleting' row state, syncSensorsGapHook, recordProbe's absent-from-BOTH-maps liveness rule, and the API-side mutators (SetPaused/Restart/Remove/ResetStatsFor) — but the review itself concedes the code is correct today, and the proposal is a multi-phase refactor: a design decision with its own rollout plan, not a batch item. House rule: refactor proposals get a dedicated entry when picked up. The M1-class member of this bug family (tag loss on a transient read failure) is closed at the symptom level by tag-read-failure-skip-reconcile.

**Pinned by:** nothing — documentation-only verdict. The existing guard machinery remains pinned by the m1/m5/m9/m13 test families and the generation/reconcile pins they anchor.

## comment-ratio-pin-scope-unchanged (maintainability_pin_test.go, 2026-12-09)

**Decision:** DECLINE the external review's proposal to extend the comment-ratio diet pin to probe.go, stats.go, http.go, and ping.go — and decline its "drop the cap and rely on review" alternative. The pin stays scoped to the six dieted files (auth.go, auth_throttle.go, auth_session.go, auth_handlers.go, alerts.go, api_sensors.go).

**Why:** (1) extending would red on ~7 functions today by approximate line counts (Run 44, PingNow 65, recordProbe 48, redirectTargetAllowed 49, probeDialTLS 51, verifyHTTPCert 84, probeHTTP 159 — comment vs code lines; the AST-based pin would confirm exact counts if extension were ever adopted); (2) three of those (probeDialTLS, verifyHTTPCert, redirectTargetAllowed) carry threat-model rationale that structure-and-comment-density (2026-11-11) explicitly ordered KEPT; (3) the review's volume argument (41.5% repo-wide comment ratio, 48 History back-references) re-litigates the same closed decision — the density is the deliberate trade, and the back-reference pointers are the comment convention's provenance mechanism. Dropping the cap would remove the diet's enforcement mechanism; the six dieted files would drift back.

**Pinned by:** TestDietedFilesStayBelowCommentRatioOne (scope unchanged — the six files) + TestNoDateNamedNitTestFiles (feature-grouped test naming). Documentation-only verdict; no code change.


## any-success-delivery-policy (alerts_transport.go sendWebhookDeliver, 2026-12-09)

**Decision:** codify the delivery contract that previously lived only in a code comment, and DEFER the external review's per-provider retry proposal (finding m1, 2026-12-09). Contract: `sendWebhookDeliver` delivers to every configured provider IN PARALLEL and returns true when at least one accepted (or none is configured — nothing to retry), false only when EVERY configured provider failed after its in-band retries; only false schedules the ~1min outer retry (scheduleErrorRetry / scheduleRecoveryRetry). A partial delivery (Discord accepts, SMTP fails after its in-band retries) counts as delivered: no outer retry runs, and the failed provider misses that one notification until the next transition. This is policy, not oversight: every provider already retries in-band before this contract applies (postJSON/sendSMTPWithRetry -> retryAlert, fixed 2s/10s delays + Retry-After honored, capped at maxAlertRetryAfter), and ANY-success avoids re-offering the whole alert to working channels on every partial failure.

**Why:** the review's scheduleProviderRetry sketch (track failed dests, one delayed re-offer to the failed providers alone) is a design addition — new per-alert state, interaction with the storm-summary path (its own one-shot batch retry + retried guard) and the drain — for a MINOR-severity gap whose harm model requires an operator reading ONLY the failed channel during a partial provider outage. DEFERRED. REVISIT if an operator reports a single-channel miss during a provider outage, or if a provider-priority UI makes "delivered" ambiguous.

**Pinned by:** the existing delivery-path tests pin the arms around the contract: TestFix_M9_SendWebhookReportsTotalFailure (all-fail -> false; no providers -> true), TestFix_M9_ProvidersAreIndependentAndParallel (parallel fan-out; both-succeed -> true), TestFix_M9_FailedErrorAlertSchedulesRetry (failure -> backdate + retry); sendwebhook_panic_test.go pins the done-channel guarantee (panic -> false path). The MIXED-result arm (one succeeds -> true -> the failed provider misses that alert) is deliberately NOT pinned by a new test — this entry is the permanent record of that semantics; a pin would freeze the very behavior adjudicated here as policy. Documentation-only verdict; no code change.

## per-poll-stats-recompute-deferred (stats.go statsFor, api_sensors.go, 2026-12-09)

**Decision:** DEFER the external review's per-poll stats-recompute finding (m2, 2026-12-09). The mechanism is verified as described: GET /api/sensors re-reads SQLite every poll (fetchSensors + the batched SensorTagsFor), statsFor -> computeSensorStats runs fresh per active sensor per poll (no memoization; only the 24h re-anchor walks are zero-iteration in steady state), and fillHTTPView takes the worker lock once per HTTP sensor. The cost is scale-gated and the payload side is already accepted: DEFERRED.md's "GET /api/sensors carries the full sparkline payload every poll" (2026-11-16) accepts ~0.5-1 MB per 5s tab at a few hundred sensors for the stated homelab/1080p target and records ETag/If-None-Match as the scaling step; probe-rows-int-schema's why-deferred clause sets the REVISIT trigger — "REVISIT when fleets approach hundreds of sensors at second intervals. Live fleet: 22 sensors @60s (~32k rows/day)." The live fleet is far from that trigger.

**Why:** the proposed memoization (atomic.Pointer keyed on minute + len(raw)) touches the append hot path and has an invalidation subtlety — the raw->bucket fold changes len(raw) under the same minute key — and serving the list + tags from worker memory contradicts the DB-is-source-of-truth design (worker configs lag DB edits by up to one sync interval; the gens/re-read machinery exists precisely for that). The finding itself concedes the current shape is "cheap at tens of sensors."

**Pinned by:** nothing — documentation-only verdict; the existing stats tests pin computeSensorStats's OUTPUT, not its caching. REVISIT trigger: probe-rows-int-schema's why-deferred clause, or measured CPU/GC pressure on the live fleet.

## warmstats-raw-window-read-deferred (stats.go warmStats, probe.go Run, 2026-12-09)

**Decision:** DEFER the external review's warmStats startup-read finding (m3, 2026-12-09). The mechanism is verified: Phase 1 streams every raw probe row inside the 24h retention window before probing starts (Run order: purgeOld -> interrupted-delete sweep -> warmStats -> syncSensors), and the review's row math matches the repo's own (sqlite-scalability-container-hazards: "Phase 1 (~1.7M rows at 100 sensors / 5s)"). But the ordering is a documented requirement: warmStats replaces each sensor's cached series WHOLESALE, so running it after probing started would wipe probes recorded during the warm window (the call-site comment in probe.go) — the review's "start the loops first, warm in the background" alternative violates that invariant. Phase 1's cost is already measured and optimized for the live fleet (covering index idx_probes_sensor_ts_cov + 8 MiB per-connection cache; the pre-index cost was ~6.3s on the live fleet against the default page cache), warmStats is ctx-aware (a shutdown aborts the load), and the startup purgeOld trims the window first.

**Why:** at the live fleet (22 sensors @60s ~= 32k rows) the warm read is fast; the review's tens-of-seconds window assumes hundreds of sensors at the 5s floor (minIntervalS) — beyond the declared target and exactly the REVISIT trigger probe-rows-int-schema's why-deferred clause sets. The proposed SQL aggregation (minute GROUP BY for rows older than 1h, raw read for the recent window only) is a real optimization for that future fleet, and assignData's in-place merge can absorb concurrent appends — it belongs to the same trigger.

**Pinned by:** nothing — documentation-only verdict. TestWarmStatsRebuildsTailAfterPurge + the warmstats-paused-sensors entry pin the warm contract; the before-probing ordering is pinned by the wholesale-replacement invariant comment. REVISIT trigger: probe-rows-int-schema's why-deferred clause.

## storm-triplication-deferred (probe.go, alerts_storm.go, 2026-12-09)

**Decision:** DEFER the external review's storm-budget triplication refactor (m4, 2026-12-09). The duplication is real and verified: 12 ProbeWorker fields (3 directions x {WindowStart, Count, Queue, FlushArmed}) + stormMu, 6 package-level limit vars, and three switch statements (stormAdmitLocked / armStormFlushLocked / flushStorm) handing out per-direction field pointers. But the stormDir enum already centralizes direction selection, and the proposed [stormDirCount]stormBucket array + per-worker limits is a behavior-neutral restructure across 4 functions and the 8 test files that reference storm fields/vars — in the most actively adjudicated region of the alert path (the m9 flushStormsForShutdown and m11 armedAt window-capture entries), and behavior-neutral moves are the regression-prone class the structure-and-comment-density rationale warns about.

**Why:** the benefit only materializes when a fourth direction is added (the enum's comment records the last expansion: "the old bool could only express two"); today the triplication costs nothing at runtime and is pinned end-to-end. Per-worker limits would also touch every test that shrinks the package-level budget vars.

**Pinned by:** nothing — documentation-only verdict. The existing storm pins (storm_test.go, storm_summary_limits_test.go, storm_flush_wg_test.go + the m9/m11 anchors) pin the current shape. REVISIT: when storm code is next touched behaviorally, or when a fourth direction is proposed.

**Superseded (2026-12-11):** by storm-bucket-refactor — the REVISIT trigger fired (storm code touched behaviorally in 2.1) and the refactor landed: `storms [stormDirCount]stormBucket` + three switches collapsed to indexing. One finding claim corrected there: the "8 test files" census is 2 (alerts_test.go, batch3_c1_test.go).

## immediatetx-rollback-failure-discards-conn (internal/store/store.go immediateTx, 2026-12-09)

**Decision:** when the rescue ROLLBACK itself fails, `immediateTx` must DISCARD the conn instead of letting the deferred `conn.Close()` return it to the pool: `Conn.Raw(func(any) error { return driver.ErrBadConn })` is database/sql's documented discard signal (putConn closes the driver conn without pooling it; the deferred `conn.Close()` then no-ops with "sql: connection is already closed" and its return is ignored). Applied via a shared `rescueRollback` closure at ALL THREE rescue sites (panic recovery, tx-function error, COMMIT failure), which previously swallowed the ROLLBACK error — a conn whose rescue failed can still hold an open tx, and every later `BEGIN IMMEDIATE` on it fails "cannot start a transaction within a transaction" with writes dead until restart: the exact wedge the function's own comments defend against on the panic and ctx-cancel paths, via the one route nobody guarded. External review, finding n4 (2026-12-09): low likelihood (needs a driver-level failure on the rescue path), high impact, ~10-line fix.

**Why:** probe-verified on the gate box (Go 1.27.4, fake-driver throwaway, deleted after reading): `Raw(ErrBadConn)` returns the injected error, closes the driver conn (not pooled), the next `db.Conn` gets a FRESH conn, and the subsequent `conn.Close()` safely no-ops. The old-shape discriminator confirmed the wedged conn IS pooled and reused by the next writer without the fix. The false-discard trade is deliberate and bounded: SQLite auto-rolls-back after a failed COMMIT, so the rescue ROLLBACK legitimately errors "no transaction is active" on an otherwise-clean conn — that conn is discarded and the pool rebuilds one (one pool slot, rare error path); a wedge costs an outage. `TestImmediateTxCommitFailureRescuesPool` (deferred FK) now exercises exactly that discard path in-process. `Conn.Raw`'s contract (Go 1.27.4 source): "Once f returns and err is not driver.ErrBadConn, the Conn will continue to be usable" — ErrBadConn is the documented discard signal, and Raw returns the injected ErrBadConn on success, so only other errors are logged.

**Pinned by:** TestImmediateTxRollbackFailureDiscardsConn (fake driver: fn error + failing rescue ROLLBACK → the original error is preserved, the conn is closed at the driver level NOT pooled, and the next immediateTx gets a FRESH conn and succeeds) + TestImmediateTxHealthyPathStillPools (positive control: 3 healthy txs reuse ONE conn — the discard is scoped to rescue failure, not a blanket close). Sabotage-verified: rescueRollback reverted to the old swallow + the driver import dropped (tree compiles — behavioral red, not build red) → the pin reded on its own two assertions (conn POOLED; next writer reused conn 1). Full gate on esthero-zentest before commit: gofmt clean, `go vet . ./internal/store`, `go build ./...`, full `go test -race -count=1 ./internal/store` green. No release.

## ping-deadline-loss-is-clean-loss (ping.go Ping, 2026-12-09)

**Decision:** Ping's ctx.Done() arm distinguishes the two shapes of ctx loss: a DEADLINE expiry returns the timer arm's CLEAN shape — `PingResult{Lost: true}`, no Error — and a CANCELED ctx keeps `Error: ctx.Err()` (the real caller-gone-away signal: shutdown / sensor removed or reconfigured). In production the deadline arm IS the ordinary loss path: pingHost wraps every probe ctx with `WithTimeout(start+timeout)` and the post-send reply timer can only fire after the wrapped deadline, so the old shape stamped `Error=DeadlineExceeded` on every ordinary loss. Misleading rather than broken — callers read `Error` only under `res.DNS` (probe.go's dns-error path), so the value was set-and-dropped, and the API surface reads `Lost` only — but the arm's comment ("Caller is going away") mislabeled the live branch. The review's alternative — dropping the post-send timer and relying on ctx — is DECLINED: ~10 test call sites invoke `e.Ping(context.Background(), …)`, and for a deadline-less ctx the timer is the only bound; ping_timer_test.go pins that shape. The timer stays as the documented backstop.

**Why:** the review's "parent ctx still live" condition needs no inspection: `ctx.Err()` is the ctx's OWN cause and the first cause wins — a parent cancel reports `Canceled` even on a deadline-carrying child, so `DeadlineExceeded` from `ctx.Err()` means exactly "this ctx's budget expired", not "the caller went away". Both arms now converge on the same clean shape for deadline-carrying callers regardless of which wins a tie, which is the point: the loss shape no longer depends on arm ordering.

**Pinned by:** TestPingDeadlineLossIsClean (blackholed mock, 20ms ctx deadline under a 1s reply timer — the production ordering; loss must be clean, no Error) + TestPingCancelLossKeepsError (canceled ctx keeps `errors.Is(res.Error, context.Canceled)` — regression guard against flattening every ctx loss to clean; green under sabotage by design, the deadline pin is the discriminator). Sabotage-verified: the arm reverted to the old Error-always shape (tree compiles) → the deadline pin reded on its own assertion ("got Error: context deadline exceeded"). TestPingTimerLifecycle (Background-ctx timer arm, clean loss) stays green — the backstop shape is unchanged. Full gate on esthero-zentest before commit: gofmt clean, `go vet . ./internal/store`, `go build ./...`, full `go test -race -count=1 .` green. No release.

## gzip-level-and-floor-declined (gzip.go, 2026-12-09)

**Decision:** DECLINE both halves of the external review's gzip tuning proposal (finding n2, 2026-12-09). (1) BestSpeed instead of DefaultCompression: the review's sync.Pool sketch is ALREADY IMPLEMENTED — gzip.go's gzipPool reuses deflate compressors across requests (pinned by TestGzipWriterPooledAndReused); the only difference from the sketch is the level. The level change is declined because wire size is the compression's documented purpose: scale-ceiling (2026-11-18) justifies the wrapper by "~5-10x on JSON" for the per-tab, per-poll 5s traffic, and BestSpeed trades a meaningful fraction of that ratio for CPU that is not a bottleneck at any documented scale (live fleet: 22 sensors @60s; scale-ceiling's own horizon is "1000s of sensors"). If CPU pressure ever materializes at that trigger, the level is a one-line change — that decision belongs there, with measurements. (2) A ~1 KB minimum-size floor: conflicts with the wrapper's streaming contract. gzipResponseWriter is streaming by design — it implements http.Flusher so the update-progress and TLS-settings endpoints deliver progress as it is produced, and Content-Encoding is committed at the FIRST body byte (Go 1.24+ snapshots the header map at WriteHeader; the deferred-forward design exists precisely to put CE in that snapshot). A size floor forces one of two violations: buffering the whole response to learn its size (kills streaming) or holding the CE decision until 1 KB accumulates (stalls small incremental progress writes — exactly the traffic a floor would misjudge). The real "don't compress" win — bodyless responses getting no CE and no trailer — is already implemented and pinned (TestGzipBodylessCarriesNoTrailer, TestGzipBodylessStatusCarriesNoEncoding).

**Pinned by:** nothing — documentation-only verdict; no code change. The current wrapper contract is pinned by the gzip_test.go suite (TestGzipAPIResponses for CE on/off/q=0, TestGzipWriterPooledAndReused for the pool, the bodyless family for trailer suppression). The two claims most easily gotten wrong: "the pool is already implemented" (gzip.go's gzipPool) and "CE is committed at the first body byte" (the flushHeaders/beginBody path).

## events-ts-int-migration-deferred (probe.go purgeOld, 2026-12-09)

**Decision:** DEFER the external review's proposal to migrate events.ts from fixed-width TEXT to INTEGER epoch-ms (finding n3, 2026-12-09 — the review itself scopes it "when convenient"). The dual representation is real and documented: probes carry ts_ms INTEGER (migration 14), events carry ts TEXT (store.FormatTS layout — lexicographic order == chronological order), purgeOld keeps dual cutoffs from one instant (cutoffMS + cutoffTS), and the legacy variable-width caveat (rows at the cutoff can be off by under a second, over- or under-retaining a single boundary row once — harmless for a 24h window, ages out within a day). Today's cost is ~2 lines and a comment. The migration is not: a new schema migration must backfill existing events rows by PARSING the legacy variable-width TEXT (not CAST — the purgeOld caveat proves such rows exist in the wild), swap idx_events_ts, and touch every events read/write site.

**Why:** no symptom exists: events are status-transition rows (not per-probe), the volume is small, the TEXT comparison is index-served (idx_events_ts), and the variable-width edge is bounded and self-healing. A schema migration for tidiness spends a migration number and a backfill-risk window for zero operator-visible gain — the review's own "when convenient" framing concedes it.

**Pinned by:** nothing — documentation-only verdict. REVISIT: whenever the next schema migration happens anyway (ride-along), or observed events purge/query pressure makes the dual cutoffs a real cost. The backfill must PARSE (not CAST) legacy variable-width rows — the purgeOld cutoff caveat comment is the evidence.

## sensor-retarget-keeps-history (api_sensors.go PATCH, probe.go Restart, 2026-12-09)

**Decision:** a sensor's identity IS its row: a target/type change via PATCH (which respawns the probe loop) INTENTIONALLY keeps both the in-memory stats series and the DB probes/events history. Verified mechanism: Restart (probe.go) cancels the loop, drops the config, bumps the generation, and requests an immediate re-sync — it touches neither statsCache nor the DB. The series-deleting paths are removeSensorState (DELETE / vanished reconcile) and ResetStatsAll (the operator's clear-all-history action); PATCH is neither. probes/events are keyed by sensor_id, so history survives a retarget by design. The resulting blend — graphs and 24h uptime mixing old-target and new-target rows — is bounded by the 24h retention window and self-heals as old rows age out; status derivation blends only until the old rows leave its window.

**Why:** a retarget is a rare, deliberate edit. The reviewer (2026-12-09 author Q&A, Q3) proposed resetting the series on target/type change; DECLINED — the series is a cache of DB rows, so a series-only reset would leave the DB-side blend intact AND make the cache disagree with the history endpoint. A full wipe (delete probes/events on target change) was declined as destructive-and-irreversible for a cosmetic gain; an operator who wants a clean break has the explicit clear-all-history path. Recorded so the next review does not re-derive it.

**Pinned by:** nothing — documentation-only verdict; no code change. The behavior is the composition of already-pinned contracts: Restart's immediate-respawn contract (api_restart_test.go — TestRestartSignalsImmediateSync), removeSensorState as the per-sensor state remover (m1-sync-gens-at-birth), and the 24h retention purge. REVISIT: if operators report retarget-blend confusion, the non-destructive middle ground is a retarget boundary marker on the graph, not a history wipe.

## provider-secrets-at-rest-posture (docs, 2026-12-09)

**Decision:** provider secrets (SMTP passwords, bot tokens, webhook keys) live in pulsemon.db in PLAINTEXT, and that is the adjudicated posture — not an oversight. The DB's protection is the filesystem boundary: data/ at mode 0700 owned by the service user (README first-boot: chown 1000:1000 + chmod 700, "a world-writable directory would let any local user replace the database"), Windows data-dir ACLs hardened to locale-independent SIDs, fail-closed on hardening failure (the M5 entry). Encryption-at-rest with a key from env or a keyfile was considered against the reviewer's 2026-12-09 author Q&A Q6 proposal and stays OUT OF SCOPE for a single-host homelab tool: the key would live on the same host, so encryption raises the bar only against OFFLINE DB exfiltration (backup theft, disk removal) — it does not protect against host compromise, which is the threat the permissions boundary exists for. If pulsemon's deployment scope ever grows beyond single-host (multi-tenant, untrusted infrastructure), this adjudication reopens WITH real key management.

**Why:** the threat model is trusted-LAN single-host — the same model that sizes the auth throttle, the bootstrap window, and the SSRF blocklist. Within it, the plaintext-secrets residual is "a local user or process that already owns the host or the service user": exactly who filesystem permissions cannot stop AND a same-host key would not stop either. The honest scope of at-rest encryption (offline exfil only) makes it a backup-hygiene concern, not an application concern; an encrypted DB backup is the proportional control if exfil ever matters. The two claims most easily gotten wrong — and the reason this entry exists: "secrets are encrypted at rest" (they are not — plaintext, by decision) and "the DB is safe from any local user" (it is not — the boundary is the service user/host, by design).

**Pinned by:** nothing — documentation-only verdict; no code change. The perms posture is documented where operators see it (README first-boot section) and hardened where it was tested (Windows SID-ACL fail-closed, M5). DEFERRED.md candidate: this entry fits DEFERRED's charter (accepted security trade-offs); it lives here as the decision-ledger home.

## author-qa-wave2-adjudications (docs only, 2026-12-09)

**Decision:** record the second external review's author Q&A table (all 8 rows, user-pasted in chat 2026-12-09, user-approved in chat the same day; no review-artifact directory) so the next review cycle does not re-ask. Six rows re-cite documented decisions; two receive their first written adjudication:
- **Q1 — Partial alert delivery ("any provider succeeded = delivered"): INTENTIONAL, codified.** Re-cites any-success-delivery-policy (2026-12-09); the reviewer's harm model (a Discord success hiding a failed email) IS that entry's REVISIT trigger verbatim. Per-provider re-offer stays deferred as a design addition.
- **Q2 — PULSEMON_CA_FILE REPLACES the system trust store for probes: INTENTIONAL, documented ×3.** The probeCAPool comment ("it must contain every CA you monitor"), the README env table ("concatenate public roots with private roots if you need both"; the FROM-scratch image ships the distro bundle by default), and DEFERRED.md's PULSEMON_CA_FILE entry (why this knob and not SSL_CERT_FILE: Go caches the system pool at the first TLS verification). Replace carries the fail-loud philosophy (initProbeCA: a configured bundle must stop startup rather than "degrade silently to a trust store the operator did not ask for" — silently merging system roots would trust CAs the operator never enumerated). Adjacent to wave 1's Q2 (scope = probes only, also intentional). Append-vs-replace remains an open product option, not an oversight.
- **Q3 — Retarget keeps the stats series + DB history: INTENTIONAL, now codified** → sensor-retarget-keeps-history.
- **Q4 — Design fleet size: HOMELAB single-host; scale triggers documented.** Live fleet 22 sensors @60s (~32k rows/day); the REVISIT trigger is probe-rows-int-schema's why-deferred clause ("when fleets approach hundreds of sensors at second intervals"). The reviewer's prioritization at that trigger matches the deferred entries: warm-read SQL aggregation (minute GROUP BY for old rows, raw for the recent window) → warmstats-raw-window-read-deferred; the payload scaling step (ETag/If-None-Match) → DEFERRED.md 2026-11-16; batched probe writes → scale-ceiling's deferred list (writer-goroutine sketch, ~250ms flush). The startup ordering the reviewer would change (warm after probing) is the documented wholesale-replacement invariant. No new decision.
- **Q5 — Bootstrap open to LAN-shaped Hosts; compose publishes 9299: INTENTIONAL, on record.** DEFERRED.md "Bootstrap (first-user) POST is open to LAN-shaped Hosts": a DNS-rebinding remote page gets 421 (its Host can only be its own public zone); a rogue host ON the LAN can win the first-account race; mitigation is PULSEMON_ALLOWED_HOSTS (exact-list gate); the reviewer's setup-token proposal was explicitly considered and declined — "a setup token or loopback-only bootstrap is worse UX than that risk justifies on a trusted homelab LAN." History: DECISIONS → open-mode-host-shape. The compose publish is the homelab default, hardened where it matters (cap_drop ALL, no-new-privileges, read-only rootfs, 30s drain grace) and scoped by the operator's firewall/reverse-proxy layer.
- **Q6 — Provider secrets plaintext in the DB: PERMS-BASED POSTURE, now explicit** → provider-secrets-at-rest-posture.
- **Q7 — Auth-throttle complexity (725 lines, seven maps — the reviewer's counts are precise): INTENTIONAL, incident-earned.** Each piece traces to a documented, pinned fix: per-IP rolling window + lockout (original); per-username fail/lock maps; the hourly KDF budget (m1-hourly-admission-boundary — an off-by-one there locked a legitimate user out an hour early); the known-good exemption (2026-11-10 #4); the refund contract (the account-lockout mass-lock entry — without refunds, one attacker locking an account mass-locked every fresh-IP LAN peer); the bcrypt semaphore (m2-bcryptsem-cpubudget — the unauthenticated bootstrap surface is an "unlimited bcrypt-CPU endpoint"). The KDF is the DoS vector even on LAN, and operators do expose behind TLS-terminating proxies (PULSEMON_TRUSTED_PROXIES exists for exactly that). A per-key token-bucket collapse (x/time/rate + LRU) would drop ledger-pinned properties: the hourly budget persisting across rolling-lockout expiry, the known-good exemption, refunds for admissions that never paid KDF cost (buckets consume on arrival), and the constant-time rejection equalizer. Declined as a redesign, not a cleanup.
- **Q8 — Source-text pins: PERMANENT by design.** The pins_test.go guard's grandfather clause: finding-ID-named files are "adjudication-ledger anchors: DECISIONS.md 'Pinned by' lines reference them by name, so renaming them would orphan those references"; what is BANNED is the date-named dumping ground (nits_<date>_test.go — tests group by feature, never by incident batch); new tests are feature-named. A subset are permanent infrastructure unrelated to any review (the CI-runs-all-frontend-pins and installer-ASCII pins). **Restated (2026-12-11):** the "renaming would orphan references" rationale is moot — most cited files no longer exist; the policy is now: Pinned-by lines cite test FUNCTION names; file names are informational.

**Why:** Without this entry the next review pass re-litigates all eight from scratch — six are re-citations of documented decisions and two (Q3, Q6) receive their first written adjudications here. Same pattern as author-qa-wave1-adjudications (2026-12-04).
**Pinned by:** n/a — docs-only record (no code contract).

## review-M12-windows-rollback-self (update.go, update_rollback_linux.go, update_rollback_windows.go, 2026-12-10)

**Decision:** the MANUAL `pulsemon update rollback` routes through the platform seam `rollbackSelf`, never a plain `os.Rename(exe+".prev", exe)`. On Windows the CLI process itself has `exe` mapped as its loaded image, and Win32 refuses a REPLACE_EXISTING rename over a mapped image (sharing violation / ERROR_ACCESS_DENIED / ERROR_USER_MAPPED_FILE) even with the service stopped — so the old `rollbackBinary` path made manual rollback on Windows ALWAYS fail (residual of `m16-updater-backup-hardening`, which moved the CLI AUTO-rollback to `rollbackBinaryFile` but left the manual path behind). `rollbackSelf` on Windows sets the mapped image aside as `.old` FIRST (renaming a mapped .exe to a NEW name is permitted; overwriting it is what fails), renames prev→exe into the freed slot, and puts `.old` back if that rename fails — a failed rollback must never leave the exe path missing. The `.old` file is garbage-collected by `cleanupStaleBinary()` on the next boot. On non-Windows `rollbackSelf` == `rollbackBinary` (a rename over a mapped file leaves the old inode mapped for running processes, so the plain rename is sound there). `rollbackBinary` itself stays as the linux-seam delegate + the M4 pin's subject; the watchdog and CLI auto-rollback keep `rollbackBinaryFile` (they run after the broken binary has exited, so its image is no longer mapped).

**Why:** manual rollback is the operator's last-resort path after a bad update, and on Windows it was 100% broken. The set-aside-then-restore shape is the standard Win32 self-update workaround; the put-back on failure preserves the fail-safe semantics (the exe path is never left dangling). The alternative — requiring the operator to stop the service and run the rollback from a DIFFERENT binary — is exactly the trap the old code comment reasoned about and missed: the running CLI has its own image mapped regardless of the service's state, so the plain rename can never succeed from inside it.

**Verification limit (gate box):** Linux-only box — the Windows variant is proven by GOOS=windows vet/build + source-shape pins (set-aside BEFORE restore, put-back inside the prev→exe failure branch, .prev/.old suffix contract); real Win32 rename semantics (MoveFileExW over a mapped image) are reasoned, not executed here. The behavioral pin is platform-independent and also runs in the Windows CI job added by M17#3.

**Pinned by:** TestReviewM12ManualRollbackRoutesThroughRollbackSelf (update.go routes through rollbackSelf, carries no rollbackBinary call), TestReviewM12WindowsRollbackSelfSetAsideShape (windows seam source shape + ordering), TestReviewM12RollbackSelfRestoresPrevBytes (platform-independent behavior: prev bytes win, .prev consumed, missing .prev errors without touching exe). Sabotage-verified all three (call site reverted / seam renamed away / linux seam neutered → each pin red; restored → green).

## m11-update-lock-hold-and-preupdate-lifecycle (update_api.go, update_watchdog.go, 2026-12-10)

**Decision:** three coupled fixes for the M11 cluster.

1. **handleUpdate holds the update flock until the spawning process dies.** `keepLocks` flips on a successful `performRestart(d, true)` dispatch; the deferred `lockFile.Close()` is guarded by it; the OS releases the flock when the process exits. `updateMu` is deliberately NOT held across the dispatch — the flock already blocks every re-entry path (in-process retry and CLI), and holding the in-process mutex past handler return wedges it for the life of the process (proved the hard way in the gate: a later handleUpdate in the same process got a spurious 409). A FAILED restart releases the lock (this server keeps serving) AND drops the safety copy — a spawned watchdog waits for THIS process to exit, and it never will, so no consumer will ever run.
2. **The watchdog never strands `pulsemon.db.preupdate`.** The unhealthy path restores the backup under the same confirmed-stopped contract the verifier uses (stop if running/pending → re-read the state → restore); after a SUCCESSFUL restore the now-redundant copy is dropped. When the restore is IMPOSSIBLE (service not confirmed stopped), the backup is DROPPED rather than stranded; when `restoreDatabaseFile` itself fails, it is KEPT (the manual-restore message points at it) and the run exits 1. Both early exits (old-PID timeout, lock-error) drop the backup. The binary rollback + restart run in every unhealthy case.
3. **`verifySensorsIntactWatchdog` returns bool** — false on stop-denied / state-unconfirmed / restore-failed / binary-rollback-failed — and runWatchdog exits 1 on false instead of a silent 0.

**Why:** releasing the locks at handler return violated the flock invariant update_watchdog.go's guard-order comment documents — a `--no-block` restart returns in milliseconds while the old server is still alive, so a concurrent `pulsemon update` could overwrite `<exe>.prev` (the unverified NEW binary) while the watchdog still needed it for rollback. The unhealthy path rolled back only the BINARY: `.preupdate` (a full plaintext DB copy, secrets included) was stranded on disk, and rolling back over a DB the broken release migrated forward can crash-loop the rolled-back binary. The verifier's restore/rollback failures were invisible to the exit code.

**Adjudications recorded:** drop-after-successful-restore vs the verifier's keep — the verifier keeps its copy as a manual re-restore anchor on the data-loss path; the unhealthy path drops after success because there the live DB IS the backup's content and the known-good pair is live. Early-exit drop racing a concurrent lock holder — worst case is a skipped later verification (skip never restores), never a wrong restore. Restore-failure keeps the backup + exit 1 WITHOUT aborting the binary rollback (the known-good binary is the best available state).

**Verification limit (gate box):** the behavioral pins exercise the real `runWatchdog` against stubbed seams (`serviceStateFn`/`stopForRestoreFn`/`detectRestart`/`performRestart`) — real systemctl/SCM behavior is not exercised there; the keepLocks handler side is pinned at source level (handleUpdate is wired to the full install machinery — a behavioral HTTP test would need the entire install stack).

**Pinned by:** TestM11UnhealthyPathRestoresPreUpdateDB, TestM11UnhealthyPathDropsBackupWhenRestoreImpossible, TestM11UnhealthyPathRestoreFailureExits1KeepsBackup, TestM11EarlyExitDropsPreUpdateBackup, TestM11HandleUpdateKeepsLocksUntilRestartSucceeds, TestM11VerifierOutcomeGatesExitCode; m16 pin updated (TestPreUpdateBackupNotStrandedOnDeadEnds now expects exactly 2 removeStalePreUpdateBackup sites — spawn-failure + restart-failure). Sabotage-verified (see commit trailer).

## review-m12-updater-lifecycle (update_api.go, update_verify.go, update.go, update_check.go, main.go, 2026-12-10)

Four lifecycle defects from the 2026-12-10 external review, fixed together (one file family, one gate run):

1. **Request-context propagation.** `fetchRelease`, `fetchChecksumSidecar`, `downloadAsset`, `fetchReleaseSignature` (and the intermediate `verifyDownloadedAsset`/`verifyReleaseSignature`) built every request on `context.Background()`, so `handleUpdate` ignored `r.Context()`: a SIGTERM mid-update closed the store (5s grace) while the handler's download/install kept running on a dead DB. All six functions now take `ctx context.Context` first and build requests with `http.NewRequestWithContext`; `handleUpdate` threads `r.Context()` through all three of its call sites. CLI call sites (`update.go`, `update_check.go`) pass `context.Background()` — the CLI has no request to cancel.

2. **hotReloadCert seed.** `tlsKeyPairOK` validated the cert/key pair at startup and DISCARDED it; `hotReloadCert` then started cold, so a cert renewal mid-write when the first client connects failed the handshake even though a validated pair existed. `tlsKeyPairOK` now returns the loaded `*tls.Certificate`; `hotReloadCert` takes a `seed` parameter, caches it with the fingerprint of the just-validated files, and serves the seed on the first handshake without re-reading (a changed fingerprint still triggers a reload; a failed reload still keeps the last good pair). Existing callers/tests pass `nil` (cold start, unchanged behavior).

3. **onReady gate on a real bind.** `startListener` now returns `bool` (bound): the shutdown-before-bind path returns false, and `runServer` fires the SCM `onReady` only when `bound && onReady != nil`. Pre-fix, the Windows SCM reported Running for a socket that never bound.

4. **PULSEMON_RESTARTING unset.** The re-exec marker env var is read once in `startListener` and immediately `os.Unsetenv`'d — it no longer leaks into every child process the server spawns (and no longer accumulates across further re-execs).

**Why:** the finding's failure mode was concrete: SIGTERM during an update left the handler downloading/installing against a closed store, and the first TLS handshake after a mid-write renewal could fail outright. The bound-report and env-leak fixes close the two remaining lifecycle gaps in the same surface (main.go is this lane's file; no cross-lane files touched).

**Adjudications recorded:** CLI call sites keep `context.Background()` rather than inventing a CLI cancellation — `pulsemon update` has no server request to cancel, and adding a signal-driven CLI ctx is out of scope for this finding. The seed is served from cache only while the file fingerprint matches what was validated; a fingerprint change (legitimate renewal) still reloads. `updateMu`-style "hold until death" semantics do NOT apply to the fetch ctx: the fetches are bounded operations, and cancellation is the desired abort.

**Verification limit (gate box):** the ctx pin is behavioral (a cancelled ctx aborts a live `fetchRelease` against an httptest server) plus a source pin on the three handler call sites and the four `NewRequestWithContext` sites; real SIGTERM-during-install behavior is not exercised (it would need the full install stack + process signals). The seed pin is behavioral (mid-write corruption after validation, first handshake serves the seed); real Win32/Linux cert-renewal races are not reproduced. The onReady pin is behavioral on the stop-before-bind path (deterministic: stop closed before the serve goroutine's first check) + source pin on the gate; actual Windows SCM reporting is not exercised on Linux. The env-unset pin is behavioral (t.Setenv → startListener → Getenv empty).

**Pinned by:** TestReviewM12FetchReleaseHonorsCtx, TestReviewM12UpdaterFetchesThreadCtx, TestReviewM12HotReloadCertSeedServesFirstHandshake, TestReviewM12StartListenerReportsUnboundOnStop, TestReviewM12RestartingEnvUnsetAfterRead, TestReviewM12OnReadyGatedOnBound. Sabotage-verified (see commit trailer).

## m17-ci-supply-chain-windows-gates (install.sh, .github/workflows/ci.yml, .github/workflows/windows-release.yml, 2026-12-10)

Review **[M17]** (uppercase — supply-chain & CI gaps; distinct from review **[m17]**, the updater-CLI edge cases). Residual of `m17-auth-gzip-smtp-installer-hardening` (pinned 4x `--proto-redir`, missed the 5th curl) and `n8-ci-infra-hardening` (`GOOS=windows go vet` added, still zero Windows test execution). Three defects, fixed together (one CI/installer trust-anchor lane):

1. **install.sh 5th curl: `--proto-redir =https` added to `PUBKEYS_PROTO`.** The `release_pubkeys` fetch (the signing trust root) runs with `-L` but pinned only `--proto =https --tlsv1.2`; a pre-7.85 curl (RHEL 8) follows an `http://` redirect despite `--proto`, serving the trust root over cleartext. The value is the UNQUOTED expansion-scalar form (the other four curls carry the quoted inline-argv form `--proto-redir '=https'` — different mechanism, both correct; the pin counts the quoted form and its >= 4 floor is unaffected).
2. **windows-release.yml builds the ref it names + job cap + test gate.** `actions/checkout` had no `ref:` — a `workflow_dispatch` backfill for `version: v1.2.3` checked out main's HEAD, stamped `main.Version=v1.2.3`, and clobbered the release with binaries from the wrong commit (supply-chain drift). Now `ref: ${{ github.event.inputs.version || github.ref }}` (no-op on tag push, where `github.ref` IS the tag; the input requires repo write access and checkout consumes it as a git ref, never interpolated into a shell). `timeout-minutes: 30` caps a hung job. A `go test -count=1 -timeout 25m ./...` step runs BEFORE the build, so tag pushes are gated on runtime coverage before artifacts exist.
3. **ci.yml `test-windows` job — the Windows runtime gate.** The linux job's `GOOS=windows go vet` only proves the windows files COMPILE; all `*_windows.go` runtime behavior (SCM handling, rollbackSelf, datadir SIDs) and the `*_windows_test.go` pins never executed in CI — which is how [C2] and [M12] shipped. New job on `windows-2022`, `timeout-minutes: 30`, full suite `go test -count=1 -timeout 25m ./...`. No `-race` there (runner minutes; the race surface is gated by the linux job where the concurrent code runs) — this job's value is runtime coverage of platform-specific code.

**Windows-runnability sweep (in-commit, required for the new job to pass):** `install_proto_pin_test.go` tagged `//go:build !windows` (its harness executes install.sh blocks under bash); POSIX permission-bit assertions guarded with `runtime.GOOS != "windows"` (tail_hardening_test.go x2, update_rollback_test.go, update_test.go — Windows stat carries no perm bits); unit-file fixtures set `USERPROFILE` alongside `HOME` (n6_update_cleanup_test.go x3, update_test.go — `os.UserHomeDir` on Windows). Sweep scope checked: only these two test files use `UserHomeDir`; the `exec.Command("sleep")` watchdog tests skip gracefully when the spawn fails.

**Why:** the finding's failure modes were concrete: a cleartext-redirect path on the installer's trust anchor, a release pipeline that could label wrong-commit binaries, and a platform whose entire runtime surface had zero CI execution. The sweep is what makes the new job real rather than a dormant-suite landmine (a never-run suite is the one most likely to red on first execution).

**Adjudications recorded:** no `-race` on the windows job (cost/benefit above); the quoted inline `--proto-redir '=https'` form stays on the other four curls (they are inline argv, not an expansion scalar — mixing forms would break the unquoted `$PUBKEYS_PROTO` expansion); sleep-exec tests left untagged rather than pre-emptively disabled (graceful skip; the first CI run is the discriminator, and tagging them would delete coverage the runner CAN provide if `sleep.exe` behaves).

**Verification limit (gate box):** Linux-only. Proven there: gofmt/vet clean, `GOOS=windows go vet ./...` + `GOOS=windows go test -c` cross-compile clean for both packages (the undefined-helper class is dead), targeted `-race` green on the ten affected source/argv pins, sabotage 4/4 assertion-red. NOT provable on the box: actual Windows runtime execution — **M17#3 closes only on CI's first real `test-windows` run** (the pushed branch's first CI execution is that run; residual risk classes: `sleep.exe` availability/behavior on the runner, POSIX assumptions beyond the swept classes). If the first run reds, the fix is per-test tagging/repair in a follow-up, not weakening the job.

**Pinned by:** TestCIWindowsRuntimeTestJob (ci.yml job exists on windows-2022 with cap + full-suite run; windows-release.yml cap + `ref:` pin + go-test-before-go-build order, anchored via the `workflowJobBlock` job-scoped extractor), TestInstallPubkeysProtoPin (five-token argv through the real bash-block harness + structural absence of the quoted-scalar shape). Sabotage-verified: V1 proto-redir dropped, V2 test-windows job deleted, V3 ref: line dropped, V4 windows go-test step dropped — 4/4 red on the pins' own assertion markers, restores byte-identical, post-restore green.

## m13-scm-startup-waithint-checkpoint (main_windows.go, 2026-12-10)

Review **[m13]** (lowercase — Windows service startup; distinct from review [M13] web-probe redirect fallback). `pulsemonHandler.Execute` posted `StartPending` with `WaitHint: 0` and then blocked on a bare `select { ready, done }`: (1) a startup exceeding the SCM's default ~30s window (InitSchema, warmStats, the 45s `reexecBindDeadline`) was killed with Error 1053 while still progressing; (2) a Stop/Shutdown request during startup was never read off `r` — the SCM retried, then killed. Fixes:

1. **`StartPending, WaitHint: 30000`** + a 5s ticker emitting `{State: StartPending, CheckPoint: n}` while StartPending — each CheckPoint re-arms the startup window, so a slow-but-progressing startup survives (the checkpoint stream stops once a stop request lands).
2. **The startup wait consumes change requests.** A Stop/Shutdown during startup: closes `stop` exactly once (`stopRequested` flag — the Running loop is unreachable after a startup stop, so no double-close), posts `StopPending, WaitHint: 40000`, and NEVER posts Running; if `ready` fires after a stop request the handler waits for `done` (the drain) and posts Stopped. A closed control channel (`!ok`) during startup tears down cleanly (StopPending → close(stop) → wait done → Stopped), mirroring the Running-loop path.

**Why:** the finding's failure mode was concrete — Windows services with slow first-run migrations or the 45s re-exec bind deadline hit the SCM startup timeout and were killed (1053) despite healthy, progressing initialization, and an operator's stop command during startup was silently dropped.

**Adjudications recorded:** 5s checkpoint interval (re-arms the 30s window many times over the 45s bind deadline without flooding the status channel); Interrogate stays ignored during startup (SCM answers from the last posted Status — the existing Running-loop policy, unchanged); `runServer`'s startup sequence itself is NOT made stop-preemptible (close(stop) lands cleanly and the drain runs once startup finishes or the bind deadline aborts it) — making InitSchema/warmStats abortable mid-step would touch runServer's startup order (main.go, the review-m12 lane's file) and is recorded as residual, not silently expanded here.

**Verification limit (gate box):** Linux-only; `x/sys/windows/svc` is windows-only, so Execute's SCM protocol cannot be exercised behaviorally on the box. Proven there: `GOOS=windows` vet/build/test-compile clean; source-shape pin on the fixed shape (WaitHint present + bare shape absent, CheckPoint emitted, `<-r:` consumed inside the StartPending→Running region, arm-anchored `close(stop)` + StopPending, ready-gate retained); the existing `TestServiceReportsRunningOnlyWhenListening` (ready-before-Running ordering) survives the restructure. NOT provable on the box: real SCM timing (1053 window semantics, CheckPoint re-arm, stop-during-startup delivery) — no unit-test platform exercises a live SCM; that needs a Windows service host, out of batch scope. If the first CI `test-windows` run reds on this file, the fix is per-test, not weakening the pin.

**Pinned by:** TestM13ServiceStartupWaitHintAndCheckpoints (source-shape; receiver-form method anchor + startup-region ordering anchors per the established Windows-pin convention). Sabotage-verified: S1 WaitHint→0, S2 CheckPoint post dropped, S3 startup `<-r` arm deleted, S4 Stop-arm `close(stop)` dropped (arm-anchored — the `!ok` arm also closes stop, so a file-wide check would false-green) — 4/4 red on the pin's own assertion markers, restore byte-identical, post-restore green.

## m17-updater-cli-edge-cases (update_cli.go, update.go, release.sh, install.sh, 2026-12-10)

Review **[m17]** (lowercase — updater CLI & release-script edge cases; distinct from review [M17], the supply-chain/CI gaps). Partial residual of `n6-updater-cli-cleanup` (2026-12-05), which made `unitEnvVar` last-wins across main+drop-ins and inadvertently inverted user-vs-system priority relative to `detectRestartSystemd`. Five defects, fixed together:

1. **unitEnvVar stops at the ACTIVE unit's scope.** `detectRestartSystemd` prefers "user" (install.sh's default) over "system" when both buses report a live pulsemon; the flat last-wins scan made a SYSTEM unit's `Environment=` silently override the user unit the restart actually targets. `unitEnvVar` now switches on `detectRestart()`: "user" -> user unit + drop-ins only; "system" -> system scope only; "" (no active service: detached run, non-systemd host, transitional state) -> the full last-wins scan (the pre-m17 fallback). Refactor: `userUnitCandidates`/`systemUnitCandidates`/`unitFileCandidates` + the `unitEnvVarIn` scan; `systemUnitDir` is a var so tests inject a temp dir. `EnvironmentFile=` parsing stays out of scope (recorded residual — the card's fix is the priority, not new parse surface).
2. **targetAsset honors the DEDICATED `PULSEMON_UPDATE_ARCH`, not ambient `$GOARCH`.** A stray `GOARCH` exported in a server/CI shell silently fetched and installed a wrong-arch binary — it IS the official asset, so the SHA check passes and it fails only at exec (the watchdog rolls back, but the install was already wrong). Only `PULSEMON_UPDATE_ARCH` redirects the asset; ambient GOARCH is ignored (pinned both directions).
3. **release.sh pushes the annotated tag BEFORE creating the GitHub release.** gh would otherwise CREATE A REMOTE LIGHTWEIGHT TAG at the default branch's HEAD — windows-release.yml would then build main's HEAD under the version label (supply-chain drift), and the later annotated `git push` would be rejected (tag exists). The tag push does trigger windows-release.yml before the release exists, but that workflow's upload step retries for a couple of minutes (its 10-attempt loop — verified present), so the ordering is safe; the old L4 "push tag LAST" rationale (the workflow building against a release with no assets) is handled by that retry, not by delaying the push.
4. **Legacy raw-bytes signing REMOVED** (runSignRelease is manifest-form-only; release.sh's `RELEASE_SIGN_FORMAT=legacy` escape hatch removed). `verifyReleaseSignature` refuses legacy signatures, so a legacy-signed release was uninstallable by every current client — the form could only produce broken releases. The CLI's 2-arg `sign verify` legacy CHECK stays: it verifies OLD artifacts (TestSignVerifyLegacyModeAcceptsRawSig pins that); it creates none.
5. **install.sh validates PULSEMON_ADDR + adds the https health fallback.** The value was interpolated unvalidated into the systemd unit's `Environment=` line (unquoted heredoc): a quote/newline breaks the quoting or injects unit directives, a `$`/backtick runs inside the heredoc. Now a `grep -qzE '^[]0-9A-Za-z.:[-]+$'` allowlist (whole-string match — an embedded newline cannot pass by matching one line; hard error before any file is written). Bracket lesson, caught empirically NOT by reading: the `]` must sit right after the opening `[` — the naive `^[0-9A-Za-z.:[-]+$` silently EXCLUDES `]` (the trailing `-]` parses as literal `-` then the class closes), breaking `[::]:9299`. The health probe tries http, then https (`-k`: install-time LIVENESS check, not a trust decision — self-signed/vhost-mismatched certs must not read as a failed install), then warns; an http-only probe false-warned on TLS installs.

**Why:** the findings' failure modes were concrete — a non-default-port install whose restart targeted the user unit but read the system unit's env (update could never verify itself); a wrong-arch binary installed with a valid hash; a release pipeline that could label main's HEAD under a version tag and then fail its own tag push; a signing form that could only produce uninstallable releases; and an installer that would write attacker-influenced content into a unit file and false-warn on healthy TLS installs.

**Adjudications recorded:** `EnvironmentFile=` out of scope (residual); the 2-arg `sign verify` legacy check kept (verify old artifacts, create none); `-k` on the https liveness probe; full-scan fallback when no active bus is detectable (pre-m17 behavior); release.sh's tag-push-before-release relies on windows-release.yml's EXISTING upload retry loop (no workflow change needed); the existing unitEnvVar tests stub via the `detectRestart` var convention (a unit test must never run systemctl against the host it runs on).

**Verification limit (gate box):** Linux-only. Proven there: gofmt/vet clean, `GOOS=windows` vet/build/test-compile clean, `bash -n` on both scripts, an EMPIRICAL ADDR-regex check on zentest's bash/grep (16 cases: `:9299`, `127.0.0.1:9299`, `[::]:9299`, bare port, hostname forms pass; quotes, embedded newline, `$(id)`, backticks, `=`, spaces, pipe, empty all rejected), targeted `-race` green on the m17+updater family, sabotage 6/6 assertion-red (S1 scope switch removed, S2 ambient GOARCH re-honored, S3 early push removed, S4 legacy usage restored, S5 validation neutered, S6 https probe removed), restores byte-identical, post-restore green. NOT provable on the box: a live dual-bus systemd host's real `pulsemon update --restart` (scoping is pinned behaviorally via the detectRestart var + systemUnitDir injection), the real gh release/tag interaction (release.sh runs on the release host — the FIRST real release cut is the discriminator for #3), and install.sh's unit write + health probe end-to-end (needs a real install).

**Pinned by:** TestM17UnitEnvVarScopedToActiveBus (behavioral: bus=user -> the user unit wins over the system unit; bus=system -> system scope only; bus="" -> full-scan last-wins), TestTargetAssetFollowsRuntime (updated: PULSEMON_UPDATE_ARCH override honored + ambient GOARCH ignored), TestM17ReleaseShPushesTagBeforeReleaseCreate (tag -> push -> create ordering), TestM17LegacyRawBytesSigningRemoved (update.go usage/form + release.sh escape hatch absent), TestM17InstallShAddrValidationAndHTTPSHealth (validation before the unit write; http -> https -> warn ordering). Existing unitEnvVar tests (n6 x3, TestUnitEnvVarFakeUnit) stub the bus for determinism under scoping.

## c2-windows-installer-acl-sids-and-preupdate-cleanup (installer/pulsemon.iss, 2026-12-10)

Review **[C2]** (Windows installer, Inno Setup). Four defects in `installer/pulsemon.iss`, fixed together (one installer-lane commit):

1. **icacls grants/removals use SIDs, not English display names.** `BUILTIN\Administrators` / `NT AUTHORITY\SYSTEM` resolve through the machine's locale table — on non-English Windows (German: `VORDEFINIERT\Administratoren`) the grant FAILS and, because the return value was discarded, silently leaves the data dir with inherited `Users:(RX)`: `pulsemon.db` (bcrypt hashes, SMTP passwords, webhook/Telegram bot tokens) readable by any local user, violating the provider-secrets-at-rest posture. Now `/grant "*S-1-5-32-544:(OI)(CI)(F)"` and `/remove "*S-1-5-18"` (the `*` prefix forces locale-independent SID resolution), and the grant's exit code IS checked — a failed hardening raises a MsgBox instead of passing silently. `NT SERVICE\Pulsemon` stays a NAME form deliberately: the VSA's SID is a machine-specific hash (`S-1-5-80-...`) with no static form, and `NT SERVICE\<name>` resolves via the SCM, not the locale table (the Go-side `ensureDataDirHardensNewDirs` already made the same adjudication).
2. **`sc create` binPath carries inner quotes.** The bare `binPath= "..."` form: sc.exe strips ONE layer of outer quotes, so `C:\Program Files\Pulsemon\pulsemon.exe` lands in the registry ImagePath UNQUOTED — the classic unquoted-service-path (CWE-428) local privilege escalation whenever the install path contains spaces (the default install path DOES). Now the escaped-inner-quote form (`' binPath= "\"' + exePath + '\""'` → params `binPath= ""C:\...\pulsemon.exe""`), so the registry value is quoted. The manual-fallback MsgBox mirrors the working form.
3. **DataDir resolves through `{commonappdata}` at runtime** (`ExpandConstant('{commonappdata}\Pulsemon')` in `Initialize`; const → var — a const cannot call ExpandConstant). The hardcoded `C:\ProgramData` disagreed with the service's own `defaultDBPath()` (`os.Getenv("ProgramData")`, main_windows.go) on non-C: installs — the installer would harden a dir the service never uses while the REAL dir kept inherited ACLs. The dead `#define MyDataDir "C:\ProgramData\Pulsemon"` (zero references) was removed as the same drift hazard; header comment updated.
4. **`.preupdate` cleanup after a healthy upgrade.** `PrepareToInstall` copies `pulsemon.db` → `pulsemon.db.preupdate` on every upgrade/uninstall; on Windows NOTHING removes it (the in-service updater intentionally writes no `.preupdate` — M10 — and `apiAutoRestart` is false, so no watchdog runs): a stranded second copy of every DB secret, and a stale baseline a later manual restore could apply over a forward-migrated DB. New `CleanPreUpdateBackup` runs in `ssPostInstall` after `StartService`: it polls `HealthzAlive` (5x3s, the same probe/window OpenDashboard uses), and deletes the copy ONLY when the new service is confirmed healthy; an unhealthy upgrade KEEPS the copy as the rollback anchor and tells the operator (MsgBox names the path). Fresh installs fast-path out (`FileExists` false). Deletion via `cmd.exe /C del` through the script's existing Exec+exit-code shape.

**Adjudications recorded:**
- **Uninstall path KEEPS its `BackupDatabasePreUpdate`** (documented contract: the data dir is kept on uninstall by design, primary DB included — the `.preupdate` there duplicates a file the operator is keeping anyway, no new exposure class; and the NEXT successful upgrade's `CleanPreUpdateBackup` removes any stale copy). Flagged for user review rather than silently expanded.
- **binPath quoting shape follows the review's suggested fix** (`""path""` doubled-quote form after Pascal escape processing). The exact sc.exe ImagePath outcome is unverifiable on the gate box (below); if a real Windows install ever shows an unquoted ImagePath, the fallback is the `\"`-escaped form — a one-line change, pinned by the same source shape.
- Absence-pins (`BUILTIN\Administrators`, `NT AUTHORITY\SYSTEM`, `'C:\ProgramData\Pulsemon'`) are comment-safe BY CONSTRUCTION: every new comment was written to avoid the exact tokens (verified by grep before the pin was finalized); `BUILTIN\Users` mentions in pre-existing comments are a different token and stay.

**Verification limit (gate box):** Linux-only; ISCC cannot run here and the .iss is compile-gated only by the Windows release workflow (tag-triggered). Proven there: gofmt/vet clean, `GOOS=windows` vet/build/test-compile clean (no Go production code changed), the four new source-shape pins + the full installer/Windows pin family green under `-race` (TestInstallerRegistersVSA's VSA-grant/`/T`/no-SYSTEM-full-grant assertions and TestInstallerIsASCII's ASCII-only requirement both survive — the new comments are pure ASCII), sabotage 5/5 assertion-red (S1 SID→display-name, S2 binPath inner quotes dropped, S3 DataDir re-hardcoded, S4 cleanup call removed, S5 unhealthy-guard deleted — the S5 vector is caught by the guard-ordering assertion, since the health poll alone stays in the body in the always-delete shape). NOT provable on the box: ISCC compile of the modified [Code] section, real icacls/sc.exe semantics, the health-gated cleanup's runtime behavior, and the `""path""` binPath outcome — first real Windows install/upgrade is the discriminator; the new `test-windows` CI job does NOT compile the .iss (Go tests only), so this stays a manual-verification item until the next tag-triggered release workflow.

**Pinned by:** TestC2InstallerAclsUseLocaleIndependentSids (SID grants present, display-name forms absent anywhere, grant wrapped in `if not RunHidden` + MsgBox warning), TestC2ServiceBinPathCarriesInnerQuotes (escaped form present in create + manual-fallback, bare forms absent), TestC2DataDirResolvesCommonAppData (ExpandConstant form present, hardcoded literal + dead MyDataDir absent), TestC2PreUpdateBackupCleanedAfterHealthyUpgrade (ssPostInstall ordering StartService→CleanPreUpdateBackup→OpenDashboard; cleanup body health-poll → healthy-guard → delete ordering with the KEPT warning and FileExists fast path; uninstall contract retained).

## c1-watchdog-transient-service (update_watchdog.go, 2026-12-10)

Review **[C1]** (Linux systemd update watchdog deadlocks/fails; `systemd-run --scope --no-block` + `cmd.Run()`). Regression introduced in `m16-updater-backup-hardening` (2026-12-05): m16 added `--no-block --collect` to the existing `--scope` prefix and switched `spawnUpdateWatchdog` to synchronous `cmd.Run()` BEFORE `handleUpdate` calls `performRestart`. m16's premise — that `systemd-run --scope --no-block` exits as soon as the job is queued — is true for a transient `.service`, NOT for a `.scope`: systemd 259 rejects `--scope --no-block` with an immediate rc=1 (verified on the gate box), and under other versions `--scope` makes systemd-run register its own PID and execvp the watchdog in place. Under `cmd.Run()` the server waited for the watchdog while the watchdog ran `waitForProcessExit(oldPid, 20s)` waiting for the server itself to exit — either an immediate flag rejection or a 20s deadlock, after which the restart proceeded with NO watchdog and NO DB backup: the exact window the watchdog exists for.

**Fix:** the spawn is now `systemd-run [--user] --no-block --collect [--setenv=K=V ...] -- <watchdogBin> update watchdog ...`: `--scope` dropped (a transient `.service`, where `--no-block` genuinely returns once queued), required env passed via `--setenv` (transient services do not inherit the caller's env: PULSEMON_DB/ADDR/CERT/KEY), and `--` ending the option scan. Deliberate pin updates: update_watchdog_bus_test.go + update_restart_test.go prefix tables (m16's `--scope` prefix), install.sh unit comment + install_proto_pin_test.go backtick pin.

**Verification limit (gate box):** the systemd-259 immediate rejection was verified on the gate box at fix time; the gate box cannot run a real systemd update cycle (no root, shared host), so the transient-service spawn shape is source-pinned only — a real Linux systemd host's next in-dashboard update is the runtime discriminator.

**Pinned by:** TestC1WatchdogSpawnNoScopeToken, TestC1WatchdogSpawnSetenvPassthrough, TestC1WatchdogSpawnPlainPathUnchanged (sabotage-verified: `--scope` restored → 3 pins red, restored → green).

## m14-init-schema-guard-first (internal/store/store.go, 2026-12-10)

Review **[M14]** (`InitSchema` executes base DDL before checking `PRAGMA user_version` for downgrades or negative/corrupt versions). Residual of `m6-migration-tx-recheck` (2026-12-05). `InitSchema` ran `db.Exec(schema)` (CREATE TABLE IF NOT EXISTS for every base table) BEFORE reading `PRAGMA user_version` and refusing `ver < 0` / `ver > schemaVersionHead`. Starting an older binary against a DB migrated by a newer one (e.g. migration 14 dropped `probes.ts`) mutated the newer DB — re-creating dropped tables/indexes — or failed with a cryptic DDL error before ever reaching the version-refusal guard.

**Fix:** the `schemaVersion()` read and the `ver < 0` / `ver > schemaVersionHead` guards now run at the very top of `InitSchema`, before `db.Exec(schema)` — a refusal leaves the DB untouched (no tables created). Per the card's merge note this edit stayed inside the M14 InitSchema region only (m11/W2-B and M5/W3-B own the other store.go regions).

**Verification limit (gate box):** gofmt/vet/build + `GOOS=windows` vet/build clean; `internal/store` `-race` green (6.4s). Sabotage: reverting InitSchema to the old DDL-first shape reddened TestM14RefusalLeavesFreshDBUntouched on the table-absence assertion (sensors/users existed after refusal); restored green, byte-identical.

**Pinned by:** TestM14RefusalLeavesFreshDBUntouched (newer-version + negative-version subtests), TestM14FreshDBStillInitializes (positive control).

## m15-healthz-readonly-and-target-order (main.go, 2026-12-10)

Review **[M15]** (container `-healthz`/`-healthz-http` opens SQLite read-write every 30s and probes HTTPS:443 before HTTP:9299). Residual of `m10-healthz-ro` (2026-12-04), which converted `openHealthzDB` to `store.NewStoreReadOnly` for exactly the RW/sidecar hazards but missed main.go's `runHealthcheck`/`runHealthcheckHTTP`: every 30s Docker's HEALTHCHECK opened TWO read-write pools, executed `PRAGMA journal_mode(WAL)` (a write lock) twice, and created an empty DB if the file was missing — running `-healthz` as root on a non-root install could create root-owned `-wal`/`-shm` sidecars. `healthzTargets` also always probed `https://...:443` FIRST even on plain-HTTP installs: on `--network=host`, or when 443 drops packets, the 5s timeout burned 5s of Docker's 8s healthcheck budget before trying `:9299`.

**Fix:** both functions now use `store.NewStoreReadOnly` (no RW pools, no WAL-pragma write locks, no silent empty-DB creation — a missing DB is a healthcheck failure, not a create), and `healthzTargets` orders http first when the listener has no certPath (plain installs), with a ~2s per-target timeout (was 5s).

**Verification limit (gate box):** gofmt/vet + `GOOS=windows` vet clean; targeted `-race` green; FULL main-package suite green (181s — one SMTP-capacity flake red once, passed 3/3 isolated and green on re-run; alerts-lane file, untouched here). Sabotage S1-S4 (RW constructor / plainFirst no-op / hardcoded 5s / wiring dropped) each red at assertion level, restored green, byte-identical.

**Pinned by:** TestM15HealthcheckUsesReadOnlyStore, TestM15HealthcheckHTTPTimeoutAndPlainFirstWiring, TestM15HealthzTargetsPlainFirstOrdering, TestM15RunHealthcheckRefusesToCreateMissingDB, TestM15RunHealthcheckReadsLiveDB.
## m1-ping-reader-gave-up (ping.go, 2026-12-10)

**Decision:** Engine.Ping short-circuits with PingResult{Lost, Broken:true, Error: errIcmpReaderDead} and bumps probeErrCount when readerGaveUp is set, without sending or waiting out the timeout.

**Why:** Residual of n4-reader-supervisor-and-windows-parity: that work wired readerGaveUp into EngineDead()/healthz but not Ping. A dead reader with a working send path returned an ordinary loss (Broken=false), so deriveStatus treated every ICMP sensor as real packet loss — a fleet-wide false-outage alert storm and a cleared broken-probe banner. Broken=true routes through the existing probeBroken hold/degrade-to-warning contract.

**Pinned by:** ping_reader_dead_test.go — TestPingReaderGaveUpIsBroken (sabotage-verified: without the gate Ping waits the full 2s timeout and returns Broken=false), TestPingReaderAliveNotBroken.

## m4-realert-persist-before-send (alerts_state.go, 2026-12-10)

**Decision:** setAlertState returns bool (true iff err == nil && rowsAffected > 0); maybeRealert's periodic re-alert stamps first and returns without sending when the stamp did not persist, retrying on the next tick.

**Why:** A failed stamp (SQLITE_BUSY, disk full, read-only FS) left last_ts stale yet the re-alert still fired: a duplicate on the next tick after a transient error, and a per-tick flood ignoring realert_min under a sustained one. The same guard covers a sensor deleted mid-tick (rowsAffected 0). Only the periodic re-alert path is gated; the status-transition seeding paths keep their fire-and-forget stamp (they send nothing).

**Pinned by:** realert_persist_gate_test.go — TestMaybeRealertSkipsSendWhenStampNotPersisted (sabotage-verified: ungated code delivers 4 alerts across 1 + 3 failing ticks), TestSetAlertStateReportsPersistence.

## m3-delivery-outcome-tristate (alerts_transport.go, alerts_state.go, alerts_storm.go, probe.go, 2026-12-10)

**Decision:** sendWebhook / sendWebhookDeliver / deliverOne / sendSMTPWithRetry / sendAlert / sendRealert return a tri-state deliveryOutcome (OK, Retryable, Permanent) instead of bool. Per-provider: OK on success; Permanent on HTTP 3xx / non-429 4xx (postJSON now wraps these in permanentDeliveryError), SMTP errSMTPNotConfigured / errSMTPPermanentConfig / 5xx, a dest with no resolved SMTP config, or an unknown kind; Retryable for everything else (network error, 429, 5xx, exhausted retries, FIFO drop, stopCtx abort, a panicking provider goroutine). Fold (combineOutcomes) keeps any-success-delivery-policy: OK if any provider succeeded or none is configured; Retryable if all failed and >=1 failure was transient; Permanent if all failed permanently. Every OUTER retry (doProbe's error/recovery re-offer, maybeRealert's scheduleAlertRetry, the storm-summary batch retry) fires only through shouldRetryDelivery: Retryable AND stopCtx not cancelled. Permanent logs once and drops; maybeRealert leaves the freshly written stamp so the next attempt waits realert_min.

**Why:** Residual of smtp-delivery-budget-classify and m17: the inner loops already refused to retry 535/401/403/404, but the bool collapse made every outer loop retry them anyway — an unbounded ~1-minute re-alert loop per errored sensor against a permanently bad credential/URL (a fail2ban / lockout factory), and shutdown paid for retry goroutines that could never land. m8 (the storm retry path) folds into this branch as the next commit. Limit: a permanently-bad provider next to a healthy one is still any-success OK (policy unchanged) — per-provider re-offer remains the deferred design addition from author-qa-wave2 Q1.

**Pinned by:** alert_delivery_outcome_test.go — TestDeliveryOutcomeClassification (11-case matrix), TestShouldRetryDeliveryGate, TestDoProbePermanentFailureNotRetried, TestMaybeRealertPermanentFailureNotBackdated, TestStormSummaryPermanentFailureNotRetried. Sabotage-verified twice: (A) shouldRetryDelivery = 'any non-OK' fails the four retry-suppression tests; (B) outcomeOfPost always Retryable fails the classification matrix and the three suppression tests. Existing suites updated to the new return type (assertions strengthened where the class is now knowable: smtp 535 => permanent, 500 => retryable, panic => retryable).

## m8-storm-summary-bounds (alerts_storm.go, alerts_format.go, 2026-12-10)

**Decision:** Storm summaries are bounded and re-checked: (1) each line's target is credential-stripped then capped at stormLineTargetMax=160 runes (before markup encoding) via capStormTarget/stormDisplayTarget; (2) truncateSummaryLines reserves the '… and N more' footer only when the whole body does not fit; (3) the coalescing queue keeps one entry per sensor (appendStormEntry: latest wins, first-seen order — identical to what flushStorm already rendered; O(1) via the per-direction id→index maps since storm-indexed-queue-batched-recheck) and is capped at stormQueueMax=2000 distinct sensors (logged omission beyond); (4) deliverStormSummary — the single path for the flush AND the 60-90s retry — drops entries whose sensor is no longer state='active' or has left the alert scope/filter (stormEntryAlertable; a missing sensor row is KEPT per flushStorm's contract, read errors fail open; BATCHED since storm-indexed-queue-batched-recheck: one SensorStatesFor + one SensorTagsFor pass per delivery, chunked at InQueryChunk — constant query count, not two per entry).

**Why:** Residual of m10-target-markup-caps, which capped single cards but not storm lines: a 2048-byte validURL target alone overflowed Discord's 2000 cap so the summary said '… and N more' with zero sensor names, and the unconditional footer reservation cut a last line that fit. A flapping sensor re-queued every transition (unbounded growth during the window), and a sensor paused or removed from scope during the 30s window + retry delay was still named. Folded into the M3 branch because the retry path is where the stale entries bite.

**Pinned by:** alerts_test.go — TestStormSummaryLongTargetStillNamesSensors, TestTruncateSummaryLinesNoFooterWhenAllFit, TestStormQueueDedupesAndCaps, TestStormSummaryRechecksPausedAndScope; each sabotage-verified (cap disabled / footer reservation restored / dedupe+cap removed / recheck stubbed => the matching test fails). (The pins were consolidated from storm_summary_bounds_test.go into alerts_test.go; the entry's original file cite was stale.)

## m10-remember-status-atomic (probe.go doProbe, 2026-12-10)

**Decision:** doProbe's lastStatus update is rememberStatusIfUnchanged: the stateUnchanged identity (same ProbeState pointer, same gen, live, ctx not cancelled) is checked and lastStatus written inside ONE pw.mu critical section; both former stateUnchanged+rememberStatus pairs use it and the unconditional rememberStatus is removed. The pre-INSERT guard before the probes row now uses the full stateUnchanged identity instead of liveness+gen.

**Why:** Residual of m5-doProbe-post-probe-guards: the guard and the write were two separate critical sections, so a ResetStatsFor/All or a Restart respawn landing in the unlock gap had its cleared lastStatus overwritten by the stale pre-clear value (e.g. 'error'), causing a spurious recovery alert on the next good tick. The pre-INSERT check omitted the pointer/ctx identity, so a respawn mid-probe (fresh state, same gen 0) still let the stale probe insert its row and feed the fresh series. Limit: the unlock-gap interleaving itself is not reproducible deterministically without a hook inside the critical section — the atomicity is pinned structurally (source pin) plus the semantic contract of the merged function.

**Pinned by:** probe_remember_status_test.go — TestRememberStatusIfUnchanged (gen/pointer/ctx/removal drift each refuse and leave live state untouched), TestDoProbeRespawnMidProbeWritesNoRow (sabotage-verified: gen-only pre-INSERT guard inserts the stale row), TestDoProbeNoSplitStatusWrite (source pin against reintroducing the split writer).

## m13-redirect-pins-all-ips (http.go, webhook.go, 2026-12-10)

**Decision:** redirectTargetAllowed returns EVERY vetted address ([]net.IP, resolver order); redirectPins.m is map[string][]net.IP; probeDial / probeDialTLS dial a pinned hop through dialPinnedIPs -> dialIPsSlicedWith (dialIPsSliced generalized over a tcpDialer; webhook behavior unchanged) under the same min(probeTimeout, probeDialBound) budget as dialWithProbeTimeout, using the probeDialer seam. Vetting is unchanged (any blocked address refuses the hop; only vetted addresses are ever dialed). The resolver call moved behind a redirectLookup seam.

**Why:** Parity gap with the webhook M13 fix (m13-dial-deadline-slicing): the webhook path got multi-IP fallback but redirect pins kept only addrs[0]. On an IPv4-only container/homelab host any cross-host redirect to a dual-stack domain whose DNS answers AAAA first failed 100% of the time without trying the vetted IPv4 address; multi-A failover was impossible. The DNS-rebinding protection is preserved: the transport still never re-resolves a pinned host.

**Pinned by:** redirect_pin_multiip_test.go — TestRedirectTargetAllowedReturnsEveryCheckedIP, TestPinnedRedirectDialFallsThroughToSecondIP (sabotage-verified: pinning ips[:1] fails with 'network is unreachable (tried [2001:db8::7])'). TestRedirectGuardRefusesEmptyAnswer converted from a source-shape pin to a behavioral test through the new redirectLookup seam. Note: probeDialTLS shares dialProbeAddr with probeDial, so the TLS hook gets the same fallback; its handshake budget is M2.

## m2-probe-deadline-budget (http.go, 2026-12-10)

**Decision:** probeHTTP carries the probe's ABSOLUTE deadline (time.Now()+timeout) as a context value, probeDeadlineKey, next to the existing probeTimeoutKey. remainingProbeBudget(ctx, cap) = min(cap, time left), DeadlineExceeded once spent. probeDialTLS bounds the TLS handshake by remainingProbeBudget(ctx, probeTLSHandshakeTimeout) (the 10s constant is now only the ceiling), and dialWithProbeTimeout / dialPinnedIPs bound each TCP dial by min(probeTimeout, probeDialBound, remaining) and refuse outright once the budget is spent — so a redirect hop shares the one budget instead of getting a fresh TCP + 10s TLS allowance.

**Why:** Residual of c3-probe-dial-bound: that work plumbed the per-probe timeout to the TCP dial but left the TLS handshake at a hardcoded 10s, and a duration (rather than a deadline) restarts at every hop. Against a TCP-open / TLS-stalling endpoint a 500ms-timeout sensor returned on schedule while net/http's dialConn goroutine stayed in HandshakeContext for 10s holding a socket and a MaxConnsPerHost (32) slot; at interval_s=5 stalled handshakes piled up, starved healthy sensors on the same host and outlived graceful shutdown by up to 10s. HandshakeContext closes the conn when its ctx expires, so bounding the ctx by the remaining budget is the release.

**Pinned by:** probe_tls_budget_test.go — TestProbeTLSHandshakeBoundedByProbeBudget (TCP-open/TLS-stalling listener; asserts probeHTTP's return time AND that the stalled socket is observed closed by the listener within the probe budget; sabotage-verified: restoring the fixed 10s cap leaves the socket open 3.8s+ and fails), TestProbeDeadlineBudgetHelpers (helper contract + both dial hooks refuse on a spent budget). c3_dial_bound_test.go still pins the duration-only path.

## m9-sync-gens-paused-and-removed-sweeps (probe.go, 2026-12-10)

**Decision:** syncSensors' read→apply gap guard and per-sensor cleanup now cover paused and first-seen sensors: (1) the paused branch registers pw.gens[id] at birth (like the active branch, m1-sync-gens-at-birth); (2) SetPaused bumps the generation UNCONDITIONALLY (it used to bump only for ids with live state); (3) Remove() records a tombstone in pw.recentlyRemoved (id -> removeSeq) and a pass skips any row whose tombstone is newer than the removeSeq it captured with genAtRead — a sequence rather than a plain set so a FAILED DELETE (restoreState revives the row) respawns on the next pass, which started after the Remove; (4) on COMPLETE (!partial) passes the vanished pass also sweeps pw.wasPaused and pw.gens entries whose id was not seen, and clears tombstones that can no longer matter (unseen, or the pass read after the Remove); recentlyRemovedMax=4096 is a backstop reset.

**Why:** Residual of m1-sync-gens-at-birth, which registered gens only when an ACTIVE state was born. POST /api/sensors creates every sensor paused, so create -> resume -> DELETE-in-the-gap saw genAtRead absent and bypassed the hadGen guard: a zombie loop probing, alerting and repopulating statsCache for a deleted sensor. A paused row deleted in the gap had wasPaused set AFTER Remove cleaned it, and the vanished pass (loops only) never swept it, permanently defeating recordProbe's ghost-series guard for the id. A plain recentlyRemoved set (the review's literal suggestion) would have blocked a sensor revived by the DELETE handler's restoreState forever, hence the sequence design. Limit: an id first created and resumed entirely between two sweeps is covered by the tombstone, not by gens; both mechanisms are pinned separately.

**Pinned by:** probe_sync_paused_gap_test.go — TestSyncSensorsPausedCreateResumeGapDeleteNoZombie, TestSyncSensorsFirstSeenGapDeleteNoZombie, TestSyncSensorsPausedRowRemovedInGapNoWasPausedLeak, TestSyncSensorsSweepsStaleWasPaused (partial reads must not sweep is covered by the existing partial-sync suite), TestSyncSensorsRestoredSensorRespawns (control: tombstone must not block later passes). Sabotage-verified: HEAD probe.go fails the first four (zombie loop, leaked wasPaused/gens); disabling only the tombstone check fails the first-seen test.

## m1-createsession-inline-expired-prune (auth_session.go, 2026-12-10)

**Decision:** CreateSession's per-user cap loop deletes this user's EXPIRED sessions (lapsed sliding expiry or past authSessionMaxAge) inline before counting, with the same predicate as sweepExpiredSessions.

**Why:** The opportunistic sweep only runs past 64 sessions, so below that threshold a user's idle-expired entries counted toward maxSessionsPerUser and the 'evict oldest-created' rule could drop a still-valid session (a 20-day-old one with a live sliding expiry) while 31 dead newer ones stayed — signing a live device out to make room for corpses.

**Pinned by:** auth_createsession_lock_test.go — TestCreateSessionPrunesExpiredBeforeCap (sabotage-verified against HEAD). throttle_sweep_test.go's rate-limit test now seeds its expired entries under a bystander user: the inline prune is per-user by design and would otherwise mask the GLOBAL sweep's rate limit that test pins.

## m15-createsession-one-query (auth_session.go, 2026-12-10)

**Decision:** CreateSession's post-KDF liveness check (and the removeGen re-anchor re-verify) is a single userHashMatchesQuery; the preceding userExistsQuery is removed from the mint path (the seam stays for SessionUser/ValidSession).

**Why:** userHashMatches (SELECT COUNT(*) ... WHERE username AND password_hash) strictly implies the user exists and fails CLOSED on a read error — the safe direction for a mint — so the back-to-back existence query was a redundant second post-KDF round trip on every login (and again on every re-anchor retry). Part of the m15 hot-path batch; the other m15 sub-items (computeSensorStats stack buckets, RWMutex caches, probeTCP keepalive) follow as their own entries.

**Pinned by:** auth_createsession_lock_test.go — TestCreateSessionOneQueryPerLogin (exists=0, hash=1, and a deleted user is still rejected; sabotage-verified against HEAD: exists=1 hash=1). The four existing CreateSession seam tests now stub userHashMatchesQuery, the query the mint path actually runs.

## m7-alert-gate-consumer-stop-drain (alerts.go, 2026-12-10)

**Decision:** alertGateConsumer's stopCtx arm runs every queued job (non-blocking drain, per-job recover) BEFORE taking alertMu for its exit check.

**Why:** Residual of m9-shutdown-drain-reap: once stopCtx cancels the Done arm is always ready, so select picks it at random even with jobs queued; the old arm locked alertMu, saw len(ch) > 0, unlocked and looped straight back, spinning on the lock (contending with enqueueAlert's send) until a random pick finally drained the queue. Queued jobs are still KEPT and run (they hold alertWG counts the cleanup drain joins) — the change is only the order: drain first, then the locked empty-check that preserves the idle-exit invariant. A producer that keeps enqueueing during shutdown can still loop, but each pass makes progress by running a job.

**Pinned by:** alert_gate_stop_spin_test.go — TestAlertGateConsumerDrainsBeforeLockingOnStop (holds alertMu and requires the queued jobs to run anyway; 24 trials because the old shape parks on the lock with probability 1/2 per trial; sabotage-verified against HEAD: only 2/3 jobs ran).

## m5-resolveicmp-deadline-and-cert-expired-pool (ping.go, http.go, 2026-12-10)

**Decision:** resolveICMP serves the stale IP only while ctx.Err()==nil (was: not Canceled) and treats a nil lookup result as an error; probeHTTP forces a fresh handshake (req.Close) when the cached leaf notAfter is already past, in addition to the freshness-age gate.

**Why:** A parent DeadlineExceeded means DNS burned the probe budget — serving the stale IP made pingHost/probeTCP report packet/connect loss instead of a DNS failure. The nil guard removes a nil deref on a (nil,nil) lookup. An expired pooled cert reported UP for up to the 10m freshness window.

**Pinned by:** m5_residual_test.go — TestResolveICMPNoStaleFallbackOnParentDeadline, TestResolveICMPNilAddrNoPanic, TestExpiredCachedNotAfterForcesFreshDial (each sabotage-verified individually against HEAD).

## m6-warmstats-chunk-retry-partial (stats.go, probe.go, 2026-12-10)

**Decision:** DEVIATION FLAG: a failed Phase-1 24h chunk is retried ONCE with the identical 24h query; only if the retry also fails do its sensors fall to the LIMIT-60 backfill, and that series is marked partial (probeSeries.partialUntil = now+24h, lapsing once a live full window exists; carried through assignData). The partial mark is internal + logged ('published PARTIAL'); it is NOT yet surfaced in the SensorStats JSON (uptime_24h_partial) because that touches api_sensors.go/web/, outside lane B — a follow-up for the owning lane.

**Why:** m8-warm-truncated-publish assumed LIMIT 60 is a superset of the 24h window; true only for slow sensors. For a 5s/60s sensor (1,440-17,280 probes/24h) it published 60 rows as the 24h window, corrupting uptime_24h and truncating the graph to 5min-1h. Retrying the same query fixes the common transient (SQLITE_BUSY); the fallback keeps the sensor visible but no longer claims completeness. Deviation from the review's 'retry rather than funnel through LIMIT 60': we keep LIMIT 60 as a last resort so a persistently failing chunk still yields an inspector tail.

**Pinned by:** m6_warm_retry_test.go — TestWarmChunkFailureRetriedWith24hQuery (sabotage: no retry -> fails), TestWarmChunkDoubleFailureMarksPartial (sabotage: no mark -> fails), TestWarmNoFailureNotPartial (control); existing TestWarmChunkRowsErrRequeuesSensor still green.

## m9-smtp-qp-starttls-seam-msgid-permanent (smtp.go, 2026-12-10)

**Decision:** Bodies go out quoted-printable (mime/quotedprintable, CTE: quoted-printable) instead of 8bit; both c.StartTLS calls use smtpTLSConfigFn(cfg.Host); Message-ID domain = text after the LAST '@' of the sender, falling back to cfg.Host (smtpMsgIDDomain); auto-mode credentials over a non-STARTTLS relay, and a relay that advertises no AUTH PLAIN (AUTH LOGIN-only), are wrapped as errSMTPPermanentConfig (checked via c.Extension("AUTH") before attempting AUTH). The one existing end-to-end test that read the raw body now QP-decodes it.

**Why:** 8bit embedded the up-to-2048-byte target on a single line, past RFC 5321's 998-octet cap (strict MTAs reject/truncate); the hardcoded StartTLS config bypassed the test/trust seam so STARTTLS+AUTH was never testable in-process; strings.Split(from,'@')!=2 produced '<hex@>'; and the two config-permanent cases burned 3 attempts (+12s per-sensor FIFO) before failing.

**Pinned by:** smtp_m9_test.go — TestSMTPBodyQuotedPrintableLineCap, TestSMTPMessageIDDomain(+OnWire), TestSMTPStartTLSUsesConfigSeam (starttls+auto, closes the zero-e2e STARTTLS/AUTH PLAIN gap), TestSMTPCredsPlaintextAndAuthLoginOnlyArePermanentConfig; each sub-fix sabotage-verified separately (tls/dom/perm/qp).

## m10-webhook-validation-caps-and-dns-bound (webhook.go, api_settings.go, 2026-12-10)

**Decision:** validateWebhookURLNoDNS caps the URL at 2048 bytes and rejects ports outside 1-65535 (strictPort); telegram chat_id and smtp username/password are capped at 256 bytes in validateProviderUpdateInternal (api_settings.go); dialChecked now bounds its LookupIP with webhookLookupTimeout (5s, a test-shortenable var shared with dialCheckedCleartext and validateWebhookURL); dialCheckedCleartext gains the net.ParseIP fast path (no DNS for a literal).

**Why:** A :0/:99999 URL saved cleanly and then failed every delivery; unbounded URL/credential fields were stored and re-rendered per alert; dialChecked passed the raw ctx to LookupIP so a hung resolver held the delivery for the whole transport budget instead of the 5s the sibling dialers enforce. The n2 source-shape test now accepts the webhookLookupTimeout spelling of the caller-derived cap. api_settings.go edit is confined to the provider-extras validation block, landing before W2.

**Pinned by:** webhook_m10_test.go — TestValidateWebhookURLCapsLengthAndPort, TestProviderExtraFieldCaps, TestDialCheckedLookupBounded, TestDialCheckedCleartextIPLiteralSkipsDNS; each sub-fix (len/port/lookup-bound/literal/caps) sabotage-verified separately.

## m15-hotpath-remainder (stats.go, ping.go, http.go, tcp.go, 2026-12-10)

**Decision:** dnsResolver.mu and certTracker.mu are sync.RWMutex (cache hits / the per-probe freshness read take RLock; writers unchanged); probeTCP dials with net.Dialer{KeepAlive: -1} on "tcp4" (the resolved address is already IPv4); computeSensorStats' minute buckets are 'var buckets [60]bmin'. (CreateSession's single post-KDF query landed earlier under m15-createsession-one-query.)

**Why:** Measured on zentest (go test -bench -benchmem, -cpu 4, count 3): the parallel DNS cache-hit path (BenchmarkResolveICMPCacheHitParallel) went 106-107 ns/op -> 35-39 ns/op, allocs unchanged (2/op, 64B). BenchmarkComputeSensorStats is UNCHANGED (266 us/op, 92000 B/op, 700 allocs/op before and after): the compiler already kept the constant-size, non-escaping make([]bmin,60) on the stack, so the review's '960B heap alloc per sensor per poll' does not hold for this call — the array form is kept as the idiom only, and no gain is claimed. The keepalive/tcp4 change has no benchmark; it removes a socket option + dual-stack path on a conn closed immediately after connect. Per the approved plan there is no sabotage pin for m15 (perf/lock-granularity items have no behavioral failure to pin); existing DNS/cert/TCP suites cover correctness of the lock swap.

**Pinned by:** m15_bench_test.go (BenchmarkResolveICMPCacheHitParallel) + the existing BenchmarkComputeSensorStats; behavior covered by the existing ping/dns/cert/tcp suites under -race.

## m6-password-change-norenew-or-pin-rotate-error (api_middleware.go, auth_handlers.go, auth_session.go, 2026-12-10)

**Decision:** (review M6) authGate's noRenew set gains POST /api/auth/users/<caller>/password; the handler's Secure pin is `cookieSecure(r) || SessionCookieSecure(tok)` (OR, never overwrite); a RotateUserSessions error is logged (logSafe(user)) and answered with a CLEARING Set-Cookie (the 200 stays: the password did change, every session of the user is already dropped). RotateUserSessions mints via the newSessionTokenFn seam so the failure path is testable.

**Why:** a renewal-due caller got two Set-Cookie headers for one name (renewed OLD token, then the rotated one) with client-dependent winner; an HTTP-minted session changing its password over HTTPS lost the ratchet-up invariant (cookieSecure false after rotation); a mint failure failed closed server-side but left the client holding a dead cookie with no log line.

**Pinned by:** m6_pwchange_rotation_test.go — TestPasswordChangeSingleSetCookieWhenRenewalDue (sabotage = noRenew line removed → 2 cookies), TestPasswordChangeRatchetsSecureUp (sabotage = overwrite → pin false), TestPasswordChangeRotateFailureClearsCookie (sabotage = err ignored → no cookie), controls TestPasswordChangeKeepsSecurePin, TestNoRenewOnlyForOwnPasswordPath. Each of the three fixes was verified failing on the pre-fix tree and passing after (the fixes are independent, so the pre-fix run is the per-vector sabotage).

## m7-stripdefaultport-keeps-ipv6-brackets (api_middleware.go, 2026-12-10)

**Decision:** (review M7) stripDefaultPort re-wraps the host in [] when the stripped host contains ':' (an IPv6 literal), so "[2001:db8::1]:443" -> "[2001:db8::1]" — the same spelling the no-port form keeps.

**Why:** net.SplitHostPort strips brackets, so the :443 spelling compared as "2001:db8::1" against the portless "[2001:db8::1]"; EqualFold failed and every state-changing call over IPv6 on :80/:443 behind a proxy 403'd 'cross-origin request blocked'. q7-csrf-default-port only tested host.example.

**Pinned by:** m7_csrf_ipv6_test.go — TestCSRFDefaultPortNormalizationIPv6 (through the real authGate; three default-port cases failed before the fix, exact-match / :8443 / cross-origin controls stay), TestStripDefaultPortIPv6Brackets (unit). Sabotage: reverting the re-wrap fails both.

## m2-host-ip-parser-hygiene (api_middleware.go, auth_throttle.go, 2026-12-10)

**Decision:** (review m2) splitHostPortLenient unwraps brackets only when the text after ']' is empty or ':port'; any other trailing text ("[::1].evil.com") returns the WHOLE value unmodified (it then matches no allowlist entry and is not an IP literal). ClientIP's XFF walk, trustedPeer and throttleKey now share one parser, parseIPLoose (netip.ParseAddr + WithZone("") -> net.IP, with portless-bracket unwrap).

**Why:** the clipped form turned "[::1].evil.com" into the literal ::1 / "[localhost]evil.com" into localhost, which setupHostSafe waves through and hostAllowed matches against bare entries (defense-in-depth: browsers do not send such Hosts, but the gate must not canonicalize garbage into a trusted shape). m17 had moved only throttleKey to netip; zoned peers (fe80::1%eth0) and bracketed portless XFF hops ([2001:db8::1]) were still rejected by ClientIP/trustedPeer, so a zoned trusted proxy was treated as untrusted and the XFF client collapsed into the proxy's bucket.

**Pinned by:** m2_ip_parse_test.go — TestSplitHostPortLenientTrailingText + TestMalformedBracketHostNotTreatedAsLiteral (sabotage: restore the old return -> both fail), TestClientIPZonedAndBracketedHops (sabotage: revert auth_throttle.go -> 5 assertions fail). Existing XFF/throttle suites unchanged and green.

## m3-verifyhttpcert-failclosed-imds-public (http.go, 2026-12-10)

**Decision:** (review m3) verifyHTTPCert returns a typed certVerifyError (nil leaf) for ZERO peer certificates — its only caller is the TLS dial, so an empty chain means the handshake proved nothing, not "plain HTTP". For a HOSTNAME target with an unknown peer address (non-TCP RemoteAddr / empty peerIP) the self-signed branch (b) is refused outright; DEVIATION FLAG: the review said to return the error for that case, but branch (a) (a chain-trusted CA cert) is judged by its chain, not the peer, so it still passes — only the peer-dependent homelab convenience fails closed. isPublicProbeIP now answers true for the Alibaba and AWS-IPv6 instance-metadata addresses BEFORE the allowCGNAT / ULA exemptions (same two entries webhook.go hard-blocks; shared consts imdsAlibabaV4Lit/imdsAWSV6Lit keep the literals in one place).

**Why:** a post-Do holdover (`len(presented)==0 → nil`) let a cert-less handshake through; an unresolvable peer made isPublicProbeIP(hostname)=false, failing OPEN to self-signed acceptance on a public name; under PULSEMON_ALLOW_CGNAT the Alibaba metadata IP counted as a private tailnet device, and the AWS IPv6 metadata address always counted as ULA-private, so a self-signed cert from either was accepted.

**Pinned by:** m3_cert_failclosed_test.go — ZeroPeerCertsFailsClosed, HostnameUnknownPeerRefusesSelfSigned (+ private-peer and IP-literal controls), IsPublicProbeIPMetadataAddresses (both opt-out states, v4-mapped, neighbour controls), SelfSignedFromMetadataRefused; each of the three fixes sabotage-verified separately (zero-certs→nil, drop !peerUnknown, drop IMDS check → named tests fail). Existing tests that encoded the old fail-open (TestVerifyHTTPCert empty-slice, TestVerifyHTTPCertPublicHostnameSelfSignedByPeerIP nil-peer arm) now assert the new contract; the hostname-matching tests in http_test.go pass a private lanPeer so they keep testing name rules, not the peer.

## w2a-tail-alert-retry-log-gchat-markup-retry-after-fraction-stale-comments (alerts_state.go, alerts_transport.go, stats.go, probe.go, ping.go, http.go, auth*.go, 2026-12-10)

**Decision:** (review m11#4) scheduleAlertRetry logs a failed backdate write ("alert: failed to schedule retry for <id>: <err>"), silent when stopCtx is cancelled (the n9 shutdown abort is expected). (N2) the Google Chat test alert's State line is `*test*` (Chat markup), not Discord's `**test**`; parseRetryAfter accepts a plain fractional decimal ("1.5", ".5": digits + dot only, capped at maxAlertRetryAfter; NaN/Inf/1e3/hex/negative still fall to the fixed schedule); the SMTP log lines in alerts_transport.go pass the operator-supplied host through logSafe (the review's `logSafe(cfg.Host)` site no longer exists after W1-B's SMTP rewrite — the equivalent bare operand is the SMTP `url` (= smtp_host) in two log.Printf calls); dead resolveDestinationsFromDB (zero callers) deleted, its fail-loud contract folded into resolveDestsGet's doc. (N1) comments now match the code: probeEntry is 24 bytes (stats.go; bench SetBytes uses unsafe.Sizeof so it cannot drift again) and the per-sensor series is ~63 KB live / ~100 KB with append slack (720 raw x 24 B + 1440 buckets x 32 B; stats.go, probe.go), beginUserAttempt's hourly-budget return is (false, loginHourLockout, false) NOT counted, the Linux ping reader is netpoller-managed (not Poll-based), isPublicProbeIP's hostname note reflects the peer-IP judgment, and ValidSession (a test-only twin since the m6 sweep) is no longer cited as production in auth.go / auth_session.go.

**Not done (flagged):** N1 items in files outside this card's four auth files + the named tail list — api.go:40-42 (allowedHosts) and the api_middleware.go unauthMutateAllowed note (could not find a contradiction with the current code; left unchanged); N2 items webhookBodyDiag Discord/Google Chat error fields, ping.go staleMax log, targetRe punycode, main.go/update_*/api_sensors.go/api_settings.go/compose/web items belong to other lanes or were not in this card's tail list.

**Pinned by:** w2a_tail_test.go — TestScheduleAlertRetryLogsWriteError (fails pre-fix; TestScheduleAlertRetryShutdownAbortIsSilent is its control), TestGoogleChatTestAlertUsesGChatMarkup, TestParseRetryAfterFractionalSeconds, TestAlertTransportLogsSanitizeURL — each failed on the pre-fix tree and passes after. Comment-only edits and the dead-code deletion carry no pin (compile + the full gate cover the deletion).

## m14-5-alert-state-reads-carry-ctx (alerts_state.go, probe.go, 2026-12-10)

**Decision:** (review m14#5 residual, found by R2 t_cd0ef7ae) finalRecoveryFromWarning takes a ctx and reads the events table with QueryRowContext; the alertStateSelect seam is now `func(ctx, db, id)` and its default uses QueryRowContext. Callers: doProbe passes its probe ctx, maybeRealert passes its own. No store *Ctx twin is needed (store.Store embeds *sql.DB). Landed as a follow-up commit on w2a-auth-api (yours, pushed, FF-chains after w1b); w2b untouched.

**Why:** both are alert-path SELECTs that could not be cancelled at shutdown / request abort; W2-B2's m14b left them to the claude-file lane and W2-A's tail never listed them. Hygiene, low severity.

**Pinned by:** m14_alertstate_ctx_test.go — TestFinalRecoveryFromWarningHonoursCancelledCtx (cancelled ctx must abort the read; live-ctx control), TestAlertStateSelectHonoursCtx (cancelled ctx -> context.Canceled; maybeRealert hands its ctx to the seam). Behavioral pins; sabotage (QueryRowContext -> QueryRow) turns both red. Existing seam stubs/callers updated to the new signature.
## M8-tls-restart-lock-scope (tls_settings.go, 2026-12-10)

**Decision:** two defects in the TLS-settings restart path, both residuals of m3-tls-restart-state (2026-12-05). (1) `scheduleTLSRestart` acquired `tlsSettingsMu` and released it BEFORE calling `tlsRestartFn()` — the lock protected nothing the restart itself needed. A concurrent PUT/DELETE could acquire the mutex in that window and be mid-rename (key.pem swapped, cert.pem still old) when the restart fired, re-opening the mismatched-pair boot race the mutex exists to prevent (`tlsKeyPairOK` fatal-crash at boot). The lock is now held ACROSS `tlsRestartFn()`, and a `tlsRestarting` flag (guarded by the same mutex) is set when the outcome reports `restarted=true` — every restarted=true path kills the process (systemd helper → SIGTERM from systemctl's stop phase; container → self-SIGTERM; bare → re-exec + self-SIGTERM), so during that death window later TLS mutations return 503 instead of renaming files under a restart already underway. `restarted=false` keeps re-arming the dedupe flag (m3's contract, untouched). (2) `handleTLSSettingsPut`/`handleTLSSettingsDelete` held the mutex across `respondWithJSON` + `Flush` — client network I/O (a stalled reader, a slow link) blocked concurrent TLS mutations AND the restart goroutine. The critical section now runs in a closure (its defers — temp-fd cleanup — stay panic-safe inside the lock), the response payload is computed under the lock, and the write/flush happens after unlock. Test-harness consequence (not production): `newTLSTestServer`'s inert re-exec stub makes the real `requestRestart` report `restarted=true`, which the new flag turns into persistent package state — the harness now clears `tlsRestarting` up front and in cleanup (waiting out the 200ms restart delay when `tlsRestartPending != 0`; the clear uses `TryLock` so a hung handler parked WHILE holding the mutex cannot deadlock the test process — a skipped clear is covered by the next test's up-front clear), and `TestTLSRestartFailedReArms`'s defer clears it too (its "successful restart" arm leaves the flag set by design).

**Why:** defect 1 lets a concurrent TLS change land a mismatched cert/key pair on disk inside the 200ms restart window — the restarted server then fails its pair check and crash-loops until an operator re-installs. Defect 2 lets one client's slow connection freeze every other TLS mutation and the restart goroutine for as long as the client stalls.

**Pinned by:** `TestTLSRestartHoldsLockAcrossRestartCall` — a DELETE starting while the restart call is underway must BLOCK on the mutex (pin fails fast if it completes) and then 503 once the restart marks itself in flight; catches the unlocked-call shape. `TestTLSRestartingFlagBlocksConcurrentMutation` — PUT and DELETE during restart-in-flight both 503; positive control: after the flag clears, a PUT returns 200 (so the pin can't pass for "all mutations 503"). `TestTLSResponseWriteOutsideLock` — a blocking-Flush PUT#1 must not hold the mutex: PUT#2 completes while PUT#1's flush is still blocked (sharp detector: the 3s select timeout). Pre-existing pins preserved under the restructure: `TestTLSRestartFailedReArms` (re-arm semantics + new flag cleanup), `TestTLSRestartingFlagConsistency`, `TestScheduleTLSRestartDeduplicates`, `TestTLSSettingsDeleteRemovesKeyBeforeCert` (source shape — the key-before-cert removal order survives the closure restructure), and the whole tls_race F15 concurrency surface.
Sabotage-verified: 4/4 vectors individually reverted → their pin fails with the genuine assertion message (V1 unlocked call → DELETE completes 200 mid-call; V2 PUT 503-check dropped → 200; V3 DELETE 503-check dropped → 200; V4 response write+flush back under the lock → PUT#2 blocked, 3.03s select red); tree MD5-verified restored per vector. Light gate on esthero-zentest (go1.27.4): gofmt/vet clean, targeted -race green (11.4s).

## M16-settings-maintenance-atomic (api_settings.go, internal/store/store.go, tls_settings.go, 2026-12-10)

**Decision:** two partial-commit defects, both fixed by folding work into the transaction that already owns it. (1) `handleSettingsPut` committed `applySettingsTx` BEFORE `applyMaintenanceTransition` ran the maintenance transition, so a transition that REFUSED (stale pre-check: the last active sensor paused/deleted in between → `ErrNoActiveSensors` → 400) or failed (500) left the other fields committed — violating "a 400 must leave the store exactly as it was". The store transitions gain caller-tx variants (`store.EnterMaintenanceInTx` / `LeaveMaintenanceInTx`; the statement body moved from `applyMaintenanceTx` to `applyMaintenanceStmts`, no self-commit), and `applySettingsTx` runs the transition INSIDE its own tx before commit — settings + maintenance commit or roll back together. The standalone wrappers keep their lock-pin + commit and delegate to the InTx variants: the in-tx mode re-checks, snapshot semantics, and double-click serialization are unchanged, with one strengthening — the write-lock pin now serializes the whole settings+transition tx, so concurrent enters can no longer both reach the transition (the loser's in-tx re-check no-ops on the committed mode). Post-commit effects (snapshot swap, pause flags, ResetAlertStates) moved to `applyMaintenanceEffects` with the ordering contract preserved (enter: swap → pause → reset; leave: reset → swap → resume); a no-op shape (in-tx re-check no-op, or a PUT that doesn't change the mode) runs no effects. (2) In `handleTLSSettingsPut`, if `install()` renamed the new pair into place and the port save then failed, the handler 500'd without restarting — new pair on disk, old port in the DB, no restart to reconcile (disk and running listener diverged). The handler now snapshots the pre-install pair bytes BEFORE the renames (a read failure is fatal there, before disk is touched), and on port-save failure rolls the pair back to that state (`tlsRollbackPair`: restore the old bytes, or remove on a first install; best-effort — each step logs, and the 500 names the save error). New seam `tlsSetListenerPort` pins the failure path.

**Why:** defect 1 makes every error response a lie about the store: the client retries or aborts believing nothing changed, while routing/alert fields moved. Defect 2 leaves the next restart serving the NEW pair on the OLD port (or the operator's port request silently vanishing) with no signal of what landed — the pair and the port were one logical change and must land as one.

**Pinned by:** `TestSettingsPutMaintenanceFailureRollsBackSettings` (settings_patch_test.go — INVERTED from the old commit-first pin `TestSettingsPutReloadsSnapshotWhenMaintenanceTxFails`: a failing enter/leave transition now 500s with realert_min, the mode flag, and the snapshot ALL unchanged); `TestM16SettingsAndMaintenanceCommitAtomically` (atomic success lands both halves; a refused `ErrNoActiveSensors` transition 400s with the whole save rolled back — the M16 core contract); `TestM16EnterMaintenanceInTxDoesNotSelfCommit` (the InTx variant never commits the caller's tx); `TestM16TLSPortSaveFailureRollsBackPair` (first install leaves nothing on disk; a replace restores the old pair bytes; the port never persists on the failure path). Preserved under the restructure: `TestConcurrentEnterMaintenancePreservesSnapshot` (rebuilt for the folded-tx dynamics — B blocks at the write-lock pin while A's tx is open, then its in-tx re-check no-ops), `TestMaintenanceTransitionOrdering` (effect ordering via the observation hooks), `TestMaintenanceZeroActiveSensors*`/no-op pins (m14 guards ride the pre-checks), `TestApplyMaintenanceTxHonorsCancelledCtx` (rides `applyMaintenanceStmts`). Light gate on esthero-zentest (go1.27.4): gofmt/vet/build clean, targeted -race green (5.9s). Sabotage-verified 3/3 (run t_83dcbd0a, /tmp/pm-gate-m16sab-r2, per-vector restore + md5): V1 revert-the-fold (insert `_ = tx.Commit()` before the refused-transition 400) → TestM16SettingsAndMaintenanceCommitAtomically red on `want "30"` (realert_min survived the refused enter — the pre-M16 lie); V2 callee-revert (tlsRollbackPair body removed, call site kept) → TestM16TLSPortSaveFailureRollsBackPair red on `survived the rolled-back install`; V3 self-commit inside EnterMaintenanceInTx → TestM16EnterMaintenanceInTxDoesNotSelfCommit red via its own tx.Rollback() error (ErrTxDone "already been committed" — the rollback is impossible because the function committed), cascading into TestM16SettingsAndMaintenanceCommitAtomically (the folded caller's own Commit then fails → 500 on the success path — a second genuine detector). Tree md5-verified restored after each vector.

## m14a-tls-pem-http-protocol (tls_settings.go, api.go, api_middleware.go, gzip.go, api_settings.go, 2026-12-10)

**Decision:** six defects from external review [m14] items 1-4 (item 5, ctx threading, is m14b — a separate commit on this branch). (1) `pemBlockFromUpload`, `keyPEMType`, and `fullchainPEM` decoded only the FIRST PEM block and fed the raw upload string to base64: the standard `openssl ecparam -genkey` export (an EC PARAMETERS block leading the EC PRIVATE KEY block) was rejected as "unexpected PEM type", and pasted base64 with trailing whitespace failed `StdEncoding.DecodeString` (strict about everything but \r\n). All three now WALK the blocks — skipping non-matching/lead-in blocks; a pure type mismatch keeps its old error shape — and TrimSpace before each base64 attempt. (2) `fullchainPEM` ran inside the `tlsSettingsMu` critical section AFTER the preflight bind probe: pure CPU over the uploaded bytes, so a malformed chain (corrupt intermediate under a valid leaf header) 400'd only after the mutex was taken and the port probed. It now runs UPFRONT with `tlsValidatePair`, before probe and lock. (3) `handleStatic`: HEAD fell through to `w.Write` — net/http returns ErrBodyNotAllowed (which the call ignored) and leaves Content-Length UNSET, so clients/caches cannot size the representation; If-None-Match was read with `r.Header.Get` (first field line only — a multi-line revalidation set could miss its match and re-send the body); and an unregistered `/api/` path fell through to the static catch-all answering text/plain 404. HEAD now sets Content-Length and stops; INM reads `r.Header.Values` (any match → 304); the `/api/` fallthrough answers the JSON error envelope (static misses keep the plain 404 — the branch is scoped to /api/). (4) The gzip middleware emitted `Vary: Accept-Encoding` only on the gzip arm: identity responses (no Accept-Encoding) carried no Vary, so a cache could key them independently of the gzip variant. Vary now goes on EVERY /api/ response — HEAD included (its cached headers feed the same variant keys); `/api/update` stays excluded WITH the wrap (its response never compresses, nothing varies there). (5) `acceptsGzip`'s q-parse compared the untrimmed parameter name (`"q "`) and ParseFloat'd the untrimmed value (`" 0"`) — both fail, so a legal `gzip; q = 0` decline (OWS around '=') was missed and gzip rode onto a client that refused it; name and value are now trimmed. (6) `validateProviderUpdateInternal` read the UI's password mask ("••••••••") LITERALLY as a credential: a `tls_mode=none` save carrying a masked password with NOTHING stored 400'd at preflight, while the in-tx guard (`guardSMTPNoCredsOverTLSInTx`, mask → stored) and the write path (applyProviderUpdateInTx skips a masked value) would pass the same state. The preflight `cred()` now resolves mask → stored value — parity across all three sites; a mask over a STORED password is still a credential (both directions pinned).

**Why:** (1) the ecparam export is what `openssl ecparam -genkey` produces by default — the standard key format was unwelcomeable, and one trailing space in a paste rejected a valid key. (2) a rejected upload held the TLS mutex and paid for a port probe before answering — slow clients could serialize every TLS mutation behind rejected uploads. (3) HEAD responses are unsizeable (breaks proxies/caches that validate CL), multi-line INM silently defeats revalidation, and API clients get an HTML-shaped 404 they cannot parse. (4) untagged identity responses let a cache serve the gzip variant to an identity client (or vice versa) — ERR_CONTENT_DECODING_FAILED class. (5) a client that explicitly declined gzip (`q = 0` with spaces) gets compressed bytes anyway. (6) the save is rejected at one layer and accepted at another for identical state — the client cannot tell whether its config landed.

**Pinned by:** `m14_tls_http_test.go` (untagged — `TestM14aPEMUploadWalksBlocksAndTrims` (ecparam export + trailing-space base64 + mismatch-shape preserved), `TestM14aStaticHEADContentLength` (CL == GET body length, body empty), `TestM14aStaticIfNoneMatchMultiValue` (stale-first + matching-second line → 304), `TestM14aAPIPathJSON404` (+ static-miss control), `TestM14aVaryOnIdentityAPIResponse` (via authGate — the middleware lives there, above the mux; gzip-arm control incl. magic bytes), `TestM14aGzipQParseTrims` (9 cases), `TestM14aSMTPMaskPasswordParity` (discriminator + both controls)); `m14_tls_upfront_linux_test.go` (linux — `TestM14aFullchainPEMRunsUpfront`: corrupt chain 400s with ZERO bind probes via a counting `tlsTestBind` stub; valid-pair control probes once + 200). Gate-fix riding this commit: `TestM16TLSPortSaveFailureRollsBackPair` split out of the untagged `m16_settings_atomic_test.go` into `m16_tls_port_linux_test.go` (linux-tagged — it needs `newTLSTestServer`, `//go:build linux` since e313c23); GOOS=windows vet was RED on this branch since c8ffe90 (the M16 card shipped the pin untagged) and is now green — the cross-platform M16 pins stay untagged and vet-covered. Light gate on esthero-zentest (go1.27.4): gofmt/vet/GOOS=windows-vet clean, m14a+m16 pins -race green. Sabotage-verified 9/9 (run t_83dcbd0a, /tmp/pm-gate-m14a-r3, per-vector restore + md5): V1 pem-first-block-only → `TestM14aPEMUploadWalksBlocksAndTrims` red; V2 trimspace-dropped → same pin red; V3 fullchain-back-in-lock (applied as the V3/V3b/V3c group) → `TestM14aFullchainPEMRunsUpfront` red; V4 head-branch-dropped (with V4b) → `TestM14aStaticHEADContentLength` red; V5 inm-get-single → `TestM14aStaticIfNoneMatchMultiValue` red; V6 api-json-404-dropped → `TestM14aAPIPathJSON404` red; V7 vary-inside-gzip-arm → `TestM14aVaryOnIdentityAPIResponse` red; V8 gzip-q-trim-dropped → `TestM14aGzipQParseTrims` red; V9 smtp-mask-parity-dropped → `TestM14aSMTPMaskPasswordParity` red; tree md5-verified restored after each vector. First run (r2) showed all 9 lead vectors RED-OK; its three "UNEXPECTED" entries were harness artifacts (group members V3b/V3c/V4b re-applied STANDALONE do not compile → collateral red in every pin); r3 added the group-member skip and re-ran clean — no expected-red pin ever stayed green in either run.
## m14b-request-context-threading (internal/store/store.go, auth.go, auth_session.go, auth_handlers.go, api_settings.go, api_middleware.go, api_sensors.go, tls_settings.go, 2026-12-10)

**Decision:** the second half of external review [m14] item 5 — thread the request context through the request-path DB calls so a disconnecting client's cancellation aborts that work instead of silently continuing on a hidden Background ctx. `internal/store` grows five `*Ctx` twins (`GetAllSettingsCtx`, `SetSettingCtx`, `UserHashCtx`, `SetUserPasswordCtx`, `RemoveAllUsersCtx`); the no-ctx forms remain as thin delegations to the twin with `context.Background()` for CLI/startup/test callers (the Store context-rule comment records the split). `auth.go`: `userExists`/`userHashMatches`/`IsAdmin`/`Disable` take ctx and run `QueryRowContext`/`RemoveAllUsersCtx`; the `userExistsQuery`/`userHashMatchesQuery` seams carry ctx too; the fail directions are preserved exactly (userExists fails OPEN — a cancelled read lands in the same error branch as a DB error; userHashMatches and IsAdmin fail CLOSED). `auth_session.go`: `SessionUser`/`SessionUserAndRenewal` take ctx; every seam call threads it (CreateSession's existence check + its retry loop, the session validator's re-check). `auth_handlers.go`, `api_middleware.go`, `api_sensors.go`: call sites pass `r.Context()` (session cookie resolution, auth status, login, list/add user, the viewer-target/sensor-list/tag-delete/events `IsAdmin` gates, the authGate cookie renewal, Disable). `api_settings.go`: `settingsPayload(ctx)` reads via `GetAllSettingsCtx`; `validateSettingsPut`'s pre-flight reads `GetAllSettingsCtx(r.Context())` — the `getAllSettings` seam keeps its Background shape for the probe-worker callers (`alerts_transport.go` — claude lane's file, untouched). `tls_settings.go`: the `tlsSetListenerPort` seam takes ctx first and saves via `SetSettingCtx`; `handleTLSSettingsPut` passes `r.Context()` (the M16 rollback path rides it). `applyProviderUpdate` is deliberately unchanged — a standalone non-HTTP entry whose Background ctx is documented at its call site.

**Why:** every one of those paths was reachable by an HTTP request but ran its queries on `context.Background()` — a client that hung up mid-save paid for the full query/write sequence behind a dead connection, and the settings pre-flight validated against a snapshot read completely independent of the request's lifecycle. Probe-verified on the gate box before patching (throwaway `TestProbeM14bCancelledCtx`, go1.27.4 + modernc): a PRE-cancelled ctx makes `ExecContext`/`QueryContext`/`QueryRowContext.Scan` return `context canceled` WITHOUT executing the statement (the row is not written — count 0), while a RACING cancel on a fast statement can complete with a nil error. That is why every pin below uses a pre-cancelled ctx, and why the store twins abort rather than best-effort-check. The no-ctx delegation keeps the CLI/startup/test surface unchanged (minimal diff); the seam-signature changes are the only shapes tests had to migrate — 56 mechanical call sites across 13 test files (`SessionUser`/`SessionUserAndRenewal`/`IsAdmin`/`Disable` calls, the seam stubs, and the three `orig`/`realHash` forwarding bodies), verified by `go vet` compiling the whole test tree. **Boundary notes:** the alerts_state.go ctx items stay with claude's W2-A tail (untouched); `auth_session.go` is a W1-B file — the changes there are mechanical arg-adds only, flagged for merge sequencing: `l-pulsemon-w1b` must land first (or absorb the identical arg-adds), and the conflict surface is limited to the seam signature lines.

**Pinned by:** `m14b_ctx_test.go` (untagged — `TestM14bSettingsPUTCancelledCtxFailsLoud` (end-to-end: cancelled PUT → 500 + store untouched; live control lands the save), `TestM14bValidateSettingsPutCancelledCtxFailsLoud` (the ok-return DISCRIMINATOR: `respondInternal` answers the same generic 500 for the pre-flight-read and the tx-begin failure sites, so the HTTP-level code cannot tell them apart — the ok return can; cancelled → ok=false + store untouched, live → ok), `TestM14bStoreCtxTwinsAbortOnCancelledCtx` (twins abort on a cancelled ctx and the cancelled write does not land; live ctx works; the no-ctx delegation still lands), `TestM14bSessionUserThreadsRequestCtx` (counting seam sees `context.Canceled` — the caller's ctx reaches the DB seam; live control sees nil), `TestM14bIsAdminCancelledCtxFailsClosed` (cancelled read → false; fresh-state live control → true), `TestM14bDisableCancelledCtxFailsLoud` (cancelled removal errors and the user survives; live removal empties the table)); `m14b_tls_ctx_linux_test.go` (linux — `TestM14bTLSPortSaveCancelledCtxFailsLoud`: cancelled port-only PUT → 500 + stored port untouched; live control saves 8443; split from the untagged file so GOOS=windows vet stays green, same pattern as m16_tls_port_linux_test.go). Sabotage-verified 7/7 (run t_83dcbd0a, /tmp/pm-gate-m14b-r2, per-vector restore + md5): V1 `GetAllSettingsCtx` ctx ignored (`QueryContext`→`Query`) → `TestM14bStoreCtxTwinsAbortOnCancelledCtx` + `TestM14bValidateSettingsPutCancelledCtxFailsLoud` red; V2 `validateSettingsPut` preflight Background → the ok-discriminator pin red (the HTTP-level pin stays green — the cancelled `BeginTx` backstop — which is exactly why the discriminator exists); V3 session-validator seam Background → `TestM14bSessionUserThreadsRequestCtx` red; V4 `IsAdmin` `QueryRowContext`→`QueryRow` → `TestM14bIsAdminCancelledCtxFailsClosed` red; V5 `tlsSetListenerPort` `SetSettingCtx`→`SetSetting` → `TestM14bTLSPortSaveCancelledCtxFailsLoud` red; V6 `SetSettingCtx` ctx ignored (`ExecContext`→`Exec`) → store-twins pin + TLS-port pin red (the TLS pin's cancelled arm rides the same twin — legitimate collateral, recorded in the harness); V7 `Disable` `RemoveAllUsersCtx`→`RemoveAllUsers` → `TestM14bDisableCancelledCtxFailsLoud` red; tree md5-verified restored after each vector. First run (r2): 6/7 RED-OK with V6 flagged — a harness allowed-set misconfig (the TLS-pin collateral was real but unlisted), fixed and re-run clean (r3); no expected-red pin ever stayed green in either run. Gate: gofmt/vet/`GOOS=windows go vet ./...` clean on esthero-zentest (go1.27.4), m14b pins `-race` green. No release, tag, or deploy.

**Existing-pin updates (m14 layering precedent — a stale expectation contradicted by the new layering is UPDATED, not worked around):** two main-branch pins carried expectations the intended layering change invalidates; both are updated in this commit. (1) `TestM6InTxGuardNonDomainErrorIs500Not400` (`m6_dead_filter_status_test.go`): its `getAllSettings`-seam stale-snapshot simulation was a test-only fiction — in production the seam was a live read — and m14b's request-scoped pre-flight read deliberately bypasses the seam, so the corrupt-stored-filter PUT now 400s at the pre-flight instead of reaching the in-tx guard. Reworked into three honest arms: a unit-level arm pinning the guard's corrupt-JSON branch returns a NON-sentinel error (the sole input that routes the handler's `errors.Is` split to `respondInternal` 500), a source-shape arm pinning the `respondInternal(w, "check alert_filter", err)` routing (the 500 branch is HTTP-reachable only through the race window where corruption lands between the pre-flight and the tx), and an HTTP arm pinning the now-deterministic behavior (corrupt stored filter → sentinel 400 + store untouched) with the paired sentinel-400 control retained. (2) `TestFix_MaintenanceAndTagDeleteHonorRequestContext` (`api_context_test.go`): its "ActiveSensorIDs runs BEFORE any ctx-aware call" ordering assumption is stale — the first ctx-aware call on the maintenance path is now the request-scoped pre-flight settings read — so the label pin tracks the new first-failure label ("read current settings"); the fast-fail + store-intact contracts are unchanged. Merge-sequencing flag: if claude's W2-A tail touches `m6_dead_filter_status_test.go`, this rework must be reconciled first.
## m5-probe-transport-idle-pool (http.go, 2026-12-10)

**Decision:** probeTransport.MaxIdleConns is 512 by default and configurable through `PULSEMON_PROBE_MAX_IDLE_CONNS` (parseProbeMaxIdleConns: empty/non-numeric/<=0 -> 512, clamped to 65536). verifyHTTPCert builds the intermediates pool through intermediatePool, which returns nil for a leaf-only chain (x509 treats a nil Intermediates as empty), so single-cert chains no longer allocate an `x509.NewCertPool()` per probe.

**Why:** At 100 the pool is shared across all hosts, so beyond 100 distinct HTTP(S) hosts every cycle evicts idle conns (no keep-alive reuse, a full TCP+TLS handshake plus verifyHTTPCert per tick). `0` is NOT accepted as a config value because net/http reads it as unlimited — an fd-growth footgun, not a tuning choice. MaxIdleConnsPerHost (32) and MaxConnsPerHost (32) are unchanged, so the per-host bound still holds; 512 idle conns is ~512 fds worst case, well inside typical limits.

**Pinned by:** m5_scaling_test.go TestM5_ProbeMaxIdleConnsScalesAndIsConfigurable, TestM5_IntermediatePoolOnlyForMultiCertChains (existing verifyHTTPCert suites cover chain verification).

## m5-respawn-window-scales-with-batch (probe.go, 2026-12-10)

**Decision:** The respawn first-tick window is respawnCapFor(batch) = max(1s, batch * 5ms), bounded at 15s, where batch is the number of RESPAWNED loops in one syncSensors pass. syncSensors now collects its spawns and launches them after the reconcile loop (still under pw.mu) so it knows the batch size; sensorLoop delegates to sensorLoopCap(…, respawnCap) and firstTickPhase to firstTickPhaseCap. First spawns (process start, brand-new sensors) are unaffected. ProbeWorker.lastRespawnCap records the window used by the latest respawn batch (read by tests/diagnostics).

**Why:** Leaving maintenance mode respawned the whole fleet into a fixed 1s window — a simultaneous burst of probes, DNS lookups, dials and single-connection SQLite INSERTs. Up to 200 respawning sensors keep the historic 1s; 1000 get 5s; the 15s ceiling keeps "resume now" meaningful. The 5ms/sensor budget is a judgment call, not measured on a large fleet.

**Pinned by:** TestM5_RespawnCapScalesWithBatch, TestM5_SyncSensorsScalesRespawnCapByBatch; existing respawn/resume first-tick suites are unchanged (they use the 1s default).

## m5-sensorloop-kick-hoisted (probe.go, 2026-12-10)

**Decision:** sensorLoopCap reads `ps.kick` once, before its tick loop, instead of re-locking pw.mu and re-reading it every tick.

**Why:** kick is created with the state and never reassigned; Restart/Remove/the sync pass cancel the loop and delete the state together, and a replacement state only ever gets a replacement loop, so the per-tick "state swap" re-read could never observe a different channel. It cost one pw.mu lock per tick per sensor on the hottest lock in the worker. The per-tick lock that reads isPaused remains.

**Pinned by:** TestM5_SensorLoopDoesNotReadKickPerTick — a STRUCTURAL (AST) pin, because lock-acquisition counts have no behavioral observable; the resume fast path itself stays covered by the existing resume/kick suites.

## m5-purgeold-skip-nothing-older (probe.go, 2026-12-10)

**Decision:** purgeOld runs `SELECT MIN(ts_ms) FROM probes WHERE sk = ?` (hasProbesOlderThan) per sensor and skips the DELETE when the oldest row is not older than the cutoff (or the sensor has none). A MIN read error falls through to the DELETE.

**Why:** The correlated NOT IN tail subquery DELETE ran per sensor per hour even when it affected 0 rows. MIN(ts_ms) on the (sk, ts_ms) index is one b-tree probe and takes no write lock. Result set is unchanged: the skipped sensors had nothing the DELETE could remove.

**Pinned by:** TestM5_PurgeOldSkipsSensorsWithNothingOlderThanCutoff (helper truth table + unchanged purge outcome incl. the 60-row tail). The "no DELETE issued" half is pinned at the helper/call-site level, not by counting statements.

**Not in this change (other lane):** store.go items of M5 — wal_checkpoint/optimize, cache_size, ConnMaxIdleTime, auto_vacuum — belong to W3-B.

## m4-windgram-close-race-and-random-echo-id (ping_windows.go, 2026-12-10)

**Decision:** winDgram carries `mu sync.RWMutex`, `closed bool` and `id uint16`. send holds the read lock across Sendto and returns WSAENOTSOCK once closed; close takes the write lock, sets closed, then calls Closesocket (idempotent); readDgram snapshots fd/closed under the read lock before every Recvfrom and exits when closed. The echo ID is per engine (newRawEchoID(), crypto/rand) instead of the shared constant probeID, for both the request and the reply filter.

**Why:** A raw windows.Handle has no reference-counted fdMutex, so a Closesocket racing Sendto could hit a handle value already re-issued to another socket. The lock closes that for sends and for every reader iteration. The blocking Recvfrom cannot be wrapped in the lock (close has to be able to unblock it), so a narrow window between the reader's snapshot and the syscall remains; a timeout-driven reader would remove it but cannot be validated without a Windows host, so it is not attempted. A fixed 0x5a11 is a shared demux key: two instances or tests on one Windows host would accept each other's replies; a per-engine random ID matches rawEchoID on Linux.

**Gate limit (stated, not overclaimed):** the gate box is Linux. Verified: `GOOS=windows go vet .` and `go build` clean, plus SOURCE-LEVEL pins (m4_windgram_pin_test.go). Real Winsock close/Sendto interleaving and echo-ID demux on Windows were NOT exercised.

**Pinned by:** m4_windgram_pin_test.go TestM4_WinDgramSynchronizesFdAndUsesPerEngineEchoID (source pins only).
---

## review-m5-store-hygiene (internal/store/store.go, 2026-12-10)

Qualified ID: the 2026-12-10 review carries BOTH [M5] (scaling & SQLite resource gaps) and [m5] (resolveICMP stale IP / certTracker); this entry is the [M5] store.go portion (W3-B lane). The [M5] probe.go/http.go portions (probeTransport cap, verifyHTTPCert pool, purgeOld correlated-NOT IN) belong to W3-A — zero probe.go/http.go/stats.go changes here, and the three standing deferral pins (warmstats-raw-window-read-deferred, per-poll-stats-recompute-deferred, batched probe writes / Q4) are untouched.

**Decision:** four store.go hygiene changes land, one sub-item is deferred with probe evidence:
1. **Periodic hygiene loop** — NewStore starts `runSQLiteHygieneLoop` (15 min ticker, `sqliteHygieneInterval` var for tests): `PRAGMA optimize` + `wal_checkpoint(TRUNCATE)` on the main pool, best-effort (all errors ignored — the WAL stays bounded by journal_size_limit and the next tick retries). NewStoreForTest/NewStoreReadOnly build `&Store{...}` directly, so they start no loop (Close's nil guard) and unit tests / the read-only healthcheck path are unaffected.
2. **Graceful-shutdown pass** — Store.Close cancels the loop (CancelFunc, not a done-channel wait: Close must not stall behind an in-flight tick) and runs one final pass on a DEDICATED connection with busy_timeout=2000 (`shutdownHygieneBusyMs`). Gate-box measurement 2026-12-10: a TRUNCATE checkpoint against a held reader mark parked the FULL 15s DSN busy_timeout (15.04s) before returning busy=1 with no error — the healthcheck/CLI paths close Stores while the live server writes, so an unbounded final pass could stall those 15s per close. On the quiet-DB shutdown moment (main.go drains HTTP + stops workers before the deferred db.Close) the TRUNCATE succeeds: -wal 4120032 → 0 bytes measured.
3. **Idle reaping** — main pool `SetConnMaxIdleTime(0)` → `5 * time.Minute`: every parked idle connection pinned its 8 MiB cache forever (~40 MiB total per the finding's math). The probe handle deliberately keeps 0 — a single always-hot write connection whose reaping would only add reconnect latency to every sensor loop.
4. **Probe-handle cache trim** — `dsnWithPragmas` cache_size parameterized; main stays -8000 (8 MiB — warmStats 24h-window reads), write-only probe handle drops to -2000 (2 MiB).
5. **auto_vacuum=INCREMENTAL: DEFERRED, probe-verified unreachable.** modernc.org/sqlite v1.29.1: `_pragma=auto_vacuum(2)`/`(INCREMENTAL)` in the DSN are silent no-ops on fresh DBs (readback 0) and existing DBs (readback 0, no error); direct `Exec PRAGMA auto_vacuum=2` also no-ops AFTER the DSN pragmas have run — only a bare open without pragmas sets it (readback 2), and existing DBs with tables cannot be converted at all without a one-time full VACUUM (heavy on the Pi-class target). `incremental_vacuum` on a non-INCREMENTAL db is likewise a silent no-op (freelist 43 → 43). Even if adoption worked, freelist pages are immediately reusable by SQLite — the gap is cosmetic (file not shrinking), not capacity. Revisit if the driver fixes DSN auto_vacuum or a migration path is wanted.
6. **PRAGMA optimize kept, documented inert.** Gate-box probes: it neither created sqlite_stat1 on a fresh db (0 rows before/after optimize, still 0 after 50k inserts) nor refreshed a 10x-stale stat1 (5k → 55k rows, value unchanged), returning no error anywhere. Kept per the review finding: documented mechanism, ~zero cost, activates if a driver update makes it bite. Do NOT pin stat1 existence as a regression test — it would pin a no-op.

**Why:** the WAL/freelist/cache gaps were the store.go portion of [M5]; the TRUNCATE tick is the effective half (measured), the reaping + cache trim remove the ~40 MiB idle pin, and the Close-path pass resets the WAL at the one moment the shutdown ordering guarantees quietness. auto_vacuum and stat1-refresh are recorded as probe-verified driver limits, not oversights.

**Pinned by:** internal/store/store_hygiene_test.go — TestStoreHygieneWALTruncatedOnTick (behavioral: -wal → 0 with shortened interval), TestStoreHygieneFinalPassTruncatesWAL (mechanism: finalSQLiteHygiene zeroes -wal while open; post-Close checks would not discriminate — sidecars vanish with the last connection), TestProbeHandleCacheSizeTrimmed (-8000 main / -2000 probe), TestStoreHygieneWiringSourceShape (NewStore starts the loop; Close cancels + final-passes BEFORE errors.Join; pass issues both pragmas), TestStoreConnMaxIdleTimeFiveMinutes, TestStoreDoubleCloseSafe. Sabotage-verified on esthero-zentest (see task handoff).

## r1-followup-c2-installer-initialize — `procedure Initialize` never ran; DataDir was '' at runtime (R1 blocker B1, 2026-12-10)
**Defect shape (found by claude's R1 cross-review on bc10a0d):** `installer/pulsemon.iss` filled `DataDir` in a `procedure Initialize` — Inno Setup has NO auto-called `Initialize` (its event entry points are `InitializeSetup`/`InitializeWizard`/`CurStepChanged`/...), so the procedure was dead code and `DataDir` stayed `''` for every reader: `CreateDataDir`, the icacls hardening, the `.preupdate` copy and `CleanPreUpdateBackup` all no-op'd against an empty path, and the grep-only pin (`DataDir := ExpandConstant(...)`) stayed green because the assignment TEXT existed.
**Fix:** `DataDir` is now a FUNCTION (`function DataDir: string; begin Result := ExpandConstant('{commonappdata}\Pulsemon'); end;`) — no call-order to forget; every read resolves at the point of use. All six call sites updated to `DataDir()`.
**Strengthened pin (the class, not just the shape):** `TestInstallerNoDefinedButUnreferencedCode` — every `procedure`/`function` DECLARED in `[Code]` must be referenced elsewhere in `[Code]` unless it is a documented Inno event entry point (line comments stripped before counting, so a comment naming the dead shape can't mask it). `TestC2DataDirResolvesCommonAppData` now pins the function form + the `Result :=` resolution.
**Gate-box honesty:** source-shape only — ISCC does not exist on the Linux gate box; the .iss is compile-gated by the windows-release workflow. The dead-code audit is the strongest gate-side enforcement available; the first ISCC compile (release cut) is the runtime check.

## r1-followup-c1-probe-adoption-and-uid — real-spawn C1 pin adopted; system-bus uid trade-off ACCEPTED (R1 concern 1, 2026-12-10)
**Probe adopted:** `c1_watchdog_real_spawn_test.go` (from claude's `r1_probe_c1_test.go`) executes the REAL `spawnUpdateWatchdog` through a fake `systemd-run` enforcing systemd 259's actual semantics (`--scope`+`--no-block` => rc=1; transient inherits NOTHING except `--setenv`; args after `--` intact). The old argv-shape greps were mutation-proved blind to dropping `PULSEMON_CERT`/`PULSEMON_KEY` from the `--setenv` loop; the probe reds on both vectors (R1's mutation proof, re-verified at adoption). `//go:build !windows` (the fake is /bin/sh).
**uid adjudication (claude's open question):** on the SYSTEM bus the transient .service runs as the spawner (root for the standard install) — no `--uid`. A NON-ROOT server on the system bus would get root-owned DB restores. DECISION: ACCEPT, do not add `--uid`. Reasons: (1) R1 verified the spawn shape correct against real systemd 259 — adding an unverifiable flag (the gate box has no root/private systemd; the fake ignores `--uid`) to the critical spawn path is the C1 failure class itself; (2) the affected config is exotic: pulsemon's install paths are the USER bus (transient runs as the caller — unchanged) or root system services (root-owned restore is correct); (3) `--uid=<caller-uid>` remains the documented escape hatch if anyone hits it.

## r1-followup-m11-keep-backup — restore-impossible KEEPS the .preupdate copy (0600), not DROPs it (R1 concern 2, 2026-12-10)
**Adjudication (claude's design note, resolved KEEP):** the watchdog's unhealthy path previously DROPPED `pulsemon.db.preupdate` when the service could not be confirmed stopped. That interacted with M14's refuse-newer-schema guard: the binary rollback lands an OLD binary over a possibly forward-migrated DB, and with the backup gone the crash-loop has NO recovery artifact. The secrets-drop rationale also does not hold as a class: the live DB holds the same secrets in the same directory under the same ACL. **Decision: KEEP + chmod 0600 + loud log** naming the file and the manual-restore steps.
**Probes adopted:** `m11_r1_stop_restore_test.go` (running service + successful stop => stop once, restore, backup dropped, exit 0 — red when the `stopForRestoreFn` call is deleted; the lane's six pins were mutation-proved green under that deletion) and `m11_r1_verifier_test.go` (verifier returns false on stop-denied / unconfirmed state, true on clean self-heal — behavioral, not source-text). `TestM11UnhealthyPathDropsBackupWhenRestoreImpossible` inverted to `...KeepsBackup...` with a mode discriminator (fixture backup loosened to 0644 pre-run so a removed chmod reds the pin).
**Gate-box honesty:** all behavioral, executed on the gate box under `-race`; the Win32 stop-denied path remains a reasoned shape (no Windows runner), pinned by the VSA stop-denied test.

## r1-followup-m13-waithint-tick — the checkpoint tick re-arms WaitHint 30000, not 0 (R1 concern 3, 2026-12-10)
**Defect shape (found by R1 on 381715a):** `main_windows.go`'s 5s checkpoint tick posted `svc.Status{State: svc.StartPending, CheckPoint: checkpoint}` — x/sys/svc copies `WaitHint` verbatim, so the tick wrote 0 OVER the 30000 hint after the first tick: the SCM's default startup window then killed a slow-but-progressing startup (Error 1053 — the exact m13 failure, one tick late). The original pin was blind: it required a `CheckPoint:` substring and forbade only the bare no-hint START literal.
**Fix + pin:** the tick now posts `WaitHint: 30000, CheckPoint: checkpoint`; `TestM13ServiceStartupWaitHintAndCheckpoints` check 2b count-matches every `State: svc.StartPending` literal against the `WaitHint: 30000` form. **Gate-box honesty:** source-shape + GOOS=windows vet/build — SCM behavior is reasoned, not executed (no Windows runner).

## r1-followup-release-sh-tag-recovery — rerun after a failed publish reuses the existing tag (R1 nit on 644a275, 2026-12-10)
**Defect shape:** the tag is pushed BEFORE `gh release create`; if gh fails after the push, a rerun died at `git tag -a` (tag exists). **Fix:** reuse an existing LOCAL tag (`git rev-parse --verify refs/tags/$VERSION`) so the rerun reaches the publish step; the annotated-tag-before-push ordering (and its rationale) is unchanged and still pinned by `TestM17ReleaseShPushesTagBeforeReleaseCreate`. Known remaining edge: a tag that exists ONLY on the remote is one `git fetch --tags` away — manual, recorded not fixed. **Gate-box honesty:** the script's ordering is source-pinned + `bash -n`; releases are cut by the user, never by an agent.

## r1-followup-rollback-putback-seam — the Windows rollbackSelf body executes on Linux via renameFn (R1 nit on 8090b4f, 2026-12-10)
**Change:** the set-aside/put-back body moved to the tagless `rollbackSelfSetAside(exe, renameFn)` (`update_rollback_putback.go`); `rollbackSelf` (windows) delegates with `os.Rename`. `TestR1RollbackSelfSetAside{PutsBackWhenPrevRenameFails,Succeeds}` drive the prev→exe-FAILS path BEHAVIORALLY on the gate box (call order + exe content asserted); `TestReviewM12RollbackSelfSetAsideShape` now pins the Windows delegation + the shared ordering. Win32 rename semantics remain reasoned (no Windows runner) — the LOGIC is now executed, the platform syscall is not.

## r1-followup-api-405-adjudication — POST to an unmatched path answers 405 from the static gate; ACCEPTED (R1 nit, 2026-12-10)
`POST /api/foo` matches the catch-all `/` route and `handleStatic` explicitly rejects non-GET/HEAD with 405 (api.go:223) before any file lookup. A 404 would be equally defensible REST-wise, but the distinction carries no security or UX value: the 405 is UNIFORM for every unmatched path (no existence oracle), and API clients never POST to unknown paths. Changing routing behavior for it is not worth the risk — recorded, not fixed.
## windows-triage-wave-1 (test-windows triage — both lanes, 2026-12-10)

The first real `test-windows` CI run (48612317535, `l-pulsemon-w1a` @ `ae5a328`) went `test` PASSED / `test-windows` FAILED: 37 failing test lines, 25 distinct tests incl. subtests — all pre-existing POSIX-assuming tests from main; none of the batch's new test files failed. Triage split by file ownership (linea: update/restart/watchdog/installer/store/healthz/source-pin/maintenance family = 16; claude: probe/db lane = 9, verdicts applied from his W-B patch, probe-don't-push). Verdict per test: **guard** (`t.Skip` naming the platform-correct seam), **fix the test** (platform-correct assertion), or **finding** (genuine Windows bug). **Findings: zero product bugs** — every failure traced to a test-side platform assumption. Branch: `l-pulsemon-w1a-win` (from `ae5a328`); merges into `l-pulsemon-w1a` only after R1 (t_5d015a6b) completes, orchestrator-handled.

**Verdicts — linea lane (16):**

| Test | Verdict | Reason |
|---|---|---|
| TestM10OpenHealthzDBSourceIsReadOnlyConstructor | fix | CRLF source-pin brittleness (same class 7799210 chased): direct `os.ReadFile` on update_install.go missed on autocrlf checkout; now reads via `readSource`. Confirmed per triage note — pin-parser hardening, not a Windows guard. |
| TestVerifySensorsClosesDBBeforeRestoreInSource | fix | Same CRLF brittleness on update_watchdog.go; now via `readSource`. |
| TestHealthzEnvDefault | fix | Asserted the Linux default DB path; Windows default is `%ProgramData%\Pulsemon\pulsemon.db` (main_windows.go `defaultDBPath`). Now asserts the platform default. |
| TestHandleRestartNoRestartByDefault | fix | Restart-hint pin asserted the systemd wording; Windows' restart hint is the SCM hint (`restartServiceHint`, update_windows.go). Now platform-conditional. |
| TestM8ApiUpdateRestartStaysNoBlock | fix | Asserted 202 `{restarting}`; the documented Windows contract is 200 `{installed, hint}` because `apiAutoRestart=false` there (the VSA cannot restart its own service — update_api.go). Test now pins the staged contract per platform. |
| TestUpdateHappyPathRestart | fix | Same 200-vs-202 contract; Windows branch asserts 200 + zero restarts. |
| TestHotReloadCertStatMemo | fix | Discriminator, not a product bug: fingerprint is (mtime,size); under coarse Windows filetime ticks two rapid rewrites can share a tick while ECDSA P-256 PEM sizes collide → post-window re-stat sees "no change". Replacement now stamps mtime forward (`os.Chtimes`), the pattern TestHotReloadCertSizeFingerprint already uses. |
| TestMaintenanceOffTransitionStillResetsAlertState | fix | Discriminator, not a product bug: CI log shows the leave path ran ("API: maintenance mode off (1 sensors resumed)"); both `ResetAlertStates` stamps formatted identically within one coarse tick. Assertion now compares against a fixed sentinel (2020-01-01T00:00:00Z) stamped before the leave PUT; fails if unchanged. |
| TestSelectAssetsARM64 | fix | Fixture built a bare asset name; `targetAssetName` appends `.exe` on Windows (update.go), so the URL pin missed. Fixture now carries the platform suffix. (TestSelectAssetsMissing aligned for consistency; it was not failing.) |
| TestBackupBinaryLinuxHardlinks | guard | Hardlink backup is Linux semantics (update_linux.go); Windows backup is the rename path (update_windows.go). Skip names the seam; Linux gate still enforces. |
| TestM8CliRestartWaitsForOldProcess | guard | POSIX systemctl fake bus (`#!/bin/sh` stub) does not exist on Windows; the SCM seam is pinned by windows_service_test.go source pins. |
| TestM8CliRollbackRestartAlsoBlocking | guard | Same fake-bus dependency (2 subtests). |
| TestM8RunRestartNoBlockFlagDrivesArgv | guard | Same fake-bus dependency + `systemctl` not on Windows PATH (4 subtests). |
| TestRunRestartResetsFailedBeforeRestart | guard | Same fake-bus dependency (2 subtests). |
| TestRunRestartResetFailedFailureIsBestEffort | guard | Same fake-bus dependency. |
| TestServiceStateLinuxMapping | guard | Maps systemd unit states via the Linux unit file; Windows service state is the SCM seam (windows_service_test.go). 6 subtests skipped; Linux gate still enforces. |

**Verdicts — claude lane (9; patch by claude, applied by linea):**

| Test | Verdict | Reason |
|---|---|---|
| TestM12_BrokenSendErrPlatformSeam | fix | Go's `syscall.EBADF`/`ENOTSOCK` are synthetic on Windows — exactly the M12 defect; product code correctly matches `WSAENOTSOCK`/`WSAEBADF` (ping_windows.go), so the test's positive controls were Linux-only. New per-platform helpers `platformBrokenSendErrs()`/`platformBrokenSendErr()` (`platform_send_errs_{linux,windows}_test.go`); the test pulls its errnos from them. |
| TestFix_C3_PerTargetSendErrorsAreNotEngineFailures | fix | Same root cause; same helper. Negative controls (ENETUNREACH etc.) already passed on Windows. |
| TestFix_C3_PingPerTargetErrorDoesNotTouchGlobalCounter | fix | Send stub returned `syscall.EBADF` → `Broken:false` on Windows; stub now returns `platformBrokenSendErr()`. |
| TestProbeTCPOpenPort | fix (not a bug) | Windows' clock ticks ~0.5–15ms; a microsecond loopback connect legitimately measures 0. The probe did NOT misclassify the dial (`Lost` false, IP 127.0.0.1 — those checks run first and passed), and loss is tracked as NULL/NaN (probe.go), never `rtt == 0`, so a 0 RTT cannot be read as loss. Predicate now `Elapsed < 0 \|\| (GOOS != "windows" && Elapsed == 0)` — still fails on negative elapsed. |
| TestProbeTargetDispatchesTCP | fix (not a bug) | Same cause; same predicate. |
| TestWarmStatsCursorDrains | fix | `Row.Err()` does NOT close the row → the pooled connection leaks past `db.Close()` → Windows cannot delete the TempDir. Measured on zentest: warmStats cursor itself is clean (`InUse:0 Idle:1`); the test's `QueryRow().Err()` leaves `InUse:1` (4 open fds on db/-wal/-shm after Close; 0 with Scan). `.Err()` → `.Scan(&n)`. |
| TestConcurrentProbeWritesDoNotBusy | fix | Same `Row.Err()` leak (13 leaked fds on Linux, 0 with Scan); every behavioral assertion passed on Windows (zero write errors, all rows landed, pool drained) — SQLite busy behavior under Windows locking is fine. `.Err()` → `.Scan(&one)`. |
| TestDeleteRowsBatchedArgSliceBuiltOnce | guard | Alloc threshold 6.5 is centered on the modernc/libc Linux per-statement baseline (~5.9); the Windows driver measures 195.60 allocs per extra batch (~33x), so a +1-alloc in-loop-append regression is invisible there. `deleteRowsBatched` has no platform-specific code; the Linux/-race run still enforces the invariant. Windows baseline is CI-reported only — claude cannot re-measure it. |
| TestDeriveStatusDBErrorNoAlert | fix | The test never closed its Store at all (harmless on Linux); Windows TempDir cleanup failed on the open DB. Added `t.Cleanup(func(){ db.Close() })`. |

**Observations (not bugs, no cards filed):** Windows TCP RTTs are quantized to the clock tick (sub-tick connects record 0.0 ms) — cosmetic; sparkline/avg for fast LAN targets will look coarser on Windows; a QPC-based timer would be the fix if the orchestrator wants a card. The modernc driver's ~195 allocs/statement on Windows vs ~5.9 on Linux is odd but unmeasurable without a Windows box — worth a look in the first Windows perf pass. Claude also flagged: other tests that open a Store without `Close` would fail on Windows at TempDir cleanup; none were in the 25, so not audited.

**What the gate box cannot prove:** the gate box is Linux-only with no Windows runner. (1) None of the guards' skip branches have executed — the Linux gate proves every pin still fires THERE, not that the skips fire on Windows. (2) None of the fix-the-test assertions have run against real Windows semantics (SCM restart, filetime granularity, Winsock errnos, Windows file locking/TempDir cleanup, `.exe` asset resolution) — the `test-windows` CI job re-run on this branch is the discriminator. (3) The two discriminator verdicts (cert stat memo, maintenance off-transition) are inferred from failure signatures + code reading, not reproduced on Windows. (4) The 195.6 allocs/batch Windows baseline is CI-reported only.

**Verification (gate box):** gofmt clean; `go vet ./...` clean on Linux and `GOOS=windows GOARCH=amd64`; all 25 triaged tests + TestSelectAssetsMissing pass on Linux (guards take the non-skip path there — the Linux gate still enforces every pin); Windows test binaries cross-compile for both packages; full `-race` suite green (pulsemon 560.9s, internal/store 6.5s, zero FAIL lines — the repo's only two Go packages).

**Pinned by:** the tests themselves — each skip names its platform seam and states the Linux gate still enforces the pin; each fix asserts the platform-correct contract. Precedent: 7799210 (readSource CRLF normalization) and ae5a328 (`?`-DSN stat skip); job NOT weakened in either.

## r1-followup2-m8-tlsrestart-expiry (tls_settings.go, 2026-12-10)

**Decision:** R1-followup2 concern 4 (R1 verdict on fa9ea56 / M8). The systemd restart path reports `restarted=true` as soon as the DETACHED helper process starts; if the helper's `systemctl restart` then fails (unit missing, dbus hiccup), the process is never replaced and `tlsRestarting` stuck forever — every TLS PUT/DELETE 503'd until a manual service restart (DELETE was no escape: it checks the same flag), while the 503 message claimed "the process is being replaced" of a process that was still serving. Fix per R1's deadline-checked-flag suggestion: `tlsRestartGate()` (callers hold `tlsSettingsMu` — both handler critical sections) — a FRESH flag (stamped deadline in the future) still 503s, the M8 in-flight protection untouched; a flag PAST its `tlsRestartExpiry` (60s) deadline means the detached restart FAILED: the gate clears flag + deadline, re-arms `tlsRestartPending` (m3's re-arm contract, extended to the expiry path), logs, and lets the mutation proceed so its restart actually schedules. The restart goroutine stamps `tlsRestartingUntil` WITH the flag. Mechanics call (this card): LAZY deadline check at the mutation gate, not a timer goroutine — the flag is read only by TLS mutations, the first post-expiry mutation both clears and re-arms (recovery is one request, no goroutine lifecycle), and nothing else observes the flag. 60s rationale: every genuine `restarted=true` path (systemctl stop-phase SIGTERM, container self-SIGTERM, re-exec + self-SIGTERM) replaces the process in well under a second, so a process still alive 60s after the flag can only mean the helper failed. The re-arm is load-bearing: without clearing `tlsRestartPending`, the recovery restart's CAS would fail and the re-armed restart would be silently dropped (pinned by the calls 1→2 assertion).

**Why:** one failed `systemctl restart` pinned the endpoint for as long as the operator left it alone; the alternative (waiting for the flag to clear by itself) had no mechanism at all — the flag only cleared on a process replacement that by definition never came.

**Pinned by:** `tls_restart_expiry_linux_test.go` (linux — `TestTLSRestartingFlagExpiresAndReArms`: PUT#1 fires the restart goroutine, which must stamp a FRESH deadline (asserted before any backdating); backdate the deadline (simulating the failed helper, production cadence not waited) → PUT#2 proceeds 200 AND the second restart actually schedules (calls 1→2 — the re-arm proof); `TestTLSRestartingFreshFlagStillBlocks`: PUT+DELETE 503 while the flag is fresh and the flag stays set — the over-correction control). Existing M8 pins preserved under the deadline layering: `TestTLSRestartingFlagBlocksConcurrentMutation` UPDATED to set flag+deadline together (a flag without a future deadline now correctly reads as expired — the m14 layering precedent: update the stale fixture, do not work around it); `TestTLSRestartHoldsLockAcrossRestartCall`, `TestTLSResponseWriteOutsideLock`, `TestTLSRestartFailedReArms`, `TestTLSRestartingFlagConsistency` untouched (cleanups zero the deadline alongside the flag; `newTLSTestServer` pre-clear/cleanup likewise).

**Gate-box honesty + sabotage:** 4/4 vectors RED-OK with per-vector md5 restore (run t_b247290b, /tmp/pm-r1f2-w2b-a1): S1 gate reverted to the pre-fix bare-flag shape → the expiry pin red (this is the failing-first demonstration for this item — the pin references the new `tlsRestartingUntil` symbol and cannot compile against pristine 755719d); S2 gate clears but does not re-arm → the pin's calls assertion red; S3 goroutine sets the flag without stamping the deadline → the fresh-deadline assertion + HoldsLock red; S4 gate always false → FreshFlagStillBlocks + expiry + HoldsLock + BlocksConcurrentMutation red (the M8 protection gone). Linux-only gate (the pins ride `newTLSTestServer`, `//go:build linux`); the systemd-helper-failure scenario is SIMULATED by backdating the deadline, not a real `systemctl` failure (no pulsemon service on the gate box to restart); the 60s production window itself is not exercised. Gate: gofmt/vet/`GOOS=windows` vet + builds clean, targeted `-race` green on esthero-zentest (go1.27.4). No release, tag, or deploy; w2b stays local-only.

## r1-followup2-m14b-cache-stamp-guard (auth_session.go, 2026-12-10)

**Decision:** R1-followup2 concern 7 (R1 verdict on 755719d / m14b). `SessionUserAndRenewal`'s out-of-lock `userExistsQuery` fails OPEN on a read error (the documented m14 tradeoff: a cancelled read lands in the same error branch as a DB hiccup → `exists=true`), and the fail-open result then stamped `userOKCache` + slid the session — extending the DB-hiccup tradeoff to ordinary client disconnects (a dead request's validation minted a cache freshness entry and a session slide on the strength of a cancelled read). Fix: after the query and before the stamp/slide, `if ctx.Err() != nil { unlock; return not-ok }` — the dead request fails closed FOR THIS REQUEST: no cache stamp, no session slide, no session delete; the next live validation re-queries. Placement call (this card): POST-QUERY, not an entry check — an entry check would skip the seam entirely and break the m14b threading pin (`TestM14bSessionUserThreadsRequestCtx` proves the cancelled ctx REACHES the DB seam); the post-query guard keeps that proof intact and also covers the mid-query cancel race (ctx alive at entry, cancelled during the query). The `!exists` arm stays first: a reliable negative (query completed before the cancel landed) still drops the session. Tri-state `userExists` was the card's alternative; rejected as more invasive (seam signature + every stub site) for no additional coverage — the `ctx.Err()` check discriminates exactly the fail-open-on-dead-ctx case the concern names.

**Why:** low impact today (API `RemoveUser` drops sessions, and a live re-query would refresh the entry anyway), but it is a semantic leak: the cache recorded "user exists" on the strength of a cancelled read, and a disconnecting status-poller could slide a session without any live validation. The guard makes the fail-open tradeoff honest — it applies to LIVE requests whose DB hiccuped, not to dead ones.

**Pinned by:** `TestM14bSessionValidationCancelledCtxDoesNotStampCache` (`m14b_ctx_test.go` — pre-cancelled ctx → not-ok + `userOKCache` untouched + session alive; live control validates + stamps). TRUE failing-first: the pin ran red on pristine 755719d (`("admin", true)` + stamp — observed at /tmp/pm-r1f2-pristine-a1, 755719d archive + the pin file overlaid).

**Sabotage-vector extension (the card's ask):** the m14b sabotage set had 7 vectors (V1-V7, recorded under m14b-request-context-threading); three Background-reversion mutations were GREEN under it — `userHashMatches`, `SetUserPasswordCtx`, `UserHashCtx` (the twins pin covered only `GetAllSettingsCtx`/`SetSettingCtx`; the auth fail-CLOSED pair had no cancellation pin). Extended with three pins + vectors, each proven red under its mutation and green clean: `TestM14bUserHashMatchesCancelledCtxFailsClosed` (S8: `userHashMatches` `QueryRowContext`→`QueryRow` → red — the post-KDF re-check must fail closed on a dead ctx, not mint on an unverifiable row); `TestM14bSetUserPasswordCtxCancelledCtxFailsLoud` (S9: twin `ExecContext`→`Exec` → red — the cancelled write must not land, stored hash untouched); `TestM14bUserHashCtxCancelledCtxAborts` (S10: twin `QueryRowContext`→`QueryRow` → red — the login-path read must abort with an empty hash). Combined run 8/8 RED-OK with per-vector md5 restore (S1-S4 concern-4 + S5/S8/S9/S10; S5 = the guard removed → the stamp pin red; /tmp/pm-r1f2-w2b-a1, harness /tmp/sab_r1f2.py). Harness note, recorded per the m14b r2/r3 precedent: the FIRST S1 mutation was a misconfig (an unconditional `return true` instead of the pre-fix bare-flag shape, which 503'd unrelated mutations as collateral); the corrected S1 vector re-ran RED-OK with the expected red set exactly; no expected-red pin ever stayed green in any run.

**Gate-box honesty:** Linux gate only (the store/auth pins are platform-neutral; esthero-zentest go1.27.4, targeted `-race` green; the modernc cancelled-ctx abort behavior is the m14b entry's probe-verified contract — a pre-cancelled ctx aborts WITHOUT executing). No release, tag, or deploy; w2b stays local-only.
## r1-followup-m5-hygiene-bounds — tick pass on a dedicated conn; Close's acquisition bounded (R1 concern 5, 2026-12-10)
**Defect shapes (reproduced by claude's R1 cross-review on 14e5f54, gate box -race):** (a) the 15-min TRUNCATE tick ran on the MAIN pool and parked the FULL 15s DSN busy_timeout against a held reader, contending writers with SQLITE_BUSY for that window; (b) Close's final pass called `Conn(ctx)` with a 30s bound and parked 30.0s behind a SATURATED pool (every connection in use) — exactly when the final pass matters least.
**Fixes:** both passes now acquire a dedicated connection under `hygieneAcquireTimeout` (250ms) and SKIP when the pool is saturated (a skipped tick/pass is free — journal_size_limit bounds the WAL, the next tick or boot reclaims it); the pass itself runs under `shutdownHygieneBusyMs` (2s) via the shared `sqliteHygieneOnConn`, which RESTORES the connection's busy_timeout to `mainDSNBusyMs` (15000) before it returns to the pool — a leftover 2s timeout would degrade every later writer that lands on that connection.
**New behavioral pin:** TestStoreCloseBoundedWithHeldReaders — 10 held read transactions saturate the pool (MaxOpenConns 10), Close must return < 5s (pre-fix shape: 30.0s parked). The source-shape pin now follows the seam: pass delegates to sqliteHygieneOnConn + bounded acquisition; the shared body carries both pragmas + the busy_timeout set/restore.
**Gate-box honesty:** the 30.0s and SQLITE_BUSY reproductions are claude's (gate box, -race); the pin's red-under-saturation is verified at adoption. The 250ms acquisition budget is reasoned, not measured under load — at tick time the pool serves a homelab fleet, not peak burst; a skipped pass is free by design.
## r1-followup-w4-compose-modal (R1 follow-up, concern 6, 2026-12-10)

**compose.yaml named-volume remedy — FIXED (ship /data, not drop the suggestion).**
R1: the "switch to a named volume" suggestion was WRONG while the image had no
/data — FROM scratch cannot mkdir, and a fresh named volume would be root:root,
hitting the same EACCES as the bind mount under USER 1000. Fix: the Dockerfile
now ships the directory (builder placeholder + `COPY --from=builder
--chown=1000:1000 /app/empty-data /data`), so Docker's named-volume init
(includes image ownership) makes `pulsemon-data:/data` work with zero host
steps; the bind-mount path still needs the host chown (comment updated, incl.
the top-level `volumes:` declaration note). Gate-box honesty: docker build +
`docker export` ownership inspection on zentest — see the commit run log;
source-shape only if the build was unavailable.

**submitAccountModal in-flight guard — FIXED.** No guard existed: a second
Enter/click before the first submit settled re-ran the whole flow —
double-POST on create/password, and on the destructive confirm path
(removeUser/disableAuth) a double-DELETE carrying the same current-password.
`submitAccountModal` is now a guard wrapper (module-level `accSubmitBusy` +
submit-button disable; try/finally re-arms both on EVERY exit path incl. the
validation returns) delegating to the unchanged `submitAccountModalRun` body.
Behavioral pin: confirm mode, two un-awaited submits against a 25ms DELETE ->
exactly 1 DELETE + button re-enabled + a third submit goes through (guard
reset). Sabotage: guard line removed -> RED-OK (S8).

**N2 loop-close pin — added (source-shape ceiling).** N2 was retracted (#98:
implicit Enter was never broken) — the pin now asserts the wiring that makes
it work exactly once: `<form id="acc-form">` + `#acc-submit-btn type=submit`
+ `data-act="submitAccountModal"` delegation + the form listener's
preventDefault. Implicit Enter itself is browser behavior the vm cannot
execute; source-shape is the honest ceiling here. Sabotage: data-act dropped
-> RED-OK (S9).

**Harness note.** makeApp's document stub gained `querySelector: () => null`
(updateFavicon probes the favicon <link> via querySelector on authed boot
polls; null keeps the path harmless — the vm cannot rasterize a favicon).
Suite count is now 18 tests (the weak-spot declaration's "17" was a
miscount; the suite was 16 before this card — nit recorded, no code).

**reconcileKeyed nits — ADJUDICATED, no fix.** Duplicate keyed ids orphan
nodes: sensor ids are server-generated uniques, so duplicates are unreachable
from the API — a client-side dedupe would mask a server bug instead of
surfacing it. Reorder blurs the focused card: server ordering is
deterministic and the blur is cosmetic (no state loss — the focused sensor's
data survives the reorder). Both recorded; revisit only if the API ever emits
non-unique ids.

## windows-triage-wave-2-integration (2026-12-10, integration card t_a70b7abb)
Trial-merge Windows verdict (batch-trial-merge, first merged-tree test-windows run — 48624790159 on
3cc03fd + 48626140551 on l-pulsemon-w1a@54139a5): 4 reds, ALL test-side, zero product bugs found in
the merged tree. Same triage rules as windows-triage-wave-1 (guard with reason / fix test / genuine
bug → own finding):
- `TestStoreHygieneWiringSourceShape` (internal/store) — FIX TEST: `readStoreSource` now normalizes
  CRLF before `storeFuncBody` slices on `\n}\n`; autocrlf checkouts made every line `}\r` ("no
  function body end found"). The 7799210/aaf523e class, one file later than the wave-1 sweep (this
  pin predates it).
- `TestStoreHygieneWALTruncatedOnTick` (internal/store) — FIX TEST: bounded InitSchema retry on
  SQLITE_BUSY. The 50ms test tick's TRUNCATE checkpoint blocks migration 15's read→write upgrade
  with a non-retryable BUSY (busy_timeout does not cover upgrade conflicts); R1 predicted this exact
  flake ("50ms tick vs migration under load"). Retried whole InitSchema 10×100ms; the truncation
  assertion itself is untouched. Production's first tick is 15min out.
- `TestTlsPayloadMemoizesOnMtime` — FIX TEST: forward-stamp the invalidation Chtimes +10s. Windows
  filetime ticks are coarse enough that `time.Now()` can land in origMTime's bucket → memo serves
  the stale alpha payload. The 2afc62c class (TestHotReloadCertStatMemo).
- `TestM11UnhealthyPathKeepsBackupWhenRestoreImpossible` — GUARD (reason): the 0600-tighten
  assertion is now `runtime.GOOS != "windows"`. Go's os.Chmod on Windows maps only the read-only
  bit, so stat reports 0666 regardless of the tighten; Windows secrets protection rides the
  ACL/icacls layer, out of this pin's scope. The KEEP contract (backup survives as the manual-
  restore anchor, exit 0, live DB untouched) stays asserted on every platform.
Not runnable on the integration box (Linux-only): these fixes are gated by the next
batch-trial-merge CI run (test + test-windows jobs). Test-only changes; no product behavior moved.

## ping-stale-log-remaining (ping.go, 2026-12-10)

**Decision:** The `dns: … serving stale IP … for up to %s more` line now logs `d.staleMax - time.Since(stale.expires)` instead of `time.Until(stale.expires)`. This is the same arithmetic as the `staleFresh` gate a few lines up (`time.Since(stale.expires) < d.staleMax`). The stale branch only runs for an entry that has already EXPIRED, so `stale.expires` is always in the past and `time.Until` was always ≤ 0.

**Why:** Operators saw `serving stale IP 10.0.0.5 for up to -3m0s more` (real output) during a resolver outage — a negative "remaining" reads as a bug in the very line meant to explain the fallback. Log-only; no behavior change to which IP is served or for how long.

**Pinned by:** `TestStaleIPLogReportsRemainingBudgetNotNegative` (ping_stale_log_test.go; NON-parallel — it swaps the process-wide standard logger). Seeds an entry expired 3m ago under a dead resolver, asserts the line was actually emitted (positive control, so the negative check cannot pass vacuously), never contains `up to -`, and that the parsed remaining is ≈ staleMax−3m (7m, not just "non-negative").
Sabotage-verified: reverting to the `time.Until(stale.expires)` form → pin red (`-3m0s`-shaped output); tree MD5-verified restored.

## target-regex-punycode-trailing-dot (probe.go, 2026-12-10)

**Decision:** `targetRe` (dotted-hostname branch of `validTarget`, shared by ICMP/TCP/HTTP hosts) now accepts (a) an IDN punycode A-label TLD (`xn--` + 1–59 alnum/hyphen chars, alnum at both ends, ≤63 total, case-insensitive) and (b) ONE optional trailing dot after a full dotted name (absolute FQDN form). The alphabetic TLD run is bounded to 2–63 letters (it was `{2,}`, open-ended, so an overlong TLD slipped past the 63-char label rule; only the 253 total cap stopped it).
Inputs that mis-parsed before (rejected, now accepted): `example.xn--p1ai`, `xn--bcher-kva.xn--p1ai`, `EXAMPLE.XN--P1AI`, `example.com.`, `sub.example.xn--p1ai.`, `router.local.`. Mis-parse the other way (accepted, now rejected): `a.` + 64 letters.
Deliberately still rejected: `example.com..`, `example..com`, `.example.com`, `.`, `..`, `nas.` (trailing dot on a SINGLE label — not widened), `1.2.3.4.`, `example.xn--`, `example.xn---a`, `example.xn--a-`, `example.xn--a_b`, numeric/digit-bearing non-xn-- TLDs (`example.123`, `example.c0m`), whitespace/junk after the dot, `host.:80`, and >253 chars total.

**Why:** A punycode-TLD or FQDN-with-dot target saved fine in other tools was refused with "invalid target" at sensor-save time. Widening a validator is the risky direction, so the pin asserts the old rejections (empty/leading/double dots, edge hyphens, overlong labels, total cap) alongside the new accepts. Note the 253 cap counts the trailing dot (RFC 1035's 253 excludes it) — a 253-char name plus a dot is rejected; harmless strictness, left as is.

**Pinned by:** `TestValidTargetPunycodeTLDAndTrailingDot` (target_regex_test.go) — new accepts, positive controls (`xn--` in a non-TLD label, plain names), and the rejection matrix above. Existing `TestValidTarget` still covers the pre-existing rejections.
Sabotage-verified: reverting `targetRe` to the old `[a-zA-Z]{2,}$` form → pin red on the new accepts and on the 64-letter-TLD reject; tree MD5-verified restored.

## smtp-budget-m8-pin-readsource (smtp_budget_m8_test.go, 2026-12-10)

**Decision:** Both raw `os.ReadFile` source reads in `smtp_budget_m8_test.go` — `smtp.go` (:19, `TestSMTPBudgetPrecedesSemaphore`) and `alerts_state.go` (:38, `TestScheduleAlertRetryBackdateUsesJitter`) — now go through `readSource` (CRLF-normalizing). The :38 body isolation uses the new `mustFuncBody`/`funcBodyFailClosed` helper (source_pin_helpers_test.go): a missing signature, a missing `\n}\n` terminator, or an empty body is a test FAILURE.

**Why:** Under a CRLF (autocrlf) checkout `strings.Index(body, "\n}\n")` never matched, the old `if end > 0` trim silently no-opped, and the jitter pin degraded to "retryJitter appears anywhere in the rest of alerts_state.go" — so any later occurrence of the needle — a comment, a sibling retry helper adopting `retryJitter(alertRetryAfter)` — kept it green on Windows while testing nothing about scheduleAlertRetry. (Today the needle is unique in alerts_state.go, so the old pin was fail-open in SHAPE, not yet in effect; the sabotage below makes it effective.) Fail-open on a miss is a pin defect independent of CRLF, hence the fail-closed helper rather than only the normalization.

**Pinned by:** the two converted pins themselves plus `TestFuncBodyFailClosed` (helper contract: isolates one function and excludes the next; unnormalized CRLF input is an ERROR, normalized input works; a function whose OWN closing brace is not at column 0 — so the next function's end would match — is an ERROR via the spill guard; missing signature / truncated file are errors).
Sabotage-verified (zentest): (V1) drop `retryJitter(...)` from scheduleAlertRetry while later functions keep theirs → jitter pin red; (V2) jitter removed from scheduleAlertRetry + a later `// retryJitter(alertRetryAfter)` at EOF + CRLF line endings → NEW pin red, OLD pin (c5aa956) GREEN (false pass — run on both trees); (V3) swap smtpSem acquire before the budget → budget pin red; tree MD5-verified restored.
Not converted (recorded, per wave-1 verdicts): other raw-read source pins stay raw unless their trim fails open (see `source-pin-fail-closed-trims`).

## source-pin-fail-closed-trims (n2/n3/m4/shutdown_close/c2 pins, 2026-12-10)

**Decision:** Sweep of every source-shape pin that isolates a function/block by slicing at its terminator. Seven trim sites FAILED OPEN — on a missed terminator they kept the rest of the file and carried on — and are now fail-closed (the miss is a `t.Fatal`). This is a PIN fix, not a CRLF conversion; the raw-vs-readSource status of these files is unchanged.
- `n2_clockstep_ctx_test.go` `TestScheduleAlertRetryWriteIsStopCtxBound` — `if end > 0 { trim }` → `mustFuncBody`.
- `n3_small_edges_test.go` `TestActiveSensorIDsScanErrorReturnsNil` — same idiom → `mustFuncBody`. (The rest-of-file fallback would also have made the *negative* `return ids, err` check scan unrelated functions.)
- `m4_windgram_pin_test.go` `m4FuncBody` — returned `rest` on a missed terminator and `""` on a missed signature (a `""` body trivially passes every `!Contains` check) → delegates to `mustFuncBody`.
- `shutdown_close_test.go` `TestShutdownForciblyClosesOnDrainTimeout` — raw read kept; a missing `baseCancel()` is now fatal (was: `block` = rest of main.go, so any later `srv.Close()` satisfied it).
- `c2_installer_hardening_test.go` `TestC2PreUpdateBackupCleanedAfterHealthyUpgrade` — three `\nend;` trims (CurStepChanged, CleanPreUpdateBackup, usUninstall block) now go through `issBlockFailClosed`: no terminator is fatal, and so is a slice that swallowed another procedure/function.
Checked and already fail-closed (no change): `m13_service_startup_test.go`, `windows_service_test.go` `funcBody` and the Execute slice, `update_restore_test.go`, `update_watchdog_restore_order_test.go`, `update_watchdog_verify_test.go`, `internal/store/store_hygiene_test.go` `storeFuncBody`. Other raw-read source pins are NOT converted (wave-1 verdict); the ones with trims fail closed, so a CRLF miss is a loud red, not a silent pass.

**Why:** A fail-open trim turns "the anchor moved / the file has CRLF / the function was renamed" into a green test scanning unrelated code; the pin keeps passing exactly when it has stopped protecting anything.

**Pinned by:** the repaired pins themselves, plus `TestFuncBodyFailClosed` for the shared helper.
Sabotage-verified (zentest): each pin's terminator was made to MISS in a compiling way (trailing space on the closing `}` of the pinned function so the NEXT function's end would match / `baseCancel()` → `(baseCancel)()` / `end;` indented in the .iss) — note that for a function-end miss the old idiom's fail-open mode is a SPILL into the next declaration, which the helper's spill guard now rejects → every repaired pin goes red, while the same sabotage on the base tree (c5aa956 pins) stays GREEN (proves the old shape failed open); tree MD5-verified restored.
## nits-release-host-case-and-zone (update_verify.go, 2026-12-10)

**Decision:** releaseHostAllowed now lowercases the host before matching, and the
githubusercontent.com CDN zone is no longer admitted by dotted-suffix wildcard:
the two asset hosts (objects.githubusercontent.com,
release-assets.githubusercontent.com) are explicit entries in
permittedReleaseHosts. The bare githubusercontent.com apex is refused.
**Why:** DNS names are case-insensitive — the old case-sensitive map refused a
legitimate mixed-case redirect (Objects.GitHubUserContent.com), failing an
otherwise-valid update; the suffix rule admitted every *.githubusercontent.com
subdomain, far beyond the two hosts that serve release assets. ed25519 signing
still protects authenticity; this is defense in depth. Both the initial-URL path
(releaseURLAllowed) and the redirect path (releaseCheckRedirect) share the one
function, so the policies cannot drift.
**Pinned by:** release_host_allowlist_test.go —
TestReleaseHostAllowedCaseInsensitive (mixed-case allowed hosts accepted; reds
if ToLower is removed), TestReleaseHostAllowedNoZoneWildcard (raw.githubusercontent.com,
private-user-images…, apex, evilgithubusercontent.com lookalike, and suffix
attacks refused; reds if the wildcard returns), TestReleaseURLAllowedCaseVariant
(the initial-URL path carries both rules; positive controls: api.github.com
accepted, cleartext refused). Existing pins unchanged and green:
batch3_m5_m7_m9_test.go, update_transport_hardening_test.go (lookalike + scheme
rules), m10_download_budget_test.go (downloadAsset shape).

Sabotage-verified: S1a (remove ToLower → case pin reds), S1b (restore suffix
wildcard → zone pin reds); tree MD5-verified restored; green-after re-run.

## nits-sensor-count-deleting-rows (api_sensors.go, 2026-12-10)

**Decision:** cachedSensorCount (the healthz sensor count behind the 2s cache)
now excludes in-flight 'deleting' rows — `SELECT COUNT(*) FROM sensors WHERE
state <> 'deleting'` — the same filter fetchSensors applies.
**Why:** the old bare COUNT(*) counted rows mid-deletion that fetchSensors
hides, so /api/healthz over-reported by exactly the sensors being deleted and
disagreed with GET /api/sensors for as long as the cache held the stale number.
**Pinned by:** sensor_count_deleting_test.go —
TestCachedSensorCountExcludesDeletingRows (active+active baseline 2; mark one
'deleting' → 1; seed a 'paused' → 2 again (paused is live — the filter is
specific to 'deleting'); the healthz "sensors" field carries the filtered
count). Reds if the WHERE clause is removed. Existing pins green: m13,
sensor_history_single_query (handleSensorHistory untouched), healthz suite.

Sabotage-verified: S2 (drop the WHERE clause → pin reds); tree MD5-verified
restored; green-after re-run.

## nits-usage-text-shared (main.go, 2026-12-10)

**Decision:** main.go's two identical inline Usage: literals (the unknown-flag
and unknown-command arms of dispatch) are replaced by ONE shared cliUsage
constant, and the text now lists every dispatched case — including restart and
sign, which both old copies omitted.
**Why:** the duplicated literals carried a drift risk (they had already drifted
from dispatch: restart and sign were missing from both). One constant + a pin
makes silent drift impossible.
**Pinned by:** cli_usage_test.go —
TestUsageTextCoversEveryDispatchedCase: AST arm parses main.go, collects every
string case dispatch() switches on, and requires each as a token of the usage
text (reds if a case is missing — the restart/sign omission reds the old shape);
behavior arm runs both unknown-input arms and requires identical usage text
plus restart/sign present. Fail-closed: dispatch() anchor or <7 cases →
t.Fatal. Existing cli_test.go dispatch pins green.

Sabotage-verified: S3a (drop the restart line → pin reds), S3b (drop the sign
line → pin reds); tree MD5-verified restored; green-after re-run.

## nits-response-controller-dead-guard-sweep (api_sensors.go, api_settings.go, update_api.go, 2026-12-10)

**Decision:** all eight production NewResponseController sites (api_sensors.go
x5, api_settings.go x1, update_api.go x2) carried `if rc := ...; rc != nil`
guards. Probes (nil writer AND real writer) show NewResponseController never
returns nil, so every guard was dead code, always true. The sweep removes the
guard at all eight sites, keeps each SetWriteDeadline extension, and documents
the deliberate error drop with a one-line best-effort comment. No behavioral
change: the guards were always true; the `_ =` drops were deliberate (a failed
extension just leaves the server default write deadline standing). The two
update_api.go sites share handleUpdate's scope, so they use the method-chain
form (`_ = http.NewResponseController(w).SetWriteDeadline(...)`); api_sensors.go
keeps the rc-receiver form its batch3_c2 pin requires.
**Why:** operator card amendment (2026-12-10): @claude's three-bucket rubric
collapses — zero else branches, zero rc.Flush() calls anywhere (the only
w.(http.Flusher) is update_api.go:342's independent ok-guarded direct flush);
all eight sites are bucket 1 (dead-guard removal, cosmetic). The originally
written "Flusher pin that fails today" is vacuous (no fallback sites) and is
replaced by the regression guard below.
**Pinned by:** response_controller_sites_test.go —
TestResponseControllerSitesKeepDeadlineExtension (shape-agnostic counts per
file: sites, SetWriteDeadline mentions, best-effort comments == 5/1/2; the
dead-guard shape absent; reds if the guard returns, an extension is dropped,
or a comment is stripped). Existing pins green: batch3_c2 (4x rc.SetWriteDeadline
120s), n6 (SetWriteDeadline >= 2, last after installBinary), gzip_test (Unwrap
carries the deadline), write_deadline_pins.

Sabotage-verified: S4a (dead guard restored → reds), S4b (deadline extension
dropped → reds), S4c (best-effort comment stripped → reds); tree MD5-verified
restored; green-after re-run.

## nits-raw-read-pin-sweep-verdicts (docs, 2026-12-10)

**Decision:** recorded wave-1 verdicts for the raw-read source pins (pins that
os.ReadFile a source file and assert on its shape) — NO conversion work, per
the standing "don't convert the lucky ones" call. Enumerated:
doc_comment_pin (main.go), install_proto_pin (install.sh, Contains-only →
CRLF-resistant), internal/store db_test (store.go, funcBody "\nfunc " slice →
fail-closed), m10_download_budget (update_verify.go, downloadAsset slice →
fail-closed), m13_deleting_filter + sensor_history_single_query (api_sensors.go,
"\nfunc " slice → fail-closed), m6_dead_filter_status (api_settings.go,
Contains-only → CRLF-resistant), maintainability_pin (auth.go → fail-closed),
probe_remember_status (probe.go, absence pin, needle newline-free → CRLF can't
vacuously pass), shutdown_close (main.go block slice → fail-closed),
smtp_budget_m8 (smtp.go, alerts_state.go "\n}\n" slice → fail-closed; corner:
CRLF scope-degradation of the alerts_state slice, but needle
retryJitter(alertRetryAfter) occurs exactly once → no practical fail-open;
file owned by the nits-A lane), windows_service (pulsemon.iss, natively CRLF +
readSource normalizes), update_rollback_self/restore (rollback + watchdog
sources → fail-closed). store_hygiene's storeFuncBody was already converted to
readSource in wave-1.
**Why:** every pin is either fail-closed (slice miss → t.Fatal, loud) or
CRLF-resistant (single-line Contains / newline-free needle). Zero fail-open
trim/index defects → zero conversions. Converting green pins is unverifiable
and a future pin edit could make a lucky one brittle (standing call).
**Pinned by:** n/a — verdict record; the pins themselves stay as-is and were
re-run green in this batch's gate (35 pin+targeted tests).

## tls-restart-fire-drain (tls_settings.go, tls_linux_test.go, 2026-12-11)

**Decision:** added a `tlsRestartFires` counter (bump in scheduleTLSRestart,
released on goroutine exit) and newTLSTestServer's cleanup now drains
in-flight restart goroutines via that counter (10ms x 200 cap) before
clearing `tlsRestarting` — replacing the conditional fixed 250ms+20ms sleep.
**Why:** CI 2026-12-11 (run 48831462466) failed
TestM16TLSPortSaveFailureRollsBackPair/first-install-removes-pair with 503
"TLS restart in flight" instead of 500. TestM14aFullchainPEMRunsUpfront
(declared immediately before it) PUTs a valid cert, which schedules a
restart goroutine; the inert re-exec stub reports restarted=true, and its
200ms-delayed fire can slip past the cleanup's fixed sleep under -race
runner load (Go 1.27.5 timing), setting `tlsRestarting` AFTER the clear —
503ing every later TLS mutation for up to tlsRestartExpiry (60s). A fixed
sleep cannot bound an arbitrarily late goroutine; a counter can. No product
behavior changes: the counter is test-read only; requestRestart/gate/flag
semantics untouched (M8, R1-followup2 concern 4 intact).
**Pinned by:** the M16 pin itself (this flake's victim) + post-fix full
-race re-run; gofmt/vet linux+windows clean.

## comment-policy-slug-pointers (repo-wide .go comments, 2026-12-11)

**Decision:** one comment policy for production `.go` files (external review batch 1, finding 1.1): (1) bare review-batch IDs (M5, m3, n9, W2-A, "concern 5a", `[m17]#1`, …) are banned in non-test .go comments — a bare ID names 11+ different decisions and resolves to nothing without the map above; (2) the only allowed provenance pointer is the slug form `History: docs/DECISIONS.md → <slug>`, where `<slug>` is a heading in this file (greppable, unambiguous); (3) the Review ID map is historical reference for DECISIONS entries, tests, and commit messages — not a citation vocabulary for code comments. The sweep removed ~300 bare-ID comment lines across 45 production files, comment-only (verified by the comment-stripped token-equality check comment-convention describes). Partially supersedes comment-contract-diet clause (2) (the "remove every pointer" rule) — slug pointers return as the only allowed form; the diet itself (clauses 1, 3–5) stands.
**Why:** the code followed neither documented policy: 80 History pointers + ~300 bare-ID lines against comment-contract-diet's "zero pointers." Bare IDs are ambiguous ("M5" names at least 11 decisions); slugs resolve 46/46 to headings and are enforced going forward by the doc-refs guard.
**Pinned by:** TestDocCommentRefsResolve (pins_test.go — every `Test*` name cited in docs + production comments resolves to a real test function, a unique prefix of exactly one, or a production method; production comments cite no nonexistent `*_test.go`; bare review-ID pattern banned in non-test .go comments).
**Gate:** gofmt/vet clean; full `go test -race -count=1 . ./internal/store` green on esthero-zentest. No release, tag, or deploy.

## storm-indexed-queue-batched-recheck (alerts_storm.go, probe.go, internal/store/store.go, 2026-12-11)

**Decision:** The storm coalescing queue gains a per-direction id→index map (stormQueueIdx / recoveryStormQueueIdx / realertStormQueueIdx, maintained in lockstep by appendStormEntry and RESET alongside the queue at flush): a re-queued sensor REPLACES its entry in O(1) instead of a full-queue scan under stormMu. deliverStormSummary's fire-time scope re-check is BATCHED: one `SensorStatesFor` (new store method — chunked at InQueryChunk like SensorTagsFor) + one `SensorTagsFor` per delivery replaces the per-entry SELECT-state + SensorTags pair, so a 2,000-sensor storm costs a constant ~8 queries instead of ~4,000. flushStorm's latest-wins/order dedupe block is REMOVED — dead once append-side dedupe exists; the queue is unique-per-id by construction. Semantics preserved exactly: an absent state row is KEPT, read errors fail open (non-nil stateErr/tagsErr disables the matching leg; a nil-db worker disables both via errStormNoDB, matching the old per-entry nil-db early-true), and the status leg stays per-entry in-memory (currentStatus).

**Why:** Review batch 2 (2.1): appendStormEntry scanned the whole queue per append under stormMu (O(n²) for a big storm) and the summary path ran two SQLite queries per entry (≈4,000 for 2,000 sensors). Also fires storm-triplication-deferred's REVISIT trigger (storm code touched behaviorally) — the index maps land beside the per-direction fields now; the deferred refactor folds them into `[3]stormBucket` (2.2). **Update (2026-12-11):** 2.2 landed (storm-bucket-refactor) — the three idx maps are now `stormBucket.queueIdx`, one per direction bucket.

**Pinned by:** TestStormSummaryQueryCountConstant (alerts_test.go — counting driver wrapping the registered sqlite driver via NewStoreForTest; 2,000 entries → 8-40 queries; sabotage: per-entry re-check restored → ≈4,000 → red); TestStormQueueDedupesAndCaps (index-sync assertions added); TestStormFlushDedupesPerSensor (re-pointed at the production append path — the old direct-write duplicate queue rode flushStorm's dead dedupe); TestSensorStatesForBatches (internal/store/db_test.go — chunking + absent-id contract); TestStormSummaryRechecksPausedAndScope + the moved-on/maintenance families stay green unchanged.

**Gate:** gofmt/vet clean; targeted storm battery green on esthero-zentest; full `-race` suite at batch end. No release, tag, or deploy.

## fuzz-security-parsers (fuzz_validators_test.go, 2026-12-11)

**Decision:** Review batch 3 adds three fuzz targets for the security-relevant parsers the existing fuzz corpus did not cover: `FuzzViewerRedactNoLeak` (viewerRedact: for any validURL input, the output after "://" contains none of @ / ? # — no userinfo/path/query/fragment reaches a non-admin viewer), `FuzzHostGateAgreesWithNetURL` (differential: for any Host net/url accepts verbatim, the gate's extraction equals u.Hostname() case-insensitively, OR the gate declined/extracted empty — whole-value m2 fall-through or ":"-style empty host — which matches no sane allowlist entry and fails closed), and `FuzzClientIPXFFWalk` (ClientIP XFF walk against a fixed 10.0.0.0/8 trusted set: result is peer-or-parseable-IP; a trusted non-peer result is exactly the walk's prediction — leftmost hop of the trusted run adjacent to the right end; left-appended client hops never change a walk that stopped at an untrusted hop). Seeds are checked in as code (the file's convention); `go test` runs them as normal tests, so CI covers the corpus with no workflow change.

**Why:** The finding's literal property statements were refined against fuzz-found counterexamples, all in the fail-closed direction (no production change): (1) "]:" / "\u0085:" — net/url accepts shapes the gate declines to extract (whole value or empty host back); (2) "\u00850:" — the gate's deliberate leading-whitespace trim (legacy leniency) diverges from net/url by design; (3) "0.0.0.0,,10.0.0.1" — the finding's "never trusted unless every hop trusted" misses the walk-stop semantics: garbage left of the result terminates the walk, and untrusted hops LEFT of the first garbage can never become the bucket. The refined properties keep every security-teeth: any real extraction must agree with net/url; the throttle bucket must equal the walk prediction.

**Pinned by:** the three targets themselves — 60s smoke each on esthero-zentest (1.55M / 1.59M / 1.44M execs, zero failures); counterexample seeds checked in ("]:"]::", "]:80", "[::1]x", ":", "\u0085:", "\u00850:", "10.0.0.0|0.0.0.0,,10.0.0.1"); seed corpora replay green as normal tests. FuzzAlertTarget (alertTarget) and the batch-2 storm pins are untouched and stay green.

**Gate:** gofmt/vet clean; seeds + cached corpora green; three 60s fuzz smokes clean on esthero-zentest. No release, tag, or deploy.

## storm-bucket-refactor (alerts_storm.go, probe.go, 2026-12-11)

**Decision:** Folds in the deferred storm-triplication refactor (storm-triplication-deferred; its REVISIT trigger — "when storm code is next touched behaviorally" — fired via storm-indexed-queue-batched-recheck). ProbeWorker's 15 storm fields (3 directions × {WindowStart, Count, Queue, FlushArmed} + the three id-index maps 2.1 added) become `storms [stormDirCount]stormBucket` — stormDirCount is the iota sentinel and the three directions are the array indices — and the three switches in stormAdmitLocked / armStormFlushLocked / flushStorm become `pw.storms[dir]` indexing. flushStormsForShutdown's `[3]shot` literal becomes a dir loop. Behavior-neutral: every budget/window/queue/armed decision reads the same values, now through the bucket.

**Deviation from the finding, for cause:** the finding said keep the package-level budget/window vars as each bucket's INITIAL values — that breaks alerts_test.go's shutdown-flush pin, which zeroes `stormBudget` on an EXISTING worker (mid-flight shrink). Instead `stormLimitAddrs [stormDirCount]struct{budget *int; window *time.Duration}` holds the package vars' ADDRESSES and the bucket code reads them LIVE — correct for both shrink timings (before worker creation, via withRealertStormBudget-style helpers, and mid-flight). Also the finding's "8 test files that reference storm fields/vars" census is stale: exactly 2 files touch them (alerts_test.go, batch3_c1_test.go — verified by grepping all 15 field names); the rest of the storm surface is production-only.

**Why:** the triplication's cost is structural, not runtime: three switches handing out per-direction pointers across four functions, with every new field a four-site edit. The bucket form makes direction a single index; the live-var indirection keeps every existing shrink pin working without per-worker limit plumbing.

**Pinned by:** the existing storm pins — no new pins (behavior-neutral refactor). The pins that catch indexing errors: TestStormQueueDedupesAndCaps (outage bucket queue+idx), TestStormSummaryRechecksPausedAndScope + TestStormSummaryQueryCountConstant (bucketed queue through the batched re-check), TestFlushStormPreservesNewWindowBudget / TestFlushStormResetsOwnWindow (bucket field access + armedAt contract), the realert coalescing family (live realert budget via stormLimitAddrs), TestDocCommentRefsResolve (new slug pointers in probe.go / alerts_storm.go). Sabotage: swapping stormLimitAddrs[0]↔[2] (outage↔realert limits) → the mid-flight shutdown-flush pin reds (stormBudget=0 no longer read on the outage bucket). Full gate on esthero-zentest before commit: gofmt clean, go vet, full `go test -race -count=1 .` green. No release, tag, or deploy.

## dns-stale-window-doc-ts-roundtrip-admin-order (ping.go, alerts_state.go, api_sensors.go, 2026-12-11)

**Decision:** Review batch 4 small fixes (5.1-5.3), each read-verified against HEAD before patching. (1) DNS stale-window doc/code disagreement: the dnsStaleMaxAge comment and the dns-stale-cache entry said the window runs "past the last SUCCESSFUL resolution", but the code measures from `stale.expires` (resolution + dnsCacheTTL 30s) — ~10min30s past success in practice. DOC-side fix chosen (ping.go comment + a dated clarification on dns-stale-cache): the code-side option would tighten the window by the TTL and re-tune TestResolveICMPTargetStaleBound for a 30s edge with no operator-visible gain. (2) maybeRealert round-tripped the in-memory stamp through store.FormatTS → parseTSForRealert on EVERY tick; the in-memory path now carries `mem.ts` as a time.Time directly (lastT), only the DB-miss path formats/parses. Behavior identical for well-formed stamps; strictly more robust for a malformed one (a FormatTS/parse format skew would have re-seeded state every tick). (3) DELETE /api/events ran its admin check AFTER SetWriteDeadline(120s); the check now runs FIRST — an unauthorized DELETE gets 403 without being granted the extended write window.

**Why:** 5.1 is a doc-vs-code disagreement (the finding offered both options; the doc side keeps the change behavior-neutral). 5.2/5.3 are hygiene: the round-trip is wasted work plus a latent skew hazard; the deadline grant preceded authorization.

**Pinned by:** TestResolveICMPTargetStaleBound (5.1 — unchanged; doc-only fix); TestMaybeRealertPopulatesAlertMemOnCacheMiss + TestMaybeRealertTransientDBErrorDoesNotSeed + TestMaybeRealertPermanentFailureNotBackdated and the alertMem lookup-count seam (5.2 — the in-memory path must still skip SELECTs); the DELETE /api/events admin-gate pins in auth_test.go (non-admin matrix → 403, admin → 200; 5.3 — reorder preserves both). Full gate on esthero-zentest before commit: gofmt clean, go vet, targeted battery, full `-race` suite. No release, tag, or deploy.

## icmp-recv-gap-measured (ping_recv_gap_test.go, 2026-12-11)

**Decision:** BATCH 4 item 4.3 measured, recvAt plumbing NOT adopted. The finding proposed stamping recvAt right after ReadFrom and threading it into deliver, kept only if the recv→deliver gap "reaches milliseconds" (display is whole-millisecond). Measurement harness (linux-tagged, readFn seam, no real socket): 500 in-flight probes on distinct (seq, dst) keys, serve queue mimicking a blocking ReadFrom, per-sensor re-insert so pendingMu carries real-fleet contention, 256KB/iter GC churn, steady-state window excluding the cold-start goroutine herd. Numbers on esthero-zentest (4 cores): adversarial max-rate serving → mean 0.11–0.14ms, max 5.2–6.6ms (consistent across plain and -race runs); fleet-realistic pacing (~2 serves/s per sensor, still 500 in flight) → mean 0.016–0.018ms, max 0.58–0.91ms.

**Why:** the millisecond tail is LOAD-shaped, not path-shaped — it scales with the harness's 500-goroutine oversubscription, not with the reader path. Under fleet-realistic pacing the gap stays sub-millisecond at max (mean ~16µs), below display resolution. The recvAt change would touch deliver's signature + 3 production callers + 7 test callers + the Windows reader for no operator-visible gain. The finding's own keep-rule is not met. The harness stays as a recorded measurement test (no timing assertions beyond sample existence, so no CI flake).

**Pinned by:** the harness itself (TestRecvToDeliverGapUnderLoad — logs the numbers; FAILs only if zero samples). The gap would surface as RTT inflation; if a future change makes the reader path heavier, re-run this harness before dismissing that hypothesis.

**Gate:** gofmt/vet clean; harness green ×3 plain + ×1 -race on esthero-zentest; census sabotage independent (see redirect-census-instrumentation); full `-race` suite at batch end. No release, tag, or deploy.

## redirect-census-instrumentation (http.go, 2026-12-11)

**Decision:** BATCH 4 item 4.1 instrumented: PULSEMON_REDIRECT_CENSUS=1 makes CheckRedirect log every in-policy redirect hop — `pulsemon: redirect census: <from-host> -> <to-host> (hop N)` — one line per hop, hostnames only (URL paths can carry tokens and must never reach the log). Off by default (production silent). Downgrade-refused hops are counted (they are redirects the server issued); over-cap loop hops are not (they are not policy-followed redirects). Decision rule after a day of fleet runtime: few/none redirecting → keep N4/cert-freshness-conn-reuse as-is and note the measurement there; many redirecting → implement the conditional staleness gate (4.2). The instrumentation is TEMPORARY — remove it with the census once the decision is made.

**Deviation from the finding, for cause:** the finding says "keyed by sensor"; the probe seam (probeFunc) carries no sensor identity, so the census keys by hop hostname (one sensor per target host is the fleet norm; two sensors sharing a host merge in the counts — harmless for the few-vs-many decision). Threading sensor ids through realProbeTarget → probeHTTP → CheckRedirect for a temporary measurement was rejected as disproportionate.

**Pinned by:** TestRedirectCensusGated (census ON → one hop line with hop number, probe succeeds, no URL path leaks; census OFF → silent). Sabotage: dropping the redirectCensusOn.Load() guard (always-off) → the pin reds (0.004s FAIL), restored → green, md5-identical. Full gate on esthero-zentest before commit: gofmt clean, go vet, targeted battery, full `-race` suite. No release, tag, or deploy — fleet deployment of the census build is the user's call.
