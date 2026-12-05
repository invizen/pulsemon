# pulsemon v1.2.10

## What's new

A hardening and code-quality release — the consolidated result of an
external code review across the auth/session, TLS, probe, stats, alerting,
DNS, sensors, settings, self-updater, and installer surfaces. No new
user-facing features; no schema changes. Full per-finding rationale and
regression pins: `docs/DECISIONS.md`.

### Code-review fixes (m1–m17)
- **auth:** hourly KDF budget caps before increment — no phantom failures
  on refusal (m1); bcrypt semaphore sized from GOMAXPROCS, cgroup-aware
  (m2); admin-cache generation guard (m17).
- **tls:** restart state machine — re-arm dedupe on failure, honest
  restarting flag, in-lock config re-read (m3); partial TLS delete stays
  retryable, no orphaned cert.pem behind a 409 (m15).
- **probe / api:** unknown probe types rejected at write time instead of
  coercing to icmp (m4); post-probe writes verify sensor state identity
  — pointer+gen+liveness+ctx (m5).
- **store / stats:** migration re-check + 517 retry, refuse negative
  user_version (m6); non-finite REALs read as lost across the RTT pipeline
  (m7); warm reads that end early never publish truncated series (m8).
- **alerts:** shutdown drain joins gate jobs, reaps idle consumers, flushes
  pending storm summaries (m9); percent-encoded provider markup in Markdown
  targets + cards capped at provider limits (m10); unified fire-time gate
  for delayed retries checks sensor state and routing scope (m12).
- **dns / sensors / settings:** singleflight callback caches its own result
  and slow-resolver answers survive the stale sub-budget (m11); mid-delete
  sensors 404 on history/graph/clone/clear-history (m13); no-op
  maintenance-off PUT keeps re-alert timers and SMTP from/to can be cleared
  (m14).
- **updater:** watchdog spawn race, WAL-replay window, stranded pre-update
  backup, sidecar Accept, response tag validation, Windows seams, and
  private-dir backup staging (m16).
- **http / smtp / installer:** 1xx body survival, pre-dial SMTP config
  validation, System32 icacls, install.sh hardening (m17).

### Nit findings (N1–N8)
- **N1:** dead-code cleanup — vestigial serve wrapper removed,
  restart-helper spawn deduped, dead CookieRenewalDue/DeleteTag deleted
  (the file split is deferred with a recorded revisit trigger).
- **N2–N6:** id-ordered final alert recovery; ctx-bound retry backdating
  and caller-bound provider DNS; whitespace-password rejection,
  auth-off reauth guard, zoned-IPv6 validURL rejection; shared probe-reader
  supervisor with a give-up cap; graph RTT rounding, gzip multi-header +
  q-case, Chat/Discord bold split, healthz read order; updater & CLI
  cleanups.
- **N7:** adjudicated NOT FIXED — an RWMutex on the session hot path is a
  premature optimization; the session lock holds no I/O and homelab-scale
  polling creates no contention, and the upgrade would add a deadlock/race
  surface to the security-critical path (docs-only).
- **N8:** CI/infra hardening — job timeout cap, GOTOOLCHAIN pin, windows
  vet + linux/arm64 build checks.

### Container
- compose.yaml drops the `/tmp` tmpfs: the container now runs strictly
  read-only (read-only root filesystem, only the `/data` volume writable),
  matching the scratch-image / no-`/tmp` design.

### Testing
Every fix carries a regression pin that fails if it regresses; sabotage
vectors were verified behavioral-red on the merged tree; the full `-race`
suite is green on the release tree and CI is green on `main`.