# pulsemon v1.3.5

## What's new

This release ships a 38-finding external code-review batch (2 critical,
18 major, 18 minor, plus nit groups) across the updater, probing,
alerting, auth/API, TLS/settings, storage and frontend surfaces, verified
with regression tests on every fix and a first fully green Windows test
run in CI.

### Security & installer (Windows)
- The Windows installer now resolves its data directory through a
  function instead of an initialization procedure that Inno Setup never
  calls — the directory-ACL hardening, service binPath quoting and
  pre-update backup cleanup were silently no-ops against an empty path
  and now actually run. A dead-code audit pin fails the build if any
  installer routine is defined but never referenced.
- Watchdog respawn now passes its full environment explicitly and
  rejects systemd-run scopes that would not honor it; the update
  rollback self-test and backup put-back paths gained behavioral pins.
- Self-update keeps the `.preupdate` backup (mode 0600) when a restore
  is impossible instead of dropping it, so a refused newer schema can
  still be recovered; the SCM/WaitHint contract on Windows is asserted
  per platform.

### Probes & alerting
- Probe HTTP/ICMP/TCP paths enforce an absolute per-target deadline
  across all resolved IPs (no per-IP reset), with connection reuse and
  bounded reader supervision; delivery retries use a single retry gate
  with jittered backoff, and alert state transitions are context-aware
  end to end.
- Per-target send errors no longer touch the global engine counters;
  webhook and SMTP delivery carry structured diagnostics and budget
  ordering (budget check before semaphore acquisition) proven by
  sabotage-verified pins.

### Auth / API / settings
- Session validation and password changes are single-query and
  context-threaded; a cancelled client context can no longer stamp or
  extend the auth success cache. Settings saves commit
  atomically with maintenance state, TLS port changes roll back
  cleanly, and TLS restart requests are 503-guarded with a time-bounded
  flag so a failed restart can no longer lock the endpoint forever.
- TLS certificate uploads walk full PEM chains up front and validate
  HTTP protocol details (HEAD/If-None-Match/JSON 404, Vary, gzip
  q-trim, SMTP credential masking parity).

### Storage & maintenance
- Request-path database calls are context-threaded across store,
  settings and auth; the schema-init migration carries the v14
  rollover guard; the 15-minute hygiene loop (PRAGMA optimize, WAL
  checkpoint) uses a dedicated connection with bounded acquisition so
  it can no longer block writers or park Close for 30s, with a
  behavioral Close-under-load pin.

### Windows compatibility
- The test suite now runs green on Windows in CI — the first time —
  after triaging 29 platform assumptions (CRLF-normalized source pins,
  per-platform errno shaping, Windows path/service contracts). All 29
  were test-side; no product bugs.

### Frontend & CI
- Account modal guards against double-submit, the container image ships
  its data directory with the correct ownership, and a 700-line
  frontend robustness suite is now registered in CI (58 pins).
- CI gates every push with race tests, govulncheck and the Windows
  suite; the Windows release workflow keeps its build-only, offline
  signing model.

No API, database-schema, or configuration changes are required to
upgrade; existing installs self-update through the normal channel.