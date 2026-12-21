# pulsemon v1.5.5

## What's new

### Healthchecks & API contracts
- CLI healthchecks now use the unit-scoped database path, so systemd's `PULSEMON_DB` is honored without changing server startup behavior.
- 405 responses include RFC 9110 `Allow` headers across the enumerated routes; healthz HEAD and static routes follow their method contracts.
- PingNow cooldown and busy responses now send `Retry-After` hints.

### Protocol, parsing & storage
- Certificate-cache keys normalize default ports; exact-cap HTTP drains preserve reusable connections; Linux default-route parsing requires usable gateways; canary targets reject IPv4-mapped IPv6; prerelease version parsing and comparison are strict and overflow-safe.
- The every-boot schema restores `idx_sensor_tags_tag` on fresh and already-migrated databases; password-line input is capped at 4096 bytes while the existing 72-byte credential validation remains.

### Alerting, sessions & network
- Alert environment fallbacks are trimmed, 503/408 retry handling is corrected, SMTP message IDs reuse the normalized sender, and implicit-TLS SMTP preserves authenticated sessions.
- Redirect hops strip sensitive headers; webhook dial fan-out and per-attempt budgets are bounded without starving fallback.
- Session hash-mismatch revocation is scoped to old-hash sessions; known-good burst admission is capped; silent replay retries preserve suppressed marks.
- Canary boot/entry epochs and worker cancellation preserve newer baselines and avoid false fleet path-down states or stale mute writes.

### Updater, startup & Windows
- Updater deadlines and Windows lock-error mapping are corrected; incomplete database restores now fail the watchdog instead of reporting success.
- Listener binding, read-only auth-user listing, database ownership, staged-update state, SCM drain checkpoints, and Discord canary escaping are hardened.
- Windows default-route selection uses the lowest metric and an absolute `SystemRoot` path; the Windows auth path fixture is scoped correctly.

### Store, stats & dashboard
- Maintenance schedules are validated at the store boundary; nullable event rows remain visible; TLS PEM bundles are scanned with a read cap and rollback preserves an intact certificate.
- PingNow throttling happens before SQLite; warm history resets are isolated; shutdown cancellation no longer publishes a warm snapshot; sensor removal clears stale state.
- Sensor-count caching, queued-alert gating, and store hygiene shutdown are hardened.

### Project & CI
- Added the MITNC-1.0 license; CI now caches Go dependencies, cancels superseded ref runs, and runs frontend and vulnerability checks independently.

Twenty-four commits of healthcheck, API, protocol, alerting, auth, updater, store, and Windows hardening — the fleet keeps its pulse.
