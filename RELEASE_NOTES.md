# pulsemon v1.2.7

## What's new

A security-hardening release. This is the consolidated result of a full
external security review — four Critical, thirteen Major, eighteen Minor,
and ten Nit findings, each fixed, tested, and pinned with a regression
test. No new user-facing features; the goal is a tighter, more
fail-closed core. One new internal table (`sensor_sk_seq`) is added by
migration (C1); no other schema changes.

### Critical
- **C1 — Sensor secret keys are never reused.** A deleted sensor's `sk`
  was recyclable: an attacker who could pre-seed a row with a known `sk`
  could hijack the next sensor created with that `sk`. `sk` is now drawn
  from a monotonic high-water sequence (`sensor_sk_seq`) that never hands
  a value back out — even across deletes and a VACUUM.
- **C2 — Credential-bearing probes no longer ride the pooled transport.**
  HTTPS sensors whose URL carries userinfo (`user:pass@host`) shared the
  global keep-alive pool with other requests, risking a credential
  crossing connections. Those probes now force-close their connection.
- **C3 — Login attempts are reserved before the KDF.** A brute-force
  spray could burn free bcrypt CPU because the expensive KDF ran before
  the per-username attempt was counted. The attempt is now reserved up
  front and refunded only on a clean success.
- **C4 — The update watchdog is fail-closed.** The self-update watchdog
  used to restore the database before confirming the old service was fully
  stopped, so a crash mid-update could leave a half-restored DB. It now
  requires a confirmed-stopped service before any restore, and on Windows
  stops before it restores.

### Major
- **M1 — No zombie sensors from sync gaps.** A sensor deleted between
  sync passes could be respawned by the next sync. Gap-deleted sensors
  are now skipped.
- **M2 — Maintenance resume respects deleting sensors.** Leaving
  maintenance no longer revives a sensor that is mid-DELETE.
- **M3 — Release-fetch errors stay redacted.** All fetch-failure sites
  preserve the redaction gate, so a bad-gateway body can't leak into a
  502.
- **M4 — X-Forwarded-Proto reads the rightmost token.** Chained or
  appending proxies no longer break Secure cookies and CSRF scheme
  detection.
- **M5 — Mid-KDF disconnects are charged.** A rotating-IP spray that
  disconnects mid-KDF now counts against the per-username throttle and
  knownGood revocation, instead of burning free CPU.
- **M6 — Session-mint race closed.** A concurrent password change or user
  removal can no longer mint a session: existence and the
  credential/removal generation are re-verified after the KDF.
- **M7 — Bootstrap flag fails closed in AddUserMode.** A transient DB
  read error can no longer open the setup gate on a disabled install.
- **M8 — SMTP queue wait is bounded.** The alert-queue wait is now capped
  by the connection deadline, and the re-alert backdate is jittered.
- **M9 — Provider array is capped.** The settings providers array is
  limited to 10 entries and duplicate kinds are rejected.
- **M10 — Only the watchdog writes `.preupdate`.** The stranded
  CLI/Windows copy of the pre-update backup is dropped.
- **M11 — TLS restarts are deduped and coordinated.** Rapid TLS-setting
  changes collapse into one restart, the key is written before the cert,
  and a needless restart is skipped.
- **M12 — 401s no longer trap open tabs.** An expired session now shows
  the login gate, not a fake "server down" waiting banner.
- **M13 — Dropped initial outage alerts are retried.** A failed initial
  outage alert is retried once, independent of `realert_min`.

### Minor (m1–m18)
Cookie Max-Age, TLS peer-IP handling, the downgrade guard, updater
transport, SharedEngine cancel/publish ordering, delete races, cert-pool
eviction on any cert change, stats races, alert-config reload mutex,
storm armed-window reset, raw-DER floor, CSP `img-src` for data + SVG
favicon, healthz wildcard + container up-front, DELETE cascade
shutdown-context + write deadline, settings single snapshot + 0-sensor
sentinel, throttle clock/cap/refund, and purge events batch + read-only
DSN.

### Nit (n1–n10)
Ten small cleanups and hardening items from the review's nit pass.

### Testing
Every finding carries a pin (a test that fails if the fix regresses), and
the M12 401 behavior is now covered by a frontend test as well. The full
`-race` suite is green.
