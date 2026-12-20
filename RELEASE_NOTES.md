# pulsemon v1.5.4

## What's new

### Cards can no longer leak URL credentials
- The alert target is stripped of userinfo once before the card-fit
  truncation search, so the binary search can never converge inside
  credentials and ship a password fragment to a provider.

### Alert delivery hardened
- Canary: the single-flight verdict broadcasts to all waiters, the
  path-down state-machine races are closed, route derivation is
  locale-independent and strict, and the digest is gated on alerts.
- Storm summaries: the coalescing queue no longer panics on a fresh
  process's first overflow; DND replay is gated and stamps before send;
  re-alert/retry paths re-pass the fire-time gate.
- Webhook delivery honors permanent URL errors; SMTP session reads are
  capped at 64 KiB; an unknown tls_mode fails permanent before any dial.
- Discord spoiler syntax in sensor names is escaped on the Discord paths
  only — Google Chat keeps its raw rendering.

### Auth & sessions
- Throttle clears are scoped to the successful account; session bind
  rotation is bound to the committed password hash.
- No more false "keeping session" log claims on client disconnects.

### Updater & installer
- Updater defects fixed: systemctl path resolution, CLI rollback with DB
  backup, combined watchdog poll, Windows previous-lock handling.
- The installer resolves system tools against {sys}, requires elevation,
  and its PULSEMON_ADDR validation admits the underscore its own comment
  promised.
- The update watchdog reaps its killed child; the SCM stop drain
  checkpoints progress while it waits.

### Store & maintenance
- Maintenance enter/leave return the actually-resumed sensor set;
  migrations refuse newer-than-head schemas; hygiene passes serialize.
- ImmediateTx rescues a Goexit exit — a wedged pool connection can no
  longer take writes down until restart.
- Maintenance windows always get store-generated IDs and a validated
  purpose.

### Probe, stats & dashboard
- syncSensors gap-sweeps spare generations touched after the read;
  warm-up respects mid-flight clears; batch stats match single reads;
  warmStats logs dropped scan rows instead of hiding them.
- Sparklines resnap after reconcile; DELETE invalidates the sensor-count
  cache; sensor detail carries the canary overlay; full-day maintenance
  windows span wall-clock days across DST edges.

### TLS & listener
- Listener config reads fail loud (no silent default-port fallback);
  empty-Host requests are refused; the TLS rollback pair is restored
  atomically via temp + Sync + rename.

### Nit sweep
- parseVer is strict (no silently dropped 4th segment, no signed parts);
  the password blocklist gains the cited 8+ char staples; logSafe is
  applied uniformly at the alert/smtp log sites; and more — 13 fixes plus
  4 review items declined as verified non-defects.

Twenty-eight commits of external-review hardening across alerting, auth,
the updater, the store, and the dashboard — the fleet keeps its pulse.