# pulsemon v1.4.1

## What's new

Hardening and small fixes from the final external-review batch — no
user-visible feature changes.

### Fixes and hardening
- Case-insensitive DNS: mixed-case hostnames no longer duplicate
  probe resolution, cache entries, or TLS certificate state.
- Request-scoped database reads: a cancelled HTTP request now also
  cancels the database work behind it (sensor tags, user list, TLS
  settings responses).
- Login throttling: bracketed IPv6 trusted-proxy entries parse;
  failed-login tallies no longer accumulate against expired
  exemptions; the CSRF origin check computes the request scheme once.
- Settings: sending both the legacy `webhook_url` and a
  `google_chat` provider entry in one save is now rejected with a
  clear error instead of silently picking one.
- TLS panel: port-only updates work again (the form previously
  required both certificate files); certificate and key are still
  enforced as a pair.
- SMTP: out-of-range ports fall back to 587 instead of being stored.
- Alerts: storm summaries format provider bodies lazily; the
  re-alert cache no longer parses timestamps twice.
- Updater: cleaner restart-helper error reporting, safer `.prev`
  rollback handling, single release-binary hash in signing output.
- Backup: staging directories are always cleaned up, even after a
  failed backup.