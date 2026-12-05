# pulsemon v1.2.9

## What's new

A security release. This is the consolidated result of a full
external security review — five Critical and fourteen Major findings across the auth/session, probe
transport, webhook/SMTP delivery, alerting, stats, self-updater, and
installer surfaces — each fixed, sabotage-verified, and pinned with a
regression test — plus one bonus CSRF hardening (Q7). Major M9 was
adjudicated INVALID with reproduced evidence (docs-only; no code change).
No new user-facing features; no schema changes. Full per-finding
rationale and pins: `docs/DECISIONS.md`.

### Critical
- **C1 — SMTP:** capture the raw conn for the abort callback, closing the
  send/abort race.
- **C2 — auth:** bind login mints to the matched password hash (login-KDF
  race).
- **C3 — http:** bound probe TCP dials — dialer Timeout, per-probe timeout
  context value, and MaxConnsPerHost (unbounded-dial exposure).
- **C4 — installer:** render systemd unit quotes correctly from the
  unquoted heredoc.
- **C5 — alerts:** re-alerts ride their own storm budget; coalesced
  "re-alert storm" summaries.

### Major
- **M1 — probe:** register the sensor generation at ProbeState birth — the
  gap-delete guard now fires for never-edited sensors.
- **M2 — stats:** recordProbe accepts paused sensors — manual pulses keep
  DB and cache in lockstep.
- **M3 — stats:** warmStats publish merges in place with ms-strict carry
  and alive re-check.
- **M4 — auth:** cap duplicate session cookies at 16.
- **M5 — webhook:** hard-block cloud-metadata IMDS targets + fix the
  save-path gate order (SSRF).
- **M6 — settings:** split dead-filter guard errors — sentinel 400 vs
  internal 500.
- **M7 — http:** certTracker freshness gate keys the FIRST hop, not the
  last.
- **M8 — update:** `--no-block` only for the in-process API restart;
  CLI/watchdog restarts block.
- **M10 — update:** open the healthz DB read-only — no RW-create mutation
  of the live DB during updates.
- **M11 — auth:** rotate sessions on password change.
- **M12 — ping:** split broken-send errno matching per platform.
- **M13 — webhook:** slice the dial deadline per IP so fallback actually
  runs.
- **M14 — api:** marshal sensor Recent/Hour as one optFSlice buffer.

### Adjudicated — no code change
- **M9 — INVALID.** `os.Executable` strips the "(deleted)" marker;
  adjudicated with stdlib + live-probe evidence (`docs/DECISIONS.md` →
  `m9-deleted-exe-invalid`).

### Bonus
- **Q7 — api:** normalize default ports in the CSRF Origin/Host
  comparison.

### Testing
Every fix carries a pin that fails if the fix regresses; all eight
sabotage vectors were re-verified behavioral-red on the merged tree; the
full `-race` suite is green on the release tree, and CI is green on
`main`.