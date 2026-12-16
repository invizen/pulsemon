# v1.5.2 proposal — Gateway canary + auto path-down (silent semantics)

Status: IMPLEMENTED on main (commit a024bca), UNRELEASED — previewed on
zentest:9299 2026-12-16 (dormant there: manual maintenance is on by
design; goes live on zenweb with the next release roll). Version: ships
as v1.5.2 (operator decision 2026-12-16 — the alerting fixes are
patch-grade; v1.6.0 stays reserved for external monitoring / dead-man's
switch). Design agreed
with operator 2026-12-15; trigger model REVISED 2026-12-16 (on-error,
not always-on); entry retries, warning overlay, and digest all confirmed.
Origin: the zenpve BMC/BIOS-update outage — NIC rename, fleet dark, nobody
outside noticed, and the recovery fired 23 individual "recovered" cards.

## The mechanism (on-error trigger)

pulsemon pings its own default gateway whenever a sensor transitions to
error. Gateway reachable → the sensor error is VALID (normal per-sensor
alerting). Gateway unreachable → the error belongs to PULSEMON, not the
sensor (path-down): pulsemon keeps pinging the gateway until it replies,
then sends ONE "pulsemon recovered / path restored" notification.

## 1. The canary

- Built-in probe of the default gateway, derived from the routing table at
  boot (re-derived if the route changes). Config override `canary_target`
  (empty = auto-derive).
- NOT a user sensor: immune to pause, exclusion, routing rules. ANY sensor's
  error transition triggers the check (in-scope or not — classification is
  about truth, not alerting).
- Probed ON ERROR: each up→error / warning→error transition triggers a
  gateway check; while path-down is ON, the canary keeps pinging every
  probe cycle until the gateway replies.
- The gateway check result classifies the sensor error:
  - gateway reachable → valid sensor error, alert as normal
  - gateway unreachable → pulsemon path-down, not a sensor fault

## 2. State machine (hysteresis)

- Entry: sensor error + gateway check fails → N quick retries (default 3,
  ~2s apart) before path-down ON — one lost ICMP ping must not reclassify
  a genuine sensor outage.
- Exit: FIRST successful gateway ping after path-down → path-down OFF.
  (A false exit is self-healing: the next sensor error re-checks.)

## 3. path-down ON

- Force DND semantics fleet-wide: mute alert DELIVERY; probes keep running so
  LAN sensors stay truthful and WAN timeouts are logged, not delivered.
  (silent_active precedent: derived flag, last-good snapshot invariant.)
- ALL active sensors display WARNING (amber) — pulsemon cannot determine
  up/down while blind, so warning is the honest label (operator decision
  2026-12-16). Probe history stays truthful (losses are logged); warning is
  a path-down overlay, not a probe-derived status. Sensors already in error
  flip error→warning too ("partial recovery" card — muted by the DND above).
- Fleet banner: "path down — gateway unreachable".
- User DND windows are independent: either active mutes delivery; each exits
  on its own conditions.

## 4. path-down OFF

- Unmute; sensors drop the warning overlay and resume probe-derived status:
  genuinely-up sensors show up (warning→up is dashboard-only — silent),
  still-down sensors show error (warning→error fires a normal error card).
- ONE card: "pulsemon path restored" with the blind-window digest —
  transitions during the window are collapsed into it, NOT re-sent
  individually (the 23-card storm is the bug this fixes).
- If a user DND window is still active, the digest rides that mute.

## 5. Ownership (M1 lesson, pre-pinned)

- Manual maintenance ON → canary dormant (manual always wins, existing rule).
- Operator manually unmutes while the gateway is still down → canary re-enters
  only on a NEW error-triggered check, not every tick (dismissal-marker pattern).

## 6. Boot reconciliation

- pulsemon boots mid-outage → sensors error on the first probe cycles → the
  first error transition triggers the check → canary down → path-down ON
  immediately.

## 7. External heartbeat (optional companion, separate task)

- CF Worker (pulsemon.net infra already exists) cron-hits zenweb's public
  healthz; Google Chat webhook on failure; pause window for planned reboots.
- Covers what the canary cannot: a fully-dead monitor is mute regardless.

## Known limitation

- Path-down is detected on the first error TRANSITION after the path fails.
  If every sensor was ALREADY in error when the path went down (a genuine
  outage followed by a path failure), nothing transitions → no check fires →
  the blind window goes unclassified and recovery cards fire normally when
  the path returns. Rare; accepted for v1.5.2.

## Implementation sketch

- `canary.go`: gateway-check trigger on error transitions + path-down state;
  reuse the silent_active plumbing shape (a second derived flag,
  `canary_silent`, read by the alert snapshot through the same
  reloadAlertSettings seam).
- Alert path: blind-window transitions collapse into the digest card
  (interacts with M8 storm coalescing: the blind-gap wave is the case where
  "recoveries always admitted" floods).
- UI: banner in index.html/app.js; DND section untouched.
- Tests: entry retries (N boundary), exit on first success, warning overlay
  during path-down (all active sensors warning, error→warning muted,
  recovery: warning→up silent / warning→error fires), ownership
  precedence (manual wins; re-entry only on new check), boot reconciliation,
  digest collapse (one card, not N), canary-down-while-user-DND-active
  independence.

## Open questions (for the veto point)

- Entry retries: CONFIRMED 2026-12-16 — 3 quick pings ~2s apart.
- Sensor status during path-down: CONFIRMED 2026-12-16 — WARNING overlay.
- Digest: CONFIRMED 2026-12-16 — option B (card + blind-window summary,
  e.g. "21 sensors back to normal, 2 still down: plex, anubis"). Operator
  wants to see it live and tweak wording later; card ON by default.
- Digest wording: provisional until first live card.
- `canary_target` per-instance or global setting surface.
- Whether the entry card should retry on delivery recovery (probably not —
  the dashboard banner is the reliable signal).