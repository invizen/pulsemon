# v1.6.0 proposal — Gateway canary + auto path-down (silent semantics)

Status: PROPOSAL (design agreed with operator 2026-12-15; not implemented).
Origin: the zenpve BMC/BIOS-update outage — NIC rename, fleet dark, nobody
outside noticed, and the recovery fired 23 individual "recovered" cards.

## The mechanism (one loop)

pulsemon pings its own default gateway as a built-in canary. Gateway down →
fleet-wide Do Not Disturb (delivery mutes, probes keep running). Gateway up →
unmute + one "path restored" card with a collapsed recovery digest.

## 1. The canary

- Built-in probe of the default gateway, derived from the routing table at
  boot (re-derived if the route changes), probed every probe cycle (~60s).
- NOT a user sensor: immune to pause, exclusion, routing rules. Config
  override `canary_target` (empty = auto-derive).
- The canary's state is metadata on every outage, not an alert stream:
  - all sensors down + canary down → "our path" (NIC/switch/router)
  - all sensors down + canary up  → break beyond the gateway (WAN/DNS/upstream)
  - partial + canary up           → normal per-sensor failures

## 2. State machine (hysteresis)

- DOWN streak: N consecutive canary failures (default N=3, ~3 min) →
  path-down ON.
- UP streak: M consecutive successes (default M=2, ~2 min) → path-down OFF.
- A flapping router must not oscillate the mode every tick.

## 3. path-down ON

- Force DND semantics fleet-wide: mute alert DELIVERY; probes keep running so
  LAN sensors stay truthful and WAN timeouts are logged, not delivered.
  (silent_active precedent: derived flag, last-good snapshot invariant.)
- Dashboard: "path down — gateway unreachable" banner — the truthful label
  for the all-red confusion.
- Opportunistic entry card if delivery works (often it can't — WAN delivery
  died with the path; the external heartbeat covers that case).
- User DND windows are independent: either active mutes delivery; each exits
  on its own conditions.

## 4. path-down OFF

- Unmute; ONE card: "path restored — N sensors recovered", with the
  recovery wave collapsed into a digest (transitions during the window are
  NOT re-sent individually — the 23-card storm is the bug this fixes).
- If a user DND window is still active, the digest rides that mute.

## 5. Ownership (M1 lesson, pre-pinned)

- Manual maintenance ON → canary dormant (manual always wins, existing rule).
- Operator manually unmutes while the gateway is still down → canary re-enters
  only on a NEW down-streak, not every tick (dismissal-marker pattern).

## 6. Boot reconciliation

- pulsemon boots mid-outage → canary down after the first streak → path-down
  ON immediately; no waiting for a full streak from zero.

## 7. External heartbeat (optional companion, separate task)

- CF Worker (pulsemon.net infra already exists) cron-hits zenweb's public
  healthz; Google Chat webhook on failure; pause window for planned reboots.
- Covers what the canary cannot: a fully-dead monitor is mute regardless.

## Implementation sketch

- `canary.go`: streak counters + path-down state; reuse the silent_active
  plumbing shape (a second derived flag, `canary_silent`, read by the alert
  snapshot through the same reloadAlertSettings seam).
- Alert path: ~60s debounce buffer on recovery waves during a path-down
  window → single digest card (interacts with M8 storm coalescing: the
  blind-gap wave is the case where "recoveries always admitted" floods).
- UI: banner in index.html/app.js; DND section untouched.
- Tests: streak hysteresis (N/M boundaries), ownership precedence (manual
  wins; re-entry only on new streak), boot reconciliation, digest collapse
  (one card, not N), canary-down-while-user-DND-active independence.

## Open questions (for the veto point)

- N/M defaults (3/2 proposed) — or scale with probe interval?
- Digest card wording + whether "path restored" is a setting (off = silence).
- `canary_target` per-instance or global setting surface.
- Whether the entry card should retry on delivery recovery (probably not —
  the dashboard banner is the reliable signal).