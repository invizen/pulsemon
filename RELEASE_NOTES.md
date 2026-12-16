# pulsemon v1.5.2

## What's new

### Gateway canary + auto path-down
- When probes start failing, pulsemon now checks the gateway too: if
  the gateway itself is unreachable, sensors are marked path-down
  (WARNING) instead of DOWN — pulsemon can't tell whether they are up
  or down, so amber, not red.
- A `canary_silent` mute keeps the canary's own flapping out of
  alerts; the dashboard shows a warning overlay while path-down mode
  is active, and a recovery digest summarises what happened once the
  gateway comes back.

### Do Not Disturb no longer eats outages
- Outage alerts that occur inside a DND window are postponed, not
  cancelled: they replay through the normal alert path when the window
  ends (sensors that recovered inside the window stay quiet).

### Scheduled windows in your timezone
- Maintenance and DND window times are interpreted in the server's
  local timezone — set `TZ` (e.g. `TZ=America/Chicago`); the API
  reports `server_tz` and the UI labels times with the zone.
- Spring-forward days no longer re-pause monitoring over a manual
  resume: window occurrence starts are DST-safe and share a single
  code path.

### Fleet guardrails
- The sensor fleet is capped at 1000 (override with
  `PULSEMON_MAX_SENSORS`); create and clone answer 409 at the cap.
- The container image builds with the same Go toolchain as go.mod and
  CI (1.27.5), pinned by a test.

### Under the hood
- The maintenance scheduler reads settings once per pass with a
  cancellable context — a locked database can no longer hold up
  shutdown.
- The retention purge's tail guard is now a bounded probe, and its
  docs describe the current index.
- Test suite consolidated: 61 review-batch-named files folded into
  feature-named files.

The fleet keeps its pulse — and now tells you when the problem is the wire, not the sensor.