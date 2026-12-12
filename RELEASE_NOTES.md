# pulsemon v1.4.0

## What's new

Scheduled maintenance windows: recurring windows that pause all
probes and mute alerts automatically, set once in Settings and
then left alone.

### Scheduled maintenance windows
- Settings → Maintenance gains a window list and add form: pick
  daily or weekly days, a Start and an End time (server-local; an
  End before the Start spans midnight), and an optional label.
- At a window's start all probes pause and alerts mute; at the
  last window's end the sensors that were active before it resume.
  Sensors you paused beforehand stay paused.
- Manual Pause/Resume always wins — a manual toggle made during a
  window is never re-asserted by the scheduler, and a window that
  ends after a manual resume is a no-op.
- Overlapping windows union: maintenance enters once and leaves
  after the last window ends. Windows persist across restarts and
  reconcile themselves on boot.
- New API surface: GET/POST /api/maintenance-windows,
  PATCH/DELETE /api/maintenance-windows/{id} (admin-only).

Set the rule once; the nightly pause takes care of itself.