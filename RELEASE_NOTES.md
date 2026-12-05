# pulsemon v1.3.0

## What's new

### Sensor-type views
The dashboard toolbar gains a **TYPE** segmented control beside Sort and
the card/table toggles: ALL, plus one segment per sensor type present in
your fleet (PING, HTTP, TCP), each carrying a live count.

- Selecting a type filters the grid and the table to that type; the HTTP
  segment covers both HTTP and HTTPS sensors.
- The selection persists across reloads and composes with tag filters,
  search, and sort — "Clear filters" resets everything.
- Segments derive from the fleet itself: single-type setups don't see the
  control at all, and a segment whose type disappears falls back to ALL.

No backend, API, or schema changes — the filter is entirely client-side.