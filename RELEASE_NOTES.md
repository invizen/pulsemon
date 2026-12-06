# pulsemon v1.3.2

## What's new

### Dashboard
- Status rails: every sensor card now carries a 3px left edge in its
  status color — green up, amber warning, red error, slate
  paused/unknown — so fleet health reads at a glance.
- Compact cards: tighter padding, tag row, and sparkline strip cut
  card height ~17% (272px → 225px), fitting one more full row on
  screen at common resolutions (8 → 12 cards at 1600×1000, 16 → 20
  at 1440p).
- Badges and tag chips render with their proper vertical padding —
  a stale utility class had been silently compiling to zero.
- The vendored Tailwind stylesheet is regenerated so the committed
  CSS matches what the dashboard actually renders.

Pure client-side — no backend, API, or database changes.