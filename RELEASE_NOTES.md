# pulsemon v1.3.1

## What's new

### Dashboard polish
A batch of fixes around the v1.3.0 sensor-type control and toolbar —
all client-side, with no backend, API, or schema changes, and the
shipped stylesheet untouched.

- Type-segment counts render muted: the class they used was missing
  from the precompiled stylesheet, so they showed at full opacity.
- The saved type filter survives session expiry — an auth re-prompt
  used to reset it back to ALL.
- The toolbar behaves on narrow screens: the type segment, sort, and
  view toggles wrap instead of overflowing, and a long tag list
  scrolls inside its own strip instead of pushing the controls.
- The tag strip and type segment now hide their overflow scrollbars as
  intended (the class was referenced but never defined; scrolling
  still works).
- Type-segment buttons expose `aria-pressed`, so screen readers
  announce the selected type.
- `make css` build fix: the Tailwind config's content globs pointed at
  files that no longer exist, so a regeneration would have produced an
  unstyled dashboard. The globs are fixed; the shipped stylesheet is
  unchanged in this release.