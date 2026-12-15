# pulsemon v1.5.0

## What's new

### Scheduled silent time
- New "Silent hours" section in the Alerts modal: recurring windows
  (daily or weekly, start–end times, midnight wrap supported) that
  mute alert delivery while the fleet keeps watching — probes, status
  transitions, and the event log all keep running.
- When a silent window ends, alerts resume at the normal re-alert
  cadence — no overnight flood of everything that happened while you
  slept.
- Maintenance mode wins when both are active. Scheduled maintenance
  windows (which pause probes) are unchanged; silent windows never
  pause probing.

### Toolbar polish
- The New Sensor control is now a compact icon button in the header,
  matching the theme, alerts, and settings controls.
- Header icon buttons are optically centered.

The fleet keeps its pulse even when you don't want to hear it.