# pulsemon v1.3.6

## What's new

A small follow-up release: six review nits deferred from the v1.3.5
hardening batch, each fixed with a regression pin and verified against
deliberate sabotage before landing.

### Self-update
- Release-host allowlist matching is now case-insensitive, so a
  legitimate mixed-case download redirect is no longer refused, and
  the CDN zone rule admits exactly the published asset hosts instead
  of any subdomain of the zone.

### API & health
- The health/sensor count no longer includes sensors that are
  mid-deletion, so the dashboard badge and the sensor list always
  agree.

### Probing
- The stale-IP cache log prints the true remaining TTL instead of a
  negative duration when an entry has already expired.
- Target validation handles punycode hostnames and trailing dots
  correctly, with the TLD shape bounded by an explicit pattern.

### CLI & internals
- `pulsemon` usage text is generated from one shared string that
  lists every command (including `restart` and `sign`); a pin fails
  the build if a dispatched command is ever missing from it.
- Dead write-deadline guards removed at all eight response-handler
  sites, and the test suite's source pins were hardened to read files
  through a CRLF-safe helper with fail-closed trimming.

No API, database-schema, or configuration changes are required to
upgrade; existing installs self-update through the normal channel.