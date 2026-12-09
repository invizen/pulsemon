# pulsemon v1.3.4

## What's new

### Alerting
- A transient tag-read failure no longer freezes tag routing into
  running probes. Previously a failed batched tag read during sensor
  reconcile could spawn probe loops with empty tags, and under
  tag-scoped alert routing the affected sensors stopped alerting
  silently until a restart or an edit. The reconcile pass now skips
  on a read failure and retries on the next tick; existing loops keep
  their correct tags.

### Storage
- The database connection pool can no longer wedge after a rare
  rescue-ROLLBACK failure. Previously, if the rescue ROLLBACK itself
  failed, the connection could keep an open transaction and every
  later write failed with "cannot start a transaction within a
  transaction" until restart. The connection is now discarded and
  replaced from the pool; writes continue.

### Probes
- Deadline-expiry losses now carry the clean loss shape, and truly
  canceled probes (shutdown, sensor removal or reconfiguration) keep
  their error signal. No dashboard-display change.

Three targeted fixes; no API, database-schema, or configuration
changes.