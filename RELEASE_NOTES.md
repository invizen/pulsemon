# pulsemon v1.5.3

## What's new

### Recovery digests tell the truth
- The gateway-recovery digest now counts fresh probe evidence instead of
  the lagging status column: a sensor that is genuinely back up is no
  longer listed as "still down" just because it hasn't re-derived yet.
  This fixes false recovery alerts and unknown states after a gateway
  outage.

### Probe writes survive database lock contention
- The probe-row write and its status read now retry once on a transient
  SQLITE_BUSY instead of silently dropping the sample, so probe history
  is no longer lost under write contention.

The fleet keeps its pulse — and now the recovery report matches what the sensors actually saw.