# pulsemon v1.3.7

## What's new

A hardening and performance release: a security toolchain bump, a
faster storm/alert recovery path, two correctness fixes, opt-in
measurement instrumentation, and a large test-suite reorganization.

### Security & toolchain
- Dependency bump to golang.org/x/net v0.64.0 and a rebuild on the Go
  1.27.5 toolchain, closing advisory GO-2026-7052.

### Storm & alert engine
- Storm recovery now dedupes through indexed per-sensor queues and
  re-checks summaries in batches, cutting queue churn and database
  writes when many sensors flap at once.
- The per-direction storm twins are collapsed into a single
  stormBucket; behavior is unchanged, the state model is simpler.

### Correctness
- The re-alert timer timestamp now survives state round-trips
  correctly, so a recovered alert does not silently re-arm with a
  zeroed clock.
- The admin check on the events DELETE endpoint runs before the write
  deadline is set, so unauthenticated requests get a clean 401.

### Instrumentation (opt-in)
- PULSEMON_REDIRECT_CENSUS=1 logs every in-policy redirect hop
  (hostnames only, never URL paths) to measure how often probes
  follow redirects; temporary instrumentation, off by default.
- A measurement harness records the ICMP receive-to-deliver gap
  under load; the result (sub-millisecond at fleet-realistic pacing)
  is documented in the decision log.

### Tests & docs
- New fuzz properties for viewer redaction, the host gate, and the
  ClientIP XFF walk.
- The test suite was reorganized from 364 small files into ~30
  behavior-named files; no test logic changed.
- Documentation and comment hygiene sweep, with a build-time guard
  that fails the build on unresolved doc references or bare review
  IDs in production comments.

No API, database-schema, or configuration changes are required to
upgrade; existing installs self-update through the normal channel.