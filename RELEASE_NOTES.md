# pulsemon v1.5.6

## What's new

### Gateway canary (path-down)
- Path-down now only engages after the gateway has answered at least once in the current process, so a gateway that never answers ICMP or a host with no derivable default route no longer wedges the install in permanent path-down. A missing or disabled canary target is treated as a sensor fault, not a path outage, and boot reconcile clears stale mutes in those cases.
- New `canary_target` value `off` disables the canary entirely, surfaced in a new Settings → Gateway canary panel and documented in the README.
- In Docker bridge deployments, a derived `172.16.0.0/12` gateway now logs a startup warning pointing at the LAN router, since the bridge address stays reachable when the host NIC fails.

### Probe redirects & health
- Same-host cross-port redirects from IP-literal origins (and `localhost` when every resolved address is loopback) now pin to the origin instead of being refused by the loopback/link-local guard, so `http://127.0.0.1:8080/` → `https://127.0.0.1:8443/` probes work.
- `/api/healthz` now reports `status: "degraded"` when the ICMP engine is dead — including a reply reader that gave up after a successful open — instead of staying `"ok"` behind a live mode.
- The HTTPS-downgrade backstop returns the same `errHTTPSDowngrade` sentinel as the pre-dial refusal, so `errors.Is` behaves identically on both paths.

### Store
- The maintenance-window cap (100) is now enforced atomically: the count check and insert run in one transaction, so concurrent admin inserts cannot land one over the cap.

Seven commits of canary, redirect, healthz, and store hardening — the fleet keeps its pulse.
