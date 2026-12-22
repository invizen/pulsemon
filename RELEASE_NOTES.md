# pulsemon v1.5.7

## What's new

### DND and alert delivery
- A recovery inside a DND window now still reports when the outage was alerted before the window started, instead of leaving the chat saying "error" for a healthy host.
- Path-down ending inside a DND window no longer swallows the outage report: still-down sensors are marked for replay at DND exit.
- Canary exit retries the unmute until it takes effect, instead of dropping it on a single transient failure.
- A one-shot alert now fires when probe writes stay stuck past the healthz threshold, and stuck probe writes surface in `/api/healthz` as `503` instead of looking healthy.

### Probe correctness
- A dead ICMP engine no longer records phantom packet loss: probes that were never attempted write no row and no stats entry, so one genuine loss after recovery can't trip `down_after`.
- Pausing a sensor now drops the result of any probe already in flight, instead of letting it write status and alert for a paused sensor.
- HTTP sensors get the stale-DNS fallback when the resolver dies, the same as ICMP and TCP sensors.
- Absolute same-host redirects keep the target's URL userinfo, so `user:pass@host` probes no longer turn into 401 false-downs after a trailing-slash redirect.

### Store and caps
- The sensor cap is now arbitrated inside the create/clone transaction, so parallel creates cannot overrun it.
- The post-update verifier's backup sensor count excludes `state='deleting'` rows, matching healthz — a delete in flight at backup time no longer looks like data loss.
- The shared healthz sensor-count query no longer rides the first caller's request context, so one client disconnect can't cancel the count for everyone.
- Changing an SMTP provider's host now requires re-entering the password, so a host edit can't silently reuse stale credentials.

### Cleanup
- Removed four unused symbols flagged by staticcheck, and the settings payload now judges a blank `GOOGLE_CHAT_WEBHOOK_URL` the same way delivery does (trimmed), instead of reporting a whitespace-only value as configured.

Seventeen commits of alerting, probe, and store hardening — the fleet keeps its pulse.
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
