# pulsemon v1.6.7

## What's new

### Alert DND correctness
- Re-alert storms swallowed by DND no longer hand off for replay — re-alerts are repeats of an already-delivered transition, so DND exit no longer emits spurious "up → error" outage cards for hosts already reported.
- Delayed-retry handoff fires only when DND is the sole gate — sensors deleted, paused, flapped back, or out of routing scope during the retry window no longer have their drops replayed.
- Clearing a sensor's history now also clears the DND replay marks — a sensor marked recovered during a silent window can no longer emit a stale "recovered" card after the wipe.

### Update safety
- The rollback watchdog spawns with the server's own user-bus environment — on lingering user-service installs `systemd-run --user` can reach the bus, so a failed self-update no longer restarts unguarded.
- Post-update healthz pollers accept only 200 and no longer interpolate response bodies into error text.

### Validation
- Enabling an alert provider without a URL answers 400 instead of 500.
- Webhook URL ports are gated with the same strict parser as every other port input — non-canonical forms like `:0080` are rejected.

### Canary + API
- An interrupted active-sensor snapshot is logged instead of silently truncating the recovery digest baseline.
- The canary unmute retry exits on stopCtx as well — callers that only StopAlerts no longer wait out the keepalive.
- `fillHTTPView`/`fillHTTPViews` bail on a nil probe worker instead of panicking.

Ten commits of DND, update, and canary hardening from an external review — the fleet keeps its pulse.

# pulsemon v1.6.6

## What's new

### Probe correctness
- A sensor that is still failing stays in **error** — raising `down_after` above the current loss run no longer demotes it to "warning" and reports the host as partly back while every probe fails.
- Clearing a sensor's history now also clears the stale failure reason, so the card stops showing the pre-clear error.
- The gateway canary **warms a new `canary_target`** the moment it is saved, so the first path-drop after a change has reached-evidence instead of one alert per sensor.
- Recovery cards are no longer sent for outages that path-down already swallowed.
- DNS expected answers (A/AAAA) match by **exact address**, not substring; DNS reads are interruptible on cancel.

### HTTP
- HTTP seeds the stale-DNS cache on dial and reserves half the timeout budget when a cached answer exists.
- Plain-HTTP sensors force a fresh connection past the freshness window.
- HTTP judges an expected redirect status instead of following it.

### Security
- Failure reasons (`last_error`) now **redact target credentials** — a stored `user:pass@host` no longer leaks into cards or logs; DNS failures are named explicitly.

### Docs and assets
- README refreshed (DNS sensor type, HTTP checks, Windows install, API + layout); the brand archive carries the current icon set.

Twenty commits of probe, canary, and HTTP hardening — the fleet keeps its pulse.

# pulsemon v1.6.5

## What's new

### Home-screen icon
- The home-screen (apple-touch) icon now shows the full pulse-and-arcs logo on a navy tile instead of the simplified favicon mark. The tab favicon stays the bold pulse, which reads better at 16px.

Same mark, right size for the job.

# pulsemon v1.6.4

## What's new

### Favicon
- The dashboard favicon is now a bold pulse-only badge: a single EKG line on a navy tile, with a stroke thickened ~40% so it stays legible at 16px. The old arc-and-pulse mark is retired from the browser tab, the home-screen icon, and the Windows installer.

Same dashboard, easier to spot in the tab bar.

# pulsemon v1.6.3

## What's new

### Dashboard usability and accessibility
- Fresh installs open the first-account form instead of reporting the server as unreachable while setup is pending.
- The sensor form scrolls on short screens, and the tuning row's labels are level with helper lines on all five fields.
- Failure reasons are shown on cards and in the inspector (e.g. "connection refused", "HTTP 503"), with stale readings labeled "last good".
- Non-admins can sign out and change their password from the header account menu.
- New sensors state they start paused; the dashboard shows a maintenance banner with live paused counts and a Resume action.
- Plain-language field labels throughout (Error after, Warn at loss, Highlight slow, Last 20 checks), per-type target labels, and user-facing validation messages.
- Alert destinations can't be enabled without a URL, on both the client and the server.
- Keyboard support for opening sensor details, a focus trap in modals, accessible names on close buttons and unlabeled fields, and measured contrast fixes in both themes.

An external UI review, fixed and verified.

# pulsemon v1.6.2

## What's new

### Settings layout
- The version/update card leads the Settings modal; the gateway canary moves to the bottom. Pure layout reorder — no behavior change.

Same settings, better order.

# pulsemon v1.6.1

## What's new

### Alerting and probing
- Canary probes now re-check the disabled state and re-derive the target on every retry: a sensor re-enabled mid-backoff, or one whose address changed, probes the right target on the next attempt instead of a stale one.
- Alert evaluation reads a sensor's tags only when tag-based scope is enabled — under `sensors`/`all` scope the fire path no longer touches the tags table (fewer queries per fire; behavior unchanged).

### Branding
- The favicon pulse is centered: the baseline runs through the arc's center height with symmetric spikes — matching the master logo's geometry rule. Icon set regenerated (SVG + 16/32/48 PNGs + installer icon); site links cache-busted.

A sharper icon, and retries that aim right.

# pulsemon v1.6.0

## What's new

### DNS sensor type
- A new **DNS / RESOLVER** sensor type queries a specific resolver directly and judges the answer — a host can be pingable while its DNS service is dead or returning the wrong address. A/AAAA/TXT queries over plain UDP/TCP 53, with an optional "answer must contain" check; NXDOMAIN, SERVFAIL, timeout, and no-records all count as a lost probe.
- The sensor form is dynamic per type: DNS sensors show only the fields that define the probe (server, query name, record type, expected answer), and the stored target is derived from the resolver address.

### HTTP status and content checks
- HTTP sensors gain an optional **expected-status allowlist** (empty keeps the current final-2xx rule) plus case-insensitive **body must contain** / **body must not contain** checks over the first 64 KiB of the response — a `200` with an error page, login wall, or empty shell now counts as down instead of passing silently.
- A failed check is a lost probe, so status derivation, alerts, and `down_after` behave exactly as before.

### Store
- `BackupTo`'s final rename now retries with a bounded backoff, so a transient Windows file lock on a concurrent backup can no longer drop a pre-update snapshot.

Two new ways to see what a green checkmark used to hide — the fleet keeps its pulse.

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
