<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dec12-dark.png">
    <img alt="pulsemon" src="assets/banner-dec12-light.png" width="700">
  </picture>
</p>

A single-container network sensor monitor for your homelab. One Go binary,
one SQLite file, one dark dashboard — built to monitor exactly what you care about
and says nothing until something changes.

## Features

- **ICMP ping monitoring** — single shared ping socket with per-probe sequence
  dispatch (accurate RTTs even under load). See *ICMP & privileges* below for
  the access model.
- **HTTP(S) endpoint monitoring** — one-shot GET probe with redirect
  following (5-hop cap); up on 2xx (or an explicit expected-status list),
  optional response-body contains / not-contains checks, TLS cert-expiry
  advisory, TTFB RTT
- **TCP port monitoring** — one-shot connect to `host:port` (Postgres, SSH,
  SMTP, …); up when the port accepts a connection, RTT = connect time
- **DNS monitoring** — raw UDP query to a specific server (`dns_server`,
  optional `:port`), no `/etc/hosts`, search domains, or parallel A+AAAA
  lookups masking resolver failures; `A` / `AAAA` / `TXT` record types, up
  when at least one answer record comes back, optional `dns_expected`
  answer match, RTT = query round trip
- **Single container** — static Go binary, `FROM scratch` image, SQLite storage
- **Sensors with multiple tags** — group and filter however you like
- **Per-sensor tuning** — interval, timeout, loss threshold, error-after count
- **Status derivation** — `up` / `warning` / `error` from the sensor's most
  recent probes (see *Alert behavior*)
- **1h / 24h latency graphs** with whole-ms display
- **Alerts** — Google Chat, Discord, Telegram, SMTP, fan-out to every
  enabled destination, re-alerts, one-click test from Settings
- **Alert controls** — routing (all / by tag / by sensor), re-alert interval
  (0 = alert once only), one-click **maintenance mode**
- **Dashboard** — card ⇄ table views, inspector with history, activity feed,
  optimized for 1080p and up
- **Authentication** — username/password gate (Settings →
  Authentication): on first boot, create the first account to finish
  setup, then add/remove more, change your password, or disable it
  (removes all accounts). Sessions
  renew on activity (7-day sliding window) with a 30-day absolute cap;
  `/api/healthz` stays open for external monitors

## Requirements

- Docker (with Compose v2)
- Port 9299 free on the host (change in `compose.yaml`, or set `PULSEMON_ADDR`)

## Quick start

```bash
git clone https://github.com/invizen/pulsemon pulsemon && cd pulsemon
cp .env.example .env          # optional: put a Google Chat webhook URL in .env
chmod 600 .env
mkdir -p data && sudo chown 1000:1000 data && chmod 700 data  # pre-create the data dir (see note below)
docker compose up -d --build
```

Open http://localhost:9299 and create your admin account first — until
the first account exists, the dashboard refuses API requests (setup
mode). Then add sensors from the **new sensor** button.

> **First boot:** the database is created automatically on first run
> (`data/pulsemon.db`). Two demo sensors (`router`, `server`) are seeded
> automatically — paused, targeting `127.0.0.1` — because not every host
> has a router or server on the same network; edit their targets (or
> delete them) and resume. Seeding runs only on an empty database.
>
> **Why pre-create `data/`?** The container runs as uid 1000 (unprivileged).
> If the bind-mount source doesn't exist, Docker creates it **root-owned**
> and the container crash-loops with `Failed to open DB: unable to open
> database file`. Pre-creating the directory yourself avoids that. Use
> `sudo chown 1000:1000 data && chmod 700 data` so only the container user
> (uid 1000) can read or write the directory — `data/` holds `pulsemon.db`,
> which contains password hashes and plaintext webhook/SMTP/Telegram
> secrets. A world-writable directory (`chmod 0777`) would let any local
> user replace the database. If the directory is already root-owned,
> `sudo chown -R 1000:1000 data && sudo chmod 700 data` fixes it.

## Bare install (no Docker, user-level systemd)

```bash
curl -sfL https://raw.githubusercontent.com/invizen/pulsemon/main/install.sh -o /tmp/pulsemon-install.sh
bash /tmp/pulsemon-install.sh              # latest release, or: bash /tmp/pulsemon-install.sh v0.1.7
```

The installer (no sudo required) downloads the release binary and
**SHA-256-verifies it, then verifies the detached ed25519 release signature**
(exact parity with the in-app updater), installs it to `~/pulsemon/`, writes a user-level
`pulsemon.service` (pointing at `~/pulsemon/data/pulsemon.db` via `PULSEMON_DB`),
adds `~/pulsemon` to `PATH` in `~/.bashrc` (guarded — re-running never
duplicates the line), and enables + starts the service. It tries
`sudo -n loginctl enable-linger` so pulsemon keeps running after you log out;
if that needs a password it tells you the one command to run.

```bash
pulsemon update            # self-update from any directory (v0.1.6+)
pulsemon update --restart  # install AND restart the running service, then verify healthz
pulsemon update check      # check only — exit 2 when a newer release exists
pulsemon update v0.1.7     # pin or roll back to a specific version
```

`pulsemon update` finds the running binary itself (`os.Executable`), verifies
the published SHA-256 and the detached ed25519 release signature, and swaps it
atomically — then prints the restart
command. After it runs: `systemctl --user restart pulsemon`.
`--restart` does that for you: it auto-restarts only when a live systemd
`pulsemon` service is confidently detected (user bus, or system bus when
running as root), then polls healthz and reports the outcome — so a
container or non-systemd host still just gets the restart hint (a bad new
version would otherwise take the monitor down).
`pulsemon restart` restarts the running service the same way `--restart` does,
and `pulsemon version` prints the running version.

**Windows:** grab `pulsemon-setup-<version>.exe` from the
[releases page](https://github.com/invizen/pulsemon/releases) — it installs
the binary and registers it as a native Windows service (auto-start,
restart-on-failure), and self-updates from there. The
plain `pulsemon-windows-amd64.exe` release asset also works as a portable
binary. Both Windows assets carry detached ed25519 signatures like the Linux
builds.

## ICMP & privileges

pulsemon opens a single shared ICMP socket and dispatches replies by sequence
number (so RTTs stay accurate when many sensors probe at once). On Linux there
are two ways to send ICMP, and pulsemon tries them in order at startup:

1. **Datagram ping socket** (`socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)`) —
   preferred. This is the socket the `ping` binary uses as an ordinary user.
   It needs **no root and no `CAP_NET_RAW`**; instead the process's uid must
   fall inside `net.ipv4.ping_group_range` (check with
   `sysctl net.ipv4.ping_group_range`). On Linux the kernel overwrites the
   ICMP identifier with a per-socket value and delivers only that socket's
   replies, so pulsemon dispatches by sequence + source IP on this path.
2. **Raw socket** (`SOCK_RAW` + `IPPROTO_ICMP`) via
   `icmp.ListenPacket("ip4:icmp", …)` — fallback. It requires **root or
   `CAP_NET_RAW`**, regardless of `ping_group_range`. Used automatically when
   the datagram socket isn't available.

Which one you're on is reported by `GET /api/healthz` as `"icmp_mode"`
(`"unprivileged-datagram"` or `"raw"`).

| Deployment | Result | How |
|---|---|---|
| Docker (default image) | ✅ unprivileged | The container runs as **uid 1000** (see `USER` in `Dockerfile`); the datagram socket works off `ping_group_range`. Pre-create the `data/` bind-mount dir (or `chown -R 1000:1000` it) — see Quick start. |
| Bare / systemd as a normal user | ✅ if in range | Works when the user's uid is inside `ping_group_range` (the datagram socket); otherwise it falls back to the raw socket, which needs `CAP_NET_RAW`/root. |

> **Why not just `"udp4"`?** x/net/icmp's `ListenPacket("udp4", …)` is **not**
> an unprivileged ICMP socket — it creates a plain UDP socket and cannot send
> echo requests. The unprivileged path is the `SOCK_DGRAM`/`IPPROTO_ICMP`
> socket above.

## Configuration

| Where | What |
|---|---|
| `.env` (or container env) | `GOOGLE_CHAT_WEBHOOK_URL` — Google Chat URL used when none is set in the dashboard |
| env | `PULSEMON_DB` — SQLite database path. Default `data/pulsemon.db` (relative to the working directory); the installer sets it to `~/pulsemon/data/pulsemon.db` via the service unit. |
| env | `PULSEMON_MAX_SENSORS` — sensor-count cap (default `1000`). Enforced inside the create/clone transaction; raise it for operators who measured their setup. |
| env | `PULSEMON_ADDR` — HTTP listen address, full `host:port` (e.g. `:9299`, `127.0.0.1:9299`). Default `:9299` (all interfaces). 8080 was the pre-0.1.19 default; 9299 avoids the dashboards/proxies that usually claim it. The bundled `compose.yaml` publishes 9299 on all interfaces (the homelab default). While no account exists yet (setup mode) the first-account endpoint is open to LAN-shaped hosts on every interface the process listens on — the startup log carries a WARNING while setup mode is active; on a VPS or port-forwarded host, create the account immediately (`pulsemon auth-user add`) or bind a specific interface. |
| env | `PULSEMON_CERT` + `PULSEMON_KEY` — optional TLS certificate and key file paths (PEM). Set **both** together to serve HTTPS; omit both for plain HTTP. **When a valid pair is in place, pulsemon serves HTTPS ONLY on `listener_https_port` (Dashboard → Settings, default `443`) and does NOT bind the `PULSEMON_ADDR` port at all** — there is no plaintext fallback while a pair is configured. ⚠️ **Non-root and Docker users MUST set `listener_https_port` to an unprivileged port (e.g. `8443`)**: the default 443 bind fails without root, and the server will not start. If the files are missing, pulsemon warns and serves plain HTTP on `PULSEMON_ADDR` (so a fresh clone with no `certs/` dir doesn't crash-loop; opt back into this with `PULSEMON_ALLOW_PLAINTEXT_FALLBACK=1`); if they exist but are corrupt or mismatched, startup fails — TLS is never silently degraded when a pair is in place. A self-signed or wildcard cert works for LAN use; use a real cert if the dashboard is reachable from outside. |
| env | `PULSEMON_TRUSTED_PROXIES` — comma-separated list of CIDRs (or bare IPs) of **immediate TCP peers** whose `X-Forwarded-For` / `X-Forwarded-Proto` headers are trusted. **Required when the proxy terminates TLS** (v1.1.16+): without it the dashboard's `/api/` calls 403 `cross-origin request blocked` behind a TLS-terminating reverse proxy — see "Behind a reverse proxy". Also drives login rate-limiting: by default `X-Forwarded-For` is **ignored** (the throttle keys on the direct TCP peer), so a spoofed/rotated header can't dodge the per-IP lockout; behind a proxy, set it to the proxy's IP(s) (e.g. `127.0.0.1` or `192.168.1.0/24`) so attempts are attributed to the real client. The headers are only ever read when the connection's source address is in this list. |
| env | `PULSEMON_ALLOW_CGNAT` — optional. Set to `1` to allow the CGNAT range (`100.64.0.0/10`) as a webhook, SMTP, or sensor-redirect target. Tailscale and Headscale assign every tailnet node an address in `100.64.0.0/10`, so a self-hosted ntfy/Gotify relay over the tailnet — or an HTTP sensor whose target redirects to a tailnet host — is refused without it. The rest of the SSRF blocklist (loopback, `169.254/16` cloud metadata, …) is unaffected. |
| env | `PULSEMON_DISABLE_UPDATE_CHECK` — set to `1` to silence the periodic update check entirely: `/api/update-check` answers "no update" with zero network calls, so pulsemon makes no outbound GitHub requests in normal operation. The explicit CLI `pulsemon update` / `pulsemon update-check` commands are operator-initiated and remain unaffected. |
| env | `PULSEMON_CA_FILE` — PEM bundle of CA certificates trusted by **HTTPS sensor probes** (not pulsemon's dashboard listener). Point it at your private CA root (e.g. a step-ca/Smallstep CA, mounted into the container) and sensors behind that CA verify UP instead of reading lost. The bundle **replaces** the system trust paths for probes, so include every CA you monitor (concatenate public roots with private roots if you need both); the `FROM scratch` image ships the distro bundle (`/etc/ssl/certs/ca-certificates.crt`, copied from the Alpine builder stage) by default, and this file — when set — supersedes it entirely for probes. An unreadable file or a bundle with no parseable certificate fails startup loudly. |
| Dashboard → Settings | Alert destinations (Google Chat, Discord, Telegram, SMTP — each with its own fields and toggle), alert routing, re-alert interval, maintenance mode, TLS certificate, **Authentication** (create the first account, add/remove accounts, change password, disable) |
| Per sensor | Interval, timeout, loss %, error-after, tags |
| CLI | `pulsemon auth-user add <user> <pass>` — create a dashboard account (the FIRST account is what turns authentication on). `pulsemon auth-user remove <user>` — delete an account (the last one is refused; use the dashboard's "Disable Authentication" for that). `pulsemon auth-user list` — list accounts. Auth is opt-in; with no accounts the dashboard is open, as before. |

**Credentials in sensor targets:** the sensor API returns a `target`
verbatim only to admins (and on open installs, where auth is off) — the
edit modal is admin-only. With authentication enabled, non-admin viewers
get a redacted `scheme://host[:port]` (userinfo and path elided), so a
target stored as `https://user:pass@host/health` is not readable by them.
Webhook URLs are masked; targets are not on open installs. If a target
must carry credentials, keep authentication enabled. The full list of
accepted security trade-offs lives in [docs/DEFERRED.md](docs/DEFERRED.md).

### Behind a reverse proxy

When pulsemon sits behind Caddy, Traefik, nginx, or similar:

- **`PULSEMON_TRUSTED_PROXIES`** — comma-separated CIDRs (or bare IPs) of the
  **immediate proxy peer**, e.g. `127.0.0.1` or `172.18.0.0/16` for a proxy
  container on a Docker network.

  **Required when the proxy terminates TLS** (Caddy, nginx, Traefik doing
  `https → http`). Since v1.1.16 the dashboard's CSRF gate compares the
  browser's Origin *scheme* against the scheme pulsemon sees on the wire.
  Behind a TLS-terminating proxy that wire is plain HTTP, so without a
  trusted peer pulsemon reports `http` while the browser sends an `https`
  Origin — and **every `/api/` call returns `403 cross-origin request
  blocked`**. (A plain-HTTP proxy has no such scheme mismatch and works
  without it.) Caddy and nginx send `X-Forwarded-Proto: https` by default,
  so just listing the peer is enough.

  Also needed for correct login throttling: pulsemon then reads
  `X-Forwarded-For` right to left and keys the per-IP lockout on the real
  client (entries past the rightmost trusted proxy are client-supplied and
  ignored). Unset behind a proxy, every client shares the proxy's throttle
  budget — **7 bad logins from anyone lock everyone out for 5 minutes**
  (per /24 IPv4, /64 IPv6).
- **`PULSEMON_ALLOWED_HOSTS`** — host hardening for the
  unauthenticated surfaces: creating the **first** account (fresh install,
  no users yet) and, with auth off, every `/api/` read. A comma-separated
  list of `host` or `host:port` names the dashboard is reached by
  (case-insensitive; an entry without a port matches any port). When set,
  those surfaces are refused with `421` unless the request's `Host` header
  is listed. **Unset:** a default shape check applies — LAN-shaped Hosts
  (IP literal, `localhost`, single-label names, and `*.local` / `*.lan` /
  `*.home.arpa` / `*.internal` / `*.localdomain`) are served, while a
  public-DNS-name Host is refused with `421`. A DNS-rebinding page always
  presents its own public zone in `Host`, so the rebinding route — a
  malicious web page claiming the first account through a LAN browser, or
  reading an auth-off dashboard's sensor targets and settings — is closed
  without configuration; setting the var narrows the allowed set to an
  exact list (and is REQUIRED for a reverse proxy presenting a public
  hostname). Has no effect once an account exists (authenticated traffic
  is session-gated, not host-gated).
- **`PULSEMON_ALLOW_CGNAT`** — optional opt-out of the CGNAT
  (`100.64.0.0/10`) entry in the webhook/SMTP/redirect blocklist. Tailscale
  and Headscale assign every tailnet node an address in that range, so a
  homelab that runs a tailnet and wants to reach a self-hosted relay (ntfy,
  Gotify, mail) over it — or monitor a target that redirects to a tailnet
  host — sets `PULSEMON_ALLOW_CGNAT=1`. It skips the CGNAT entry only;
  loopback, `169.254/16` (cloud metadata), and every other blocked range
  stay hard.
- The proxy must preserve the original `Host` header (Caddy and Traefik do by
  default) — the cross-origin check compares it with the browser's `Origin`.

**Example — Caddy in front of a systemd user service** (TLS-terminating,
proxies to `127.0.0.1:9299`): declare the peer in a drop-in, then reload —

```ini
# ~/.config/systemd/user/pulsemon.service.d/override.conf
[Service]
Environment="PULSEMON_TRUSTED_PROXIES=127.0.0.1"
```

```bash
systemctl --user daemon-reload && systemctl --user restart pulsemon
```

### Alert behavior

Statuses are `up`, `warning`, and `error`. A sensor's status is derived from
its most recent probes, checked in this order:

- **up** — a sensor recovering from **error** whose newest probe succeeded
  (error → up on a single good reply); a brand-new sensor with 1
  successful probe; the last 2 probes both succeeded **and** loss over the
  last 8 probes is below the sensor's loss threshold (25% at the default);
  a sensor already **up** whose last 2 probes succeeded — even with the
  8-probe loss at/above the threshold (the outage's stale loss does not
  re-warn a recovered sensor); or a single recent loss amid sub-threshold
  stats (a blip — the LOSS metric and red sparkline bar show it). Recovery
  is checked first, so a sensor recovering from a long outage flips back
  quickly — it does not wait for the loss window to wash out.
- **error** — `error after` consecutive losses (2 at the default)
- **warning** — packet loss over the last 8 probes ≥ the sensor's loss
  threshold (25% at the default). loss_warn is the sole warning gate: a
  sensor enters warning on a loss probe at/above the threshold and stays
  in warning on every later tick — including 2-straight-good ticks — until
  the window loss falls back under it. A sensor already up, however, drops
  to warning only on a probe that was actually lost, so a fast-recovered
  sensor's stale outage loss never flips it back to warning (up → warning
  is dashboard-only either way). A single loss below the threshold does not
  warn. (`spike_mult` never affects status: it only tints dashboard
  sparkline bars — see below.)

- **Sparkline spike tint:** each sensor's 1-hour sparkline colors bars
  **amber** at/above `spike_mult ×` that sensor's own window-average RTT
  (per-sensor, 2–10, default 5 — "Spike ×" in the sensor modal), so a 6 ms
  blip on a 2 ms LAN link is visible even though it's nowhere near the
  absolute thresholds. Bars above **200 ms** stay **red** regardless.
  Display-only: the probe engine and status derivation never read it.

- New sensors default to: interval 60s, timeout 1000ms, loss warn 25%,
  error after 2. New and cloned sensors start **paused** so a fresh
  target can't fire alerts before you review it — resume it from the dashboard.
- **Fast re-check in error:** while a sensor's status is error it is probed
  every **30s** instead of the configured interval, until a probe brings it
  back to up, then it reverts to the configured interval. If the sensor's
  interval is already shorter than 30s, the error state keeps the sensor's
  own pace (it never polls faster than normal), so a total outage with many
  sensors down is bounded to ~2× the normal probe load — no ping storms.
- Alerts fire on **error transitions**: up → error, warning → error, and
  recovery (→ up). **Warning transitions (up ↔ warning) never alert** — loss
  flapping is shown in the dashboard, not pushed to you.
- While a sensor stays in error it re-alerts at the configured
  interval; set the interval to **0** to alert exactly once per outage
  (one "error" alert; the "recovered" alert still fires when it comes back).
- Alerts fan out to **every enabled destination** with a configured URL
  (Google Chat, Discord, Telegram, and SMTP). A fresh install has none
  configured — nothing sends until you add a URL in Settings.
- **Maintenance mode** (Settings) pauses probing for every active sensor
  and silences all alerts; sensors you paused beforehand stay paused
  afterwards. Recurring maintenance windows drive this automatically —
  see **Scheduled windows & Do Not Disturb** below.

### Gateway canary (path-down)

When a sensor errors, pulsemon first pings its own default gateway. A
reachable gateway means the sensor itself is at fault (normal alerting);
an unreachable gateway means pulsemon's own path is down, so delivery
mutes fleet-wide, active sensors display **warning** (unknown, not
up/down), and recovery sends one digest card instead of a per-sensor
wave. The gateway is auto-derived from the default route; **Settings →
Gateway canary** (`canary_target`) can pin it to an IPv4 address, or set it to `off` to disable the canary entirely. Path-down only engages
after the gateway has answered at least once in the current process, so
a gateway that never answers ICMP or a host with no derivable default
route never wedges the install in path-down — sensor errors stay sensor
faults.

**Docker (default bridge network):** inside the container the derived
gateway is the bridge's host-side address (`172.17.0.1`, `172.18.0.1`,
…). That address answers while the host kernel is up, so a host-NIC
failure still reads "reachable" and path-down never engages for that
outage class. Set **Settings → Gateway canary** (`canary_target`) to
your LAN router's address instead; pulsemon logs a warning at startup
when it derives a `172.16.0.0/12` gateway inside a container.
Host-network deployments are unaffected.

### Scheduled windows & Do Not Disturb

Two schedulers, both configured in the Alerts modal:

- **Maintenance windows** pause monitoring on a schedule: each window
  enters maintenance mode at its start and leaves at its end. **Do Not
  Disturb windows** keep probes running but mute alert *delivery* — the
  data keeps logging while you sleep.
- Times are **server-local**, and the dashboard labels the server's zone
  ("Times are in CST (UTC-06:00)"). In Docker, set `TZ` (for example
  `TZ=America/Chicago` in the compose environment); unset stays UTC.
- Windows take effect within **30 s** of their start/end (the reconcile
  cadence). A **manual Pause/Resume always wins**: leaving maintenance
  mid-window is not undone by the window, and the next occurrence enters
  normally.
- Alerts swallowed by a Do Not Disturb window are **not lost**: a sensor
  still down when the window ends gets its alert once the window exits.

## API

The dashboard is a single-page app driven by a small JSON API:

```
GET    /api/sensors                list sensors (with tags)
POST   /api/sensors                create
GET    /api/sensors/{id}           one sensor
PATCH  /api/sensors/{id}           update (name, target, tags, tuning, state)
DELETE /api/sensors/{id}           delete (purges history)
POST   /api/sensors/{id}/clone     duplicate
POST   /api/sensors/{id}/ping      probe now
GET    /api/sensors/{id}/history?range=1h|24h
DELETE /api/sensors/{id}/history      purge one sensor's history
DELETE /api/history                   purge all history
GET    /api/sensors/{id}/graph?range=1h|24h
GET    /api/tags                   tag → sensor-count map
DELETE /api/tags?tag=X             remove tag from all sensors
GET    /api/events                 activity feed
DELETE /api/events                 clear activity feed
GET    /api/settings               webhook + alert settings (admin)
PUT    /api/settings               update (admin)
POST   /api/settings/test          send a test alert (admin)
POST   /api/settings/tls           install the dashboard TLS certificate (restarts) (admin)
DELETE /api/settings/tls           remove the dashboard TLS certificate (restarts) (admin)
GET    /api/maintenance-windows    list maintenance / Do Not Disturb windows (admin)
POST   /api/maintenance-windows    create a window (admin)
PATCH  /api/maintenance-windows/{id}  update a window (admin)
DELETE /api/maintenance-windows/{id}  delete a window (admin)
GET    /api/update-check           is a newer release available?
POST   /api/update                 self-update the running binary (admin)
GET    /api/auth/status            auth enabled? current session valid? + username
POST   /api/auth/login             {"username": "...", "password": "..."} → session cookie (7d sliding, 30d absolute cap)
POST   /api/auth/logout            end the current session
GET    /api/auth/users             list accounts (session)
POST   /api/auth/users             {"username","password"} create an account (admin; unauthenticated only on a fresh install with no prior account — bootstrap)
POST   /api/auth/users/{u}/password  change the CALLER's own password (session)
DELETE /api/auth/users/{u}         delete an account; the last one is refused (admin)
POST   /api/auth/disable           remove ALL accounts — turns auth off (admin)
GET    /api/healthz                liveness (always open, even with auth on)
```

When authentication is enabled (at least one account exists), every `/api/*`
route requires a session cookie (or is one of the auth endpoints above) and
returns 401 without one; `/api/healthz` stays open so external monitors keep
working. Passwords are stored as bcrypt hashes; sessions are in-memory (a
restart clears them). A legacy single-token install migrates automatically on
first boot: the stored token becomes the password of an `admin` account.

## Building without Docker

```bash
go build -o pulsemon .
PULSEMON_DB=./data/pulsemon.db ./pulsemon
```

## Project layout

```
api.go             HTTP server: routing, /api/healthz, static dashboard, embed
api_sensors.go     sensor endpoints: CRUD, stats, history, tags, graph, events, ping
api_settings.go    settings + alert destinations + maintenance endpoints
api_middleware.go  auth gate middleware (Host gate, unauth-mutation gate)
probe.go           probe worker, webhooks
status.go          status derivation (up/loss/error/recovery windows, warm cache)
alerts*.go         alert dispatch + storm control + shutdown sequence
ping.go            ICMP ping (shared socket: unprivileged datagram socket, raw fallback; seq dispatch)
http.go            HTTP(S) sensor probes (redirects, cert checks, body checks)
tcp.go             TCP connect probes
dns.go             DNS sensor probes (raw UDP wire queries)
sensor_spec.go     sensor validation (all four probe types)
canary*.go         gateway canary (path-down detection)
maint_*.go         scheduled maintenance / Do Not Disturb windows
update*.go         self-update: check, verify (sha256 + ed25519), install, rollback, watchdog
main.go            entrypoint, -healthz flag, CLI subcommands
listener.go        HTTP/HTTPS listener + restart orchestration
tls_settings.go    dashboard TLS certificate install (validate + store + restart)
auth*.go           dashboard authentication (users, KDF, sessions, login throttle)
web/               single-page dashboard (no build step)
internal/store/    SQLite store: schema, migrations, seed
installer/         Windows installer script (pulsemon.iss)
Dockerfile         golang:1.27.5-alpine → FROM scratch
compose.yaml
```
