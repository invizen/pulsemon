let SENSORS = [], EVENTS = [], SETTINGS = {};
let activeTags = new Set(), searchQ = '', inspectId = null, graphRange = '1h';
let formTagsCache = [];
let accountModalMode = 'create';

// m16 (2026-12-10 review): unguarded localStorage THROWS SecurityError in
// privacy modes / blocked-storage contexts. The top-level reads below ran
// at script load, so one throw killed the whole script before boot() ever
// ran — a blank dashboard with no error UI. Every access goes through
// these helpers now; a blocked store degrades to defaults instead.
function lsGet(k, d) { try { const v = localStorage.getItem(k); return v === null ? d : v; } catch (_) { return d; } }
function lsSet(k, v) { try { localStorage.setItem(k, v); } catch (_) {} }
function lsDel(k) { try { localStorage.removeItem(k); } catch (_) {} }

function syncThemeIcon() {
  const icon = $('theme-icon');
  if (!icon) return;
  icon.className = document.documentElement.classList.contains('light')
    ? 'ph-bold ph-moon text-[18px]' : 'ph-bold ph-sun text-[18px]';
}

function toggleTheme() {
  const light = document.documentElement.classList.toggle('light');
  lsSet('pulsemon_theme', light ? 'light' : 'dark');
  // 2026-11-26 QA B5: blackout transitions for one frame — the cards'
  // `transition` classes used to crossfade every card through dark over
  // ~150 ms, so a toggle to light painted dark cards on a light page
  // "before it settled".
  document.documentElement.classList.add('theme-switching');
  requestAnimationFrame(() => document.documentElement.classList.remove('theme-switching'));
  syncThemeIcon();
}

let viewMode = lsGet('pulsemon_view', 'cards');
// Sensor-type tab filter: 'all' or a raw sensor type ('icmp', 'http',
// 'tcp', ...). Persisted like viewMode; the tabs derive from the live fleet.
let typeFilter = lsGet('pulsemon_type', 'all');
const $ = id => document.getElementById(id);

// ---------- CSP-safe click dispatch (replaces inline onclick) ----------
// Finding 10's strict CSP (script-src 'self', no 'unsafe-inline') blocks
// inline onclick="..." attributes — which is exactly what the dashboard
// generated for every control, so none of them fired. Each control now
// carries data-act + data-args and this single delegated listener dispatches
// the click. data-args is a JSON array of the handler's arguments; handlers
// in ACT_NEEDS_EL also receive the clicked element (the old
// `onclick="fn(x, this)"` pattern). Every ACT target is a top-level function
// declaration (hoisted), so the map can reference them here.
function dataArgs(...vals) {
  return 'data-args="' + JSON.stringify(vals).replace(/&/g, '&amp;').replace(/"/g, '&quot;') + '"';
}
const ACT_NEEDS_EL = new Set(['confirmClearActivity', 'confirmRemoveTLSCert', 'confirmDisableAuth', 'confirmClearHistory', 'echoPing', 'confirmInlineDelete', 'toggleScopeItem', 'startUpdate']);
const ACT = {
  openSettings, toggleTheme, openAlerts, openSensorModal, setViewMode,
  confirmClearActivity, closeModal, closeSettings, toggleMaint, checkUpdate,
  applyTLSCert, confirmRemoveTLSCert, openFirstAccountDialog, toggleUnauthUpdate,
  addAuthUser, openChangePasswordDialog, logoutAuth, confirmDisableAuth,
  closeAlerts, saveAlerts, hideAccModal, submitAccountModal, closeInspector,
  setGraphRange, confirmClearHistory, setTag, openInspector, echoPing,
  togglePause, cloneSensor, confirmInlineDelete, removeFormTag, startUpdate,
  undismissUpdate, dismissUpdate, copyCmd, removeAuthUser, toggleScopeItem,
  toggleProvider, testWebhook, clearFilters, setType,
  schedFormToggle, schedToggle, schedDelete,
  silentFormToggle, silentToggle, silentDelete, saveCanaryTarget
};
document.addEventListener('click', e => {
  const el = e.target.closest ? e.target.closest('[data-act]') : null;
  if (!el) return;
  const act = el.dataset.act;
  let args = [];
  try { args = JSON.parse(el.dataset.args || '[]'); } catch (_) { args = []; }
  const fn = ACT[act];
  if (typeof fn !== 'function') { console.error('unknown data-act:', act); return; }
  if (ACT_NEEDS_EL.has(act)) args = args.concat([el]);
  fn.apply(null, args);
});
// Handlers that previously existed only as inline one-liners:
function hideAccModal() { const m = $('acc-modal'); if (m) m.classList.add('hidden'); }
function setGraphRange(range) { graphRange = range; loadInspector(); }
function copyCmd(cmd) { navigator.clipboard.writeText(cmd).then(() => setMsg('command copied', 'ok')).catch(() => setMsg('copy failed', 'bad')); }
function undismissUpdate(running, latest) { lsDel('pulsemon_update_dismissed'); renderUpdateUI({ running: running, latest: latest, available: true }); }
function dismissUpdate(running, latest) { lsSet('pulsemon_update_dismissed', latest); renderUpdateUI({ running: running, latest: latest, available: false }); }

syncThemeIcon();

// ---------- Authentication Flow ----------
let authState = null;
// meIsAdmin gates the admin-only UI surface (alerts, settings,
// maintenance mode, TLS, self-update, and every SENSOR MUTATION control:
// new/edit/clone/delete/pause + clear history). Server-side, requireAdmin
// 403s the same routes for non-admin sessions (review 2026-10-28:
// non-admins are viewers + Pulse Now operators; review 2026-10-30: the
// settings READ is gated too, so its modal entry points — the gear, the
// update pill, and the alerts bell — are hidden for them); the UI just
// hides the controls a regular account can't use. Default true: with auth
// off the dashboard is fully open, so everything stays visible.
let meIsAdmin = true;
function applyAdminVisibility() {
  const hide = !meIsAdmin;
  // update-pill is deliberately NOT in this list: checkUpdate() owns its
  // visibility (available && !dismissed && admin). Toggling it here
  // un-hid the badge for admins even when up to date.
  for (const id of ['alerts-btn', 'settings-btn', 'tls-panel', 'maint-section', 'canary-section', 'new-sensor-btn', 'empty-add-btn', 'clear-hist-btn', 'clear-activity-btn', 'unauth-update-row']) {
    const el = $(id);
    if (el) el.classList.toggle('hidden', hide);
  }
}
function updateAccountMenu() {
  const show = !!(authState && authState.enabled && authState.authed);
  const menu = $('account-menu');
  if (!menu) return;
  menu.classList.toggle('hidden', !show);
  menu.classList.toggle('flex', show);
  if (show) $('account-user').textContent = authState.user || '';
}
function refreshAdminState() {
  if (!(authState && authState.enabled && authState.authed)) {
    meIsAdmin = true;
    applyAdminVisibility();
    updateAccountMenu();
    return;
  }
  // The server's own status/login response carries is_admin (2026-11-25
  // external review MINOR-25): no /api/auth/users round-trip per page
  // load, and no 403-fail-closed path for non-admins — the flag the
  // server answered with IS the authority (requireAdmin 403s the same
  // surface).
  meIsAdmin = !!authState.is_admin;
  applyAdminVisibility();
  updateAccountMenu();
  // Re-render: the per-sensor mutation buttons (edit/clone/delete/pause)
  // are built in cardHtml()/renderTable() from meIsAdmin, so the grid
  // must redraw once the admin state is known — the initial render ran
  // before this fetch resolved.
  render();
}

function showAuthGate() {
  // The gate must SANITIZE the dashboard it covers: a role switch (admin
  // -> viewer) or a 401 with stale data leaves SENSORS (target
  // credentials) and open admin modals in the DOM under the overlay — a
  // viewer on a shared terminal sees them, and the modals stay open
  // around the gate (2026-11-25 external review MINOR-25). Clear the
  // in-memory state, close every modal, re-render the empty grid.
  SENSORS = []; EVENTS = []; SETTINGS = {};
  // Discarded drafts must not survive the gate: a stale scopeDraft /
  // schedWindows / UPDATE_LATEST re-applies on the next Save. M20.1:
  // silentWindows joins the reset — a stale DND list would show the
  // previous session's windows to the next account.
  // History: docs/DECISIONS.md -> m-batch-20261214-m23-frontend-contract.
  scopeDraft = null; schedWindows = []; silentWindows = []; UPDATE_LATEST = null;
  activeTags = new Set(); searchQ = ''; inspectId = null; formTagsCache = [];
  meIsAdmin = true;
  for (const id of ['settings-backdrop', 'alerts-backdrop', 'acc-modal', 'modal-backdrop', 'insp-backdrop']) {
    const el = $(id);
    if (el) el.classList.add('hidden');
  }
  applyAdminVisibility();
  render();
  const gate = $('auth-gate');
  if (gate) { gate.classList.remove('hidden'); $('auth-username').focus(); }
}
function hideAuthGate() {
  const gate = $('auth-gate');
  if (gate) gate.classList.add('hidden');
}
function authBlocking() { return authState && authState.enabled && !authState.authed; }

async function checkAuth() {
  let res;
  try {
    res = await fetch('/api/auth/status');
  } catch {
    res = null; // network down — no evidence about the auth state
  }
  if (res && res.ok) {
    authState = await res.json();
    // M12: a 200 status is proof the server is reachable — clear the
    // server-down state so the conn banner cannot mask the auth gate
    // after a restart / session expiry (the trap: a 401 set serverDown,
    // which hid the gate checkAuth had just shown).
    connFails = 0;
    serverDown = false;
    updateConnBanner();
  } else if (authState === null) {
    // First load with no status answer (a 5xx proxy blip, a network
    // down): FAIL CLOSED on the STATE — { enabled: true, authed: false }
    // so no dashboard data can render. The old code set
    // { enabled: false, authed: !r.ok } on non-2xx, which UNLOCKED the
    // dashboard on a 502 and dismissed the gate during proxy restarts
    // (2026-11-25 external review MINOR-25). The UI, though, is the
    // waiting banner, not the gate: the server is unreachable, so the
    // login form cannot work and there is no data to hide — a 200
    // status after recovery decides the gate (2026-11-26: the gate
    // shape here re-broke the conn-banner upgrade-window contract).
    authState = { enabled: true, authed: false };
    serverDown = true;
  }
  // else: a non-2xx / network failure WITH a known prior state —
  // preserve it. A blip is not evidence; the next 200 status (or a 401
  // from a real API call) decides.
  if (authBlocking()) {
    if (serverDown) {
      updateConnBanner(); // banner owns the server-down UI (no gate)
      return false;
    }
    showAuthGate();
    return false;
  }
  hideAuthGate();
  return true;
}

async function doLogin(username, password) {
  try {
    const r = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: username.trim(), password: password })
    });
    if (!r.ok) {
      const j = await r.json().catch(() => ({}));
      throw new Error(j.error || 'login failed');
    }
    authState = await r.json();
    hideAuthGate();
    $('auth-err').classList.add('hidden');
    $('auth-username').value = '';
    $('auth-password').value = '';
    // Arm the 5s pollers (idempotent; refresh()/refreshAdminState() run
    // inside it) — without this the post-login dashboard never updates.
    startPolling();
    // Re-login in the SAME tab (role switch: admin → viewer, viewer →
    // admin) must re-resolve the admin state: startPolling() is idempotent
    // and no-ops on the second login, so its refresh()/refreshAdminState()
    // never run again and meIsAdmin stays stale — the admin surface stays
    // visible to a viewer (or hidden from a fresh admin) until the next
    // manual reload (review 2026-11-19 F16). Awaiting it makes the state
    // consistent before doLogin() resolves for its callers.
    await refreshAdminState();
    refresh();
    // The boot-time update check ran before login (authBlocking bailed
    // it), and startPolling is idempotent — re-check now that a session
    // exists instead of waiting for the 10-minute interval.
    // History: docs/DECISIONS.md -> m-batch-20261214-m35-login-checkupdate.
    checkUpdate(false);
    return true;
  } catch (e) {
    const err = $('auth-err');
    err.textContent = e.message || 'invalid username or password';
    err.classList.remove('hidden');
    return false;
  }
}

$('auth-form').addEventListener('submit', e => {
  e.preventDefault();
  doLogin($('auth-username').value, $('auth-password').value);
});

// N2 (2026-12-10 review): #acc-modal is a real <form> now — Enter in a
// password/account field implicitly submits by clicking #acc-submit-btn
// (whose data-act delegation runs submitAccountModal exactly once). All
// this listener does is cancel the form's default navigation; the CSP
// blocks inline onsubmit, so it is bound here like every other control.
$('acc-form').addEventListener('submit', e => e.preventDefault());

async function api(path, opts) {
  const r = await fetch(path, opts);
  if (r.status === 401) {
    await checkAuth();
    const e = new Error('authentication required');
    e.auth = true; // M12: tag it so refresh() does not treat a 401 as a server outage
    throw e;
  }
  if (!r.ok) {
    let msg = r.status + ' ' + r.statusText;
    try { const j = await r.json(); if (j.error) msg = j.error; } catch {}
    const e = new Error(msg);
    // Setup mode (no account yet): the server is UP and refusing on
    // purpose — refresh() must show the create-account screen, not an
    // outage banner.
    if (r.status === 403 && msg.includes('setup required')) e.setup = true;
    throw e;
  }
  if (r.status === 204) return null;
  return r.json();
}

// The 5s poll re-renders the grid (and inspector) from innerHTML. If that
// swap lands between the user's mousedown and mouseup, the browser never
// synthesizes the click (it needs both on the same node) — mutation buttons
// (trash, pause, edit, clone) look dead intermittently (v1.1.2: click-
// swallow race). Defer poll re-renders while a button is held; flush on
// release.
let mouseButtonsDown = 0;
let renderDeferred = false;
function flushDeferredRender() {
  if (renderDeferred) { renderDeferred = false; render(); if (inspectId) loadInspector(); }
}
document.addEventListener('mousedown', () => { mouseButtonsDown++; });
document.addEventListener('mouseup', () => {
  mouseButtonsDown = Math.max(0, mouseButtonsDown - 1);
  if (mouseButtonsDown === 0) {
    // Flush AFTER the click event that follows this mouseup: a synchronous
    // flush would swap the grid between mouseup and click, and the click
    // would then fire on the common ancestor, not the button (v1.1.3).
    setTimeout(flushDeferredRender, 0);
  }
});
document.addEventListener('mouseleave', e => {
  // released the button outside the window: reset the counter so polls
  // don't stay deferred forever
  if (e.buttons === 0 && mouseButtonsDown > 0) { mouseButtonsDown = 0; flushDeferredRender(); }
});
// m16 (2026-12-10 review): the counter above only reset on mouseup /
// mouseleave. Three ways to strand it > 0 and freeze every 5s poll until
// the next mousedown+mouseup pair: a right-click (the native menu swallows
// the mouseup), a drag that ends outside the window (dragend, not
// mouseleave), or an alt-TAB / window blur mid-press. Reset on all three.
function resetMouseButtons() {
  if (mouseButtonsDown > 0) { mouseButtonsDown = 0; flushDeferredRender(); }
}
window.addEventListener('blur', resetMouseButtons);
document.addEventListener('contextmenu', resetMouseButtons);
document.addEventListener('dragend', resetMouseButtons);
function pollRender() {
  if (mouseButtonsDown > 0) { renderDeferred = true; return; }
  render();
  if (inspectId) loadInspector();
}

// In-flight guard: the 5s poll can fire while a slow refresh is still awaiting
// its 3 api() calls. Without this, a second concurrent refresh doubles the
// request burst (6 in flight) and lets the later one's sensors/events land
// over the earlier (interleaved). Drop the duplicate until the first settles.
let refreshInFlight = false;
// connFails counts consecutive failed refresh() rounds. The 5s poller is
// the retry loop; the banner is the VISIBLE part of it. Without a banner,
// a page loaded during the service-down window of an upgrade (the
// installer pops the browser open ~4s before the service answers) renders
// the "no sensors" empty state and reads as "the sensors were wiped".
// History: docs/DECISIONS.md → windows-upgrade-safety
let connFails = 0;
// serverDown is the banner's owner state: true when the status/refresh
// fetches cannot reach the server at all. While it is set, the waiting
// banner owns the UI — the auth gate is inoperable (login cannot reach
// the server) and there is no data to hide (every fetch fails), so a
// fail-closed authState must NOT cover the screen with a login form
// during the upgrade-restart window (2026-11-26: MINOR-25's fail-closed
// first-load shape re-broke the conn-banner contract, windows-upgrade-
// safety). A 200 status after recovery decides the gate (refresh
// re-checks).
let serverDown = false;
function updateConnBanner() {
  const banner = $('conn-banner');
  if (!banner) return;
  if (connFails === 0 && !serverDown) { banner.classList.add('hidden'); return; }
  const text = $('conn-banner-text');
  if (text) {
    text.textContent = connFails < 3
      ? 'Waiting for the pulsemon server… (it is starting up?)'
      : 'Cannot reach the pulsemon server — sensors appear as soon as it answers. If this persists, check the pulsemon service.';
  }
  banner.classList.remove('hidden');
  // Server unreachable: the gate cannot be used (its POSTs would fail
  // too) — the banner is the message, and the gate re-appears via
  // checkAuth() once a 200 status lands.
  hideAuthGate();
}
async function refresh() {
  // While the server is known down (serverDown), keep polling even in a
  // fail-closed state: the fetches fail harmlessly (no data exists to
  // leak — the server is down), they drive the banner's escalation, and
  // they are the only thing that detects recovery.
  if (authBlocking() && !serverDown) return;
  if (refreshInFlight) return;
  refreshInFlight = true;
  try {
    const [s, e, hz] = await Promise.all([
      api('/api/sensors'),
      api('/api/events?n=20'),
      api('/api/healthz').catch(() => null)
    ]);
    SENSORS = s || [];
    EVENTS = e || [];
    connFails = 0;
    serverDown = false;
    updateConnBanner();
    // Recovery from a fail-closed (server-down) state: the server is
    // answering now, so its status is authoritative again — re-fetch it
    // (auth enabled + unauthed → the gate appears; auth off → it stays
    // hidden). The old fail-closed value must not outlive the outage.
    if (authBlocking()) await checkAuth();
    if (hz && hz.version) { const v = $('app-ver'); if (v) v.textContent = hz.version; }
    const banner = $('probe-banner');
    if (hz && hz.canary_path_down) {
      $('probe-banner-text').textContent = 'path down — gateway unreachable: sensors cannot be judged; alerts muted until the path returns';
      banner.classList.remove('hidden');
    } else if (hz && hz.icmp_hint) {
      $('probe-banner-text').textContent = 'ICMP unavailable — no checks are happening: ' + hz.icmp_hint;
      banner.classList.remove('hidden');
    } else if (hz && hz.probe_error) {
      $('probe-banner-text').textContent = 'checking is broken: ' + hz.probe_error;
      banner.classList.remove('hidden');
    } else {
      banner.classList.add('hidden');
    }
    // Maintenance banner: visible to everyone; Resume is admin-only.
    // Text follows the live counts — manually resuming one sensor during
    // maintenance leaves maintenance_mode on (alerts stay muted), so
    // "all checks are paused" would go stale the moment one is resumed.
    const maintBanner = $('maint-banner-main');
    if (maintBanner) {
      const on = !!(hz && hz.maintenance_mode);
      maintBanner.classList.toggle('hidden', !on);
      if (on) {
        const pausedN = SENSORS.filter(s => s.state === 'paused').length;
        const txt = $('maint-banner-text');
        if (txt) {
          txt.textContent = pausedN === 0
            ? 'Maintenance Mode is active — every sensor was resumed manually; alerts stay muted until Resume All.'
            : pausedN === SENSORS.length
              ? 'Maintenance Mode is active — all checks are paused.'
              : 'Maintenance Mode is active — ' + pausedN + ' of ' + SENSORS.length + ' checks paused.';
        }
      }
      const resumeBtn = $('maint-resume-btn');
      if (resumeBtn) resumeBtn.classList.toggle('hidden', !meIsAdmin);
    }
    pollRender();
  } catch (err) {
    if (err && err.auth) return; // M12: a 401 is not a server outage — the auth gate owns it
    if (err && err.setup) {
      // Fresh install: server is answering, it just needs its first
      // account. Offer the create-account form instead of the outage
      // banner; guard against re-opening (and wiping typed input) on
      // every poll while the form is already up.
      connFails = 0; serverDown = false; updateConnBanner();
      if ($('acc-modal').classList.contains('hidden')) openFirstAccountDialog();
      return;
    }
    console.error('refresh failed', err);
    connFails++;
    serverDown = true;
    updateConnBanner();
  }
  finally { refreshInFlight = false; }
}

function fmtRtt(v) {
  if (v == null) return '—';
  // 2026-11-26 QA QOL#5: sub-millisecond RTT (LAN gear reads 0.1–0.4 ms)
  // used to round to "0 ms", which looks like missing data. A true 0
  // (a measured zero) stays "0 ms".
  if (v > 0 && v < 0.5) return '<1 ms';
  return Math.round(v) + ' ms';
}

function typeLabel(s) {
  if (s.type === 'tcp') return 'TCP';
  if (s.type === 'dns') return 'DNS';
  if (s.type !== 'http') return 'PING';
  return /^https:/i.test(s.target || '') ? 'HTTPS' : 'HTTP';
}

// Sensor-type tabs: derived from the types actually present in the fleet
// (never hardcoded), stable display order, fleet-wide counts. Unknown type
// strings still get a tab (uppercased) so nothing can go invisible.
const TYPE_TAB_ORDER = ['icmp', 'http', 'tcp', 'dns'];
const TYPE_TAB_LABELS = { icmp: 'PING', http: 'HTTP', tcp: 'TCP', dns: 'DNS' };
function typeTabs() {
  const counts = {};
  for (const s of SENSORS) {
    const t = s.type || 'icmp'; // typeLabel's stance: anything but http/tcp reads PING
    counts[t] = (counts[t] || 0) + 1;
  }
  return Object.keys(counts).sort((a, b) => {
    const ia = TYPE_TAB_ORDER.indexOf(a), ib = TYPE_TAB_ORDER.indexOf(b);
    return (ia < 0 ? TYPE_TAB_ORDER.length : ia) - (ib < 0 ? TYPE_TAB_ORDER.length : ib) || a.localeCompare(b);
  }).map(t => ({ type: t, label: TYPE_TAB_LABELS[t] || t.toUpperCase(), count: counts[t] }));
}

function httpStatusBadge(s) {
  if (s.type !== 'http' || s.state === 'paused' || s.http_status == null) return '';
  const code = Number.isInteger(s.http_status) ? s.http_status : null; // defensive: server type is *int
  if (code === null) return '';
  const cls = code >= 200 && code < 300 ? 'bg-ok/10 text-ok border-ok/30'
            : code >= 300 && code < 400 ? 'bg-warn/10 text-warn border-warn/30'
            : 'bg-bad/10 text-bad border-bad/30';
  return `<span class="px-1 py-0.5 rounded border text-[10px] font-mono ${cls}">${code}</span>`;
}

function certNote(s) {
  if (s.type !== 'http' || !s.cert_expiry) return '';
  // Round asymmetrically (review 2026-11-10 m6): REMAINING time rounds up
  // (a cert with 12h left is "1d" away, not the unreadable "0d" floor
  // gave); ELAPSED time counts whole days (floor, clamped to >=1) so a
  // cert expired 10 days + 1s is "10d ago", not "11d".
  const ms = new Date(s.cert_expiry).getTime() - Date.now();
  if (ms < 0) return '<div class="text-[11px] font-mono text-bad flex items-center gap-1"><i class="ph-bold ph-shield-warning"></i> TLS cert expired ' + Math.max(1, Math.floor(-ms / 86400000)) + 'd ago</div>';
  const days = Math.ceil(ms / 86400000);
  if (days <= 7) return '<div class="text-[11px] font-mono text-bad flex items-center gap-1"><i class="ph-bold ph-shield-warning"></i> TLS cert expires in ' + days + 'd</div>';
  if (days <= 30) return '<div class="text-[11px] font-mono text-warn flex items-center gap-1"><i class="ph-bold ph-shield-warning"></i> TLS cert expires in ' + days + 'd</div>';
  return '';
}

// Full cert note for the inspector modal (2026-11-26 QA QOL#9): cert state
// is ALWAYS shown for HTTPS sensors, not only inside 30 days — a monitoring
// tool should never hide cert expiry. Cards keep the compact certNote().
function certFullNote(s) {
  if (s.type !== 'http' || !s.cert_expiry) return '';
  const d = new Date(s.cert_expiry);
  const ms = d.getTime() - Date.now();
  const dateStr = d.toLocaleDateString([], { year: 'numeric', month: '2-digit', day: '2-digit' });
  if (ms < 0) return '<div class="text-[11px] font-mono text-bad flex items-center gap-1"><i class="ph-bold ph-shield-warning"></i> TLS cert expired ' + dateStr + ' (' + Math.max(1, Math.floor(-ms / 86400000)) + 'd ago)</div>';
  const days = Math.ceil(ms / 86400000);
  const cls = days <= 7 ? 'text-bad' : days <= 30 ? 'text-warn' : 'text-slate-400';
  const icon = days <= 30 ? 'ph-bold ph-shield-warning' : 'ph ph-shield-check';
  return '<div class="text-[11px] font-mono ' + cls + ' flex items-center gap-1"><i class="' + icon + '"></i> TLS cert expires ' + dateStr + ' (' + days + 'd)</div>';
}

function jitterOf(s) {
  const r = (s.stats && s.stats.recent || []).filter(x => x != null);
  if (r.length < 2) return null;
  let sum = 0;
  for (let i = 1; i < r.length; i++) sum += Math.abs(r[i-1] - r[i]);
  return sum / (r.length - 1);
}

// Favicon status dot (2026-11-26 QA QOL#2): re-rasterize the shipped favicon
// with a red dot while any active sensor is in error. Re-draws only when the
// error COUNT changes (render() calls this on every 5s poll).
let _favBase = null, _favSvgBase = null, _favState = -1;
function updateFavicon(errCount) {
  if (errCount === _favState) return;
  _favState = errCount;
  const link = document.querySelector('link[rel="icon"][type="image/png"][sizes="32x32"]');
  if (!link) return;
  // m15: the SVG <link> is listed first in index.html and browsers prefer
  // it over the PNG, so mutating only the PNG left the visible icon
  // unchanged. Rewrite the SVG link too (to the same data: URI).
  const svgLink = document.querySelector('link[rel="icon"][type="image/svg+xml"]');
  if (!_favBase) _favBase = link.href;
  if (svgLink && !_favSvgBase) _favSvgBase = svgLink.href;
  const img = new Image();
  img.onload = () => {
    if (_favState !== errCount) return; // stale draw; a newer count won
    const c = document.createElement('canvas');
    c.width = 32; c.height = 32;
    const ctx = c.getContext('2d');
    ctx.drawImage(img, 0, 0, 32, 32);
    if (errCount > 0) {
      ctx.fillStyle = '#f43f5e';
      ctx.beginPath();
      ctx.arc(24, 8, 7, 0, Math.PI * 2);
      ctx.fill();
    }
    const uri = c.toDataURL('image/png');
    link.href = uri;
    if (svgLink) svgLink.href = uri; // m15: keep the preferred SVG icon in sync
  };
  img.src = _favBase;
}

function statusMeta(s) {
  if (s.state === 'paused') {
    return { label: 'PAUSED', icon: 'ph-pause-circle', cls: 'text-slate-400 bg-slate-500/10 border-slate-500/30', dot: 'bg-slate-500', glow: '' };
  }
  switch (s.status) {
    case 'up': return { label: 'UP', icon: 'ph-check-circle', cls: 'text-ok bg-ok/10 border-ok/25', dot: 'bg-ok', glow: 'glow-ok' };
    case 'warning': return { label: 'WARN', icon: 'ph-warning', cls: 'text-warn bg-warn/10 border-warn/25', dot: 'bg-warn', glow: 'glow-warn' };
    case 'error': return { label: 'ERROR', icon: 'ph-x-circle', cls: 'text-bad bg-bad/10 border-bad/25', dot: 'bg-bad', glow: 'glow-bad' };
    default: return { label: 'UP', icon: 'ph-check-circle', cls: 'text-ok bg-ok/10 border-ok/25', dot: 'bg-ok', glow: 'glow-ok' };
  }
}

function severityRank(s) {
  const sev = s.state === 'paused' ? 3 : s.status === 'error' ? 0 : s.status === 'warning' ? 1 : 2;
  const type = s.type === 'http' ? 0 : 1;
  return sev * 2 + type;
}

// String(v ?? '') not (v || ''): the old guard dropped a legitimate 0 and
// threw on any non-string (a future numeric JSON field would blank the view
// with a bare console error; review nit 2026-10-24).
function esc(v) { return String(v ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); }

// Sparkline bar colors: red > 200 ms (absolute — objectively slow), amber at
// or above spikeMult × the window's own average (relative — a spike FOR THIS
// SENSOR, so a 6 ms bar on a 2 ms LAN link is flagged while a steady 80 ms
// WAN link stays green). spikeMult comes from the sensor row (default 5).
function sparklineBars(hour, spikeMult) {
  const arr = (hour || []).slice(0, 60);
  const vals = arr.filter(x => typeof x === 'number' && x >= 0);
  const maxVal = Math.max(...(vals.length ? vals : [0]), 100);
  const avg = vals.length ? vals.reduce((a, b) => a + b, 0) / vals.length : 0;
  const spikeAt = (spikeMult > 0 && avg > 0) ? spikeMult * avg : 0;
  return arr.map(v => {
    if (v === null) return '<div class="spark-bar flex-1 h-full bg-bad/80 rounded-sm" title="packet lost"></div>';
    if (v === -2) return '<div class="spark-bar flex-1 h-[8%] bg-surface-700/40 rounded-sm" title="no data"></div>';
    const h = Math.min(100, Math.max(12, (v / maxVal) * 100));
    let cls = 'bg-ok/80';
    if (v > 200) cls = 'bg-bad'; else if (spikeAt > 0 && v >= spikeAt) cls = 'bg-warn';
    return '<div class="spark-bar flex-1 rounded-sm ' + cls + '" data-h="' + h + '%" title="' + fmtRtt(v) + '"></div>';
  }).join('');
}

// ---------- Keyed list reconciliation (review M18, 2026-12-10) ----------
// The 5s poll used to replace #grid / #table-body wholesale via innerHTML:
// ~40k DOM nodes destroyed and rebuilt at 500 sensors every 5s, wiping
// hover/focus/selection mid-interaction and forcing layoutSparklines() to
// re-measure and re-style every bar from scratch. Entries are now keyed by
// sensor id: an entry whose rendered HTML is unchanged keeps its DOM node
// untouched (zero writes — hover and focus survive the poll), a changed
// entry is replaced in place, new ids are appended, gone ids are removed,
// and the order is enforced only when the sequence actually differs. The
// signatures live in a WeakMap keyed on the element: no DOM bloat, and the
// entries die with the node.
const domSigs = new WeakMap();
function elFromHtml(html) {
  const t = document.createElement('template');
  t.innerHTML = html;
  return t.content.firstElementChild;
}
function reconcileKeyed(container, items, htmlFor) {
  const kids = container.children;
  if (!kids || !container.replaceChild) {
    // Container without child-node support (the vm test shim): plain
    // replacement — the shipped fallback shape.
    container.innerHTML = items.map(htmlFor).join('');
    return;
  }
  const byKey = new Map();
  for (const el of Array.from(kids)) {
    if (el.dataset && el.dataset.sid) byKey.set(el.dataset.sid, el);
  }
  const ordered = [];
  for (const it of items) {
    const key = String(it.id);
    const html = htmlFor(it);
    let el = byKey.get(key) || null;
    byKey.delete(key);
    if (!el) {
      el = elFromHtml(html);
      domSigs.set(el, html);
      container.appendChild(el);
    } else if (domSigs.get(el) !== html) {
      const nu = elFromHtml(html);
      domSigs.set(nu, html);
      container.replaceChild(nu, el);
      el = nu;
    }
    ordered.push(el);
  }
  for (const el of byKey.values()) el.remove();
  // Order pass: insertBefore only when a slot actually differs — sort
  // changes are rare, and a correct-position node is never touched.
  for (let i = 0; i < ordered.length; i++) {
    if (container.children[i] !== ordered[i]) container.insertBefore(ordered[i], container.children[i] || null);
  }
}

// m35-pollscalability: render() caches its three unconditional
// innerHTML writes — identical markup between 5s polls must not
// destroy focus/hover state or re-run the parser.
// History: docs/DECISIONS.md -> m-batch-20261214-m35-pollscalability.
let _lastTagChips = null, _lastTypeSeg = null, _lastFeed = null;

function render() {
  const up = SENSORS.filter(s => s.state === 'active' && s.status === 'up').length;
  const warn = SENSORS.filter(s => s.state === 'active' && s.status === 'warning').length;
  const err = SENSORS.filter(s => s.state === 'active' && s.status === 'error').length;
  const paused = SENSORS.filter(s => s.state === 'paused').length;

  $('c-up').textContent = up; $('c-warn').textContent = warn; $('c-error').textContent = err; $('c-paused').textContent = paused;
  $('m-up').textContent = up; $('m-warn').textContent = warn; $('m-error').textContent = err; $('m-paused').textContent = paused;

  // 2026-11-26 QA QOL#2: the tab title + favicon carry fleet state, so a
  // pinned tab shows trouble at a glance without bringing the window
  // forward. (N ✕) prefix = active sensors in error.
  document.title = (err > 0 ? '(' + err + ' ✕) ' : '') + 'pulsemon';
  updateFavicon(err);

  const tags = ['ALL'].concat([...new Set(SENSORS.flatMap(s => s.tags || []))]);
  const on = 'bg-surface-700 text-white font-semibold border border-surface-600';
  const off = 'text-slate-400 hover:text-white bg-surface-950/60 border border-surface-800';
  const tagChipsHtml = tags.map(t => {
    if (t === 'ALL') {
      return '<button data-act="setTag" ' + dataArgs('ALL') + ' class="px-2.5 py-1 rounded-md whitespace-nowrap transition ' +
        (activeTags.size === 0 ? on : off) + '">ALL</button>';
    }
    return '<button data-act="setTag" ' + dataArgs(t) + ' class="px-2.5 py-1 rounded-md whitespace-nowrap transition ' +
      (activeTags.has(t) ? on : off) + '">' + esc(t) + '</button>';
  }).join('');
  // Cache-compare before writing: an unconditional innerHTML on every
  // 5s poll destroys focus/hover state and re-runs the parser for
  // markup that is usually byte-identical.
  // History: docs/DECISIONS.md -> m-batch-20261214-m35-pollscalability.
  if (tagChipsHtml !== _lastTagChips) {
    $('tag-chips').innerHTML = tagChipsHtml;
    _lastTagChips = tagChipsHtml;
  }

  // Sensor-type segmented control in the toolbar: ALL + one segment per
  // type present, with fleet-wide counts. A persisted selection whose type
  // vanished (last TCP sensor deleted, stale localStorage) falls back to
  // ALL instead of stranding the grid on a dead segment. Single-type
  // fleets hide the whole control.
  const tabs = typeTabs();
  // agy#2: SENSORS=[] (auth gate, 401 re-auth, pre-first-poll) makes tabs=[]
  // and this fallback used to fire, overwriting the persisted pulsemon_type
  // back to 'all'. Only fall back when a fleet is actually loaded: a dead
  // segment (its type vanished) still resets, an unloaded state must not
  // clobber the saved selection.
  if (SENSORS.length > 0 && typeFilter !== 'all' && !tabs.some(tb => tb.type === typeFilter)) {
    typeFilter = 'all';
    lsSet('pulsemon_type', typeFilter);
  }
  const typeSeg = $('type-seg');
  const segBtn = 'px-2 py-1 rounded whitespace-nowrap transition ';
  const segOn = 'text-white bg-surface-800';
  const segOff = 'text-slate-400 hover:text-white';
  // Cache-compare (see tag-chips): identical markup on an unchanged
  // fleet/poll must not rewrite the segment (focus + parser churn).
  const typeSegHtml = tabs.length >= 2
    ? '<span class="text-slate-500 px-1.5 text-[10px] font-semibold tracking-wider shrink-0">TYPE</span>' +
      '<button data-act="setType" ' + dataArgs('all') + ' aria-pressed="' + (typeFilter === 'all') + '" class="' + segBtn + (typeFilter === 'all' ? segOn : segOff) + '">ALL <span class="opacity-70">' + SENSORS.length + '</span></button>' +
      tabs.map(tb =>
        '<button data-act="setType" ' + dataArgs(tb.type) + ' aria-pressed="' + (typeFilter === tb.type) + '" class="' + segBtn + (typeFilter === tb.type ? segOn : segOff) + '">' + esc(tb.label) + ' <span class="opacity-70">' + tb.count + '</span></button>'
      ).join('')
    : '';
  if (tabs.length >= 2) {
    typeSeg.className = 'flex items-center bg-surface-950 border border-surface-800 rounded-lg p-0.5 font-mono text-[11px] overflow-x-auto scrollbar-none';
  } else {
    typeSeg.className = 'hidden';
  }
  if (typeSegHtml !== _lastTypeSeg) {
    typeSeg.innerHTML = typeSegHtml;
    _lastTypeSeg = typeSegHtml;
  }

  let list = SENSORS.filter(s => (typeFilter === 'all' || (s.type || 'icmp') === typeFilter) &&
    (activeTags.size === 0 || [...activeTags].some(t => (s.tags || []).includes(t))) &&
    (!searchQ || s.name.toLowerCase().includes(searchQ) || s.target.toLowerCase().includes(searchQ) || (s.tags || []).join(' ').toLowerCase().includes(searchQ)));

  const sort = $('sort').value;
  list.sort((a, b) => {
    if (sort === 'severity') return severityRank(a) - severityRank(b) || a.name.localeCompare(b.name);
    if (sort === 'name') return a.name.localeCompare(b.name);
    const ra = a.stats ? (a.stats.rtt_last != null ? a.stats.rtt_last : 99999) : 99999;
    const rb = b.stats ? (b.stats.rtt_last != null ? b.stats.rtt_last : 99999) : 99999;
    if (sort === 'rtt-desc') return rb - ra;
    if (sort === 'rtt-asc') return ra - rb;
    if (sort === 'loss') return (b.stats && b.stats.hour_loss_pct || 0) - (a.stats && a.stats.hour_loss_pct || 0);
    return 0;
  });

  const grid = $('grid'), empty = $('empty'), tableWrap = $('table-wrap');
  if (SENSORS.length === 0) {
    grid.innerHTML = ''; tableWrap.classList.add('hidden'); empty.classList.remove('hidden');
    $('empty-title').textContent = 'No sensors yet';
    $('empty-sub').textContent = 'Add your first sensor to start monitoring.';
    // n10: only admins can add sensors — don't show the button to viewers.
    if (meIsAdmin) $('empty-add-btn').classList.remove('hidden');
    $('empty-clear-btn').classList.add('hidden');
  } else if (list.length === 0) {
    grid.innerHTML = ''; tableWrap.classList.add('hidden'); empty.classList.remove('hidden');
    $('empty-title').textContent = 'No sensors match your filter';
    $('empty-sub').textContent = 'Clear search query, tag, or type selections.';
    // 2026-11-26 QA B2: "Add your first sensor" is misleading when sensors
    // exist and a filter is hiding them — the actionable button is
    // Clear filters.
    $('empty-add-btn').classList.add('hidden');
    $('empty-clear-btn').classList.remove('hidden');
  } else {
    empty.classList.add('hidden');
    if (viewMode === 'table') {
      grid.innerHTML = '';
      tableWrap.classList.remove('hidden');
      renderTable(list);
    } else {
      tableWrap.classList.add('hidden');
      // M18: keyed reconcile — unchanged cards keep their DOM nodes across
      // the 5s poll instead of a full innerHTML teardown.
      reconcileKeyed(grid, list, cardHtml);
    }
  }

  const feedHtml = EVENTS.length ? EVENTS.map(ev => {
    const icon = ev.to === 'error' ? 'ph-arrow-down text-bad' : ev.to === 'warning' ? 'ph-arrow-up text-warn' : 'ph-arrow-up text-ok';
    const d = new Date(ev.ts);
    const t = (d.toDateString() === new Date().toDateString())
      ? d.toLocaleTimeString([], { hour12: false })
      : d.toLocaleDateString('en-US', { month: '2-digit', day: '2-digit' }) + ' ' + d.toLocaleTimeString([], { hour12: false });
    return '<li class="px-4 py-2 flex items-center gap-2">' +
      '<i class="ph ' + icon + ' text-[13px]"></i>' +
      '<span class="text-slate-300 font-semibold">' + esc(ev.sensor) + '</span>' +
      '<span class="text-slate-500">' + esc(ev.from) + ' → <span class="text-slate-300">' + esc(ev.to) + '</span></span>' +
      '<span class="ml-auto text-slate-500 text-[11px]">' + t + '</span></li>';
  }).join('') : '<li class="px-4 py-3 text-slate-500">no recent state transitions</li>';
  // Cache-compare (see tag-chips): the feed is usually byte-identical
  // between polls; rewriting it destroys hover state and re-parses.
  if (feedHtml !== _lastFeed) {
    $('feed').innerHTML = feedHtml;
    _lastFeed = feedHtml;
  }
  layoutSparklines();
  rearmDeleteConfirm();
}

function layoutSparklines() {
  // Round each bar to a whole number of PHYSICAL (device) pixels so the browser
  // rasterizes every bar identically. A fractional CSS width (e.g. 4.14px) is
  // invisible on a 1x screen but, on fractionally-scaled high-DPI displays
  // (1.25x / 1.5x), beats against the pixel grid and produces a periodic
  // "wide bar every Nth" pattern. Snapping to device pixels kills it.
  //
  // READ-PASS / WRITE-PASS split: the old code read getComputedStyle(c) +
  // c.clientWidth and then wrote 60 bar widths INSIDE the per-card loop, so
  // each card's read forced a synchronous reflow of the previous card's writes
  // — N full layouts per render with 100+ sensors (visible jank). Gathering
  // every container's width up front collapses that to a single reflow; the
  // write pass below then runs with no interleaved reads.
  //
  // m16/M18 (2026-12-10 review): the container selector is [data-sparkline],
  // not .h-9.flex — the class pair also matched the header logo (and any
  // future h-9+flex element), so the scan depended on a styling coincidence.
  // The write pass is change-GUARDED: bars keep their inline styles across
  // polls, so the ~90k style writes a 500-sensor poll used to emit collapse
  // to only the bars whose geometry actually changed (reconciled-in-place
  // cards write nothing at all).
  const dpr = window.devicePixelRatio || 1;
  const gap = 2;
  // Fleet-wide skip: container widths derive from the viewport and the
  // card grid — with both unchanged, every container's inner width is
  // unchanged and the (already change-guarded) width writes would emit
  // nothing. Heights are data-h-driven and still applied every pass.
  // The skip removes the per-container getComputedStyle + 60-node bar
  // walk from the steady-state 5s poll (the forced style recalc was
  // the jank source at 100+ sensors).
  // History: docs/DECISIONS.md -> m-batch-20261214-m35-pollscalability.
  const fleetSig = window.innerWidth + 'x' + (window.devicePixelRatio || 1) + 'x' + SENSORS.length;
  if (window._sparkFleetSig === fleetSig) {
    document.querySelectorAll('[data-h]').forEach(b => { if (b.style.height !== b.dataset.h) b.style.height = b.dataset.h; });
    // M20.2: the fleet signature (innerWidth x dpr x SENSORS.length) misses
    // REPLACED card nodes — the 5s poll's keyed reconcile (replaceChild)
    // produces fresh .spark-bar elements with flex-1 and no snapped width,
    // and a table→cards switch or a cleared search filter re-mounts cards
    // under a cached signature. Re-apply the cached snapped width to any
    // container the last full pass never stamped (a container with no bars
    // — paused/collecting — is never stamped, so its later bars get the
    // width then). The m35 shim containers have no getAttribute/setAttribute:
    // the stamp is a guarded no-op there.
    const containers = document.querySelectorAll('[data-sparkline]');
    if (containers.length) {
      let wStr = window._sparkLastW;
      if (!wStr) {
        // A cached signature from a 0-card mount (table view, or a cleared
        // filter before the cards existed): no width was ever computed —
        // derive it from the first mounted container (clientWidth math,
        // no forced style read).
        const c0 = document.querySelector('[data-sparkline]');
        const w0 = c0 && c0.clientWidth ? (c0.clientWidth / 60 - gap * (59 / 60)) / (window.devicePixelRatio || 1) : 0;
        wStr = w0 > 0 ? w0 + 'px' : '';
      }
      if (wStr) {
        containers.forEach(c => {
          const stamped = c.getAttribute ? c.getAttribute('data-laid-out') : null;
          if (stamped === wStr) return;
          const bars = c.querySelectorAll('.spark-bar');
          if (!bars.length) return; // no bars to snap: never mark laid-out
          bars.forEach(b => {
            if (b.style.flex !== 'none') b.style.flex = 'none';
            if (b.style.width !== wStr) b.style.width = wStr;
          });
          if (c.setAttribute) c.setAttribute('data-laid-out', wStr);
        });
      }
    }
    return;
  }
  window._sparkFleetSig = fleetSig;
  const plans = [];
  document.querySelectorAll('[data-sparkline]').forEach(c => {
    const bars = c.querySelectorAll('.spark-bar');
    if (bars.length !== 60) return;
    const cs = getComputedStyle(c);
    const inner = c.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight);
    const innerD = inner * dpr;
    const gapD = gap * dpr;
    // FLOOR, not round: with 60 bars, Math.round can inflate the total bar
    // width by up to ~30px past the container (0.5px x 60), spilling the bars
    // out of the box at certain window widths. Floor guarantees the snapped
    // total <= inner while keeping the device-pixel snap from v0.2.7.
    const barD = Math.max(1, Math.floor((innerD - (bars.length - 1) * gapD) / bars.length));
    plans.push({ c: c, bars, w: barD / dpr });
  });
  // CSP-safe: bar heights live in data-h (no inline style attribute, which the
  // strict Content-Security-Policy blocks). Apply them via the style property.
  // Every write happens here, strictly after every read above — and only when
  // the value actually differs from what is already set.
  document.querySelectorAll('[data-h]').forEach(b => { if (b.style.height !== b.dataset.h) b.style.height = b.dataset.h; });
  let lastW = '';
  plans.forEach(p => {
    const w = p.w + 'px';
    p.bars.forEach(b => {
      if (b.style.flex !== 'none') b.style.flex = 'none';
      if (b.style.width !== w) b.style.width = w;
    });
    // M20.2: stamp the snapped width so a later skip pass can re-apply it
    // to replaced/re-mounted cards (guarded: the m35 container shim has no
    // setAttribute).
    if (p.c.setAttribute) p.c.setAttribute('data-laid-out', w);
    lastW = w;
  });
  window._sparkLastW = lastW;
}

function cardHtml(s) {
  const m = statusMeta(s);
  const st = s.stats;
  const paused = s.state === 'paused';
  const isHttp = s.type === 'http';
  const rttIsErr = !paused && s.status === 'error' && !(st && st.rtt_last != null);
  const rtt = paused ? '—' : (st && st.rtt_last != null ? fmtRtt(st.rtt_last) : (rttIsErr ? 'error' : 'no data'));
  const loss = paused ? '—' : (st ? st.hour_loss_pct.toFixed(1) + '%' : '—');
  const j = jitterOf(s);
  const jit = paused ? '—' : (j != null ? '±' + fmtRtt(j) : '—');
  const cert = certNote(s);
  // An error card's RTT is the last GOOD reading (rtt_last only moves on
  // success) — label it so a live-looking number beside ERROR isn't
  // misread as current state.
  const rttLabel = (!paused && s.status === 'error' && st && st.rtt_last != null) ? 'last good' : typeLabel(s);
  // Status is carried by the left rail (v1.3.2, 8d7412c) — the full-perimeter
  // border-bad/40 / border-warn/40 tint is removed so error/warn cards keep a
  // neutral outline like UP cards; only the rail is colored (demo-approved 2026-12-06).
  const border = paused ? 'border-surface-700/80' : 'border-surface-800';
  const badge = httpStatusBadge(s);

  return '<div data-sid="' + esc(String(s.id)) + '" class="bg-surface-900 border ' + border + ' rounded-xl p-2.5 pb-1 flex flex-col gap-2 transition hover:shadow-lg hover:shadow-black/20 ' + (paused ? 'opacity-70' : '') + '">' +
    '<div class="flex items-start justify-between gap-2">' +
      '<div class="flex items-start gap-2 min-w-0 cursor-pointer" data-act="openInspector" tabindex="0" role="button" aria-label="Details for ' + esc(s.name) + '" ' + dataArgs(s.id) + '>' +
        '<i class="ph-bold ' + m.icon + ' text-[16px] shrink-0 mt-px ' + (m.label === 'PAUSED' ? 'text-slate-500' : m.label === 'UP' ? 'text-ok' : m.label === 'WARN' ? 'text-warn' : 'text-bad') + '"></i>' +
        '<div class="min-w-0">' +
          '<div class="flex items-center gap-1.5 min-w-0">' +
            '<h3 class="text-[14px] font-semibold text-slate-100 font-mono truncate hover:text-ok">' + esc(s.name) + '</h3>' +
            '<span class="px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold border ' + (isHttp ? 'bg-jit/10 border-jit/30 text-jit' : 'bg-surface-800 border-surface-700 text-slate-400') + '">' + typeLabel(s) + '</span>' +
          '</div>' +
        '</div>' +
      '</div>' +
      '<span class="px-2 py-0.5 rounded text-[11px] font-mono font-semibold border flex items-center gap-1 shrink-0 ' + m.cls + '"><i class="ph ' + m.icon + '"></i> ' + m.label + '</span>' +
    '</div>' +

    '<div class="flex flex-wrap items-start gap-1 min-h-[2.5rem]">' +
      ((s.tags || []).length ? (s.tags || []).map(t => '<span class="text-[11px] font-mono text-slate-500 px-1.5 py-0.5 rounded bg-surface-950 border border-surface-800">' + esc(t) + '</span>').join('') : '') +
    '</div>' +

    '<div class="grid grid-cols-3 gap-2 p-2 bg-surface-950/70 rounded-lg border border-surface-800/80 font-mono text-center">' +
      '<div>' +
        '<div class="text-[10px] text-slate-500 uppercase flex items-center justify-center gap-1">' + rttLabel + ' ' + badge + '</div>' +
        '<div class="text-[14px] font-bold mt-0.5 ' + (rttIsErr ? 'text-bad' : 'text-slate-100') + '">' + rtt + '</div>' +
      '</div>' +
      '<div class="border-x border-surface-800/80">' +
        '<div class="text-[10px] text-slate-500 uppercase">Jitter</div>' +
        '<div class="text-[14px] font-bold text-jit mt-0.5">' + jit + '</div>' +
      '</div>' +
      '<div>' +
        '<div class="text-[10px] text-slate-500 uppercase">Loss</div>' +
        '<div class="text-[14px] font-bold mt-0.5 ' + (!paused && st && st.hour_loss_pct > 0 ? 'text-warn' : 'text-slate-300') + '">' + loss + '</div>' +
      '</div>' +
    '</div>' +

    (cert ? cert : '') +

    (!paused && s.status === 'error' && s.last_error
      ? '<div class="text-[11px] font-mono text-bad truncate" title="' + esc(s.last_error) + '">⚠ ' + esc(s.last_error) + '</div>'
      : '') +

    '<div>' +
      '<div class="flex items-center justify-between text-[11px] text-slate-500 font-mono mb-1">' +
        '<span>past 1h</span>' +
        (!paused && st && st.total ? '<span>uptime 24h: ' + st.uptime_24h.toFixed(2) + '%' + '</span>' : '') +
      '</div>' +
      '<div data-sparkline class="h-9 flex ' + (paused || !(st && st.hour) ? 'items-center justify-center' : 'items-end justify-center') + ' gap-[2px] p-1 overflow-hidden bg-surface-950/70 border border-surface-800/80 rounded">' +
        (paused ? '<span class="text-[11px] text-slate-600 font-mono">paused</span>'
          : (st && st.hour ? sparklineBars(st.hour, s.spike_mult) : '<span class="text-[11px] text-slate-600 font-mono">collecting…</span>')) +
      '</div>' +
    '</div>' +

    '<div class="flex items-end justify-between mt-auto pt-1.5 border-t border-surface-800/60">' +
      '<button data-act="echoPing" ' + dataArgs(s.id) + ' title="Run check now" class="p-1.5 rounded text-slate-500 hover:text-ok transition"><i class="ph-bold ph-paper-plane-tilt text-[14px]"></i></button>' +
      // Mutation cluster (pause/edit/clone/delete) is admin-only — the
      // server 403s these for non-admin sessions (requireAdmin); the UI
      // just hides what a regular account can't use. Pulse Now stays.
      (meIsAdmin ? '<div class="flex items-center gap-0.5">' +
        '<button data-act="togglePause" ' + dataArgs(s.id) + ' title="' + (paused ? 'Resume' : 'Pause') + '" class="p-1.5 rounded ' + (paused ? 'text-warn' : 'text-slate-500 hover:text-warn') + ' transition"><i class="ph-bold ' + (paused ? 'ph-play' : 'ph-pause') + ' text-[14px]"></i></button>' +
        '<button data-act="openSensorModal" ' + dataArgs(s.id) + ' title="Edit" class="p-1.5 rounded text-slate-500 hover:text-sky-400 transition"><i class="ph-bold ph-pencil-simple text-[14px]"></i></button>' +
        '<button data-act="cloneSensor" ' + dataArgs(s.id) + ' title="Clone" class="p-1.5 rounded text-slate-500 hover:text-jit transition"><i class="ph-bold ph-copy text-[14px]"></i></button>' +
        '<button data-act="confirmInlineDelete" ' + dataArgs(s.id, s.name) + ' title="Delete" class="p-1.5 rounded text-slate-500 hover:text-bad transition" data-del="' + esc(s.id) + '"><i class="ph-bold ph-trash text-[14px]"></i></button>' +
      '</div>' : '') +
    '</div>' +
  '</div>';
}

function miniSpark(recent) {
  const arr = (recent || []).slice(0, 20).reverse();
  const vals = arr.filter(x => x != null);
  const maxVal = Math.max(...(vals.length ? vals : [0]), 20);
  return arr.map(v => {
    // Per-bar title= like sparklineBars (review nit): the table Trend
    // column had no per-point readout while the cards did.
    if (v == null) return '<div class="w-[2.5px] h-4 bg-bad/80 rounded-sm" title="packet lost"></div>';
    const h = Math.min(18, Math.max(3, (v / maxVal) * 18));
    let cls = 'bg-ok/70';
    if (v > 200) cls = 'bg-bad'; else if (v >= 100) cls = 'bg-warn';
    return '<div class="w-[2.5px] rounded-sm ' + cls + '" data-h="' + h + 'px" title="' + fmtRtt(v) + '"></div>';
  }).join('');
}

function rowHtml(s) {
  const m = statusMeta(s);
  const st = s.stats;
  const paused = s.state === 'paused';
  const rtt = paused ? '—' : (st && st.rtt_last != null ? fmtRtt(st.rtt_last) : '—');
  const j = jitterOf(s);
  const jit = paused ? '—' : (j != null ? '±' + fmtRtt(j) : '—');
  const loss = paused ? '—' : (st ? st.hour_loss_pct.toFixed(1) + '%' : '—');
  const up24 = paused ? '—' : (st && st.total ? st.uptime_24h.toFixed(2) + '%' : '—');
  const cert = s.type === 'http' ? (certNote(s) ? ' <span class="text-warn text-[10px]">⚠ cert</span>' : '') : '';
  const badge = httpStatusBadge(s);

  return '<tr data-sid="' + esc(String(s.id)) + '" class="hover:bg-surface-850/50 transition-colors">' +
      '<td class="py-2 px-3.5"><span class="inline-flex items-center gap-1.5 ' + m.cls.split(' ')[0] + ' font-semibold"><span class="w-2 h-2 rounded-full ' + m.dot + '"></span>' + m.label + '</span></td>' +
      '<td class="py-2 px-3.5 font-semibold text-slate-200"><span class="hover:text-ok cursor-pointer" data-act="openInspector" tabindex="0" role="button" aria-label="Details for ' + esc(s.name) + '" ' + dataArgs(s.id) + '>' + esc(s.name) + '</span><span class="ml-1.5 px-1 py-0.5 rounded text-[10px] font-mono border ' + (s.type === 'http' ? 'bg-jit/10 border-jit/30 text-jit' : 'bg-surface-800 border-surface-700 text-slate-500') + '">' + typeLabel(s) + '</span></td>' +
      '<td class="url-mono py-2 px-3.5 text-slate-500 text-[12px] hidden md:table-cell max-w-[200px] truncate">' + esc(s.target) + '</td>' +
      '<td class="py-2 px-3.5">' + ((s.tags || []).length ? (s.tags || []).map(t => '<span class="inline-block px-1.5 py-0.5 rounded text-[11px] bg-surface-950 border border-surface-800 text-slate-400 mr-1">' + esc(t) + '</span>').join('') : '<span class="text-slate-600">—</span>') + '</td>' +
      '<td class="py-2 px-3.5 text-right font-semibold ' + (st && st.rtt_last != null ? 'text-slate-100' : 'text-slate-500') + '"><span class="mr-1">' + badge + '</span>' + rtt + cert + '</td>' +
      '<td class="py-2 px-3.5 text-right text-jit">' + jit + '</td>' +
      '<td class="py-2 px-3.5 text-right ' + (!paused && st && st.hour_loss_pct > 0 ? 'text-warn font-semibold' : 'text-slate-400') + '">' + loss + '</td>' +
      '<td class="py-2 px-3.5 text-right ' + (st && st.total ? (st.uptime_24h < 99 ? 'text-warn font-semibold' : 'text-ok') : 'text-slate-500') + '">' + up24 + '</td>' +
      '<td class="py-2 px-3.5 hidden lg:table-cell"><div class="flex items-end gap-[1.5px] h-5">' + (paused ? '<span class="text-[11px] text-slate-600">paused</span>' : miniSpark(st && st.recent)) + '</div></td>' +
      '<td class="py-2 px-3.5 text-right"><div class="flex items-center justify-end gap-1">' +
        '<button data-act="echoPing" ' + dataArgs(s.id) + ' title="Run check now" class="p-1.5 rounded text-slate-500 hover:text-ok"><i class="ph-bold ph-paper-plane-tilt"></i></button>' +
        // Admin-only mutation cluster (mirrors cardHtml); non-admins keep Pulse Now.
        (meIsAdmin ?
        '<button data-act="togglePause" ' + dataArgs(s.id) + ' title="' + (paused ? 'Resume' : 'Pause') + '" class="p-1.5 rounded ' + (paused ? 'text-warn' : 'text-slate-500 hover:text-warn') + '"><i class="ph-bold ' + (paused ? 'ph-play' : 'ph-pause') + '"></i></button>' +
        '<button data-act="openSensorModal" ' + dataArgs(s.id) + ' title="Edit" class="p-1.5 rounded text-slate-500 hover:text-sky-400"><i class="ph-bold ph-pencil-simple"></i></button>' +
        '<button data-act="cloneSensor" ' + dataArgs(s.id) + ' title="Clone" class="p-1.5 rounded text-slate-500 hover:text-jit"><i class="ph-bold ph-copy"></i></button>' +
        '<button data-act="confirmInlineDelete" ' + dataArgs(s.id, s.name) + ' title="Delete" class="p-1.5 rounded text-slate-500 hover:text-bad" data-del="' + esc(s.id) + '"><i class="ph-bold ph-trash"></i></button>' : '') +
      '</div></td></tr>';
}

function renderTable(list) {
  // M18: keyed reconcile — same as the card grid: unchanged rows keep their
  // DOM nodes across the 5s poll instead of a full innerHTML teardown.
  reconcileKeyed($('table-body'), list, rowHtml);
}

document.addEventListener('input', e => {
  // Search box only (review 2026-10-24): the old version re-rendered the
  // WHOLE dashboard on any keystroke in ANY field — including the
  // settings-modal inputs, whose typed characters were re-rendered
  // underneath the user by the 5s poll loop.
  if (e.target.id !== 'q') return;
  searchQ = e.target.value.trim().toLowerCase();
  render();
});

// The strict CSP (script-src 'self', no 'unsafe-inline') blocks inline
// event-handler attributes, so the markup's former onchange/oninput/
// onsubmit/onkeydown were dead — the data-act delegation only covers
// clicks. Bind the rest here on the static elements (#q is the delegated
// input listener above): sorting, the sensor form, the type hint, the tag
// picker + new-tag Enter key, and the alert-routing scope options.
// Unbound, switching the scope to "tags"/"sensors" never rendered the
// option list, so a save stored alert_filter=[] and silently disabled
// every alert (2026-11-05).
$('sort').addEventListener('change', render);
$('sensor-form').addEventListener('submit', submitSensor);
$('f-type').addEventListener('change', onFormTypeChange);
$('f-tagpick').addEventListener('change', e => { addFormTag(e.target.value); e.target.value = ''; });
$('f-tagnew').addEventListener('keydown', e => {
  if (e.key === 'Enter') { e.preventDefault(); addFormTag(e.target.value.trim()); e.target.value = ''; }
});
$('f-scope').addEventListener('change', () => renderScopeOptions());

function setTag(t) {
  if (t === 'ALL') activeTags.clear();
  else if (activeTags.has(t)) activeTags.delete(t);
  else activeTags.add(t);
  render();
}

function setType(t) {
  typeFilter = t;
  lsSet('pulsemon_type', t);
  render();
}

// 2026-11-26 QA B2: the filtered empty state's actionable button.
function clearFilters() {
  searchQ = '';
  activeTags.clear();
  typeFilter = 'all';
  lsSet('pulsemon_type', 'all');
  const q = $('q');
  if (q) q.value = '';
  render();
}

function setViewMode(m) {
  viewMode = m;
  lsSet('pulsemon_view', m);
  $('view-cards-btn').className = 'p-1.5 rounded transition ' + (m === 'cards' ? 'text-white bg-surface-800' : 'text-slate-400 hover:text-white');
  $('view-table-btn').className = 'p-1.5 rounded transition ' + (m === 'table' ? 'text-white bg-surface-800' : 'text-slate-400 hover:text-white');
  render();
}

// ---------- Inline Confirmation Handlers (replaces blocking confirm()) ----------
// The delete-confirm is armed by SENSOR ID, not by a captured button
// reference (review 2026-10-24): the 5s poll re-renders the grid/table from
// innerHTML, which used to wipe an armed "CONFIRM?" button mid-delete — the
// two-click confirm silently reset under the user's cursor. pendingDeleteId
// survives the re-render and re-arms the freshly-built button.
let pendingDeleteId = null;
let pendingDeleteTimer = null;
function armDeleteConfirm(btn) {
  if (btn.dataset.confirming === "true") return;
  btn.dataset.confirming = "true";
  btn.dataset.originalHtml = btn.innerHTML;
  btn.innerHTML = '<span class="text-bad text-[11px] font-bold font-mono px-1.5">CONFIRM?</span>';
  btn.classList.add('bg-bad/10', 'border', 'border-bad/30');
  btn.title = 'Click again to delete';
}
function resetDeleteBtn(btn) {
  btn.dataset.confirming = "false";
  if (btn.dataset.originalHtml) btn.innerHTML = btn.dataset.originalHtml;
  btn.classList.remove('bg-bad/10', 'border', 'border-bad/30');
  btn.title = 'Delete';
}
function clearPendingDelete() {
  if (pendingDeleteId) {
    // The 4s timer (or an outside click) can disarm the confirm while the
    // button is still painted "CONFIRM?" — reset it so the visual state
    // matches the logical one (v1.1.1: stuck-CONFIRM delete trap).
    // Match via dataset, never interpolate the id into the selector
    // grammar (review n7): a quote/backslash in the id must not be able
    // to reshape the query.
    let btn = null;
    for (const el of document.querySelectorAll('[data-del]')) {
      if (el.dataset.del === pendingDeleteId) { btn = el; break; }
    }
    if (btn && btn.dataset.confirming === "true") resetDeleteBtn(btn);
  }
  pendingDeleteId = null;
  if (pendingDeleteTimer) { clearTimeout(pendingDeleteTimer); pendingDeleteTimer = null; }
}
function confirmInlineDelete(id, name, btn) {
  if (pendingDeleteId === id) {   // second click → delete
    clearPendingDelete();
    deleteSensor(id, name);
    return;
  }
  pendingDeleteId = id;
  armDeleteConfirm(btn);
  if (pendingDeleteTimer) clearTimeout(pendingDeleteTimer);
  pendingDeleteTimer = setTimeout(clearPendingDelete, 8000);
}
// Re-arm after every render() so the armed state is visible across the poll.
function rearmDeleteConfirm() {
  if (!pendingDeleteId) return;
  // Match via dataset, never interpolate the id into the selector
  // grammar (n7a): same reason as clearPendingDelete — a quote or
  // backslash in the id must not reshape the query.
  let btn = null;
  for (const el of document.querySelectorAll('[data-del]')) {
    if (el.dataset.del === pendingDeleteId) { btn = el; break; }
  }
  if (btn) armDeleteConfirm(btn); else clearPendingDelete();
}
// Click anywhere outside the armed button disarms (re-render-safe: keyed on
// the id, and bubbling order is onclick handler first, then this listener).
document.addEventListener('click', e => {
  if (!pendingDeleteId) return;
  // composedPath() is snapshotted at dispatch time. Do NOT use
  // e.target.closest('[data-del]'): arming the confirm replaces the button's
  // innerHTML, which detaches the clicked <i> icon, so closest() returns null
  // and the very click that armed the confirm disarms it again (v1.1.3).
  const onArmed = e.composedPath().some(n => n.dataset && n.dataset.del === pendingDeleteId);
  if (onArmed) return;
  clearPendingDelete();
  render();
});

// m16 (2026-12-10 review): the two-click confirm buttons shared one flaw
// pattern — an UNTRACKED disarm timeout (a stale timer from an earlier arm
// could disarm a freshly re-armed button mid-confirm: arm → consume →
// re-arm → the first timer fires and yanks the CONFIRM label away) and
// textContent writes that ERASED the button's icon. One arm/disarm pair
// fixes all of them: the timer is tracked ON the button and cleared on
// re-arm/consume/disarm, and the original innerHTML (icon included) is
// saved on arm and restored on disarm.
function armConfirmBtn(btn, label) {
  btn.dataset.confirming = "true";
  if (btn._confirmTimer) clearTimeout(btn._confirmTimer);
  btn.dataset.originalHtml = btn.innerHTML;
  btn.innerHTML = '<span class="text-bad font-semibold">' + label + '</span>';
  btn._confirmTimer = setTimeout(() => disarmConfirmBtn(btn), 3000);
}
function disarmConfirmBtn(btn) {
  if (btn._confirmTimer) { clearTimeout(btn._confirmTimer); btn._confirmTimer = null; }
  btn.dataset.confirming = "false";
  if (btn.dataset.originalHtml) btn.innerHTML = btn.dataset.originalHtml;
}

function confirmClearActivity(btn) {
  if (!EVENTS.length) { toast('activity log is already empty', 'ok'); return; }
  if (btn.dataset.confirming === "true") {
    disarmConfirmBtn(btn);
    clearActivity();
    return;
  }
  armConfirmBtn(btn, 'Confirm Wipe?');
}

function confirmClearHistory(btn) {
  if (btn.dataset.confirming === "true") {
    disarmConfirmBtn(btn);
    clearHistory();
    return;
  }
  armConfirmBtn(btn, 'Confirm Purge?');
}

function confirmRemoveTLSCert(btn) {
  if (btn.dataset.confirming === "true") {
    disarmConfirmBtn(btn);
    removeTLSCert();
    return;
  }
  armConfirmBtn(btn, 'Confirm Removal?');
}

// openConfirmModal re-uses the account modal as a CURRENT-PASSWORD gate
// for destructive account operations (external review L1, 2026-11-23):
// a stolen session cookie must not win account-level decisions. Only the
// current-password field is shown; `action` is executed by
// submitAccountModal() once the password verifies.
let accConfirmAction = null;
function openConfirmModal(title, action) {
  accountModalMode = 'confirm';
  accConfirmAction = action;
  $('acc-modal-title').textContent = title;
  $('acc-modal-user-wrap').classList.add('hidden');
  $('acc-modal-current-wrap').classList.remove('hidden');
  $('acc-modal-new-wrap').classList.add('hidden');
  $('acc-modal-confirm-wrap').classList.add('hidden');
  $('acc-u').value = ''; $('acc-p0').value = ''; $('acc-p').value = '';
  $('acc-p2').value = ''; $('acc-err').classList.add('hidden');
  $('acc-modal').classList.remove('hidden');
  $('acc-p0').focus();
}

function removeAuthUser(username) {
  openConfirmModal('Remove account "' + username + '"?', { type: 'removeUser', username: username });
}

async function confirmDisableAuth(btn) {
  if (btn.dataset.confirming === "true") {
    // Second click: the two-click arm is spent — collect the current
    // password before the destructive call.
    disarmConfirmBtn(btn);
    openConfirmModal('Disable authentication?', { type: 'disableAuth' });
    return;
  }
  armConfirmBtn(btn, 'Confirm Disable?');
}

let echoBusyIds = new Set(); // PER-SENSOR busy: one in-flight pulse must not
// block the others — the backend pulseSem admits 8 concurrent (probe.go),
// a global flag made sensor B wait on a timing-out sensor A (review n7).
async function echoPing(id, btn) {
  if (echoBusyIds.has(id)) return;
  echoBusyIds.add(id);
  if (btn) btn.disabled = true;
  try {
    const r = await api('/api/sensors/' + id + '/ping', { method: 'POST' });
    if (btn) {
      btn.classList.add(r.lost ? 'text-bad' : 'text-ok');
      setTimeout(() => { btn.classList.remove('text-bad', 'text-ok'); btn.disabled = false; }, 1500);
    }
    // A lost HTTP probe still carries http_status (the host RESPONDED —
    // 4xx/5xx/3xx): say WHICH, do not misdiagnose it as "no reply"
    // (pulseResponse's contract: http_status is present for any HTTP
    // sensor that got a response). History: docs/DECISIONS.md ->
    // m-batch-20261214-m23-frontend-contract.
    let msg = r.lost
      ? (r.last_error ? 'check: ' + r.last_error
        : (r.http_status != null ? 'check: HTTP ' + r.http_status : 'no reply from host'))
      : (r.http_status != null ? 'check: HTTP ' + r.http_status + ' · ' + fmtRtt(r.rtt_ms) : 'check: ' + fmtRtt(r.rtt_ms));
    toast(msg, r.lost ? 'bad' : 'ok');
  } catch (e) {
    toast('check failed: ' + e.message, 'bad');
    // Re-enable on failure too — with the old code a single failed pulse
    // left the button permanently dead in views that only re-render on
    // data change (review 2026-10-24).
    if (btn) btn.disabled = false;
  } finally {
    echoBusyIds.delete(id);
  }
}

async function togglePause(id) {
  const s = SENSORS.find(x => x.id === id); if (!s) return;
  const next = s.state === 'paused' ? 'active' : 'paused';
  try {
    await api('/api/sensors/' + id, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ state: next }) });
    toast(s.name + (next === 'paused' ? ' paused' : ' resumed'), 'ok');
    await refresh();
  } catch (e) { toast(e.message, 'bad'); }
}

// m35-busy-guards: in-flight guard matching submitAccountModal's shape —
// a double-click must not clone twice.
let _cloneBusy = false;
async function cloneSensor(id) {
  if (_cloneBusy) return;
  _cloneBusy = true;
  try { await cloneSensorRun(id); } finally { _cloneBusy = false; }
}

async function cloneSensorRun(id) {
  try {
    const c = await api('/api/sensors/' + id + '/clone', { method: 'POST' });
    toast('cloned → ' + c.name, 'ok');
    await refresh();
  } catch (e) { toast(e.message, 'bad'); }
}

async function deleteSensor(id, name) {
  try {
    await api('/api/sensors/' + id, { method: 'DELETE' });
    toast(name + ' deleted', 'ok');
    if (inspectId === id) closeInspector();
    await refresh();
  } catch (e) { toast(e.message, 'bad'); }
}

async function clearActivity() {
  try {
    const r = await api('/api/events', { method: 'DELETE' });
    EVENTS = [];
    render();
    toast('activity log cleared' + (r && r.events_deleted != null ? ' (' + r.events_deleted + ' entries)' : ''), 'ok');
  } catch (e) { toast(e.message, 'bad'); }
}

// ---------- Sensor Form Tag Picker ----------
function allExistingTags() { return [...new Set(SENSORS.flatMap(s => s.tags || []))].sort(); }

function renderFormTags(selected) {
  const box = $('f-tagchips');
  if (!selected.length) {
    box.innerHTML = '<span class="text-[11px] text-slate-500 font-mono">no tags assigned</span>';
  } else {
    box.innerHTML = selected.map(t =>
      '<span class="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-surface-800 border border-surface-700 text-[11px] font-mono text-slate-200">' +
      esc(t) + '<button type="button" data-act="removeFormTag" ' + dataArgs(t) + ' class="text-slate-500 hover:text-bad"><i class="ph ph-x"></i></button></span>').join('');
  }
  const pick = $('f-tagpick');
  const cur = pick.value;
  pick.innerHTML = '<option value="">+ add existing tag…</option>' +
    allExistingTags().filter(t => !selected.includes(t)).map(t => '<option value="' + esc(t) + '">' + esc(t) + '</option>').join('');
  if ([...pick.options].some(o => o.value === cur)) pick.value = cur;
}

function addFormTag(t) {
  if (!t || formTagsCache.includes(t)) return;
  formTagsCache.push(t);
  renderFormTags(formTagsCache);
}

function removeFormTag(t) {
  formTagsCache = formTagsCache.filter(x => x !== t);
  renderFormTags(formTagsCache);
}

function selectedFormTags() { return formTagsCache.slice(); }

function openSensorModal(id) {
  $('form-err').classList.add('hidden');
  formTagsCache = [];
  if (id) {
    const s = SENSORS.find(x => x.id === id); if (!s) return;
    $('modal-title').textContent = 'Edit Sensor';
    $('f-id').value = s.id; $('f-name').value = s.name; $('f-target').value = s.target;
    $('f-type').value = ['http', 'tcp', 'dns'].includes(s.type) ? s.type : 'icmp';
    $('f-expected-statuses').value = s.expected_statuses || '';
    $('f-body-contains').value = s.body_contains || '';
    $('f-body-not-contains').value = s.body_not_contains || '';
    $('f-dns-server').value = s.dns_server || '';
    $('f-dns-name').value = s.dns_name || '';
    $('f-dns-type').value = ['A', 'AAAA', 'TXT'].includes(s.dns_type) ? s.dns_type : 'A';
    $('f-dns-expected').value = s.dns_expected || '';
    onFormTypeChange();
    formTagsCache = (s.tags || []).slice();
    renderFormTags(formTagsCache);
    $('f-interval').value = s.interval_s; $('f-timeout').value = s.timeout_ms; $('f-loss').value = s.loss_warn; $('f-down').value = s.down_after; $('f-spike').value = s.spike_mult || 5;
  } else {
    $('modal-title').textContent = 'New Sensor';
    $('f-id').value = ''; $('f-name').value = ''; $('f-target').value = '';
    $('f-type').value = 'http';
    $('f-expected-statuses').value = ''; $('f-body-contains').value = ''; $('f-body-not-contains').value = '';
    $('f-dns-server').value = ''; $('f-dns-name').value = ''; $('f-dns-type').value = 'A'; $('f-dns-expected').value = '';
    onFormTypeChange();
    renderFormTags([]);
    $('f-interval').value = 60; $('f-timeout').value = 1000; $('f-loss').value = 25; $('f-down').value = 2; $('f-spike').value = 5;
  }
  $('modal-backdrop').classList.remove('hidden');
  setTimeout(() => $('f-name').focus(), 50);
}

function onFormTypeChange() {
  const t = $('f-type').value;
  // HTTP targets are URLs (validURL: up to 2048 bytes); non-HTTP targets
  // are host:port (253). The maxlength must follow the type or valid
  // HTTPS URLs get silently truncated at 253.
  // History: docs/DECISIONS.md -> m-batch-20261214-m23-frontend-contract.
  $('f-target').maxLength = (t === 'http') ? 2048 : 253;
  $('f-http-checks').classList.toggle('hidden', t !== 'http');
  $('f-dns-checks').classList.toggle('hidden', t !== 'dns');
  // Target defines the probe for every type but dns — a DNS probe is
  // fully specified by the dns_* fields below, so the shared Target row
  // is not shown (and not editable) for dns sensors.
  $('f-target-row').classList.toggle('hidden', t === 'dns');
  $('f-target').required = t !== 'dns';
  const targetLabel = $('f-target-label');
  if (t === 'http') {
    if (targetLabel) targetLabel.textContent = 'URL';
    $('f-target-hint').textContent = 'URL (http:// or https://)';
    $('f-target').placeholder = 'https://example.com/health';
    $('f-type-hint').textContent = 'GETs URL — up on 2xx or custom checks';
  } else if (t === 'tcp') {
    if (targetLabel) targetLabel.textContent = 'Host and port';
    $('f-target-hint').textContent = 'host:port';
    $('f-target').placeholder = '10.0.0.5:5432';
    $('f-type-hint').textContent = 'TCP-connects — up when the port accepts a connection';
  } else if (t === 'dns') {
    $('f-type-hint').textContent = 'Queries a resolver directly — up when the answer matches';
  } else {
    if (targetLabel) targetLabel.textContent = 'Hostname or IPv4 address';
    $('f-target-hint').textContent = 'IP or hostname';
    $('f-target').placeholder = '10.0.0.1';
    $('f-type-hint').textContent = 'pulses with ICMP echo — up when host replies';
  }
}

function closeModal() { $('modal-backdrop').classList.add('hidden'); }

function nameErr(name) {
  if (!name) return 'name is required';
  if (name.length > 60) return 'name must be 60 characters or fewer';
  let bad = /['"`\\<>]/.test(name);
  if (!bad) {
    for (let i = 0; i < name.length; i++) {
      let c = name.codePointAt(i);
      if (c < 0x20 || c === 0x7f) { bad = true; break; }
    }
  }
  if (bad) return 'name may not contain quotes, backslash, < >, or control characters';
  return '';
}

let _submitSensorBusy = false;
async function submitSensor(ev) {
  // r-submit-preventdefault-first: cancel the native form submit BEFORE
  // the busy guard — the double-click's second click hits the guard and
  // returns, and without preventDefault the browser submits natively
  // and reloads the page mid-POST.
  ev.preventDefault();
  if (_submitSensorBusy) return;
  _submitSensorBusy = true;
  try { await submitSensorRun(ev); } finally { _submitSensorBusy = false; }
}

async function submitSensorRun(ev) {
  ev.preventDefault();
  // Flush a typed-but-uncommitted tag: Enter is the only commit path, so
  // text still in #f-tagnew would otherwise be silently dropped on save.
  const pendingTag = $('f-tagnew').value.trim();
  if (pendingTag) { addFormTag(pendingTag); $('f-tagnew').value = ''; }
  const id = $('f-id').value;
  const body = {
    name: $('f-name').value.trim(), target: $('f-target').value.trim(), type:$('f-type').value, tags: selectedFormTags(),
    interval_s: +$('f-interval').value, timeout_ms: +$('f-timeout').value,
    loss_warn: +$('f-loss').value, down_after: +$('f-down').value, spike_mult: +$('f-spike').value
  };
  // Send all seven check fields on every save: the active type's from
  // the form, the others as '' — switching type clears stale checks
  // instead of leaving the server to 400 on the stored values, and a
  // PATCH of the active type can clear a check by emptying its field.
  body.expected_statuses = body.type === 'http' ? $('f-expected-statuses').value.trim() : '';
  body.body_contains = body.type === 'http' ? $('f-body-contains').value.trim() : '';
  body.body_not_contains = body.type === 'http' ? $('f-body-not-contains').value.trim() : '';
  body.dns_server = body.type === 'dns' ? $('f-dns-server').value.trim() : '';
  body.dns_name = body.type === 'dns' ? $('f-dns-name').value.trim() : '';
  body.dns_type = body.type === 'dns' ? $('f-dns-type').value : '';
  body.dns_expected = body.type === 'dns' ? $('f-dns-expected').value.trim() : '';
  // The Target row is hidden for dns sensors (see onFormTypeChange) —
  // the stored target is derived from the resolver address, which is
  // the label the row would have carried anyway. The API still
  // requires a non-empty target, so this keeps the generic contract
  // intact with no backend change.
  if (body.type === 'dns') body.target = body.dns_server;
  const ne = nameErr(body.name);
  if (ne) { $('form-err').textContent = ne; $('form-err').classList.remove('hidden'); return; }
  try {
    if (id) {
      await api('/api/sensors/' + id, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      toast('sensor updated', 'ok');
    } else {
      await api('/api/sensors', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      toast('sensor created — paused; press Resume to start', 'ok');
    }
    closeModal();
    await refresh();
  } catch (e) {
    $('form-err').textContent = e.message; $('form-err').classList.remove('hidden');
  }
}

// ---------- Settings & Alert Routing ----------
const PROVIDER_META = {
  google_chat: { icon: '💬', name: 'Google Chat' },
  discord:     { icon: '🎮', name: 'Discord' },
  telegram:    { icon: '✈️', name: 'Telegram' },
  smtp:        { icon: '📧', name: 'Email (SMTP)' }
};
function providerMeta(kind) { return PROVIDER_META[kind] || { icon: '📡', name: kind.replace(/_/g, ' ') }; }
// Safe value readers for the provider extra-field inputs (undefined → '').
function val(id) { const el = $(id); return el ? el.value.trim() : ''; }
// Untrimmed reader for CREDENTIAL fields: the server stores SMTP
// username/password RAW (a leading/trailing space is part of the SMTP AUTH
// value — api.go applyProviderUpdateInTx), so they must reach the wire
// unmodified (review 2026-11-19 F16). Everything else keeps val()'s trim.
function valRaw(id) { const el = $(id); return el ? el.value : ''; }
function sel(id) { const el = $(id); return el ? el.value : ''; }

async function openSettings() {
  $('set-msg').classList.add('hidden');
  $('settings-backdrop').classList.remove('hidden');
  try {
    const s = await api('/api/settings');
    SETTINGS = s;
    setMaintUI(SETTINGS.maintenance_mode === true);
    const canaryEl = $('f-canary-target');
    if (canaryEl) canaryEl.value = s.canary_target || '';
    loadSchedWindows();
    renderTLSStatus(s.tls);
    renderAuthPanel();
    $('f-tls-cert-file').value = '';$('f-tls-key-file').value = '';
    $('tls-cert-file-name').textContent = 'Certificate (CRT/PEM)';$('tls-key-file-name').textContent = 'Private Key (KEY/PEM)';
  } catch (e) {
    setMsg('Failed to load settings: ' + (e.message || 'request failed'), 'bad');
  }
  checkUpdate(false);  // keep the Version row current when Settings opens
}
function closeSettings() { $('settings-backdrop').classList.add('hidden'); }

// Gateway canary target: empty = auto-derive, IPv4 = pin, "off" = disable.
async function saveCanaryTarget() {
  const el = $('f-canary-target');
  if (!el) return;
  try {
    const r = await api('/api/settings', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ canary_target: el.value.trim() }) });
    SETTINGS = r;
    el.value = r.canary_target || '';
    setMsg('gateway canary saved', 'ok');
  } catch (e) { setMsg(e.message, 'bad'); }
}

async function openAlerts() {
  // A cancelled (or prior-session) scope draft must not overwrite fresh
  // server settings on the next Save — re-seed the draft from the server.
  // History: docs/DECISIONS.md -> m-batch-20261214-m23-frontend-contract.
  scopeDraft = null;
  $('alert-msg').classList.add('hidden');
  $('set-summary').textContent = 'loading…';
  $('alerts-backdrop').classList.remove('hidden');
  loadSilentWindows(); // independent of the settings load below
  try {
    const s = await api('/api/settings');
    SETTINGS = s;
    renderProviderList(s.providers || []);
    $('f-scope').value = s.alert_scope || 'all';
    $('f-realert').value = s.realert_min ?? 30;
    renderScopeOptions();
  } catch (e) {
    $('set-summary').textContent = 'load failed';
    $('set-summary').className = 'px-2 py-0.5 rounded bg-bad/10 border border-bad/40 text-bad';
    // Informative empty-state so the section doesn't read as "the feature is gone"
    const box = $('provider-list');
    if (box) box.innerHTML = '<div class="border border-bad/40 rounded-lg px-3 py-2 bg-bad/5 text-[12px] font-mono text-bad flex items-center gap-2"><i class="ph-bold ph-warning"></i> Could not load alert settings (<span>' + esc(e.message || 'request failed') + '</span>). <button data-act="openAlerts" class="ml-auto underline hover:text-white">Retry</button></div>';
    setMsg('Failed to load alert settings: ' + (e.message || 'request failed'), 'bad', 'alerts');
  }
}
function closeAlerts() { $('alerts-backdrop').classList.add('hidden'); }

// ---------- Update check ----------
async function checkUpdate(force) {
  // n10: skip while auth is blocking (not logged in) — /api/update-check is
  // requireAuth and would 401 spuriously before login. Also skip on a hidden
  // tab (no viewer; the poll re-fires on visibilitychange).
  if (authBlocking() || document.visibilityState !== 'visible') return;
  try {
    const r = await api('/api/update-check' + (force ? '?refresh=1' : ''));
    renderUpdateUI(r);
  } catch (e) {
    // Non-fatal: the dashboard works fine without the update check.
    const body = $('ver-body');
    if (body) body.innerHTML = '<span class="text-slate-500">update check unavailable</span><span class="text-slate-600">' + esc(e.message || '') + '</span>';
  }
}
function renderUpdateUI(r) {
  UPDATE_LATEST = r.latest || UPDATE_LATEST;
  // Header pill: show only when an update is available, not dismissed,
  // AND the session is admin — the pill opens the Settings modal, which
  // the server 403s for non-admin sessions (settings READ is gated,
  // review 2026-10-30), and applyAdminVisibility() hides it for them.
  // Without the meIsAdmin check, this call — fired by the 10-minute
  // update poll — re-showed the pill to viewers (review 2026-11-19 F16).
  const pill = $('update-pill');
  const dismissed = lsGet('pulsemon_update_dismissed', '') === r.latest;
  if (r.available && !dismissed && meIsAdmin) {
    $('update-pill-ver').textContent = r.latest;
    pill.classList.remove('hidden');
  } else if (pill) pill.classList.add('hidden');
  // Settings version row.
  const body = $('ver-body');
  if (!body) return;
  if (r.available) {
    body.innerHTML =
      '<span>running <b class="text-slate-200">' + esc(r.running) + '</b> · latest <b class="text-warn">' + esc(r.latest) + '</b></span>' +
      '<span class="flex items-center gap-2">' +
      (meIsAdmin ? '<button id="update-btn" data-act="startUpdate" title="Download and install ' + esc(r.latest) + ' now" class="px-2 py-0.5 rounded bg-ok/10 border border-ok/40 text-ok hover:bg-ok/20 text-[11px] font-semibold transition"><i class="ph-bold ph-download-simple"></i> update</button>' : '') +
      // Scheme allowlist (review nit): esc() blocks attribute breakout but
      // NOT a javascript:/data: scheme. Safe with the built-in GitHub URL,
      // but a future custom/proxied update source must not become XSS.
      '<a href="' + (/^https:\/\//i.test(r.url) ? esc(r.url) : '#') + '" target="_blank" rel="noopener" class="text-ok hover:underline">release notes</a>' +
        (lsGet('pulsemon_update_dismissed', '') === r.latest ? '<button data-act="undismissUpdate" ' + dataArgs(r.running, r.latest) + ' class="text-slate-400 hover:text-white">undo</button>'
          : '<button data-act="dismissUpdate" ' + dataArgs(r.running, r.latest) + ' class="text-slate-500 hover:text-white">dismiss</button>') +
      '</span>';
  } else {
    body.innerHTML =
      '<span>running <b class="text-slate-200">' + esc(r.running) + '</b> · up to date</span>' +
      '<span class="text-ok"><i class="ph ph-check-circle"></i> latest</span>';
  }
}

// ---------- Update (one-click on native installs, copy-command on Docker) ----------
// Last release tag reported by /api/update-check; the update button targets it.
let UPDATE_LATEST = null;
let updateConfirmTimer = null;

async function startUpdate(btn) {
  const target = UPDATE_LATEST;
  if (!target) { setMsg('no update target known — re-check for updates first', 'bad'); return; }
  if (!btn) return;

  // Themed two-click confirm — replaces the native confirm(), which was the
  // last blocking browser dialog in the app and broke the dashboard's dark
  // theme. The update card is NOT in the 5s poll re-render path (checkUpdate
  // runs on init + every 10 min), so a plain dataset arm survives the confirm
  // window without the id-keyed re-arm the per-sensor delete needs.
  if (btn.dataset.confirming !== "true") {
    btn.dataset.confirming = "true";
    btn.dataset.originalHtml = btn.innerHTML;
    btn.innerHTML = '<span class="font-bold">confirm ' + esc(target) + '?</span>';
    btn.classList.add('bg-ok/20');
    btn.title = 'Click again to download, verify, and install ' + target +
      '. The service may restart (the dashboard goes briefly unavailable).';
    if (updateConfirmTimer) clearTimeout(updateConfirmTimer);
    updateConfirmTimer = setTimeout(() => {
      btn.dataset.confirming = "false";
      if (btn.dataset.originalHtml) btn.innerHTML = btn.dataset.originalHtml;
      btn.classList.remove('bg-ok/20');
      // m16 (2026-12-10 review): .title is a PLAIN-TEXT property — esc()
      // here double-escaped it (a target with & would read "&amp;" in the
      // tooltip). Raw value; the browser renders it literally.
      btn.title = 'Download and install ' + target + ' now';
    }, 8000);
    return;
  }

  // Second click: the arm is spent — run the update.
  if (updateConfirmTimer) { clearTimeout(updateConfirmTimer); updateConfirmTimer = null; }
  btn.dataset.confirming = "false";
  btn.disabled = true;
  btn.classList.add('opacity-50');
  try {
    const res = await api('/api/update', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    if (res.status === 'restarting') {
      await waitForUpdateRestart(target); // ends in location.reload() on success
    } else if (res.status === 'installed') {
      setMsg(res.hint || 'New binary installed — restart the pulsemon service to pick it up.', 'ok');
      checkUpdate(true);
    } else if (res.status === 'container') {
      renderContainerUpdate(res);
    } else if (res.status === 'up-to-date') {
      checkUpdate(true);
    }
  } catch (e) {
    setMsg('update failed: ' + (e.message || e), 'bad');
    btn.disabled = false;
    btn.classList.remove('opacity-50');
  }
}

// Full-screen status shown while the service restarts (or when the wait times
// out). kind: 'work' (spinner) | 'error'. subRaw (review 2026-11-17 m3):
// when true, `sub` is inserted as-is — reserved for trusted, operator-
// authored constant strings that need markup (the <b> journalctl hints);
// every other caller keeps the esc() path.
function updateOverlay(kind, title, sub, subRaw) {
  let ov = $('update-overlay');
  if (!ov) {
    ov = document.createElement('div');
    ov.id = 'update-overlay';
    ov.className = 'fixed inset-0 z-[100] flex items-center justify-center bg-black/70 backdrop-blur-sm';
    document.body.appendChild(ov);
  }
  const color = kind === 'error' ? 'text-bad' : 'text-warn';
  const icon = kind === 'error' ? 'ph-bold ph-warning-circle' : 'ph ph-spinner animate-spin';
  ov.innerHTML =
    '<div class="flex flex-col items-center gap-3 text-center px-6">' +
      '<i class="' + icon + ' text-4xl ' + color + '"></i>' +
      '<div class="text-[15px] font-semibold text-slate-100">' + esc(title) + '</div>' +
      (sub ? '<div class="text-[12px] font-mono text-slate-400 max-w-[460px] leading-relaxed">' + (subRaw ? sub : esc(sub)) + '</div>' : '') +
    '</div>';
}
function hideUpdateOverlay() { const ov = $('update-overlay'); if (ov) ov.remove(); }

// The restart 202 is fire-and-forget: the server process dies when systemd
// restarts it, so the only confirmation is healthz answering with the new
// version. Poll it for up to 60s, then reload.
async function waitForUpdateRestart(target) {
  updateOverlay('work', 'Updating to ' + target + '…', 'the service is restarting — this usually takes a few seconds');
  const deadline = Date.now() + 60000;
  for (;;) {
    await new Promise(r => setTimeout(r, 2000));
    let hz = null;
    try { const r = await fetch('/api/healthz'); if (r.ok) hz = await r.json(); } catch (e) { /* still down */ }
    if (hz && hz.version === target) {
      hideUpdateOverlay();
      location.reload();
      return;
    }
    if (Date.now() > deadline) {
      updateOverlay('error', 'Timed out waiting for ' + target,
        'The new binary is installed, but healthz has not confirmed it yet. On the host: <b>journalctl --user -u pulsemon</b> (system-wide: <b>journalctl -u pulsemon</b>). If it failed to start, restore the previous binary and restart the service.', true);
      return;
    }
  }
}

// Docker install: the app cannot update itself (no docker socket by design).
// Show the operator command (default generic, PULSEMON_UPDATE_CMD override
// server-side) with a copy button in place of the version row.
function renderContainerUpdate(res) {
  const body = $('ver-body');
  if (!body) return;
  const cmd = res.command || 'docker compose up -d --build';
  body.innerHTML =
    '<span class="text-warn"><i class="ph-bold ph-info"></i> Docker install — the app cannot update itself</span>' +
    '<span class="flex items-center gap-2">' +
      '<code class="text-[11px] bg-surface-800 border border-surface-700 rounded px-2 py-0.5">' + esc(cmd) + '</code>' +
      '<button data-act="copyCmd" ' + dataArgs(cmd) + ' class="text-slate-400 hover:text-white">copy</button>' +
    '</span>';
}

$('f-tls-cert-file').addEventListener('change', async e => {
  const f = e.target.files[0]; if (!f) return;
  $('tls-cert-file-name').textContent = f.name;
});
$('f-tls-key-file').addEventListener('change', async e => {
  const f = e.target.files[0]; if (!f) return;
  $('tls-key-file-name').textContent = f.name;
});

function renderTLSStatus(t) {
  const badge = $('tls-status');
  const port = $('f-tls-port');
  const rm = $('tls-remove-btn');
  if (!t) { badge.textContent = '—'; return; }
  // UNCONDITIONAL seed: the input ships with no hardcoded value (see
  // index.html), and openSettings() re-fetches /api/settings before every
  // use — so the box always reflects the server's stored port. The old
  // `if (port.value === '')` guard was dead behind the HTML default and
  // let a cert renewed on a custom port (8443) be re-saved as 443, which
  // EACCESes on non-root Linux (review 2026-11-19 F16).
  port.value = t.port || 443;
  if (t.enabled) {
    badge.textContent = 'ON · ' + t.port;
    badge.className = 'text-[11px] font-mono px-2 py-0.5 rounded bg-ok/15 border border-ok/40 text-ok';
    rm.disabled = (t.source === 'env');
  } else {
    badge.textContent = 'OFF';
    badge.className = 'text-[11px] font-mono px-2 py-0.5 rounded bg-surface-800 border border-surface-700 text-slate-400';
    rm.disabled = true;
  }
}

async function renderAuthPanel() {
  const badge = $('auth-badge');
  const onBox = $('auth-enabled-box');
  const offBox = $('auth-off-box');
  // M18 (2026-12-10 review): FAIL CLOSED on a status-fetch error. The old
  // .catch(() => ({ enabled: false, authed: false })) overwrote the GLOBAL
  // authState on a transient 5xx/network blip — undoing checkAuth()'s
  // fail-closed guard and unlocking the dashboard on one bad fetch. Keep
  // the existing state and surface the error in the settings panel instead.
  let status;
  try {
    status = await api('/api/auth/status');
  } catch (e) {
    setMsg('Could not load auth status: ' + (e.message || e), 'bad');
    return;
  }
  authState = status;
  if (status.enabled && status.authed) {
    badge.textContent = 'on';
    badge.className = 'px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold border bg-ok/15 border-ok/40 text-ok';
    onBox.classList.remove('hidden');
    offBox.classList.add('hidden');
    $('auth-me').textContent = status.user || '…';
    // M18: the status payload IS the authority for the admin flag (same
    // source checkAuth()/refreshAdminState() already trust — the server
    // answers is_admin in the very response above). The old
    // /api/auth/users round-trip hid the ENTIRE admin UI on a transient
    // users-fetch failure; the list below still degrades to empty.
    meIsAdmin = !!status.is_admin;
    const users = await api('/api/auth/users').catch(() => []);
    // Admin-only surface: user management, alerts, maintenance, TLS and
    // self-update are gated server-side (403 for non-admin sessions);
    // the UI just hides the controls a regular account can't use.
    applyAdminVisibility();
    $('auth-add-user-box').classList.toggle('hidden', !meIsAdmin);
    $('auth-disable-btn').classList.toggle('hidden', !meIsAdmin);
    const list = $('auth-user-list');
    list.innerHTML = (users.length ? users : [{ username: status.user, is_admin: meIsAdmin }]).map(u =>
      '<div class="flex items-center justify-between px-2.5 py-1.5 rounded-lg bg-surface-900 border border-surface-800">' +
      '<span class="text-[12px] font-mono text-slate-200">' + esc(u.username) +
      (u.username === status.user ? ' <span class="text-[10px] text-ok font-mono">(you)</span>' : '') +
      (u.is_admin ? ' <span class="text-[10px] text-amber-400 font-mono">admin</span>' : '') +
      '</span>' +
      (meIsAdmin && u.username !== status.user ? '<button data-act="removeAuthUser" ' + dataArgs(u.username) + ' class="text-[11px] font-mono text-slate-500 hover:text-bad">Remove</button>' : '') +
      '</div>'
    ).join('');
  } else {
    badge.textContent = 'off';
    badge.className = 'px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold border bg-surface-800 border-surface-700 text-slate-500';
    onBox.classList.add('hidden');
    offBox.classList.remove('hidden');
    // Two "off" states: a fresh install (no account has ever existed)
    // gets the bootstrap button; an operator-disabled install
    // (bootstrapped) refuses unauthenticated account creation
    // server-side, so it shows the CLI re-enable hint instead.
    const wasDisabled = status.bootstrapped === true;
    $('auth-off-desc').textContent = wasDisabled
      ? 'Authentication is off — the dashboard is open to the network.'
      : 'Protect dashboard with secure credential gate.';
    $('auth-create-first-btn').classList.toggle('hidden', wasDisabled);
    $('auth-disabled-note').classList.toggle('hidden', !wasDisabled);
  }
  // The allow_unauth_update toggle now lives in the auth-ON panel (it is a
  // setup control that can only be changed while an account exists), so its
  // state must be refreshed in both branches — not just the off one.
  setUnauthUpdateUI(SETTINGS.allow_unauth_update === true);
}

function openFirstAccountDialog() {
  accountModalMode = 'create';
  accConfirmAction = null;
  $('acc-modal-title').textContent = 'Create Admin Account';
  $('acc-modal-user-wrap').classList.remove('hidden');
  $('acc-modal-current-wrap').classList.add('hidden');
  // Show explicitly: a preceding confirm-mode dialog hides these.
  $('acc-modal-new-wrap').classList.remove('hidden');
  $('acc-modal-confirm-wrap').classList.remove('hidden');
  $('acc-u').value = ''; $('acc-p0').value = ''; $('acc-p').value = '';
  $('acc-p2').value = ''; $('acc-err').classList.add('hidden');
  $('acc-modal').classList.remove('hidden'); $('acc-u').focus();
}

function openChangePasswordDialog() {
  accountModalMode = 'password';
  accConfirmAction = null;
  $('acc-modal-title').textContent = 'Change Password (' + ((authState && authState.user) || $('auth-me').textContent || 'User') + ')';
  $('acc-modal-user-wrap').classList.add('hidden');
  $('acc-modal-current-wrap').classList.remove('hidden');
  // Show explicitly: a preceding confirm-mode dialog hides these.
  $('acc-modal-new-wrap').classList.remove('hidden');
  $('acc-modal-confirm-wrap').classList.remove('hidden');
  $('acc-p0').value = ''; $('acc-p').value = '';
  $('acc-p2').value = ''; $('acc-err').classList.add('hidden');
  $('acc-modal').classList.remove('hidden'); $('acc-p0').focus();
}

// R1 follow-up (concern 6, 2026-12-10): no in-flight guard — a second
// Enter/click before the first submit settled ran submitAccountModal
// again: double-POST on create/password, and on the destructive confirm
// path (removeUser/disableAuth) a double-DELETE carrying the same
// current-password. The guard drops the second submit; the button
// disable is the second layer (a disabled submit button ignores the
// implicit Enter click). try/finally re-arms both on EVERY exit path,
// including the validation returns inside submitAccountModalRun.
let accSubmitBusy = false;
async function submitAccountModal() {
  if (accSubmitBusy) return;
  accSubmitBusy = true;
  const submitBtn = $('acc-submit-btn');
  if (submitBtn) submitBtn.disabled = true;
  try {
    await submitAccountModalRun();
  } finally {
    accSubmitBusy = false;
    if (submitBtn) submitBtn.disabled = false;
  }
}

async function submitAccountModalRun() {
  const p0 = $('acc-p0').value;
  const p = $('acc-p').value;
  const p2 = $('acc-p2').value;
  const err = $('acc-err');
  // Confirm mode (external review L1): a destructive account operation
  // armed by removeAuthUser()/confirmDisableAuth() — the current
  // password is the whole payload, and the server verifies it before
  // the delete/disable runs.
  if (accountModalMode === 'confirm') {
    if (p0 === '') { err.textContent = 'Current password is required'; err.classList.remove('hidden'); return; }
    try {
      if (accConfirmAction.type === 'removeUser') {
        await api('/api/auth/users/' + encodeURIComponent(accConfirmAction.username),
          { method: 'DELETE', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ current_password: p0 }) });
        setMsg('account removed: ' + accConfirmAction.username, 'ok');
      } else if (accConfirmAction.type === 'disableAuth') {
        await api('/api/auth/disable',
          { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ current_password: p0 }) });
        authState = { enabled: false, authed: false };
        setMsg('authentication disabled', 'ok');
      }
      accConfirmAction = null;
      $('acc-modal').classList.add('hidden');
      renderAuthPanel();
    } catch (e) {
      err.textContent = e.message;
      err.classList.remove('hidden');
    }
    return;
  }
  if (accountModalMode === 'password' && p0 === '') { err.textContent = 'Current password is required'; err.classList.remove('hidden'); return; }
  if (p.length < 8) { err.textContent = 'Password must be 8+ characters'; err.classList.remove('hidden'); return; }
  if (p !== p2) { err.textContent = 'Passwords do not match'; err.classList.remove('hidden'); return; }

  try {
    if (accountModalMode === 'create') {
      const u = $('acc-u').value.trim();
      if (!u) { err.textContent = 'Username is required'; err.classList.remove('hidden'); return; }
      await api('/api/auth/users', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: u, password: p }) });
      await doLogin(u, p);
      setMsg('authentication enabled', 'ok');
    } else {
      const me = (authState && authState.user) || $('auth-me').textContent;
      await api('/api/auth/users/' + encodeURIComponent(me) + '/password', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ current_password: p0, password: p }) });
      setMsg('password updated', 'ok');
    }
    $('acc-modal').classList.add('hidden');
    renderAuthPanel();
  } catch (e) {
    err.textContent = e.message;
    err.classList.remove('hidden');
  }
}

async function addAuthUser() {
  const cur = $('auth-new-current').value;
  const u = $('auth-new-username').value.trim();
  const p = $('auth-new-password').value;
  if (!u || p.length < 8) { setMsg('username and 8+ char password required', 'bad'); return; }
  try {
    // current_password (external review L1): the session minting the new
    // account must prove it is its owner — the server 400s a missing
    // field, 403s a wrong one.
    await api('/api/auth/users', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: u, password: p, current_password: cur }) });
    $('auth-new-current').value = ''; $('auth-new-username').value = ''; $('auth-new-password').value = '';
    setMsg('account added: ' + u.toLowerCase(), 'ok');
    renderAuthPanel();
  } catch (e) { setMsg('add failed: ' + e.message, 'bad'); }
}

async function logoutAuth() {
  try { await api('/api/auth/logout', { method: 'POST' }); } catch {}
  location.reload();
}

let _applyTlsBusy = false;
async function applyTLSCert() {
  if (_applyTlsBusy) return;
  _applyTlsBusy = true;
  try { await applyTLSCertRun(); } finally { _applyTlsBusy = false; }
}

async function applyTLSCertRun() {
  const port = parseInt($('f-tls-port').value || '443', 10);
  const certF = $('f-tls-cert-file').files[0];
  const keyF = $('f-tls-key-file').files[0];
  // Cert+key are a PAIR; port-only updates are legal (the backend accepts
  // "cert+key or a port"), so block exactly-one-selected, not both-missing
  // (review n7).
  if (!!certF !== !!keyF) { setMsg('select both cert and key files', 'bad'); return; }
  setMsg('applying certificate…', 'ok');
  try {
    const payload = { port };
    if (certF) {
      payload.cert = await certF.text();
      payload.key = await keyF.text();
    }
    const r = await api('/api/settings/tls', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    // m16 (2026-12-10 review): branch on r.restarting. Linux (restarting:
    // true) re-execs onto the HTTPS port ~200ms after the response flushes
    // — this page's origin is about to die, so claiming "running on port X"
    // is false and polling this origin just fails: point at the new URL
    // instead. Windows (restarting: false — no auto-restart there) keeps
    // serving until a manual service restart; say exactly that.
    if (r.restarting) {
      const p = (r.tls && r.tls.port) || port;
      setMsg('cert applied — the service is restarting on HTTPS; open https://' + location.hostname + (p === 443 ? '' : ':' + p) + ' in a moment', 'ok');
      return;
    }
    renderTLSStatus(r.tls);
    setMsg('cert installed — restart the pulsemon service to serve HTTPS on port ' + ((r.tls && r.tls.port) || port), 'ok');
  } catch (e) { setMsg('apply failed: ' + e.message, 'bad'); }
}

async function removeTLSCert() {
  setMsg('removing certificate…', 'ok');
  try {
    const r = await api('/api/settings/tls', { method: 'DELETE' });
    // m16: same restarting branch — Linux re-execs back to plain HTTP (this
    // HTTPS origin dies with the restart); Windows keeps serving HTTPS
    // until a manual service restart.
    if (r.restarting) {
      setMsg('certificate removed — the service is restarting on plain HTTP; reopen the dashboard at its HTTP address in a moment', 'ok');
      return;
    }
    // Use the server payload — it carries the STORED port: the old
    // synthetic object omitted port, so renderTLSStatus reset
    // #f-tls-port to 443 even when the DB stored e.g. 8443.
    // History: docs/DECISIONS.md -> m-batch-20261214-m35-delete-tls-payload.
    renderTLSStatus(r.tls || { enabled: false, http_addr: location.hostname + ':' + (location.port || '80') });
    setMsg('certificate removed — restart the pulsemon service to stop serving HTTPS', 'ok');
  } catch (e) { setMsg('remove failed: ' + e.message, 'bad'); }
}

function setMaintUI(on) {
  const btn = $('maint-btn'), icon = $('maint-icon'), txt =$('maint-btn-txt');
  if (on) {
    btn.className = 'px-3 py-1.5 rounded-lg bg-warn/15 border border-warn/40 text-warn text-[12px] font-mono flex items-center gap-1.5 transition';
    icon.className = 'ph-bold ph-play';
    txt.textContent = 'Resume All';
  } else {
    btn.className = 'px-3 py-1.5 rounded-lg bg-surface-800 border border-surface-700 text-slate-300 hover:text-warn text-[12px] font-mono flex items-center gap-1.5 transition';
    icon.className = 'ph-bold ph-pause';
    txt.textContent = 'Pause All';
  }
  $('maint-desc').textContent = on ? 'resume all previously-running checks' : 'pause all active checks globally';
  $('maint-banner').classList.toggle('hidden', !on);
}

let maintBusy = false;
async function toggleMaint() {
  if (maintBusy) return;
  const next = !(SETTINGS.maintenance_mode === true);
  if (next && !SENSORS.some(s => s.state === 'active')) {
    setMsg('no active sensors to pause', 'bad');
    return;
  }
  maintBusy = true;
  setMaintUI(next);
  try {
    const r = await api('/api/settings', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ maintenance_mode: next }) });
    SETTINGS = r;
    setMaintUI(!!r.maintenance_mode);
    setMsg(next ? 'Maintenance Mode active' : 'Maintenance Mode disabled', 'ok');
    await refresh();
  } catch (e) {
    setMaintUI(SETTINGS.maintenance_mode === true);
    setMsg('failed: ' + e.message, 'bad');
  } finally { maintBusy = false; }
}

// ---------- Scheduled maintenance windows ----------
// The reconciler (maint_sched.go) enters/leaves maintenance mode at window
// boundaries; these controls CRUD the windows (all mutations answer with
// the full list — one render path). Manual Pause/Resume always wins; a
// failed toggle re-fetches so the checkbox can never lie.
const SCHED_DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
let schedWindows = [];

function fmtSchedMin(m) {
  return String(Math.floor(m / 60)).padStart(2, '0') + ':' + String(m % 60).padStart(2, '0');
}
function schedSummary(w) {
  const when = w.repeat === 'weekly'
    ? (w.days || []).map(d => SCHED_DAYS[d]).join(', ')
    : 'Daily';
  // Display as Start – End (the API still stores start+duration); a window
  // that ends at or before its start crossed midnight.
  const end = (w.start_min + w.dur_min) % 1440;
  const wrap = end <= w.start_min ? ' (+1d)' : '';
  return when + ' ' + fmtSchedMin(w.start_min) + ' – ' + fmtSchedMin(end) + wrap;
}
function renderSchedList() {
  const list = $('sched-list'), empty = $('sched-empty');
  if (!list) return;
  if (!schedWindows.length) {
    list.innerHTML = '';
    empty.classList.remove('hidden');
    return;
  }
  empty.classList.add('hidden');
  // innerHTML is safe here exactly as everywhere else in this app: every
  // interpolated string goes through esc(), and w.id is a server-generated
  // UUID (dataArgs additionally escapes & and ").
  list.innerHTML = schedWindows.map(w => {
    const label = w.label ? ' <span class="text-slate-500">(' + esc(w.label) + ')</span>' : '';
    const dim = w.enabled ? '' : ' line-through text-slate-600';
    return '<div class="flex items-center justify-between gap-2 border border-surface-800 rounded-lg px-2 py-1.5 bg-surface-900/60">' +
      '<label class="flex items-center gap-2 min-w-0 cursor-pointer">' +
      '<input type="checkbox"' + (w.enabled ? ' checked' : '') + ' data-act="schedToggle" ' + dataArgs(w.id) + ' class="accent-emerald-500 shrink-0">' +
      '<span class="text-[11px] font-mono truncate' + dim + '">' + esc(schedSummary(w)) + label + '</span>' +
      '</label>' +
      '<button type="button" data-act="schedDelete" ' + dataArgs(w.id) + ' title="Delete window" class="p-1 rounded text-slate-500 hover:text-bad transition shrink-0"><i class="ph ph-trash text-[13px]"></i></button>' +
      '</div>';
  }).join('');
}
// M20.1: the shared /api/maintenance-windows feed carries BOTH purposes;
// every mutation response re-assigns the whole list, so the maintenance-
// only filter lives in ONE helper — the old shape filtered only the
// initial load, and creating, toggling, or deleting any window leaked
// every DND window into the Settings Maintenance list.
function setSchedWindows(r) {
  schedWindows = (r.windows || []).filter(w => w.purpose !== 'silent');
}
async function loadSchedWindows() {
  try {
    const r = await api('/api/maintenance-windows');
    setSchedWindows(r);
    fillTzLabel('sched-tz', r.server_tz);
  } catch (e) {
    schedWindows = [];
    setMsg('Failed to load scheduled windows: ' + (e.message || 'request failed'), 'bad');
  }
  renderSchedList();
}
// fillTzLabel shows the server's zone next to the wall-clock window
// inputs (MAJOR-2: windows are minutes from server-LOCAL midnight — the
// browser's zone is not necessarily it, and the scratch image only
// honors TZ with embedded tzdata).
function fillTzLabel(id, tz) {
  const el = $(id);
  if (!el) return;
  if (tz) {
    el.textContent = ' Times are in ' + tz + '.';
    el.classList.remove('hidden');
  } else {
    el.classList.add('hidden');
  }
}
function schedFormToggle() {
  const f = $('sched-form');
  f.classList.toggle('hidden');
  if (f.classList.contains('hidden')) return;
  $('sched-err').classList.add('hidden');
  $('sched-label').value = '';
  $('sched-repeat').value = 'daily';
  $('sched-start').value = '05:00';
  $('sched-end').value = '05:45';
  document.querySelectorAll('#sched-days input').forEach(c => { c.checked = false; });
  schedSyncDays();
}
function schedSyncDays() {
  const weekly = $('sched-repeat').value === 'weekly';
  const d = $('sched-days');
  d.classList.toggle('hidden', !weekly);
  d.classList.toggle('flex', weekly);
}
async function schedToggle(id) {
  const w = schedWindows.find(x => x.id === id);
  const next = !(w && w.enabled);
  try {
    const r = await api('/api/maintenance-windows/' + encodeURIComponent(id), { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ enabled: next }) });
    setSchedWindows(r);
    renderSchedList();
  } catch (e) {
    setMsg('failed: ' + e.message, 'bad');
    loadSchedWindows();
  }
}
async function schedDelete(id) {
  try {
    const r = await api('/api/maintenance-windows/' + encodeURIComponent(id), { method: 'DELETE' });
    setSchedWindows(r);
    renderSchedList();
    setMsg('window deleted', 'ok');
  } catch (e) {
    setMsg('failed: ' + e.message, 'bad');
  }
}
let _schedCreateBusy = false;
async function schedCreate(ev) {
  // r-submit-preventdefault-first: see submitSensor — the busy guard's
  // early return must not let the native form submit through.
  ev.preventDefault();
  if (_schedCreateBusy) return;
  _schedCreateBusy = true;
  try { await schedCreateRun(ev); } finally { _schedCreateBusy = false; }
}

async function schedCreateRun(ev) {
  ev.preventDefault();
  const repeat = $('sched-repeat').value;
  const days = repeat === 'weekly'
    ? Array.from(document.querySelectorAll('#sched-days input:checked')).map(c => parseInt(c.value, 10))
    : [];
  const startV = $('sched-start').value;
  const endV = $('sched-end').value;
  if (!/^\d{2}:\d{2}$/.test(startV)) { schedShowErr('start time required'); return; }
  if (!/^\d{2}:\d{2}$/.test(endV)) { schedShowErr('end time required'); return; }
  const start = parseInt(startV.slice(0, 2), 10) * 60 + parseInt(startV.slice(3), 10);
  const end = parseInt(endV.slice(0, 2), 10) * 60 + parseInt(endV.slice(3), 10);
  if (end === start) { schedShowErr('end must differ from start'); return; }
  const body = {
    label: $('sched-label').value.trim(),
    repeat: repeat,
    days: days,
    start_min: start,
    // End-before-start wraps past midnight; the API keeps start+duration.
    dur_min: (end - start + 1440) % 1440
  };
  try {
    const r = await api('/api/maintenance-windows', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    setSchedWindows(r);
    renderSchedList();
    $('sched-form').classList.add('hidden');
    setMsg('maintenance window added', 'ok');
  } catch (e) {
    schedShowErr(e.message || 'request failed');
  }
}
function schedShowErr(m) { const el = $('sched-err'); el.textContent = m; el.classList.remove('hidden'); }
// Direct wiring (the script tag is end-of-body, so the DOM is ready):
// form submit + the repeat select's day-row visibility.
$('sched-form').addEventListener('submit', schedCreate);

// ---------- Do Not Disturb (Alerts modal) ----------
// The same window shape as the maintenance scheduler, purpose "silent":
// probes, status transitions, and event logging keep running while a
// window is active; only alert DELIVERY mutes (the reconciler's derived
// silent_active flag gates the alert snapshot). The list is the shared
// /api/maintenance-windows feed filtered client-side — one CRUD surface.
let silentWindows = [];
function renderSilentList() {
  const list = $('silent-list'), empty = $('silent-empty');
  if (!list) return;
  if (!silentWindows.length) {
    list.innerHTML = '';
    empty.classList.remove('hidden');
    return;
  }
  empty.classList.add('hidden');
  // innerHTML is safe here exactly as in renderSchedList: every
  // interpolated string goes through esc(), w.id is server-generated.
  list.innerHTML = silentWindows.map(w => {
    const label = w.label ? ' <span class="text-slate-500">(' + esc(w.label) + ')</span>' : '';
    const dim = w.enabled ? '' : ' line-through text-slate-600';
    return '<div class="flex items-center justify-between gap-2 border border-surface-800 rounded-lg px-2 py-1.5 bg-surface-900/60">' +
      '<label class="flex items-center gap-2 min-w-0 cursor-pointer">' +
      '<input type="checkbox"' + (w.enabled ? ' checked' : '') + ' data-act="silentToggle" ' + dataArgs(w.id) + ' class="accent-emerald-500 shrink-0">' +
      '<span class="text-[11px] font-mono truncate' + dim + '">' + esc(schedSummary(w)) + label + '</span>' +
      '</label>' +
      '<button type="button" data-act="silentDelete" ' + dataArgs(w.id) + ' title="Delete window" class="p-1 rounded text-slate-500 hover:text-bad transition shrink-0"><i class="ph ph-trash text-[13px]"></i></button>' +
      '</div>';
  }).join('');
}
async function loadSilentWindows() {
  try {
    const r = await api('/api/maintenance-windows');
    silentWindows = (r.windows || []).filter(w => w.purpose === 'silent');
    fillTzLabel('silent-tz', r.server_tz);
  } catch (e) {
    silentWindows = [];
    setMsg('Failed to load do-not-disturb windows: ' + (e.message || 'request failed'), 'bad', 'alerts');
  }
  renderSilentList();
}
function silentFormToggle() {
  const f = $('silent-form');
  f.classList.toggle('hidden');
  if (f.classList.contains('hidden')) return;
  silentShowErr('');
  $('silent-label').value = '';
  $('silent-repeat').value = 'daily';
  $('silent-start').value = '23:00';
  $('silent-end').value = '07:00';
  document.querySelectorAll('#silent-days input').forEach(c => { c.checked = false; });
  silentSyncDays();
}
function silentSyncDays() {
  const weekly = $('silent-repeat').value === 'weekly';
  const d = $('silent-days');
  d.classList.toggle('hidden', !weekly);
  d.classList.toggle('flex', weekly);
}
async function silentToggle(id) {
  const w = silentWindows.find(x => x.id === id);
  const next = !(w && w.enabled);
  try {
    await api('/api/maintenance-windows/' + encodeURIComponent(id), { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ enabled: next }) });
  } catch (e) {
    setMsg('failed: ' + e.message, 'bad', 'alerts');
  }
  loadSilentWindows();
}
async function silentDelete(id) {
  try {
    await api('/api/maintenance-windows/' + encodeURIComponent(id), { method: 'DELETE' });
    setMsg('window deleted', 'ok', 'alerts');
  } catch (e) {
    setMsg('failed: ' + e.message, 'bad', 'alerts');
  }
  loadSilentWindows();
}
let _silentCreateBusy = false;
async function silentCreate(ev) {
  // r-submit-preventdefault-first: see submitSensor — the busy guard's
  // early return must not let the native form submit through.
  ev.preventDefault();
  if (_silentCreateBusy) return;
  _silentCreateBusy = true;
  try { await silentCreateRun(ev); } finally { _silentCreateBusy = false; }
}
async function silentCreateRun(ev) {
  ev.preventDefault();
  const repeat = $('silent-repeat').value;
  const days = repeat === 'weekly'
    ? Array.from(document.querySelectorAll('#silent-days input:checked')).map(c => parseInt(c.value, 10))
    : [];
  const startV = $('silent-start').value;
  const endV = $('silent-end').value;
  if (!/^\d{2}:\d{2}$/.test(startV)) { silentShowErr('start time required'); return; }
  if (!/^\d{2}:\d{2}$/.test(endV)) { silentShowErr('end time required'); return; }
  const start = parseInt(startV.slice(0, 2), 10) * 60 + parseInt(startV.slice(3), 10);
  const end = parseInt(endV.slice(0, 2), 10) * 60 + parseInt(endV.slice(3), 10);
  if (end === start) { silentShowErr('end must differ from start'); return; }
  const body = {
    label: $('silent-label').value.trim(),
    repeat: repeat,
    days: days,
    start_min: start,
    // End-before-start wraps past midnight; the API keeps start+duration.
    dur_min: (end - start + 1440) % 1440,
    purpose: 'silent'
  };
  try {
    await api('/api/maintenance-windows', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    loadSilentWindows();
    $('silent-form').classList.add('hidden');
    setMsg('do not disturb window added', 'ok', 'alerts');
  } catch (e) {
    silentShowErr(e.message || 'request failed');
  }
}
function silentShowErr(m) {
  const el = $('silent-err');
  el.textContent = m;
  el.classList.toggle('hidden', !m);
}
$('silent-form').addEventListener('submit', silentCreate);
$('silent-repeat').addEventListener('change', silentSyncDays);
$('sched-repeat').addEventListener('change', schedSyncDays);

// allow_unauth_update: opt-in to the in-dashboard self-update button on
// auth-off (trusted-LAN) installs. The toggle is a SETUP control in the
// auth-ON panel — the server 403s the change while auth is off (any LAN host
// could otherwise flip it), so the operator sets it BEFORE turning auth off.
function setUnauthUpdateUI(on) {
  const btn = $('unauth-update-btn'), txt = $('unauth-update-txt');
  if (!btn) return;
  txt.textContent = on ? 'On' : 'Off';
  btn.className = 'px-2.5 py-1 rounded-lg border text-[11px] font-mono shrink-0 transition ' +
    (on ? 'bg-ok/15 border-ok/40 text-ok' : 'bg-surface-800 border-surface-700 text-slate-300');
}
let unauthBusy = false;
async function toggleUnauthUpdate() {
  if (unauthBusy) return;
  const next = !(SETTINGS.allow_unauth_update === true);
  unauthBusy = true;
  setUnauthUpdateUI(next);
  try {
    const r = await api('/api/settings', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ allow_unauth_update: next }) });
    SETTINGS = r;
    setUnauthUpdateUI(!!r.allow_unauth_update);
    setMsg(next ? 'Self-update without an account allowed' : 'Self-update without an account disabled', 'ok');
  } catch (e) {
    setUnauthUpdateUI(SETTINGS.allow_unauth_update === true);
    setMsg('failed: ' + e.message, 'bad');
  } finally { unauthBusy = false; }
}

// Per-scope UNSAVED picks (review nit 2026-10-24): switching tags →
// sensors → tags before pressing Save used to silently re-seed from the
// last-saved SETTINGS.alert_filter, discarding the operator's picks. The
// draft is seeded once from SETTINGS (entries matching sensor ids go to the
// sensors scope, entries matching known tags to the tags scope), survives
// scope switches, and resets after a successful save.
let scopeDraft = null;
function scopeDraftFor(scope) {
  if (!scopeDraft) {
    scopeDraft = { tags: new Set(), sensors: new Set() };
    const tags = new Set(SENSORS.flatMap(s => s.tags || []));
    const ids = new Set(SENSORS.map(s => s.id));
    (SETTINGS.alert_filter || []).forEach(v => {
      if (ids.has(v)) scopeDraft.sensors.add(v);
      else if (tags.has(v)) scopeDraft.tags.add(v);
    });
  }
  return scopeDraft[scope] || new Set();
}

function renderScopeOptions(selected) {
  const scope = $('f-scope').value;
  const box = $('scope-options');
  // No explicit `selected` → render from the draft (the only path that
  // keeps unsaved picks across scope switches).
  const sel = selected ? new Set(selected) : scopeDraftFor(scope);
  if (scope === 'all') { box.innerHTML = '<span class="text-[11px] text-slate-500 font-mono">all sensors trigger alerts</span>'; return; }
  // Structured {val,label}: the old id+'||'+name composite truncated any
  // sensor name containing '||' (a VALID name — review nit).
  const items = scope === 'tags'
    ? [...new Set(SENSORS.flatMap(s => s.tags || []))].map(t => ({ val: t, label: t }))
    : SENSORS.map(s => ({ val: s.id, label: s.name }));
  if (!items.length) { box.innerHTML = '<span class="text-[11px] text-slate-500 font-mono">none available</span>'; return; }
  // data-sel is the selection's source of truth: reading it back from the
  // Tailwind on-class meant any restyle of bg-ok/15 would silently save an
  // EMPTY alert_filter (review nit).
  box.innerHTML = items.map(o => {
    const on = sel.has(o.val);
    return '<button type="button" data-act="toggleScopeItem" data-val="' + esc(o.val) + '" data-sel="' + (on ? '1' : '0') + '" class="px-2 py-0.5 rounded text-[11px] font-mono border transition ' + (on ? 'bg-ok/15 border-ok/40 text-ok' : 'bg-surface-950/60 border-surface-800 text-slate-400 hover:text-white') + '">' + esc(o.label) + '</button>';
  }).join('');
}

function toggleScopeItem(btn) {
  const scope = $('f-scope').value;
  const d = scopeDraftFor(scope);
  const v = btn.dataset.val;
  if (d.has(v)) d.delete(v); else d.add(v);
  renderScopeOptions();
}

function selectedFilterItems() {
  const scope = $('f-scope').value;
  if (scope === 'all') return [];
  return [...document.querySelectorAll('#scope-options [data-val]')].filter(b => b.dataset.sel === '1').map(b => b.dataset.val);
}

function setMsg(text, kind, target) {
  const el = $(target === 'alerts' ? 'alert-msg' : 'set-msg');
  if (!el) return;
  el.textContent = text;
  el.className = 'text-[12px] font-mono px-3 py-2 rounded-lg border ' + (kind === 'bad' ? 'text-bad border-bad/40 bg-bad/5' : 'text-ok border-ok/40 bg-ok/5');
  el.classList.remove('hidden');
}

function renderProviderList(providers) {
  const box = $('provider-list');
  if (!box) return;
  box.innerHTML = '';
  providers.forEach(p => {
    const meta = providerMeta(p.kind);
    const masked = p.url && p.url.includes('***');
    const urlVal = masked ? '' : (p.url || '');
    // A masked URL renders as a BLANK field (keep-stored: blank = leave
    // the secret untouched on save) — show the server's masked value as
    // the placeholder instead, so a saved destination doesn't look empty.
    // The value stays '' on purpose: echoing the mask back would overwrite
    // the real secret with '***'.
    const isTg = p.kind === 'telegram';
    const isSmtp = p.kind === 'smtp';
    const ex = p.extra || {};
    const chatId = (p.extra && p.extra.chat_id) || '';
    const urlPlaceholder = isTg ? 'Bot token' : (isSmtp ? 'SMTP host (smtp.example.com)' : 'Webhook URL');
    let extraRow = '';
    if (isTg) {
      extraRow = `
        <div class="mt-1.5 flex items-center gap-2">
          <input id="prov-chatid-telegram" type="text" placeholder="Chat ID (123456789 or @channel)" value="${esc(chatId)}" class="flex-1 bg-surface-950 border border-surface-800 rounded px-2 py-1 text-[12px] font-mono text-slate-200 focus:outline-none focus:border-ok/60" autocomplete="off">
        </div>`;
    } else if (isSmtp) {
      const inp = (id, ph, val, type='text') =>
        `<input id="${id}" type="${type}" placeholder="${ph}" value="${esc(val || '')}" class="flex-1 min-w-0 bg-surface-950 border border-surface-800 rounded px-2 py-1 text-[12px] font-mono text-slate-200 focus:outline-none focus:border-ok/60" autocomplete="off">`;
      const lbl = (t) => `<span class="w-14 shrink-0 text-[10px] uppercase tracking-wide text-slate-500 pt-1">${t}</span>`;
      extraRow = `
        <div class="mt-1.5 space-y-1.5">
          <div class="flex items-center gap-2">${lbl('Port')}${inp('prov-smtp-port','587',ex.port,'number')}</div>
          <div class="flex items-center gap-2">${lbl('From')}${inp('prov-smtp-from','pulsemon@home.lan',ex.from)}</div>
          <div class="flex items-center gap-2">${lbl('To')}${inp('prov-smtp-to','ops@home.lan',ex.to)}</div>
          <div class="flex items-center gap-2">${lbl('User')}${inp('prov-smtp-user','(optional)',ex.username)}</div>
          <div class="flex items-center gap-2">${lbl('Pass')}${inp('prov-smtp-pass','(app password)',ex.password,'password')}</div>
          <div class="flex items-center gap-2">${lbl('TLS')}
            <select id="prov-smtp-tls" aria-label="SMTP TLS mode" class="flex-1 bg-surface-950 border border-surface-800 rounded px-2 py-1 text-[12px] font-mono text-slate-200 focus:outline-none focus:border-ok/60">
              <option value="auto" ${ex.tls_mode==='auto'?'selected':''}>auto (465 TLS / else STARTTLS)</option>
              <option value="starttls" ${ex.tls_mode==='starttls'?'selected':''}>STARTTLS</option>
              <option value="tls" ${ex.tls_mode==='tls'?'selected':''}>implicit TLS</option>
              <option value="none" ${ex.tls_mode==='none'?'selected':''}>none (plaintext)</option>
            </select>
          </div>
        </div>`;
    }
    const row = document.createElement('div');
    row.className = 'border border-surface-800 rounded-lg px-3 py-2 bg-surface-950/50';
    row.innerHTML = `
      <div class="flex items-center justify-between mb-1.5">
        <span class="text-[12px] font-semibold text-slate-200 flex items-center gap-1.5">${meta.icon} ${esc(meta.name)}</span>
        <button type="button" data-act="toggleProvider" ${dataArgs(p.kind)} class="px-2 py-0.5 rounded text-[11px] font-mono border transition ${p.enabled ? 'bg-ok/15 border-ok/40 text-ok' : 'bg-surface-800 border-surface-700 text-slate-400'}">
          ${p.enabled ? 'Enabled' : 'Disabled'}
        </button>
      </div>
      <div class="flex items-center gap-2">
        <input id="prov-url-${esc(p.kind)}" type="text" placeholder="${masked ? esc(p.url) : urlPlaceholder}" value="${esc(urlVal)}" class="flex-1 bg-surface-950 border border-surface-800 rounded px-2 py-1 text-[12px] font-mono text-slate-200 focus:outline-none focus:border-ok/60" autocomplete="off">
        <button type="button" data-act="testWebhook" ${dataArgs(p.kind)} class="px-2.5 py-1 rounded bg-jit/10 border border-jit/30 text-jit hover:bg-jit/20 text-[11px] font-semibold whitespace-nowrap">Test</button>
      </div>
      ${extraRow}`;
    box.appendChild(row);
  });
  updateSetSummary();
}

function updateSetSummary() {
  const el = $('set-summary');
  if (!el || !SETTINGS || !SETTINGS.providers) return;
  const active = SETTINGS.providers.filter(p => p.enabled && p.has_url);
  el.textContent = active.length ? active.map(p => providerMeta(p.kind).name).join(', ') : 'no active destinations';
}

async function toggleProvider(kind) {
  const p = (SETTINGS.providers || []).find(x => x.kind === kind); if (!p) return;
  // Enabling needs a destination: a stored URL, or one typed in the
  // (unsaved) field. The server enforces the same rule; catch it here
  // so the toggle doesn't flip then bounce back with an error toast.
  if (!p.enabled) {
    const box = $('prov-url-' + kind);
    if (!p.has_url && !(box && box.value.trim())) {
      toast('add a URL first, then enable ' + providerMeta(kind).name, 'bad');
      return;
    }
  }
  try {
    const r = await api('/api/settings', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ providers: [{ kind, enabled: !p.enabled }] }) });
    SETTINGS = r;
    // Update ONLY the clicked toggle + the summary: a full
    // renderProviderList rebuild (innerHTML = '') wipes unsaved
    // webhook/SMTP/Telegram field edits across every provider.
    // History: docs/DECISIONS.md -> m-batch-20261214-m23-frontend-contract.
    const np = (r.providers || []).find(x => x.kind === kind);
    const btn = Array.from(document.querySelectorAll('[data-act="toggleProvider"]'))
      .find(b => (b.getAttribute('data-args') || '') === JSON.stringify([kind]));
    if (btn && np) {
      btn.className = 'px-2 py-0.5 rounded text-[11px] font-mono border transition ' + (np.enabled ? 'bg-ok/15 border-ok/40 text-ok' : 'bg-surface-800 border-surface-700 text-slate-400');
      btn.textContent = np.enabled ? 'Enabled' : 'Disabled';
    }
    updateSetSummary();
  } catch (e) { setMsg(e.message, 'bad', 'alerts'); }
}

let _saveAlertsBusy = false;
async function saveAlerts() {
  if (_saveAlertsBusy) return;
  _saveAlertsBusy = true;
  try { await saveAlertsRun(); } finally { _saveAlertsBusy = false; }
}

async function saveAlertsRun() {
  const body = {
    alert_scope: $('f-scope').value,
    alert_filter: selectedFilterItems(),
    realert_min: +$('f-realert').value
  };
  // Every configured provider goes into the save — including ones whose URL
  // box is BLANK: renderProviderList() renders a masked bot token (and a
  // stored SMTP host) as an empty field, and the server leaves unlisted
  // providers untouched, so the old blank-URL filter silently dropped the
  // provider's extra-field edits (e.g. a Telegram chat_id change) whenever
  // the masked token wasn't re-pasted (review 2026-11-19 F16). A blank url
  // is omitted from the payload — the server's nil-url "keep stored"
  // semantic — while a typed value replaces it.
  body.providers = (SETTINGS.providers || []).map(p => {
    // m16 (2026-12-10 review): the id attribute is esc()'d in the markup but
    // the PARSER decodes it back — getElementById wants the raw kind. The
    // esc() here double-escaped the lookup key (a kind with & would miss
    // its own URL box and silently drop the edit).
    const urlBox = $('prov-url-' + p.kind);
    const url = urlBox ? urlBox.value.trim() : '';
    const pb = { kind: p.kind };
    if (url !== '') {
      // Telegram takes a bot TOKEN, not a URL: build the endpoint so
      // users never assemble api.telegram.org/bot…/sendMessage by hand.
      // A full URL still passes through untouched.
      pb.url = (p.kind === 'telegram' && !/^https?:\/\//i.test(url))
        ? 'https://api.telegram.org/bot' + url + '/sendMessage' : url;
    }
    if (p.kind === 'telegram') {
      const ci = $('prov-chatid-telegram');
      pb.extra = { chat_id: ci ? ci.value.trim() : '' };
    }
    if (p.kind === 'smtp') {
      // host is NOT sent here: it travels in pb.url, where the server
      // validates it against the reserved-range blocklist (validateSMTPHost).
      pb.extra = {
        port:     val('prov-smtp-port'),
        from:     val('prov-smtp-from'),
        to:       val('prov-smtp-to'),
        // RAW (untrimmed) — see valRaw.
        username: valRaw('prov-smtp-user'),
        password: valRaw('prov-smtp-pass'),
        tls_mode: sel('prov-smtp-tls')
      };
    }
    return pb;
  });

  try {
    const r = await api('/api/settings', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    SETTINGS = r;
    scopeDraft = null; // saved — re-seed the draft from the server on next open
    renderProviderList(r.providers || []);
    // Toast, not #alert-msg: that slot sits at the bottom of the scroll
    // area and is off-screen on short displays, so saves looked failed.
    const stillOff = (r.providers || []).filter(p => !p.enabled && p.has_url).map(p => providerMeta(p.kind).name);
    toast(stillOff.length ? 'alerts saved — still Disabled: ' + stillOff.join(', ') + ' (toggle to enable)' : 'alerts saved', 'ok');
  } catch (e) { toast(e.message, 'bad'); }
}

async function testWebhook(kind) {
  try {
    const r = await api('/api/settings/test', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ kind }) });
    toast(r.ok ? '✓ ' + r.detail : r.detail, r.ok ? 'ok' : 'bad');
  } catch (e) { toast(e.message, 'bad'); }
}

// ---------- Inspector & Charting ----------
async function openInspector(id) {
  inspectId = id;
  $('insp-backdrop').classList.remove('hidden');
  await loadInspector();
}
function closeInspector() { inspectId = null; $('insp-backdrop').classList.add('hidden'); }

async function clearHistory() {
  const id = inspectId; if (!id) return;
  try {
    await api('/api/sensors/' + id + '/history', { method: 'DELETE' });
    toast('history purged', 'ok');
    await Promise.all([refresh(), loadInspector()]);
  } catch (e) { toast('failed: ' + e.message, 'bad'); }
}

function renderGraph(el, data) {
  const pts = (data.points || []).filter(p => p.total > 0);
  if (!pts.length) {
    el.innerHTML = '<div class="flex items-center justify-center h-28 text-[12px] text-slate-600 font-mono">no probe entries in this window</div>';
    return;
  }
  const W = Math.max(el.clientWidth || 0, 320), H = 120;
  const padL = 40, padR = 8, padT = 8, padB = 16;
  const maxAvg = Math.max(...pts.map(p => p.avg || 0), 20);
  const top = Math.max(40, Math.ceil(maxAvg * 1.1 / 40) * 40);

  const x = i => padL + (i / Math.max(pts.length - 1, 1)) * (W - padL - padR);
  const y = v => padT + (1 - v / top) * (H - padT - padB);

  // One subpath per CONTIGUOUS run of non-null buckets (review 2026-10-24):
  // AVG(rtt_ms) is NULL for an all-lost bucket (it survives the Total>0
  // filter), and the old single-path builder emitted 'L' when pts[0].avg was
  // null — SVG discards everything before the first moveto, so the whole
  // graph rendered NOTHING exactly at outage onset, the moment an operator
  // opens the inspector. Gaps also used to be bridged as if service had
  // continued. Multiple M…L subpaths in one d are valid SVG.
  const runs = [];
  let cur = null;
  pts.forEach((p, i) => {
    if (p.avg == null) { cur = null; return; }
    const pt = x(i).toFixed(1) + ' ' + y(p.avg).toFixed(1);
    if (cur) { cur.d += ' L' + pt; cur.last = i; cur.lastY = p.avg; }
    else {
      cur = { first: i, last: i, firstY: p.avg, lastY: p.avg, d: 'M' + pt };
      runs.push(cur);
    }
  });
  // 2026-11-26: extend each run FLAT to the MIDPOINT between its end point
  // and the adjacent all-lost bucket — a hairline seam around the red tick
  // (the old break left a ~2-interval void; terminating at the tick left
  // none). The 2026-10-24 no-bridging rule is preserved — the line never
  // crosses or touches a null bucket. The extension is horizontal (last/
  // first known RTT): it claims no value change, only "held until the drop."
  const midX = (a, b) => (x(a) + x(b)) / 2;
  runs.forEach(r => {
    if (r.first > 0 && pts[r.first - 1].avg == null) {
      r.d = 'M' + midX(r.first - 1, r.first).toFixed(1) + ' ' + y(r.firstY).toFixed(1) + ' L' + r.d.slice(1);
      r.firstXpx = midX(r.first - 1, r.first);
    } else { r.firstXpx = x(r.first); }
    if (r.last < pts.length - 1 && pts[r.last + 1].avg == null) {
      r.d += ' L' + midX(r.last, r.last + 1).toFixed(1) + ' ' + y(r.lastY).toFixed(1);
      r.lastXpx = midX(r.last, r.last + 1);
    } else { r.lastXpx = x(r.last); }
  });
  const path = runs.map(r => r.d).join(' ');
  const area = runs
    .map(r => r.d + ' L' + r.lastXpx.toFixed(1) + ' ' + (H - padB) + ' L' + r.firstXpx.toFixed(1) + ' ' + (H - padB) + ' Z')
    .join(' ');

  const axis = [0, 0.5, 1].map(f => {
    const v = Math.round(top * f), yy = y(v).toFixed(1);
    return '<line x1="' + padL + '" y1="' + yy + '" x2="' + (W - padR) + '" y2="' + yy + '" stroke="var(--g-grid)" stroke-width="1"/>' +
      '<text x="' + (padL - 4) + '" y="' + (y(v) + 3).toFixed(1) + '" font-size="9" fill="var(--g-text)" font-family="JetBrains Mono" text-anchor="end">' + v + 'ms</text>';
  }).join('');

  const ticks = pts.map((p, i) => p.lost > 0
    ? '<line x1="' + x(i).toFixed(1) + '" y1="' + (H - padB) + '" x2="' + x(i).toFixed(1) + '" y2="' + (H - padB + 6) + '" stroke="var(--bad-solid)" stroke-width="2"/>'
    : '').join('');

  const t0 = new Date(pts[0].t * 1000), t1 = new Date(pts[pts.length - 1].t * 1000);
  const fmtT = t => t.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });

  el.innerHTML =
    '<svg viewBox="0 0 ' + W + ' ' + H + '" width="' + W + '" height="' + H + '" class="w-full">' +
      '<path d="' + area + '" fill="var(--ok-solid)" opacity="0.12"/>' +
      '<path d="' + path + '" fill="none" stroke="var(--ok-solid)" stroke-width="1.5"/>' +
      axis + ticks +
      '<text x="' + padL + '" y="' + (H - 2) + '" font-size="9" fill="var(--g-text)" font-family="JetBrains Mono">' + fmtT(t0) + '</text>' +
      '<text x="' + (W - padR) + '" y="' + (H - 2) + '" font-size="9" fill="var(--g-text)" font-family="JetBrains Mono" text-anchor="end">' + fmtT(t1) + '</text>' +
    '</svg>';
}

async function loadInspector() {
  if (!inspectId) return;
  // M18 (2026-12-10 review): capture the request identity BEFORE awaiting.
  // A slower earlier response must not overwrite the modal after the user
  // switched sensor (inspectId) or range (graphRange) mid-flight — without
  // the guard below, the stale response's sensor/graph land on top of the
  // newer one and the modal shows the wrong sensor's data.
  const reqId = inspectId, reqRange = graphRange;
  try {
    const [s, g] = await Promise.all([api('/api/sensors/' + reqId), api('/api/sensors/' + reqId + '/graph?range=' + reqRange)]);
    if (inspectId !== reqId || graphRange !== reqRange) return; // stale — a newer request owns the modal
    const m = statusMeta(s);
    $('insp-icon').className = 'ph-bold ' + m.icon + ' text-[20px] shrink-0 mt-0.5 ' + (m.label === 'PAUSED' ? 'text-slate-500' : m.label === 'UP' ? 'text-ok' : m.label === 'WARN' ? 'text-warn' : 'text-bad');
    $('insp-name').textContent = s.name;
    $('insp-tag').textContent = (s.tags && s.tags.length) ? s.tags.join(' · ') : '—';
    $('insp-target').textContent = s.target + (s.state === 'paused' ? ' (PAUSED)' : '');$('insp-interval').textContent = s.interval_s + 's interval · ' + s.timeout_ms + 'ms timeout · loss ' + s.loss_warn + '%';

    const g1 = $('grange-1h'), g2 =$('grange-24h');
    if (g1) g1.className = 'px-2 py-0.5 rounded text-[11px] font-mono border ' + (graphRange === '1h' ? 'border-ok/40 bg-ok/10 text-ok' : 'border-surface-800 text-slate-400');
    if (g2) g2.className = 'px-2 py-0.5 rounded text-[11px] font-mono border ' + (graphRange === '24h' ? 'border-ok/40 bg-ok/10 text-ok' : 'border-surface-800 text-slate-400');

    // 2026-11-26 QA QOL#10: label the uptime with the RANGE it covers —
    // the number silently follows the graph-range selector, and the old
    // bare "98.33% uptime" read like a fixed 24h figure.
    $('insp-graph-up').textContent = g.total ? (g.uptime_pct >= 100 ? '100%' : g.uptime_pct.toFixed(2) + '%') + ' uptime (' + graphRange + ')' : 'no data';
    renderGraph($('insp-graph'), g);

    const st = s.stats;
    $('insp-rtt').textContent = st && st.rtt_last != null ? fmtRtt(st.rtt_last) : '—';
    const certEl = $('insp-cert');
    const cert = certFullNote(s); // 2026-11-26 QA B3/QOL#9: always shown in the modal
    if (cert) { certEl.innerHTML = cert; certEl.classList.remove('hidden'); } else certEl.classList.add('hidden');
    const errEl = $('insp-err');
    if (errEl) {
      if (s.last_error) { errEl.textContent = 'Last error: ' + s.last_error; errEl.classList.remove('hidden'); }
      else errEl.classList.add('hidden');
    }

    // 2026-11-26 QA B3: compact "12 / 29 / 60 ms" — the old "12 ms / 29 ms
    // / 60 ms" (164 px) did not fit the 128 px tile and truncated. Full
    // form stays available in the tile's tooltip.
    if (st && st.rtt_min != null) {
      const mm = Math.round(st.rtt_min), aa = Math.round(st.rtt_avg), xx = Math.round(st.rtt_max);
      $('insp-minavgmax').textContent = mm + ' / ' + aa + ' / ' + xx + ' ms';
      $('insp-minavgmax').title = fmtRtt(st.rtt_min) + ' / ' + fmtRtt(st.rtt_avg) + ' / ' + fmtRtt(st.rtt_max);
    } else {
      $('insp-minavgmax').textContent = '—';
      $('insp-minavgmax').title = '';
    }
    $('insp-loss').textContent = st ? st.loss_pct.toFixed(1) + '%' : '—';
    $('insp-loss').className = 'text-[16px] font-bold mt-1 ' + (st && st.loss_pct > 0 ? 'text-warn' : 'text-ok');$('insp-losssub').textContent = st ? st.lost_count + ' / ' + st.total + ' dropped' : '';
    const j = jitterOf(s); $('insp-jitter').textContent = j != null ? '±' + fmtRtt(j) : '—';
  } catch (e) { console.error(e); }
}

let toastTimer = null;
function toast(msg, kind) {
  let el = $('toast');
  if (!el) {
    el = document.createElement('div');
    el.id = 'toast';
    document.body.appendChild(el);
  }
  const color = kind === 'bad' ? 'text-bad border-bad/40 bg-surface-900' : 'text-ok border-ok/40 bg-surface-900';
  el.className = 'fixed bottom-5 left-1/2 -translate-x-1/2 z-[60] px-4 py-2 rounded-lg border text-[12px] font-mono shadow-2xl ' + color;
  el.textContent = msg;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.remove(), 2500);
}

document.addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    closeModal();
    closeInspector();
    closeSettings();
    closeAlerts();
    const acc = $('acc-modal');
    if (acc) acc.classList.add('hidden');
  }
  // Keyboard access to sensor details: Enter/Space on a focused
  // openInspector target opens it (click already does via delegation).
  if ((e.key === 'Enter' || e.key === ' ') && e.target && e.target.dataset && e.target.dataset.act === 'openInspector') {
    e.preventDefault();
    try { openInspector(JSON.parse(e.target.dataset.args || '[]')[0]); } catch {}
    return;
  }
  // Focus trap: while a modal is open, Tab cycles inside it instead of
  // escaping to the page behind.
  if (e.key !== 'Tab') return;
  const open = ['modal-backdrop', 'settings-backdrop', 'alerts-backdrop', 'insp-backdrop', 'acc-modal']
    .map(id => $(id)).find(el => el && !el.classList.contains('hidden'));
  if (!open) return;
  const focusables = Array.from(open.querySelectorAll('button, input, select, textarea, [tabindex]'))
    .filter(el => !el.disabled && el.offsetParent !== null);
  if (!focusables.length) return;
  const first = focusables[0], last = focusables[focusables.length - 1];
  if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
  else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
});

(async function boot() {
  await checkAuth();
  // Arm the poller UNCONDITIONALLY: with the server down (fail-closed
  // auth state) the poller IS the banner's retry loop — the refreshes
  // fail harmlessly (no data exists to fetch: the server is down, and
  // refresh() guards data rendering while auth blocks) and they are the
  // only thing that detects recovery. (2026-11-26: `if (ok)` here left
  // the upgrade-restart window with no retries at all — the banner could
  // never escalate or clear on its own.)
  startPolling();
})();

let _pollStarted = false;
function startPolling() {
  // Idempotent: boot() arms it for already-authenticated page loads and
  // doLogin() arms it after a successful login (review 2026-10-24: the
  // login path used to never call startPolling, leaving every
  // auth-enabled dashboard a frozen snapshot until a manual reload).
  if (_pollStarted) return;
  _pollStarted = true;
  refresh();
  refreshAdminState();
  // Gate the 5s pollers on tab visibility: a hidden tab's polls are pure
  // server cost (each refresh re-scans stats on the backend, external review
  // F4) with no viewer to show them to (2026-10-23 external review F14). The
  // timers keep ticking (a cheap visibility check each tick) and the poll is
  // simply skipped while hidden; on return, visibilitychange fires an
  // immediate refresh so the data is fresh the moment the tab is shown again.
  setInterval(() => { if (document.visibilityState === 'visible') refresh(); }, 5000);
  // The 5s refresh above already drives loadInspector() through pollRender()
  // while an inspector is open. A second 5s interval that called loadInspector()
  // directly doubled every inspector request (2x / 5s) for no reason — removed.
  let _sparkRt; window.addEventListener('resize', () => { clearTimeout(_sparkRt); _sparkRt = setTimeout(layoutSparklines, 120); });
  document.addEventListener('visibilitychange', () => {
    // M18 (2026-12-10 review): refresh() ALONE — its pollRender() already
    // drives loadInspector() for an open inspector. The extra direct call
    // (the sibling of the removed 2x interval noted above) doubled every
    // inspector fetch on tab-return.
    if (document.visibilityState === 'visible') refresh();
  });
  checkUpdate(false);                    // initial update check
  setInterval(() => checkUpdate(false), 10 * 60 * 1000);  // re-check every 10 min (backend caches 30)
}
