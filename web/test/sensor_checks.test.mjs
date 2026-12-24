// HTTP status/content checks + DNS sensor form pins — run with:
//   node --test web/test/sensor_checks.test.mjs
// (explicit file: Node 22's --test does not accept a directory argument)
//
// Pins the real web/app.js + web/index.html in a Node `vm` sandbox (same
// harness shape as type_seg.test.mjs):
//  - the type select gains a dns option and the check sections toggle with
//    the type (http checks for http, dns query fields for dns);
//  - openSensorModal populates / clears the check fields on edit / new;
//  - submitSensorRun sends the active type's checks and '' for the other
//    type's, so a type switch clears stale checks instead of 400ing.
// History: docs/DECISIONS.md → http-status-content-checks, dns-sensor

import { test } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const APP_JS = fs.readFileSync(path.join(here, '..', 'app.js'), 'utf8');
const INDEX_HTML = fs.readFileSync(path.join(here, '..', 'index.html'), 'utf8');
const STYLES_CSS = fs.readFileSync(path.join(here, '..', 'styles.css'), 'utf8');
const TAILWIND_CSS = fs.readFileSync(path.join(here, '..', 'vendor', 'tailwind.css'), 'utf8');
const README = fs.readFileSync(path.join(here, '..', '..', 'README.md'), 'utf8');

const resp = (obj, status = 200) => ({
  ok: status >= 200 && status < 300,
  status,
  statusText: 'OK',
  json: async () => obj,
});

function makeClassList() {
  const s = new Set();
  return {
    add: (...cs) => cs.forEach(c => s.add(c)),
    remove: (...cs) => cs.forEach(c => s.delete(c)),
    toggle(c, force) {
      const on = force === undefined ? !s.has(c) : !!force;
      if (on) s.add(c); else s.delete(c);
      return on;
    },
    contains: (c) => s.has(c),
  };
}

function makeEl(id) {
  return {
    id, value: '', textContent: '', innerHTML: '', className: '',
    placeholder: '', title: '', disabled: false, clientWidth: 0,
    files: [], options: [],
    style: {}, dataset: {}, classList: makeClassList(),
    addEventListener() {}, removeEventListener() {},
    appendChild() {}, remove() {}, focus() {}, click() {},
    querySelector() { return null; }, querySelectorAll() { return []; },
    closest() { return null; },
  };
}

async function makeApp() {
  const els = new Map();
  const listeners = {};
  const doc = {
    getElementById(id) { if (!els.has(id)) els.set(id, makeEl(id)); return els.get(id); },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    createElement(tag) { return makeEl('dyn-' + tag); },
    addEventListener(type, fn) { (listeners[type] ||= []).push(fn); },
    visibilityState: 'visible',
    documentElement: makeEl('html'),
    body: makeEl('body'),
  };
  const sandbox = {
    console,
    document: doc,
    window: { addEventListener() {}, devicePixelRatio: 1 },
    location: { hostname: 'localhost', port: '9299', href: 'http://localhost:9299/', reload() {} },
    navigator: { clipboard: { writeText: async () => {} } },
    localStorage: {
      _m: new Map(),
      getItem(k) { return this._m.has(k) ? this._m.get(k) : null; },
      setItem(k, v) { this._m.set(k, String(v)); },
      removeItem(k) { this._m.delete(k); },
    },
    fetch: async (url) => {
      if (url === '/api/auth/status') return resp({ enabled: false, authed: false });
      if (url === '/api/sensors') return resp([]);
      if (url.startsWith('/api/events')) return resp([]);
      if (url === '/api/healthz') return resp({ version: '0.0.0-test' });
      if (url.startsWith('/api/update-check')) return resp({ available: false, running: '0.0.0-test' });
      return resp({});
    },
    setInterval: () => 0,
    setTimeout: () => 0,
    clearInterval() {},
    clearTimeout() {},
    getComputedStyle: () => ({ paddingLeft: '0px', paddingRight: '0px' }),
    confirm: () => false,
    alert() {},
  };
  const ctx = vm.createContext(sandbox);
  vm.runInContext(APP_JS, ctx, { filename: 'app.js' });
  for (let i = 0; i < 8; i++) await new Promise(r => setImmediate(r));
  return {
    doc,
    ctx,
    setFetch(fn) { sandbox.fetch = fn; },
    get(expr) { return vm.runInContext(expr, ctx); },
    set(name, val) { vm.runInContext(`${name} = ${JSON.stringify(val)}`, ctx); },
    fire(type, ev) { (listeners[type] || []).forEach(fn => fn(ev)); },
  };
}

test('index.html: dns option + all seven check fields present', () => {
  assert.match(INDEX_HTML, /<option value="dns">/, 'type select must offer dns');
  for (const id of ['f-http-checks', 'f-dns-checks', 'f-expected-statuses', 'f-body-contains',
    'f-body-not-contains', 'f-dns-server', 'f-dns-name', 'f-dns-type', 'f-dns-expected']) {
    assert.ok(INDEX_HTML.includes(`id="${id}"`), `#${id} must exist in the sensor form`);
  }
  // The type hint must wrap, never clip: the http hint is longer than the
  // row beside the select, and `truncate` cut it off mid-sentence.
  const hintTag = INDEX_HTML.slice(INDEX_HTML.indexOf('id="f-type-hint"') - 120, INDEX_HTML.indexOf('id="f-type-hint"') + 80);
  assert.ok(!hintTag.includes('truncate'), 'f-type-hint must not truncate — long hints wrap');
  assert.ok(hintTag.includes('flex-1') && hintTag.includes('min-w-0'),
    'f-type-hint must shrink/wrap within the flex row (flex-1 min-w-0)');
  assert.ok(APP_JS.includes('GETs URL — up on 2xx or custom checks'),
    'http hint must be concise enough for one line beside the select');
  assert.ok(!APP_JS.includes('expected-statuses / body checks'),
    'the old over-long http hint must stay gone — it clipped mid-sentence');

  // dns_type must offer exactly A / AAAA / TXT.
  const sel = INDEX_HTML.slice(INDEX_HTML.indexOf('id="f-dns-type"'), INDEX_HTML.indexOf('id="f-dns-type"') + 400);
  for (const t of ['A', 'AAAA', 'TXT']) assert.ok(sel.includes(`value="${t}"`), `f-dns-type must offer ${t}`);
});

test('dns form: Record type has a helper line (levels inputs) + placeholders are faint', () => {
  // Record type sits next to Answer must contain in the 2-col grid; both
  // labels need the same helper-line structure or their inputs sit at
  // different heights. The helper must live inside the label, before the select.
  const helperIdx = INDEX_HTML.indexOf('A = IPv4 · AAAA = IPv6 · TXT = text');
  const selIdx = INDEX_HTML.indexOf('id="f-dns-type"');
  assert.ok(helperIdx > 0, 'Record type helper text must exist');
  assert.ok(helperIdx < selIdx, 'Record type helper must precede the f-dns-type select');
  assert.ok(INDEX_HTML.slice(INDEX_HTML.lastIndexOf('Record type', helperIdx), selIdx).includes('text-slate-500'),
    'Record type helper must use the same faint helper styling as the other DNS fields');
  // Empty-field / example text: global faint placeholder rule, theme-aware.
  assert.match(STYLES_CSS, /input::placeholder, textarea::placeholder \{ color: #475569/,
    'dark placeholders must be faint slate-600, not the bright preflight default');
  assert.match(STYLES_CSS, /\.light input::placeholder, \.light textarea::placeholder \{ color: #94a3b8/,
    'light-theme placeholders must stay faint too');
});

test('onFormTypeChange toggles the check sections per type', async () => {
  const app = await makeApp();
  const httpSec = () => app.doc.getElementById('f-http-checks').classList.contains('hidden');
  const dnsSec = () => app.doc.getElementById('f-dns-checks').classList.contains('hidden');
  const targetRow = () => app.doc.getElementById('f-target-row').classList.contains('hidden');

  app.doc.getElementById('f-type').value = 'http';
  app.get('onFormTypeChange()');
  assert.equal(httpSec(), false, 'http: http checks visible');
  assert.equal(dnsSec(), true, 'http: dns checks hidden');
  assert.equal(targetRow(), false, 'http: Target row visible');
  assert.equal(app.doc.getElementById('f-target').required, true, 'http: Target required');

  app.doc.getElementById('f-type').value = 'dns';
  app.get('onFormTypeChange()');
  assert.equal(httpSec(), true, 'dns: http checks hidden');
  assert.equal(dnsSec(), false, 'dns: dns checks visible');
  assert.equal(targetRow(), true, 'dns: Target row hidden — dns_* fields define the probe');
  assert.equal(app.doc.getElementById('f-target').required, false,
    'dns: hidden Target must not block submission via HTML5 required');
  assert.match(app.doc.getElementById('f-type-hint').textContent, /resolver/i,
    'dns: type hint must say what a DNS probe does');

  app.doc.getElementById('f-type').value = 'icmp';
  app.get('onFormTypeChange()');
  assert.equal(httpSec(), true, 'icmp: http checks hidden');
  assert.equal(dnsSec(), true, 'icmp: dns checks hidden');
  assert.equal(targetRow(), false, 'icmp: Target row visible');
  assert.equal(app.doc.getElementById('f-target').required, true, 'icmp: Target required');
});

test('openSensorModal populates check fields on edit, clears on new', async () => {
  const app = await makeApp();
  app.set('SENSORS', [{
    id: 'd1', name: 'zendns-a', target: 'zendns', type: 'dns', state: 'paused', tags: [],
    interval_s: 60, timeout_ms: 1000, loss_warn: 25, down_after: 2, spike_mult: 5,
    expected_statuses: '', body_contains: '', body_not_contains: '',
    dns_server: '192.168.1.7', dns_name: 'example.com', dns_type: 'AAAA', dns_expected: '2001:db8::1',
  }]);
  app.get("openSensorModal('d1')");
  assert.equal(app.doc.getElementById('f-type').value, 'dns', 'edit: type restored to dns');
  assert.equal(app.doc.getElementById('f-dns-server').value, '192.168.1.7');
  assert.equal(app.doc.getElementById('f-dns-name').value, 'example.com');
  assert.equal(app.doc.getElementById('f-dns-type').value, 'AAAA');
  assert.equal(app.doc.getElementById('f-dns-expected').value, '2001:db8::1');

  app.get('openSensorModal()');
  assert.equal(app.doc.getElementById('f-type').value, 'http', 'new: defaults to http');
  for (const id of ['f-expected-statuses', 'f-body-contains', 'f-body-not-contains',
    'f-dns-server', 'f-dns-name', 'f-dns-expected']) {
    assert.equal(app.doc.getElementById(id).value, '', `new: ${id} must be cleared`);
  }
});

async function captureSubmit(app, fields) {
  let captured = null;
  app.setFetch(async (url, opts) => {
    if (url === '/api/sensors' && opts && opts.method === 'POST') {
      captured = JSON.parse(opts.body);
      return resp({});
    }
    if (url === '/api/auth/status') return resp({ enabled: false, authed: false });
    if (url === '/api/sensors') return resp([]);
    if (url.startsWith('/api/events')) return resp([]);
    if (url === '/api/healthz') return resp({ version: '0.0.0-test' });
    if (url.startsWith('/api/update-check')) return resp({ available: false, running: '0.0.0-test' });
    return resp({});
  });
  for (const [id, v] of Object.entries(fields)) app.doc.getElementById(id).value = v;
  await app.get('submitSensorRun({ preventDefault() {} })');
  return captured;
}

test('submit sends the active type\'s checks and clears the other type\'s', async () => {
  const app = await makeApp();
  const base = { 'f-id': '', 'f-name': 'zendns-a', 'f-target': 'zendns', 'f-interval': '60',
    'f-timeout': '1000', 'f-loss': '25', 'f-down': '2', 'f-spike': '5' };

  let body = await captureSubmit(app, { ...base, 'f-type': 'dns', 'f-target': 'stale-label',
    'f-dns-server': '192.168.1.7', 'f-dns-name': 'example.com', 'f-dns-type': 'TXT',
    'f-dns-expected': 'v=spf1', 'f-body-contains': 'stale' });
  assert.equal(body.type, 'dns');
  assert.equal(body.target, '192.168.1.7',
    'dns save derives target from dns_server (Target row is hidden for dns)');
  assert.equal(body.dns_server, '192.168.1.7');
  assert.equal(body.dns_name, 'example.com');
  assert.equal(body.dns_type, 'TXT');
  assert.equal(body.dns_expected, 'v=spf1');
  assert.equal(body.body_contains, '', 'dns save must clear stale http checks');
  assert.equal(body.expected_statuses, '', 'dns save must clear stale http checks');

  body = await captureSubmit(app, { ...base, 'f-type': 'http',
    'f-target': 'https://example.com/health', 'f-expected-statuses': '200,204',
    'f-body-contains': 'ok', 'f-body-not-contains': 'error', 'f-dns-server': 'stale' });
  assert.equal(body.type, 'http');
  assert.equal(body.expected_statuses, '200,204');
  assert.equal(body.body_contains, 'ok');
  assert.equal(body.body_not_contains, 'error');
  assert.equal(body.dns_server, '', 'http save must clear stale dns fields');
});

// --- QA batch 2026-12-24: findings 1.1-1.7 (all verified real) ---

test('QA 1.7: submit flushes a typed-but-uncommitted tag from f-tagnew', async () => {
  const app = await makeApp();
  const base = { 'f-id': '', 'f-name': 'tag-flush', 'f-target': 'zendns', 'f-type': 'icmp',
    'f-interval': '60', 'f-timeout': '1000', 'f-loss': '25', 'f-down': '2', 'f-spike': '5' };
  const body = await captureSubmit(app, { ...base, 'f-tagnew': '  net01  ' });
  assert.ok(body.tags.includes('net01'),
    'a tag typed but not Enter-committed must be flushed on Save Sensor, got ' + JSON.stringify(body.tags));
  const body2 = await captureSubmit(app, { ...base, 'f-name': 'tag-flush-2', 'f-tagnew': 'net01' });
  assert.equal(body2.tags.filter(t => t === 'net01').length, 1,
    'flushing must dedupe against already-committed tags');
});

test('QA 1.6: applyAdminVisibility must not un-hide the update pill', () => {
  const fn = APP_JS.slice(APP_JS.indexOf('function applyAdminVisibility'), APP_JS.indexOf('function refreshAdminState'));
  const loopLine = fn.split('\n').find(l => l.includes('for (const id of')) || '';
  assert.ok(!loopLine.includes('update-pill'),
    'update-pill visibility belongs to checkUpdate() alone — the loop re-showed it for admins regardless of update state');
  const cu = APP_JS.slice(APP_JS.indexOf('function checkUpdate'), APP_JS.indexOf('function checkUpdate') + 1200);
  assert.ok(cu.includes('available'), 'checkUpdate still gates the pill on availability');
});

test('QA 1.4: header account menu gives every signed-in user sign-out + password change', () => {
  assert.ok(INDEX_HTML.includes('id="account-menu"'), 'header account menu must exist');
  assert.ok(INDEX_HTML.includes('data-act="openChangePasswordDialog"'), 'menu needs a Change Password action');
  assert.ok(INDEX_HTML.includes('data-act="logoutAuth"'), 'menu needs a Sign Out action');
  assert.ok(APP_JS.includes('function updateAccountMenu'), 'account menu visibility must be driven from authState');
});

test('QA 1.3: saved webhooks show the masked URL as placeholder and toast the result', () => {
  const rpl = APP_JS.slice(APP_JS.indexOf('function renderProviderList'), APP_JS.indexOf('function renderProviderList') + 5000);
  assert.ok(rpl.includes("placeholder=\"${masked ? esc(p.url)"), 'masked URL must surface as placeholder, not a blank field');
  const save = APP_JS.slice(APP_JS.indexOf('async function saveAlertsRun'), APP_JS.indexOf('async function saveAlertsRun') + 3000);
  assert.ok(save.includes('toast('), 'save result must toast — #alert-msg sits below the fold');
  assert.ok(!save.includes("setMsg('alerts saved'"), 'save must not rely on the off-screen #alert-msg');
  const testFn = APP_JS.slice(APP_JS.indexOf('async function testWebhook'), APP_JS.indexOf('async function testWebhook') + 600);
  assert.ok(testFn.includes('toast('), 'test results must toast, not hide in #alert-msg');
});

test('QA 1.1: setup-mode 403 routes to the create-account form, not the outage banner', () => {
  assert.ok(APP_JS.includes('e.setup = true'), 'api() must tag the setup-mode 403');
  const refresh = APP_JS.slice(APP_JS.indexOf('async function refresh'), APP_JS.indexOf('async function refresh') + 4200);
  assert.ok(refresh.includes('err.setup'), 'refresh() must special-case the setup 403');
  assert.ok(refresh.includes('openFirstAccountDialog'), 'setup must offer the first-account form');
  assert.ok(README.includes('create your admin account first'), 'README Quick start must say accounts come first');
});

test('QA 1.2: sensor modal scrolls on short screens and the compiled CSS has the utilities', () => {
  const modal = INDEX_HTML.slice(INDEX_HTML.indexOf('id="modal-backdrop"'), INDEX_HTML.indexOf('id="modal-backdrop"') + 900);
  assert.ok(modal.includes('max-h-[90vh]'), 'sensor modal inner panel needs the Settings-style height cap');
  const formTag = INDEX_HTML.slice(INDEX_HTML.indexOf('id="sensor-form"') - 10, INDEX_HTML.indexOf('id="sensor-form"') + 160);
  assert.ok(formTag.includes('overflow-y-auto'), 'sensor form must scroll inside the capped panel');
  assert.ok(TAILWIND_CSS.includes('sm\\:grid-cols-3'), 'compiled CSS must include sm:grid-cols-3 (3-col check rows)');
  assert.ok(TAILWIND_CSS.includes('.line-through'), 'compiled CSS must include line-through (disabled schedule windows)');
});

test('QA2 labels: 2.1-2.3 field names say what they mean', () => {
  for (const s of ['Error after', 'consecutive fails', 'Warn at loss (%)', 'last 8 checks',
    'Highlight slow', 'Last 20 checks', 'Loss (last 60 checks)', 'Repeat alert every (min)',
    '0 = once', 'Check my own connection first', 'id="f-target-label"']) {
    assert.ok(INDEX_HTML.includes(s), 'index.html must include: ' + s);
  }
  for (const s of ['Down After', 'Warn Loss (%)', '>Spike ×', 'Trend (1h)', 'Loss (60p)', 'Re-Alert Interval', 'Gateway canary', '&quot;ok&quot;']) {
    assert.ok(!INDEX_HTML.includes(s), 'index.html must not keep old label: ' + s);
  }
  assert.ok(INDEX_HTML.includes('placeholder="e.g. ok"'), 'body-contains example must not quote ok — quotes match literally');
  // All five tuning labels carry a helper line so their inputs sit level.
  for (const s of ['Interval (s) <span', 'Timeout (ms) <span', 'Warn at loss (%) <span', 'Error after <span', 'Highlight slow <span']) {
    assert.ok(INDEX_HTML.includes(s), 'tuning label must have a helper line: ' + s);
  }
  // All five tuning fields sit in one row (5 cols) inside a slightly
  // widened modal; the labels are short enough not to wrap.
  assert.ok(INDEX_HTML.includes('grid-cols-2 sm:grid-cols-5'), 'tuning row must use 5 columns');
  const modal = INDEX_HTML.slice(INDEX_HTML.indexOf('id="modal-backdrop"'), INDEX_HTML.indexOf('id="modal-backdrop"') + 300);
  assert.ok(modal.includes('max-w-[720px]'), 'sensor modal must be max-w-[720px]');
});

test('QA2 target label follows the sensor type', async () => {
  const app = await makeApp();
  const label = () => app.doc.getElementById('f-target-label').textContent;
  app.doc.getElementById('f-type').value = 'http';
  app.get('onFormTypeChange()');
  assert.equal(label(), 'URL');
  app.doc.getElementById('f-type').value = 'tcp';
  app.get('onFormTypeChange()');
  assert.equal(label(), 'Host and port');
  app.doc.getElementById('f-type').value = 'icmp';
  app.get('onFormTypeChange()');
  assert.equal(label(), 'Hostname or IPv4 address');
});

test('QA2 telegram takes a bot token and builds the endpoint', () => {
  const save = APP_JS.slice(APP_JS.indexOf('async function saveAlertsRun'), APP_JS.indexOf('async function saveAlertsRun') + 3000);
  assert.ok(save.includes("api.telegram.org/bot' + url + '/sendMessage'"), 'telegram save must build the endpoint from a bare token');
  assert.ok(APP_JS.includes("'Bot token'"), 'telegram field placeholder must ask for a Bot token');
  assert.ok(!APP_JS.includes('Bot endpoint ('), 'the build-your-own-URL placeholder must stay gone');
});

test('QA2 terminology: one word per thing in user-facing copy', () => {
  assert.ok(APP_JS.includes('Run check now'), 'manual re-check button must say Run check now');
  assert.ok(APP_JS.includes("'check: '"), 'manual check toast must use check:');
  assert.ok(!APP_JS.includes('title="Pulse Now"'), 'Pulse Now must be gone');
  assert.ok(!APP_JS.includes("'pulse: "), 'pulse: toast prefix must be gone');
  assert.ok(!APP_JS.includes('no pings are happening'), 'banner must say no checks are happening');
});
test('QA3+4 usability & accessibility', () => {
  // 3.1 new sensors start paused — say so
  assert.ok(APP_JS.includes('sensor created — paused; press Resume to start'), 'create toast must state the sensor starts paused');
  // 3.2 dashboard maintenance banner
  assert.ok(INDEX_HTML.includes('id="maint-banner-main"'), 'dashboard needs a maintenance banner');
  assert.ok(INDEX_HTML.includes('id="maint-resume-btn"'), 'banner needs a Resume button');
  assert.ok(INDEX_HTML.includes('id="maint-banner-text"'), 'banner text must be updatable from live counts');
  assert.ok(APP_JS.includes("pausedN + ' of ' + SENSORS.length"), 'banner must count paused sensors instead of claiming all are paused');
  // 3.3 enabling without a URL is blocked client-side
  const tp = APP_JS.slice(APP_JS.indexOf('async function toggleProvider'), APP_JS.indexOf('async function toggleProvider') + 1200);
  assert.ok(tp.includes('add a URL first'), 'toggleProvider must refuse enabling without a URL');
  // 3.4 tag row scroll affordance
  assert.ok(INDEX_HTML.includes('bg-gradient-to-l'), 'tag row needs a fade/arrow hint that it scrolls');
  // 3.5 header fits phones
  assert.ok(INDEX_HTML.includes('brand-mark hidden sm:block'), 'header brand mark must hide on small screens');
  assert.ok(INDEX_HTML.includes('hidden sm:inline-block text-[11px]'), 'version pill must hide on small screens');
  // 3.6 Add User inputs must not blow out the flex row
  for (const id of ['auth-new-current', 'auth-new-username', 'auth-new-password']) {
    const tag = INDEX_HTML.slice(INDEX_HTML.indexOf('id="' + id + '"'), INDEX_HTML.indexOf('id="' + id + '"') + 220);
    assert.ok(tag.includes('min-w-0'), '#' + id + ' needs min-w-0');
  }
  // 4.1 keyboard-openable sensor details
  assert.ok(APP_JS.includes('tabindex="0" role="button"'), 'sensor details targets must be focusable buttons');
  assert.ok(APP_JS.includes("dataset.act === 'openInspector'"), 'Enter/Space must open sensor details');
  // 4.2 focus trap
  assert.ok(APP_JS.includes('Focus trap'), 'modals must trap Tab focus');
  // 4.3 accessible names
  for (const s of ['aria-label="Close sensor form"', 'aria-label="Close settings"', 'aria-label="Close alerts"',
    'aria-label="Close sensor details"', 'aria-label="Sort sensors"', 'aria-label="Alert routing"',
    'aria-label="Repeat alert every (minutes)"', 'aria-label="HTTPS port"',
    'aria-label="Certificate file (.pem)"', 'aria-label="Private key file (.pem)"']) {
    assert.ok(INDEX_HTML.includes(s), 'missing: ' + s);
  }
  assert.ok(APP_JS.includes('aria-label="SMTP TLS mode"'), 'SMTP TLS select needs an accessible name');
  // 4.4 contrast
  assert.ok(STYLES_CSS.includes('--okc: 4 120 87'), 'light ok must be darkened to 4.5:1+');
  assert.ok(STYLES_CSS.includes('--warnc: 180 83 9'), 'light warn must be darkened to 4.5:1+');
  assert.ok(STYLES_CSS.includes('.text-slate-500 { color: #7d8ca3; }'), 'dark muted text must be brightened to 4.5:1+');
});

test('QA 1.5 (UI): cards and inspector show the failure reason; stale RTT is labelled', () => {
  assert.ok(APP_JS.includes('s.last_error'), 'card must render the server-provided last_error');
  assert.ok(APP_JS.includes("'last good'"), 'error cards must label the stale RTT as last good');
  assert.ok(APP_JS.includes("id=\"insp-err\"") || INDEX_HTML.includes('id="insp-err"'), 'inspector needs a last-error slot');
});
