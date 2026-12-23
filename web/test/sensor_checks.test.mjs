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
  // dns_type must offer exactly A / AAAA / TXT.
  const sel = INDEX_HTML.slice(INDEX_HTML.indexOf('id="f-dns-type"'), INDEX_HTML.indexOf('id="f-dns-type"') + 400);
  for (const t of ['A', 'AAAA', 'TXT']) assert.ok(sel.includes(`value="${t}"`), `f-dns-type must offer ${t}`);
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
