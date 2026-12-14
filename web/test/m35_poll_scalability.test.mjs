// Batch-7 m35 frontend pins — run with:
//   node --test web/test/m35_poll_scalability.test.mjs
// (explicit file: Node 22's --test does not accept a directory argument)
//
// Loads the REAL web/app.js into a Node `vm` context with the same shim
// family as frontend.test.mjs, then exercises the shipped functions:
//  (a) render() caches tag-chips/type-seg/feed innerHTML writes
//  (a2) layoutSparklines skips the read+width pass on an unchanged fleet
//  (b) removeTLSCert re-renders from the server payload (stored port)
//  (c) doLogin re-fires the update check (boot-time one bailed pre-login)
//  (d) cloneSensor has an in-flight busy guard (double-click safe)
// Sabotage (reverting any fix) reds the matching pin.
// History: docs/DECISIONS.md -> m-batch-20261214-m35-pollscalability,
// m-batch-20261214-m35-delete-tls-payload, m-batch-20261214-m35-login-checkupdate.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const APP_JS = fs.readFileSync(path.join(here, '..', 'app.js'), 'utf8');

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

function makeApp(baseFetch) {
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
    window: { addEventListener() {}, devicePixelRatio: 1, innerWidth: 1280 },
    location: { hostname: 'localhost', port: '9299', href: 'http://localhost:9299/', reload() {} },
    navigator: { clipboard: { writeText: async () => {} } },
    localStorage: {
      _m: new Map(),
      getItem(k) { return this._m.has(k) ? this._m.get(k) : null; },
      setItem(k, v) { this._m.set(k, String(v)); },
      removeItem(k) { this._m.delete(k); },
    },
    fetch: baseFetch || (async (url) => {
      if (url === '/api/auth/status') return resp({ enabled: false, authed: false });
      if (url === '/api/sensors') return resp([]);
      if (url.startsWith('/api/events')) return resp([]);
      if (url === '/api/healthz') return resp({ version: '0.0.0-test' });
      if (url.startsWith('/api/update-check')) return resp({ available: false, running: '0.0.0-test' });
      return resp({});
    }),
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
  return {
    doc,
    ctx,
    setFetch(fn) { sandbox.fetch = fn; },
    get(expr) { return vm.runInContext(expr, ctx); },
    set(name, val) { vm.runInContext(`${name} = ${JSON.stringify(val)}`, ctx); },
    fire(type, ev) { (listeners[type] || []).forEach(fn => fn(ev)); },
  };
}

async function settle(n = 8) {
  for (let i = 0; i < n; i++) await new Promise(r => setImmediate(r));
}

// Counting innerHTML setter on a lazily-created element.
function countWrites(app, id) {
  const el = app.doc.getElementById(id);
  let writes = 0;
  Object.defineProperty(el, 'innerHTML', {
    configurable: true,
    get() { return this._h || ''; },
    set(v) { writes++; this._h = v; },
  });
  return { el, count: () => writes };
}

// ---------- (a) render() caches its three innerHTML writes ----------

test('render(): identical state writes tag-chips/type-seg/feed once', async () => {
  const app = makeApp();
  await settle(); // boot's poll-render caches the EMPTY state
  // Change the state once: the first render writes, repeats must not.
  // Two sensors of DIFFERENT types so the type segment has >= 2 tabs
  // (a single-type fleet renders an empty segment — nothing to cache).
  app.set('SENSORS', [
    { id: 's1', name: 's1', type: 'http', state: 'active', status: 'up', tags: ['web'], target: 'https://example.com/', interval: 30, consecutive_failures: 0, last_up: 0, last_change: 0, uptime_pct: 100, notes: '', probe_type: 'http', sort_order: 0, enabled: true },
    { id: 's2', name: 's2', type: 'icmp', state: 'active', status: 'up', tags: [], target: '10.0.0.1', interval: 30, consecutive_failures: 0, last_up: 0, last_change: 0, uptime_pct: 100, notes: '', probe_type: 'icmp', sort_order: 1, enabled: true },
  ]);
  app.set('EVENTS', []); // unchanged from boot: the feed cache must NOT write
  const chips = countWrites(app, 'tag-chips');
  const seg = countWrites(app, 'type-seg');
  const feed = countWrites(app, 'feed');
  app.get('render()');
  app.get('render()');
  app.get('render()');
  assert.equal(chips.count(), 1, `tag-chips innerHTML written ${chips.count()}x across 3 renders (state changed once, then stable) — the cache must write only on change`);
  assert.equal(seg.count(), 1, `type-seg innerHTML written ${seg.count()}x across 3 renders`);
  assert.equal(feed.count(), 0, `feed innerHTML written ${feed.count()}x with unchanged EVENTS — the cache must not rewrite identical markup`);
});

test('render(): a state change rewrites the cached blocks', async () => {
  const app = makeApp();
  await settle();
  app.set('SENSORS', []);
  app.set('EVENTS', []);
  const feed = countWrites(app, 'feed');
  app.set('EVENTS', [{ sensor: 's1', from: 'up', to: 'error', ts: Date.now() }]);
  app.get('render()');
  assert.equal(feed.count(), 1, 'a changed EVENTS list must rewrite the feed — the cache must not freeze stale markup');
  assert.match(feed.el.innerHTML, /s1/, 'the rewritten feed carries the new event');
});

// ---------- (a2) layoutSparklines fleet skip ----------

test('layoutSparklines(): unchanged fleet skips the read+width pass', () => {
  const app = makeApp();
  app.set('SENSORS', [{ id: 's1', type: 'http', state: 'active' }]);
  const bars = Array.from({ length: 60 }, () => ({ style: {}, dataset: { h: '10px' } }));
  const container = { clientWidth: 300, style: {}, querySelectorAll: (sel) => (sel === '.spark-bar' ? bars : []) };
  app.doc.querySelectorAll = (sel) => (sel === '[data-sparkline]' ? [container] : []);
  app.get('globalThis.__gcs = 0; const _origGCS = getComputedStyle; getComputedStyle = (el) => { globalThis.__gcs++; return _origGCS(el); };');
  app.get('layoutSparklines()');
  const first = app.get('__gcs');
  app.get('layoutSparklines()');
  const second = app.get('__gcs');
  assert.ok(first >= 1, `first pass measured ${first} containers — expected at least 1`);
  assert.equal(second, first, `second identical-fleet pass called getComputedStyle ${second - first} more time(s) — the fleet-sig skip is gone (m35)`);
  // A fleet change re-arms the full pass.
  app.set('SENSORS', [{ id: 's1', type: 'http', state: 'active' }, { id: 's2', type: 'http', state: 'active' }]);
  app.get('layoutSparklines()');
  assert.ok(app.get('__gcs') > second, 'a changed SENSORS.length must re-run the read+width pass');
});

// ---------- (b) removeTLSCert re-renders from the server payload ----------

test('removeTLSCert(): the port field keeps the server-stored port', async () => {
  const app = makeApp(async (url, opts) => {
    if (url === '/api/settings/tls' && opts && opts.method === 'DELETE') {
      return resp({ status: 'removed', restarting: false, tls: { enabled: false, port: 8443, http_addr: 'localhost:9299' } });
    }
    return resp({});
  });
  await settle();
  app.doc.getElementById('f-tls-port').value = '9999'; // stale value from a previous render
  await vm.runInContext('removeTLSCert()', app.ctx);
  await settle();
  assert.equal(String(app.doc.getElementById('f-tls-port').value), '8443',
    'the synthetic fallback omitted port and reset the field to 443 — the DELETE payload must carry the stored port (m35)');
});

// ---------- (c) doLogin re-fires the update check ----------

test('doLogin(): the update check runs once the session exists', async () => {
  let updateChecks = 0;
  const app = makeApp(async (url, opts) => {
    if (url === '/api/auth/status') return resp({ enabled: true, authed: false });
    if (url === '/api/auth/login') return resp({ enabled: true, authed: true, is_admin: true });
    if (url.startsWith('/api/update-check')) { updateChecks++; return resp({ available: false, running: '0.0.0-test' }); }
    if (url === '/api/sensors') return resp([]);
    if (url.startsWith('/api/events')) return resp([]);
    if (url === '/api/healthz') return resp({ version: '0.0.0-test' });
    return resp({});
  });
  await settle();
  assert.equal(updateChecks, 0, `boot fired ${updateChecks} update-check request(s) while auth was blocking — checkUpdate must bail pre-login`);
  await vm.runInContext('doLogin("admin", "pw")', app.ctx);
  await settle();
  assert.equal(updateChecks, 1, `post-login update checks = ${updateChecks}, want 1 — doLogin must re-fire the check the boot-time call bailed (m35)`);
});

// ---------- (d) cloneSensor busy guard ----------

test('cloneSensor(): a double-click clones once', async () => {
  let cloneCalls = 0;
  let release;
  const gate = new Promise(r => { release = r; });
  const app = makeApp(async (url, opts) => {
    if (url === '/api/sensors/x/clone') {
      cloneCalls++;
      await gate; // hold the first request in flight
      return resp({ name: 'x2' });
    }
    return resp({});
  });
  await settle();
  const p1 = vm.runInContext('cloneSensor("x")', app.ctx);
  const p2 = vm.runInContext('cloneSensor("x")', app.ctx);
  await new Promise(r => setImmediate(r));
  release();
  await Promise.all([p1, p2]);
  await settle();
  assert.equal(cloneCalls, 1, `concurrent cloneSensor calls fired ${cloneCalls} clone requests — the in-flight guard is gone (m35)`);
});