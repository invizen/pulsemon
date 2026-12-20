// Batch-P M20 frontend regression pins — run with:
//   node --test web/test/m20_frontend_regressions.test.mjs
// (explicit file: Node 22's --test does not accept a directory argument)
//
// Loads the REAL web/app.js into a Node `vm` context with the same shim
// family as m35_poll_scalability.test.mjs, then exercises the shipped
// functions:
//  (a) a maintenance mutation keeps DND windows out of the Settings list
//  (b) showAuthGate clears BOTH window lists
//  (c) layoutSparklines re-applies the cached width to replaced containers
//  (c2) ...and to cards mounted under a cached 0-card signature
// Sabotage (reverting any fix) reds the matching pin.
// History: docs/DECISIONS.md -> dnd-rename-maint-list-filter,
// m-batch-20261214-m35-pollscalability.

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

const MIXED_WINDOWS = {
  windows: [
    { id: 'w1', label: 'maint', enabled: false, purpose: 'maintenance', repeat: 'daily', days: [], start_min: 300, dur_min: 45 },
    { id: 'w2', label: 'dnd-secret', enabled: true, purpose: 'silent', repeat: 'daily', days: [], start_min: 1380, dur_min: 480 },
  ],
};

// ---------- (a) mutation paths keep DND windows out ----------

test('schedToggle(): a mutation response keeps DND windows out of the Settings list', async () => {
  const app = makeApp(async (url, opts) => {
    if (url === '/api/maintenance-windows/w1' && opts && opts.method === 'PATCH') {
      return resp(MIXED_WINDOWS);
    }
    return resp({});
  });
  await settle();
  app.get('schedWindows = [{ id: "w1", label: "maint", enabled: true, purpose: "maintenance", repeat: "daily", days: [], start_min: 300, dur_min: 45 }]');
  await vm.runInContext('schedToggle("w1")', app.ctx);
  await settle();
  const html = app.doc.getElementById('sched-list').innerHTML;
  assert.ok(!html.includes('dnd-secret'),
    `the Settings list leaked a DND window after a toggle — the mutation path must filter purpose !== 'silent' (M20.1)`);
});

test('schedDelete(): a mutation response keeps DND windows out of the Settings list', async () => {
  const app = makeApp(async (url, opts) => {
    if (url === '/api/maintenance-windows/w1' && opts && opts.method === 'DELETE') {
      return resp(MIXED_WINDOWS);
    }
    return resp({});
  });
  await settle();
  app.get('schedWindows = [{ id: "w1", label: "maint", enabled: true, purpose: "maintenance", repeat: "daily", days: [], start_min: 300, dur_min: 45 }]');
  await vm.runInContext('schedDelete("w1")', app.ctx);
  await settle();
  const html = app.doc.getElementById('sched-list').innerHTML;
  assert.ok(!html.includes('dnd-secret'),
    `the Settings list leaked a DND window after a delete — the mutation path must filter purpose !== 'silent' (M20.1)`);
});

test('the maintenance mutations share ONE filtered assignment (M20.1)', () => {
  // loadSchedWindows/schedToggle/schedDelete/schedCreateRun all route
  // through setSchedWindows — the single filtered assignment. An
  // unfiltered `schedWindows = r.windows || []` would leak DND windows.
  // (Call sites end with `;` — the definition itself does not.)
  const n = (APP_JS.match(/setSchedWindows\(r\);/g) || []).length;
  assert.equal(n, 4, `expected 4 setSchedWindows(r); call sites (load/toggle/delete/create), found ${n}`);
  assert.ok(!/schedWindows = r\.windows \|\| \[\]/.test(APP_JS),
    'an unfiltered schedWindows assignment remains (M20.1)');
});

// ---------- (b) showAuthGate clears BOTH lists ----------

test('showAuthGate(): the logout reset clears BOTH window lists (M20.1)', async () => {
  const app = makeApp();
  await settle();
  app.get('silentWindows = [{ id: "w2", label: "dnd-secret", enabled: true, purpose: "silent", repeat: "daily", days: [], start_min: 1380, dur_min: 480 }]');
  app.get('schedWindows = [{ id: "w1", label: "maint", enabled: true, purpose: "maintenance", repeat: "daily", days: [], start_min: 300, dur_min: 45 }]');
  app.get('showAuthGate()');
  assert.equal(app.get('silentWindows.length'), 0,
    `showAuthGate left stale DND windows after the auth reset — the next account would see the previous session's windows (M20.1)`);
  assert.equal(app.get('schedWindows.length'), 0,
    'showAuthGate left stale maintenance windows after the auth reset');
});

// ---------- (c) layoutSparklines skip-pass re-application ----------

test('layoutSparklines(): a replaced container gets the cached width on the skip pass (M20.2)', () => {
  const app = makeApp();
  app.set('SENSORS', [{ id: 's1', type: 'http', state: 'active' }]);
  const mkBars = () => Array.from({ length: 60 }, () => ({ style: {}, dataset: { h: '10px' } }));
  const bars1 = mkBars();
  const c1 = { clientWidth: 300, style: {}, querySelectorAll: (sel) => (sel === '.spark-bar' ? bars1 : []) };
  app.doc.querySelectorAll = (sel) => (sel === '[data-sparkline]' ? [c1] : []);
  app.get('layoutSparklines()'); // full pass: computes + caches the width
  // The 5s poll replaced the card: a FRESH container object with fresh bars
  // (reconcileKeyed's replaceChild), same fleet signature.
  const bars2 = mkBars();
  const c2 = { clientWidth: 300, style: {}, querySelectorAll: (sel) => (sel === '.spark-bar' ? bars2 : []) };
  app.doc.querySelectorAll = (sel) => (sel === '[data-sparkline]' ? [c2] : []);
  app.get('layoutSparklines()'); // skip pass: must re-apply the width
  assert.equal(bars2[0].style.flex, 'none',
    `replaced card bars kept flex-1 on the skip pass — the fleet-sig cache left post-reconcile cards unsnapped (M20.2)`);
  assert.ok(bars2[0].style.width, 'replaced card bars carry no snapped width (M20.2)');
});

test('layoutSparklines(): cards mounted under a cached 0-card signature get the width (M20.2)', () => {
  const app = makeApp();
  app.set('SENSORS', [{ id: 's1', type: 'http', state: 'active' }]);
  app.doc.querySelectorAll = () => []; // sig cached while 0 cards were mounted (table view)
  app.get('layoutSparklines()');
  const bars = Array.from({ length: 60 }, () => ({ style: {}, dataset: { h: '10px' } }));
  const container = { clientWidth: 300, style: {}, querySelectorAll: (sel) => (sel === '.spark-bar' ? bars : []) };
  app.doc.querySelectorAll = (sel) => (sel === '[data-sparkline]' ? [container] : []);
  app.doc.querySelector = (sel) => (sel === '[data-sparkline]' ? container : null);
  app.get('layoutSparklines()');
  assert.equal(bars[0].style.flex, 'none',
    'cards mounted under a cached 0-card signature stayed unsnapped (M20.2)');
  assert.ok(bars[0].style.width, 'cards mounted under a cached 0-card signature carry no snapped width (M20.2)');
});