// Sensor-type segmented-control regression pins (agy review 2026-12-05) —
// run with:
//   node --test web/test/type_seg.test.mjs
// (explicit file: Node 22's --test does not accept a directory argument)
//
// These pins load the REAL web/app.js into a Node `vm` context with the
// same minimal DOM shim as frontend.test.mjs, then exercise the shipped
// type-seg code. Sabotage (reverting a fix) makes the matching pin fail.
// History: docs/DECISIONS.md → type-seg-agy-batch
//
// Shim notes (identical to frontend.test.mjs):
//  - Elements are lazily created by document.getElementById (the same
//    instance the app sees).
//  - setInterval/setTimeout are NO-OPS: the poll loops are not under test.
//  - Top-level `let` bindings (SENSORS, typeFilter) are read/written via
//    vm.runInContext expressions, not sandbox properties.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const APP_JS = fs.readFileSync(path.join(here, '..', 'app.js'), 'utf8');
const INDEX_HTML = fs.readFileSync(path.join(here, '..', 'index.html'), 'utf8');
const TW_CSS = fs.readFileSync(path.join(here, '..', 'vendor', 'tailwind.css'), 'utf8');
const STYLES_CSS = fs.readFileSync(path.join(here, '..', 'styles.css'), 'utf8');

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
    // Base responses cover boot()'s startup fetches; tests override.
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
  // Let boot()'s async startup chain settle against the base fetch.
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

// --- CSS-defined check -----------------------------------------------------
// The dashboard ships a PRECOMPILED vendor/tailwind.css (make css); a class
// that exists only in app.js source renders unstyled. Minified Tailwind
// escapes selector specials — .gap-1\.5, .text-\[11px\], .bg-bad\/10 — so
// the lookup must search for the ESCAPED selector, not the raw token.
const SPECIAL = new Set(['.', '[', ']', '/', '(', ')', ',', ':', '%', '!']);
function reEsc(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }
function cssDefined(tok) {
  const sel = '.' + [...tok].map(c => (SPECIAL.has(c) ? '\\' + c : c)).join('');
  const re = new RegExp(reEsc(sel) + '(?![a-z0-9_-])');
  return re.test(TW_CSS) || re.test(STYLES_CSS);
}

function classTokens(html) {
  const out = new Set();
  for (const m of html.matchAll(/class="([^"]*)"/g)) {
    for (const t of m[1].split(/\s+/)) if (t) out.add(t);
  }
  return [...out];
}

// Sensor seed shape proven to survive cardHtml (conn_banner.test.mjs pattern).
const SENSOR = (id, type) => ({
  id, name: id,
  target: type === 'icmp' ? '127.0.0.1' : 'https://x.lan/',
  type, state: 'active', tags: [],
});

// ---------- agy#1: type-seg count classes must exist in the compiled CSS --
test('type-seg emits only classes defined in the compiled CSS', async () => {
  const app = await makeApp();
  // 3 sensors, 2 types → tabs.length 2 → the control renders (not hidden).
  app.set('SENSORS', [SENSOR('a', 'icmp'), SENSOR('b', 'icmp'), SENSOR('c', 'http')]);
  app.set('typeFilter', 'all');
  app.get('render()');
  const seg = app.doc.getElementById('type-seg');
  assert.ok(seg.innerHTML.includes('opacity-'), 'type-seg must render its count spans (non-vacuous)');
  assert.ok(classTokens(seg.innerHTML).length >= 6, 'type-seg must emit a full button set (non-vacuous)');
  // The exact defect: opacity-60 is NOT in the precompiled tailwind.css
  // (only -50 and -70 are), so counts rendered at 100% opacity.
  assert.ok(!seg.innerHTML.includes('opacity-60'),
    'opacity-60 is not compiled into vendor/tailwind.css — counts would render unstyled');
  const missing = classTokens(seg.innerHTML).filter(t => !cssDefined(t));
  assert.deepEqual(missing, [], 'type-seg emits classes missing from vendor/tailwind.css + styles.css');
  // Positive controls: the scan resolves classes the control genuinely uses.
  assert.ok(cssDefined('bg-surface-950'), 'scan sanity: container class must resolve');
  assert.ok(cssDefined('opacity-70'), 'scan sanity: the count class must resolve');
  assert.ok(!cssDefined('opacity-60'), 'scan sanity: the dead class must NOT resolve');
});