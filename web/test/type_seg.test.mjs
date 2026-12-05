// agy review batch (2026-12-05) regression pins — type-seg + toolbar +
// build-config — run with:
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

// ---------- agy#2: empty-fleet render must not clobber the saved type ----
test('empty-fleet render does not clobber the persisted pulsemon_type', async () => {
  const app = await makeApp();
  // The exact agy#2 chain: session expires -> showAuthGate() sets
  // SENSORS=[] and calls render(). tabs is then [], and the dead-segment
  // fallback used to fire on the empty fleet and reset storage to 'all'.
  app.set('SENSORS', []);
  app.set('typeFilter', 'tcp');
  app.get(`localStorage.setItem('pulsemon_type', 'tcp')`);
  app.get('render()');
  assert.equal(app.get(`localStorage.getItem('pulsemon_type')`), 'tcp',
    'empty-fleet render() overwrote the persisted type filter back to all');
  assert.equal(app.get('typeFilter'), 'tcp',
    'in-memory typeFilter must survive the auth-gate render');
  // Positive control: the ORIGINAL reset behavior still works once a fleet
  // is loaded — a persisted type absent from the fleet must fall back to all.
  app.set('SENSORS', [SENSOR('a', 'icmp')]);
  app.get('render()');
  assert.equal(app.get('typeFilter'), 'all',
    'dead-segment fallback broken: a type absent from the loaded fleet must reset');
  assert.equal(app.get(`localStorage.getItem('pulsemon_type')`), 'all',
    'dead-segment fallback must also persist the reset');
});

// ---------- agy#3: toolbar wraps on narrow viewports, tag strip shrinks --
test('toolbar controls wrap and the tag strip can shrink (agy#3)', () => {
  // #tag-chips: flex-1 WITHOUT min-w-0 lets a long tag list push the
  // right-hand controls instead of scrolling inside the strip (flex
  // min-width:auto). The class must be on the element AND compiled.
  const chips = INDEX_HTML.match(/<div id="tag-chips" class="([^"]*)"/);
  assert.ok(chips, '#tag-chips must exist');
  const chipsCls = chips[1].split(/\s+/);
  assert.ok(chipsCls.includes('min-w-0'),
    '#tag-chips needs min-w-0 so flex-1 can shrink below content width');
  // Right-hand controls wrapper = the nearest <div class="..."> before
  // #type-seg. It carries #type-seg + SORT + the view toggles; without
  // flex-wrap the three controls cannot wrap below ~550px.
  const segIdx = INDEX_HTML.indexOf('<div id="type-seg"');
  assert.ok(segIdx > 0, 'type-seg must exist');
  const wrapMatch = [...INDEX_HTML.slice(0, segIdx).matchAll(/<div class="([^"]*)"/g)].pop();
  assert.ok(wrapMatch, 'right-hand wrapper div must exist');
  const wrapCls = wrapMatch[1].split(/\s+/);
  assert.ok(wrapCls.includes('flex-wrap'),
    'toolbar controls wrapper needs flex-wrap for narrow viewports');
  // agy suggested `flex-wrap sm:flex-nowrap` — sm:flex-nowrap is NOT
  // compiled into vendor/tailwind.css, so plain flex-wrap is the fix
  // (on wide screens everything fits one line and wrapping never kicks
  // in). Every token on both elements must resolve in the shipped CSS —
  // the agy#1 lesson: a source-only class renders unstyled.
  for (const t of [...chipsCls, ...wrapCls]) {
    assert.ok(cssDefined(t), `toolbar class not compiled into the shipped CSS: ${t}`);
  }
});

// ---------- agy#4: scrollbar-none must actually be defined ---------------
test('scrollbar-none is defined in styles.css (agy#4)', () => {
  // The class is used on #tag-chips and #type-seg but was never defined in
  // either stylesheet — the 6px custom scrollbar showed through on overflow.
  assert.ok(/\.scrollbar-none\s*\{[^}]*scrollbar-width:\s*none/.test(STYLES_CSS),
    '.scrollbar-none must set scrollbar-width:none in styles.css');
  assert.ok(/\.scrollbar-none::-webkit-scrollbar\s*\{[^}]*display:\s*none/.test(STYLES_CSS),
    '.scrollbar-none must hide the webkit scrollbar track');
  // Non-vacuous: both usage sites still reference the class.
  assert.ok(INDEX_HTML.includes('scrollbar-none'), '#tag-chips still uses scrollbar-none');
  assert.ok(APP_JS.includes('scrollbar-none'), '#type-seg still uses scrollbar-none');
});

// ---------- agy#5: seg buttons expose aria-pressed -----------------------
test('type-seg buttons expose aria-pressed matching the selection', async () => {
  const app = await makeApp();
  app.set('SENSORS', [SENSOR('a', 'icmp'), SENSOR('b', 'icmp'), SENSOR('c', 'http')]);
  app.set('typeFilter', 'all');
  app.get('render()');
  const buttons = (html) => [...html.matchAll(/<button[^>]*>[\s\S]*?<\/button>/g)].map(m => m[0]);
  let btns = buttons(app.doc.getElementById('type-seg').innerHTML);
  assert.ok(btns.length >= 2, 'non-vacuous: control must render ALL + one segment');
  for (const b of btns) {
    assert.match(b, /aria-pressed="(true|false)"/,
      'every type-seg button must carry aria-pressed');
  }
  let pressed = btns.filter(b => /aria-pressed="true"/.test(b));
  assert.equal(pressed.length, 1, 'exactly one segment may be pressed');
  assert.match(pressed[0], /ALL/, 'typeFilter=all -> the ALL segment is pressed');
  // Select HTTP -> the pressed state must move with the filter.
  app.set('typeFilter', 'http');
  app.get('render()');
  btns = buttons(app.doc.getElementById('type-seg').innerHTML);
  pressed = btns.filter(b => /aria-pressed="true"/.test(b));
  assert.equal(pressed.length, 1, 'exactly one segment pressed after setType');
  assert.match(pressed[0], /HTTP/, 'typeFilter=http -> the HTTP segment is pressed');
});

// ---------- agy#6 (self-found): make css content globs must resolve ------
test('tailwind config content globs resolve to real files (make css is not blind)', async () => {
  // frontend/tailwind.config.js moved out of web/ in 9d8413c but its content
  // globs still pointed at frontend/index.html + frontend/app.js — neither
  // exists — so `make css` scanned NOTHING and would have written a
  // nearly-unstyled stylesheet over the shipped one.
  const { createRequire } = await import('node:module');
  const req = createRequire(import.meta.url);
  const cfg = req(path.join(here, '..', '..', 'frontend', 'tailwind.config.js'));
  assert.ok(Array.isArray(cfg.content) && cfg.content.length >= 2,
    'content must list the scanned sources');
  for (const p of cfg.content) {
    assert.ok(fs.existsSync(p),
      `tailwind content path does not exist — make css would scan nothing: ${p}`);
  }
  // Positive controls: the scanned files really are the dashboard sources.
  assert.ok(cfg.content.some(p => p.endsWith('/web/index.html')), 'must scan web/index.html');
  assert.ok(cfg.content.some(p => p.endsWith('/web/app.js')), 'must scan web/app.js');
});