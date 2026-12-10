import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { execFileSync } from 'node:child_process';

const APP_JS = new URL('../app.js', import.meta.url).pathname;
const THEME_JS = new URL('../theme.js', import.meta.url).pathname;
const INDEX_HTML = new URL('../index.html', import.meta.url).pathname;
const appSource = readFileSync(APP_JS, 'utf8');
const themeSource = readFileSync(THEME_JS, 'utf8');

// ---------------------------------------------------------------------------
// W4 frontend pins (2026-12-10 review batch: M18 + m16 + the m18 test-gap
// list). Same vm+shim house style as frontend.test.mjs, plus four
// harnesses that file does not need:
//   - LINKED innerHTML/textContent accessors (setting one replaces the
//     other's markup) so the confirm-button icon-preservation pin actually
//     sees what the old textContent writes did to the icon.
//   - TRACKED timers (nothing real keeps the process alive; a pin can fire
//     one timer and assert another was cancelled).
//   - window/document LISTENER CAPTURE so blur/contextmenu/dragend and
//     visibilitychange can be fired like the browser does.
//   - a KEYED-CONTAINER + <template> stub so reconcileKeyed() runs for real
//     (the plain makeEl has no children, so render() would take its
//     innerHTML fallback).
// ---------------------------------------------------------------------------

function makeEl(id) {
  return {
    id,
    value: '',
    className: '',
    placeholder: '',
    title: '',
    disabled: false,
    clientWidth: 0,
    files: [],
    options: [],
    style: {},
    dataset: {},
    classList: makeClassList(),
    // Linked markup accessors: real DOM semantics — textContent = x
    // replaces ALL children (the icon) with a text node; innerHTML = x
    // parses markup and the text content follows.
    get innerHTML() { return this._html || ''; },
    set innerHTML(v) { this._html = String(v); this._text = String(v).replace(/<[^>]*>/g, ''); },
    get textContent() { return this._text || ''; },
    set textContent(v) { this._text = String(v); this._html = String(v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); },
    addEventListener() {},
    removeEventListener() {},
    focus() {},
    blur() {},
    select() {},
    remove() {
      if (this.parentNode) {
        const i = this.parentNode.children.indexOf(this);
        if (i >= 0) this.parentNode.children.splice(i, 1);
        this.parentNode = null;
      }
    },
  };
}

function makeClassList() {
  const set = new Set();
  return {
    add: (...c) => c.forEach(x => set.add(x)),
    remove: (...c) => c.forEach(x => set.delete(x)),
    toggle: c => set.has(c) ? set.delete(c) : set.add(c),
    contains: c => set.has(c),
    _set: set,
  };
}

// A container with real child-node bookkeeping — the shape
// reconcileKeyed() reconciles against.
function fakeContainer() {
  return {
    children: [],
    innerHTML: '',
    appendChild(el) { this.children.push(el); el.parentNode = this; },
    replaceChild(nu, old) {
      const i = this.children.indexOf(old);
      if (i < 0) throw new Error('replaceChild: old not found');
      this.children[i] = nu;
      nu.parentNode = this;
    },
    insertBefore(el, ref) {
      const from = this.children.indexOf(el);
      if (from >= 0) this.children.splice(from, 1);
      const i = ref ? this.children.indexOf(ref) : this.children.length;
      this.children.splice(i, 0, el);
      el.parentNode = this;
    },
  };
}

function makeApp(opts = {}) {
  const els = new Map();
  const docListeners = new Map();
  const winListeners = new Map();
  const timers = [];
  let fetchHandler = opts.fetch || baseFetch();

  const el = id => {
    if (!els.has(id)) els.set(id, makeEl(id));
    return els.get(id);
  };
  // Template stub: innerHTML parse extracts data-sid (the keyed entries all
  // carry it) and hands back a stub element with working removal.
  const makeTemplate = () => ({
    _html: '',
    set innerHTML(v) {
      this._html = String(v);
      const m = this._html.match(/data-sid="([^"]*)"/);
      const tag = /^\s*<tr/.test(this._html) ? 'TR' : 'DIV';
      const child = m ? makeEl('stub-' + m[1]) : null;
      if (child) { child.dataset.sid = m[1]; child.tagName = tag; }
      this.content = { firstElementChild: child };
    },
    get innerHTML() { return this._html; },
  });

  const document = {
    visibilityState: 'visible',
    documentElement: { classList: makeClassList() },
    getElementById: el,
    createElement: tag => (tag === 'template' ? makeTemplate() : makeEl('dyn-' + tag)),
    querySelectorAll: () => [],
    // R1 follow-up: updateFavicon (reached via boot -> startPolling ->
    // render on authed page loads) probes the <link rel="icon"> with
    // querySelector and early-returns on null — the stub keeps that path
    // harmless instead of throwing (the vm cannot rasterize a favicon).
    querySelector: () => null,
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    removeEventListener() {},
  };
  const window = {
    devicePixelRatio: 1,
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
    removeEventListener() {},
    matchMedia: () => ({ matches: false }),
  };
  const location = { hostname: 'localhost', port: '9299', protocol: 'http:', href: 'http://localhost:9299/' };
  const localStorage = opts.blockedStorage
    ? {
        getItem() { throw new Error('blocked: storage is disabled'); },
        setItem() { throw new Error('blocked: storage is disabled'); },
        removeItem() { throw new Error('blocked: storage is disabled'); },
      }
    : (() => {
        const store = new Map();
        return {
          getItem: k => (store.has(k) ? store.get(k) : null),
          setItem: (k, v) => store.set(k, String(v)),
          removeItem: k => store.delete(k),
        };
      })();

  const sandbox = {
    window,
    document,
    location,
    localStorage,
    fetch: (path, init) => fetchHandler(path, init),
    console: { log() {}, warn() {}, error() {} },
    getComputedStyle: () => ({ paddingLeft: '0px', paddingRight: '0px' }),
    // Tracked timers — nothing real survives the run; pins fire them by id.
    setTimeout: (fn, ms) => { const t = { fn, ms, cancelled: false, id: timers.length + 1 }; timers.push(t); return t.id; },
    clearTimeout: id => { const t = timers.find(x => x.id === id); if (t) t.cancelled = true; },
    setInterval: () => 0,
    clearInterval() {},
    requestAnimationFrame: fn => { fn(0); return 0; },
  };
  const context = vm.createContext(sandbox);
  vm.runInContext(appSource, context);

  return {
    context,
    get: expr => vm.runInContext(expr, context),
    set: (expr, val) => vm.runInContext(expr + ' = ' + JSON.stringify(val), context),
    run: expr => vm.runInContext(expr, context),
    call: (fn, ...args) => vm.runInContext(`(${fn}).apply(null, ${JSON.stringify(args)})`, context),
    $: id => el(id),
    timers,
    fireTimer: id => {
      const t = timers.find(x => x.id === id);
      assert.ok(t, 'timer ' + id + ' exists');
      assert.equal(t.cancelled, false, 'timer ' + id + ' not cancelled');
      t.fn();
    },
    fireDoc: (type, ev) => (docListeners.get(type) || []).forEach(fn => fn(ev || {})),
    fireWin: (type, ev) => (winListeners.get(type) || []).forEach(fn => fn(ev || {})),
    setFetch: fn => { fetchHandler = fn; },
    el,
    fakeContainer,
    makeEl,
    async settleBoot() { await new Promise(r => setTimeout(r, 5)); },
  };
}

function json(body, status = 200) {
  return { ok: status >= 200 && status < 300, status, json: async () => body };
}
function baseFetch() {
  return async path => {
    if (path === '/api/auth/status') return json({ enabled: false, authed: false });
    if (path === '/api/sensors') return json([]);
    if (path.startsWith('/api/events')) return json([]);
    if (path === '/api/healthz') return json({ ok: true });
    if (path.startsWith('/api/update-check')) return json({ current: 'v1.3.4', latest: 'v1.3.4', running: false });
    return json({});
  };
}
const tick = () => new Promise(r => setTimeout(r, 5));

// A sensor fixture with the fields render()/statusMeta()/jitterOf() read.
function sensorFixture(over = {}) {
  return {
    id: 's1', name: 'router', target: 'router.local', type: 'icmp',
    state: 'active', status: 'up', tags: [],
    interval_s: 60, timeout_ms: 2000, loss_warn: 20,
    stats: { rtt_last: 5, hour_loss_pct: 0, total: 10, uptime_24h: 100, hour: [5, 6], recent: [5, 6, 7] },
    cert: {},
    ...over,
  };
}

// ===========================================================================
// m18 test-gap list: XSS / escaping pins for cardHtml / renderTable /
// renderProviderList
// ===========================================================================

// The security property these pins assert (a raw `doesNotMatch(/<img/)` on
// the whole string would be WRONG — data-args attribute VALUES legally
// contain < and > as data): every hostile string appears either
//   (a) entity-escaped in text context, or
//   (b) inside a double-quoted data-args value that cannot break out (all
//       raw quotes are &quot;-encoded) and round-trips through JSON.parse.
// After stripping the data-args values, NO raw hostile tag may remain.
function assertNoMarkupBreakout(html, where) {
  const stripped = html.replace(/data-args="[^"]*"/g, '');
  assert.doesNotMatch(stripped, /<img/i, where + ': no raw <img outside attribute values');
  assert.doesNotMatch(stripped, /<script/i, where + ': no raw <script outside attribute values');
  const attrs = [...html.matchAll(/data-args="([^"]*)"/g)].map(m => m[1]);
  for (const a of attrs) {
    const decoded = a.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
    JSON.parse(decoded); // throws on a truncated/broken-out attribute
  }
  return attrs;
}

test('cardHtml: hostile name/target/tags are escaped, never injected as markup', () => {
  const app = makeApp();
  const hostile = sensorFixture({
    name: '<img src=x onerror=alert(1)>',
    target: '"><script>alert(2)</script>',
    tags: ['<b>x</b>'],
  });
  const html = app.call('cardHtml', hostile);
  // (a) text contexts are entity-escaped
  assert.match(html, /&lt;img src=x/, 'name is entity-escaped in text context');
  assert.match(html, /&lt;b&gt;x&lt;\/b&gt;/, 'tags are entity-escaped');
  // (b)+(a): no breakout anywhere; every data-args round-trips
  const attrs = assertNoMarkupBreakout(html, 'cardHtml');
  assert.ok(attrs.length >= 4, 'card carries its data-args buttons, got ' + attrs.length);
  // The inline-delete confirm carries the hostile NAME as one intact
  // argument — data, never markup.
  const decodedArgs = attrs.map(a => JSON.parse(a.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&')));
  const del = decodedArgs.find(v => Array.isArray(v) && v.length === 2 && v[0] === 's1' && typeof v[1] === 'string' && v[1].includes('<img'));
  assert.ok(del, 'delete confirm carries the hostile name as one intact data-args argument');
  // M18 reconcile hooks ride along on the card root.
  assert.match(html, /data-sid="s1"/, 'card root carries data-sid');
  assert.match(html, /data-sparkline/, 'sparkline container carries [data-sparkline]');
});

test('renderTable: hostile fields are escaped in the table-body HTML', () => {
  const app = makeApp();
  app.call('renderTable', [sensorFixture({
    name: '<img src=x onerror=alert(1)>',
    target: '"><script>alert(2)</script>',
  })]);
  const html = app.$('table-body').innerHTML;
  assert.match(html, /&lt;img src=x/, 'row name is entity-escaped');
  assert.match(html, /&lt;script&gt;/, 'row target (rendered in its own cell) is entity-escaped');
  assertNoMarkupBreakout(html, 'renderTable');
  assert.match(html, /data-sid="s1"/, 'row carries data-sid for reconciliation');
});

test('renderProviderList: a hostile kind cannot break out of the data-args attribute', () => {
  const app = makeApp();
  const kind = 'webhook"onmouseover="alert(1)';
  const box = app.$('provider-list');
  const captured = [];
  box.appendChild = row => captured.push(row);
  app.call('renderProviderList', [{ kind, enabled: false, url: 'http://x"y', extra: {} }]);
  assert.equal(captured.length, 1, 'one row rendered');
  const html = captured[0].innerHTML;
  // The OLD shape was data-args='["${p.kind}"]' — a raw " inside the kind
  // closed the attribute. The new shape is dataArgs(): JSON.stringify +
  // quote-encode, wrapped in a DOUBLE-quoted attribute.
  assert.doesNotMatch(html, /data-args='/, 'legacy single-quoted data-args is gone');
  const attrs = [...html.matchAll(/data-args="([^"]*)"/g)].map(m => m[1]);
  assert.equal(attrs.length, 2, 'toggleProvider + testWebhook both carry data-args');
  for (const a of attrs) {
    const decoded = a.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
    assert.deepEqual(JSON.parse(decoded), [kind], 'attribute round-trips the hostile kind as ONE argument: ' + a);
  }
});

// ===========================================================================
// M18: renderAuthPanel fail-closed + meIsAdmin from status.is_admin
// ===========================================================================

test('renderAuthPanel: a status-fetch error keeps the fail-closed authState (no fail-open overwrite)', async () => {
  const app = makeApp();
  await app.settleBoot();
  // Seed the fail-closed state checkAuth() would leave after a bad boot.
  app.set('authState', { enabled: true, authed: false });
  app.setFetch(async path => {
    if (path === '/api/auth/status') throw new Error('network down');
    return json({});
  });
  await app.call('renderAuthPanel');
  // JSON comparison, not deepEqual: the seeded object crosses the vm realm
  // boundary and strict deep-equality checks prototypes.
  assert.equal(JSON.stringify(app.get('authState')), JSON.stringify({ enabled: true, authed: false }),
    'the global authState must NOT be overwritten by a failed status fetch');
  assert.match(app.$('set-msg').textContent, /Could not load auth status/, 'the error is surfaced in the settings panel');
});

test('renderAuthPanel: meIsAdmin comes from status.is_admin and survives a users-endpoint failure', async () => {
  const app = makeApp();
  await app.settleBoot();
  app.setFetch(async path => {
    if (path === '/api/auth/status') return json({ enabled: true, authed: true, user: 'zen', is_admin: true });
    if (path === '/api/auth/users') throw new Error('users endpoint down');
    return json({});
  });
  await app.call('renderAuthPanel');
  assert.equal(app.get('meIsAdmin'), true,
    'is_admin comes from the status payload — a users-fetch failure must not hide the admin UI');
  assert.match(app.$('auth-user-list').innerHTML, /zen/, 'the user list degrades to the status user');

  // Both directions: a non-admin status with no users list stays non-admin.
  const app2 = makeApp();
  await app2.settleBoot();
  app2.setFetch(async path => {
    if (path === '/api/auth/status') return json({ enabled: true, authed: true, user: 'zen', is_admin: false });
    if (path === '/api/auth/users') return json([]);
    return json({});
  });
  await app2.call('renderAuthPanel');
  assert.equal(app2.get('meIsAdmin'), false, 'non-admin status is honoured');
});

// ===========================================================================
// M18: loadInspector stale-response race + visibilitychange double-fetch
// ===========================================================================

test('loadInspector: a stale slow response does not overwrite a newer sensor', async () => {
  const app = makeApp();
  await app.settleBoot();
  const gates = { sensor: null, graph: null };
  const slow = (id, name) => json({
    id, name, tags: [], target: name + '.local', type: 'icmp',
    state: 'active', status: 'up', interval_s: 60, timeout_ms: 2000, loss_warn: 20,
    stats: { rtt_last: 5, hour_loss_pct: 0, total: 10, uptime_24h: 100, hour: [], recent: [] },
    cert: {},
  });
  app.setFetch(async path => {
    if (path.startsWith('/api/sensors/slow')) {
      await new Promise(res => { if (path.includes('graph')) gates.graph = res; else gates.sensor = res; });
      return slow('slow', 'slow-sensor');
    }
    if (path.startsWith('/api/sensors/fast')) {
      if (path.includes('graph')) return json({ total: 10, uptime_pct: 100, points: [] });
      return slow('fast', 'fast-sensor');
    }
    return json({});
  });
  app.set('inspectId', 'slow');
  const p1 = app.call('loadInspector');           // issues the slow pair
  app.set('inspectId', 'fast');
  await app.call('loadInspector');                // fast pair completes first
  assert.equal(app.$('insp-name').textContent, 'fast-sensor');
  gates.sensor(); gates.graph();                  // slow pair lands late
  await p1;
  assert.equal(app.$('insp-name').textContent, 'fast-sensor',
    'the stale slow response must be discarded, not painted over the newer sensor');
});

test('visibilitychange: one inspector fetch per tab-return, not two', async () => {
  const app = makeApp();
  await app.settleBoot();
  let graphFetches = 0;
  app.setFetch(async path => {
    if (path === '/api/sensors') return json([]);
    if (path.startsWith('/api/events')) return json([]);
    if (path.startsWith('/api/sensors/s1/graph')) { graphFetches++; return json({ total: 10, uptime_pct: 100, points: [] }); }
    if (path.startsWith('/api/sensors/s1')) return sensorFixture();
    return json({});
  });
  app.set('inspectId', 's1');
  app.fireDoc('visibilitychange');
  await tick(); await tick();
  assert.equal(graphFetches, 1,
    'refresh() already drives loadInspector() — the direct sibling call doubled every tab-return fetch');
});

// ===========================================================================
// M18: keyed reconciliation + change-guarded sparkline layout
// ===========================================================================

test('reconcileKeyed: unchanged entries keep their node; changed replace; gone removed; order enforced', () => {
  const app = makeApp();
  const c = app.fakeContainer();
  const htmlFor = it => '<div data-sid="' + it.id + '">' + it.v + '</div>';
  app.context.__c = c;
  app.context.__htmlFor = htmlFor;
  const reconcile = items => app.run('reconcileKeyed(__c, ' + JSON.stringify(items) + ', __htmlFor)');

  const A = { id: 'A', v: '1' }, B = { id: 'B', v: '1' }, C = { id: 'C', v: '1' };
  reconcile([A, B, C]);
  assert.equal(c.children.length, 3);
  const [a0, b0, c0] = c.children;

  // Second pass, nothing changed: every node is the SAME reference (the
  // 5s poll must not touch unchanged cards at all).
  reconcile([A, B, C]);
  assert.deepEqual(c.children, [a0, b0, c0], 'identical items keep their exact DOM nodes');

  // B changed + order became C, A, B: A and C keep their nodes, B is
  // replaced in place, order is enforced.
  reconcile([{ id: 'C', v: '1' }, { id: 'A', v: '1' }, { id: 'B', v: '2' }]);
  assert.equal(c.children.length, 3);
  assert.equal(c.children[0], c0, 'moved entry keeps its node');
  assert.equal(c.children[1], a0, 'moved entry keeps its node');
  assert.notEqual(c.children[2], b0, 'changed entry is a fresh node');
  assert.equal(c.children[2].dataset.sid, 'B');

  // Dropped entries are removed; A survives.
  reconcile([{ id: 'A', v: '1' }]);
  assert.equal(c.children.length, 1);
  assert.equal(c.children[0], a0);
  assert.equal(c0.parentNode, null, 'removed node is detached');

  // Shim-style container without child support: plain replacement fallback.
  const plain = app.makeEl('grid');
  app.context.__p = plain;
  app.context.__items = [A];
  app.run('reconcileKeyed(__p, __items, __htmlFor)');
  assert.equal(plain.innerHTML, '<div data-sid="A">1</div>', 'childless container falls back to innerHTML');
});

test('layoutSparklines: [data-sparkline] selector and a no-write second pass', () => {
  const app = makeApp();
  const writes = [];
  const selectors = [];
  const makeBar = () => ({
    dataset: { h: '50%' },
    style: new Proxy({}, { set(t, k, v) { writes.push(k + '=' + v); t[k] = v; return true; } }),
  });
  const bars = Array.from({ length: 60 }, makeBar);
  const card = {
    clientWidth: 320,
    querySelectorAll: sel => (sel === '.spark-bar' ? bars : []),
  };
  app.context.document.querySelectorAll = sel => {
    selectors.push(sel);
    if (sel === '[data-sparkline]') return [card];
    if (sel === '[data-h]') return bars;
    return [];
  };
  app.call('layoutSparklines');
  const afterFirst = writes.length;
  assert.ok(afterFirst > 0, 'first pass styles the bars');
  app.call('layoutSparklines');
  assert.equal(writes.length, afterFirst, 'an unchanged second pass writes NOTHING (change-guarded)');
  assert.ok(selectors.includes('[data-sparkline]'), 'containers are selected via [data-sparkline]');
  assert.ok(!selectors.includes('.h-9.flex'), 'the class pair that also matched the header logo is gone');
});

// ===========================================================================
// m16: mouseButtonsDown resets, blocked localStorage, TLS restarting,
// confirm-button timers/icons
// ===========================================================================

test('mouseButtonsDown resets on blur, contextmenu and dragend', () => {
  const app = makeApp();
  const down = () => app.fireDoc('mousedown', { buttons: 1 });
  assert.equal(app.get('mouseButtonsDown'), 0);
  down(); assert.equal(app.get('mouseButtonsDown'), 1);
  app.fireWin('blur');
  assert.equal(app.get('mouseButtonsDown'), 0, 'window blur mid-press must not strand the poll deferral');
  down(); assert.equal(app.get('mouseButtonsDown'), 1);
  app.fireDoc('contextmenu');
  assert.equal(app.get('mouseButtonsDown'), 0, 'right-click (menu swallows the mouseup) must reset');
  down(); assert.equal(app.get('mouseButtonsDown'), 1);
  app.fireDoc('dragend');
  assert.equal(app.get('mouseButtonsDown'), 0, 'drag ending outside the window must reset');
});

test('app.js boots with localStorage blocked (no SecurityError kills the script)', async () => {
  // The old top-level `localStorage.getItem('pulsemon_view')` threw here in
  // privacy modes — before boot() ever ran: blank dashboard, no error UI.
  const app = makeApp({ blockedStorage: true });
  await app.settleBoot();
  assert.equal(app.get('viewMode'), 'cards', 'the script parsed and ran with storage blocked');
  assert.equal(JSON.stringify(app.get('authState')), JSON.stringify({ enabled: false, authed: false }), 'boot() completed (checkAuth ran)');
});

test('theme.js survives blocked storage and still honours a readable light theme', () => {
  const classes = makeClassList();
  const blocked = vm.createContext({
    document: { documentElement: { classList: classes } },
    localStorage: {
      getItem() { throw new Error('blocked'); },
      setItem() { throw new Error('blocked'); },
    },
  });
  vm.runInContext(themeSource, blocked); // must not throw
  assert.equal(classes.contains('light'), false, 'blocked storage degrades to the dark default');

  const classes2 = makeClassList();
  const ok = vm.createContext({
    document: { documentElement: { classList: classes2 } },
    localStorage: { getItem: () => 'light', setItem() {} },
  });
  vm.runInContext(themeSource, ok);
  assert.equal(classes2.contains('light'), true, 'a readable light preference still applies');
});

test('applyTLSCert: branches on r.restarting (Linux redirect vs Windows manual restart)', async () => {
  const setup = () => {
    const app = makeApp();
    app.$('f-tls-port').value = '8443';
    app.$('f-tls-cert-file').files = [{ text: async () => 'CERT' }];
    app.$('f-tls-key-file').files = [{ text: async () => 'KEY' }];
    return app;
  };
  const post = body => async (path, init) => {
    if (path === '/api/settings/tls' && init && init.method === 'POST') return json(body);
    return json({});
  };

  const linux = setup();
  linux.setFetch(post({ status: 'applied', restarting: true, tls: { enabled: true, port: 8443, source: 'dashboard' } }));
  await linux.call('applyTLSCert');
  const linuxMsg = linux.$('set-msg').textContent;
  assert.match(linuxMsg, /restarting on HTTPS/, 'Linux re-execs: say so');
  assert.match(linuxMsg, /https:\/\/localhost:8443/, 'points at the new origin');
  assert.doesNotMatch(linuxMsg, /running on port/, 'the old false "running on port" claim is gone');

  const win = setup();
  win.setFetch(post({ status: 'applied', restarting: false, tls: { enabled: true, port: 8443, source: 'dashboard' } }));
  await win.call('applyTLSCert');
  assert.match(win.$('set-msg').textContent, /restart the pulsemon service/, 'Windows: manual restart is required');
  assert.equal(win.$('tls-status').textContent, 'ON · 8443', 'status is rendered when no restart is coming');
});

test('removeTLSCert: branches on r.restarting', async () => {
  const setup = restarting => {
    const app = makeApp();
    app.setFetch(async (path, init) => {
      if (path === '/api/settings/tls' && init && init.method === 'DELETE') return json({ status: 'removed', restarting });
      return json({});
    });
    return app;
  };
  const linux = setup(true);
  await linux.call('removeTLSCert');
  assert.match(linux.$('set-msg').textContent, /restarting on plain HTTP/, 'Linux: the HTTPS origin dies with the restart');
  const win = setup(false);
  await win.call('removeTLSCert');
  assert.match(win.$('set-msg').textContent, /restart the pulsemon service to stop serving HTTPS/, 'Windows: manual restart');
});

test('confirm buttons: tracked disarm timer, icon preserved, no stale-timer disarming', async () => {
  const app = makeApp();
  await app.settleBoot();
  app.set('EVENTS', [{ sensor: 'a', from: 'up', to: 'error', ts: Date.now() }]);
  app.setFetch(async () => json({}));

  const btn = app.makeEl('clear-activity-btn');
  const original = '<i class="ph ph-trash-simple"></i> Clear';
  btn.innerHTML = original;
  app.context.__btn = btn;

  // Arm #1: label swaps, icon saved, timer TRACKED on the button.
  app.run('confirmClearActivity(__btn)');
  assert.equal(btn.dataset.confirming, 'true');
  assert.match(btn.innerHTML, /Confirm Wipe\?/);
  assert.equal(btn.dataset.originalHtml, original);
  const t1 = btn._confirmTimer;
  assert.ok(t1, 'the disarm timer is tracked on the button');

  // Consume: second click wipes, disarms, RESTORES THE ICON (the old
  // textContent writes erased it).
  app.run('confirmClearActivity(__btn)');
  assert.equal(btn.dataset.confirming, 'false');
  assert.equal(btn.innerHTML, original, 'the icon survives the two-click cycle');
  const t1rec = app.timers.find(x => x.id === t1);
  assert.equal(t1rec.cancelled, true, 'the arm-#1 timer is cancelled on consume — it can no longer disarm a re-arm');

  // Re-arm + fire the tracked timer: timeout disarm restores the icon too.
  app.run('confirmClearActivity(__btn)');
  const t2 = btn._confirmTimer;
  assert.notEqual(t2, t1, 'a fresh timer on re-arm');
  app.fireTimer(t2);
  assert.equal(btn.innerHTML, original, 'timeout disarm restores the saved markup (icon included)');
  assert.equal(btn.dataset.confirming, 'false');
  assert.equal(btn._confirmTimer, null, 'the timer reference is cleared after firing');

  // The same lifecycle on the other three confirm buttons.
  const hist = app.makeEl('clear-hist-btn');
  hist.innerHTML = '<i class="ph ph-trash"></i> Clear History';
  app.context.__btn = hist;
  app.run('confirmClearHistory(__btn)');
  assert.match(hist.innerHTML, /Confirm Purge\?/);
  app.run('confirmClearHistory(__btn)');
  assert.equal(hist.innerHTML, '<i class="ph ph-trash"></i> Clear History');

  const tls = app.makeEl('tls-remove-btn');
  tls.innerHTML = 'Remove Cert';
  app.context.__btn = tls;
  app.run('confirmRemoveTLSCert(__btn)');
  assert.match(tls.innerHTML, /Confirm Removal\?/);
  app.run('confirmRemoveTLSCert(__btn)');
  assert.equal(tls.innerHTML, 'Remove Cert');

  const auth = app.makeEl('auth-disable-btn');
  auth.innerHTML = 'Disable Auth';
  app.context.__btn = auth;
  app.run('confirmDisableAuth(__btn)');
  assert.match(auth.innerHTML, /Confirm Disable\?/);
  app.run('confirmDisableAuth(__btn)');
  assert.equal(auth.innerHTML, 'Disable Auth');
  assert.equal(app.$('acc-modal').classList.contains('hidden'), false, 'the password modal opened on consume');
});

// ===========================================================================
// Gate: node --check on the shipped scripts
// ===========================================================================

test('node --check passes on app.js and theme.js', () => {
  execFileSync(process.execPath, ['--check', APP_JS]);
  execFileSync(process.execPath, ['--check', THEME_JS]);
});

// ---------------------------------------------------------------------------
// R1 follow-up (concern 6, 2026-12-10): the account modal had NO in-flight
// guard — a second Enter/click before the first submit settled ran
// submitAccountModal again (double-POST on create/password; double-DELETE
// with the same current-password on the destructive confirm path). N2 was
// retracted as "not broken" (#98) — the implicit-Enter wiring pin below
// closes that loop (it works, EXACTLY once via the data-act delegation),
// and the guard pin proves a second mid-flight submit is dropped. The
// implicit-Enter itself is browser behavior a vm cannot execute: the
// source-shape pin is the honest ceiling there (recorded in
// docs/DECISIONS.md -> r1-followup-w4-compose-modal).
// ---------------------------------------------------------------------------

test('submitAccountModal: a second submit mid-flight is dropped (one DELETE, guard resets)', async () => {
  let deletes = 0;
  const app = makeApp({
    fetch: async (path, init) => {
      if (path === '/api/auth/status') return json({ enabled: true, authed: true, user: 'admin', is_admin: true });
      if (path === '/api/auth/users') return json([]);
      if (path.startsWith('/api/auth/users/') && init && init.method === 'DELETE') {
        deletes++;
        await new Promise(r => setTimeout(r, 25)); // slow delete: the double-click window
        return json({ ok: true });
      }
      // boot() polls these on an authed page load — plausible shapes so the
      // boot chain settles cleanly (the querySelector stub keeps
      // updateFavicon harmless).
      if (path === '/api/sensors') return json([]);
      if (path.startsWith('/api/events')) return json([]);
      if (path === '/api/healthz') return json({ version: 'test' });
      return json({});
    },
  });
  await app.settleBoot();
  app.set('accountModalMode', 'confirm');
  app.run('accConfirmAction = { type: "removeUser", username: "olduser" }');
  app.$('acc-p0').value = 'current-pass';
  // Fire two submits without awaiting — the second Enter/click lands while
  // the first DELETE is in flight.
  const p1 = app.call('submitAccountModal');
  const p2 = app.call('submitAccountModal');
  await Promise.all([p1, p2]);
  assert.equal(deletes, 1, 'a mid-flight second submit must be dropped, not double-DELETE the account');
  assert.equal(app.$('acc-submit-btn').disabled, false, 'the submit button must re-enable after the submit settles');
  // The guard resets: the next legitimate submit goes through.
  app.run('accConfirmAction = { type: "removeUser", username: "olduser" }');
  const p3 = app.call('submitAccountModal');
  await p3;
  assert.equal(deletes, 2, 'the guard must reset once the submit settles');
});

test('N2 loop-close: #acc-form implicit-Enter wiring is intact (form + submit button + preventDefault)', () => {
  // The retracted N2 (#98): Enter in a password/account field implicitly
  // submits by clicking #acc-submit-btn (type=submit), whose data-act
  // delegation runs submitAccountModal exactly once; the form listener
  // only cancels the default navigation. Browser behavior a vm cannot
  // execute — the wiring is pinned at source level (the honest ceiling).
  const html = readFileSync(INDEX_HTML, 'utf8');
  assert.match(html, /<form id="acc-form"/, '#acc-modal must contain a real <form id="acc-form">');
  const btn = html.match(/<button[^>]*id="acc-submit-btn"[^>]*>/);
  assert.ok(btn, '#acc-submit-btn exists');
  assert.match(btn[0], /type="submit"/, '#acc-submit-btn must be type="submit" (the implicit Enter target)');
  assert.match(btn[0], /data-act="submitAccountModal"/, '#acc-submit-btn must delegate to submitAccountModal');
  assert.match(appSource, /\$\('acc-form'\)\.addEventListener\('submit', e => e\.preventDefault\(\)\);/, 'the form submit listener must cancel the default navigation');
});