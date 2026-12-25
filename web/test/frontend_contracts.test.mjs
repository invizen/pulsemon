// frontend_contracts.test.mjs — consolidated source-shape frontend regression
// pins against web/app.js, web/index.html, and web/vendor/tailwind.css.
// Run with:
//   node --test web/test/frontend_contracts.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const app = readFileSync(new URL('../app.js', import.meta.url), 'utf8');
const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const twCss = readFileSync(new URL('../vendor/tailwind.css', import.meta.url), 'utf8');

// ---- consolidated from batch_r_frontend.test.mjs ----
// batch R frontend pins (m16, external review).
// r-submit-preventdefault-first: the busy guard must not be able to
// return before the native form submit is cancelled — a double-click's
// second click hits the guard, returns without preventDefault, and the
// browser submits natively, reloading the page mid-POST.
test('R16: submit guards preventDefault before the busy guard', () => {
  const wrappers = [
    ['submitSensor', '_submitSensorBusy'],
    ['schedCreate', '_schedCreateBusy'],
    ['silentCreate', '_silentCreateBusy'],
  ];
  for (const [fn, flag] of wrappers) {
    const m = app.match(new RegExp(`async function ${fn}\\(ev\\) \\{([\\s\\S]*?)\\n\\}`));
    assert.ok(m, `${fn} wrapper not found`);
    const body = m[1];
    const pd = body.indexOf('ev.preventDefault();');
    const guard = body.indexOf(`if (${flag}) return;`);
    assert.ok(pd >= 0, `${fn}: no ev.preventDefault() in the wrapper`);
    assert.ok(guard >= 0, `${fn}: busy guard not found`);
    assert.ok(pd < guard,
      `${fn}: busy guard runs before ev.preventDefault() — the double-click's second click submits natively and reloads mid-POST`);
  }
});

// ---- consolidated from canary_off_frontend.test.mjs ----
// Source-shape pin for the Gateway canary Settings panel: the
// canary_target "off" value must be reachable from the UI, not only
// the API. Reverting the panel or the save handler reds this.
test('settings modal carries the canary target field and save button', () => {
  assert.match(html, /id="canary-section"/);
  assert.match(html, /id="f-canary-target"/);
  assert.match(html, /data-act="saveCanaryTarget"/);
});

test('openSettings seeds the field from the settings payload', () => {
  assert.match(app, /canaryEl\.value = s\.canary_target \|\| ''/);
});

test('saveCanaryTarget PUTs canary_target and is wired in ACT', () => {
  assert.match(app, /async function saveCanaryTarget\(\)/);
  assert.match(app, /JSON\.stringify\(\{ canary_target: el\.value\.trim\(\) \}\)/);
  assert.match(app, /silentFormToggle, silentToggle, silentDelete, saveCanaryTarget/);
  assert.match(app, /'maint-section', 'canary-section'/);
});

// ---- consolidated from dead_class.test.mjs ----
// Regression pin for the py-0.2 → py-0.5 fix (2026-12-05).
// py-0.2 is NOT on Tailwind's spacing scale (0, 0.5, 1, 1.5, …), so it never
// compiled into vendor/tailwind.css. py-0.5 IS on the scale and was already
// the established idiom.
test('no dead py-0.2 token remains in source', () => {
  for (const [name, src] of [['web/app.js', app], ['web/index.html', html]]) {
    assert.equal(src.match(/py-0\.2(?![0-9])/), null, `${name} still carries dead py-0.2`);
  }
});

test('py-0.5 rule ships in the compiled vendor CSS (escaped selector)', () => {
  // minified Tailwind escapes the dot in the selector: .py-0\.5{…}
  assert.match(twCss, /\.py-0\\\.5\s*\{/, 'py-0.5 missing from web/vendor/tailwind.css');
});

test('positive control: py-0.5 is the established badge idiom', () => {
  const n = (app.match(/py-0\.5/g) || []).length + (html.match(/py-0\.5/g) || []).length;
  assert.ok(n >= 28, `expected >= 28 py-0.5 uses across app.js + index.html, found ${n}`);
});

// ---- consolidated from m23_frontend_contract.test.mjs ----
// M23 pins: echoPing reports http_status on lost HTTP probes, the sensor
// form's field limits follow the backend bounds (validURL 2048 /
// down_after 1..100), toggleProvider does not tear down #provider-list,
// and the alert drafts do not survive openAlerts/showAuthGate.
test('M23a: echoPing reports http_status on lost HTTP probes', () => {
  const m = app.match(/let msg = r\.lost\s*\n?\s*\?\s*\(r\.last_error \? 'check: ' \+ r\.last_error\s*:\s*\(r\.http_status != null \? 'check: HTTP '/);
  assert.ok(m, 'echoPing lost branch does not check last_error/http_status — HTTP 4xx/5xx pulses get misdiagnosed as unreachable');
});

test('M23b: sensor form limits follow the backend bounds', () => {
  assert.match(html, /id="f-target" required maxlength="2048"/,
    '#f-target must default to validURL\'s 2048-byte ceiling, not 253');
  assert.match(html, /id="f-down" type="number" min="1" max="100"/,
    '#f-down must allow the full down_after bound (1..100)');
  assert.match(app, /\$\('f-target'\)\.maxLength = \(t === 'http'\) \? 2048 : 253;/,
    'onFormTypeChange must switch the target maxlength with the sensor type');
});

test('M23c: toggleProvider does not rebuild the provider list', () => {
  const fn = app.slice(app.indexOf('async function toggleProvider('));
  const body = fn.slice(0, fn.indexOf('\n}\n'));
  assert.ok(!body.includes('renderProviderList('),
    'toggleProvider still calls renderProviderList — the innerHTML rebuild wipes unsaved field edits');
  assert.match(body, /updateSetSummary\(\)/, 'toggleProvider must refresh the summary from SETTINGS');
});

test('M23d: alert drafts do not survive openAlerts or the auth gate', () => {
  const open = app.slice(app.indexOf('async function openAlerts('));
  const openBody = open.slice(0, open.indexOf('\n}\n'));
  assert.match(openBody, /scopeDraft = null;/, 'openAlerts must re-seed scopeDraft from the server');
  const gate = app.slice(app.indexOf('function showAuthGate('));
  const gateBody = gate.slice(0, gate.indexOf('\n}\n'));
  // M20.1: silentWindows joined the reset — the pin follows the line.
  assert.match(gateBody, /scopeDraft = null; schedWindows = \[\]; silentWindows = \[\]; UPDATE_LATEST = null;/,
    'showAuthGate must clear scopeDraft/schedWindows/silentWindows/UPDATE_LATEST');
});

// ---- consolidated from n7_frontend.test.mjs ----
// Batch-8 (final) n7 frontend pins.
// History: docs/DECISIONS.md -> n-batch-20261214-n7-frontend-defensive
test('n7a: pending-delete lookup matches via dataset, never interpolates the id into the selector grammar', () => {
  assert.ok(app.includes('el.dataset.del === pendingDeleteId'),
    'clearPendingDelete no longer matches buttons via dataset (n7a)');
  assert.ok(!app.includes(`'[data-del="' + pendingDeleteId`),
    'clearPendingDelete still interpolates the id into a selector string (n7a)');
});

test('n7b: echo-pulse busy tracking is per-sensor, not one global flag', () => {
  assert.ok(app.includes('let echoBusyIds = new Set()'),
    'echoPing no longer tracks busy ids in a Set (n7b)');
  assert.ok(app.includes('echoBusyIds.has(id)') && app.includes('echoBusyIds.add(id)') && app.includes('echoBusyIds.delete(id)'),
    'echoPing busy Set is not consulted/updated per id (n7b)');
  assert.ok(!app.includes('echoBusy = false'),
    'echoPing still carries the global busy flag (n7b)');
});

test('n7c: the fallback user row reports the real admin flag, not a hardcoded one', () => {
  assert.ok(app.includes('is_admin: meIsAdmin'),
    'the fallback user row no longer rides meIsAdmin (n7c)');
  assert.ok(!app.includes('is_admin: true }'),
    'the fallback user row still hardcodes the admin flag (n7c)');
});

test('n7d: TLS apply blocks exactly-one-file, port-only updates stay legal', () => {
  assert.ok(app.includes('!!certF !== !!keyF'),
    'applyTLSCert no longer blocks exactly-one-selected (n7d)');
  assert.ok(!app.includes('!certF || !keyF'),
    'applyTLSCert still blocks port-only updates (n7d)');
  assert.ok(app.includes('payload.cert = await certF.text()'),
    'applyTLSCert no longer builds a conditional payload (n7d)');
});

// ---- consolidated from silent_frontend.test.mjs ----
// Scheduled silent time frontend pins.
// History: docs/DECISIONS.md -> feature-20261215-silent-time.
test('silent: the Alerts modal carries the Do Not Disturb section', () => {
  for (const needle of [
    'id="silent-list"',
    'id="silent-form"',
    'id="silent-err"',
    'data-act="silentFormToggle"',
  ]) {
    assert.ok(html.includes(needle), `index.html is missing ${needle}`);
  }
  // User-visible rename (2026-12-15): the section is "Do Not Disturb";
  // the old label must be gone everywhere in the markup (header included).
  assert.ok(html.includes('Do Not Disturb'),
    'index.html is missing the Do Not Disturb section label');
  assert.ok(!/silent hours/i.test(html),
    'index.html still carries the old Silent hours label');
});

test('silent: the Settings scheduled-windows list excludes silent windows', () => {
  assert.ok(app.includes("filter(w => w.purpose !== 'silent')"),
    'loadSchedWindows no longer filters the shared feed to maintenance windows');
});

test('silent: window create posts purpose silent and the list filters to it', () => {
  assert.ok(app.includes("purpose: 'silent'"),
    'silentCreate no longer tags the window purpose silent');
  assert.ok(app.includes(`filter(w => w.purpose === 'silent')`),
    'loadSilentWindows no longer filters the shared feed to silent windows');
});

test('silent: the reconciler-fed gate is wired through the shared snapshot', () => {
  assert.ok(!app.includes('/api/silent'),
    'app.js calls a dedicated silent endpoint — derived state must stay server-side');
  assert.ok(app.includes('loadSilentWindows()'),
    'openAlerts no longer loads the silent window list');
});

test('silent: toggle/delete/create handlers are registered in the ACT map', () => {
  assert.ok(app.includes('silentFormToggle, silentToggle, silentDelete'),
    'ACT map is missing the silent handlers');
  assert.ok(html.includes('data-act="silentFormToggle"'), 'markup is missing data-act=silentFormToggle');
  for (const fn of ['silentToggle', 'silentDelete']) {
    assert.ok(app.includes(`data-act="${fn}"`), `rendered row is missing data-act=${fn}`);
  }
  assert.ok(app.includes("$('silent-form').addEventListener('submit', silentCreate)"),
    "the silent form's submit is not wired to silentCreate");
});
