// m23_frontend_contract.test.mjs — M23 pins (source-shape, the house
// pattern for frontend contract fixes that have no DOM surface worth
// shimming): echoPing reports http_status on lost HTTP probes, the sensor
// form's field limits follow the backend bounds (validURL 2048 /
// down_after 1..100), toggleProvider does not tear down #provider-list,
// and the alert drafts do not survive openAlerts/showAuthGate.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const app = readFileSync(new URL('../app.js', import.meta.url), 'utf8');
const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');

test('M23a: echoPing reports http_status on lost HTTP probes', () => {
  // The lost branch must consult last_error, then http_status, BEFORE
  // falling back to "no reply from host" (pulseResponse: http_status is
  // present for any HTTP sensor that got a response, lost or not).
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