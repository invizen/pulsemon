import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// Source-shape pin for the Gateway canary Settings panel: the
// canary_target "off" value must be reachable from the UI, not only
// the API. Reverting the panel or the save handler reds this.
const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const app = readFileSync(new URL('../app.js', import.meta.url), 'utf8');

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
