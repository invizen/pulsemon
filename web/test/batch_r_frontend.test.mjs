// batch_r_frontend.test.mjs — batch R frontend pins (m16, external review).
// Source-shape, the house pattern for guards with no DOM surface worth
// shimming.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const app = readFileSync(new URL('../app.js', import.meta.url), 'utf8');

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