// dead_class.test.mjs — regression pin for the py-0.2 → py-0.5 fix (2026-12-05).
//
// py-0.2 is NOT on Tailwind's spacing scale (0, 0.5, 1, 1.5, …), so it never
// compiled into vendor/tailwind.css. Every badge/tag chip carrying it (auth
// badge, type badge, inspector tag, tag chips) rendered with zero vertical
// padding while the markup claimed otherwise. py-0.5 IS on the scale and was
// already the established idiom. This pin fails if py-0.2 sneaks back into
// source and verifies the replacement rule actually ships in the compiled CSS.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const web = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const appJs = readFileSync(path.join(web, 'app.js'), 'utf8');
const indexHtml = readFileSync(path.join(web, 'index.html'), 'utf8');
const twCss = readFileSync(path.join(web, 'vendor', 'tailwind.css'), 'utf8');

test('no dead py-0.2 token remains in source', () => {
  for (const [name, src] of [['web/app.js', appJs], ['web/index.html', indexHtml]]) {
    assert.equal(src.match(/py-0\.2(?![0-9])/), null, `${name} still carries dead py-0.2`);
  }
});

test('py-0.5 rule ships in the compiled vendor CSS (escaped selector)', () => {
  // minified Tailwind escapes the dot in the selector: .py-0\.5{…}
  assert.match(twCss, /\.py-0\\\.5\s*\{/, 'py-0.5 missing from web/vendor/tailwind.css');
});

test('positive control: py-0.5 is the established badge idiom', () => {
  const n = (appJs.match(/py-0\.5/g) || []).length + (indexHtml.match(/py-0\.5/g) || []).length;
  assert.ok(n >= 28, `expected >= 28 py-0.5 uses across app.js + index.html, found ${n}`);
});
