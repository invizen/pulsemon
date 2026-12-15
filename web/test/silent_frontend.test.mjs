// Scheduled silent time frontend pins — run with:
//   node --test web/test/silent_frontend.test.mjs
// Source-shape pins against the REAL web/app.js + web/index.html (the
// needles live in the shipped files, so reverting any piece reds the
// matching pin). History: docs/DECISIONS.md -> feature-20261215-silent-time.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import test from "node:test";
import assert from "node:assert";

const here = join(dirname(fileURLToPath(import.meta.url)), "..");
const app = readFileSync(join(here, "app.js"), "utf8");
const html = readFileSync(join(here, "index.html"), "utf8");

test("silent: the Alerts modal carries the silent-hours section", () => {
  for (const needle of [
    'id="silent-list"',
    'id="silent-form"',
    'id="silent-err"',
    'data-act="silentFormToggle"',
  ]) {
    assert.ok(html.includes(needle), `index.html is missing ${needle}`);
  }
});

test("silent: window create posts purpose silent and the list filters to it", () => {
  assert.ok(app.includes("purpose: 'silent'"),
    "silentCreate no longer tags the window purpose silent");
  assert.ok(app.includes(`filter(w => w.purpose === 'silent')`),
    "loadSilentWindows no longer filters the shared feed to silent windows");
});

test("silent: the reconciler-fed gate is wired through the shared snapshot", () => {
  // The UI never writes silent_active itself — it is derived state the
  // scheduler maintains through the DERIVED-setting path; there is no
  // dedicated /api/silent endpoint (windows ride the shared CRUD feed).
  assert.ok(!app.includes("/api/silent"),
    "app.js calls a dedicated silent endpoint — derived state must stay server-side");
  assert.ok(app.includes("loadSilentWindows()"),
    "openAlerts no longer loads the silent window list");
});

test("silent: toggle/delete/create handlers are registered in the ACT map", () => {
  // One exact needle for the whole registration line (the last entry has
  // no trailing comma, so per-name comma needles would lie).
  assert.ok(app.includes("silentFormToggle, silentToggle, silentDelete"),
    "ACT map is missing the silent handlers");
  // silentFormToggle lives in static markup; the toggle/delete buttons are
  // RENDERED by renderSilentList, so their needles live in app.js.
  assert.ok(html.includes('data-act="silentFormToggle"'), "markup is missing data-act=silentFormToggle");
  for (const fn of ["silentToggle", "silentDelete"]) {
    assert.ok(app.includes(`data-act="${fn}"`), `rendered row is missing data-act=${fn}`);
  }
  assert.ok(app.includes("$('silent-form').addEventListener('submit', silentCreate)"),
    "the silent form's submit is not wired to silentCreate");
});