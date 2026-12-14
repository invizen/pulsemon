// Batch-8 (final) n7 frontend pins — run with:
//   node --test web/test/n7_frontend.test.mjs
// Source-shape pins against the REAL web/app.js (the needles live in the
// shipped file, so reverting any fix reds the matching pin).
// History: docs/DECISIONS.md -> n-batch-20261214-n7-frontend-defensive
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import test from "node:test";
import assert from "node:assert";

const app = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "app.js"), "utf8");

test("n7a: pending-delete lookup matches via dataset, never interpolates the id into the selector grammar", () => {
  assert.ok(app.includes("el.dataset.del === pendingDeleteId"),
    "clearPendingDelete no longer matches buttons via dataset (n7a)");
  assert.ok(!app.includes(`'[data-del="' + pendingDeleteId`),
    "clearPendingDelete still interpolates the id into a selector string (n7a)");
});

test("n7b: echo-pulse busy tracking is per-sensor, not one global flag", () => {
  assert.ok(app.includes("let echoBusyIds = new Set()"),
    "echoPing no longer tracks busy ids in a Set (n7b)");
  assert.ok(app.includes("echoBusyIds.has(id)") && app.includes("echoBusyIds.add(id)") && app.includes("echoBusyIds.delete(id)"),
    "echoPing busy Set is not consulted/updated per id (n7b)");
  assert.ok(!app.includes("echoBusy = false"),
    "echoPing still carries the global busy flag (n7b)");
});

test("n7c: the fallback user row reports the real admin flag, not a hardcoded one", () => {
  assert.ok(app.includes("is_admin: meIsAdmin"),
    "the fallback user row no longer rides meIsAdmin (n7c)");
  assert.ok(!app.includes("is_admin: true }"),
    "the fallback user row still hardcodes the admin flag (n7c)");
});

test("n7d: TLS apply blocks exactly-one-file, port-only updates stay legal", () => {
  assert.ok(app.includes("!!certF !== !!keyF"),
    "applyTLSCert no longer blocks exactly-one-selected (n7d)");
  assert.ok(!app.includes("!certF || !keyF"),
    "applyTLSCert still blocks port-only updates (n7d)");
  assert.ok(app.includes("payload.cert = await certF.text()"),
    "applyTLSCert no longer builds a conditional payload (n7d)");
});