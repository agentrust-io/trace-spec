// The deviation-signal vectors, run through this verifier. The expected reports
// are the ones tests/test_signals.py holds the Python reference to.

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { runReport, SIGNAL_RULESET, SIGNAL_SEVERITY, TraceVerificationError } from "../dist/index.js";

const DIR = join(dirname(dirname(dirname(fileURLToPath(import.meta.url)))), "examples", "signals");
const VECTORS = readdirSync(DIR)
  .filter((name) => name.endsWith(".json"))
  .sort()
  .map((name) => ({ name, ...JSON.parse(readFileSync(join(DIR, name), "utf8")) }));

test("all vectors were found", () => {
  assert.equal(VECTORS.length, 25);
});

for (const v of VECTORS) {
  test(`vector ${v.name}`, async () => {
    assert.deepEqual(await runReport(v.blocks, v.contract), v.expected);
  });
}

test("every rule fires somewhere", () => {
  const fired = new Set(VECTORS.flatMap((v) => (v.expected.signals ?? []).map((f) => f.signal)));
  assert.deepEqual([...fired].sort(), Object.keys(SIGNAL_SEVERITY).sort());
  assert.equal(VECTORS[0].expected.ruleset, SIGNAL_RULESET);
});

test("bad configuration throws", async () => {
  await assert.rejects(runReport({}, {}), TraceVerificationError);
  await assert.rejects(runReport([], {}, { trustedRequesters: "x" }), TraceVerificationError);
  await assert.rejects(runReport([], {}, { maxBlocks: -1 }), TraceVerificationError);
});
