// The task-contract vectors, run through this verifier. The expected results are
// the ones tests/test_task_contract.py holds the Python reference to.

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  CONTRACT_BINDING_CODES,
  CONTRACT_CODES,
  contractDigest,
  TraceVerificationError,
  verifyContract,
  verifyContractedRun,
} from "../dist/index.js";

const DIR = join(dirname(dirname(dirname(fileURLToPath(import.meta.url)))), "examples", "task-contract");
const VECTORS = readdirSync(DIR)
  .filter((name) => name.endsWith(".json"))
  .sort()
  .map((name) => ({ name, ...JSON.parse(readFileSync(join(DIR, name), "utf8")) }));

test("all vectors were found", () => {
  assert.equal(VECTORS.length, 37);
});

for (const v of VECTORS) {
  test(`vector ${v.name}`, async () => {
    const got = await verifyContractedRun(v.blocks, v.contract, { trustedRequesters: v.trusted_requesters });
    assert.deepEqual(got, v.expected);
  });
}

test("every contract and binding code has a vector", () => {
  const seen = new Set(VECTORS.flatMap((v) => v.expected.codes));
  for (const code of [...CONTRACT_CODES, ...CONTRACT_BINDING_CODES]) {
    assert.ok(seen.has(code), code);
  }
});

test("verifyContract agrees with the contract half of each vector", async () => {
  for (const v of VECTORS) {
    const got = await verifyContract(v.contract, { trustedRequesters: v.trusted_requesters });
    const contractCodes = v.expected.codes.filter((c) => CONTRACT_CODES.includes(c));
    assert.deepEqual(got, {
      classification: contractCodes.length > 0 ? "rejected" : "verified",
      codes: contractCodes,
    }, v.name);
  }
});

test("the digest covers the signature", async () => {
  const c = VECTORS[0].contract;
  const other = { ...c, sig: { ...c.sig, value: "A".repeat(86) } };
  assert.notEqual(await contractDigest(c), await contractDigest(other));
});

const config = [
  ["trustedRequesters not an array", [], {}, { trustedRequesters: "x" }],
  ["a trusted key that is not Ed25519", [], {}, { trustedRequesters: [{ kty: "RSA" }] }],
  ["options not an object", [], {}, "x"],
  ["blocks not an array", {}, {}, {}],
  ["maxBlocks negative, with a bad contract", [], {}, { maxBlocks: -1 }],
  ["maxBlocks not a number", [], {}, { maxBlocks: "10" }],
];
for (const [name, blocks, contract, options] of config) {
  test(`configuration error: ${name}`, async () => {
    await assert.rejects(verifyContractedRun(blocks, contract, options), TraceVerificationError);
  });
}

for (const junk of [null, 1, "x", [], { v: 1 }, [[[]]], { n: Number.NaN }]) {
  test(`junk contract ${JSON.stringify(junk)} is a code`, async () => {
    assert.deepEqual(await verifyContract(junk), { classification: "rejected", codes: ["contract_schema_invalid"] });
  });
}

test("a deeply nested contract is a code", async () => {
  let deep = [];
  for (let i = 0; i < 100_000; i++) deep = [deep];
  assert.deepEqual((await verifyContract({ v: deep })).codes, ["contract_schema_invalid"]);
});
