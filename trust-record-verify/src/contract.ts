/**
 * Verify task contracts (docs/rfcs/task-contract.md).
 *
 * Experimental. Implements the same rules as agentrust_trace.contract; the
 * task-contract vectors hold the two to each other.
 *
 * Bad configuration (`trustedRequesters`, a non-array `blocks`) throws a
 * TraceVerificationError. A bad contract or run never throws: it becomes codes.
 */

import { BEHAVIOR_BLOCK_CODES, BEHAVIOR_MAX_BLOCKS, pinnedIndex, verifyRun, type BehaviorCode } from "./behavior.js";
import { decodeBase64url } from "./base64url.js";
import { digest, hex, importEd25519, verifyEd25519 } from "./crypto.js";
import { fail, TraceVerificationError } from "./errors.js";
import { validateContract } from "./generated/contract-validator.js";
import { canonicalize } from "./jcs.js";
import { jwkThumbprint } from "./jwk.js";
import { isPlainObject, own } from "./text.js";

export const CONTRACT_CODES = Object.freeze([
  "contract_schema_invalid",
  "contract_signature_invalid",
  "requester_not_trusted",
] as const);

export const CONTRACT_BINDING_CODES = Object.freeze(["contract_not_bound", "manifest_mismatch"] as const);

export type ContractCode = (typeof CONTRACT_CODES)[number];
export type ContractedRunCode = ContractCode | (typeof CONTRACT_BINDING_CODES)[number] | BehaviorCode;

export interface ContractResult {
  readonly classification: "verified" | "rejected";
  readonly codes: readonly ContractCode[];
}

export interface ContractedRunResult {
  readonly classification: "verified" | "truncated" | "rejected";
  readonly codes: readonly ContractedRunCode[];
}

export interface VerifyContractOptions {
  /** Requester keys (JWKs) to trust. Absent or `null`: any key the contract names. */
  readonly trustedRequesters?: readonly unknown[] | null;
}

export interface VerifyContractedRunOptions extends VerifyContractOptions {
  /** Refuse runs with more blocks than this. `null` lifts the limit. */
  readonly maxBlocks?: number | null;
}

type Contract = Record<string, unknown> & {
  requester: { key: Record<string, unknown> };
  edge_keys: Record<string, unknown>;
  sig: { kid: string; value: string };
};

/**
 * SHA-256 over the RFC 8785 form of the whole contract, sig included: what a
 * run's run_start names.
 *
 * Throws a TraceVerificationError (`canonicalization_failed`) for a value that
 * has no RFC 8785 form.
 */
export async function contractDigest(contract: unknown): Promise<string> {
  return `sha256:${hex(await digest("SHA-256", canonicalize(contract)))}`;
}

function signingBytes(contract: Record<string, unknown>): Uint8Array {
  const unsigned: Record<string, unknown> = {};
  for (const key of Object.keys(contract)) {
    if (key !== "sig") {
      unsigned[key] = contract[key];
    }
  }
  return canonicalize(unsigned);
}

async function trustedSet(options: unknown): Promise<Set<string> | null> {
  if (!isPlainObject(options)) {
    fail("invalid_argument", "options must be a plain object");
  }
  const trusted = own(options, "trustedRequesters");
  if (trusted === undefined || trusted === null) {
    return null;
  }
  if (!Array.isArray(trusted)) {
    fail("invalid_argument", "trustedRequesters must be an array of JWKs or null");
  }
  const out = new Set<string>();
  for (const jwk of trusted) {
    await importEd25519(jwk, "bundle_key"); // refuses non-Ed25519 and private keys
    out.add(await jwkThumbprint(jwk));
  }
  return out;
}

async function contractCodes(contract: unknown, trusted: Set<string> | null): Promise<ContractCode[]> {
  let signed: Uint8Array;
  try {
    if (!validateContract(contract)) {
      return ["contract_schema_invalid"];
    }
    // The signer controls these keys, unlike verifyRun's caller-supplied pins.
    await pinnedIndex((contract as Contract).edge_keys);
    signed = signingBytes(contract as Record<string, unknown>);
  } catch (error) {
    if (error instanceof TraceVerificationError || error instanceof RangeError) {
      return ["contract_schema_invalid"];
    }
    throw error;
  }
  const c = contract as Contract;
  const kid = await jwkThumbprint(c.requester.key);
  let ok = false;
  if (c.sig.kid === kid) {
    const raw = decodeBase64url(c.sig.value);
    try {
      const key = await importEd25519(c.requester.key, "bundle_key");
      ok = raw !== null && (await verifyEd25519(key, raw, signed));
    } catch (error) {
      if (!(error instanceof TraceVerificationError)) {
        throw error;
      }
    }
  }
  if (!ok) {
    return ["contract_signature_invalid"];
  }
  if (trusted !== null && !trusted.has(kid)) {
    return ["requester_not_trusted"];
  }
  return [];
}

/**
 * Verify a contract on its own.
 *
 * Without `trustedRequesters`, `verified` means the contract is intact and
 * signed by the key it names, not that the key belongs to anyone in particular.
 */
export async function verifyContract(contract: unknown, options: VerifyContractOptions = {}): Promise<ContractResult> {
  const codes = await contractCodes(contract, await trustedSet(options));
  return codes.length > 0 ? { classification: "rejected", codes } : { classification: "verified", codes: [] };
}

/**
 * Verify a run against the contract it was started under: the contract must
 * verify, the blocks must verify with the edge keys it pins, and the run's
 * run_start must name this contract and, if the contract names one, its manifest.
 */
export async function verifyContractedRun(
  blocks: unknown,
  contract: unknown,
  options: VerifyContractedRunOptions = {},
): Promise<ContractedRunResult> {
  const trusted = await trustedSet(options);
  if (!Array.isArray(blocks)) {
    fail("invalid_argument", "blocks must be an array");
  }
  // trustedSet has already refused a non-object options.
  const given = own(options as Record<string, unknown>, "maxBlocks");
  const maxBlocks = given === undefined ? BEHAVIOR_MAX_BLOCKS : given;
  if (maxBlocks !== null && (typeof maxBlocks !== "number" || !Number.isSafeInteger(maxBlocks) || maxBlocks < 0)) {
    fail("invalid_argument", "maxBlocks must be a non-negative integer or null");
  }
  const contractFailure = await contractCodes(contract, trusted);
  if (contractFailure.length > 0) {
    return { classification: "rejected", codes: contractFailure };
  }
  const c = contract as Contract;
  const run = await verifyRun(blocks, c.edge_keys, { maxBlocks: maxBlocks as number | null });
  const codes = new Set<ContractedRunCode>(run.codes);
  // Binding is checked only on a run whose blocks are authentic and whose
  // run_start is the one valid start; otherwise run_start proves nothing.
  const blockFault = run.codes.some((code) => (BEHAVIOR_BLOCK_CODES as readonly string[]).includes(code));
  if (!blockFault && !codes.has("run_start_invalid")) {
    const start = (blocks as Record<string, unknown>[]).find((b) => b["kind"] === "run_start") as {
      body: Record<string, unknown>;
    };
    if (own(start.body, "contract") !== (await contractDigest(contract))) {
      codes.add("contract_not_bound");
    }
    if (Object.hasOwn(c, "manifest") && own(start.body, "manifest") !== own(c, "manifest")) {
      codes.add("manifest_mismatch");
    }
  }
  if (codes.size > 0) {
    return { classification: "rejected", codes: [...codes].sort() };
  }
  return run;
}
