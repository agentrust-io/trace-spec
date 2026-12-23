# RFC Proposal: task contracts

What a requester asked an agent run to do, signed by the requester before the run starts, and the keys the run's record must be signed with.

**Status:** Submitted as a candidate Draft Specification under `GOVERNANCE.md` ("Pre-Draft"). It has not been designated a Pre-Draft by the Project Lead, and binds nothing. Experimental wire, `agentrust-task-contract/experimental-v1`.
**Scope:** The contract format, its signature, and verifying a run against it. The deviation signals computed from a contract and a run are in `docs/rfcs/deviation-signals.md`.
**Schema:** `schema/task-contract-experimental-v1.json`.
**Reference code:** `agentrust_trace.contract` and `verifyContractedRun` in `trust-record-verify`, held to each other as the block verifiers are (section 5).
**Vectors:** `examples/task-contract/`, built by `gen_vectors.py` from raw primitives.
**Depends on:** `docs/rfcs/behavior-trace.md` (the run a contract governs).

## 1. Why

A behavior trace shows what an agent run did. On its own it cannot show what the run was meant to do, who asked for it, or that the edges recording it were the ones the asker expected. A Trust Record names no requester at all.

A task contract answers those three before the run starts. The requester signs it; the run's `run_start` names its digest; the edge keys it pins are the only keys a verifier accepts for the run's blocks. What the run then did can be compared with what was asked, by rules a verifier recomputes.

## 2. The contract

```json
{
  "v": "agentrust-task-contract/experimental-v1",
  "requester": {"id": "spiffe://example.org/user/alice", "key": {"kty": "OKP", "crv": "Ed25519", "x": "<base64url>"}},
  "manifest": "sha256:<agent manifest digest>",
  "intent_ref": "sha256:<digest of the manifest's issuer-signed intent>",
  "task": {"statement_commitment": "sha256:<salted digest of the task statement>"},
  "scope": {"tools": ["search", "book"], "models": ["example-model-1"]},
  "plan": [{"tool": "search"}, {"tool": "book"}],
  "limits": {"max_steps": 200, "max_seconds": 1800, "max_input_tokens": 100000, "max_output_tokens": 20000},
  "baseline": {"max_calls_per_tool_per_min": {"search": 20}},
  "heartbeat": {"every_seconds": 10, "every_blocks": 10, "missed_after": 3},
  "edge_keys": {"wrapper": [{"kty": "OKP", "crv": "Ed25519", "x": "<base64url>"}], "cmcp": ["..."]},
  "tier": "quick",
  "sig": {"alg": "Ed25519", "kid": "<RFC 7638 thumbprint of requester.key>", "value": "<base64url>"}
}
```

| Member | Rule |
|---|---|
| `v` | The profile string above. Required. |
| `requester` | Required. `id` names the requester as their credential does (1 to 256 printable ASCII characters); `key` is their Ed25519 public JWK. |
| `manifest` | Optional. Digest of the agent manifest the run must name. |
| `name` | Optional. A name for the run the requester chose, 1 to 200 characters. Signed with the contract, so it is the requester's; it states nothing checkable about the task. |
| `intent_ref` | Optional. Digest of the manifest's issuer-signed intent. The contract refers to it; it does not repeat it. |
| `task` | Required. `statement_commitment` is `"sha256:" + hex(SHA-256(salt ‖ UTF-8 statement))` with a 32-byte salt the requester keeps, so the task can be shown later without being readable now. |
| `scope` | Optional. `tools` and `models`: the names, as identifiers in the block format, the run may use. An absent list is no restriction; an empty list allows nothing. |
| `plan` | Optional. Steps, each `{"tool": <identifier>}`. A step names a tool only (section 2.2). |
| `limits` | Optional. Whole numbers from 1 to 2^53 - 1. |
| `baseline` | Optional. `max_calls_per_tool_per_min` maps a tool to a rate. |
| `heartbeat` | Optional. Overrides the heartbeat defaults (`every_seconds` 10, `every_blocks` 10, `missed_after` 3). |
| `signals` | Optional. Overrides the signal thresholds of `docs/rfcs/deviation-signals.md`: `loop_repeats` (2 or more, default 3), `failure_streak` (1 or more, default 3), `budget_percents` (1 to 10 distinct whole percentages from 1 to 100, default 50, 80, 100). |
| `edge_keys` | Required. Maps an edge name to 1 to 16 public JWKs; `wrapper` must be present. Exactly the `pinned_keys` argument of the block verifier. |
| `tier` | Required. `quick` or `confined`. |
| `sig` | Required. Ed25519 by `requester.key` over the RFC 8785 bytes of the contract without `sig`; `kid` is that key's RFC 7638 thumbprint. |

Every object is closed: a member not listed is a schema failure. A JWK with a private member is a schema failure. Tool and model names that are not identifiers are written as the block format writes them, `"sha256:"` and the hex SHA-256 of their UTF-8 bytes.

**Digest of a contract:** `"sha256:" + hex(SHA-256(JCS(contract)))`, over the whole contract **with** `sig`, as for a block. `run_start.body.contract` carries it.

### 2.1 What is checked now, and what is not

Every member is covered by the signature. The verifier in section 3 checks the signature, the requester, the binding to the run and the edge keys. `scope`, `plan`, `limits`, `baseline`, `heartbeat` and `signals` are inputs to the deviation signals (`docs/rfcs/deviation-signals.md`). Members a run could not yet be checked against (domains, data classes, egress, cost, action tickets, hidden thresholds) are left out rather than carried unchecked: a member nothing checks would read as enforced.

### 2.2 Why a plan step names a tool only

Blocks carry arguments only as keyed commitments. A verifier can compare a tool name, but cannot match a wildcard pattern against a commitment. So a step is a tool name, and "off plan" stays a rule any verifier recomputes. Matching arguments against a pattern belongs to the edge, which sees them: a later version can have the edge record which step a call matched, as an observed fact in the block.

## 3. Verifying a run against its contract

1. **The contract.** It must be valid under the schema have an RFC 8785 form, and pin only usable public Ed25519 keys (including canonical unpadded base64url encodings) (`contract_schema_invalid`). `sig.kid` must be the thumbprint of `requester.key`, and the signature must verify with that key (`contract_signature_invalid`). If the verifier was given requester keys to trust, `requester.key` must be one of them (`requester_not_trusted`; an empty list trusts no one). A failure here ends verification: the edge keys come from the contract, and an unverified contract pins nothing.
2. **The run.** The blocks are verified as in `docs/rfcs/behavior-trace.md` section 4, with `edge_keys` as the pinned keys.
3. **The binding.** Only if no block failed on its own and the run has its one valid `run_start`: that `run_start` must name the contract's digest (`contract_not_bound`), and, if the contract names a manifest, the same manifest (`manifest_mismatch`). A forged or missing `run_start` binds nothing, so it is not compared.

The result is the run's: `verified`, `truncated` or `rejected`, with every code from steps 2 and 3. Malformed arguments (a non-list of blocks, a malformed trusted-key list, a bad block limit) are errors, checked before anything else.

Without trusted requester keys, `verified` says the contract is intact and signed by the key it names, not who holds that key. Binding a key to a person or workload (a passkey, a workload identity) is outside this format.

## 4. What `verified` does not establish

Everything `docs/rfcs/behavior-trace.md` section 5 says, and: that the requester read or understood the task; that the run kept to the scope, plan or limits (signals report that, later); or that the statement behind `statement_commitment` is any particular text until the requester discloses it with its salt.

## 5. How the two implementations are held to each other

Both run every vector in `examples/task-contract/` (`tests/test_task_contract.py`, `trust-record-verify/tests/contract.test.mjs`). `tests/test_task_contract_mutants.py` weakens each rule in both implementations and requires named vectors to catch every weakening. Every failure code has at least two vectors (`tests/test_adequacy_all_sets.py`).

## 6. Later work

Edge-observed plan matching for arguments; passkey (WebAuthn) requester signatures, which `sig.alg` leaves room for; contract amendments for long runs; and the members section 2.1 leaves out, each with the edge that observes it.
