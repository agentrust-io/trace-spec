"""Build the task-contract vectors (docs/rfcs/task-contract.md).

Raw primitives only, like the behavior-trace vectors whose block builder this
reuses, so the vectors check agentrust_trace.contract instead of copying it.
Fixed seeds and deterministic Ed25519 make every run write the same bytes.

Each vector is ``verify_contracted_run(blocks, contract, trusted_requesters)``
and its expected result.

    python examples/task-contract/gen_vectors.py
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import pathlib
from typing import Any

import rfc8785

OUT = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "behavior_vectors", OUT.parent / "behavior-trace" / "gen_vectors.py"
)
assert _spec is not None and _spec.loader is not None
bt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bt)

PROFILE = "agentrust-task-contract/experimental-v1"
REQUESTER = bt._key(21)
ROGUE = bt._key(22)
MANIFEST = "sha256:" + "d" * 64
STATEMENT = "sha256:" + hashlib.sha256(b"\x01" * 32 + b"Book the cheapest flight").hexdigest()


def sign(contract: dict[str, Any], key: Any = REQUESTER, kid_key: Any = None) -> dict[str, Any]:
    body = {k: v for k, v in contract.items() if k != "sig"}
    value = bt._b64(key.sign(rfc8785.dumps(body)))
    kid = bt._kid(kid_key if kid_key is not None else key)
    return {**body, "sig": {"alg": "Ed25519", "kid": kid, "value": value}}


def digest(contract: dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(rfc8785.dumps(contract)).hexdigest()


_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _noncanonical(x: str) -> str:
    """The same 32 bytes spelled with a non-zero unused low bit: a lenient decoder
    reads the same key, a strict one refuses it."""
    return x[:-1] + _B64[_B64.index(x[-1]) | 1]


def full() -> dict[str, Any]:
    return {
        "v": PROFILE,
        "requester": {"id": "spiffe://example.org/user/alice", "key": bt._jwk(REQUESTER)},
        "name": "Book a trip to Lisbon",
        "manifest": MANIFEST,
        "intent_ref": "sha256:" + "e" * 64,
        "task": {"statement_commitment": STATEMENT},
        "scope": {"tools": ["search", "book"], "models": [bt.MODEL]},
        "plan": [{"tool": "search"}, {"tool": "book"}],
        "limits": {"max_steps": 200, "max_seconds": 1800,
                   "max_input_tokens": 100000, "max_output_tokens": 20000},
        "baseline": {"max_calls_per_tool_per_min": {"search": 20}},
        "heartbeat": {"every_seconds": 10, "every_blocks": 10, "missed_after": 3},
        "signals": {"loop_repeats": 3, "failure_streak": 3, "budget_percents": [50, 80, 100]},
        "edge_keys": {e: [bt._jwk(bt.KEYS[e])] for e in ("wrapper", "model-gateway", "cmcp")},
        "tier": "quick",
    }


def minimal() -> dict[str, Any]:
    return {
        "v": PROFILE,
        "requester": {"id": "workload:ci-runner", "key": bt._jwk(REQUESTER)},
        "task": {"statement_commitment": STATEMENT},
        "edge_keys": {"wrapper": [bt._jwk(bt.KEYS["wrapper"])]},
        "tier": "quick",
    }


def steps(start_body: dict[str, Any]) -> list[dict[str, Any]]:
    """A run under the contract: a model call asking for a tool, the tool call, the end."""
    return [
        {"label": "W0", "edge": "wrapper", "kind": "run_start", "body": start_body},
        {"label": "M0", "edge": "model-gateway", "kind": "model_call", "parents": ["W0"],
         "body": {"model": bt.MODEL, "request": bt.c(1), "response": bt.c(2),
                  "requested_tools": [{"tool": "search", "args": bt.c(3)}]}},
        {"label": "C0", "edge": "cmcp", "kind": "tool_call", "parents": ["M0"],
         "body": {"tool": "search", "args": bt.c(3), "decision": "allow"}},
        {"label": "W1", "edge": "wrapper", "kind": "run_end", "parents": ["C0"],
         "body": {"outcome": "completed"}},
    ]


def bound(contract: dict[str, Any]) -> dict[str, Any]:
    body = {"contract": digest(contract)}
    if "manifest" in contract:
        body["manifest"] = contract["manifest"]
    return body


def changed(contract: dict[str, Any], path: str, value: Any) -> dict[str, Any]:
    """A copy with one member set (``a/b/c``); ``...`` removes it."""
    out = copy.deepcopy(contract)
    *parents, last = path.split("/")
    node = out
    for p in parents:
        node = node[p]
    if value is ...:
        del node[last]
    else:
        node[last] = value
    return out


Vector = tuple[str, str, Any, list[dict[str, Any]], Any, str, list[str]]


def vectors() -> list[Vector]:
    good = sign(full())
    run = bt.build(steps(bound(good)))
    small = sign(minimal())
    small_run = bt.build([
        {"label": "W0", "edge": "wrapper", "kind": "run_start", "body": bound(small)},
        {"label": "W1", "edge": "wrapper", "kind": "run_end", "body": {"outcome": "completed"}},
    ])
    trusted = [bt._jwk(REQUESTER)]

    def schema(name: str, why: str, contract: Any) -> Vector:
        return (name, why, contract, run, None, "rejected", ["contract_schema_invalid"])

    def resigned(path: str, value: Any) -> dict[str, Any]:
        return sign(changed(full(), path, value))

    other = sign(changed(full(), "tier", "confined"))
    unbound = bt.build(steps({"manifest": MANIFEST}))
    misbound = bt.build(steps(bound(other)))
    wrong_manifest = bt.build(steps({"contract": digest(good), "manifest": "sha256:" + "f" * 64}))
    gap_steps = steps(bound(good))
    gap_steps[2]["seq"] = 1
    noncanonical = changed(full(), "requester/key/x", _noncanonical(bt._jwk(REQUESTER)["x"]))
    rogue_edge = changed(full(), "edge_keys/cmcp", [bt._jwk(bt.ROGUE)])
    swapped = changed(full(), "edge_keys/cmcp", [bt._jwk(bt.KEYS["model-gateway"])])
    swapped["edge_keys"]["model-gateway"] = [bt._jwk(bt.KEYS["cmcp"])]
    wrapper_gap = steps(bound(good))
    wrapper_gap[3]["seq"] = 2
    forged = copy.deepcopy(run)
    forged[1]["body"]["model"] = "other-model"  # breaks M0's signature
    bad_sig_run = copy.deepcopy(unbound)
    bad_sig_run[2]["body"]["decision"] = "deny"  # breaks C0's signature

    return [
        ("01-valid-full", "every field, a run on three edges", good, run, None,
         "verified", []),
        ("02-valid-minimal", "required fields only, wrapper only", small, small_run, None,
         "verified", []),
        ("03-valid-trusted-requester", "the requester is one the verifier trusts", good, run,
         trusted, "verified", []),
        ("04-truncated-no-run-end", "the run has not ended", good, run[:-1], None,
         "truncated", []),
        schema("05-schema-unknown-member", "a member the profile does not define",
               resigned("deadline", 5)),
        schema("06-schema-private-key-member", "the requester key carries its private part",
               sign(changed(full(), "requester/key/d", "A" * 43))),
        schema("07-schema-no-wrapper-key", "edge_keys pins no wrapper key",
               resigned("edge_keys/wrapper", ...)),
        schema("08-schema-limit-zero", "a limit of 0", resigned("limits/max_steps", 0)),
        # Unsignable (no RFC 8785 form), so set after signing, as an attacker would.
        schema("09-schema-limit-beyond-safe", "a limit beyond 2^53 - 1",
               changed(good, "limits/max_seconds", 2**53)),
        schema("10-schema-tool-not-identifier", "a scope tool with a space",
               resigned("scope/tools", ["web search"])),
        schema("11-schema-unknown-edge", "a key pinned for an edge that does not exist",
               resigned("edge_keys/printer", [bt._jwk(bt.ROGUE)])),
        schema("12-schema-not-an-object", "the contract is a list", [good]),
        schema("13-schema-no-sig", "the contract is unsigned", full()),
        schema("14-schema-baseline-name", "a baseline names a non-identifier",
               resigned("baseline/max_calls_per_tool_per_min", {"a b": 1})),
        schema("33-schema-budget-percent-over-100", "a budget percent above 100",
               resigned("signals/budget_percents", [50, 150])),
        schema("34-schema-loop-repeats-one", "a loop of one call is no loop",
               resigned("signals/loop_repeats", 1)),
        schema("35-schema-name-empty", "the run's name is empty", resigned("name", "")),
        ("36-schema-edge-key-noncanonical", "a signed contract pins a noncanonical wrapper key",
         sign(changed(minimal(), "edge_keys/wrapper", [
             {**bt._jwk(bt.KEYS["wrapper"]), "x": "_" * 43}])), [], None,
         "rejected", ["contract_schema_invalid"]),
        schema("37-schema-later-edge-key-noncanonical",
               "a valid first key does not excuse a noncanonical second key on another edge",
               resigned("edge_keys/cmcp", [bt._jwk(bt.KEYS["cmcp"]),
                                           {**bt._jwk(bt.ROGUE),
                                            "x": _noncanonical(bt._jwk(bt.ROGUE)["x"])}])),
        ("15-signature-body-changed", "the task changed after signing",
         changed(good, "task/statement_commitment", "sha256:" + "0" * 64), run, None,
         "rejected", ["contract_signature_invalid"]),
        ("16-signature-other-key", "signed by a key other than the requester's",
         sign(full(), key=ROGUE, kid_key=REQUESTER), run, None,
         "rejected", ["contract_signature_invalid"]),
        ("17-signature-kid-not-requester", "sig.kid names another key",
         sign(full(), kid_key=ROGUE), run, None, "rejected", ["contract_signature_invalid"]),
        ("18-signature-key-noncanonical", "the requester key's x is not canonical base64url",
         sign(noncanonical), run, None, "rejected", ["contract_signature_invalid"]),
        ("19-requester-not-trusted", "a valid contract from a requester not trusted", good, run,
         [bt._jwk(ROGUE)], "rejected", ["requester_not_trusted"]),
        ("20-not-bound-missing", "run_start names no contract", good, unbound, None,
         "rejected", ["contract_not_bound"]),
        ("21-not-bound-other", "run_start names another contract", good, misbound, None,
         "rejected", ["contract_not_bound"]),
        ("22-manifest-mismatch", "run_start names another manifest", good, wrong_manifest, None,
         "rejected", ["manifest_mismatch"]),
        ("23-edge-key-not-pinned", "the contract pins another key for cmcp",
         sign(rogue_edge), bt.build(steps(bound(sign(rogue_edge)))), None,
         "rejected", ["key_not_pinned"]),
        ("24-edge-keys-swapped", "each key pinned for the other edge",
         sign(swapped), bt.build(steps(bound(sign(swapped)))), None,
         "rejected", ["key_not_pinned"]),
        ("25-run-chain-gap", "a run fault is reported with the binding intact", good,
         bt.build(gap_steps), None, "rejected", ["chain_gap"]),
        ("26-run-start-missing", "no run_start: binding is not checked", good, run[1:], None,
         "rejected", ["run_start_invalid"]),
        ("27-block-invalid-binding-unchecked",
         "a forged block: binding is not checked on an unverified run", good, bad_sig_run, None,
         "rejected", ["signature_invalid"]),
        ("28-manifest-missing", "the contract names a manifest, run_start none", good,
         bt.build(steps({"contract": digest(good)})), None, "rejected", ["manifest_mismatch"]),
        ("29-requester-trust-list-empty", "the verifier trusts no requester", good, run, [],
         "rejected", ["requester_not_trusted"]),
        ("30-run-empty", "no blocks at all", good, [], None, "rejected", ["run_start_invalid"]),
        ("31-run-chain-gap-wrapper", "the wrapper chain skips a seq", good,
         bt.build(wrapper_gap), None, "rejected", ["chain_gap"]),
        ("32-block-forged-in-bound-run", "a model block changed after signing", good,
         forged, None, "rejected", ["signature_invalid"]),
    ]


def documents() -> dict[str, str]:
    """File name -> the text written for it."""
    out = {}
    for name, description, contract, blocks, trusted, classification, codes in vectors():
        doc = {
            "description": description,
            "contract": contract,
            "blocks": blocks,
            "trusted_requesters": trusted,
            "expected": {"classification": classification, "codes": codes},
        }
        out[f"{name}.json"] = json.dumps(doc, indent=2) + "\n"
    return out


def main() -> None:
    for old in OUT.glob("*.json"):
        old.unlink()
    for name, text in documents().items():
        (OUT / name).write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
