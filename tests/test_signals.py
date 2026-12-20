"""agentrust_trace.signals against the deviation-signal vectors, and in a real run."""

from __future__ import annotations

import importlib.util
import json
import pathlib
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentrust_trace import key_to_jwk
from agentrust_trace.contract import contract_digest, sign_contract
from agentrust_trace.edge import EdgeChain, start_run
from agentrust_trace.signals import DEFAULTS, RULESET, SEVERITY, run_report

ROOT = pathlib.Path(__file__).resolve().parents[1]
DIR = ROOT / "examples" / "signals"
VECTORS = sorted(DIR.glob("*.json"))


def _load(path: pathlib.Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def test_all_vectors_were_found() -> None:
    assert len(VECTORS) == 25


@pytest.mark.parametrize("path", VECTORS, ids=lambda p: p.stem)
def test_vector(path: pathlib.Path) -> None:
    v = _load(path)
    assert run_report(v["blocks"], v["contract"]) == v["expected"]


def test_every_rule_fires_in_at_least_two_vectors() -> None:
    fired: dict[str, int] = {}
    for p in VECTORS:
        for name in {f["signal"] for f in _load(p)["expected"]["signals"] or []}:
            fired[name] = fired.get(name, 0) + 1
    assert set(fired) == set(SEVERITY)
    assert all(n >= 2 for n in fired.values()), fired


def test_the_committed_vectors_are_what_the_generator_writes() -> None:
    spec = importlib.util.spec_from_file_location("signal_vectors", DIR / "gen_vectors.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.documents() == {p.name: p.read_text(encoding="utf-8") for p in VECTORS}


def test_a_real_run_reports_what_it_did() -> None:
    requester = Ed25519PrivateKey.generate()
    keys = {e: Ed25519PrivateKey.generate() for e in ("wrapper", "cmcp")}
    contract = sign_contract({
        "v": "agentrust-task-contract/experimental-v1",
        "requester": {"id": "workload:test", "key": key_to_jwk(requester)},
        "task": {"statement_commitment": "sha256:" + "1" * 64},
        "scope": {"tools": ["search"]},
        "edge_keys": {e: [key_to_jwk(k)] for e, k in keys.items()},
        "tier": "quick",
    }, requester)
    blocks: list[dict[str, Any]] = []
    clock = iter(range(1_800_000_000_000, 1_800_000_100_000, 1000)).__next__
    wrapper = start_run(keys["wrapper"], contract=contract_digest(contract),
                        sink=blocks.append, clock=clock)
    cmcp = EdgeChain("cmcp", keys["cmcp"], run_id=wrapper.run_id, sink=blocks.append, clock=clock)
    cmcp.append("tool_call", {"tool": "rm_rf", "args": "hmac-sha256:" + "0" * 64,
                              "decision": "deny"})
    wrapper.append("run_end", {"outcome": "completed"})
    report = run_report(blocks, contract)
    assert report["ruleset"] == RULESET
    assert report["verification"] == {"classification": "verified", "codes": []}
    assert [(f["signal"], f["tool"]) for f in report["signals"]] == [
        ("first_touch.tool", "rm_rf"), ("out_of_scope.tool", "rm_rf"),
    ]


def test_signals_never_alias_the_defaults() -> None:
    v = _load(VECTORS[0])
    run_report(v["blocks"], v["contract"])
    assert DEFAULTS == {"loop_repeats": 3, "failure_streak": 3, "budget_percents": [50, 80, 100]}


@pytest.mark.parametrize(
    "call",
    [
        lambda: run_report({}, {}),
        lambda: run_report([], {}, trusted_requesters="x"),
        lambda: run_report([], {}, max_blocks=-1),
    ],
)
def test_bad_configuration_raises(call: Any) -> None:
    with pytest.raises(ValueError):
        call()
