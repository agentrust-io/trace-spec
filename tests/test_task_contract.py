"""agentrust_trace.contract against the task-contract vectors, and in a real run."""

from __future__ import annotations

import json
import pathlib
import importlib.util
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentrust_trace import key_to_jwk
from agentrust_trace.contract import (
    BINDING_CODES,
    CONTRACT_CODES,
    contract_digest,
    sign_contract,
    verify_contract,
    verify_contracted_run,
)
from agentrust_trace.edge import EdgeChain, start_run

ROOT = pathlib.Path(__file__).resolve().parents[1]
DIR = ROOT / "examples" / "task-contract"
VECTORS = sorted(DIR.glob("*.json"))


def _load(path: pathlib.Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def test_all_vectors_were_found() -> None:
    assert len(VECTORS) == 37


@pytest.mark.parametrize("path", VECTORS, ids=lambda p: p.stem)
def test_vector(path: pathlib.Path) -> None:
    v = _load(path)
    got = verify_contracted_run(
        v["blocks"], v["contract"], trusted_requesters=v["trusted_requesters"]
    )
    assert got == v["expected"]


@pytest.mark.parametrize("path", VECTORS, ids=lambda p: p.stem)
def test_verify_contract_agrees_with_contract_half_of_vector(path: pathlib.Path) -> None:
    v = _load(path)
    codes = [code for code in v["expected"]["codes"] if code in CONTRACT_CODES]
    assert verify_contract(v["contract"], trusted_requesters=v["trusted_requesters"]) == {
        "classification": "rejected" if codes else "verified", "codes": codes,
    }


def test_every_contract_and_binding_code_has_a_vector() -> None:
    seen = {code for p in VECTORS for code in _load(p)["expected"]["codes"]}
    assert set(CONTRACT_CODES) | set(BINDING_CODES) <= seen


def _generator() -> Any:
    spec = importlib.util.spec_from_file_location("contract_vectors", DIR / "gen_vectors.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_committed_vectors_are_what_the_generator_writes() -> None:
    committed = {p.name: p.read_text(encoding="utf-8") for p in VECTORS}
    assert _generator().documents() == committed


def test_signer_matches_the_generator() -> None:
    # Same seed as gen_vectors.py; Ed25519 is deterministic, so the bytes must match.
    contract = _load(DIR / "01-valid-full.json")["contract"]
    requester = Ed25519PrivateKey.from_private_bytes(bytes([21]) * 32)
    assert sign_contract(contract, requester) == contract


# ── A real run under a contract ──────────────────────────────────────────────


def _contract(requester: Ed25519PrivateKey, edges: dict[str, Ed25519PrivateKey]) -> dict[str, Any]:
    return {
        "v": "agentrust-task-contract/experimental-v1",
        "requester": {"id": "workload:test", "key": key_to_jwk(requester)},
        "task": {"statement_commitment": "sha256:" + "1" * 64},
        "scope": {"tools": ["search"]},
        "edge_keys": {edge: [key_to_jwk(key)] for edge, key in edges.items()},
        "tier": "quick",
    }


@pytest.mark.parametrize("case", ["wrapper_only", "later_cmcp_key"])
@pytest.mark.parametrize("verify_run", [False, True], ids=["contract", "contracted_run"])
def test_malformed_pinned_edge_key_is_a_code(case: str, verify_run: bool) -> None:
    requester = Ed25519PrivateKey.generate()
    unsigned = _contract(requester, {"wrapper": requester, "cmcp": requester})
    invalid = {"kty": "OKP", "crv": "Ed25519", "x": "_" * 43}
    if case == "wrapper_only":
        unsigned["edge_keys"]["wrapper"] = [invalid]
    else:
        unsigned["edge_keys"]["cmcp"].append(invalid)
    signed = sign_contract(unsigned, requester)
    result = verify_contracted_run([], signed) if verify_run else verify_contract(signed)
    assert result == {"classification": "rejected", "codes": ["contract_schema_invalid"]}


def test_a_run_started_under_a_signed_contract_verifies() -> None:
    requester = Ed25519PrivateKey.generate()
    keys = {"wrapper": Ed25519PrivateKey.generate(), "cmcp": Ed25519PrivateKey.generate()}
    contract = sign_contract(_contract(requester, keys), requester)
    assert verify_contract(contract, trusted_requesters=[key_to_jwk(requester)]) == {
        "classification": "verified", "codes": [],
    }
    blocks: list[dict[str, Any]] = []
    wrapper = start_run(keys["wrapper"], contract=contract_digest(contract), sink=blocks.append)
    cmcp = EdgeChain("cmcp", keys["cmcp"], run_id=wrapper.run_id, sink=blocks.append)
    cmcp.append("tool_call", {"tool": "search", "args": "hmac-sha256:" + "0" * 64,
                              "decision": "allow"})
    wrapper.append("run_end", {"outcome": "completed"})
    assert verify_contracted_run(blocks, contract) == {"classification": "verified", "codes": []}


def test_sign_contract_refuses_a_key_the_contract_does_not_name() -> None:
    requester, other = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="requester key"):
        sign_contract(_contract(requester, {"wrapper": requester}), other)


@pytest.mark.parametrize("contract", [None, [], "x"])
def test_sign_contract_refuses_a_non_object(contract: Any) -> None:
    with pytest.raises(ValueError, match="JSON object"):
        sign_contract(contract, Ed25519PrivateKey.generate())


def test_sign_contract_refuses_a_non_key() -> None:
    with pytest.raises(ValueError, match="Ed25519 private key"):
        sign_contract({}, "a-key")  # type: ignore[arg-type]


def test_sign_contract_does_not_alias_its_input() -> None:
    requester = Ed25519PrivateKey.generate()
    unsigned = _contract(requester, {"wrapper": requester})
    signed = sign_contract(unsigned, requester)
    signed["scope"]["tools"].append("other")
    assert unsigned["scope"]["tools"] == ["search"]


def test_contract_digest_covers_the_signature() -> None:
    requester = Ed25519PrivateKey.generate()
    a = sign_contract(_contract(requester, {"wrapper": requester}), requester)
    b = {**a, "sig": {**a["sig"], "value": "A" * 86}}
    assert contract_digest(a) != contract_digest(b)
    with pytest.raises(ValueError):
        contract_digest({"n": float("nan")})


@pytest.mark.parametrize("trusted", ["a-string", [{"kty": "RSA"}], [{"kty": "OKP"}]])
def test_bad_trusted_requesters_is_a_config_error(trusted: Any) -> None:
    with pytest.raises(ValueError):
        verify_contract({}, trusted_requesters=trusted)
    with pytest.raises(ValueError):
        verify_contracted_run([], {}, trusted_requesters=trusted)


@pytest.mark.parametrize("max_blocks", [-1, True, "10"])
def test_bad_max_blocks_is_a_config_error_even_with_a_bad_contract(max_blocks: Any) -> None:
    with pytest.raises(ValueError, match="max_blocks"):
        verify_contracted_run([], {}, max_blocks=max_blocks)


def test_non_list_blocks_is_a_config_error() -> None:
    with pytest.raises(ValueError, match="blocks must be a list"):
        verify_contracted_run({}, {})


@pytest.mark.parametrize("contract", [None, 1, "x", {"v": 1}, {"n": float("nan")}, [[[]]]])
def test_junk_contracts_are_codes_not_exceptions(contract: Any) -> None:
    assert verify_contract(contract)["codes"] == ["contract_schema_invalid"]


def test_a_deeply_nested_contract_is_a_code() -> None:
    deep: Any = []
    for _ in range(100_000):
        deep = [deep]
    assert verify_contract({"v": deep})["codes"] == ["contract_schema_invalid"]


@pytest.mark.parametrize("name", ["Weather in Tokyo", "x" * 200, "日本の天気"])
def test_a_contract_may_carry_a_name_the_requester_chose(name: str) -> None:
    requester = Ed25519PrivateKey.generate()
    named = {**_contract(requester, {"wrapper": requester}), "name": name}
    contract = sign_contract(named, requester)
    assert verify_contract(contract, trusted_requesters=[key_to_jwk(requester)]) == {
        "classification": "verified", "codes": [],
    }
    # Signed with the rest: changing it breaks the signature.
    changed = {**contract, "name": name + "!"} if len(name) < 200 else {**contract, "name": "other"}
    assert verify_contract(changed, trusted_requesters=[key_to_jwk(requester)])["codes"] != []


@pytest.mark.parametrize("name", ["", "x" * 201, 7, None])
def test_a_name_outside_its_bounds_is_refused(name: Any) -> None:
    requester = Ed25519PrivateKey.generate()
    named = {**_contract(requester, {"wrapper": requester}), "name": name}
    contract = sign_contract(named, requester)
    assert verify_contract(contract, trusted_requesters=[key_to_jwk(requester)]) == {
        "classification": "rejected", "codes": ["contract_schema_invalid"],
    }
