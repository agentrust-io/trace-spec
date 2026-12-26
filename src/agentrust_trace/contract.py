"""Task contracts (docs/rfcs/task-contract.md).

Experimental. Signs a task contract for its requester, verifies it, and verifies
a run against it: the contract pins the edge keys the run's blocks must be
signed with, and the run's run_start must name the contract.

Bad configuration (``trusted_requesters``, a non-list ``blocks``) raises
ValueError. A bad contract or run never raises: it is reported as codes.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import pathlib
from functools import lru_cache
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentrust_trace.behavior import (
    BLOCK_CODES, MAX_BLOCKS, _jcs, _pinned_index, _Validator, verify_run,
)
from agentrust_trace.sign import _b64url_decode, _pubkey_from_jwk, jwk_thumbprint, key_to_jwk

PROFILE = "agentrust-task-contract/experimental-v1"
SCHEMA_PATH = (
    pathlib.Path(__file__).resolve().parent / "schema" / "task-contract-experimental-v1.json"
)

CONTRACT_CODES = (
    "contract_schema_invalid",
    "contract_signature_invalid",
    "requester_not_trusted",
)
BINDING_CODES = ("contract_not_bound", "manifest_mismatch")


@lru_cache(maxsize=1)
def _validator() -> Any:
    return _Validator(json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))


def _signing_bytes(contract: dict[str, Any]) -> bytes:
    return _jcs({k: v for k, v in contract.items() if k != "sig"})


def contract_digest(contract: dict[str, Any]) -> str:
    """SHA-256 over the RFC 8785 form of the whole contract, sig included. This
    is what a run's run_start names. Raises ValueError for a value with no
    RFC 8785 form."""
    return "sha256:" + hashlib.sha256(_jcs(contract)).hexdigest()


def sign_contract(contract: dict[str, Any], key: Ed25519PrivateKey) -> dict[str, Any]:
    """Return a copy of *contract* with ``sig`` set by the requester's *key*.

    Raises ValueError for a contract that is not a JSON object or has no RFC 8785
    form, a key that is not an Ed25519 private key, or a key other than the one
    the contract names as the requester's.
    """
    if not isinstance(contract, dict):
        raise ValueError(f"contract must be a JSON object, got {type(contract).__name__}")
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"key must be an Ed25519 private key, got {type(key).__name__}")
    requester = contract.get("requester")
    named = requester.get("key") if isinstance(requester, dict) else None
    if named is not None and named != key_to_jwk(key):
        raise ValueError("key is not the requester key the contract names")
    unsigned = {k: copy.deepcopy(v) for k, v in contract.items() if k != "sig"}
    value = base64.urlsafe_b64encode(key.sign(_signing_bytes(unsigned))).rstrip(b"=").decode()
    return {
        **unsigned,
        "sig": {"alg": "Ed25519", "kid": jwk_thumbprint(key_to_jwk(key)), "value": value},
    }


def _trusted(trusted_requesters: Any) -> set[str] | None:
    if trusted_requesters is None:
        return None
    if not isinstance(trusted_requesters, list):
        raise ValueError("trusted_requesters must be a list of JWKs or None")
    for jwk in trusted_requesters:
        _pubkey_from_jwk(jwk)  # refuses non-Ed25519 and private keys
    return {jwk_thumbprint(jwk) for jwk in trusted_requesters}


def _contract_codes(contract: Any, trusted: set[str] | None) -> set[str]:
    try:
        if not _validator().is_valid(contract):
            return {"contract_schema_invalid"}
        # The signer controls these keys, unlike verify_run's caller-supplied pins.
        _pinned_index(contract["edge_keys"])
        signed = _signing_bytes(contract)
    except (ValueError, RecursionError):
        return {"contract_schema_invalid"}
    jwk = contract["requester"]["key"]
    try:
        if contract["sig"]["kid"] != jwk_thumbprint(jwk):
            raise ValueError("sig.kid is not the requester key")
        raw = _b64url_decode(contract["sig"]["value"], field="sig.value")
        _pubkey_from_jwk(jwk).verify(raw, signed)
    except (InvalidSignature, ValueError):
        return {"contract_signature_invalid"}
    if trusted is not None and jwk_thumbprint(jwk) not in trusted:
        return {"requester_not_trusted"}
    return set()


def verify_contract(contract: Any, *, trusted_requesters: Any = None) -> dict[str, Any]:
    """Verify a contract on its own.

    Returns ``{"classification": "verified" | "rejected", "codes": [...]}``.

    Without *trusted_requesters*, ``verified`` means the contract is intact and
    signed by the key it names, not that the key belongs to anyone in
    particular. Pass the requester keys you trust (JWKs) to check that too.
    """
    codes = _contract_codes(contract, _trusted(trusted_requesters))
    if codes:
        return {"classification": "rejected", "codes": sorted(codes)}
    return {"classification": "verified", "codes": []}


def verify_contracted_run(
    blocks: Any,
    contract: Any,
    *,
    trusted_requesters: Any = None,
    max_blocks: int | None = MAX_BLOCKS,
) -> dict[str, Any]:
    """Verify a run against the contract it was started under.

    The contract must verify (see verify_contract); the blocks are then verified
    with the edge keys it pins, and the run's run_start must name this contract
    and, if the contract names a manifest, that manifest.

    Returns ``{"classification": "verified" | "truncated" | "rejected",
    "codes": [...]}``, as verify_run does.
    """
    trusted = _trusted(trusted_requesters)
    if not isinstance(blocks, list):
        raise ValueError("blocks must be a list")
    if max_blocks is not None and (
        isinstance(max_blocks, bool) or not isinstance(max_blocks, int) or max_blocks < 0
    ):
        raise ValueError("max_blocks must be a non-negative integer or None")
    codes = _contract_codes(contract, trusted)
    if codes:
        return {"classification": "rejected", "codes": sorted(codes)}
    run = verify_run(blocks, contract["edge_keys"], max_blocks=max_blocks)
    codes = set(run["codes"])
    # Binding is checked only on a run whose blocks are authentic and whose
    # run_start is the one valid start; otherwise run_start proves nothing.
    if not codes.intersection(BLOCK_CODES) and "run_start_invalid" not in codes:
        [start] = [b for b in blocks if b["kind"] == "run_start"][:1]
        if start["body"].get("contract") != contract_digest(contract):
            codes.add("contract_not_bound")
        if "manifest" in contract and start["body"].get("manifest") != contract["manifest"]:
            codes.add("manifest_mismatch")
    if codes:
        return {"classification": "rejected", "codes": sorted(codes)}
    return run
