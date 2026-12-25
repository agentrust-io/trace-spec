"""Unit tests for TR-ANC module."""

import hashlib
import threading
from typing import Any

import pytest

from trace_tests.inclusion import InclusionError, canonical_claim_bytes, verify_inclusion
from trace_tests.modules.tr_anc import check
from trace_tests.result import Status

_RECEIPT: dict[str, Any] = {
    "leaf_index": 0,
    "audit_path": [],
    "leaf_count": 1,
    "merkle_root": "sha256:" + "0" * 64,
}
_ENTRY: dict[str, Any] = {
    "ts": "2026-10-15T00:00:00Z",
    "merkle_root": "sha256:" + "0" * 64,
    "leaf_count": 1,
    "producer": "unit-test/1.0.0",
    "batch_id": "unit-1",
}


def _nested(depth: int = 100_000) -> list[Any]:
    value: list[Any] = []
    for _ in range(depth):
        value = [value]
    return value


def test_https_transparency_passes_the_shape_check_only():
    """A well-formed URI clears TR-ANC-001 and cannot clear TR-ANC-002 alone.

    Before #70 this asserted every finding passed, which is what let
    ``https://example.invalid/nothing-here`` earn a Level 2 badge. The URI says
    where the anchor lives; only a receipt shows the record is in it.
    """
    findings = check({"transparency": "https://scitt.example.org/receipts/abc123"})
    by_code = {f.code: f for f in findings}
    assert by_code["TR-ANC-001"].passed()
    assert by_code["TR-ANC-002"].failed()


def test_http_transparency_fails():
    failed = [
        f
        for f in check({"transparency": "http://scitt.example.org/receipts/abc123"})
        if f.failed()
    ]
    assert any(f.code == "TR-ANC-001" for f in failed), (
        "plain http transparency URI must be rejected; https only"
    )


def test_missing_transparency_fails():
    failed = [f for f in check({}) if f.failed()]
    assert any(f.code == "TR-ANC-001" for f in failed)


def test_non_string_transparency_fails():
    failed = [f for f in check({"transparency": 42}) if f.failed()]
    assert any(f.code == "TR-ANC-001" for f in failed)


def test_non_uri_scheme_fails():
    failed = [f for f in check({"transparency": "ftp://example.org/log"}) if f.failed()]
    assert any(f.code == "TR-ANC-001" for f in failed)


@pytest.mark.parametrize(
    "uri",
    [
        "https://scitt.example.org/receipts/abc 123",
        "https://scitt.example.org/receipts/abc\n",
        "https://scitt.example.org/receipts/\x00",
        "https://scitt.example.org/receipts/\x7f",
    ],
)
def test_transparency_with_whitespace_or_control_characters_fails(uri: str):
    failed = [f for f in check({"transparency": uri}) if f.failed()]
    assert any(f.code == "TR-ANC-001" for f in failed)


def test_unparseable_transparency_uri_fails():
    """A URI that raises during parsing, rather than parsing to a wrong scheme.

    `https://[` raises ValueError (Invalid IPv6 URL) inside urlparse. This is the
    only input that reaches the except branch, which measured margin 0: deleting
    that handler turned a clean FAIL into an uncaught exception with no test
    noticing.
    """
    failed = [f for f in check({"transparency": "https://["}) if f.failed()]
    assert any(f.code == "TR-ANC-001" for f in failed)
    assert any("could not parse" in f.message for f in failed)


def test_deeply_nested_claim_raises_inclusion_error_and_fails_tr_anc_002():
    claim = {
        "transparency": "https://registry.example.org/claim/1",
        "cnf": {
            "jwk": {
                "kty": "OKP",
                "crv": "Ed25519",
                "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
                "ext": _nested(100_000),
            }
        },
    }
    with pytest.raises(InclusionError, match="nests too deeply"):
        canonical_claim_bytes(claim)

    findings = check(claim, receipt=dict(_RECEIPT), entry=dict(_ENTRY))
    by_code = {f.code: f for f in findings}
    assert by_code["TR-ANC-002"].status is Status.FAIL
    assert "nests too deeply" in by_code["TR-ANC-002"].message


def test_non_json_serializable_claim_raises_inclusion_error_and_fails_tr_anc_002():
    claim = {
        "transparency": "https://registry.example.org/claim/1",
        "extra": object(),
    }
    with pytest.raises(InclusionError, match="not JSON serializable"):
        canonical_claim_bytes(claim)

    findings = check(claim, receipt=dict(_RECEIPT), entry=dict(_ENTRY))
    by_code = {f.code: f for f in findings}
    assert by_code["TR-ANC-002"].status is Status.FAIL
    assert "not JSON serializable" in by_code["TR-ANC-002"].message


@pytest.mark.parametrize(
    ("claim", "expected"),
    [
        ({"a": (1.5,)}, "non-integer number"),
        ({"a": (2**53,)}, "outside the safe-integer range"),
    ],
    ids=["tuple-float", "tuple-unsafe-int"],
)
def test_tuple_outside_anchor_profile_raises_inclusion_error_and_fails_tr_anc_002(
    claim: dict[str, Any], expected: str
):
    with pytest.raises(InclusionError, match=expected):
        canonical_claim_bytes(claim)

    trace = {"transparency": "https://registry.example.org/claim/1", **claim}
    findings = check(trace, receipt=dict(_RECEIPT), entry=dict(_ENTRY))
    by_code = {f.code: f for f in findings}
    assert by_code["TR-ANC-002"].status is Status.FAIL
    assert expected in by_code["TR-ANC-002"].message


@pytest.mark.parametrize(
    ("claim", "expected"),
    [
        ({"s": "\ud800"}, "surrogate"),
        ({"nested": ("\udfff",)}, "surrogate"),
        ({"\ud800key": 1}, "surrogate"),
        ({1: "val"}, "non-string object key"),  # type: ignore[dict-item]
    ],
    ids=["surrogate-value", "surrogate-tuple", "surrogate-key", "int-key"],
)
def test_surrogates_and_non_string_keys_raise_inclusion_error(
    claim: dict[str, Any], expected: str
):
    with pytest.raises(InclusionError, match=expected):
        canonical_claim_bytes(claim)


def _assert_cycle_refused(claim: dict[str, Any]) -> None:
    """Run in a thread so that a missing cycle check fails the test instead of hanging it."""
    caught: list[BaseException] = []

    def run() -> None:
        try:
            canonical_claim_bytes(claim)
        except BaseException as exc:  # noqa: BLE001 - the worker reports whatever it raised
            caught.append(exc)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(timeout=2)
    assert not worker.is_alive(), "canonical_claim_bytes did not return on a circular reference"
    assert len(caught) == 1 and isinstance(caught[0], InclusionError)
    assert "circular reference" in str(caught[0])


def test_cyclic_claim_raises_inclusion_error_while_shared_acyclic_succeeds():
    shared = {"k": 1}
    assert canonical_claim_bytes({"a": shared, "b": shared}) == b'{"a":{"k":1},"b":{"k":1}}'

    cyc_dict: dict[str, Any] = {}
    cyc_dict["self"] = cyc_dict
    _assert_cycle_refused(cyc_dict)

    cyc_list: list[Any] = []
    cyc_list.append(cyc_list)
    _assert_cycle_refused({"lst": cyc_list})


@pytest.mark.parametrize(
    ("extra", "receipt", "entry", "expected"),
    [
        ({}, {**_RECEIPT, "leaf_index": 10**5000}, _ENTRY, "receipt leaf_index must be"),
        ({}, {**_RECEIPT, "leaf_count": 10**5000}, _ENTRY, "receipt leaf_count must be"),
        ({}, _RECEIPT, {**_ENTRY, "leaf_count": 10**5000}, "registry entry leaf_count must be"),
        ({}, {**_RECEIPT, "audit_path": [10**5000]}, _ENTRY, "malformed hash value"),
        ({"n": 10**5000}, _RECEIPT, _ENTRY, "outside the safe-integer range"),
    ],
    ids=["leaf-index", "receipt-leaf-count", "entry-leaf-count", "audit-path-node", "claim-int"],
)
def test_oversized_native_int_fails_tr_anc_002_instead_of_raising(
    extra: dict[str, Any], receipt: dict[str, Any], entry: dict[str, Any], expected: str
):
    """An int past sys.get_int_max_str_digits() must not escape as a bare ValueError."""
    trace = {"transparency": "https://registry.example.org/claim/1", **extra}
    findings = check(trace, receipt=dict(receipt), entry=dict(entry))
    by_code = {f.code: f for f in findings}
    assert by_code["TR-ANC-002"].status is Status.FAIL
    assert expected in by_code["TR-ANC-002"].message


@pytest.mark.parametrize(
    "bad_receipt",
    [
        {**_RECEIPT, "leaf_index": True},
        {**_RECEIPT, "leaf_index": "0"},
        {**_RECEIPT, "leaf_index": 0.0},
        {**_RECEIPT, "leaf_index": 0.5},
        {**_RECEIPT, "leaf_index": -1},
        {**_RECEIPT, "leaf_index": 2**53},
        {**_RECEIPT, "leaf_count": 1.0},
        {**_RECEIPT, "leaf_count": 1.5},
        {**_RECEIPT, "leaf_count": 0},
        {**_RECEIPT, "leaf_count": 2**53},
        {**_RECEIPT, "leaf_index": 1, "leaf_count": 1},
    ],
)
def test_parse_proof_and_receipt_reject_invalid_leaf_index_or_count(
    bad_receipt: dict[str, Any]
):
    from trace_tests.inclusion import parse_proof, parse_receipt

    with pytest.raises(InclusionError):
        parse_proof(bad_receipt)
    with pytest.raises(InclusionError):
        parse_receipt(bad_receipt)


def test_verify_inclusion_refuses_safe_integer_upper_bound_violation() -> None:
    sibling = bytes(32)
    leaf = hashlib.sha256(b"\x00" + b"{}").digest()
    root = hashlib.sha256(b"\x01" + sibling + leaf).digest()
    # A valid root isolates the integer guard from ordinary proof rejection.
    assert verify_inclusion({}, 1, [sibling], 2, root) is True
    assert verify_inclusion({}, 2**53, [sibling], 2**53 + 1, root) is False


def test_proof_only_receipt_with_index_outside_entry_is_malformed() -> None:
    trace = {"transparency": "https://registry.example.org/claim/1"}
    receipt = {"leaf_index": 1, "audit_path": []}
    findings = check(trace, receipt=receipt, entry={**_ENTRY, "leaf_count": 1})
    by_code = {f.code: f for f in findings}
    assert by_code["TR-ANC-002"].status is Status.FAIL
    assert "malformed anchor receipt" in by_code["TR-ANC-002"].message
    assert "leaf_index 1 must be less than entry leaf_count 1" in by_code["TR-ANC-002"].message


@pytest.mark.parametrize(
    "bad_entry",
    [
        {**_ENTRY, "producer": "   "},
        {**_ENTRY, "batch_id": "   "},
        {**_ENTRY, "producer": "prod\n1.0"},
        {**_ENTRY, "producer": "prod\x1f1"},
        {**_ENTRY, "producer": "prod\x7f1.0"},
        {**_ENTRY, "producer": "\ud800"},
        {**_ENTRY, "batch_id": "batch\x001"},
        {**_ENTRY, "batch_id": "batch\x1f1"},
        {**_ENTRY, "batch_id": "batch\x7f1"},
        {**_ENTRY, "batch_id": "\udc00"},
        {**_ENTRY, "leaf_count": 2**53},
    ],
)
def test_parse_entry_rejects_space_only_or_control_identifiers_and_unsafe_leaf_count(
    bad_entry: dict[str, Any]
):
    from trace_tests.inclusion import parse_entry

    with pytest.raises(InclusionError):
        parse_entry(bad_entry)


@pytest.mark.parametrize(
    "identifier",
    ["Example Gateway 1.0", "Gateway-\u03b1-1.0", "\u00a0", "\u0085", "\ufeff"],
    ids=["inner-space", "non-ascii", "nbsp", "nel", "bom"],
)
def test_parse_entry_accepts_any_identifier_with_a_character_other_than_space(identifier: str):
    from trace_tests.inclusion import parse_entry

    entry = parse_entry({**_ENTRY, "producer": identifier, "batch_id": identifier})
    assert entry[2:] == (identifier, identifier)
