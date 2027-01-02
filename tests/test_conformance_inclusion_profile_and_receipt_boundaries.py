"""Behavioral boundary checks for conformance inclusion profile and receipt parsing (#625)."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from typing import Any

import pytest

_CONFORMANCE_SRC = str(Path(__file__).resolve().parents[1] / "conformance" / "src")
if sys.path[:1] != [_CONFORMANCE_SRC]:
    sys.path.insert(0, _CONFORMANCE_SRC)

from trace_tests.inclusion import (  # type: ignore[import-untyped] # noqa: E402
    InclusionError,
    canonical_claim_bytes,
    parse_entry,
    parse_proof,
    parse_receipt,
    verify_inclusion,
)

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
def test_canonical_claim_bytes_rejects_surrogates_and_non_string_keys(
    claim: dict[str, Any], expected: str
) -> None:
    with pytest.raises(InclusionError, match=expected):
        canonical_claim_bytes(claim)


def test_canonical_claim_bytes_rejects_cycles_and_allows_shared_acyclic() -> None:
    import threading

    def _assert_cycle_rejected(claim: dict[str, Any]) -> None:
        caught: list[BaseException] = []

        def _run_cyclic() -> None:
            try:
                canonical_claim_bytes(claim)
            except BaseException as exc:
                caught.append(exc)

        worker = threading.Thread(target=_run_cyclic, daemon=True)
        worker.start()
        worker.join(timeout=0.25)
        assert not worker.is_alive(), "canonical_claim_bytes hung on a circular reference"
        assert len(caught) == 1 and isinstance(caught[0], InclusionError)
        assert "circular reference" in str(caught[0])

    shared = {"k": 1}
    assert canonical_claim_bytes({"a": shared, "b": shared}) == b'{"a":{"k":1},"b":{"k":1}}'

    cyc_dict: dict[str, Any] = {}
    cyc_dict["self"] = cyc_dict
    _assert_cycle_rejected(cyc_dict)

    cyc_list: list[Any] = []
    cyc_list.append(cyc_list)
    _assert_cycle_rejected({"lst": cyc_list})


@pytest.mark.parametrize(
    ("bad_receipt", "expected_match"),
    [
        ({**_RECEIPT, "leaf_index": True}, "receipt leaf_index must be a non-negative integer"),
        ({**_RECEIPT, "leaf_index": "0"}, "receipt leaf_index must be a non-negative integer"),
        ({**_RECEIPT, "leaf_index": 0.0}, "receipt leaf_index must be a non-negative integer"),
        ({**_RECEIPT, "leaf_index": 0.5}, "receipt leaf_index must be a non-negative integer"),
        ({**_RECEIPT, "leaf_index": -1}, "receipt leaf_index must be a non-negative integer"),
        ({**_RECEIPT, "leaf_index": 2**53}, "receipt leaf_index must be a non-negative integer"),
        ({**_RECEIPT, "leaf_count": 1.0}, "receipt leaf_count must be an integer >= 1"),
        ({**_RECEIPT, "leaf_count": 1.5}, "receipt leaf_count must be an integer >= 1"),
        ({**_RECEIPT, "leaf_count": 0}, "receipt leaf_count must be an integer >= 1"),
        ({**_RECEIPT, "leaf_count": -1}, "receipt leaf_count must be an integer >= 1"),
        ({**_RECEIPT, "leaf_count": 2**53}, "receipt leaf_count must be an integer >= 1"),
        ({**_RECEIPT, "leaf_index": 1, "leaf_count": 1}, "must be less than leaf_count"),
    ],
)
def test_parse_proof_and_receipt_reject_invalid_leaf_index_or_count(
    bad_receipt: dict[str, Any], expected_match: str
) -> None:
    assert parse_receipt(_RECEIPT)[0] == 0
    assert parse_proof({"leaf_index": 2**53 - 1, "audit_path": []})[0] == 2**53 - 1
    assert (
        parse_receipt({**_RECEIPT, "leaf_index": 2**53 - 2, "leaf_count": 2**53 - 1})[2]
        == 2**53 - 1
    )
    with pytest.raises(InclusionError, match=expected_match):
        parse_proof(bad_receipt)
    with pytest.raises(InclusionError, match=expected_match):
        parse_receipt(bad_receipt)


def test_parse_proof_without_leaf_count_rejects_leaf_index_above_safe_int() -> None:
    assert parse_proof({"leaf_index": 2**53 - 1, "audit_path": []})[0] == 2**53 - 1
    with pytest.raises(
        InclusionError, match="receipt leaf_index must be a non-negative integer"
    ):
        parse_proof({"leaf_index": 2**53, "audit_path": []})


def test_verify_inclusion_refuses_out_of_range_indices_even_if_called_directly() -> None:
    sibling = bytes(32)
    leaf = hashlib.sha256(b"\x00" + b"{}").digest()
    root = hashlib.sha256(b"\x01" + sibling + leaf).digest()
    # A valid root isolates the integer guard from ordinary proof rejection.
    assert verify_inclusion({}, 1, [sibling], 2, root) is True
    assert verify_inclusion({}, 2**53, [sibling], 2**53 + 1, root) is False


def test_verify_inclusion_takes_exact_integers_only_like_the_parsers() -> None:
    class Index(int):
        pass

    sibling = bytes(32)
    leaf = hashlib.sha256(b"\x00" + b"{}").digest()
    root = hashlib.sha256(b"\x01" + sibling + leaf).digest()
    assert verify_inclusion({}, 1, [sibling], 2, root) is True
    for index, count in [(Index(1), 2), (1, Index(2)), (True, 2), (1, True)]:
        assert verify_inclusion({}, index, [sibling], count, root) is False  # type: ignore[arg-type]


# Past sys.get_int_max_str_digits() (4300 by default), so repr() or str() of it
# raises a bare ValueError rather than the InclusionError callers catch.
_OVERSIZED = 10**5000


@pytest.mark.parametrize(
    ("bad_receipt", "expected_match"),
    [
        ({**_RECEIPT, "leaf_index": _OVERSIZED}, "receipt leaf_index must be"),
        ({**_RECEIPT, "leaf_index": -_OVERSIZED}, "receipt leaf_index must be"),
        ({**_RECEIPT, "leaf_count": _OVERSIZED}, "receipt leaf_count must be"),
        ({**_RECEIPT, "leaf_count": -_OVERSIZED}, "receipt leaf_count must be"),
        ({**_RECEIPT, "audit_path": [_OVERSIZED]}, "malformed hash value"),
        ({**_RECEIPT, "merkle_root": _OVERSIZED}, "malformed hash value"),
    ],
    ids=[
        "leaf-index",
        "negative-leaf-index",
        "leaf-count",
        "negative-leaf-count",
        "audit-path-node",
        "merkle-root",
    ],
)
def test_parse_proof_and_receipt_report_oversized_native_int_as_inclusion_error(
    bad_receipt: dict[str, Any], expected_match: str
) -> None:
    with pytest.raises(InclusionError, match=expected_match) as proof_exc:
        parse_proof(bad_receipt)
    with pytest.raises(InclusionError, match=expected_match):
        parse_receipt(bad_receipt)
    assert "0000000000" not in str(proof_exc.value)


def test_parse_entry_reports_oversized_native_leaf_count_as_inclusion_error() -> None:
    for leaf_count in (_OVERSIZED, -_OVERSIZED):
        with pytest.raises(
            InclusionError, match="registry entry leaf_count must be an integer"
        ) as exc:
            parse_entry({**_ENTRY, "leaf_count": leaf_count})
        assert "0000000000" not in str(exc.value)


def test_canonical_claim_bytes_reports_oversized_native_int_as_inclusion_error() -> None:
    with pytest.raises(InclusionError, match="outside the safe-integer range") as exc:
        canonical_claim_bytes({"n": _OVERSIZED})
    assert "0000000000" not in str(exc.value)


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
    bad_entry: dict[str, Any],
) -> None:
    assert parse_entry(_ENTRY)[1] == 1
    assert parse_entry({**_ENTRY, "leaf_count": 2**53 - 1})[1] == 2**53 - 1
    with pytest.raises(InclusionError):
        parse_entry(bad_entry)


@pytest.mark.parametrize(
    "identifier",
    [
        "Example Gateway 1.0",
        "Gateway-\u03b1-1.0",
        " a ",
        "\u00a0",
        "\u0085",
        "\ufeff",
    ],
    ids=["inner-space", "non-ascii", "padded", "nbsp", "nel", "bom"],
)
def test_parse_entry_accepts_any_identifier_with_a_character_other_than_space(
    identifier: str,
) -> None:
    entry = parse_entry({**_ENTRY, "producer": identifier, "batch_id": identifier})
    assert entry[2:] == (identifier, identifier)
