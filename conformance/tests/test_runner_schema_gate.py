"""The runner must not issue a conformance pass for a schema-invalid record."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, cast

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from trace_tests.modules import tr_schema
from trace_tests.result import Finding
from trace_tests.runner import _run_levels, run

from .conftest import _b64url, _build_signed_cmcp_record, _canonical_json


def _resign(record: dict[str, Any], key: Ed25519PrivateKey) -> None:
    body = _canonical_json({name: value for name, value in record.items() if name != "signature"})
    record["signature"] = _b64url(key.sign(body))


def _schema_findings(results: dict[str, list[Finding]]) -> list[Finding]:
    return [finding for finding in results["TR-ENV"] if finding.code == "TR-ENV-007"]


def _packaged_schema() -> dict[str, Any]:
    schema_path = Path(__file__).resolve().parents[1] / "schemas" / "trace-claim.json"
    return cast(dict[str, Any], json.loads(schema_path.read_text(encoding="utf-8")))


@pytest.fixture
def use_schema_file(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[Path], None]]:
    """Isolate the cached validator while exercising a schema resource on disk."""
    tr_schema._validator.cache_clear()

    def set_schema_file(path: Path) -> None:
        monkeypatch.setattr(tr_schema, "_schema_resource", lambda: path)

    yield set_schema_file
    tr_schema._validator.cache_clear()


def _assert_schema_resource_failure() -> None:
    record, _key = _build_signed_cmcp_record()
    findings = _schema_findings(run(record, "cmcp-runtime", 0))
    assert len(findings) == 1
    assert findings[0].failed()
    assert "schema is unavailable or invalid" in findings[0].message


def test_missing_schema_resource_fails_closed(
    tmp_path: Path, use_schema_file: Callable[[Path], None]
) -> None:
    use_schema_file(tmp_path / "absent-trace-claim.json")
    _assert_schema_resource_failure()


def test_non_json_schema_resource_fails_closed(
    tmp_path: Path, use_schema_file: Callable[[Path], None]
) -> None:
    schema_path = tmp_path / "trace-claim.json"
    schema_path.write_text("{not valid JSON", encoding="utf-8")
    use_schema_file(schema_path)
    _assert_schema_resource_failure()


def test_non_utf8_schema_resource_fails_closed(
    tmp_path: Path, use_schema_file: Callable[[Path], None]
) -> None:
    schema_path = tmp_path / "trace-claim.json"
    schema_path.write_bytes(b"\xff")
    use_schema_file(schema_path)
    _assert_schema_resource_failure()


def test_unresolved_schema_reference_fails_closed(
    tmp_path: Path, use_schema_file: Callable[[Path], None]
) -> None:
    schema = _packaged_schema()
    schema["properties"]["model"] = {"$ref": "#/$defs/missing-model"}
    schema_path = tmp_path / "trace-claim.json"
    schema_path.write_text(json.dumps(schema), encoding="utf-8")
    use_schema_file(schema_path)
    _assert_schema_resource_failure()


def test_unvisited_optional_schema_reference_fails_closed(
    tmp_path: Path, use_schema_file: Callable[[Path], None]
) -> None:
    record, _key = _build_signed_cmcp_record()
    assert "rim_uri" not in record["trace"]["runtime"]
    schema = _packaged_schema()
    schema["properties"]["runtime"]["properties"]["rim_uri"] = {
        "$ref": "#/$defs/missing-rim-uri"
    }
    schema_path = tmp_path / "trace-claim.json"
    schema_path.write_text(json.dumps(schema), encoding="utf-8")
    use_schema_file(schema_path)

    findings = _schema_findings(run(record, "cmcp-runtime", 0))

    assert len(findings) == 1
    assert findings[0].failed()
    assert "schema is unavailable or invalid" in findings[0].message


def test_deeply_nested_record_returns_schema_failure() -> None:
    record, _key = _build_signed_cmcp_record()
    nested: Any = "leaf"
    for _ in range(1500):
        nested = {"x": nested}
    record["trace"]["cnf"]["jwk"]["deep"] = nested

    findings = tr_schema.check(record["trace"])

    assert len(findings) == 1
    assert findings[0].failed()
    assert "nests too deeply" in findings[0].message


def test_schema_gate_reports_all_independent_violations_in_stable_path_order() -> None:
    record, _key = _build_signed_cmcp_record()
    trace = record["trace"]
    trace["model"]["provider"] = 7
    trace["runtime"]["platform"] = "out-of-schema"

    findings = tr_schema.check(trace)

    assert [finding.message for finding in findings] == [
        "TR-ENV-007: schema violation: type constraint at "
        "/properties/model/properties/provider/type failed",
        "TR-ENV-007: schema violation: enum constraint at "
        "/properties/runtime/properties/platform/enum failed",
    ]
    assert all(finding.failed() for finding in findings)


def test_schema_findings_precede_handwritten_env_findings() -> None:
    record, key = _build_signed_cmcp_record()
    record["trace"]["model"]["provider"] = 7
    _resign(record, key)

    results = run(record, "cmcp-runtime", 0)

    assert [finding.code for finding in results["TR-ENV"][:2]] == ["TR-ENV-007", "TR-ENV-001"]
    assert results["TR-ENV"][0].failed()
    assert all(finding.passed() for finding in results["TR-SIG"])


@pytest.mark.parametrize("level", [0, 1, 2])
@pytest.mark.parametrize(
    ("mutate", "expected_detail"),
    [
        (lambda trace: trace.pop("model"), "'model' is a required property"),
        (
            lambda trace: trace.__setitem__("unsigned_extension", True),
            "additionalProperties constraint",
        ),
    ],
    ids=["missing-required-member", "forbidden-additional-member"],
)
def test_validly_signed_schema_invalid_records_fail_every_level(
    level: int,
    mutate: Callable[[dict[str, Any]], object],
    expected_detail: str,
) -> None:
    record, key = _build_signed_cmcp_record()
    mutate(record["trace"])
    _resign(record, key)

    results = run(record, "cmcp-runtime", level)

    schema_findings = _schema_findings(results)
    assert schema_findings and all(finding.failed() for finding in schema_findings)
    assert any(expected_detail in finding.message for finding in schema_findings)
    assert all(finding.passed() for finding in results["TR-SIG"]), (
        "the malformed record must remain validly signed so this exercises the schema gate"
    )


def test_multilevel_report_path_carries_schema_failure_at_every_level() -> None:
    record, key = _build_signed_cmcp_record()
    record["trace"].pop("build_provenance")
    _resign(record, key)

    execution = _run_levels(record, "cmcp-runtime", (0, 1, 2))

    for results in execution.compatibility_results.values():
        assert any(finding.failed() for finding in _schema_findings(results))
    assert all(failures >= 1 for _level, failures, _unverified in execution.report_tallies)


def test_plain_signed_schema_invalid_record_fails_the_same_gate() -> None:
    envelope, key = _build_signed_cmcp_record()
    record = envelope["trace"]
    record["forbidden_extension"] = True
    body = _canonical_json(record)
    record["signature"] = _b64url(key.sign(body))

    results = run(record, "trace", 0)

    assert any(finding.failed() for finding in _schema_findings(results))
    signature = [finding for finding in results["TR-SIG"] if finding.code == "TR-SIG-005"]
    assert signature and all(finding.passed() for finding in signature)


def test_complete_signed_record_still_passes_schema_gate() -> None:
    record, _key = _build_signed_cmcp_record()

    results = run(record, "cmcp-runtime", 0)

    schema_findings = _schema_findings(results)
    assert len(schema_findings) == 1
    assert schema_findings[0].passed()


def test_schema_finding_does_not_copy_rejected_values() -> None:
    record, key = _build_signed_cmcp_record()
    secret = "do-not-copy-this-record-value"
    record["trace"][secret] = secret
    _resign(record, key)

    findings = _schema_findings(run(record, "cmcp-runtime", 0))

    assert findings and all(finding.failed() for finding in findings)
    assert all(secret not in finding.message for finding in findings)


def test_schema_finding_does_not_copy_nested_member_names() -> None:
    record, key = _build_signed_cmcp_record()
    confidential_member_name = "private-beneficiary-reference-83991"
    # Extra JWK members are permitted only when their values are canonicalizable.
    # The member name is record-supplied and can be sensitive even when the
    # rejected value itself is omitted from the diagnostic.
    record["trace"]["cnf"]["jwk"][confidential_member_name] = 1.5
    _resign(record, key)

    results = run(record, "cmcp-runtime", 0)

    schema_findings = _schema_findings(results)
    assert schema_findings and all(finding.failed() for finding in schema_findings)
    assert all(confidential_member_name not in finding.message for finding in schema_findings)
    assert all(finding.passed() for finding in results["TR-SIG"])


@pytest.mark.parametrize("keyword", ["$ref", "$dynamicRef"])
def test_unvisited_reference_inside_schema_list_fails_closed(
    tmp_path: Path, use_schema_file: Callable[[Path], None], keyword: str
) -> None:
    # The absent optional member keeps instance validation from visiting this
    # reference. Only preflight traversal through the anyOf list can catch it.
    schema = _packaged_schema()
    schema["properties"]["runtime"]["properties"]["rim_uri"] = {
        "anyOf": [{"type": "string"}, {keyword: "#/$defs/missing-rim-uri"}]
    }
    schema_path = tmp_path / "trace-claim.json"
    schema_path.write_text(json.dumps(schema), encoding="utf-8")
    use_schema_file(schema_path)
    _assert_schema_resource_failure()


@pytest.mark.parametrize("invalid_schema", [{"type": 17}, {"required": "missing"}])
def test_invalid_schema_on_unvisited_branch_fails_closed(
    tmp_path: Path, use_schema_file: Callable[[Path], None], invalid_schema: dict[str, Any]
) -> None:
    # Valid JSON is not necessarily a valid schema. The record omits rim_uri,
    # so dropping check_schema would otherwise let these resources pass.
    schema = _packaged_schema()
    schema["properties"]["runtime"]["properties"]["rim_uri"] = invalid_schema
    schema_path = tmp_path / "trace-claim.json"
    schema_path.write_text(json.dumps(schema), encoding="utf-8")
    use_schema_file(schema_path)
    _assert_schema_resource_failure()


def test_schema_findings_sort_paths_independently_of_schema_property_order(
    tmp_path: Path, use_schema_file: Callable[[Path], None]
) -> None:
    # jsonschema visits properties in insertion order (z, a, m). Require a, m,
    # z in the report, so removing sorted() cannot pass accidentally.
    schema = {"type": "object", "properties": {
        name: {"type": "string"} for name in ("z", "a", "m")
    }}
    schema_path = tmp_path / "trace-claim.json"
    schema_path.write_text(json.dumps(schema), encoding="utf-8")
    use_schema_file(schema_path)

    findings = tr_schema.check({"z": 1, "a": 2, "m": 3})

    assert [finding.message for finding in findings] == [
        f"TR-ENV-007: schema violation: type constraint at /properties/{name}/type failed"
        for name in ("a", "m", "z")
    ]
    assert all(finding.failed() for finding in findings)
