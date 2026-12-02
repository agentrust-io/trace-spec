"""Unit tests for TR-APR module."""

import base64
import copy
import time

import jsonschema
import pytest
import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from trace_tests.modules.tr_apr import _MAX_FUTURE_SKEW_SECONDS, _not_absolute_uri, check
from trace_tests.modules.tr_pol import _not_absolute_uri as _tr_pol_not_absolute_uri
from trace_tests.result import Status
from trace_tests.runner import run

_VALID = {
    "appraisal": {
        "status": "affirming",
        "verifier": "https://verifier.example.org",
    }
}
_MEASUREMENT = "sha256:" + "a" * 64


def _by_code(findings):
    return {f.code: f for f in findings}


def _platform_trace(status="affirming"):
    return {
        "appraisal": {
            **_VALID["appraisal"],
            "status": status,
            "platform_measurement": {
                "measurement": _MEASUREMENT,
                "layers": {"pcr:0": {"outcome": "established"}},
            },
        },
        "runtime": {"platform": "tpm2", "measurement": _MEASUREMENT},
    }


# --- the happy paths -------------------------------------------------------


def test_a_valid_appraisal_raises_nothing_at_level_zero():
    findings = check(_VALID, 0)
    assert all(not f.failed() for f in findings), findings


def test_a_valid_appraisal_raises_nothing_at_level_one():
    findings = check(_VALID, 1)
    assert all(not f.failed() for f in findings), findings


def test_every_optional_field_present_and_valid_passes():
    trace = _platform_trace()
    trace["appraisal"].update({
        "policy_ref": "https://policies.example.org/appraisal/v3",
        "timestamp": 1748000042,
    })
    codes = _by_code(check(trace, 1))
    assert codes["TR-APR-003"].status is Status.PASS
    assert codes["TR-APR-004"].status is Status.PASS
    assert codes["TR-APR-006"].status is Status.PASS


# --- TR-APR-001: status ----------------------------------------------------


@pytest.mark.parametrize("status", ["affirming", "warning", "contraindicated", "none"])
def test_every_schema_status_is_accepted(status):
    trace = {"appraisal": {**_VALID["appraisal"], "status": status}}
    assert _by_code(check(trace, 0))["TR-APR-001"].status is Status.PASS


@pytest.mark.parametrize("status", ["verified", "AFFIRMING", "pass", 7, None, True, ["affirming"]])
def test_a_status_outside_the_enum_fails(status):
    trace = {"appraisal": {**_VALID["appraisal"], "status": status}}
    assert _by_code(check(trace, 0))["TR-APR-001"].status is Status.FAIL


def test_an_absent_status_fails():
    assert _by_code(check({"appraisal": {"verifier": "https://v.example"}}, 0))[
        "TR-APR-001"].status is Status.FAIL


def test_an_absent_appraisal_is_a_single_finding():
    findings = check({}, 0)
    assert len(findings) == 1
    assert findings[0].code == "TR-APR-001"
    assert findings[0].status is Status.FAIL


@pytest.mark.parametrize("appraisal", ["affirming", 7, [], True, 1.5])
def test_a_non_object_appraisal_is_a_single_finding(appraisal):
    findings = check({"appraisal": appraisal}, 0)
    assert len(findings) == 1
    assert findings[0].code == "TR-APR-001"
    assert findings[0].status is Status.FAIL


# --- TR-APR-002: verifier --------------------------------------------------


def test_an_absent_verifier_fails():
    assert _by_code(check({"appraisal": {"status": "none"}}, 0))["TR-APR-002"].status is Status.FAIL


@pytest.mark.parametrize("verifier", [
    "nvidia-openshell/0.3.0",          # no scheme: a relative reference
    "https://v.example/ a",            # a space
    "https://v.example/\x01",          # a control character
    "1https://v.example",              # a scheme RFC 3986 does not admit
    "",                                # empty
])
def test_a_verifier_that_is_not_an_absolute_uri_fails(verifier):
    trace = {"appraisal": {**_VALID["appraisal"], "verifier": verifier}}
    assert _by_code(check(trace, 0))["TR-APR-002"].status is Status.FAIL


@pytest.mark.parametrize("verifier", [7, None, [], {}, True])
def test_a_non_string_verifier_fails(verifier):
    trace = {"appraisal": {**_VALID["appraisal"], "verifier": verifier}}
    assert _by_code(check(trace, 0))["TR-APR-002"].status is Status.FAIL


# --- TR-APR-003: policy_ref, optional --------------------------------------


def test_an_absent_policy_ref_skips_rather_than_passing():
    """Absence is not a pass. The field is optional, so nothing was checked."""
    assert _by_code(check(_VALID, 0))["TR-APR-003"].status is Status.SKIP


@pytest.mark.parametrize("policy_ref", ["./policies/v1", "ht tp://x", "policies/v1", 7, None])
def test_a_malformed_policy_ref_fails(policy_ref):
    trace = {"appraisal": {**_VALID["appraisal"], "policy_ref": policy_ref}}
    assert _by_code(check(trace, 0))["TR-APR-003"].status is Status.FAIL


# --- TR-APR-004: timestamp, optional ---------------------------------------


def test_an_absent_timestamp_skips_rather_than_passing():
    assert _by_code(check(_VALID, 0))["TR-APR-004"].status is Status.SKIP


def test_a_future_timestamp_fails():
    trace = {"appraisal": {**_VALID["appraisal"], "timestamp": int(time.time()) + 3600}}
    assert _by_code(check(trace, 0))["TR-APR-004"].status is Status.FAIL


def test_a_past_timestamp_passes():
    trace = {"appraisal": {**_VALID["appraisal"], "timestamp": int(time.time()) - 3600}}
    assert _by_code(check(trace, 0))["TR-APR-004"].status is Status.PASS


def test_a_timestamp_inside_the_skew_window_passes():
    """The tolerance exists because producer and checker clocks differ."""
    trace = {"appraisal": {**_VALID["appraisal"],
                           "timestamp": int(time.time()) + _MAX_FUTURE_SKEW_SECONDS - 5}}
    assert _by_code(check(trace, 0))["TR-APR-004"].status is Status.PASS


@pytest.mark.parametrize(
    "timestamp",
    [1748000042.0, 1.748e9, -9007199254740991, -9007199254740991.0],
)
def test_a_whole_float_or_in_range_timestamp_passes(timestamp):
    """Integer-typed fields are decided by mathematical value within the safe range (§3.2.2)."""
    trace = {"appraisal": {**_VALID["appraisal"], "timestamp": timestamp}}
    assert _by_code(check(trace, 0))["TR-APR-004"].status is Status.PASS


@pytest.mark.parametrize(
    "timestamp",
    [
        "1748000042",
        1748000042.5,
        None,
        True,
        False,
        [],
        float("nan"),
        float("inf"),
        float("-inf"),
    ],
)
def test_a_non_integer_timestamp_fails(timestamp):
    """`bool` is an `int` subclass in Python; a JSON `true` is not epoch seconds."""
    trace = {"appraisal": {**_VALID["appraisal"], "timestamp": timestamp}}
    assert _by_code(check(trace, 0))["TR-APR-004"].status is Status.FAIL


@pytest.mark.parametrize(
    "timestamp",
    [
        9007199254740992,
        -9007199254740992,
        9007199254740992.0,
        -9007199254740992.0,
        1.0e21,
        -1.0e21,
    ],
)
def test_a_timestamp_outside_the_safe_integer_range_fails(timestamp):
    trace = {"appraisal": {**_VALID["appraisal"], "timestamp": timestamp}}
    finding = _by_code(check(trace, 0))["TR-APR-004"]
    assert finding.status is Status.FAIL
    assert "9007199254740991" in finding.message


@pytest.mark.parametrize("timestamp", [9007199254740991, 9007199254740991.0])
def test_a_timestamp_at_safe_integer_upper_bound_reaches_future_check(timestamp):
    trace = {"appraisal": {**_VALID["appraisal"], "timestamp": timestamp}}
    finding = _by_code(check(trace, 0))["TR-APR-004"]
    assert finding.status is Status.FAIL
    assert "is in the future" in finding.message


def test_the_skew_matches_the_one_tr_env_applies_to_a_future_iat():
    """Held equal to `tr_env.py:36` by reading the source, not by restating it.

    The tolerance there is an inline literal rather than a named constant, so
    there is nothing to import. Reading it is what keeps the two from drifting
    apart silently.
    """
    import pathlib
    import re
    source = (pathlib.Path(__file__).resolve().parents[2]
              / "src" / "trace_tests" / "modules" / "tr_env.py").read_text(encoding="utf-8")
    match = re.search(r"if iat > now \+ (\d+):", source)
    assert match, "the future-iat comparison in tr_env.py has changed shape"
    assert int(match.group(1)) == _MAX_FUTURE_SKEW_SECONDS


# --- TR-APR-005: affirming from Level 1 ------------------------------------


def test_the_affirming_requirement_skips_at_level_zero():
    """docs/levels.md's illustrative Level 0 field shape carries "none"."""
    trace = {"appraisal": {**_VALID["appraisal"], "status": "none"}}
    assert _by_code(check(trace, 0))["TR-APR-005"].status is Status.SKIP


@pytest.mark.parametrize("level", [1, 2])
@pytest.mark.parametrize("status", ["none", "warning", "contraindicated"])
def test_a_non_affirming_status_fails_from_level_one(status, level):
    trace = {"appraisal": {**_VALID["appraisal"], "status": status}}
    assert _by_code(check(trace, level))["TR-APR-005"].status is Status.FAIL


@pytest.mark.parametrize("level", [1, 2])
def test_an_affirming_status_passes_from_level_one(level):
    assert _by_code(check(_VALID, level))["TR-APR-005"].status is Status.PASS


# --- TR-APR-006: signed platform appraisal matches this runtime -----------


@pytest.mark.parametrize("level", [0, 1, 2])
def test_absent_platform_measurement_skips_at_every_level(level):
    assert _by_code(check(_VALID, level))["TR-APR-006"].status is Status.SKIP


def test_present_platform_measurement_must_be_an_object():
    trace = _platform_trace()
    trace["appraisal"]["platform_measurement"] = []
    finding = _by_code(check(trace, 0))["TR-APR-006"]
    assert finding.status is Status.FAIL
    assert "must be objects" in finding.message


def test_runtime_must_be_an_object_when_platform_measurement_is_present():
    trace = _platform_trace()
    trace["runtime"] = []
    finding = _by_code(check(trace, 0))["TR-APR-006"]
    assert finding.status is Status.FAIL
    assert "must be objects" in finding.message


@pytest.mark.parametrize("measurement", [None, 42])
def test_appraised_measurement_must_be_a_string(measurement):
    trace = _platform_trace()
    trace["appraisal"]["platform_measurement"]["measurement"] = measurement
    finding = _by_code(check(trace, 0))["TR-APR-006"]
    assert finding.status is Status.FAIL
    assert "must be strings" in finding.message


@pytest.mark.parametrize("measurement", [None, 42])
def test_runtime_measurement_must_be_a_string(measurement):
    trace = _platform_trace()
    trace["runtime"]["measurement"] = measurement
    finding = _by_code(check(trace, 0))["TR-APR-006"]
    assert finding.status is Status.FAIL
    assert "must be strings" in finding.message


@pytest.mark.parametrize("status", ["affirming", "warning", "contraindicated"])
def test_mismatched_platform_measurement_fails_for_each_appraisal_status(status):
    trace = _platform_trace(status)
    trace["appraisal"]["platform_measurement"]["measurement"] = "sha256:" + "b" * 64
    findings = _by_code(check(trace, 0))
    assert findings["TR-APR-001"].status is Status.PASS
    assert findings["TR-APR-006"].status is Status.FAIL
    assert "must equal runtime.measurement" in findings["TR-APR-006"].message


@pytest.mark.parametrize("status", ["affirming", "warning", "contraindicated"])
def test_signed_platform_appraisal_about_another_measurement_fails(
    valid_level0, schema, status
):
    """A valid signature and schema shape cannot authorize a result about another digest."""
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    public_x = base64.urlsafe_b64encode(key.public_key().public_bytes_raw()).rstrip(b"=").decode()
    runtime_measurement = "sha256:" + "a" * 64

    def signed_record(appraised_measurement):
        record = copy.deepcopy(valid_level0)
        record["iat"] = int(time.time()) - 30
        record["runtime"] = {
            "platform": "tpm2",
            "measurement": runtime_measurement,
        }
        record["appraisal"]["status"] = status
        record["appraisal"]["platform_measurement"] = {
            "measurement": appraised_measurement,
            "layers": {"pcr:0": {"outcome": "established"}},
        }
        record["cnf"]["jwk"] = {"kty": "OKP", "crv": "Ed25519", "x": public_x}
        body = rfc8785.dumps(record)
        record["signature"] = base64.urlsafe_b64encode(key.sign(body)).rstrip(b"=").decode()
        key.public_key().verify(
            base64.urlsafe_b64decode(record["signature"] + "=="), body
        )
        return record

    matching = signed_record(runtime_measurement)
    mismatched = signed_record("sha256:" + "b" * 64)
    for record in (matching, mismatched):
        jsonschema.validate(record, schema)

    matching_findings = run(matching, "trace", 0)
    mismatched_findings = run(mismatched, "trace", 0)
    assert _by_code(matching_findings["TR-SIG"])["TR-SIG-005"].status is Status.PASS
    assert _by_code(mismatched_findings["TR-SIG"])["TR-SIG-005"].status is Status.PASS
    assert _by_code(matching_findings["TR-APR"])["TR-APR-006"].status is Status.PASS
    mismatch = _by_code(mismatched_findings["TR-APR"])["TR-APR-006"]
    assert mismatch.status is Status.FAIL
    assert "must equal runtime.measurement" in mismatch.message
    assert [f.code for findings in matching_findings.values() for f in findings if f.failed()] == []
    mismatch_failures = [
        f.code for findings in mismatched_findings.values() for f in findings if f.failed()
    ]
    assert mismatch_failures == ["TR-APR-006"]


# --- the duplicated predicate ----------------------------------------------


#: Inputs chosen to reach every branch of both copies rather than to be
#: exhaustive: each rule, each rejection reason, and the accepting case.
_URI_CASES = [
    "https://verifier.example.org",
    "https://v.example/appraisal/v3?q=1#f",
    "did:example:123",
    "urn:uuid:01926b4c-1234-7abc-9def-000000000001",
    "./policies/v1",
    "policies/v1",
    "",
    "https://v.example/ a",
    "ht tp://x",
    "https://v.example/\x01",
    "https://v.example/\x7f",
    "\thttps://v.example",
    "1http://x",
    "+http://x",
    "-http://x",
    "http+s://x",
    "HTTPS://V.EXAMPLE",
]


@pytest.mark.parametrize("value", _URI_CASES, ids=[repr(v) for v in _URI_CASES])
def test_the_duplicated_uri_predicate_agrees_with_the_one_in_tr_pol(value):
    """The twins, held equal.

    `tr_apr._not_absolute_uri` is duplicated from `tr_pol._not_absolute_uri`
    rather than imported: no module in this tree imports another, and a
    cross-module import would be a structural change this module has no mandate
    to make. Duplication without a guard is how two copies of one rule drift, so
    this is the guard: the same shape `test_enum_parity` uses for the enums.
    """
    assert _not_absolute_uri(value) == _tr_pol_not_absolute_uri(value)


# --- never raises ----------------------------------------------------------


@pytest.mark.parametrize("junk", ["!!!", "AAAA", 123, None, "", [1], {}, {"status": {}}, 1.5, True])
def test_no_shape_of_appraisal_raises(junk):
    """`test_modules_never_raise` fuzzes `appraisal` too; this is the local half."""
    for level in (0, 1, 2):
        assert isinstance(check({"appraisal": junk}, level), list)
