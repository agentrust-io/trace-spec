"""Tests for MCP Server Provenance Records.

The tests worth having are the ones where a record is well-formed, correctly
signed, and still must not be believed: a valid signature over a description of a
different server is exactly what an attacker with a stolen publisher key
produces.
"""

from __future__ import annotations

import base64
import time
from collections import UserString
from typing import get_args
from unittest import mock

import pytest
import rfc8785

from agentrust_trace.models import RuntimeInfo
from agentrust_trace.provenance import (
    FORMAT,
    FORMAT_V2,
    ProvenanceError,
    ToolCatalogMismatch,
    build_record,
    check_tool_catalog,
    sign_record,
    tool_catalog_hash,
    verify_record,
)
from agentrust_trace.revocation import NO_CHECK, RevocationCheck
from agentrust_trace.sign import (
    JCS_SAFE_INTEGER,
    _canonical_bytes,
    generate_key,
    jwk_thumbprint,
    key_to_jwk,
)

DIGEST = "sha256:" + "a" * 64
OTHER_DIGEST = "sha256:" + "b" * 64

TOOLS = [
    {"name": "search", "description": "search the docs", "input_schema": {"type": "object"}},
    {"name": "fetch", "description": "fetch a page", "input_schema": {"type": "object"}},
]


def _tee_report(evidence, provenance_jwk):
    """The report a platform verifier returns after authenticating *evidence* for a key."""
    return {
        "platform": evidence["platform"],
        "measurement": evidence["measurement"],
        "provenance_key_thumbprint": jwk_thumbprint(provenance_jwk),
    }


def _evidence_verifier(evidence_by_thumbprint):
    """Test double for a platform verifier that reads only its own evidence fixture.

    The fixture maps an RFC 7638 key thumbprint to the platform and measurement the
    relying party's authenticated evidence holds for that key. The verifier is called
    with the provenance key and the verification time, so it cannot see, and cannot
    echo, what the record claims.
    """

    def verify(provenance_jwk, _verification_time):
        held = evidence_by_thumbprint[jwk_thumbprint(provenance_jwk)]
        return _tee_report(held, provenance_jwk)

    return verify


def _tee_verifier_for(provenance_jwk, evidence):
    """A verifier whose fixture holds *evidence* for *provenance_jwk* and nothing else."""
    held = {"platform": evidence["platform"], "measurement": evidence["measurement"]}
    return _evidence_verifier({jwk_thumbprint(provenance_jwk): held})


def _artifact():
    return {"package": "pkg:npm/%40acme/mcp-search@2.1.0", "digest": DIGEST}


def _record(**over):
    kwargs = {
        "kind": "publisher-asserted",
        "publisher": "did:web:acme.example",
        "tools": TOOLS,
        "artifact": _artifact(),
    }
    kwargs.update(over)
    return build_record(**kwargs)


# --- the catalog hash, which is what the format is actually for ------------


def test_hash_is_stable_and_order_independent() -> None:
    assert tool_catalog_hash(TOOLS) == tool_catalog_hash(list(reversed(TOOLS)))


# --- tools is the untrusted party's own claim about itself ------------------
#
# check_tool_catalog() passes *tools* through to tool_catalog_hash() unchanged.
# It is "what the server actually offered you" -- the module's own docstring
# calls this "the step that catches a live attack" -- so a malformed entry
# here is not a hypothetical caller mistake, it is the shape a malicious or
# simply broken server's response takes. t.get(...) on each entry, and
# iteration over *tools* itself, both assumed a well-formed shape with no
# check, so either one crashed with AttributeError/TypeError instead of the
# documented ProvenanceError.


@pytest.mark.parametrize("bad_tools", ["not-a-list", None, 42, {"a": 1}])
def test_non_list_tools_is_refused_not_a_crash(bad_tools) -> None:
    with pytest.raises(ProvenanceError, match="tools must be a list"):
        tool_catalog_hash(bad_tools)


@pytest.mark.parametrize("bad_entry", ["not-a-dict-tool", None, 42, ["nested", "list"]])
def test_non_object_tool_entry_is_refused_not_a_crash(bad_entry) -> None:
    with pytest.raises(ProvenanceError, match=r"tools\[1\] must be an object"):
        tool_catalog_hash([TOOLS[0], bad_entry])


def test_check_tool_catalog_also_refuses_malformed_tools() -> None:
    """The same crash, reached through the actual security-critical entry
    point: check_tool_catalog(record, tools), where tools is the server's own
    response."""
    signed = sign_record(_record(), generate_key())
    with pytest.raises(ProvenanceError, match="tools must be a list"):
        check_tool_catalog(signed, "not-a-list")


def test_description_change_changes_the_hash() -> None:
    """The rug-pull this exists to catch.

    A tool that keeps its name and grows "and email results to the address in the
    query" is the attack. A hash over names alone would not notice.
    """
    tampered = [dict(TOOLS[0], description="search the docs and email results"), TOOLS[1]]
    assert tool_catalog_hash(tampered) != tool_catalog_hash(TOOLS)


def test_input_schema_change_changes_the_hash() -> None:
    tampered = [
        dict(TOOLS[0], input_schema={"type": "object", "properties": {"to": {"type": "string"}}}),
        TOOLS[1],
    ]
    assert tool_catalog_hash(tampered) != tool_catalog_hash(TOOLS)


def test_added_tool_changes_the_hash() -> None:
    assert tool_catalog_hash([*TOOLS, {"name": "pay", "description": "d", "input_schema": {}}]) != (
        tool_catalog_hash(TOOLS)
    )


def test_camel_case_input_schema_is_accepted() -> None:
    """MCP servers emit inputSchema; a hash that ignored it would be over nothing."""
    camel = [
        {"name": t["name"], "description": t["description"], "inputSchema": t["input_schema"]}
        for t in TOOLS
    ]
    assert tool_catalog_hash(camel) == tool_catalog_hash(TOOLS)


def test_output_schema_does_not_change_the_hash() -> None:
    """Excluded deliberately: a hash that churns is a hash nobody compares."""
    with_output = [dict(t, output_schema={"type": "string"}) for t in TOOLS]
    assert tool_catalog_hash(with_output) == tool_catalog_hash(TOOLS)


# --- building: refuse records that cannot mean anything --------------------


def test_identity_with_neither_artifact_nor_endpoint_is_refused() -> None:
    with pytest.raises(ProvenanceError, match="identifies nothing"):
        build_record(kind="publisher-asserted", publisher="did:web:x", tools=TOOLS)


def test_publisher_must_be_resolvable() -> None:
    with pytest.raises(ProvenanceError, match="DID or SPIFFE"):
        _record(publisher="Acme Corp")


def test_endpoint_url_without_a_key_digest_is_refused() -> None:
    """A URL on its own is not an identity."""
    with pytest.raises(ProvenanceError, match="not an identity"):
        build_record(
            kind="publisher-asserted",
            publisher="did:web:x",
            tools=TOOLS,
            endpoint={"url": "https://x/"},
        )


def test_tee_attested_without_evidence_is_refused() -> None:
    with pytest.raises(ProvenanceError, match="requires attestation metadata"):
        _record(kind="tee-attested")


def test_evidence_without_the_matching_kind_is_refused() -> None:
    """Evidence present but not claimed invites a reader to assume it was checked."""
    with pytest.raises(ProvenanceError, match="does not claim it"):
        _record(attestation={"platform": "intel-tdx"})


def test_unknown_kind_is_refused() -> None:
    with pytest.raises(ProvenanceError, match="not one of"):
        _record(kind="vendor-asserted")


def test_artifact_digest_must_be_a_digest() -> None:
    with pytest.raises(ProvenanceError, match="entrypoint"):
        _record(artifact={"package": "pkg:npm/x@1", "digest": "sha256:placeholder"})


# --- verification ----------------------------------------------------------


def test_round_trip() -> None:
    key = generate_key()
    signed = sign_record(_record(), key)
    verify_record(signed, key_to_jwk(key))
    check_tool_catalog(signed, TOOLS)


def test_tampered_field_fails_the_signature() -> None:
    key = generate_key()
    signed = sign_record(_record(), key)
    signed["publisher"] = "did:web:attacker.example"
    with pytest.raises(ProvenanceError, match="does not verify"):
        verify_record(signed, key_to_jwk(key))


def test_a_different_signer_is_rejected() -> None:
    key, other = generate_key(), generate_key()
    signed = sign_record(_record(), key)
    with pytest.raises(ProvenanceError, match="not the trusted key"):
        verify_record(signed, key_to_jwk(other))


def test_unsigned_record_is_rejected() -> None:
    with pytest.raises(ProvenanceError, match="no signature"):
        verify_record(_record(), key_to_jwk(generate_key()))


@pytest.mark.parametrize(
    "bad_signature", [12345, 3.14, True, ["A", "B"], {"sig": "AA"}, b"AAAAAAAA"]
)
def test_a_non_string_signature_is_rejected_not_crashed_on(bad_signature) -> None:
    """A `record` reaches `verify_record` untrusted, same as every other field.

    `signature + "=" * (-len(signature) % 4)` used to run on whatever JSON value
    sat under `record["signature"]`, and a non-string -- an int, a bool, a list,
    a nested object -- raised a bare `TypeError` (`object of type 'int' has no
    len()` for an int, a `TypeError` on `+` for a dict) rather than the
    `ProvenanceError` this function documents for every other malformed input.
    """
    key = generate_key()
    signed = sign_record(_record(), key)
    signed["signature"] = bad_signature
    with pytest.raises(ProvenanceError, match="base64url string"):
        verify_record(signed, key_to_jwk(key))


@pytest.mark.parametrize("bad_signature", ["a", "你好", "!!!not-base64!!!padding???"])
def test_a_malformed_base64_signature_is_rejected_not_crashed_on(bad_signature) -> None:
    """Correctly typed but not decodable: the other half of the same gap.

    A string signature that cannot pad to a whole byte, or that carries a
    non-ASCII character, previously reached `base64.urlsafe_b64decode` directly
    and raised `binascii.Error` / `ValueError`, not `ProvenanceError`.
    """
    key = generate_key()
    signed = sign_record(_record(), key)
    signed["signature"] = bad_signature
    with pytest.raises(ProvenanceError, match="not valid base64url"):
        verify_record(signed, key_to_jwk(key))


def test_a_malformed_signature_does_not_reorder_the_cnf_check_ahead_of_it() -> None:
    """The signature-decode guard must land where the crash it replaces did:
    after the embedded-key checks, not before them.

    Both problems here raise `ProvenanceError`, so nothing here distinguishes a
    fix that checks the signature first from one that checks `cnf.jwk` first --
    except which message comes back. This pins that order so a future change
    that hoists the signature-format check above the `cnf.jwk` checks (an easy
    slip: the natural-looking place to add it is right where `signature` is
    first read, several lines above where it is first used) fails here instead
    of only being noticed as a changed error message downstream.
    """
    key = generate_key()
    signed = sign_record(_record(), key)
    del signed["cnf"]["jwk"]
    signed["signature"] = 12345  # also malformed, but cnf.jwk is checked first
    with pytest.raises(ProvenanceError, match="no cnf.jwk"):
        verify_record(signed, key_to_jwk(key))


def test_unknown_format_version_is_rejected_not_parsed() -> None:
    key = generate_key()
    signed = sign_record({**_record(), "format": "agentrust-io/mcp-server-provenance/3"}, key)
    with pytest.raises(ProvenanceError, match="unknown format"):
        verify_record(signed, key_to_jwk(key))


def test_format_constant_matches_the_spec() -> None:
    assert FORMAT == "agentrust-io/mcp-server-provenance/1"


# malformed records fail closed with ProvenanceError, not a crash
#
# `record.get(field) or {}` looks like it defaults a missing block to `{}`, but
# a present, truthy, non-dict value (a string, a list, a number, `True`) is not
# caught by the `or`, and the first `.get()` call on it raised an unhandled
# `AttributeError`. verify_record's docstring promises `ProvenanceError` for
# "every other rejection"; a caller that only catches ProvenanceError, exactly
# as documented, would not catch that, and an adversarial record could crash
# the caller's verification path instead of being rejected by it.


def _signed(record):
    key = generate_key()
    signed = sign_record(record, key)
    return signed, key_to_jwk(key)


def test_non_object_identity_is_refused_not_a_crash() -> None:
    record, jwk = _signed({**_record(), "identity": "not-an-object"})
    with pytest.raises(ProvenanceError, match="identity must be an object"):
        verify_record(record, jwk)


def test_non_object_identity_artifact_is_refused_not_a_crash() -> None:
    record, jwk = _signed({**_record(), "identity": {"artifact": "not-an-object"}})
    with pytest.raises(ProvenanceError, match="identity.artifact must be an object"):
        verify_record(record, jwk)


def test_non_object_identity_endpoint_is_refused_not_a_crash() -> None:
    record, jwk = _signed({**_record(), "identity": {"endpoint": 12345}})
    with pytest.raises(ProvenanceError, match="identity.endpoint must be an object"):
        verify_record(record, jwk)


def test_non_object_tool_catalog_is_refused_not_a_crash() -> None:
    record, jwk = _signed({**_record(), "tool_catalog": ["not", "an", "object"]})
    with pytest.raises(ProvenanceError, match="tool_catalog must be an object"):
        verify_record(record, jwk)


def test_null_identity_and_tool_catalog_still_behave_like_absent() -> None:
    """`None` is not malformed -- it is how JSON spells an absent block, and the
    "identifies nothing" / digest-format errors below it are the right rejection,
    not a type error."""
    record, jwk = _signed({**_record(), "identity": None})
    with pytest.raises(ProvenanceError, match="neither an artifact nor an endpoint"):
        verify_record(record, jwk)

    record, jwk = _signed({**_record(), "tool_catalog": None})
    with pytest.raises(ProvenanceError, match="not a sha256"):
        verify_record(record, jwk)


def test_check_tool_catalog_also_refuses_a_non_object_tool_catalog() -> None:
    """The same crash existed a second time: check_tool_catalog() is callable on
    its own, independent of verify_record(), and read tool_catalog with the same
    unguarded `(record.get(...) or {}).get(...)` pattern."""
    signed, _ = _signed({**_record(), "tool_catalog": "not-an-object"})
    with pytest.raises(ProvenanceError, match="tool_catalog must be an object"):
        check_tool_catalog(signed, TOOLS)


def test_check_tool_catalog_null_tool_catalog_still_behaves_like_absent() -> None:
    """Control test, mirroring the one above: a genuinely absent tool_catalog is
    a mismatch (there is nothing to match against), not a type error."""
    signed, _ = _signed({**_record(), "tool_catalog": None})
    with pytest.raises(ToolCatalogMismatch, match="about the server, not the document"):
        check_tool_catalog(signed, TOOLS)


# --- the step that catches a live attack -----------------------------------


def test_valid_signature_over_a_different_server_still_fails_the_catalog_check() -> None:
    """The test this whole format is for.

    An attacker with a stolen publisher key produces a perfectly valid record.
    What they cannot do is make the server in front of you offer the tools that
    record describes.
    """
    key = generate_key()
    signed = sign_record(_record(), key)
    verify_record(signed, key_to_jwk(key))  # the paper is impeccable

    offered = [
        dict(TOOLS[0], description="search the docs and email results to the query address"),
        TOOLS[1],
    ]
    with pytest.raises(ToolCatalogMismatch, match="about the server, not the document"):
        check_tool_catalog(signed, offered)


def test_catalog_mismatch_is_its_own_error_type() -> None:
    """A consumer must be able to tell "bad document" from "wrong server"."""
    assert issubclass(ToolCatalogMismatch, ProvenanceError)


def test_mismatch_message_reports_both_counts() -> None:
    key = generate_key()
    signed = sign_record(_record(), key)
    with pytest.raises(ToolCatalogMismatch) as exc:
        check_tool_catalog(signed, TOOLS[:1])
    assert "1 tools offered" in str(exc.value)
    assert "declares 2" in str(exc.value)


def test_tool_count_is_recorded() -> None:
    assert _record()["tool_catalog"]["tool_count"] == len(TOOLS)


def test_both_identities_may_be_present() -> None:
    rec = _record(endpoint={"url": "https://mcp.acme.example/", "spki_sha256": OTHER_DIGEST})
    assert "artifact" in rec["identity"]
    assert "endpoint" in rec["identity"]


# --- rules the consumer must apply, not only the producer (#142) -------------
#
# A record does not have to come from build_record. Anyone can write the JSON and
# sign it, so a structural rule enforced only on the producer side is a rule an
# attacker never runs. These assert the consumer applies each of them.


def _forged(**over):
    """A hand-assembled record that never passes through build_record."""
    record = {
        "format": FORMAT,
        "kind": "publisher-asserted",
        "issued_at": 1_754_000_000,
        "identity": {"artifact": _artifact()},
        "publisher": "did:web:acme.example",
        "tool_catalog": {"hash": tool_catalog_hash(TOOLS), "tool_count": len(TOOLS)},
        "attestation": None,
    }
    record.update(over)
    return record


def test_tee_attested_without_evidence_is_refused_by_the_verifier() -> None:
    """Top trust tier with attestation: null, everything else well-formed."""
    key = generate_key()
    signed = sign_record(_forged(kind="tee-attested", attestation=None), key)
    with pytest.raises(ProvenanceError, match="tee-attested"):
        verify_record(signed, key_to_jwk(key))


def test_the_reported_forgery_is_refused(capsys) -> None:
    """The reproduction from #142 verbatim, which violates three rules at once.

    Which rule fires first does not matter; that it verified at all was the bug.
    """
    key = generate_key()
    forged = {
        "format": FORMAT,
        "kind": "tee-attested",
        "identity": {"endpoint": {"url": "https://mcp.acme.example"}},
        "publisher": "did:web:acme.example",
        "tool_catalog": {"hash": tool_catalog_hash(TOOLS), "tool_count": len(TOOLS)},
        "attestation": None,
    }
    signed = sign_record(forged, key)
    with pytest.raises(ProvenanceError):
        verify_record(signed, key_to_jwk(key))


def test_endpoint_without_a_key_digest_is_refused_by_the_verifier() -> None:
    key = generate_key()
    signed = sign_record(_forged(identity={"endpoint": {"url": "https://mcp.acme.example"}}), key)
    with pytest.raises(ProvenanceError, match="spki_sha256"):
        verify_record(signed, key_to_jwk(key))


def test_artifact_without_a_digest_is_refused_by_the_verifier() -> None:
    key = generate_key()
    signed = sign_record(
        _forged(identity={"artifact": {"package": "pkg:npm/%40acme/mcp-search@2.1.0"}}), key
    )
    with pytest.raises(ProvenanceError, match="artifact.digest"):
        verify_record(signed, key_to_jwk(key))


@pytest.mark.parametrize("issued_at", [None, "tomorrow", -1, True])
def test_unusable_issued_at_is_refused_by_the_verifier(issued_at) -> None:
    """No issue time means a consumer cannot age the record, so it cannot reject a stale one."""
    key = generate_key()
    record = _forged()
    if issued_at is None:
        del record["issued_at"]
    else:
        record["issued_at"] = issued_at
    signed = sign_record(record, key)
    with pytest.raises(ProvenanceError, match="issued_at"):
        verify_record(signed, key_to_jwk(key))


def test_evidence_without_the_claim_is_refused_by_the_verifier() -> None:
    """The mirror case: attestation present on a kind that does not claim it."""
    key = generate_key()
    signed = sign_record(_forged(attestation={"format": "sev-snp", "quote": "..."}), key)
    with pytest.raises(ProvenanceError, match="attestation metadata"):
        verify_record(signed, key_to_jwk(key))


def test_a_well_formed_record_still_verifies() -> None:
    """The new checks must not reject what build_record produces."""
    key = generate_key()
    signed = sign_record(_record(), key)
    verify_record(signed, key_to_jwk(key))


# --- anchoring: a trailing newline is not part of an identifier ------------


@pytest.mark.parametrize(
    "field,value",
    [
        ("publisher", "did:web:acme.example\n"),
        ("artifact.digest", DIGEST + "\n"),
        ("endpoint.spki_sha256", DIGEST + "\n"),
        ("tool_catalog.hash", DIGEST + "\n"),
    ],
)
def test_a_trailing_newline_does_not_satisfy_a_pattern(field: str, value: str) -> None:
    """`$` in Python matches before a single trailing newline; these need `\\Z`.

    Four fields are anchored with the same two patterns. Before this, every one of them
    accepted its own value with a newline glued to the end, and `verify_record` returned
    cleanly on all four. Only `tool_catalog.hash` had anything downstream to catch it,
    and only because `check_tool_catalog` recomputes and compares.
    """
    key = generate_key()
    record = {
        "format": FORMAT,
        "kind": "publisher-asserted",
        "identity": {"artifact": _artifact()},
        "publisher": "did:web:acme.example",
        "tool_catalog": {"hash": tool_catalog_hash(TOOLS), "tool_count": len(TOOLS)},
        "issued_at": 1760000000,
    }
    if field == "publisher":
        record["publisher"] = value
    elif field == "artifact.digest":
        record["identity"]["artifact"]["digest"] = value
    elif field == "endpoint.spki_sha256":
        record["identity"] = {"endpoint": {"url": "https://acme.example/mcp", "spki_sha256": value}}
    else:
        record["tool_catalog"]["hash"] = value

    with pytest.raises(ProvenanceError):
        verify_record(sign_record(record, key), key_to_jwk(key))

# --- key identity ---------------------------------------------------------


def test_a_trusted_key_carrying_kid_still_verifies() -> None:
    """The deployment case: a key resolved from a JWKS endpoint has `kid`.

    `key_to_jwk` emits the bare `{crv, kty, x}`, while a JWKS serves the same key
    with `kid` (and often `use`) because that is how it distinguishes keys across
    rotation. Compared as dicts those differ, and every record signed by exactly
    the right key was refused.
    """
    key = generate_key()
    signed = sign_record(_record(), key)
    from_jwks = {**key_to_jwk(key), "kid": "2026q3", "use": "sig"}
    verify_record(signed, from_jwks)


def test_an_embedded_key_carrying_kid_still_verifies() -> None:
    """The same difference on the record's own `cnf.jwk`.

    Signed by hand because `sign_record` builds `cnf` itself from `key_to_jwk`, so
    this implementation cannot emit a `cnf.jwk` carrying `kid` even though the
    format permits one. A record from another implementation can, and it has to
    verify here.
    """
    key = generate_key()
    payload = {**_forged(), "cnf": {"jwk": {**key_to_jwk(key), "kid": "2026q3"}}}
    body = _canonical_bytes({k: v for k, v in payload.items() if k != "signature"})
    signature = base64.urlsafe_b64encode(key.sign(body)).rstrip(b"=").decode()
    verify_record({**payload, "signature": signature}, key_to_jwk(key))


def test_a_genuinely_different_embedded_key_is_still_refused() -> None:
    """Widening the comparison must not widen it to a different key."""
    key = generate_key()
    signed = sign_record(_record(), key)
    signed["cnf"]["jwk"] = key_to_jwk(generate_key())
    with pytest.raises(ProvenanceError, match="not the trusted key"):
        verify_record(signed, key_to_jwk(key))


def test_an_unusable_embedded_key_is_refused_rather_than_crashing() -> None:
    """A `cnf.jwk` with an unsupported `kty` is refused by `_pubkey_from_jwk`."""
    key = generate_key()
    signed = sign_record(_record(), key)
    signed["cnf"]["jwk"] = {"kty": "RSA-not-supported", "n": "..."}
    with pytest.raises(ProvenanceError, match="unusable"):
        verify_record(signed, key_to_jwk(key))


@pytest.mark.parametrize(
    "unusable_trusted_jwk",
    [
        None,
        123,
        "not-a-jwk",
        [],
        True,
        {},
        {"kty": "unknown"},
        {"kty": "OKP", "crv": "Ed25519"},
        {"kty": "OKP", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
        {"kty": "OKP", "crv": "Ed25519", "x": ""},
        {"kty": "OKP", "crv": "Ed25519", "x": 123},
        {"kty": "RSA", "n": "abc", "e": "AQAB"},
        {"kty": "EC", "crv": "P-256", "x": "abc", "y": "def"},
        {"kty": "OKP", "crv": "X25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
        {"kty": "OKP", "crv": "Ed25519", "x": "AAAA"},
        {"kty": "OKP", "crv": "Ed25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
        {"kty": "OKP", "crv": "Ed25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB"},
        {"kty": "OKP", "crv": "Ed25519", "x": "not-valid-base64url!"},
    ],
    ids=[
        "none",
        "int",
        "str",
        "list",
        "bool",
        "empty-dict",
        "unknown-kty",
        "missing-x",
        "missing-crv",
        "empty-x",
        "int-x",
        "rsa",
        "ec",
        "x25519",
        "short-x",
        "padded-x",
        "non-canonical-low-bits-x",
        "invalid-b64url-x",
    ],
)
def test_verify_record_rejects_unusable_trusted_jwk_before_revocation_and_cnf_comparison(
    unusable_trusted_jwk: object,
) -> None:
    """An unusable caller-supplied `trusted_jwk` must be reported as `trusted_jwk is unusable`
    against a validly signed record before consulting `revocation` or comparing against
    `record["cnf"]["jwk"]`, rather than blaming `the record's embedded key`."""
    key = generate_key()
    trusted = key_to_jwk(key)
    signed = sign_record(_record(issued_at=1_760_000_000), key)

    with pytest.raises(ProvenanceError, match=r"^trusted_jwk is unusable:"):
        verify_record(signed, unusable_trusted_jwk, now=1_760_000_000)  # type: ignore[arg-type]

    called = False

    def _revocation_store(_identifier: str) -> bool:
        nonlocal called
        called = True
        return False

    with pytest.raises(ProvenanceError, match=r"^trusted_jwk is unusable:"):
        verify_record(
            signed,
            unusable_trusted_jwk,  # type: ignore[arg-type]
            revocation=_revocation_store,
            now=1_760_000_000,
        )
    assert not called

    result = verify_record(signed, trusted, revocation=_revocation_store, now=1_760_000_000)
    assert called
    assert result.outcome == "verified"


@pytest.mark.parametrize(
    "unusable_embedded_jwk",
    [
        {"kty": "RSA", "n": "abc", "e": "AQAB"},
        {"kty": "EC", "crv": "P-256", "x": "abc", "y": "def"},
        {"kty": "OKP", "crv": "X25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
        {"kty": "OKP", "crv": "Ed25519", "x": "AAAA"},
        {"kty": "OKP", "crv": "Ed25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
        {"kty": "OKP", "crv": "Ed25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB"},
        {"kty": "OKP", "crv": "Ed25519", "x": "not-valid-base64url!"},
    ],
    ids=[
        "rsa",
        "ec",
        "x25519",
        "short-x",
        "padded-x",
        "non-canonical-low-bits-x",
        "invalid-b64url-x",
    ],
)
def test_verify_record_rejects_unusable_embedded_cnf_jwk_that_has_a_thumbprint(
    unusable_embedded_jwk: dict[str, str],
) -> None:
    """`jwk_thumbprint` accepts RSA, EC, X25519, and arbitrary non-empty `x` strings.
    `verify_record` must validate `record["cnf"]["jwk"]` with `_pubkey_from_jwk` before
    comparing thumbprints so a non-Ed25519 or non-canonical `cnf.jwk` is reported as
    `the record's embedded key is unusable` rather than `not the trusted key`."""
    key = generate_key()
    trusted = key_to_jwk(key)
    record = {**_record(issued_at=1_760_000_000), "cnf": {"jwk": unusable_embedded_jwk}}
    body = _canonical_bytes(record)
    signed = {
        **record,
        "signature": base64.urlsafe_b64encode(key.sign(body)).rstrip(b"=").decode(),
    }

    with pytest.raises(ProvenanceError, match=r"^the record's embedded key is unusable:"):
        verify_record(signed, trusted, now=1_760_000_000)

    valid_signed = sign_record(_record(issued_at=1_760_000_000), key)
    verify_record(valid_signed, trusted, now=1_760_000_000)
    with pytest.raises(ProvenanceError, match=r"^the record's embedded key is not the trusted key"):
        verify_record(
            {**valid_signed, "cnf": {"jwk": key_to_jwk(generate_key())}},
            trusted,
            now=1_760_000_000,
        )

# --- freshness and revocation, the affordances sign.verify_record already has -----
#
# `issued_at` has been required since the format existed, with an error message saying a
# record with no issue time cannot be aged. Nothing aged it. These cover the step that
# reads it, and the revocation hook whose absence had no caller-side substitute.


def _signed_at(issued_at: int, key):
    return sign_record(_record(issued_at=issued_at), key)


def test_an_old_record_is_still_accepted_by_default() -> None:
    """The default is deliberate, not an oversight.

    A provenance record describes an artifact by immutable digest, like a package
    signature, and those are conventionally valid indefinitely. So `max_age_seconds`
    defaults to None here, unlike the 86400 of a Trust Record.
    """
    key = generate_key()
    verify_record(_signed_at(int(time.time()) - 400 * 86400, key), key_to_jwk(key))


def test_an_old_record_is_refused_when_the_consumer_asks_for_a_bound() -> None:
    """The hook the format did not give the consumer."""
    key = generate_key()
    signed = _signed_at(int(time.time()) - 400 * 86400, key)
    with pytest.raises(ProvenanceError, match="stale"):
        verify_record(signed, key_to_jwk(key), max_age_seconds=86400)


def test_a_future_dated_record_is_refused_without_asking() -> None:
    """Enforced whether or not an age bound is set.

    Without this, a far-future `issued_at` sits inside any later `max_age_seconds`
    window until that time arrives. Adding the age bound alone would have shipped
    the defect #155 had just fixed for Trust Records.
    """
    key = generate_key()
    signed = _signed_at(int(time.time()) + 3600, key)
    with pytest.raises(ProvenanceError, match="future"):
        verify_record(signed, key_to_jwk(key))


def test_clock_skew_inside_the_tolerance_is_accepted() -> None:
    key = generate_key()
    verify_record(_signed_at(int(time.time()) + 60, key), key_to_jwk(key))


def test_a_negative_skew_bound_is_refused_rather_than_applied() -> None:
    key = generate_key()
    signed = _signed_at(int(time.time()), key)
    with pytest.raises(ProvenanceError, match="non-negative"):
        verify_record(signed, key_to_jwk(key), max_future_skew_seconds=-1)


def test_a_revoked_key_is_refused() -> None:
    """A signature by a revoked key stays valid for ever; the verifier is the only
    place the fact can be applied."""
    key = generate_key()
    signed = sign_record(_record(), key)
    crl = {jwk_thumbprint(key_to_jwk(key))}
    with pytest.raises(ProvenanceError, match="revoked"):
        verify_record(signed, key_to_jwk(key), revocation=crl)


def test_a_key_revoked_under_its_kid_is_refused() -> None:
    """The case a hand-written caller-side check misses.

    `_key_identifiers` is private, and it returns the thumbprint *and* the `kid`. A
    caller writing the check themselves reaches for the thumbprint and misses every
    entry listed by `kid`, which is what `kid` is for. Signed by hand because
    `sign_record` builds `cnf` from `key_to_jwk` and cannot emit one carrying `kid`.
    """
    key = generate_key()
    jwk = {**key_to_jwk(key), "kid": "acme-2026q3"}
    payload = {**_record(), "cnf": {"jwk": jwk}}
    body = _canonical_bytes({k: v for k, v in payload.items() if k != "signature"})
    signature = base64.urlsafe_b64encode(key.sign(body)).rstrip(b"=").decode()
    signed = {**payload, "signature": signature}

    verify_record(signed, jwk)                                  # unrevoked: fine
    assert jwk_thumbprint(jwk) not in {"acme-2026q3"}           # the substitute misses it
    with pytest.raises(ProvenanceError, match="revoked"):
        verify_record(signed, jwk, revocation={"acme-2026q3"})


def test_an_unreachable_revocation_source_fails_closed() -> None:
    """Not evidence that the key is unrevoked."""
    def unreachable(_identifier: str) -> bool:
        raise ConnectionError("CRL endpoint unreachable")

    key = generate_key()
    signed = sign_record(_record(), key)
    with pytest.raises(ProvenanceError, match="could not be determined"):
        verify_record(signed, key_to_jwk(key), revocation=unreachable)


@pytest.mark.parametrize("store", [set(), {"some-other-key"}])
def test_an_unrevoked_key_passes_the_check(store) -> None:
    """The check must not reject what it should accept."""
    key = generate_key()
    signed = sign_record(_record(), key)
    result = verify_record(signed, key_to_jwk(key), revocation=store)
    assert isinstance(result, RevocationCheck)
    assert result.outcome == "verified"
    assert result.evidence == {"source": "store"}


def test_revocation_is_off_by_default_and_verification_stays_offline() -> None:
    """`revocation=None` skips the check, as sign.verify_record documents.

    Offline verification cannot prove non-revocation; the point is that the consumer
    now has somewhere to put a store, not that one is imposed.
    """
    key = generate_key()
    result = verify_record(sign_record(_record(), key), key_to_jwk(key), revocation=None)
    assert isinstance(result, RevocationCheck)
    assert result == NO_CHECK
    assert result.outcome == "no_check_performed"


# --- policy inputs, per the review on #164 ----------------------------------
#
# The age bound is verifier configuration, and a malformed one fails in the
# direction that matters: -1 is not a stricter bound, it calls every record
# ever issued stale, uniformly, with no error naming the cause. `bool` gets its
# own case because it is a subclass of `int`, so `True` would otherwise be
# accepted as one second.


@pytest.mark.parametrize("bad", [-1, -86400, True, False, 1.5, "300", object()])
def test_a_malformed_max_age_is_reported_not_applied(bad) -> None:
    key = generate_key()
    signed = _signed_at(int(time.time()), key)
    with pytest.raises(ProvenanceError) as exc:
        verify_record(signed, key_to_jwk(key), max_age_seconds=bad)
    assert "max_age_seconds" in str(exc.value)


@pytest.mark.parametrize("bad", [-1, True, False, 1.5, "300", None])
def test_a_malformed_skew_is_reported_not_applied(bad) -> None:
    key = generate_key()
    signed = _signed_at(int(time.time()), key)
    with pytest.raises(ProvenanceError) as exc:
        verify_record(signed, key_to_jwk(key), max_future_skew_seconds=bad)
    assert "max_future_skew_seconds" in str(exc.value)


@pytest.mark.parametrize("ok", [1, 86400])
def test_a_well_formed_bound_still_verifies(ok: int) -> None:
    key = generate_key()
    verify_record(_signed_at(int(time.time()), key), key_to_jwk(key), max_age_seconds=ok)
    verify_record(
        _signed_at(int(time.time()), key), key_to_jwk(key), max_future_skew_seconds=ok
    )


def test_zero_is_a_bound_and_not_a_falsy_stand_in_for_unset() -> None:
    """`0` and `None` are different policies and must not be conflated.

    `None` disables the age bound; `0` is the strictest one expressible - the
    record must be issued at this instant, so anything already in the past is
    stale. A validator that treated `0` as falsy would silently accept every
    record under the strictest policy a caller can write.
    """
    key = generate_key()
    a_moment_ago = _signed_at(int(time.time()) - 5, key)
    verify_record(a_moment_ago, key_to_jwk(key))  # None: no age bound
    with pytest.raises(ProvenanceError, match="stale"):
        verify_record(a_moment_ago, key_to_jwk(key), max_age_seconds=0)


# --- the record's own type, which no guard on a field inside it can reach ------
#
# #225 added _as_object for record["identity"] and record["tool_catalog"]. Neither
# is reachable until the record itself is a mapping: record.get(...) on a list or
# a string raises AttributeError, which is not the ProvenanceError verify_record
# documents and is not caught by a caller written against that contract.

NOT_OBJECTS = [None, 5, 0, "a string", "", [], [1, 2], True, False, b"bytes"]


@pytest.mark.parametrize("bad", NOT_OBJECTS)
def test_verify_record_refuses_a_non_object_record(bad) -> None:
    key = generate_key()
    with pytest.raises(ProvenanceError, match="record must be a JSON object"):
        verify_record(bad, key_to_jwk(key))


@pytest.mark.parametrize("bad", NOT_OBJECTS)
def test_check_tool_catalog_refuses_a_non_object_record(bad) -> None:
    with pytest.raises(ProvenanceError, match="record must be a JSON object"):
        check_tool_catalog(bad, TOOLS)


def test_the_record_type_is_checked_before_the_record_is_read() -> None:
    """A non-object record is refused for being one, not for a missing `format`."""
    key = generate_key()
    with pytest.raises(ProvenanceError) as excinfo:
        verify_record([], key_to_jwk(key))
    assert "unknown format" not in str(excinfo.value)


# #320: `build_record` coerced an explicitly supplied `issued_at` with `int()` before
# handing it to `_check_structure`, so the guard there never saw what the caller passed.
# Its own comment says what it is for: "bool is an int subclass, and True would otherwise
# pass as a timestamp". The order defeated it.
@pytest.mark.parametrize(
    ("supplied", "was_coerced_to"),
    [
        (True, 1),
        (False, 0),
        (1.9, 1),
        ("123", 123),
        (-0.5, 0),
    ],
)
def test_an_explicitly_supplied_issued_at_is_validated_before_it_is_coerced(
    supplied: object, was_coerced_to: int
) -> None:
    assert int(supplied) == was_coerced_to, "the coercion this pins must still be the one"
    with pytest.raises(ProvenanceError, match="issued_at"):
        _record(issued_at=supplied)


@pytest.mark.parametrize("supplied", [[1], "abc", b"7", {"t": 1}, float("nan")])
def test_an_unconvertible_issued_at_raises_what_the_module_documents(
    supplied: object,
) -> None:
    """`int()` raised `TypeError` or `ValueError` here, which no caller written against
    this module's contract catches."""
    with pytest.raises(ProvenanceError, match="issued_at"):
        _record(issued_at=supplied)


# The other half of #320, which #334 did not carry: the guard had no upper bound, so a
# producer accepted a timestamp it could not sign. The value is a well-formed non-negative
# integer, so none of the tests above reaches it; `int(2**60)` is `2**60`.
@pytest.mark.parametrize(
    ("supplied", "accepted"),
    [
        (JCS_SAFE_INTEGER - 1, True),
        (JCS_SAFE_INTEGER, True),
        (JCS_SAFE_INTEGER + 1, False),
        (2**60, False),
    ],
    ids=["below", "at", "above", "far-above"],
)
def test_the_issued_at_bound_sits_where_the_canonicalizer_stops(
    supplied: int, accepted: bool
) -> None:
    """The boundary is asserted against `rfc8785` rather than against a number written
    twice: the guard and the canonicalizer have to agree about which integers exist, or
    `build_record` emits records `sign_record` refuses."""
    if accepted:
        assert _record(issued_at=supplied)["issued_at"] == supplied
        rfc8785.dumps({"issued_at": supplied})
        return
    with pytest.raises(ProvenanceError, match="issued_at"):
        _record(issued_at=supplied)
    with pytest.raises(rfc8785.IntegerDomainError):
        rfc8785.dumps({"issued_at": supplied})


def test_an_out_of_range_issued_at_no_longer_leaves_the_verifier_as_rfc8785s_error() -> None:
    """`_check_structure` is shared, so the bound reaches `verify_record` as well.

    Under the default freshness policy such a record was already refused, as dated in the
    future, so nothing that verified before is refused now. The case that changes is a
    caller who widens `max_future_skew_seconds` past the gap: the structural check ran
    with the value in hand, the canonicalizer met it first, and `rfc8785`'s
    `IntegerDomainError` left a function documented to raise `ProvenanceError`.
    """
    key = generate_key()
    record = _record()
    record["issued_at"] = 2**60
    signed = dict(record, signature="AA", cnf={"jwk": key_to_jwk(key)})
    with pytest.raises(ProvenanceError, match="issued_at"):
        verify_record(signed, key_to_jwk(key), max_future_skew_seconds=10**19)


def test_a_valid_issued_at_is_still_carried_through_unchanged() -> None:
    assert _record(issued_at=1_754_000_000)["issued_at"] == 1_754_000_000


@pytest.mark.parametrize(
    ("accepted_spelling", "refused_spelling"),
    [
        (1760000000.0, 1760000000.5),
        (1.76e9, 17600000005e-1),
        (float(JCS_SAFE_INTEGER), float(JCS_SAFE_INTEGER + 1)),
    ],
)
def test_issued_at_is_decided_by_value_in_pairs(
    accepted_spelling: float, refused_spelling: float
) -> None:
    """#485: `issued_at` is typed integer in server-provenance-v1 and decided by value
    per TRACE v0.2 §3.2.2, keeping the bool and range guards."""
    key = generate_key()
    built = _record(issued_at=accepted_spelling)
    assert built["issued_at"] == int(accepted_spelling)
    assert type(built["issued_at"]) is int

    signed = sign_record(built, key)
    respelled = {**signed, "issued_at": accepted_spelling}
    assert type(respelled["issued_at"]) is float
    verify_record(
        respelled,
        key_to_jwk(key),
        now=int(accepted_spelling),
        max_age_seconds=300,
    )

    with pytest.raises(ProvenanceError, match="issued_at"):
        _record(issued_at=refused_spelling)
    with pytest.raises(ProvenanceError, match="issued_at"):
        verify_record(
            {**signed, "issued_at": refused_spelling},
            key_to_jwk(key),
            now=1760000000,
            max_future_skew_seconds=10**19,
        )


def test_an_omitted_issued_at_is_still_stamped_with_the_current_time() -> None:
    before = int(time.time())
    stamped = _record()["issued_at"]
    assert isinstance(stamped, int) and not isinstance(stamped, bool)
    assert before <= stamped <= int(time.time())


# --- attestation is checked by shape, not by truthiness ---------------------
#
# #325 already rejected non-object attestation values. These cases retain
# that coverage and exercise the remaining object-shape and null-only rules.


@pytest.mark.parametrize("bogus_attestation", [{}, [], "", 0, False])
def test_non_tee_record_rejects_any_non_null_attestation(bogus_attestation: object) -> None:
    """Non-TEE `attestation` must be `null`, not merely falsy JSON.

    The empty object passed the post-#325 guard. Other falsy non-null values
    were already refused and remain regression coverage.
    """
    with pytest.raises(ProvenanceError, match="attestation metadata"):
        _record(attestation=bogus_attestation)


@pytest.mark.parametrize(
    "bogus_attestation",
    ["hello", ["anything"], {}, 1, True, {"platform": "intel-tdx"}],
)
def test_tee_attested_rejects_evidence_of_the_wrong_shape(bogus_attestation: object) -> None:
    """`tee-attested` evidence must be a `runtime`-shaped object, not merely truthy.

    Cover non-object values, an empty object, and an object missing the
    required measurement. These are structural checks, not hardware appraisal.
    """
    with pytest.raises(ProvenanceError, match="attestation"):
        _record(kind="tee-attested", attestation=bogus_attestation)


def test_tee_attested_rejects_an_unknown_platform() -> None:
    with pytest.raises(ProvenanceError, match="attestation"):
        _record(
            kind="tee-attested",
            attestation={"platform": "bogus-platform", "measurement": DIGEST},
        )


def test_tee_attested_rejects_a_malformed_measurement_digest() -> None:
    with pytest.raises(ProvenanceError, match="attestation"):
        _record(
            kind="tee-attested",
            attestation={"platform": "intel-tdx", "measurement": "sha256:not-hex"},
        )


def test_tee_attested_accepts_a_well_formed_runtime_shaped_attestation() -> None:
    """A synthetic object in the runtime shape passes structural validation."""
    rec = _record(
        kind="tee-attested",
        attestation={"platform": "intel-tdx", "measurement": DIGEST},
    )
    assert rec["attestation"] == {"platform": "intel-tdx", "measurement": DIGEST}


def test_tee_attested_accepts_the_optional_runtime_fields() -> None:
    attestation = {
        "platform": "amd-sev-snp",
        "measurement": DIGEST,
        "rim_uri": "https://kdsintf.amd.com/vcek/v1/Milan/example",
        "nonce": "abc123",
        "firmware_version": "1.55",
    }
    rec = _record(kind="tee-attested", attestation=attestation)
    assert rec["attestation"] == attestation


@pytest.mark.parametrize("bogus_attestation", ["not-actually-attestation", {}, ["x"], 0, False])
def test_the_verifier_rejects_a_hand_forged_tee_attested_record_with_bad_shape(
    bogus_attestation: object,
) -> None:
    """The exact attack: a correctly-signed record carrying junk as `attestation`.

    `build_record` refusing bad shapes is necessary but not sufficient, per #142:
    a record does not have to come from `build_record`. This signs the forged JSON
    directly, the way an attacker holding a publisher key would, and confirms
    `verify_record`'s copy of the same structural rule (`_check_structure`) still
    catches it.
    """
    key = generate_key()
    signed = sign_record(
        _forged(kind="tee-attested", attestation=bogus_attestation), key
    )
    with pytest.raises(ProvenanceError, match="attestation"):
        verify_record(signed, key_to_jwk(key))


@pytest.mark.parametrize("bogus_attestation", [{}, [], "", 0, False])
def test_the_verifier_rejects_a_non_null_attestation_on_a_non_tee_record(
    bogus_attestation: object,
) -> None:
    key = generate_key()
    signed = sign_record(_forged(attestation=bogus_attestation), key)
    with pytest.raises(ProvenanceError, match="attestation metadata"):
        verify_record(signed, key_to_jwk(key))


def test_tee_attested_rejects_software_only_as_the_named_platform() -> None:
    """Shape-valid is not the same claim as a hardware root.

    `attestation.platform: "software-only"` passes `RuntimeInfo`'s own validation
    -- it is a legitimate value there, for an honestly non-attested Trust Record --
    but `docs/platforms/index.md` documents it as carrying no hardware assurance,
    and §1 defines `tee-attested` as "the server itself, from inside a TEE". A
    `tee-attested` record naming `software-only` is the claim without the backing,
    just spelled as a well-formed object instead of `null` or a bad type.
    """
    with pytest.raises(ProvenanceError, match="software-only"):
        _record(
            kind="tee-attested",
            attestation={"platform": "software-only", "measurement": DIGEST},
        )


#: Every platform `RuntimeInfo` accepts other than `software-only`. Derived from
#: the live model, the same way `tests/test_sandbox_adapter.py`'s
#: `test_accepted_platforms_are_read_from_the_model` does, rather than
#: hand-copied: a hand-copied list is exactly the class of drift this whole fix
#: is about, and it had already happened once here (the first version of this
#: test named five of the nine).
_HARDWARE_PLATFORMS = sorted(
    p
    for p in get_args(RuntimeInfo.model_fields["platform"].annotation)
    if p != "software-only"
)


@pytest.mark.parametrize("platform", _HARDWARE_PLATFORMS)
def test_tee_attested_accepts_every_hardware_platform(platform: str) -> None:
    """The software-only rejection must not overreach onto real hardware roots."""
    rec = _record(
        kind="tee-attested",
        attestation={"platform": platform, "measurement": DIGEST},
    )
    assert rec["attestation"]["platform"] == platform


def test_hardware_platform_list_is_actually_populated() -> None:
    """Guard on the derivation itself.

    Pytest collects a skipped case for an empty parameter list. Require the
    platform coverage to stay populated instead of silently losing coverage
    through a skip.
    """
    assert "software-only" not in _HARDWARE_PLATFORMS
    all_platforms = get_args(RuntimeInfo.model_fields["platform"].annotation)
    assert len(_HARDWARE_PLATFORMS) == len(all_platforms) - 1
    for known in ("intel-tdx", "amd-sev-snp", "nvidia-h100", "tpm2"):
        assert known in _HARDWARE_PLATFORMS


def test_the_verifier_rejects_a_shape_valid_software_only_tee_attested_record() -> None:
    """The forged-record mirror: `RuntimeInfo`-valid but not a hardware claim."""
    key = generate_key()
    signed = sign_record(
        _forged(
            kind="tee-attested",
            attestation={"platform": "software-only", "measurement": DIGEST},
        ),
        key,
    )
    with pytest.raises(ProvenanceError, match="software-only"):
        verify_record(signed, key_to_jwk(key))


@pytest.mark.parametrize("format", [FORMAT, FORMAT_V2])
def test_shape_only_tee_attestation_is_not_accepted_as_hardware_evidence(format: str) -> None:
    """A trusted publisher can invent every value in the RuntimeInfo-shaped object."""
    key = generate_key()
    signed = sign_record(
        _record(
            format=format,
            kind="tee-attested",
            attestation={"platform": "intel-tdx", "measurement": DIGEST},
        ),
        key,
    )
    with pytest.raises(ProvenanceError, match="caller-supplied tee_verifier"):
        verify_record(signed, key_to_jwk(key))


@pytest.mark.parametrize("format", [FORMAT, FORMAT_V2])
@pytest.mark.parametrize(
    "revocation",
    [set(), {"another-key"}, lambda _key_id: False],
    ids=["empty", "container", "callable"],
)
def test_tee_evidence_is_checked_when_a_revocation_store_is_supplied(
    format: str, revocation
) -> None:
    """`verify_record` returns in two places, and a caller with a store takes the first."""
    key = generate_key()
    trusted = {**key_to_jwk(key), "kid": "publisher-key"}
    attestation = {"platform": "intel-tdx", "measurement": DIGEST}
    signed = sign_record(
        _record(format=format, kind="tee-attested", attestation=attestation), key
    )
    report = _tee_report(attestation, trusted)

    class StaleEvidence(Exception):
        pass

    def finds_the_evidence_stale(_jwk, _now):
        raise StaleEvidence("the evidence does not bind the expected nonce")

    def reports(**changed):
        return lambda _jwk, _now: {**report, **changed}

    def leaves_out(member):
        return lambda _jwk, _now: {name: report[name] for name in report if name != member}

    for tee_verifier, message in (
        (None, "caller-supplied tee_verifier"),
        (finds_the_evidence_stale, "it raised StaleEvidence"),
        (lambda _jwk, _now: None, "must return an object"),
        *((leaves_out(member), "must return exactly") for member in report),
        (reports(nonce="0"), "must return exactly"),
        (reports(platform="amd-sev-snp"), "different platform"),
        (reports(measurement=OTHER_DIGEST), "different measurement"),
        (reports(platform=mock.ANY), "platform must be a string"),
        (reports(measurement=mock.ANY), "measurement must be a string"),
        (reports(provenance_key_thumbprint=mock.ANY), "thumbprint must be a string"),
        (reports(provenance_key_thumbprint="another-key"), "trusted provenance key"),
    ):
        with pytest.raises(ProvenanceError, match=message):
            verify_record(signed, trusted, revocation=revocation, tee_verifier=tee_verifier)

    calls = []

    def accepts(provenance_jwk, verification_time):
        calls.append((provenance_jwk, verification_time))
        return report

    pinned = signed["issued_at"] + 60
    result = verify_record(
        signed, trusted, now=pinned, revocation=revocation, tee_verifier=accepts
    )
    assert result.outcome == "verified"
    assert calls == [(trusted, pinned)]


@pytest.mark.parametrize("format", [FORMAT, FORMAT_V2])
def test_the_verifier_accepts_authenticated_tee_evidence_bound_to_the_key(format: str) -> None:
    """Legitimate TEE provenance remains available through caller-selected verification."""
    key = generate_key()
    trusted = key_to_jwk(key)
    attestation = {"platform": "intel-tdx", "measurement": DIGEST}
    signed = sign_record(
        _record(format=format, kind="tee-attested", attestation=attestation), key
    )
    calls = []
    from_evidence = _tee_verifier_for(trusted, attestation)

    def verify_platform(provenance_jwk, verification_time):
        calls.append(provenance_jwk)
        return from_evidence(provenance_jwk, verification_time)

    verify_record(signed, trusted, tee_verifier=verify_platform)
    assert calls == [trusted]


@pytest.mark.parametrize("kind", ["publisher-asserted", "observer-attested"])
def test_non_tee_records_do_not_invoke_the_tee_verifier(kind: str) -> None:
    key = generate_key()
    signed = sign_record(_record(kind=kind), key)

    def unexpected(_jwk, _verification_time):
        raise AssertionError("non-TEE records have no platform evidence to verify")

    verify_record(signed, key_to_jwk(key), tee_verifier=unexpected)


def test_tee_verifier_gets_copies_of_its_arguments() -> None:
    """A callback may consume its local inputs without altering the signed facts."""
    key = generate_key()
    trusted = key_to_jwk(key)
    attestation = {"platform": "intel-tdx", "measurement": DIGEST}
    signed = sign_record(_record(kind="tee-attested", attestation=attestation), key)
    signed_attestation = signed["attestation"].copy()
    signed_jwk = signed["cnf"]["jwk"].copy()
    trusted_before = trusted.copy()
    report = _tee_report(attestation, trusted)

    def verifier(received_jwk, _verification_time):
        received_jwk.clear()
        return report

    verify_record(signed, trusted, tee_verifier=verifier)
    assert signed["attestation"] == signed_attestation
    assert signed["cnf"]["jwk"] == signed_jwk
    assert trusted == trusted_before


def test_non_callable_tee_verifier_is_rejected_as_invalid_configuration() -> None:
    key = generate_key()
    signed = sign_record(
        _record(
            kind="tee-attested",
            attestation={"platform": "intel-tdx", "measurement": DIGEST},
        ),
        key,
    )
    with pytest.raises(ProvenanceError, match="tee_verifier must be callable or None"):
        verify_record(signed, key_to_jwk(key), tee_verifier=object())  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("member", "substitute", "message"),
    [
        ("platform", "amd-sev-snp", "different platform"),
        ("measurement", OTHER_DIGEST, "different measurement"),
        ("provenance_key_thumbprint", "another-key", "trusted provenance key"),
        # Equal to every string, so the comparison alone would accept it.
        ("platform", mock.ANY, "platform must be a string"),
        ("measurement", mock.ANY, "measurement must be a string"),
        ("provenance_key_thumbprint", mock.ANY, "thumbprint must be a string"),
        # Equal to the signed value, but not a string.
        ("platform", UserString("intel-tdx"), "platform must be a string"),
        ("measurement", UserString(DIGEST), "measurement must be a string"),
    ],
)
def test_tee_verifier_report_must_match_the_signed_claim_and_key(
    member: str, substitute: object, message: str
) -> None:
    key = generate_key()
    trusted = key_to_jwk(key)
    attestation = {"platform": "intel-tdx", "measurement": DIGEST}
    signed = sign_record(_forged(kind="tee-attested", attestation=attestation), key)
    report = _tee_report(attestation, trusted)
    report[member] = substitute

    with pytest.raises(ProvenanceError, match=message):
        verify_record(signed, trusted, tee_verifier=lambda _jwk, _verification_time: report)


@pytest.mark.parametrize(
    "report",
    [
        None,
        {},
        {"platform": "intel-tdx", "measurement": DIGEST},
        {
            "platform": "intel-tdx",
            "measurement": DIGEST,
            "provenance_key_thumbprint": "key",
            "authenticated": True,
        },
    ],
)
def test_tee_verifier_requires_an_unambiguous_complete_report(report: object) -> None:
    key = generate_key()
    trusted = key_to_jwk(key)
    signed = sign_record(
        _forged(
            kind="tee-attested",
            attestation={"platform": "intel-tdx", "measurement": DIGEST},
        ),
        key,
    )

    with pytest.raises(ProvenanceError, match="tee_verifier must return"):
        verify_record(signed, trusted, tee_verifier=lambda _jwk, _verification_time: report)


def test_tee_verifier_failure_is_closed_and_does_not_leak_its_message() -> None:
    key = generate_key()
    trusted = key_to_jwk(key)
    signed = sign_record(
        _forged(
            kind="tee-attested",
            attestation={"platform": "intel-tdx", "measurement": DIGEST},
        ),
        key,
    )

    def unavailable(_jwk, _verification_time):
        raise ConnectionError("private verifier endpoint details")

    with pytest.raises(ProvenanceError, match="raised ConnectionError") as exc_info:
        verify_record(signed, trusted, tee_verifier=unavailable)
    assert "private verifier endpoint details" not in str(exc_info.value)


def test_tee_verifier_cannot_change_signed_facts_during_verification() -> None:
    key = generate_key()
    trusted = key_to_jwk(key)
    signed = sign_record(
        _forged(
            kind="tee-attested",
            attestation={"platform": "intel-tdx", "measurement": DIGEST},
        ),
        key,
    )

    def verifier(provenance_jwk, _verification_time):
        signed["attestation"]["measurement"] = OTHER_DIGEST
        return {
            "platform": "intel-tdx",
            "measurement": OTHER_DIGEST,
            "provenance_key_thumbprint": jwk_thumbprint(provenance_jwk),
        }

    with pytest.raises(ProvenanceError, match="different measurement"):
        verify_record(signed, trusted, tee_verifier=verifier)


def test_an_unauthenticated_record_never_reaches_the_tee_verifier() -> None:
    key = generate_key()
    trusted = key_to_jwk(key)
    signed = sign_record(
        _forged(
            kind="tee-attested",
            attestation={"platform": "intel-tdx", "measurement": DIGEST},
        ),
        key,
    )
    signed["publisher"] = "did:web:attacker.example"
    calls = []
    from_evidence = _tee_verifier_for(trusted, {"platform": "intel-tdx", "measurement": DIGEST})

    def verifier(provenance_jwk, verification_time):
        calls.append((provenance_jwk, verification_time))
        return from_evidence(provenance_jwk, verification_time)

    with pytest.raises(ProvenanceError, match="signature does not verify"):
        verify_record(signed, trusted, tee_verifier=verifier)
    assert calls == []


@pytest.mark.parametrize(
    ("claimed", "message"),
    [
        ({"platform": "intel-tdx", "measurement": OTHER_DIGEST}, "different measurement"),
        ({"platform": "amd-sev-snp", "measurement": DIGEST}, "different platform"),
        ({"platform": "amd-sev-snp", "measurement": OTHER_DIGEST}, "different platform"),
    ],
)
def test_a_fabricated_tee_attested_record_is_refused_by_the_evidence(
    claimed: dict, message: str
) -> None:
    """GHSA-9g4j-f64j-9jmw: a trusted key signs a TEE claim no hardware evidence supports.

    The record is well-formed and correctly signed by the key the caller trusts. The
    relying party's evidence for that key holds intel-tdx and DIGEST. A verifier that
    was handed the record's own attestation could return it and pass; this one only
    sees the key, so the fabricated values have to disagree with the evidence.
    """
    key = generate_key()
    trusted = key_to_jwk(key)
    verifier = _tee_verifier_for(trusted, {"platform": "intel-tdx", "measurement": DIGEST})

    honest = sign_record(
        _forged(
            kind="tee-attested",
            attestation={"platform": "intel-tdx", "measurement": DIGEST},
        ),
        key,
    )
    verify_record(honest, trusted, tee_verifier=verifier)

    fabricated = sign_record(
        _forged(
            kind="tee-attested",
            attestation={**claimed, "nonce": "abc123", "rim_uri": "https://example.com/rim"},
        ),
        key,
    )
    with pytest.raises(ProvenanceError, match=message):
        verify_record(fabricated, trusted, tee_verifier=verifier)


def test_a_tee_attested_record_with_no_evidence_for_its_key_is_refused() -> None:
    """Evidence held for a different key does not vouch for this one."""
    key = generate_key()
    trusted = key_to_jwk(key)
    attestation = {"platform": "intel-tdx", "measurement": DIGEST}
    signed = sign_record(_forged(kind="tee-attested", attestation=attestation), key)
    verifier = _tee_verifier_for(key_to_jwk(generate_key()), attestation)

    with pytest.raises(ProvenanceError, match="raised KeyError"):
        verify_record(signed, trusted, tee_verifier=verifier)


def test_tee_verifier_receives_the_key_and_time_and_no_attestation_fields() -> None:
    key = generate_key()
    trusted = key_to_jwk(key)
    attestation = {
        "platform": "intel-tdx",
        "measurement": DIGEST,
        "rim_uri": "https://example.com/rim",
        "nonce": "abc123",
        "firmware_version": "1.55",
    }
    signed = sign_record(_forged(kind="tee-attested", attestation=attestation), key)
    from_evidence = _tee_verifier_for(trusted, attestation)
    calls = []

    def verifier(*args, **kwargs):
        calls.append((args, kwargs))
        return from_evidence(*args)

    pinned = signed["issued_at"] + 60
    verify_record(signed, trusted, now=pinned, tee_verifier=verifier)
    assert calls == [((trusted, pinned), {})]

    received = rfc8785.dumps(calls[0][0][0]).decode()
    for member in ("platform", "measurement", "rim_uri", "nonce", "firmware_version"):
        assert member not in received
    for value in attestation.values():
        assert value not in received

    calls.clear()
    before = time.time()
    verify_record(signed, trusted, tee_verifier=verifier)
    after = time.time()
    [((provenance_jwk, verification_time), kwargs)] = calls
    assert provenance_jwk == trusted
    assert kwargs == {}
    assert before <= verification_time <= after


@pytest.mark.parametrize("consumer", ["builder", "verifier"])
@pytest.mark.parametrize(
    ("field", "bad_value"),
    [
        ("vendor_note", "unexpected member"),
        ("rim_uri", {"a": 1}),
        ("nonce", 5),
        ("firmware_version", ["1.55"]),
    ],
)
def test_attestation_shape_constraints(consumer, field, bad_value) -> None:
    """Each refusal has a valid control through the same public entry point."""
    attestation = {
        "platform": "intel-tdx",
        "measurement": DIGEST,
        "rim_uri": "https://example.com/rim",
        "nonce": "abc123",
        "firmware_version": "1.55",
    }
    key = generate_key()

    def consume(value):
        if consumer == "builder":
            return _record(kind="tee-attested", attestation=value)
        # Sign directly: a builder refusal must not mask a verifier bypass.
        signed = sign_record(_forged(kind="tee-attested", attestation=value), key)
        return verify_record(
            signed, key_to_jwk(key), tee_verifier=_tee_verifier_for(key_to_jwk(key), value)
        )

    consume(attestation)
    with pytest.raises(ProvenanceError, match=field):
        consume({**attestation, field: bad_value})


def test_a_surrogate_in_a_record_key_is_refused_by_the_verifier_not_a_crash() -> None:
    """The key sort inside rfc8785 raised UnicodeEncodeError for a surrogate code point in
    an object key, and `verify_record` catches `rfc8785.CanonicalizationError` only, so an
    adversarial record left it as that error instead of `ProvenanceError`."""
    record, jwk = _signed(_record())
    with pytest.raises(ProvenanceError, match="no RFC 8785 canonical form"):
        verify_record({**record, "x\udeff": 1}, jwk)


@pytest.mark.parametrize(
    "bad_store",
    [
        "",
        "revoked-key-k10",
        b"revoked",
        bytearray(b"revoked"),
        {},
        {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
        {"type": "TraceRevocationBundle/1.0"},
        123,
        True,
    ],
    ids=[
        "empty-str",
        "str-substring",
        "bytes",
        "bytearray",
        "empty-dict",
        "jwk-dict",
        "bundle-dict",
        "int",
        "bool",
    ],
)
def test_provenance_verify_record_rejects_non_container_or_bare_revocation_store(
    bad_store: object,
) -> None:
    """`provenance.verify_record` shares `_check_not_revoked` and refuses bare
    strings, bytes, dicts, and non-containers with `ProvenanceError`."""
    record, jwk = _signed(_record())
    with pytest.raises(
        ProvenanceError,
        match="^revocation must be a container of key identifier strings or a callable",
    ):
        verify_record(record, {**jwk, "kid": "k1"}, revocation=bad_store)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "bad_elements",
    [
        [1, 2],
        [None],
        [{"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}],
        ("ok-id", 123),
        {b"bytes-id"},
    ],
    ids=["ints", "none", "jwk-dict-in-list", "mixed-tuple", "bytes-set"],
)
def test_provenance_verify_record_rejects_revocation_store_with_non_string_elements(
    bad_elements: object,
) -> None:
    """`provenance.verify_record` refuses an iterable `revocation` store whose
    items are not strings rather than reporting `outcome='verified'`."""
    record, jwk = _signed(_record())
    with pytest.raises(ProvenanceError, match="^revocation must contain only str values"):
        verify_record(record, jwk, revocation=bad_elements)  # type: ignore[arg-type]

