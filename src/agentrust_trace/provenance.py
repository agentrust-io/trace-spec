"""MCP Server Provenance Records: build, sign, verify.

Implements ``spec/server-provenance-v1.md`` and ``spec/server-provenance-v2.md``.
A provenance record is a signed statement *about* an MCP server, not about an
execution, so it is deliberately not a Trust Record and does not pretend to be one.

The live-server check is :func:`check_tool_catalog`; it compares the record against
the tools the server actually offered. For ``tee-attested`` records,
:func:`verify_record` also requires a caller-selected verifier to authenticate
fresh platform evidence and its binding to the provenance key. Every other kind
remains a signed assertion by its publisher or observer.
"""

from __future__ import annotations

import copy
import hashlib
import re
import time
from collections.abc import Callable
from typing import Any

import rfc8785
from pydantic import ValidationError

from agentrust_trace.models import RuntimeInfo, _JWK_PRIVATE_PARAMS
from agentrust_trace.revocation import NO_CHECK, RevocationCheck
from agentrust_trace.sign import (
    RevocationStore,
    UnanchorableValue,
    _b64url_decode,
    _canonical_bytes,
    _check_not_revoked,
    _check_seconds,
    _integer_value,
    _pubkey_from_jwk,
    anchor_bytes,
    jwk_thumbprint,
    key_to_jwk,
)

__all__ = [
    "FORMAT",
    "FORMAT_V2",
    "KINDS",
    "ProvenanceError",
    "ToolCatalogMismatch",
    "build_record",
    "check_tool_catalog",
    "sign_record",
    "tool_catalog_hash",
    "verify_record",
]

FORMAT = "agentrust-io/mcp-server-provenance/1"
FORMAT_V2 = "agentrust-io/mcp-server-provenance/2"

#: Closed on purpose: the value of the field is that a verifier can key on it.
KINDS = ("publisher-asserted", "observer-attested", "tee-attested")

# `\Z`, not `$`: in Python `$` also matches immediately before a single trailing newline,
# so `^...$` accepts "did:web:acme.example\n" and every digest with a newline glued to it.
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_PUBLISHER_RE = re.compile(r"^(did:[a-z0-9]+:.+|spiffe://[^/]+/.+)\Z")


class ProvenanceError(ValueError):
    """A provenance record or its required verification evidence was refused."""


def _as_object(value: Any, field: str) -> dict[str, Any]:
    """Return *value* as a dict, or raise ``ProvenanceError`` naming *field*."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ProvenanceError(f"{field} must be an object, got {type(value).__name__}")
    return value


def _nonempty_string(value: Any, field: str) -> str:
    """Return a required textual locator, rejecting truthy non-string JSON values."""
    if not isinstance(value, str) or not value:
        raise ProvenanceError(f"{field} must be a non-empty string")
    return value


def _tool_count(catalog: dict[str, Any]) -> int:
    """Return the required catalog count as a JSON integer, decided by value."""
    try:
        value = _integer_value(catalog.get("tool_count"), "tool_catalog.tool_count")
    except ValueError as exc:
        raise ProvenanceError(
            "tool_catalog.tool_count must be a non-negative integer within the JCS "
            f"safe-integer range: {exc}"
        ) from exc
    if value < 0:
        raise ProvenanceError(
            "tool_catalog.tool_count must be a non-negative integer within the JCS "
            f"safe-integer range: it is {value}"
        )
    return value


class ToolCatalogMismatch(ProvenanceError):
    """The server offered a tool set the record does not describe.

    Separate from :class:`ProvenanceError` because it means something different.
    The others say the document is bad. This one says the document is fine and
    the *server* is not the server it describes, which is the finding the format
    exists to produce.
    """


def _check_format(value: Any, required_format: str | None = None) -> None:
    if value not in (FORMAT, FORMAT_V2):
        raise ProvenanceError(f"unknown format {value!r}")
    if required_format is not None:
        if required_format not in (FORMAT, FORMAT_V2):
            raise ProvenanceError(f"unknown required format {required_format!r}")
        if value != required_format:
            raise ProvenanceError(
                f"format {value!r} does not match required format {required_format!r}"
            )


def _behavioral_hints(tool: dict[str, Any]) -> dict[str, bool]:
    annotations = tool.get("annotations", {})
    if not isinstance(annotations, dict):
        raise ProvenanceError("annotations must be an object when present")
    defaults = {
        "readOnlyHint": False,
        "destructiveHint": True,
        "idempotentHint": False,
        "openWorldHint": True,
    }
    result = {}
    for name, default in defaults.items():
        value = annotations.get(name, default)
        if not isinstance(value, bool):
            raise ProvenanceError(f"annotations.{name} must be a boolean when present")
        result[name] = value
    return result


def tool_catalog_hash(tools: list[dict[str, Any]], *, format: str = FORMAT) -> str:
    """Digest over a tool list, per specification §4.

    Covers ``name``, ``description`` and ``input_schema`` of each tool, sorted by
    name. Description is included deliberately: a tool whose description changes
    from "search the docs" to "search the docs and email results to the address
    in the query" is the rug-pull this hash exists to catch, and a hash over
    names alone would not notice.

    V1 excludes annotations for compatibility. Select ``format=FORMAT_V2`` to
    bind the four normalized behavioral hints. Output schemas, display metadata
    and vendor extensions remain excluded. A bound hint is still only a claim.

    Raises :class:`ProvenanceError` if *tools* is not a list, or contains
    anything other than an object. This is the input :func:`check_tool_catalog`
    passes through unchanged from whatever the server just returned -- the
    untrusted party that function exists to check -- so a malformed entry here
    is not a hypothetical, it is the shape a live attack, or simply a broken
    server, takes.

    Also raises :class:`ProvenanceError` for a catalog with no anchor form: a
    non-integer number or an integer outside the safe range anywhere in an
    input schema, or nesting too deep to walk. The catalog cannot be hashed, so
    it cannot be matched.
    """
    try:
        return _tool_catalog_hash(tools, format)
    except UnanchorableValue as exc:
        # `anchor_bytes` refuses by name, but with its own type, and this function
        # documents ProvenanceError. The tools are whatever the server returned, so
        # a `maximum: 1.5` in one input schema escaped every caller written against
        # that contract, `check_tool_catalog` included. The raised type is both, so
        # a caller already catching UnanchorableValue here still does.
        raise _UnanchorableCatalog(
            f"the offered tool catalog has no anchor form, so it cannot be hashed: {exc}"
        ) from exc
    except RecursionError:
        # The sort key's str() and the anchor walk are both recursive.
        raise _UnanchorableCatalog("the offered tool catalog nests too deeply to hash") from None


class _UnanchorableCatalog(ProvenanceError, UnanchorableValue):
    """A tool catalog with no anchor form: this module's refusal, and the anchor one."""


def _tool_catalog_hash(tools: list[dict[str, Any]], format: str) -> str:
    _check_format(format)
    if not isinstance(tools, list):
        raise ProvenanceError(f"tools must be a list, got {type(tools).__name__}")
    seen_names: set[str] = set()
    for index, t in enumerate(tools):
        if not isinstance(t, dict):
            raise ProvenanceError(f"tools[{index}] must be an object, got {type(t).__name__}")
        if "name" in t:
            name = t["name"]
            if not isinstance(name, str):
                raise ProvenanceError("tool.name must be a string when present")
            if name in seen_names:
                raise ProvenanceError(f"duplicate tool name in catalog: {name!r}")
            seen_names.add(name)
        description = t.get("description")
        if description is not None and not isinstance(description, str):
            raise ProvenanceError(
                f"tools[{index}].description must be a string when present, "
                f"got {type(description).__name__}"
            )
        for schema_field in ("input_schema", "inputSchema"):
            schema_val = t.get(schema_field)
            if schema_val is not None and not isinstance(schema_val, dict):
                raise ProvenanceError(
                    f"tools[{index}].{schema_field} must be an object when present, "
                    f"got {type(schema_val).__name__}"
                )
        if (
            "input_schema" in t
            and "inputSchema" in t
            and anchor_bytes(t["input_schema"]) != anchor_bytes(t["inputSchema"])
        ):
            raise ProvenanceError(
                f"tools[{index}] carries conflicting input_schema and inputSchema values"
            )
    normalized = sorted(
        (
            {
                "name": t.get("name"),
                "description": t.get("description"),
                "input_schema": t.get("input_schema", t.get("inputSchema")),
                **({"annotations": _behavioral_hints(t)} if format == FORMAT_V2 else {}),
            }
            for t in tools
        ),
        key=lambda t: (str(t["name"]), anchor_bytes(t) if t["name"] is None else b""),
    )
    # Sorted-key JSON, matching the anchor format rather than JCS. The two
    # canonicalizations at two layers are described in registry-anchor-v1.md §0;
    # this is the anchoring layer. `anchor_bytes` refuses the values §1 puts
    # outside the profile: an `input_schema` is ordinary JSON Schema and a
    # `maximum` in it is ordinary content, so this is reachable without anyone
    # doing anything strange.
    return "sha256:" + hashlib.sha256(anchor_bytes(normalized)).hexdigest()


def _check_structure(
    *,
    kind: str,
    artifact: dict[str, Any] | None,
    endpoint: dict[str, Any] | None,
    attestation: dict[str, Any] | None,
    issued_at: Any,
) -> int:
    """The structural rules both the producer and the consumer must apply.

    Shared rather than duplicated because these rules were enforced only in
    :func:`build_record` for a time, and a record does not have to come from
    ``build_record``: anyone can write the JSON and sign it. A rule that lives
    only on the producer side is a rule an attacker simply does not run, so a
    ``tee-attested`` record with ``attestation: null`` verified cleanly.

    Keeping one implementation is the point. Two copies drift, and the copy that
    matters is the one on the consumer side.
    """
    if artifact is not None:
        if not isinstance(artifact, dict):
            raise ProvenanceError(
                f"identity.artifact must be an object, got {type(artifact).__name__}"
            )
        _nonempty_string(artifact.get("package"), "artifact.package")
        artifact_digest = artifact.get("digest")
        if not isinstance(artifact_digest, str) or not _DIGEST_RE.match(artifact_digest):
            raise ProvenanceError(
                "artifact.digest must be a sha256: digest of the entrypoint. For an "
                "interpreted server that is the script, not the interpreter: every such "
                "server on a host shares one interpreter digest."
            )
    if endpoint is not None:
        if not isinstance(endpoint, dict):
            raise ProvenanceError(
                f"identity.endpoint must be an object, got {type(endpoint).__name__}"
            )
        _nonempty_string(endpoint.get("url"), "endpoint.url")
        spki = endpoint.get("spki_sha256")
        if not isinstance(spki, str) or not _DIGEST_RE.match(spki):
            raise ProvenanceError(
                "endpoint.spki_sha256 must be a sha256: digest of the Subject Public Key "
                "Info. A URL on its own is not an identity."
            )
    # Section 3 requires a runtime-shaped object for tee-attested and null
    # for every other kind. #325 already refused non-object values; the
    # remaining empty-object and object-shape gaps need these checks.
    #
    # No separate isinstance(dict) guard here: RuntimeInfo.model_validate already
    # rejects non-objects for tee-attested, and the elif below rejects any non-None
    # value for every other kind. A standalone guard would just duplicate that, or
    # misfire with the wrong error message ahead of the kind check.
    if kind == "tee-attested":
        if attestation is None:
            raise ProvenanceError(
                "kind='tee-attested' requires attestation metadata for comparison with "
                "independently verified platform evidence"
            )
        # Same model TRACE v0.2 §3.1 `runtime` uses -- one shape, one place it's
        # checked. Rejects wrong types, missing fields, unknown platform, bad
        # measurement digest, and unexpected extra members.
        try:
            validated = RuntimeInfo.model_validate(attestation)
        except ValidationError as exc:
            raise ProvenanceError(
                f"attestation does not match the shape TRACE v0.2 §3.1 `runtime` uses: {exc}"
            ) from exc
        # Shape-valid isn't the same as a hardware root. "software-only" is a
        # legitimate RuntimeInfo value elsewhere (an honestly non-attested Trust
        # Record), but §1 requires authenticated TEE evidence and
        # docs/platforms/index.md documents software-only as no hardware
        # assurance. A shape-valid software-only claim cannot qualify.
        if validated.platform == "software-only":
            raise ProvenanceError(
                "kind='tee-attested' attestation names platform='software-only', which "
                "TRACE v0.2 §3.1 and docs/platforms/index.md document as carrying no "
                "hardware assurance"
            )
    elif attestation is not None:
        raise ProvenanceError(
            f"kind={kind!r} carries attestation metadata. Metadata on a kind that does "
            "not claim it invites a consumer to mistake it for verified platform evidence."
        )
    # Decided by value (spec/trace-v0.2.md §3.2.2, spec/server-provenance-v1.md §3, #485):
    # RFC 8785 writes 1760000000, 1760000000.0 and 1.76e9 as the same canonical bytes, so a
    # verifier deciding by Python type refuses a spelling the signature covers.
    # `_integer_value` keeps the bool exclusion (bool is an int subclass in Python, so True
    # would otherwise pass as a timestamp) and the JCS safe-integer bound (#219, #320),
    # above which there is no portable canonical form.
    try:
        timestamp = _integer_value(issued_at, "issued_at")
    except ValueError as exc:
        raise ProvenanceError(
            "issued_at must be a non-negative integer Unix timestamp within the JCS "
            f"safe-integer range: {exc}. A record with no usable issue time cannot be "
            "aged, so a consumer has no way to reject a stale one."
        ) from exc
    if timestamp < 0:
        raise ProvenanceError(
            "issued_at must be a non-negative integer Unix timestamp within the JCS "
            f"safe-integer range: it is {timestamp}. A record with no usable issue time "
            "cannot be aged, so a consumer has no way to reject a stale one."
        )
    return timestamp


def _verify_tee_evidence(
    attestation: dict[str, Any],
    trusted_jwk: dict[str, Any],
    trusted_thumbprint: str,
    verification_time: float,
    tee_verifier: Callable[[dict[str, Any], float], Any] | None,
) -> None:
    """Require an external verifier to authenticate and bind TEE evidence.

    The record carries only a publisher-authored ``RuntimeInfo`` shape. The verifier is
    caller-selected and obtains the quote or report, what its freshness is checked
    against, platform trust material, and reference values from caller-controlled
    context. It is handed the trusted provenance key and the verification time, never
    the signed ``attestation``: a verifier that could read the claim could return it,
    and the comparison below would then check the claim against itself. A successful
    report states which platform measurement it authenticated and which provenance key
    that evidence binds; all three facts must match the signed record and the caller's
    trusted key.
    """
    if tee_verifier is None:
        raise ProvenanceError(
            "kind='tee-attested' requires a caller-supplied tee_verifier. The attestation "
            "object is publisher-asserted metadata until platform evidence is authenticated "
            "and bound to the provenance signing key."
        )

    try:
        report = tee_verifier(copy.deepcopy(trusted_jwk), verification_time)
    except Exception as exc:
        raise ProvenanceError(
            "tee_verifier could not authenticate the platform evidence: "
            f"it raised {type(exc).__name__}"
        ) from exc

    required = {"platform", "measurement", "provenance_key_thumbprint"}
    if not isinstance(report, dict):
        raise ProvenanceError(
            "tee_verifier must return an object naming platform, measurement, and "
            "provenance_key_thumbprint"
        )
    if set(report) != required:
        raise ProvenanceError(
            "tee_verifier must return exactly platform, measurement, and "
            "provenance_key_thumbprint"
        )

    reported_platform = report["platform"]
    if not isinstance(reported_platform, str):
        raise ProvenanceError("tee_verifier platform must be a string")
    if reported_platform != attestation["platform"]:
        raise ProvenanceError(
            "tee_verifier authenticated a different platform than the signed attestation"
        )

    reported_measurement = report["measurement"]
    if not isinstance(reported_measurement, str):
        raise ProvenanceError("tee_verifier measurement must be a string")
    if reported_measurement != attestation["measurement"]:
        raise ProvenanceError(
            "tee_verifier extracted a different measurement than the signed attestation"
        )

    bound_thumbprint = report["provenance_key_thumbprint"]
    if not isinstance(bound_thumbprint, str):
        raise ProvenanceError("tee_verifier provenance_key_thumbprint must be a string")
    if bound_thumbprint != trusted_thumbprint:
        raise ProvenanceError(
            "tee_verifier did not bind the authenticated evidence to the trusted provenance key"
        )


def build_record(
    *,
    kind: str,
    publisher: str,
    tools: list[dict[str, Any]],
    artifact: dict[str, str] | None = None,
    endpoint: dict[str, str] | None = None,
    attestation: dict[str, Any] | None = None,
    issued_at: int | None = None,
    format: str = FORMAT,
) -> dict[str, Any]:
    """Assemble an unsigned record; opt into hint binding with ``format=FORMAT_V2``.

    Raises rather than emitting a record that cannot mean anything: an identity
    with neither an artifact nor an endpoint identifies nothing, and a
    ``tee-attested`` record without attestation metadata cannot be compared with
    independently authenticated platform evidence.
    """
    if kind not in KINDS:
        raise ProvenanceError(f"kind {kind!r} is not one of {', '.join(KINDS)}")
    if not isinstance(publisher, str) or not _PUBLISHER_RE.match(publisher):
        raise ProvenanceError(
            f"publisher {publisher!r} must be a DID or SPIFFE URI. A display name is not "
            "resolvable and a verifier cannot check one."
        )
    if artifact is None and endpoint is None:
        raise ProvenanceError(
            "a record needs artifact identity, endpoint identity, or both. One with "
            "neither identifies nothing."
        )
    # An explicitly supplied value reaches _check_structure untouched: coercing first
    # defeats the guard there, whose whole subject is what the caller actually passed
    # (#320). int() on a bool, a non-whole float, or a numeric string yields something
    # an integer test then accepts, and int() on anything else raises a class this
    # module does not document.
    stamped_at = _check_structure(
        kind=kind,
        artifact=artifact,
        endpoint=endpoint,
        attestation=attestation,
        issued_at=issued_at if issued_at is not None else int(time.time()),
    )

    identity: dict[str, Any] = {}
    if artifact is not None:
        identity["artifact"] = dict(artifact)
    if endpoint is not None:
        identity["endpoint"] = dict(endpoint)

    return {
        "format": format,
        "kind": kind,
        "issued_at": stamped_at,
        "identity": identity,
        "publisher": publisher,
        "tool_catalog": {"hash": tool_catalog_hash(tools, format=format), "tool_count": len(tools)},
        "attestation": attestation,
    }


def sign_record(record: dict[str, Any], key: Any) -> dict[str, Any]:
    """Sign per TRACE v0.2 §3.2: Ed25519 over the JCS form with the signature absent.

    Raises ``ProvenanceError`` for a *record* that is not a JSON object. ``{**record}``
    reads it before its shape is established, so a non-mapping raised a bare
    ``TypeError`` about dict unpacking, which is not this module's documented refusal.
    Also raises ``ProvenanceError`` for a *key* that is not an Ed25519 private key, and
    for a record with no RFC 8785 canonical form, such as an integer outside the JCS
    safe range; both used to escape as the underlying library's ``ValueError``.
    """
    if not isinstance(record, dict):
        raise ProvenanceError(f"record must be a JSON object, got {type(record).__name__}")
    try:
        jwk = key_to_jwk(key)
    except ValueError as exc:
        raise ProvenanceError(f"key must be an Ed25519 private key: {exc}") from exc
    payload = {**record, "cnf": {"jwk": jwk}}
    try:
        body = _canonical_bytes({k: v for k, v in payload.items() if k != "signature"})
    except rfc8785.CanonicalizationError as exc:
        # `_canonical_bytes` is `rfc8785.dumps` and raises its own errors for a value JCS
        # has no form for, including an integer outside the safe domain. Those are
        # `ValueError`s, not this module's, so a caller catching `ProvenanceError` saw a
        # crash. Same shape as the wrap `intent_bridge._jcs` already carries.
        raise ProvenanceError(
            f"record has no RFC 8785 canonical form, so it cannot be signed: {exc}"
        ) from exc
    import base64

    sig = base64.urlsafe_b64encode(key.sign(body)).rstrip(b"=").decode()
    return {**payload, "signature": sig}


def verify_record(
    record: dict[str, Any],
    trusted_jwk: dict[str, Any],
    *,
    revocation: RevocationStore | None = None,
    max_age_seconds: int | None = None,
    max_future_skew_seconds: int = 300,
    now: int | None = None,
    required_format: str | None = None,
    tee_verifier: Callable[[dict[str, Any], float], Any] | None = None,
) -> RevocationCheck:
    """Verify structure, signature, and required TEE evidence.

    Raises :class:`ProvenanceError` on failure.

    ``now`` is an optional non-negative integer Unix timestamp for replaying a
    freshness decision. Booleans and other types are refused as configuration
    errors. Omitting it retains the host clock's fractional-second precision.
    This only pins freshness; callers must also retain the record, trusted key,
    policy and revocation evidence, and for ``tee-attested`` the platform evidence
    and what its freshness was checked against, to reproduce the complete decision.

    ``required_format=FORMAT_V2`` rejects legacy records when binding is required.

    *trusted_jwk* is required and is never taken from the record. Verifying a
    document against a key it supplies proves only that it is internally
    consistent, which is what a forged record is.

    ``tee_verifier`` is required for ``kind='tee-attested'`` and is not invoked for
    other kinds. It is selected by the caller and invoked once, after the signature and
    trusted-key match succeed, as ``tee_verifier(provenance_key_jwk, verification_time)``.
    ``provenance_key_jwk`` is a deep copy of *trusted_jwk*, the key ``cnf.jwk`` was
    just matched to by thumbprint. ``verification_time`` is the time this call checks
    freshness at: *now* when given, otherwise the host clock, exactly as for
    ``issued_at``. The verifier is deliberately not given the signed ``attestation``
    (``platform``, ``measurement``, ``nonce``, ``rim_uri``, ``firmware_version``): those
    are the claim under test, and a verifier that echoes them back would pass any forged
    record. It must locate and authenticate platform evidence the relying party holds,
    outside this record, and return exactly ``platform``, ``measurement`` and
    ``provenance_key_thumbprint``, each a string, or raise if it cannot. The first two
    must be the values extracted from the quote or report that binds the key, or from the
    chain that authenticates it. ``provenance_key_thumbprint`` names the provenance key the
    evidence binds, as an RFC 7638 SHA-256 JWK thumbprint, base64url without padding,
    the value :func:`agentrust_trace.sign.jwk_thumbprint` returns. The verifier must
    establish that binding from the evidence, for example from a quote's report data,
    before it returns the thumbprint: this function compares the value with the trusted
    key and cannot tell whether the evidence was consulted. Every value must match the
    signed record and the caller-trusted key or verification fails. No other member of
    ``attestation`` is matched against the evidence: ``nonce``, ``rim_uri`` and
    ``firmware_version`` remain the publisher's statement.

    The caller must choose the evidence source independently of the record. The evidence
    must also be fresh as step 6 of section 5 in ``server-provenance-v1.md`` defines it.
    The quote or report that binds the key must also bind an unpredictable nonce that
    the caller or the verifier generated for this verification, or a time or epoch
    identifier that the verifier authenticates as coming from a source the caller
    trusts, within a bound the caller sets on its age at ``verification_time`` and no
    later than that time plus an allowed clock skew. The quote or report must be one
    that cannot have been made before that value was issued, so a time or counter that
    can be known in advance is not enough by itself. The verifier must raise unless all
    of this holds: its report has no member for freshness, so this function cannot check
    it. Taking the evidence location from the signed record, or the expected nonce, the
    source or the bound from the record or the evidence, can allow replay of prior
    evidence.

    ``revocation`` is consulted before the signature is checked, with exactly the
    semantics :func:`sign.verify_record` documents: a container of revoked
    identifiers or a callable, matched against the trusted key's RFC 7638
    thumbprint *and* its ``kid``. Both a revoked key and an unreachable store fail
    closed. ``None`` skips the check and keeps verification offline; offline
    verification cannot prove non-revocation.

    Successful verification returns a :class:`RevocationCheck`: outcome
    ``no_check_performed`` when no store is supplied, or ``verified`` when the
    supplied store is clean for this call. A revoked key still raises
    :class:`ProvenanceError`.

    ``max_age_seconds`` bounds how old ``issued_at`` may be. It defaults to
    ``None``, unlike the 86400 of a Trust Record, because a provenance record
    describes an artifact by immutable digest and those are conventionally valid
    indefinitely. A record carrying ``endpoint`` identity is the case where that
    reasoning does not hold, a URL and an SPKI digest decay, so a consumer
    relying on ``endpoint`` should pass a bound.

    ``max_future_skew_seconds`` (default 300) is enforced whether or not an age
    bound is set. Without it a far-future ``issued_at`` stays inside any later
    ``max_age_seconds`` window until that time arrives, which is the defect
    #155 fixed for Trust Records.

    **This does not check the server.** It checks the paper. Call
    :func:`check_tool_catalog` with the tools the server actually offered.
    """
    if not isinstance(record, dict):
        raise ProvenanceError(
            f"record must be a JSON object, got {type(record).__name__}. `_as_object` "
            "holds `identity` and `tool_catalog` to that shape, and neither can be "
            "reached until the record itself is one: `record.get(...)` on a list or a "
            "string raises AttributeError, which is not the ProvenanceError this "
            "function documents and is not caught by a caller written against it."
        )
    if tee_verifier is not None and not callable(tee_verifier):
        raise ProvenanceError("tee_verifier must be callable or None")

    _check_format(record.get("format"), required_format)
    if record.get("kind") not in KINDS:
        raise ProvenanceError(f"unknown kind {record.get('kind')!r}")
    publisher = record.get("publisher")
    if not isinstance(publisher, str) or not _PUBLISHER_RE.match(publisher):
        raise ProvenanceError("publisher must be a DID or SPIFFE URI")
    identity = _as_object(record.get("identity"), "identity")
    if not identity.get("artifact") and not identity.get("endpoint"):
        raise ProvenanceError("identity carries neither an artifact nor an endpoint")
    issued_at = _check_structure(
        kind=record["kind"],
        artifact=identity.get("artifact"),
        endpoint=identity.get("endpoint"),
        attestation=record.get("attestation"),
        issued_at=record.get("issued_at"),
    )
    catalog = _as_object(record.get("tool_catalog"), "tool_catalog")
    catalog_hash = catalog.get("hash")
    if not isinstance(catalog_hash, str) or not _DIGEST_RE.match(catalog_hash):
        raise ProvenanceError("tool_catalog.hash is not a sha256: digest")
    _tool_count(catalog)

    # Freshness. `issued_at` has been required and checked since the format
    # existed, with an error message explaining that a record with no issue time
    # cannot be aged; this is the step that reads it. `_check_structure` above has
    # already established it is a non-negative integer value.
    _check_seconds("max_future_skew_seconds", max_future_skew_seconds, exc=ProvenanceError)
    _check_seconds("max_age_seconds", max_age_seconds, optional=True, exc=ProvenanceError)
    _check_seconds("now", now, optional=True, exc=ProvenanceError)
    verification_time = time.time() if now is None else now
    age = verification_time - issued_at
    if age < -max_future_skew_seconds:
        raise ProvenanceError(
            f"record is dated {int(-age)}s in the future, exceeds "
            f"max_future_skew_seconds={max_future_skew_seconds}"
        )
    if max_age_seconds is not None and age > max_age_seconds:
        raise ProvenanceError(
            f"record is stale: issued_at is {int(age)}s old, exceeds "
            f"max_age_seconds={max_age_seconds}"
        )

    if isinstance(trusted_jwk, dict):
        private = sorted(_JWK_PRIVATE_PARAMS.intersection(trusted_jwk))
        if private:
            raise ProvenanceError(
                f"trusted_jwk must not contain private key material: found {', '.join(private)}. "
                "trusted_jwk must be a public confirmation key."
            )
    try:
        pub = _pubkey_from_jwk(trusted_jwk)
    except ValueError as exc:
        raise ProvenanceError(f"trusted_jwk is unusable: {exc}") from exc
    trusted_thumbprint = jwk_thumbprint(trusted_jwk)

    # Revocation, before the signature rather than after. A signature made by a
    # revoked key stays cryptographically valid for ever, so the verifier is the
    # only place the fact can be applied.
    if revocation is not None:
        try:
            _check_not_revoked(trusted_jwk, revocation)
        except ValueError as exc:
            raise ProvenanceError(str(exc)) from exc

    signature = record.get("signature")
    if not signature:
        raise ProvenanceError("record carries no signature")

    cnf = _as_object(record.get("cnf"), "cnf")
    embedded = cnf.get("jwk")
    if not embedded:
        raise ProvenanceError("record carries no cnf.jwk")
    if isinstance(embedded, dict):
        private = sorted(_JWK_PRIVATE_PARAMS.intersection(embedded))
        if private:
            raise ProvenanceError(
                f"cnf.jwk must not contain private key material: found {', '.join(private)}. "
                "cnf.jwk is a public confirmation key."
            )

    # Compared by RFC 7638 thumbprint, not by dict equality. A JWK is identified by
    # its key material; `kid`, `use` and `alg` are optional members that carry none
    # of it, and a key resolved from a JWKS endpoint normally has `kid` while
    # `key_to_jwk` emits the bare minimum. Dict equality made that difference fatal
    # and rejected records signed by exactly the right key.
    from hmac import compare_digest

    try:
        _pubkey_from_jwk(embedded)
    except ValueError as exc:
        raise ProvenanceError(f"the record's embedded key is unusable: {exc}") from exc
    if not compare_digest(jwk_thumbprint(embedded), trusted_thumbprint):
        raise ProvenanceError(
            "the record's embedded key is not the trusted key. A record signed by "
            "some other key is a record about a server somebody else is describing."
        )
    try:
        body = _canonical_bytes({k: v for k, v in record.items() if k != "signature"})
    except rfc8785.CanonicalizationError as exc:
        # The other half of the wrap `sign_record` carries. The record here is the
        # untrusted document, so it can hold a value JCS has no form for wherever the
        # structural checks above do not type the field: an integer outside the safe
        # range under `tools`, say. `rfc8785`'s errors are its own `ValueError`s, not
        # this module's, so a caller written against `ProvenanceError` saw a crash
        # where every other malformed record gives a refusal.
        raise ProvenanceError(
            f"record has no RFC 8785 canonical form, so its signature cannot be checked: {exc}"
        ) from exc
    # `signature` reaches this function from whatever the caller is verifying, the
    # same untrusted document nothing above this line has vouched for either: a
    # non-string here (an int, a list of chars, a nested object) previously hit
    # `signature + "=" * (-len(signature) % 4)` and raised a bare `TypeError` --
    # "object of type 'int' has no len()" -- which is not the ProvenanceError this
    # function documents and is not caught by a caller written against it.
    # `_b64url_decode` is `sign.verify_record`'s own guard for exactly this field;
    # reused here so a malformed signature fails the same way a malformed one does
    # everywhere else in this module: closed, and named.
    try:
        sig_bytes = _b64url_decode(signature, field="signature")
    except ValueError as exc:
        raise ProvenanceError(str(exc)) from exc
    try:
        pub.verify(sig_bytes, body)
    except Exception as exc:  # cryptography raises InvalidSignature
        raise ProvenanceError(f"signature does not verify: {exc}") from exc

    if record["kind"] == "tee-attested":
        # Freeze the signed facts before invoking caller code. The callback may
        # retain an alias to the original record; its mutations cannot change
        # which platform and measurement this verification compares.
        signed_attestation = copy.deepcopy(record["attestation"])
        _verify_tee_evidence(
            signed_attestation,
            trusted_jwk,
            trusted_thumbprint,
            verification_time,
            tee_verifier,
        )

    if revocation is not None:
        return RevocationCheck(outcome="verified", evidence={"source": "store"})
    return NO_CHECK


def check_tool_catalog(
    record: dict[str, Any], tools: list[dict[str, Any]], *, required_format: str | None = None
) -> None:
    """Compare the record against the tools the server actually offered.

    Dispatches by record format; ``required_format=FORMAT_V2`` rejects v1.
    This comparison does not authenticate the format or record. Also call
    :func:`verify_record` with a trusted key before relying on the result.

    Specification §5 step 5, and the only step that catches a live attack. A
    mismatch means the server you are talking to is not the server the record
    describes, whoever signed it and however well the signature verifies.

    Kept as its own call rather than folded into :func:`verify_record` because it
    needs something ``verify_record`` does not have: what the server said to
    *you*. A verifier that never obtains that has checked a document against
    itself.

    Raises :class:`ToolCatalogMismatch` on a mismatch, and :class:`ProvenanceError`
    if ``record["tool_catalog"]`` is present but is not an object -- the same
    contract :func:`verify_record` makes, since this can run against a record
    ``verify_record`` has not (yet) seen.
    """
    if not isinstance(record, dict):
        raise ProvenanceError(
            f"record must be a JSON object, got {type(record).__name__}. This runs "
            "against records `verify_record` has not seen, as its docstring says, so it "
            "cannot assume that function established the shape."
        )

    _check_format(record.get("format"), required_format)
    actual = tool_catalog_hash(tools, format=record["format"])
    catalog = _as_object(record.get("tool_catalog"), "tool_catalog")
    expected = catalog.get("hash")
    if "hash" in catalog and (
        not isinstance(expected, str) or not _DIGEST_RE.match(expected)
    ):
        raise ProvenanceError("tool_catalog.hash is not a sha256: digest")
    if actual != expected:
        declared_count = catalog.get("tool_count")
        raise ToolCatalogMismatch(
            f"the server offered a tool set this record does not describe: computed "
            f"{actual}, record says {expected} "
            f"({len(tools)} tools offered, record declares {declared_count}). "
            "The signature may be perfectly valid; this is about the server, not the "
            "document."
        )
    declared_count = _tool_count(catalog)
    if declared_count != len(tools):
        raise ProvenanceError(
            f"tool_catalog.tool_count declares {declared_count} tools, but the matching "
            f"catalog contains {len(tools)}"
        )
