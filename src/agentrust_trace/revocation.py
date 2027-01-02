"""Revocation-bundle consumer for ``verify_record`` (spec section 3.2.3).

Section 3.2.3 publishes a bundle format, ``schema/trace-revocation-bundle.json``,
and states what a verifier reports under it: "verified against revocation bundle
valid at T"; "unverified for revocation" when the newest bundle is older than the
profile's maximum age; "performed no revocation check" when there is no bundle at
all. It closes with the sentence this module is built around: "Neither may be
reported as an affirming appraisal."

Those three phrases are the three values of ``RevocationCheck.outcome``. They are
lifted from the normative text rather than coined here, and nothing in this module
names or sets an ``appraisal.status`` value. Where an unresolvable check is finally
recorded in the record itself is the question issue #190 holds open; this module
stops one step short of it, as that thread asked.

The outcome is a value in the result, not an exception and not an out-parameter.
A caller who does not know to ask for it gets a ``VerificationResult`` whose
``revocation`` field says ``no_check_performed``, which is the same information the
old ``None`` return silently withheld. A caller who discards the result has the
fail-open problem the old return had; that is stated in ``verify_record``'s
docstring rather than hidden, and it is the shape chosen over the alternatives on
issue #190, with the reason on the record there.

Two bounds govern bundle age, and the tighter one wins. ``valid_until`` is the
issuer's horizon, inside the bundle's signed bytes. The deployment's maximum bundle
age is the caller's, supplied per call; 3.2.3 caches bundles "under the same
maximum-age model as section 3.2.2", and 3.2.2's default under that model is 24
hours, so 86400 is the default here. 3.2.3 itself names no bundle-specific default
and defers the value to the deployment profile. A bundle is evidence only while
both bounds hold, and an expired outcome names which bound tripped, so a verifier
re-running from the retained facts alone, with no clock and no network, reaches
the same outcome. Whether a second implementation agrees is what the conformance
vectors are for. The bounds govern the bundle's silence, not its speech: a
statement naming the trusted key was authenticated with the bundle's signature,
has no expiry of its own, and rejects the record whether the bundle that carried
it is fresh or not.

What this module does not do, stated so it is not mistaken for something it does:

- It does not verify each statement's own signature against the section 3.2.1 key
  hierarchy. The bundle signature authenticates the set and its horizon; statement
  signer independence is a separate check that needs the hierarchy, which this
  module does not hold.
- It does not apply the entry-ID rule. No SCITT inclusion entry ID reaches
  ``verify_record`` today, so a key named by a statement on the bundle's log is the
  section 3.2.3 fallback: every record it signed is rejected. That is the existing
  behaviour of the ``revocation`` store, unchanged.
- It does not fetch anything. Schema references are resolved from the two files
  packaged beside this module, never over the network.
"""

from __future__ import annotations

import hashlib
import importlib.resources
import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Literal, cast

import jsonschema
import referencing
import referencing.jsonschema
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from agentrust_trace.sign import TRACE_PROFILE_V0_2
from agentrust_trace.citation import CitationCheck
from agentrust_trace.platform_measurement import NOT_ATTEMPTED, PlatformMeasurementCheck
from agentrust_trace.sign import (
    _JWK_PRIVATE_PARAMS,
    _b64url_decode,
    _canonical_bytes,
    _integer_value,
    _key_identifiers,
    _pubkey_from_jwk,
)

Outcome = Literal["verified", "unverified_for_revocation", "no_check_performed"]
"""Section 3.2.3's three reportable states, in its own words."""

Cause = Literal[
    "bundle_expired",
    "bundle_malformed",
    "bundle_key_untrusted",
    "bundle_signature_invalid",
    "bundle_signature_unsupported",
    "bundle_issued_in_future",
]
"""Why a supplied bundle could not ground a verified outcome."""

BoundTripped = Literal["issuer", "deployment", "both"]


@dataclass(frozen=True)
class RevocationCheck:
    """What the revocation check reported, and the facts a second verifier needs.

    ``evidence`` is JSON-serialisable by construction so it can be retained beside
    the record and compared byte-for-byte against a conformance vector's
    ``expected`` block.
    """

    outcome: Outcome
    cause: Cause | None = None
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class VerificationResult:
    """The result of ``verify_record``. Success is no longer ``None``.

    Every other rejection still raises, as before. This type exists so that the
    outcomes section 3.2.3 says may not be reported as an affirming appraisal have
    somewhere to be reported, alongside the checks that passed.

    ``profile`` and ``accepted_profiles`` implement the verifier-compatibility
    obligations (Obligations 2 and 3 of agentrust-io/trace-spec#116), which are
    **normative in ``spec/trace-v0.2.md`` §3.3** (Obligations 1 and 4 remain
    deferred). They are fields on this type rather than on one of their own,
    which is the smaller change and the one that follows from this type already
    existing: evidence outlives verifier builds, and a result that does not name
    the semantics it ran under cannot be re-read years later.

    ``citations`` carries, for each surface in ``agentrust_trace.citation.SURFACES``,
    what the caller's resolver did with the URI the record cites, and asserts nothing
    about what the cited object binds.

    ``platform_measurement`` carries what a caller-supplied appraiser reported about
    ``runtime.measurement``, per layer, as ``agentrust_trace.platform_measurement``
    describes. It is ``not_attempted`` when no appraiser was supplied, and it never
    moves ``revocation``, the thumbprint or ``appraisal.status``.

    ``trusted_key_source`` names where the signature-checking key came from.
    ``record`` means the key came only from ``cnf.jwk`` and the result is an
    internal-consistency diagnostic, not an authenticated-origin or section 3.3
    verification pass. ``caller`` means the caller supplied a key; the caller must
    establish independently that it trusts that key. This field does not make a
    caller-supplied key a trust anchor by itself.
    """

    revocation: RevocationCheck
    trusted_key_thumbprint: str
    citations: dict[str, CitationCheck] = field(default_factory=dict)
    platform_measurement: PlatformMeasurementCheck = NOT_ATTEMPTED

    profile: str = TRACE_PROFILE_V0_2
    """The ``eat_profile`` the record was verified under. Always a member of
    ``accepted_profiles``, and covered by the verified signature. Obligation 3 of #116.

    Defaulted so that constructing a result without it stays valid for callers
    that omit it, and because exactly one profile is admissible in this build.
    """

    accepted_profiles: tuple[str, ...] = (TRACE_PROFILE_V0_2,)
    """The full set the verifier declared it supports for this call.

    Obligation 3 as #116 words it is the profile alone. The set is carried on the
    ruling of 2026-09-13 in that thread: obligation 2 requires a verifier to declare
    its set and says nothing about where the declaration survives, so recording it at
    verification time is what makes obligation 2 auditable once the verifier build is
    gone. The profile alone does not distinguish a verifier that supported only v0.2
    from one that supported v0.2 and v0.3 and met a v0.2 record.
    """

    trusted_key_source: Literal["caller", "record"] = "caller"


NO_CHECK = RevocationCheck(outcome="no_check_performed")
"""The result when neither a bundle nor a store was supplied."""


def _unverified(cause: Cause, evidence: dict[str, Any]) -> RevocationCheck:
    return RevocationCheck(outcome="unverified_for_revocation", cause=cause, evidence=evidence)


def _check_seconds(name: str, value: Any) -> None:
    """Reject a malformed bundle-freshness input before using it as seconds."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {type(value).__name__}")
    if value < 0:
        raise ValueError(f"{name} must be non-negative, got {value}")


_BUNDLE_PATTERNS: dict[str, re.Pattern[str]] = {
    "^[A-Za-z0-9_-]+$": re.compile(r"^[A-Za-z0-9_-]+\Z"),
}


def _ecma_bundle_pattern(
    validator: Any, pattern: str, instance: Any, schema: Any
) -> Iterator[jsonschema.ValidationError]:
    if validator.is_type(instance, "string") and not _BUNDLE_PATTERNS[pattern].search(instance):
        yield jsonschema.ValidationError(f"{instance!r} does not match {pattern!r}")


_BundleValidator = jsonschema.validators.extend(  # type: ignore[no-untyped-call]
    jsonschema.Draft202012Validator, {"pattern": _ecma_bundle_pattern}
)


@lru_cache(maxsize=1)
def _bundle_validator() -> jsonschema.Draft202012Validator:
    """A validator for the bundle schema that resolves its statement ``$ref`` locally.

    ``statements.items.$ref`` is an absolute URL. A validator built from the bundle
    file alone resolves it by fetching the published schema, which checks a nested
    statement against whatever is deployed rather than the file next to it, and
    fails outright with no network. Both schemas are packaged beside this module
    and registered under their ``$id`` so resolution never leaves the process.
    ``tests/test_revocation_bundle.py`` validates with sockets blocked to hold it
    to that.
    """
    pkg = importlib.resources.files("agentrust_trace") / "schema"
    bundle_schema = json.loads(
        (pkg / "trace-revocation-bundle.json").read_text(encoding="utf-8")
    )
    statement_schema = json.loads((pkg / "trace-revocation.json").read_text(encoding="utf-8"))
    statement_schema.pop("$schema", None)
    resource = referencing.Resource.from_contents(
        statement_schema, default_specification=referencing.jsonschema.DRAFT202012
    )
    return cast(
        jsonschema.Draft202012Validator,
        _BundleValidator(bundle_schema, registry=resource @ referencing.Registry()),
    )


def bundle_digest(bundle: dict[str, Any]) -> str:
    """The bundle's identity: sha256 over its RFC 8785 form, signature included.

    Signature included, because two bundles with identical content and different
    signatures are two different pieces of evidence, and the digest names which one
    the outcome was reached against.
    """
    if not isinstance(bundle, dict):
        raise ValueError(f"bundle must be a JSON object, got {type(bundle).__name__}")
    try:
        canonical = _canonical_bytes(bundle)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"bundle has no RFC 8785 form: {exc}") from exc
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


_EC_CURVES: dict[str, tuple[str, int, ec.EllipticCurve, hashes.HashAlgorithm]] = {
    "ES256": ("P-256", 32, ec.SECP256R1(), hashes.SHA256()),
    "ES384": ("P-384", 48, ec.SECP384R1(), hashes.SHA384()),
}


def _bundle_pubkey_from_jwk(jwk: dict[str, Any], alg: str) -> Any:
    """Reconstruct a bundle-signing public key matching *alg* from *jwk*."""
    if alg == "ed25519":
        return _pubkey_from_jwk(jwk)
    spec = _EC_CURVES.get(alg)
    if spec is None:
        raise ValueError(f"unsupported bundle signature algorithm {alg!r}")
    if not isinstance(jwk, dict):
        raise ValueError(f"JWK must be a JSON object, got {type(jwk).__name__}")
    private_members = sorted(_JWK_PRIVATE_PARAMS.intersection(jwk))
    if private_members:
        raise ValueError(
            f"JWK contains private key material ({', '.join(repr(m) for m in private_members)}); "
            "expected a public verification key"
        )
    expected_crv, coord_size, curve, _ = spec
    kty = jwk.get("kty")
    crv = jwk.get("crv")
    if kty != "EC":
        raise ValueError(f"unsupported JWK kty {kty!r}; expected 'EC' for {expected_crv}")
    if crv != expected_crv:
        raise ValueError(f"unsupported JWK crv {crv!r}; expected {expected_crv!r}")
    coords: dict[str, int] = {}
    for name in ("x", "y"):
        raw_b64 = jwk.get(name)
        if not raw_b64:
            raise ValueError(f"JWK missing {name!r} field")
        raw_bytes = _b64url_decode(raw_b64, field=f"JWK {name!r}")
        if len(raw_bytes) != coord_size:
            raise ValueError(
                f"JWK {name!r} decodes to {len(raw_bytes)} bytes; "
                f"a {expected_crv} coordinate is {coord_size} bytes"
            )
        coords[name] = int.from_bytes(raw_bytes, "big")
    return ec.EllipticCurvePublicNumbers(coords["x"], coords["y"], curve).public_key()


def _verify_bundle_signature(
    pub: Any, alg: str, sig: bytes, msg: bytes
) -> None:
    """Verify a raw bundle *sig* over *msg* under *alg*."""
    if alg == "ed25519":
        pub.verify(sig, msg)
        return
    _, coord_size, _, hash_alg = _EC_CURVES[alg]
    if len(sig) != coord_size * 2:
        raise ValueError(
            f"{alg} signature must be {coord_size * 2} bytes, got {len(sig)}"
        )
    r = int.from_bytes(sig[:coord_size], "big")
    s = int.from_bytes(sig[coord_size:], "big")
    pub.verify(
        utils.encode_dss_signature(r, s),
        msg,
        ec.ECDSA(hash_alg),
    )


def _trusted_bundle_key(
    bundle_key_id: str, trusted_bundle_keys: Iterable[dict[str, Any]]
) -> dict[str, Any] | None:
    for jwk in trusted_bundle_keys:
        if bundle_key_id in _key_identifiers(jwk):
            return jwk
    return None


def _sequence_of(value: Any, name: str, element: type) -> list[Any]:
    """Materialise a caller-supplied iterable, refusing the shapes that iterate wrongly.

    A ``str`` iterates as characters, so ``trusted_key_identifiers="sha256:..."`` used to
    become a list of one-character identifiers that matched no statement, and the check
    reported ``verified`` for a key it never looked up. A ``dict`` iterates as its keys,
    so a single JWK passed where a list of them was meant became a list of field names.
    Neither is an iterable of *element* and both are refused here, with the documented
    error, rather than turned into a result.
    """
    if isinstance(value, (str, bytes, bytearray, dict)) or not hasattr(value, "__iter__"):
        raise ValueError(
            f"{name} must be an iterable of {element.__name__} values, got "
            f"{type(value).__name__}"
        )
    items = list(value)
    bad = [type(v).__name__ for v in items if not isinstance(v, element)]
    if bad:
        raise ValueError(
            f"{name} must contain only {element.__name__} values, found {sorted(set(bad))}"
        )
    return items


def check_bundle(
    bundle: dict[str, Any],
    *,
    trusted_key_identifiers: Iterable[str],
    trusted_bundle_keys: Iterable[dict[str, Any]],
    now: int,
    max_bundle_age_seconds: int,
    max_future_skew_seconds: int,
) -> RevocationCheck:
    """Decide what a bundle lets a verifier report about the trusted record key.

    The order of checks is fixed and is the order a second verifier must follow to
    reproduce the outcome: shape, then who signed the set, then what the set says
    about this key, then whether the set is still evidence for what it does not
    say. A bundle that fails an earlier step is not read further, so the cause
    names the first thing wrong, not everything. Statements are read before the
    time checks on purpose: the freshness bounds exist so that an absent statement
    means something, and a present, authenticated one needs no clock to mean what
    it says. That ordering was raised in review of the pull request that added
    this module and chosen rather than inherited.

    Raises ``ValueError`` when a statement on the bundle's log names the trusted
    key. That is evidence failing rather than evidence absent, and it fails closed
    like the ``revocation`` store does. Also raises ``ValueError`` for the caller's
    own arguments when they are not what they say: ``trusted_key_identifiers`` must
    be an iterable of strings and ``trusted_bundle_keys`` an iterable of JWK
    objects, and a bare string or a single object is refused rather than iterated
    as characters or field names.
    """
    _check_seconds("now", now)
    _check_seconds("max_bundle_age_seconds", max_bundle_age_seconds)
    _check_seconds("max_future_skew_seconds", max_future_skew_seconds)
    trusted_ids = _sequence_of(trusted_key_identifiers, "trusted_key_identifiers", str)
    trusted_bundle_keys = _sequence_of(trusted_bundle_keys, "trusted_bundle_keys", dict)

    # 3a. Shape, against the packaged schema pair. The first error by path, so the
    # evidence points at one place rather than listing the file.
    errors = sorted(
        _bundle_validator().iter_errors(bundle),
        key=lambda e: list(map(str, e.absolute_path)),
    )
    if errors:
        first = errors[0]
        return _unverified("bundle_malformed", {
            "path": "/".join(str(p) for p in first.absolute_path) or "/",
            "error": first.message,
        })

    log_id = bundle["log_id"]
    statements = bundle["statements"]

    # 3b. One log per bundle. The schema pins that on the bundle and on each
    # statement separately; equality between them is this module's check.
    for index, statement in enumerate(statements):
        if statement["log_id"] != log_id:
            return _unverified("bundle_malformed", {
                "path": f"statements/{index}/log_id",
                "error": f"statement names log {statement['log_id']!r}; bundle is for {log_id!r}",
            })

    issued_at = _integer_value(bundle["issued_at"], "issued_at")
    valid_until = _integer_value(bundle["valid_until"], "valid_until")
    try:
        digest = bundle_digest(bundle)
    except ValueError as exc:
        return _unverified("bundle_malformed", {
            "path": "/",
            "error": f"bundle has no RFC 8785 form: {exc}",
        })
    base = {
        "bundle_digest": digest,
        "log_id": log_id,
        "issued_at": issued_at,
        "valid_until": valid_until,
        "now": now,
        "max_bundle_age_seconds": max_bundle_age_seconds,
    }

    # 3c. Who signed the set. The schema admits ed25519, ES256 and ES384; an
    # algorithm outside that set, or a trusted bundle key that is not a valid
    # public key for the algorithm the bundle names, is reported as unsupported
    # rather than skipped, because a signature nobody checked grounds nothing.
    alg = bundle["sig"]["alg"]
    if alg != "ed25519" and alg not in _EC_CURVES:
        return _unverified("bundle_signature_unsupported", {**base, "alg": alg})
    key = _trusted_bundle_key(bundle["bundle_key_id"], trusted_bundle_keys)
    if key is None:
        return _unverified(
            "bundle_key_untrusted", {**base, "bundle_key_id": bundle["bundle_key_id"]}
        )
    try:
        public = _bundle_pubkey_from_jwk(key, alg)
    except ValueError as exc:
        return _unverified(
            "bundle_signature_unsupported", {**base, "alg": alg, "key": str(exc)}
        )
    unsigned = {k: v for k, v in bundle.items() if k != "sig"}
    try:
        signature = _b64url_decode(bundle["sig"]["value"], field="bundle sig.value")
        _verify_bundle_signature(public, alg, signature, _canonical_bytes(unsigned))
    except Exception:
        return _unverified(
            "bundle_signature_invalid", {**base, "bundle_key_id": bundle["bundle_key_id"]}
        )

    # 3d. What the set says about this key, read before either time check. A
    # statement's signature was verified with the bundle's at 3c, so it is an
    # authenticated assertion that the issuer declared this key compromised;
    # section 3.2.3 gives a statement no expiry and no withdrawal, and the
    # schema puts valid_until on the bundle, not on the statement. The time
    # bounds below govern what the bundle's silence is worth; they do not make
    # its speech untrue. Fallback rule: no entry ID is available here, so a
    # named key rejects every record it signed.
    for statement in statements:
        if statement["compromised_key_id"] in trusted_ids:
            raise ValueError(
                f"signing key is revoked: statement on log {log_id!r} names it as "
                f"{statement['compromised_key_id']!r} (bundle {base['bundle_digest']}). "
                "No inclusion entry ID is available to place this record before the "
                "revocation, so section 3.2.3's fallback applies and the record is rejected."
            )

    # 3e. A bundle from the future has an issued_at nothing can have observed, so
    # its silence about other keys is not evidence of anything.
    if issued_at > now + max_future_skew_seconds:
        return _unverified("bundle_issued_in_future", {
            **base, "max_future_skew_seconds": max_future_skew_seconds,
        })

    # 3f. Age. Tighter governs: the bundle vouches for the absence of a statement
    # only while both bounds hold, since an absent statement means "none known as
    # of issued_at" and that is only informative while issued_at is recent.
    # Inclusive on the valid side, so now == valid_until and age == max are fresh.
    issuer_tripped = now > valid_until
    deployment_tripped = (now - issued_at) > max_bundle_age_seconds
    if issuer_tripped or deployment_tripped:
        tripped: BoundTripped = (
            "both" if issuer_tripped and deployment_tripped
            else "issuer" if issuer_tripped
            else "deployment"
        )
        return _unverified("bundle_expired", {**base, "bound_tripped": tripped})

    # 3g. Verified against this bundle, valid at T, with T retained.
    return RevocationCheck(
        outcome="verified", evidence={**base, "statements_count": len(statements)}
    )
