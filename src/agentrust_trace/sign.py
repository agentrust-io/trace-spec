"""Signing utilities for TRACE Trust Records.

Produces a signed record dict with an embedded ``signature`` field --
Ed25519 over the canonical JSON of the record with only the signature field absent.
This is the same convention used by cMCP RuntimeClaim and verified by
trace-tests TR-SIG at all conformance levels.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import warnings
from collections.abc import Callable, Container, Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Literal, TypeAlias

if TYPE_CHECKING:
    from agentrust_trace.revocation import VerificationResult

import rfc8785
from jsonschema import ValidationError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

TRACE_PROFILE_V0_2 = "tag:agentrust-io.com,2026:trace-v0.2"
"""The profile URI this build implements: the only one ``verify_record`` accepts."""

_TRACE_PROFILE_V0_1 = "tag:agentrust.io,2026:trace-v0.1"
"""The superseded identifier, minted under a domain the project does not own.

Named only so its rejection can say why. Deliberately not exported: no caller
should be able to spell it without reading this file.
"""

DEFAULT_ACCEPTED_PROFILES: tuple[str, ...] = (TRACE_PROFILE_V0_2,)
"""Profile URIs ``verify_record`` accepts unless the caller declares another set.

`spec/trace-v0.2.md` ("Changes from v0.1") requires a v0.2 verifier to accept
``tag:agentrust-io.com,2026:trace-v0.2``, to reject the v0.1 identifier, and not to
accept both. This default is that rule.
"""

RevocationStore: TypeAlias = Container[str] | Callable[[str], bool]
"""Caller-supplied source of key revocation status, consulted by ``verify_record``.

Either form is accepted:

- a container of revoked key identifiers (``set``, ``frozenset``, ``list``, or any
  non-string, non-mapping object supporting ``in``; iterable containers must hold
  only ``str`` elements), for a revocation list the caller already holds; or
- a callable taking one key identifier and returning ``True`` when that key is
  revoked, for a live CRL, OCSP-style status endpoint, or SCITT log lookup.

An identifier is either the RFC 7638 JWK Thumbprint of the trusted key (see
``jwk_thumbprint``) or its ``kid``; a match on either revokes the key.
"""


def generate_key() -> Ed25519PrivateKey:
    """Generate a new Ed25519 signing key."""
    return Ed25519PrivateKey.generate()


def load_key(pem: str) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from a PEM string.

    Raises ``ValueError`` for anything that is not a PEM string this library can
    read. A PEM arrives from a file, an environment variable or a secret store,
    so its type is not something the caller has already established: reading
    ``.encode()`` off it first turned every non-string into an ``AttributeError``
    and a lone surrogate into a ``UnicodeEncodeError``, neither of which a caller
    written against this signature catches.
    """
    if not isinstance(pem, str):
        raise ValueError(
            f"pem must be a PEM string, got {type(pem).__name__}. A key read from a "
            "file, an environment variable or a secret store can be bytes or None "
            "before anyone has looked at it."
        )
    try:
        encoded = pem.encode()
    except UnicodeEncodeError as exc:
        raise ValueError(f"pem is not encodable as UTF-8: {exc}") from exc
    return serialization.load_pem_private_key(encoded, password=None)  # type: ignore[return-value]


def load_signing_key() -> Ed25519PrivateKey:
    """Load key from ``TRACE_PRIVATE_KEY_PEM`` env var, or generate an ephemeral one.

    Emits a warning when falling back to an ephemeral key so callers notice
    that the resulting records cannot be re-verified after the process exits.
    """
    pem = os.environ.get("TRACE_PRIVATE_KEY_PEM")
    if pem:
        return load_key(pem)
    warnings.warn(
        "TRACE_PRIVATE_KEY_PEM not set -- generating ephemeral Ed25519 key. "
        "The signed record cannot be re-verified after this process exits. "
        "Set TRACE_PRIVATE_KEY_PEM to a persistent PEM for production use.",
        stacklevel=2,
    )
    return generate_key()


def _okp_jwk(raw_public_bytes: bytes) -> dict[str, str]:
    """Return the OKP / Ed25519 public JWK for raw 32-byte public key material."""
    x = base64.urlsafe_b64encode(raw_public_bytes).rstrip(b"=").decode()
    return {"kty": "OKP", "crv": "Ed25519", "x": x}


def key_to_jwk(key: Ed25519PrivateKey) -> dict[str, str]:
    """Return the public JWK dict for *key* (OKP / Ed25519).

    Raises ``ValueError`` for anything that is not an ``Ed25519PrivateKey``. A
    public key is called out separately because it is the plausible mistake here:
    the name reads as "turn a key into a JWK", the result is the *public* JWK, and
    a caller holding only the public half will reach for this. It is not a widening
    this function can make on its own, since ``sign_record`` depends on being handed
    something that can sign; ``_jwk_from_public_key`` is the path for that half.
    """
    if not isinstance(key, Ed25519PrivateKey):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        if isinstance(key, Ed25519PublicKey):
            raise ValueError(
                "key_to_jwk needs the private key, not the public one. It derives the "
                "public JWK from it, and its callers go on to sign with the same object."
            )
        raise ValueError(
            f"key must be an Ed25519PrivateKey, got {type(key).__name__}"
        )
    return _okp_jwk(
        key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    )


def _jwk_from_public_key(pub: Any) -> dict[str, str]:
    """Return the public JWK for an ``Ed25519PublicKey``.

    Needed only by the revocation check, which is keyed on the trusted key's
    identifiers. Callers may pass a key object rather than a JWK, so the JWK is
    reconstructed here rather than requiring one at the call site.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError(
            "revocation checking needs the trusted key as an Ed25519PublicKey or a JWK "
            f"dict, so its identifiers can be derived; got {type(pub).__name__}"
        )
    return _okp_jwk(
        pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    )


# RFC 7638 §3.2 (extended for OKP by RFC 8037 §2): the required members of each key
# type, which are the only ones hashed into a thumbprint. RFC 7638 also defines the
# member set for "oct"; it is omitted deliberately, because an oct JWK carries a
# symmetric secret and every key this module handles is a public confirmation key.
_THUMBPRINT_MEMBERS: dict[str, tuple[str, ...]] = {
    "EC": ("crv", "kty", "x", "y"),
    "OKP": ("crv", "kty", "x"),
    "RSA": ("e", "kty", "n"),
}

# RFC 7517 / RFC 7518 §6.2.2, §6.3.2, §6.4.2 / RFC 8037 §2 private and symmetric
# key parameters. Every key this module thumbprints or verifies with is a public
# verification key; an unredacted private or symmetric JWK is refused rather than
# silently stripped to its public members.
_JWK_PRIVATE_PARAMS: frozenset[str] = frozenset(
    {"d", "p", "q", "dp", "dq", "qi", "oth", "k"}
)


def jwk_thumbprint(jwk: dict[str, Any]) -> str:
    """Return the RFC 7638 JWK Thumbprint of *jwk*: base64url SHA-256, no padding.

    The thumbprint is computed over only the required members for the key type, in
    lexicographic order with no whitespace, so it is stable across JWKs that differ
    in optional members such as ``kid``, ``alg``, or ``use``. That makes it the
    identifier a revocation list can be keyed on when the issuer publishes no ``kid``.

    Member names are ASCII, so the RFC 8785 (JCS) serialization used here is
    byte-identical to the code-point ordering RFC 7638 §3.3 specifies.

    Raises ``ValueError`` for an unknown ``kty``, a missing required member, or a
    JWK carrying private key material.
    """
    if not isinstance(jwk, dict):
        raise ValueError(
            f"jwk must be a JSON object, got {type(jwk).__name__}. A JWK reaches this "
            "function from a peer, a key document or a record's own `cnf`, so its shape "
            "is not something the caller has already established."
        )
    private_members = sorted(_JWK_PRIVATE_PARAMS.intersection(jwk))
    if private_members:
        raise ValueError(
            f"cannot compute a JWK thumbprint for a JWK containing private key "
            f"material ({', '.join(repr(m) for m in private_members)})"
        )
    kty = jwk.get("kty")
    if not isinstance(kty, str) or kty not in _THUMBPRINT_MEMBERS:
        raise ValueError(
            f"cannot compute a JWK thumbprint for kty {kty!r}; "
            f"expected one of {sorted(_THUMBPRINT_MEMBERS)}"
        )

    members: dict[str, Any] = {}
    for name in _THUMBPRINT_MEMBERS[kty]:
        value = jwk.get(name)
        if not isinstance(value, str) or not value:
            raise ValueError(
                f"jwk with kty={kty!r} is missing required thumbprint member {name!r}"
            )
        members[name] = value

    return base64.urlsafe_b64encode(
        hashlib.sha256(_canonical_bytes(members)).digest()
    ).rstrip(b"=").decode()


def _key_identifiers(jwk: dict[str, Any]) -> list[str]:
    """Return the identifiers a revocation store may list this key under."""
    identifiers = [jwk_thumbprint(jwk)]
    kid = jwk.get("kid")
    if isinstance(kid, str) and kid and kid not in identifiers:
        identifiers.append(kid)
    return identifiers


def _check_not_revoked(jwk: dict[str, Any], revocation: RevocationStore) -> None:
    """Raise ``ValueError`` if *jwk* is revoked, or if its status cannot be determined.

    Both outcomes fail closed. An unreachable revocation source is not evidence
    that a key is unrevoked, so a store that raises is treated as a rejection
    rather than passed over.

    A callable that returns a non-bool has also not determined anything, and is
    treated the same way. Reading its answer by truthiness would decide the one
    check here that exists to catch a compromised key, on a value whose truthiness
    means nothing about revocation. The membership branch needs no such guard:
    ``in`` yields a real bool whatever ``__contains__`` returns.

    A non-callable store must be a container of strings, and a bare ``str``,
    ``bytes``, ``bytearray``, ``memoryview``, ``range`` or ``Mapping`` is refused
    before membership is tested: ``in`` on a string tests substring presence and
    ``in`` on a mapping tests top-level field names, so passing a single JWK or a
    bundle dict matched nothing and reported ``verified``. An iterable container is
    materialised once into a tuple and checked to hold only ``str`` values, so a
    single-pass iterable is not exhausted before membership is tested.
    """
    if not callable(revocation):
        if isinstance(
            revocation, (str, bytes, bytearray, memoryview, range, Mapping)
        ) or not isinstance(revocation, Container):
            raise ValueError(
                "revocation must be a container of key identifier strings or a "
                f"callable, got {type(revocation).__name__}"
            )
        if isinstance(revocation, Iterable):
            try:
                items = tuple(revocation)
            except Exception as exc:
                raise ValueError(
                    f"revocation status could not be determined: {exc}. "
                    "Verification fails closed: an unavailable revocation source is not "
                    "evidence that the key is unrevoked."
                ) from exc
            bad = sorted({type(v).__name__ for v in items if not isinstance(v, str)})
            if bad:
                raise ValueError(
                    f"revocation must contain only str values, found {bad}"
                )
            revocation = items
    for identifier in _key_identifiers(jwk):
        try:
            if callable(revocation):
                revoked = revocation(identifier)
                if not isinstance(revoked, bool):
                    # `RevocationStore` is `Callable[[str], bool]`, and a store that
                    # answers with anything else has not answered. Truthiness would
                    # decide it here, and truthiness is unrelated to revocation
                    # status: `None`, `""`, `0` and `[]` would all read as "not
                    # revoked", which is the direction that lets a compromised key
                    # through, while the string "no" would read as revoked. The
                    # `None` case is not hypothetical. It is what a lookup returns
                    # when its author handled the 200 and forgot the rest, which is
                    # exactly the outage this check exists to survive.
                    raise TypeError(
                        f"returned {type(revoked).__name__}, not bool"
                    )
            else:
                revoked = identifier in revocation
        except Exception as exc:
            raise ValueError(
                f"revocation status for key {identifier!r} could not be determined: {exc}. "
                "Verification fails closed: an unavailable revocation source is not "
                "evidence that the key is unrevoked."
            ) from exc
        if revoked:
            raise ValueError(
                f"signing key is revoked (listed as {identifier!r}); the record is rejected. "
                "A signature made by a revoked key stays cryptographically valid, so the "
                "verifier is the only place this can be caught."
            )


def _canonical_bytes(d: Any) -> bytes:
    """Return the RFC 8785 (JCS) canonical UTF-8 byte sequence for *d*.

    This is the signature pre-image mandated by spec/trace-v0.2.md §3.2.2. JCS
    sorts object keys by UTF-16 code unit, serializes numbers per the
    ECMAScript Number-to-String / RFC 8785 §3.2.2.3 shortest round-trip form,
    escapes only the characters required by RFC 8259 §7, and emits non-ASCII
    characters as raw UTF-8 (not ``\\uXXXX`` escapes). A plain
    ``json.dumps(sort_keys=True)`` diverges from JCS for non-ASCII strings and
    for IEEE 754 number formatting, which would break cross-implementation
    verification, so a conformant library is used instead.

    The safe-integer range of section 3.2.2 is checked on the value, which is how
    that section decides what an integer is. `rfc8785` refuses an `int` outside
    the range and writes a `float` as it stands, and `json.loads` returns a float
    for `9.007199254740993e15` and `1e21`, both whole numbers past the bound. Such
    a float is refused here, with the error `rfc8785` raises for the same value
    parsed as an `int`.

    Raises ``rfc8785.CanonicalizationError`` for a value JCS has no form for. That
    includes nesting deeper than the interpreter stack: ``rfc8785`` walks the value
    recursively, and a document a few kilobytes long reaches past the default limit.
    The ``RecursionError`` is reported as the library's own refusal so that every
    caller already written against ``CanonicalizationError`` refuses it too. The
    range walk recurses over the same containers, so it runs inside the same guard:
    ahead of it, a value nested past the stack would surface the walk's own
    ``RecursionError`` instead of the documented refusal.
    """
    try:
        _refuse_whole_floats_out_of_range(d)
        return rfc8785.dumps(d)
    except RecursionError:
        raise _NestingTooDeep(
            "value nests too deeply to canonicalize; no RFC 8785 form can be computed"
        ) from None
    except UnicodeEncodeError:
        # rfc8785 refuses a surrogate code point in a value itself. In an object key it
        # is reached first by the UTF-16 key sort, which raises UnicodeEncodeError instead.
        raise _KeyNotUnicode(
            "an object key contains a surrogate code point; no RFC 8785 form can be computed"
        ) from None


class _NestingTooDeep(rfc8785.CanonicalizationError):
    """A value nests past what the canonicalizer can walk on the interpreter stack."""


class _KeyNotUnicode(rfc8785.CanonicalizationError):
    """An object key holding a surrogate code point, which JCS cannot sort by UTF-16 code unit."""


# The JCS safe-integer range, RFC 8785 Appendix B note 1, which spec section 3.2.2
# raises to a MUST for anything canonicalized under it.
JCS_SAFE_INTEGER = 9007199254740991


def _refuse_whole_floats_out_of_range(value: Any) -> None:
    """Raise ``rfc8785.IntegerDomainError`` for a whole-valued float outside the range.

    Walks the containers `rfc8785` serializes. Every finite double of magnitude
    2^53 or more is a whole number, so this is every such float in *value*; a
    non-finite one is left to `rfc8785`, which refuses it as a float.
    """
    if isinstance(value, float):
        if value.is_integer() and not -JCS_SAFE_INTEGER <= value <= JCS_SAFE_INTEGER:
            raise rfc8785.IntegerDomainError(int(value))
    elif isinstance(value, (list, tuple)):
        for item in value:
            _refuse_whole_floats_out_of_range(item)
    elif isinstance(value, dict):
        for item in value.values():
            _refuse_whole_floats_out_of_range(item)


def _integer_value(value: Any, name: str) -> int:
    """The integer a parsed JSON number stands for, decided by value (spec section 3.2.2).

    JSON has one number type, and a fraction or an exponent is a way of writing a
    value, not a second type: `1785000000`, `1785000000.0` and `1.785e9` are one
    number. RFC 8785 writes a number back out by value, so the three have one
    canonical form and one signature, and a JavaScript parser, having only the
    double, never sees which spelling it was given. Python's `json` module does:
    it returns an `int` for the first and a `float` for the other two. A type test
    here therefore rejected two spellings of a value the signature cannot tell
    apart, and only in Python.

    Returns the value as an `int`. Raises ``ValueError`` naming which of the two
    rules failed: the value is not an integer (a boolean, a string, anything else
    that is not a JSON number, or a number that is not a whole number), or it is a
    whole number outside the safe-integer range. ``bool`` is refused explicitly: it
    is an ``int`` subclass in Python and not a number in JSON. The range is checked
    here as well as in `_canonical_bytes`, so that a member read before anything
    is canonicalized, such as `iat` for the freshness check, reports it itself.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(
            f"{name} is not an integer value: it is a {type(value).__name__}, not a "
            "JSON number"
        )
    if isinstance(value, float):
        if not value.is_integer():
            raise ValueError(
                f"{name} is not an integer value: {value!r} is not a whole number"
            )
        value = int(value)
    if not -JCS_SAFE_INTEGER <= value <= JCS_SAFE_INTEGER:
        raise ValueError(
            f"{name} is {value}, outside the safe-integer range -{JCS_SAFE_INTEGER} "
            f"to {JCS_SAFE_INTEGER}"
        )
    return int(value)


class UnanchorableValue(ValueError):
    """A value the registry-anchor profile excludes, found before it was hashed."""


def _reject_unanchorable(value: Any, path: str = "$") -> None:
    if isinstance(value, bool):
        return
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise UnanchorableValue(
                f"{path} contains an unpaired UTF-16 surrogate, which registry-anchor-v1 "
                "section 1 puts outside the profile: languages whose string type is UTF-8 "
                "cannot represent an unpaired surrogate, so the digest is not reproducible "
                "by a peer."
            ) from None
        return
    if isinstance(value, float):
        raise UnanchorableValue(
            f"{path} is a non-integer number ({value!r}). registry-anchor-v1 section 1 "
            "puts these outside the profile: cross-language float serialization is not "
            "canonical, so the digest would depend on which language computed it."
        )
    if isinstance(value, int) and abs(value) > JCS_SAFE_INTEGER:
        raise UnanchorableValue(
            f"{path} is {value}, outside -{JCS_SAFE_INTEGER} to {JCS_SAFE_INTEGER}. "
            "registry-anchor-v1 section 1 puts these outside the profile: an "
            "implementation of the same four rules in a language whose only number "
            "type is the IEEE 754 double writes one value for two distinct integers, "
            "so two different claims would share a leaf. Carry the value as a JSON "
            "string. Nanosecond timestamps and 64-bit identifiers land here, and a "
            "digest over one is not reproducible by a peer, which is what anchoring "
            "is for."
        )
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                try:
                    key.encode("utf-8")
                except UnicodeEncodeError:
                    raise UnanchorableValue(
                        f"{path}.{key!r} contains an unpaired UTF-16 surrogate in an "
                        "object key, which registry-anchor-v1 section 1 puts outside the "
                        "profile: languages whose string type is UTF-8 cannot represent "
                        "an unpaired surrogate."
                    ) from None
            _reject_unanchorable(item, f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _reject_unanchorable(item, f"{path}[{index}]")


def anchor_bytes(value: Any) -> bytes:
    """Sorted-key JSON per registry-anchor-v1 section 1. Deliberately not JCS.

    Section 0 of that document exists because these two canonicalizations are
    easy to confuse, so the one that is not JCS lives next to the one that is.
    They differ on non-ASCII strings, on non-integer numbers, on integers outside
    the safe-integer range, and on key order above the Basic Multilingual Plane.

    Section 1 puts the first two of those outside the profile. Nothing enforced
    that, and the failure it produces is the one section 0 calls out as giving no
    useful diagnostic: a peer in another language recomputes a different digest
    and the only symptom is that a proof does not verify. Refusing the value here,
    by name, is that diagnostic.
    """
    try:
        _reject_unanchorable(value)
    except RecursionError:
        # Both walks, this one and `json.dumps`, are recursive. A value nested past
        # the interpreter stack has no anchor form this function can produce.
        raise UnanchorableValue(
            "$ nests too deeply to walk, so it has no anchor form"
        ) from None
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
    except RecursionError:
        raise UnanchorableValue(
            "$ nests too deeply to walk, so it has no anchor form"
        ) from None
    except TypeError as exc:
        # `_reject_unanchorable` names the two cases section 1 puts outside the
        # profile. A type JSON cannot serialize at all is a third, and it reached
        # `json.dumps` and came back as "Object of type bytes is not JSON
        # serializable": a message about a serializer, from a function whose stated
        # purpose is to refuse the value by name.
        raise UnanchorableValue(
            f"$ holds a {type(value).__name__}, which is not JSON at all, so it has "
            f"no anchor form: {exc}"
        ) from exc


_B64URL_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)


def _b64url_decode(value: str, *, field: str) -> bytes:
    """Decode canonical unpadded base64url, raising ValueError on anything else.

    Canonical means the RFC 4648 section 5 alphabet only, no ``=`` padding, and the
    unused low bits of a final partial character zero (section 3.5), so each byte
    string has exactly one accepted spelling. ``base64.urlsafe_b64decode`` alone is
    lenient on all three: it takes ``+`` and ``/``, padding, and characters outside
    any alphabet, which it discards, and it ignores the unused bits. One signature
    then had many spellings that all verified, and where the spelling is itself
    hashed, as ``sig.value`` is in a revocation bundle's digest, one piece of
    evidence had several identities.
    """
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a base64url string")
    if not _B64URL_CHARS.issuperset(value):
        raise ValueError(
            f"{field} is not valid base64url: only A-Z, a-z, 0-9, '-' and '_' are "
            "allowed, with no padding"
        )
    if len(value) % 4 == 1:
        raise ValueError(f"{field} is not valid base64url: no byte string has this length")
    padded = value + "=" * (-len(value) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{field} is not valid base64url: {exc}") from exc
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != value:
        raise ValueError(
            f"{field} is not canonical base64url: the unused bits of its last character "
            "are not zero, so it is a second spelling of other bytes"
        )
    return decoded


def _check_seconds(
    name: str, value: Any, *, optional: bool = False, exc: type[Exception] = ValueError
) -> None:
    """Reject a malformed freshness-policy input instead of silently acting on it.

    A verifier's age/skew policy is configuration, and a wrong one fails in the
    direction that matters: ``max_age_seconds=-1`` is not a stricter bound, it
    classifies every record ever issued as stale, and a caller who meant to
    disable the bound (``None``) would see a uniform refusal with no error
    naming the cause. ``bool`` is excluded explicitly because it is a subclass
    of ``int`` in Python, so ``True`` would otherwise pass as one second.

    Shared by :func:`sign.verify_record` and :func:`provenance.verify_record`,
    which pass their own exception type via *exc* so each keeps its existing
    public error type (``ValueError`` and ``ProvenanceError`` respectively).
    """
    if optional and value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int):
        raise exc(f"{name} must be an integer, got {type(value).__name__}")
    if value < 0:
        raise exc(f"{name} must be non-negative, got {value}")


def sign_record(record: dict[str, Any], key: Ed25519PrivateKey) -> dict[str, Any]:
    """Return a copy of *record* with ``cnf.jwk`` populated and a ``signature`` field added.

    The signature is Ed25519 over the canonical JSON (sorted keys, no whitespace)
    of the record with only the ``signature`` field absent. ``cnf.jwk`` is set to the
    public key derived from *key*.

    The returned dict is a plain JSON-serialisable object. Pass it to
    ``json.dumps()`` to get the wire form, or to ``TrustRecord.model_validate()``
    to confirm structural validity before writing.

    Raises ``ValueError`` for a *record* that is not a JSON object. ``{**record}``
    reads it before anything establishes its shape, so a non-mapping raised a bare
    ``TypeError`` naming a dict-unpacking failure, which is not the module's
    documented refusal and tells the caller nothing about which argument was wrong.
    """
    if not isinstance(record, dict):
        raise ValueError(
            f"record must be a JSON object, got {type(record).__name__}"
        )
    jwk = key_to_jwk(key)
    payload: dict[str, Any] = {**record, "cnf": {"jwk": jwk}}
    body = _canonical_bytes({k: v for k, v in payload.items() if k != "signature"})
    sig_bytes = key.sign(body)
    sig_b64 = base64.urlsafe_b64encode(sig_bytes).rstrip(b"=").decode()
    return {**payload, "signature": sig_b64}


def _pubkey_from_jwk(jwk: dict[str, Any]) -> Any:
    """Reconstruct an Ed25519 public key from a JWK, rejecting other key types.

    Asserts ``kty == "OKP"`` and ``crv == "Ed25519"`` before building the key so
    that, for example, an EC key is never silently treated as Ed25519, and refuses
    any JWK carrying private key material.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if not isinstance(jwk, dict):
        raise ValueError(f"JWK must be a JSON object, got {type(jwk).__name__}")
    private_members = sorted(_JWK_PRIVATE_PARAMS.intersection(jwk))
    if private_members:
        raise ValueError(
            f"JWK contains private key material ({', '.join(repr(m) for m in private_members)}); "
            "expected a public verification key"
        )

    kty = jwk.get("kty")
    crv = jwk.get("crv")
    if kty != "OKP":
        raise ValueError(f"unsupported JWK kty {kty!r}; expected 'OKP' for Ed25519")
    if crv != "Ed25519":
        raise ValueError(f"unsupported JWK crv {crv!r}; expected 'Ed25519'")

    x_b64 = jwk.get("x")
    if not x_b64:
        raise ValueError("JWK missing 'x' field")
    x_bytes = _b64url_decode(x_b64, field="JWK 'x'")
    return Ed25519PublicKey.from_public_bytes(x_bytes)


def _profiles_of(value: Any) -> tuple[str, ...]:
    """Materialise ``accepted_profiles``, refusing the shapes that iterate wrongly.

    A ``str`` iterates as characters, so a bare profile URI became a declared set of
    one-character profiles and was refused for the wrong reason. A ``dict`` iterates as
    its keys. An ``int`` or ``None`` raised ``TypeError``, which this module does not
    document. Same shape as ``revocation._sequence_of``, found by the same sweep.
    """
    if isinstance(value, (str, bytes, bytearray, dict)) or not hasattr(value, "__iter__"):
        raise ValueError(
            f"accepted_profiles must be an iterable of profile URI strings, got "
            f"{type(value).__name__}. Pass DEFAULT_ACCEPTED_PROFILES or an explicit set."
        )
    items = tuple(value)
    bad = sorted({type(v).__name__ for v in items if not isinstance(v, str)})
    if bad:
        raise ValueError(f"accepted_profiles must contain only str values, found {bad}")
    return items


def verify_record(
    record: dict[str, Any],
    public_key_or_jwk: Any = None,
    *,
    allow_embedded_key: bool = False,
    max_age_seconds: int | None = 86400,
    max_future_skew_seconds: int = 300,
    expected_nonce: str | None = None,
    revocation: RevocationStore | None = None,
    accepted_profiles: Sequence[str] = DEFAULT_ACCEPTED_PROFILES,
    revocation_bundle: dict[str, Any] | None = None,
    trusted_bundle_keys: Iterable[dict[str, Any]] | None = None,
    max_bundle_age_seconds: int = 86400,
    now: int | None = None,
    citation_resolver: Callable[[str], bytes] | None = None,
    platform_appraiser: Callable[[dict[str, Any]], Any] | None = None,
) -> VerificationResult:
    """Verify an Ed25519 signature on a signed TRACE Trust Record.

    For authenticated-origin verification, an independently trusted key is
    REQUIRED. Pass an ``Ed25519PublicKey`` or a JWK dict via *public_key_or_jwk*
    only after establishing its trust outside the incoming record.

    Raises ``InvalidSignature`` if the signature does not verify, and ``ValueError``
    for every other rejection (no signature, unsupported profile, an accepted set this
    build cannot honour, no trusted key, malformed input, unsupported JWK type, stale
    record, nonce mismatch, or revoked key). Returns a ``VerificationResult`` on
    success, carrying the profile it ran under, the set the verifier declared, the
    source of the signature-checking key, and what the revocation check reported;
    see below. A result with ``trusted_key_source="record"`` is diagnostic and
    must not be reported as authenticated origin or a section 3.3 pass. All
    rejection checks fail closed.

    Profile (fail closed):
        ``accepted_profiles`` is the set of ``eat_profile`` URIs this verifier claims
        to implement; it defaults to TRACE v0.2 alone. A record carrying any other
        profile is refused rather than verified on a best-effort basis, because
        "the signature checks out" says nothing about whether this code implements
        the semantics the record was written under. `spec/trace-v0.2.md` requires
        exactly this of a v0.2 verifier, and forbids accepting the v0.1 identifier
        alongside it. Passing a set containing ``_TRACE_PROFILE_V0_1`` raises
        ``ValueError`` before any record is examined, so the dual-accepting verifier
        the cutover forbids cannot be configured here at all. Declared downgrade to
        other, legitimately owned older profiles remains representable.

        The profile is read before the signature is checked, so the refusal is cheap;
        a record that returns successfully has had its profile covered by the verified
        signature, since the signature spans the whole record.

    Trust anchoring (fail closed):
        Without a trusted key, the record cannot vouch for itself, so verification
        is refused. Set ``allow_embedded_key=True`` to opt in to verifying against
        ``record["cnf"]["jwk"]``: this only proves internal consistency, not
        authenticity, emits a loud ``UserWarning``, and returns a result whose
        ``trusted_key_source`` is ``record``. A supplied key yields ``caller``;
        that value says where the key came from, not whether the caller obtained
        it independently or trusts it. ``allow_embedded_key`` must be a ``bool``;
        any non-boolean value raises ``ValueError`` at entry.

    Freshness (fail closed):
        ``max_age_seconds`` (default 86400 = 24h) bounds how old ``record["iat"]``
        may be relative to now; pass ``None`` to disable the age check.
        ``max_future_skew_seconds`` (default 300 = 5m) bounds tolerated clock skew;
        a record dated further in the future is rejected. If
        ``expected_nonce`` is given, it is compared in constant time against
        ``record["runtime"]["nonce"]``. A stale record or nonce mismatch raises
        ``ValueError``. ``now`` pins the verification moment (Unix epoch seconds)
        for both the record-age check and the bundle-age check below; it defaults
        to the clock, and a conformance vector supplies it so the outcome
        reproduces from retained facts rather than from when the test ran.

    Revocation (reported, never implied):
        ``spec/trace-v0.2.md`` section 3.2.3 separates three states and forbids
        reporting any of them as an affirming appraisal: verified against a
        revocation bundle valid at T; unverified for revocation, because the newest
        bundle is past the profile's maximum age; and no revocation check performed,
        because there was no bundle. The result's ``revocation`` field carries which
        one applied and the facts a second verifier needs to reach it again.

        Pass ``revocation_bundle``, a dict validated here against
        ``schema/trace-revocation-bundle.json``, together with
        ``trusted_bundle_keys``, the JWKs whose signatures the caller accepts on a
        bundle. The bundle is evidence only while both age bounds hold: the
        issuer's ``valid_until`` and the caller's ``max_bundle_age_seconds``,
        measured from ``issued_at``. The tighter bound governs. 86400 is section
        3.2.2's default maximum age, applied to bundles by 3.2.3's "same
        maximum-age model" sentence; 3.2.3 names no bundle default of its own and
        defers the value to the deployment profile. A bundle that is malformed,
        signed by a key not in ``trusted_bundle_keys``, signed with an algorithm
        this build cannot verify, dated in the future, or expired under either
        bound yields ``unverified_for_revocation`` with the cause named; it does
        not raise, because inability to check is not evidence of a defect. The
        argument itself is held to its shape: ``trusted_bundle_keys`` must be an
        iterable of JWK objects or ``None``, and a string, a single object or
        another non-iterable raises ``ValueError`` rather than being read as no
        keys. A
        statement on the bundle's log naming the trusted key raises ``ValueError``:
        no inclusion entry ID reaches this function, so 3.2.3's fallback applies
        and every record the key signed is rejected.

        ``revocation`` is the older store interface and still works: a container
        of revoked key identifiers or a callable performing a live lookup. A bare
        string, bytes, mapping, non-container, or iterable containing non-``str``
        elements raises ``ValueError``. The
        trusted key is rejected if it is listed, or if the store cannot answer.
        A store that answers "not listed" is a check performed; the result reports
        ``verified`` with ``source: "store"`` and no horizon, because a store has
        none. Identifiers are the key's RFC 7638 thumbprint (``jwk_thumbprint``)
        and its ``kid``, and the check reads the trusted key, never
        ``record["cnf"]["jwk"]``.

        With neither a bundle nor a store the result reports
        ``no_check_performed``. That is the honest offline default, and it is
        what the old ``None`` return withheld: verification that proves the record
        was validly signed by this key, and nothing about whether the key is still
        trusted. See ``LIMITATIONS.md``.

        The outcome is a value in the result rather than an exception or a
        separate entry point, so a caller has to handle it to know it. A caller
        who discards the return has the fail-open behaviour the old signature
        had; the alternatives were worse, and the reasoning is on issue #190.

        ``citation_resolver``, when supplied, is called with each URI the record
        cites at ``appraisal.policy_ref``, ``runtime.rim_uri`` and
        ``model.aibom_uri`` and returns the object's bytes. The result's
        ``citations`` field reports, per surface, ``resolved`` with the digest
        over those bytes, ``unresolvable`` when the resolver raised or returned
        something other than bytes, or ``not_attempted`` when no resolver was
        supplied, the field is absent, or the surface is deferred
        (``transparency``). No outcome changes ``revocation``, the thumbprint,
        or whether this function raises: resolvability is recorded, not
        appraised, and ``references[]`` is never read (spec section 3.1.2 rule
        3). A ``citation_resolver`` that is neither callable nor ``None`` is
        refused with ``ValueError`` at entry. See ``agentrust_trace.citation``.
        The resolver is called last, after the signature has verified and after
        every check that can raise, so a record that fails verification drives
        no resolution.

        ``platform_appraiser``, when supplied, is called once with a copy of the
        record's ``runtime`` block and returns the measurement it appraised and a
        status per layer. The result's ``platform_measurement`` field carries that
        report: ``appraised`` with one ``LayerCheck`` per layer, ``appraisal_rejected``
        when the appraiser raised, returned another shape, or appraised a measurement
        other than ``runtime.measurement``, or ``not_attempted`` when no appraiser was
        supplied. No outcome changes ``revocation``, the thumbprint, ``citations`` or
        whether this function raises, and none is an ``appraisal.status``. A
        ``platform_appraiser`` that is neither callable nor ``None`` is refused with
        ``ValueError`` at entry. It runs after the citation resolver, for the same
        reason. See ``agentrust_trace.platform_measurement``.
    """
    import time
    from hmac import compare_digest

    from agentrust_trace.citation import check_citations
    from agentrust_trace.platform_measurement import check_platform_measurement
    from agentrust_trace.revocation import (
        NO_CHECK,
        RevocationCheck,
        VerificationResult,
        _sequence_of,
        check_bundle,
    )

    if now is None:
        verification_time = int(time.time())
    elif isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("now must be an integer Unix timestamp in seconds, or None")
    elif now < 0:
        raise ValueError(
            "now must be an integer Unix timestamp in seconds (must be non-negative), or None"
        )
    else:
        verification_time = now
    if not isinstance(allow_embedded_key, bool):
        raise ValueError(
            f"allow_embedded_key must be a bool, got {type(allow_embedded_key).__name__}"
        )
    _check_seconds("max_age_seconds", max_age_seconds, optional=True)
    _check_seconds("max_bundle_age_seconds", max_bundle_age_seconds)
    _check_seconds("max_future_skew_seconds", max_future_skew_seconds)
    if expected_nonce is not None and not isinstance(expected_nonce, str):
        raise ValueError("expected_nonce must be a string")
    if revocation is not None and not callable(revocation):
        if isinstance(
            revocation, (str, bytes, bytearray, memoryview, range, Mapping)
        ) or not isinstance(revocation, Container):
            raise ValueError(
                "revocation must be a container of key identifier strings or a "
                f"callable, got {type(revocation).__name__}"
            )
        if isinstance(revocation, Iterable):
            try:
                revocation = tuple(revocation)
            except Exception as exc:
                raise ValueError(
                    f"revocation status could not be determined: {exc}. "
                    "Verification fails closed: an unavailable revocation source is not "
                    "evidence that the key is unrevoked."
                ) from exc
            if any(not isinstance(v, str) for v in revocation):
                raise ValueError(
                    "revocation must contain only str values, found "
                    f"{sorted({type(v).__name__ for v in revocation if not isinstance(v, str)})}"
                )
    if trusted_bundle_keys is not None:
        trusted_bundle_keys = _sequence_of(
            trusted_bundle_keys, "trusted_bundle_keys", dict
        )
    if citation_resolver is not None and not callable(citation_resolver):
        raise ValueError("citation_resolver must be callable or None")
    if platform_appraiser is not None and not callable(platform_appraiser):
        raise ValueError("platform_appraiser must be callable or None")

    from cryptography.exceptions import InvalidSignature as _InvalidSignature  # noqa: F401

    # Profile first: refuse semantics this build does not implement, before spending
    # any work on the record. Reading it pre-signature is safe because the only action
    # taken on an unauthenticated value here is refusal.
    accepted = _profiles_of(accepted_profiles)
    if not accepted:
        raise ValueError(
            "accepted_profiles is empty: a verifier that declares no supported profile "
            "can verify nothing. Pass DEFAULT_ACCEPTED_PROFILES or an explicit set."
        )
    if _TRACE_PROFILE_V0_1 in accepted:
        raise ValueError(
            f"accepted_profiles contains the superseded v0.1 identifier "
            f"{_TRACE_PROFILE_V0_1!r}. The v0.2 cutover is cutover, not coexistence: a "
            "dual-accepting verifier lets records minted under a domain the project "
            "does not own keep passing as conformant, which is the thing the cutover "
            "exists to end. Remove the v0.1 tag from the set."
        )
    # A verifier may only accept a profile whose shape it can check. Without this,
    # widening the set is accepted at configuration time and the record is then
    # refused by the schema, which reports a structural failure for what is really a
    # verifier that was configured to claim more than it carries.
    from agentrust_trace.validate import profiles_with_schema

    unschemaed = [p for p in accepted if p not in profiles_with_schema()]
    if unschemaed:
        raise ValueError(
            f"accepted_profiles names {unschemaed!r}, which this build carries no schema "
            f"for. It can check {sorted(profiles_with_schema())!r}. Declaring support for "
            "a profile whose shape cannot be checked is a claim this verifier cannot "
            "make: a valid signature over semantics this build does not implement is "
            "not evidence."
        )
    if not isinstance(record, dict):
        raise ValueError(
            f"record must be a JSON object, got {type(record).__name__}. A Trust Record "
            "is always an object, and what a verifier is handed is by definition not yet "
            "trusted to be one: `json.loads` of an untrusted body returns a list, a "
            "string, a number or None just as readily as a dict. Refusing here keeps "
            "that case on the ValueError path this function documents, instead of "
            "raising AttributeError straight past a caller's `except ValueError`."
        )
    profile = record.get("eat_profile")
    if not isinstance(profile, str) or not profile:
        raise ValueError(
            "record has no 'eat_profile': the profile URI states which semantics the "
            "record was written under, and a verifier cannot supply it by assumption"
        )
    if profile not in accepted:
        if profile == _TRACE_PROFILE_V0_1:
            # Upstream's #125 names this case specifically, and the tailored message
            # is worth keeping: the generic refusal would be true but less useful.
            raise ValueError(
                f"record carries the superseded v0.1 profile {profile!r}. "
                "spec/trace-v0.2.md, under 'Changes from v0.1': the cutover is "
                "cutover, not coexistence, and a v0.2 verifier rejects the v0.1 "
                "identifier, which "
                "was minted under a domain the project does not own."
            )
        raise ValueError(
            f"record profile {profile!r} is not in this verifier's accepted set "
            f"{list(accepted)}. Verification is refused rather than attempted: a valid "
            "signature over semantics this build does not implement is not evidence."
        )

    if "signature" not in record:
        raise ValueError("record has no 'signature' field")

    sig_bytes = _b64url_decode(record["signature"], field="signature")

    # Signature validity is not schema validity. Enforce the canonical profile
    # shape here so callers cannot accidentally treat a signed object carrying
    # unknown fields, missing required claims, or invalid nested values as a
    # verified TRACE Trust Record. Signature presence and encoding are checked
    # first so the public API preserves its specific envelope errors.
    from agentrust_trace.semantics import _validate_record_semantics
    from agentrust_trace.validate import validate_json

    try:
        validate_json(record)
    except ValidationError as exc:
        location = ".".join(str(part) for part in exc.absolute_path) or "<record>"
        raise ValueError(
            f"record does not conform to the TRACE v0.2 schema at {location}: {exc.message}"
        ) from exc
    _validate_record_semantics(record)

    # Resolve the trusted public key. A trusted key is required: a record cannot
    # authenticate itself with the key it embeds.
    trusted_key_source: Literal["caller", "record"] = "caller"
    if public_key_or_jwk is None:
        if not allow_embedded_key:
            raise ValueError(
                "verify_record requires a trusted key. Pass an Ed25519PublicKey or "
                "JWK dict, or set allow_embedded_key=True to (insecurely) trust the "
                "key embedded in record.cnf.jwk."
            )
        jwk = record.get("cnf", {}).get("jwk", {})
        if not jwk:
            raise ValueError("record has no cnf.jwk and no public key was supplied")
        warnings.warn(
            "verify_record is trusting the key embedded in record.cnf.jwk "
            "(allow_embedded_key=True). This proves the record is internally "
            "consistent, NOT that it came from a trusted issuer. Verify against a "
            "pinned trusted key in production.",
            UserWarning,
            stacklevel=2,
        )
        public_key_or_jwk = jwk
        trusted_key_source = "record"

    if isinstance(public_key_or_jwk, dict):
        pub = _pubkey_from_jwk(public_key_or_jwk)
        trusted_jwk = public_key_or_jwk
    else:
        pub = public_key_or_jwk
        trusted_jwk = _jwk_from_public_key(pub)

    # Revocation: signature validity is permanent, trust is not. A key compromised
    # after issuance still produces records that verify, so the only place the
    # withdrawal of trust can be applied is here, at verification time.
    #
    # The check is keyed on the TRUSTED key, never on record["cnf"]["jwk"]: cnf.jwk
    # is attacker-controlled until the signature verifies, so keying on it would let
    # a revoked issuer present an unlisted thumbprint and pass. With
    # allow_embedded_key=True the two are the same object, and that path is already
    # documented as proving internal consistency only.
    if revocation is not None:
        _check_not_revoked(trusted_jwk, revocation)

    # What the revocation check reports. The bundle governs when present; a store
    # consulted beside it is recorded as consulted. Neither present: say so.
    revocation_check: RevocationCheck
    if revocation_bundle is not None:
        revocation_check = check_bundle(
            revocation_bundle,
            trusted_key_identifiers=_key_identifiers(trusted_jwk),
            trusted_bundle_keys=() if trusted_bundle_keys is None else trusted_bundle_keys,
            now=verification_time,
            max_bundle_age_seconds=max_bundle_age_seconds,
            max_future_skew_seconds=max_future_skew_seconds,
        )
        if revocation is not None:
            revocation_check = RevocationCheck(
                outcome=revocation_check.outcome,
                cause=revocation_check.cause,
                evidence={**revocation_check.evidence, "store": "consulted"},
            )
    elif revocation is not None:
        revocation_check = RevocationCheck(outcome="verified", evidence={"source": "store"})
    else:
        revocation_check = NO_CHECK

    # The signature binding is defined as a signature made by the key in cnf.
    # Verifying with a caller-pinned key is necessary for authenticity, but it
    # must not permit a trusted signer to authenticate a record that names a
    # different confirmation key for downstream proof-of-possession checks.
    cnf = record.get("cnf")
    embedded_jwk = cnf.get("jwk") if isinstance(cnf, dict) else None
    if not isinstance(embedded_jwk, dict):
        raise ValueError("record has no valid cnf.jwk confirmation key")
    _pubkey_from_jwk(embedded_jwk)
    if not compare_digest(jwk_thumbprint(embedded_jwk), jwk_thumbprint(trusted_jwk)):
        raise ValueError(
            "record cnf.jwk does not identify the trusted key that verifies its signature"
        )

    # Freshness: bound the age of the record against its issued-at timestamp.
    # Both bounds are verifier configuration, not record data, and a malformed
    # one is checked at entry before the record is inspected.
    # Decided by value, not by spelling (section 3.2.2): `json.loads` returns a float
    # for `1785000000.0` and `1.785e9`, and both are the integer the signature covers.
    try:
        iat = _integer_value(record.get("iat"), "'iat'")
    except ValueError as exc:
        raise ValueError(f"record has no valid integer 'iat' for freshness check: {exc}") from exc
    age = verification_time - iat
    if age < -max_future_skew_seconds:
        raise ValueError(
            f"record is dated {int(-age)}s in the future, exceeds "
            f"max_future_skew_seconds={max_future_skew_seconds}"
        )
    if max_age_seconds is not None:
        if age > max_age_seconds:
            raise ValueError(
                f"record is stale: iat is {int(age)}s old, exceeds max_age_seconds="
                f"{max_age_seconds}"
            )

    # Freshness: bind to a caller-supplied nonce when provided.
    if expected_nonce is not None:
        actual_nonce = record.get("runtime", {}).get("nonce")
        if not isinstance(actual_nonce, str) or not compare_digest(
            actual_nonce.encode("utf-8"), expected_nonce.encode("utf-8")
        ):
            raise ValueError("record runtime.nonce does not match expected_nonce")

    # Canonical bytes: record without "signature" key
    record_no_sig = {k: v for k, v in record.items() if k != "signature"}
    msg = _canonical_bytes(record_no_sig)

    pub.verify(sig_bytes, msg)  # raises InvalidSignature on failure

    # Last, after the signature verified: a record that fails verification
    # drives no resolution.
    citations = check_citations(record, citation_resolver)
    platform_measurement = check_platform_measurement(record, platform_appraiser)

    return VerificationResult(
        profile=profile,
        accepted_profiles=accepted,
        revocation=revocation_check,
        trusted_key_thumbprint=jwk_thumbprint(trusted_jwk),
        trusted_key_source=trusted_key_source,
        citations=citations,
        platform_measurement=platform_measurement,
    )
