"""OpenProof approvals as TRACE `approval-outcome` references.

Re-verifies examples/openproof-approval-outcome/ without importing OpenProof. The
OpenProof objects were made by the `openproof-witness` binary, and the rest by the
generator in antagoninc/openproof, integrations/trace/generate_examples.py, which also
wrote expected.json. A generator's own summary of its output is a claim, so every
outcome here is recomputed from the committed bytes with this repository's
dependencies and compared with expected.json, never read from it.

OpenProof signs its objects with Ed25519 over domain-separated OPEC-1 bytes, not over
RFC 8785. The encoder below is the one in OpenProof's Python reference,
reference/python/openproof_ref.py: a one-byte type tag, 64-bit big-endian lengths, and
object keys sorted by their UTF-8 bytes. The TRACE `digest` is separate from that: it
is the RFC 8785 SHA-256 of the stored request, as for every registered relation.

OpenProof does not accept a signed object on its signature alone. Its
`verify_signature` computes the signing bytes with `signing_bytes`, which first runs
the object's `validate`, and it reads the object through a typed parse. The rules of
both are reproduced below, so that a correct signature over an object OpenProof refuses
is refused here too.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import string
from pathlib import Path

import pytest
import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from agentrust_trace import verify_record

OP_DIR = Path(__file__).resolve().parents[1] / "examples" / "openproof-approval-outcome"
EXPECTED = json.loads((OP_DIR / "expected.json").read_text(encoding="utf-8"))
CASES = sorted(EXPECTED["cases"])
ROOT_KEY = EXPECTED["openproof_root_public_key"]
ID_PREFIX = "openproof/approval/"
OUTCOME_KEYS = (
    "reference_resolves",
    "digest_matches",
    "approval_attributable",
    "executed_as_approved",
    "witnessed",
    "verdict",
)


def _parse(text: str) -> dict:
    """JSON in which no object names a member twice. Python's parser keeps the last of
    two equal members. OpenProof's typed parse refuses the object, so a store that
    shows one value to one parser and another value to the next is refused here."""

    def members(items: list[tuple[str, object]]) -> dict:
        names = [name for name, _ in items]
        if len(set(names)) != len(names):
            raise ValueError("a JSON object names a member twice")
        return dict(items)

    return json.loads(text, object_pairs_hook=members)


def _load(name: str) -> dict:
    return _parse((OP_DIR / name).read_text(encoding="utf-8"))


def _jcs_sha256(obj: object) -> str:
    return "sha256:" + hashlib.sha256(rfc8785.dumps(obj)).hexdigest()


def _opec(value: object) -> bytes:
    """OpenProof OPEC-1 canonical bytes."""

    def frame(n: int) -> bytes:
        return n.to_bytes(8, "big")

    def enc(v: object) -> bytes:
        if v is None:
            return b"\x00"
        if v is False:
            return b"\x01"
        if v is True:
            return b"\x02"
        if type(v) is int:
            if not 0 <= v < 2**64:
                raise ValueError("OPEC-1 integers are unsigned 64-bit")
            return b"\x03" + frame(v)
        if type(v) is str:
            raw = v.encode("utf-8")
            return b"\x04" + frame(len(raw)) + raw
        if type(v) is list:
            return b"\x05" + frame(len(v)) + b"".join(enc(x) for x in v)
        if type(v) is dict:
            keys = sorted(v, key=lambda k: k.encode("utf-8"))
            return b"\x06" + frame(len(v)) + b"".join(enc(k) + enc(v[k]) for k in keys)
        raise ValueError(f"OPEC-1 has no encoding for {type(v).__name__}")

    return b"OPEC\x01" + enc(value)


def _preimage(domain: str, payload: object) -> bytes:
    return b"OpenProof/v1/" + domain.encode("utf-8") + b"\x00" + _opec(payload)


def _approval_digest(request: dict) -> str:
    preimage = _preimage("document-approval/1", request["approval"]["payload"])
    return hashlib.sha256(preimage).hexdigest()


# Every comparison `_assess` makes, by name. A test below turns each one off in turn
# and shows that a defect then passes, so the list cannot hold a check that nothing
# exercises, and `_assess` refuses a name that is not in it. Six of them are not shown
# that way; the tests say why and show each another way.
CHECKS = (
    "reference-digest",
    # The typed parse of an OpenProof object, and the rules every signature follows.
    "signed-fields",
    "signature-hex",
    "signature-strict",
    "key-hex",
    "key-on-curve",
    "key-not-weak",
    # The trust.
    "trust-fields",
    "trust-protocol-version",
    "trust-epoch",
    "trust-authority-limit",
    "trust-authority-unique",
    "trust-authority-overlap",
    "trust-role-reuse",
    "trust-roles-differ",
    "passkey-fields",
    "passkey-key-hex",
    "passkey-key-point",
    "passkey-origin-exact",
    "passkey-origin-in-rp-id",
    "passkey-from-sequence",
    "trust-signature",
    "trust-root-separate",
    # The request and its approval.
    "request-fields",
    "approval-fields",
    "id-is-approval-digest",
    "authority-not-revoked",
    "authority-named",
    "approval-protocol-version",
    "approval-document-name",
    "approval-nonce",
    "approval-window-order",
    "approval-window-length",
    "approval-signature",
    "content-not-empty",
    "content-size",
    "content-hash",
    "approval-receiver",
    "assertion-required",
    "assertion-unexpected",
    "assertion-fields",
    "assertion-encoding",
    "authenticator-data-size",
    "client-data-size",
    "assertion-signature-size",
    "client-data-duplicate-key",
    "client-data-depth",
    "client-data-type",
    "client-data-challenge",
    "client-data-origin",
    "client-data-cross-origin",
    "authenticator-data-length",
    "authenticator-data-rp-id",
    "authenticator-data-user-present",
    "authenticator-data-user-verified",
    "assertion-signature",
    # The receipt.
    "receipt-fields",
    "receipt-protocol-version",
    "receipt-kind",
    "receipt-document-name",
    "receipt-version-not-zero",
    "receipt-reason",
    "receipt-sequence",
    "receipt-previous",
    "receipt-approval-hash",
    "receipt-content-hash",
    "receipt-signature",
    "receipt-names-approval",
    "receipt-approval",
    "receipt-content",
    "receipt-document",
    "receipt-version",
    # The checkpoint.
    "checkpoint-fields",
    "checkpoint-protocol-version",
    "checkpoint-signature",
    "checkpoint-receiver",
    "checkpoint-count",
    "checkpoint-head",
)

# Limits of crates/openproof-witness/src/passkey.rs at the pinned commit.
MAX_AUTHENTICATOR_DATA = 1024
MAX_CLIENT_DATA_JSON = 2048
MAX_ASSERTION_SIGNATURE = 80
# OpenProof's JSON parser has a nesting limit of 128. Python's has none that matters
# here, and a browser's client data has two levels. This limit is far below
# OpenProof's, so that depth never lets through what OpenProof refuses. It is stricter
# than OpenProof from 9 levels up to that limit.
MAX_CLIENT_DATA_DEPTH = 8
# OpenProof's JSON parser refuses a number that is infinite as a 64-bit float ("number
# out of range"), whole or not. Python's reads `1e400` as infinity and a whole number
# of any length exactly. The largest finite 64-bit float is just below 1.8e308. This
# limit is a little below that, so that rounding at the edge never lets through what
# OpenProof refuses. It is stricter than OpenProof from 1e308 up to that edge.
MAX_CLIENT_DATA_NUMBER = 1e308
ASSERTION_FIELDS = ("authenticator_data", "client_data_json", "signature")


# What a malformed value raises when a rule reads it. Each is a refusal.
MALFORMED = (ValueError, KeyError, TypeError, AttributeError, IndexError)


def _checker(skip: frozenset[str], failed: list[str] | None = None):
    """`ok(name, passed)` for one named comparison. A name in `skip` counts as passed.
    The name of each comparison that fails is added to `failed`, in order."""
    unknown = skip - set(CHECKS)
    assert not unknown, unknown

    def ok(name: str, passed: object) -> bool:
        assert name in CHECKS, name
        if name in skip or passed:
            return True
        if failed is not None:
            failed.append(name)
        return False

    return ok


# OpenProof's typed rules, read from crates/openproof-witness/src/lib.rs, passkey.rs
# and verifier.rs, and crates/openproof-core/src/lib.rs, at the pinned commit.
OPENPROOF_VERSION = "openproof-witness/1"
I64_MAX = 2**63 - 1
MAX_LISTED_AUTHORITIES = 64
MAX_APPROVAL_WINDOW = 600
MAX_CONTENT = 8192
LOWER_HEX = frozenset("0123456789abcdef")
DIGITS = frozenset(string.digits)
NAME_CHARACTERS = frozenset(string.ascii_letters + string.digits + "-_")
LABEL_CHARACTERS = frozenset(string.ascii_lowercase + string.digits + "-")

# The members of each Rust struct and the JSON type of each. Every struct is declared
# with `deny_unknown_fields`, and `parse` in openproof-core refuses a member that the
# typed value does not write back. So an object has exactly these members, and an
# optional member is absent or an object: `null` is refused.
TEXT, NUMBER, TEXTS, OBJECT = "a string", "an unsigned 64-bit integer", "strings", "an object"
FIELDS = {
    "signed": {"payload": OBJECT, "signature": TEXT},
    "trust": {
        "version": TEXT,
        "epoch": NUMBER,
        "expires_at": NUMBER,
        "authority": TEXT,
        "previous_authorities": TEXTS,
        "revoked_authorities": TEXTS,
        "receiver": TEXT,
        "witness": TEXT,
    },
    "passkey": {"public_key": TEXT, "rp_id": TEXT, "origin": TEXT, "from_sequence": NUMBER},
    "approval": {
        "version": TEXT,
        "authority": TEXT,
        "document": TEXT,
        "expected_version": NUMBER,
        "content_sha256": TEXT,
        "nonce": TEXT,
        "receiver": TEXT,
        "not_before": NUMBER,
        "expires_at": NUMBER,
    },
    "request": {"approval": OBJECT, "content": TEXT},
    "receipt": {
        "version": TEXT,
        "kind": TEXT,
        "sequence": NUMBER,
        "previous": TEXT,
        "approval_sha256": TEXT,
        "document": TEXT,
        "document_version": NUMBER,
        "content_sha256": TEXT,
        "observed_at": NUMBER,
        "reason": TEXT,
    },
    "checkpoint": {
        "version": TEXT,
        "count": NUMBER,
        "head": TEXT,
        "observed_at": NUMBER,
        "receiver": TEXT,
    },
}
OPTIONAL_FIELDS = {"trust": {"owner_passkey": OBJECT}, "request": {"owner_assertion": OBJECT}}


def _has_type(value: object, kind: str) -> bool:
    if kind == TEXT:
        return type(value) is str
    if kind == NUMBER:
        return type(value) is int and 0 <= value < 2**64
    if kind == TEXTS:
        return type(value) is list and all(type(item) is str for item in value)
    return type(value) is dict


def _typed(value: object, struct: str) -> bool:
    """Whether a JSON value has the members of the Rust struct, each of its type."""
    required, optional = FIELDS[struct], OPTIONAL_FIELDS.get(struct, {})
    return (
        type(value) is dict
        and set(required) <= set(value) <= set(required) | set(optional)
        and all(_has_type(value[name], kind) for name, kind in required.items())
        and all(_has_type(value[name], kind) for name, kind in optional.items() if name in value)
    )


def _lower_hex(value: object, size: int) -> bool:
    """`hex_bytes` and `valid_hash`: `size` bytes in lowercase hex and nothing else."""
    return type(value) is str and len(value) == 2 * size and set(value) <= LOWER_HEX


def _name(value: str) -> bool:
    """`name`: 1 to 80 ASCII letters, digits, hyphens and underscores."""
    return 0 < len(value) <= 80 and set(value) <= NAME_CHARACTERS


# Ed25519 points. OpenProof verifies with ed25519-dalek's `verify_strict`, and reads
# every key with `public_key`. Together they refuse two things that the `cryptography`
# package accepts: a public key of small order, and a signature whose R is of small
# order. Under a key of small order one signature verifies for many messages, so it
# says nothing about who signed. The arithmetic below is only what is needed to tell:
# the point an encoding names, and whether eight times that point is the neutral one.
# OpenProof's Python reference adds the same two checks to the same package, as
# `point`, `double` and `nonweak` in reference/python/openproof_ref.py.
P25519 = 2**255 - 19
D25519 = -121665 * pow(121666, -1, P25519) % P25519
SQRT_MINUS_ONE = pow(2, (P25519 - 1) // 4, P25519)


def _edwards_point(raw: bytes) -> tuple[int, int] | None:
    """The curve point a 32-byte Ed25519 encoding names, or None when it names none.
    As curve25519-dalek decompresses it, the y coordinate is taken modulo p."""
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little")
    sign, y = y >> 255, (y & (2**255 - 1)) % P25519
    u, v = (y * y - 1) % P25519, (D25519 * y * y + 1) % P25519
    x = pow(u * pow(v, -1, P25519), (P25519 + 3) // 8, P25519)
    if (v * x * x - u) % P25519:
        x = x * SQRT_MINUS_ONE % P25519
    if (v * x * x - u) % P25519:
        return None
    if x % 2 != sign:
        x = -x % P25519
    return x, y


def _small_order(point: tuple[int, int]) -> bool:
    """Whether eight times the point is the neutral element: three doublings."""
    for _ in range(3):
        x, y = point
        t = D25519 * x * x * y * y % P25519
        point = (
            2 * x * y * pow(1 + t, -1, P25519) % P25519,
            (y * y + x * x) * pow(1 - t, -1, P25519) % P25519,
        )
    return point == (0, 1)


def _public_key(value: str, ok) -> bool:
    """`public_key` in openproof-core: 32 bytes in lowercase hex that name a curve
    point, and not one of small order."""
    if not ok("key-hex", _lower_hex(value, 32)):
        return False
    point = _edwards_point(bytes.fromhex(value))
    return ok("key-on-curve", point is not None) and ok(
        "key-not-weak", point is None or not _small_order(point)
    )


def _dns_name(value: str) -> bool:
    """`dns_name` in passkey.rs: lowercase labels, the last one not a number."""
    labels = value.split(".")
    return (
        0 < len(value) <= 253
        and not set(labels[-1]) <= DIGITS
        and all(
            0 < len(label) <= 63
            and label[0] != "-"
            and label[-1] != "-"
            and set(label) <= LABEL_CHARACTERS
            for label in labels
        )
    )


def _port(value: str) -> bool:
    return (
        0 < len(value) <= 5
        and value[0] != "0"
        and set(value) <= DIGITS
        and 1 <= int(value) <= 65535
    )


def _origin_host(origin: str) -> str | None:
    """`origin_host` in passkey.rs: the host of an exact origin, which is
    `http://localhost:PORT` or `https://HOST[:PORT]`, or None."""
    if origin.startswith("http://"):
        host, colon, port = origin[len("http://") :].partition(":")
        return host if colon and host == "localhost" and _port(port) else None
    if not origin.startswith("https://"):
        return None
    host, colon, port = origin[len("https://") :].partition(":")
    return host if _dns_name(host) and (not colon or _port(port)) else None


def _passkey_valid(passkey: dict, ok) -> bool:
    """`OwnerPasskey::validate`. Its rule that `rp_id` is a DNS name has no comparison
    of its own: an exact origin inside an `rp_id` leaves no other `rp_id`."""
    key = passkey["public_key"]
    if not ok("passkey-key-hex", _lower_hex(key, 65) and key.startswith("04")):
        return False
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(key))
        on_curve = True
    except ValueError:
        on_curve = False
    host = _origin_host(passkey["origin"])
    rp_id = passkey["rp_id"]
    return (
        ok("passkey-key-point", on_curve)
        and ok("passkey-origin-exact", host is not None)
        and ok(
            "passkey-origin-in-rp-id",
            host is None or host == rp_id or host.endswith("." + rp_id),
        )
        and ok("passkey-from-sequence", 0 < passkey["from_sequence"] <= I64_MAX)
    )


def _trust_keys(trust: dict) -> list[str]:
    roles = [trust["authority"], trust["receiver"], trust["witness"]]
    return [*roles, *trust["previous_authorities"], *trust["revoked_authorities"]]


def _trust_valid(trust: dict, ok) -> bool:
    """`Trust::validate`, as `verify_signature` runs it. That is without a clock, so
    the trust's `expires_at` is not compared with anything."""
    lists = (trust["previous_authorities"], trust["revoked_authorities"])
    listed = [key for keys in lists for key in keys]
    roles = (trust["authority"], trust["receiver"], trust["witness"])
    passkey = trust.get("owner_passkey")
    return (
        ok("trust-protocol-version", trust["version"] == OPENPROOF_VERSION)
        and ok("trust-epoch", 0 < trust["epoch"] <= I64_MAX)
        and ok("trust-authority-limit", all(len(keys) <= MAX_LISTED_AUTHORITIES for keys in lists))
        and ok("trust-authority-unique", all(len(set(keys)) == len(keys) for keys in lists))
        and ok("trust-authority-overlap", trust["authority"] not in listed)
        and all(
            _public_key(key, ok)
            and ok("trust-role-reuse", key not in (trust["receiver"], trust["witness"]))
            for key in listed
        )
        and all(_public_key(key, ok) for key in roles)
        and (passkey is None or _passkey_valid(passkey, ok))
        and ok("trust-roles-differ", len(set(roles)) == len(roles))
    )


def _approval_valid(approval: dict, ok) -> bool:
    """`Approval::validate`. Four of its rules have no comparison of their own,
    because another one leaves no room for them. `content_sha256` must equal a digest
    this file computes. The receiver and the authority must equal keys of a trust that
    has passed `_trust_valid`. And `expected_version` must be below 2**63 - 1, but the
    approval is under the record's RFC 8785 digest, which has no form for an integer
    above 2**53 - 1, so step 3 has already refused such a request."""
    return (
        ok("approval-protocol-version", approval["version"] == OPENPROOF_VERSION)
        and ok("approval-document-name", _name(approval["document"]))
        and ok("approval-nonce", _lower_hex(approval["nonce"], 32))
        and ok("approval-window-order", approval["not_before"] <= approval["expires_at"])
        and ok(
            "approval-window-length",
            approval["expires_at"] - approval["not_before"] <= MAX_APPROVAL_WINDOW,
        )
    )


def _receipt_valid(receipt: dict, ok) -> bool:
    """`Receipt::validate` for the one kind this file confirms. OpenProof has a second
    kind, `gap`, which records a break in the history and names no approval, so it is
    never the receipt of a request, and any kind but `update` is refused here.

    Every rule of an `update` has a comparison here. Step 5 later requires the document,
    the version and the two digests to equal the approval's, and so refuses the same
    receipts. That does not stand in for these rules: step 4 reads the receipt's
    sequence number before step 5 runs, and must not read it from a receipt that
    OpenProof refuses."""
    return (
        ok("receipt-protocol-version", receipt["version"] == OPENPROOF_VERSION)
        and ok("receipt-kind", receipt["kind"] == "update")
        and ok("receipt-document-name", _name(receipt["document"]))
        and ok("receipt-version-not-zero", receipt["document_version"] != 0)
        and ok("receipt-reason", receipt["reason"] == "")
        and ok("receipt-sequence", receipt["sequence"] != 0)
        and ok("receipt-previous", _lower_hex(receipt["previous"], 32))
        and ok("receipt-approval-hash", _lower_hex(receipt["approval_sha256"], 32))
        and ok("receipt-content-hash", _lower_hex(receipt["content_sha256"], 32))
    )


def _checkpoint_valid(checkpoint: dict, ok) -> bool:
    """`Checkpoint::validate`. That the head is a hash and the receiver a key have no
    comparison of their own: step 6 requires the head to equal a digest this file
    computes, and the receiver to equal the trust's."""
    return ok("checkpoint-protocol-version", checkpoint["version"] == OPENPROOF_VERSION)


# For each kind of signed object: its signing domain and its `validate`.
SIGNED = {
    "trust": ("witness-trust/1", _trust_valid),
    "approval": ("document-approval/1", _approval_valid),
    "receipt": ("receiver-receipt/1", _receipt_valid),
    "checkpoint": ("witness-checkpoint/1", _checkpoint_valid),
}


def _parses(signed: dict, kind: str, ok) -> bool:
    """The typed parse of a `Signed<T>`: the wrapper, then the object in it."""
    if not ok("signed-fields", _typed(signed, "signed")):
        return False
    payload = signed["payload"]
    if not ok(f"{kind}-fields", _typed(payload, kind)):
        return False
    # A passkey that is `null` is refused by the line above. With that comparison off
    # it is read as no passkey, which is what a parser without the rule would do.
    passkey = payload.get("owner_passkey") if kind == "trust" else None
    return passkey is None or ok("passkey-fields", _typed(passkey, "passkey"))


def _signed_by(signed: dict, kind: str, key_hex: str, ok) -> bool:
    """OpenProof's `verify_signature` for a parsed `Signed<T>`, in its order: the
    signature is 64 bytes of lowercase hex, the key passes `public_key`, the object
    passes its `validate`, and the signature verifies strictly over the
    domain-separated OPEC-1 bytes."""
    domain, valid = SIGNED[kind]
    try:
        if not (
            ok("signature-hex", _lower_hex(signed["signature"], 64))
            and _public_key(key_hex, ok)
            and valid(signed["payload"], ok)
        ):
            return False
        signature = bytes.fromhex(signed["signature"])
        r = _edwards_point(signature[:32])
        if not ok("signature-strict", r is None or not _small_order(r)):
            return False
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_hex)).verify(
                signature, _preimage(domain, signed["payload"])
            )
            verified = True
        except InvalidSignature:
            verified = False
        return ok(f"{kind}-signature", verified)
    except MALFORMED:
        return False


def _accepted(signed: dict, kind: str, key_hex: str, ok) -> bool:
    """A `Signed<T>` as OpenProof takes it in: parsed, then verified."""
    try:
        return _parses(signed, kind, ok) and _signed_by(signed, kind, key_hex, ok)
    except MALFORMED:
        return False


def _is_int(value: object) -> bool:
    return type(value) is int


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64u(text: str) -> bytes:
    """A lenient decode. `_strict_b64u` then says whether OpenProof would accept it."""
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _strict_b64u(text: object, raw: bytes) -> bool:
    """Base64url as OpenProof decodes it: the URL-safe alphabet, no padding, and no
    unused bit set in the last character. The lenient decode drops or accepts all of
    those, so a spelling that is not the one canonical spelling of `raw` is refused."""
    return type(text) is str and _b64u(raw) == text


def _depth(value: object) -> int:
    deepest, pending = 0, [(value, 1)]
    while pending:
        item, level = pending.pop()
        if type(item) in (dict, list):
            deepest = max(deepest, level)
            inner = item.values() if type(item) is dict else item
            pending.extend((x, level + 1) for x in inner)
    return deepest


def _client_data(raw: bytes) -> tuple[dict, bool] | None:
    """The client data as one JSON object, and whether a top-level key repeats.

    None when it is not UTF-8 JSON holding one object, or when a string holds half of a
    surrogate pair, which Python's parser accepts and OpenProof's does not. A number at
    or above `MAX_CLIENT_DATA_NUMBER` in size is refused for the same reason. A nesting
    so deep that Python's parser gives up is refused too. `json.loads` keeps the last of
    two equal keys, so the repeat is recorded during the parse: the hook runs for an
    inner object before the one that holds it, and the top-level object last.
    """
    top = {"repeats": False}

    def pairs(items: list[tuple[str, object]]) -> dict:
        keys = [key for key, _ in items]
        top["repeats"] = len(set(keys)) != len(keys)
        return dict(items)

    def constant(name: str) -> None:
        raise ValueError(f"{name} is not JSON")

    def in_range(text: str) -> float:
        # `float` gives infinity for a text that is too large, and never raises for
        # the text of a JSON number.
        value = float(text)
        if not abs(value) < MAX_CLIENT_DATA_NUMBER:
            raise ValueError("number out of range")
        return value

    def whole(text: str) -> int:
        in_range(text)
        return int(text)

    try:
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=pairs,
            parse_constant=constant,
            parse_float=in_range,
            parse_int=whole,
        )
        if type(data) is not dict:
            return None
        # A lone surrogate cannot be written as UTF-8.
        json.dumps(data, ensure_ascii=False).encode("utf-8")
    except (ValueError, RecursionError):
        return None
    return data, top["repeats"]


def _passkey_signed(request: dict, passkey: dict, digest_hex: str, ok) -> bool:
    """A WebAuthn ES256 assertion whose challenge is the approval digest, made with user
    presence and user verification for the relying party and origin the owner's trust
    names. The checks are those of `verify_assertion` in OpenProof's passkey.rs."""
    try:
        assertion = request["owner_assertion"]
        if not ok(
            "assertion-fields",
            type(assertion) is dict and set(assertion) == set(ASSERTION_FIELDS),
        ):
            return False
        auth, client, der = (_unb64u(assertion[field]) for field in ASSERTION_FIELDS)
        decoded = zip(ASSERTION_FIELDS, (auth, client, der), strict=True)
        if not ok(
            "assertion-encoding",
            all(_strict_b64u(assertion[field], raw) for field, raw in decoded),
        ):
            return False
        if not (
            ok("authenticator-data-size", 0 < len(auth) <= MAX_AUTHENTICATOR_DATA)
            and ok("client-data-size", 0 < len(client) <= MAX_CLIENT_DATA_JSON)
            and ok("assertion-signature-size", 0 < len(der) <= MAX_ASSERTION_SIGNATURE)
        ):
            return False
        parsed = _client_data(client)
        if parsed is None:
            return False
        data, repeats = parsed
        challenge = _b64u(bytes.fromhex(digest_hex))
        rp_id_hash = hashlib.sha256(passkey["rp_id"].encode("utf-8")).digest()
        flags = auth[32] if len(auth) > 32 else 0
        if not (
            ok("client-data-duplicate-key", not repeats)
            and ok("client-data-depth", _depth(data) <= MAX_CLIENT_DATA_DEPTH)
            and ok("client-data-type", data.get("type") == "webauthn.get")
            and ok("client-data-challenge", data.get("challenge") == challenge)
            and ok("client-data-origin", data.get("origin") == passkey["origin"])
            and ok("client-data-cross-origin", data.get("crossOrigin", False) is False)
            and ok("authenticator-data-length", len(auth) >= 37)
            and ok("authenticator-data-rp-id", auth[:32] == rp_id_hash)
            and ok("authenticator-data-user-present", flags & 0x01)
            and ok("authenticator-data-user-verified", flags & 0x04)
        ):
            return False
        key = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), bytes.fromhex(passkey["public_key"])
        )
        try:
            key.verify(der, auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
            verified = True
        except InvalidSignature:
            verified = False
        return ok("assertion-signature", verified)
    except MALFORMED:
        return False


def _owner_passkey_rule(
    request: dict, trust: dict, digest_hex: str, receipt: dict | None, ok
) -> bool:
    """OpenProof's history rule, `check_owner_assertion` in passkey.rs.

    When the trust names a passkey and the receipt's sequence number is at or after its
    `from_sequence`, the request must carry a valid assertion. Before `from_sequence`,
    or when the trust names no passkey, the request must carry none.

    `receipt` is the entry's receipt when OpenProof would accept it from the trust's
    receiver, and None when the entry has none or has one that OpenProof refuses.
    OpenProof calls the rule with the sequence number of the receipt that names this
    approval: `assess` in lib.rs finds the request by the receipt's `approval_sha256`.
    So a receipt places the request in the history only when it names this approval.
    When nothing places the request, the receiver's rule decides: it admits a new
    request under a passkey only with an assertion, so one is required.

    A receipt can only lift the requirement, by a sequence number before
    `from_sequence`. That is the one case in which the last line of `required` runs.
    """
    passkey = trust.get("owner_passkey")
    present = request.get("owner_assertion") is not None
    sequence = receipt["sequence"] if receipt is not None else None
    required = passkey is not None and (
        sequence is None
        or (_is_int(passkey.get("from_sequence")) and sequence >= passkey["from_sequence"])
        or not ok("receipt-names-approval", receipt["approval_sha256"] == digest_hex)
    )
    if not required:
        return ok("assertion-unexpected", not present)
    if not ok("assertion-required", present):
        return False
    return not present or _passkey_signed(request, passkey, digest_hex, ok)


def _attributable(
    reference: dict, request: dict, trust: dict, receipt: dict | None, ok
) -> str | None:
    """Step 4 after the trust. The approval digest when the approval is attributable,
    and None when it is not. The order is that of `validate_request` in lib.rs."""
    try:
        if not (
            ok("request-fields", _typed(request, "request"))
            and _parses(request["approval"], "approval", ok)
        ):
            return None
        approval = request["approval"]["payload"]
        digest_hex = _approval_digest(request)
        content = request["content"].encode("utf-8")
        attributable = (
            ok("id-is-approval-digest", reference["id"] == ID_PREFIX + digest_hex)
            and ok(
                "authority-not-revoked",
                approval["authority"] not in trust["revoked_authorities"],
            )
            and ok(
                "authority-named",
                approval["authority"] in [trust["authority"], *trust["previous_authorities"]],
            )
            and _signed_by(request["approval"], "approval", approval["authority"], ok)
            and ok("content-not-empty", len(content) > 0)
            and ok("content-size", len(content) <= MAX_CONTENT)
            and ok(
                "content-hash",
                approval["content_sha256"] == hashlib.sha256(content).hexdigest(),
            )
            and ok("approval-receiver", approval["receiver"] == trust["receiver"])
            and _owner_passkey_rule(request, trust, digest_hex, receipt, ok)
        )
    except MALFORMED:
        return None
    return digest_hex if attributable else None


def _assess(
    record: dict,
    store: dict,
    root_key: str = ROOT_KEY,
    skip: frozenset[str] = frozenset(),
    failed: list[str] | None = None,
) -> dict:
    """What a relying party concludes about the approval a record points at.

    The steps are those of docs/crosswalks/openproof-approvals.md, in order, and each
    later finding is None when an earlier one already decided the verdict. `skip` turns
    named checks off, for the tests that show what each check is for, and `failed`
    receives the name of each check that fails.
    """
    ok = _checker(frozenset(skip), failed)
    out: dict = {
        "reference_resolves": False,
        "digest_matches": None,
        "approval_attributable": None,
        "executed_as_approved": None,
        "witnessed": None,
    }

    def done(verdict: str) -> dict:
        return {**out, "verdict": verdict}

    (reference,) = record["references"]
    assert reference["rel"] == "approval-outcome"
    assert reference["resolver"] == EXPECTED["resolver"]
    # Step 2.
    entry = store["entries"].get(reference["id"])
    if entry is None:
        return done("approval-unconfirmed")
    out["reference_resolves"] = True
    # Step 3.
    request = entry["request"]
    try:
        digest = _jcs_sha256(request)
    except rfc8785.CanonicalizationError:
        # RFC 8785 has no form for this request, so no record can cite its digest.
        digest = None
    out["digest_matches"] = ok("reference-digest", digest == reference["digest"])
    if not out["digest_matches"]:
        return done("approval-contradicted")
    # Step 4. The root is a key of its own: `install_signed` in verifier.rs refuses a
    # trust that names its root in any role.
    signed_trust = store["signed_trust"]
    if not (
        _accepted(signed_trust, "trust", root_key, ok)
        and ok("trust-root-separate", root_key not in _trust_keys(signed_trust["payload"]))
    ):
        out["approval_attributable"] = False
        return done("trust-unverified")
    trust = signed_trust["payload"]
    # The passkey rule needs the receipt's sequence number, and takes it only from a
    # receipt that OpenProof would accept from the trust's receiver: every rule of
    # `Receipt::validate` is applied here, before step 5.
    receipt = entry.get("receipt")
    receipt_accepted = receipt is not None and _accepted(receipt, "receipt", trust["receiver"], ok)
    r = receipt["payload"] if receipt_accepted else None
    digest_hex = _attributable(reference, request, trust, r, ok)
    out["approval_attributable"] = digest_hex is not None
    if digest_hex is None:
        return done("approval-not-attributable")
    approval = request["approval"]["payload"]
    # Step 5.
    if receipt is None:
        out["executed_as_approved"] = False
        return done("approved-not-executed")
    out["executed_as_approved"] = (
        receipt_accepted
        and ok("receipt-approval", r["approval_sha256"] == digest_hex)
        and ok("receipt-content", r["content_sha256"] == approval["content_sha256"])
        and ok("receipt-document", r["document"] == approval["document"])
        and ok(
            "receipt-version",
            _is_int(r["document_version"])
            and _is_int(approval["expected_version"])
            and r["document_version"] == approval["expected_version"] + 1,
        )
    )
    if not out["executed_as_approved"]:
        return done("execution-contradicted")
    # Step 6, reached only with a receipt. The checkpoint must be the one the witness
    # signed at this receipt: the same count, and a head that is this receipt's digest.
    checkpoint = entry.get("checkpoint")
    receipt_digest = hashlib.sha256(_preimage("receiver-receipt/1", r)).hexdigest()
    out["witnessed"] = _accepted(checkpoint, "checkpoint", trust["witness"], ok) and (
        ok("checkpoint-receiver", checkpoint["payload"]["receiver"] == trust["receiver"])
        and ok(
            "checkpoint-count",
            _is_int(checkpoint["payload"]["count"])
            and _is_int(r["sequence"])
            and checkpoint["payload"]["count"] == r["sequence"],
        )
        and ok("checkpoint-head", checkpoint["payload"]["head"] == receipt_digest)
    )
    return done("approval-confirmed-and-executed" if out["witnessed"] else "executed-unwitnessed")


def _rereferenced(record: dict, store: dict) -> dict:
    """An unsigned copy of a record whose digest follows a deliberately changed store.

    `_assess` never reads the record signature, so this isolates a later step from the
    digest check that would otherwise stop at step 3.
    """
    record = copy.deepcopy(record)
    request = store["entries"][record["references"][0]["id"]]["request"]
    record["references"][0]["digest"] = _jcs_sha256(request)
    return record


def test_the_committed_records_are_exactly_the_declared_cases() -> None:
    committed = {p.name for p in OP_DIR.glob("0*.json")}
    assert committed == set(CASES)
    for case in EXPECTED["cases"].values():
        assert (OP_DIR / case["store"]).is_file()


@pytest.mark.parametrize("name", CASES)
def test_every_case_verifies_as_a_trust_record(name: str) -> None:
    # Section 3.1.2 rule 3: what a reference resolves to never decides whether the
    # record verifies, so the unresolvable and contradicted cases verify too.
    verify_record(_load(name), EXPECTED["trace_signer_jwk"], max_age_seconds=None)
    assert EXPECTED["cases"][name]["trace_record_verifies"] is True


@pytest.mark.parametrize("name", CASES)
def test_the_outcome_is_recomputed_from_the_committed_bytes(name: str) -> None:
    case = EXPECTED["cases"][name]
    assert _assess(_load(name), _load(case["store"])) == {k: case[k] for k in OUTCOME_KEYS}


def test_the_record_signature_covers_the_reference() -> None:
    record = copy.deepcopy(_load("01-approval-executed.json"))
    digest = record["references"][0]["digest"]
    record["references"][0]["digest"] = digest[:-1] + ("0" if digest[-1] != "0" else "1")
    # verify_record documents InvalidSignature for a signature that does not verify.
    with pytest.raises(InvalidSignature):
        verify_record(record, EXPECTED["trace_signer_jwk"], max_age_seconds=None)


def test_each_resolvable_id_is_derived_from_the_approval_it_names() -> None:
    """The id is the SHA-256 of the approval's OPEC-1 signing bytes, so an entry
    cannot be filed under the id of a different approval."""
    store = _load("openproof-approvals.json")
    for entry_id, entry in store["entries"].items():
        assert entry_id == ID_PREFIX + _approval_digest(entry["request"])


def _differences(a: object, b: object, path: tuple = ()) -> list[tuple]:
    """Every path at which two JSON values differ, keys present on either side included."""
    if isinstance(a, dict) and isinstance(b, dict):
        return [
            d
            for key in sorted(a.keys() | b.keys())
            for d in _differences(a.get(key, KeyError), b.get(key, KeyError), (*path, key))
        ]
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        pairs = enumerate(zip(a, b, strict=True))
        return [d for i, (x, y) in pairs for d in _differences(x, y, (*path, i))]
    return [] if a == b else [path]


def test_the_altered_store_differs_from_the_original_in_the_cited_content_only() -> None:
    original = _load("openproof-approvals.json")
    altered = _load("openproof-approvals-altered.json")
    cited = _load("02-approval-altered-after-issue.json")["references"][0]["id"]
    assert cited == _load("01-approval-executed.json")["references"][0]["id"]
    assert _differences(original, altered) == [("entries", cited, "request", "content")]


def test_every_number_in_the_referenced_requests_is_a_safe_integer() -> None:
    """RFC 8785 implementations disagree mostly on numbers. Every number a reference
    digest here covers is a non-negative integer below 2**53."""

    def numbers(v: object):
        if isinstance(v, bool):
            return
        if isinstance(v, (int, float)):
            yield v
        elif isinstance(v, dict):
            for x in v.values():
                yield from numbers(x)
        elif isinstance(v, list):
            for x in v:
                yield from numbers(x)

    for name in ("openproof-approvals.json", "openproof-approvals-altered.json"):
        for entry in _load(name)["entries"].values():
            found = list(numbers(entry["request"]))
            assert found
            assert all(type(n) is int and 0 <= n < 2**53 for n in found)


def test_each_later_step_changes_the_verdict() -> None:
    """Steps 4 to 6 each turn the confirmed case into a different verdict. Steps 2, 3 and
    4 already have committed cases, 04, 02 and 05; case 05 fails on its authority.

    The receipt is changed after it was signed, so step 5 fails on its signature as well
    as on the version; nothing here holds the receiver key to sign a wrong receipt.
    """
    record = _load("01-approval-executed.json")
    store = _load("openproof-approvals.json")
    entry_id = record["references"][0]["id"]
    assert _assess(record, store)["verdict"] == "approval-confirmed-and-executed"

    # Step 4, trust: a root the relying party holds that did not sign this trust.
    assert _assess(record, store, root_key="00" * 32)["verdict"] == "trust-unverified"

    # Step 4, passkey: one bit of the assertion signature changed, and the record's
    # digest made to follow it so that step 3 passes.
    changed = copy.deepcopy(store)
    assertion = changed["entries"][entry_id]["request"]["owner_assertion"]
    raw = bytearray(_unb64u(assertion["signature"]))
    raw[-1] ^= 0x01
    assertion["signature"] = base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode()
    verdict = _assess(_rereferenced(record, changed), changed)["verdict"]
    assert verdict == "approval-not-attributable"

    # Step 4, passkey challenge: the owner's valid assertion for the other approval of the
    # same document, replayed onto this one.
    changed = copy.deepcopy(store)
    other = _load("03-approved-not-executed.json")["references"][0]["id"]
    changed["entries"][entry_id]["request"]["owner_assertion"] = copy.deepcopy(
        store["entries"][other]["request"]["owner_assertion"]
    )
    verdict = _assess(_rereferenced(record, changed), changed)["verdict"]
    assert verdict == "approval-not-attributable"

    # Step 4, content: the approval and its signature untouched, the content changed.
    changed = copy.deepcopy(store)
    changed["entries"][entry_id]["request"]["content"] += " "
    verdict = _assess(_rereferenced(record, changed), changed)["verdict"]
    assert verdict == "approval-not-attributable"

    # Step 4, id: the same request filed under the id of a different approval.
    changed = copy.deepcopy(store)
    moved = copy.deepcopy(record)
    changed["entries"][other] = changed["entries"][entry_id]
    moved["references"][0]["id"] = other
    verdict = _assess(_rereferenced(moved, changed), changed)["verdict"]
    assert verdict == "approval-not-attributable"

    # Step 5: the receipt names a version other than the next one.
    changed = copy.deepcopy(store)
    changed["entries"][entry_id]["receipt"]["payload"]["document_version"] += 1
    assert _assess(record, changed)["verdict"] == "execution-contradicted"

    # Step 6: no checkpoint.
    changed = copy.deepcopy(store)
    changed["entries"][entry_id]["checkpoint"] = None
    assert _assess(record, changed)["verdict"] == "executed-unwitnessed"


# A second store, signed at test time by keys generated here, so that each check in
# `_assess` can be seen failing on its own. The committed fixtures hold no private
# keys, so changing a signed field there also breaks its signature, and a check
# behind that signature is never reached. Here every object is signed after the
# change, and only the one check under test fails.
#
# What this shows, and what it does not. These cases run `_assess` in this file. They
# do not run OpenProof's Rust or Go verifier: this file does not import OpenProof, and
# `_assess` was written by the author of the cross-walk. They show that this file's
# checks do what the cross-walk says. That this file agrees with OpenProof rests on
# reading passkey.rs and lib.rs at the pinned commit, and on the five committed cases
# whose OpenProof objects came from the OpenProof binary.


def _ed25519() -> tuple[Ed25519PrivateKey, str]:
    key = Ed25519PrivateKey.generate()
    return key, key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def _sign(key: Ed25519PrivateKey, domain: str, payload: dict) -> dict:
    return {"payload": payload, "signature": key.sign(_preimage(domain, payload)).hex()}


def _no_change(stage: str, value: object) -> None:
    return None


def _test_store(tweak=_no_change, signers=None):
    """The executed case 01 rebuilt under test keys. `tweak(stage, value)` changes a
    value in place just before it is signed, encoded or stored; `signers` swaps a
    signing key. Returns the unsigned record, the store and the root key the relying
    party holds.

    Stages, in order: keys, trust, signed_trust, approval, content, client,
    client_bytes, auth, request, receipt, checkpoint, entry, filed, reference.
    `client_bytes` and `filed` are one-item lists, so that a tweak can replace the
    bytes or the id. `keys` is the public key of each role, for a tweak that needs one;
    a tweak can replace its `root`, the key the relying party holds, and nothing else
    there is read back.

    A signer is a key, or a function that is given the generated keys and returns
    something with a `sign` method.
    """
    store = _load("openproof-approvals.json")
    record = _load("01-approval-executed.json")
    entry = store["entries"][record["references"][0]["id"]]
    root, root_pub = _ed25519()
    authority, authority_pub = _ed25519()
    receiver, receiver_pub = _ed25519()
    witness, witness_pub = _ed25519()
    keys = {
        "root": root,
        "authority": authority,
        "receiver": receiver,
        "witness": witness,
        "owner": ec.generate_private_key(ec.SECP256R1()),
    }
    owner_pub = keys["owner"].public_key()
    generated = dict(keys)
    for role, signer in (signers or {}).items():
        keys[role] = signer(generated) if callable(signer) else signer
    public = {
        "root": root_pub,
        "authority": authority_pub,
        "receiver": receiver_pub,
        "witness": witness_pub,
    }
    tweak("keys", public)

    trust = copy.deepcopy(store["signed_trust"]["payload"])
    trust.update(
        authority=authority_pub,
        previous_authorities=[],
        revoked_authorities=[],
        receiver=receiver_pub,
        witness=witness_pub,
    )
    trust["owner_passkey"]["public_key"] = owner_pub.public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint
    ).hex()
    # The assertion below is made for this passkey even when a tweak takes it out of
    # the trust.
    passkey = copy.deepcopy(trust["owner_passkey"])
    tweak("trust", trust)
    signed_trust = _sign(keys["root"], "witness-trust/1", trust)
    tweak("signed_trust", signed_trust)

    approval = copy.deepcopy(entry["request"]["approval"]["payload"])
    approval.update(authority=authority_pub, receiver=receiver_pub)
    tweak("approval", approval)
    request = {
        "approval": _sign(keys["authority"], "document-approval/1", approval),
        "content": entry["request"]["content"],
    }
    tweak("content", request)
    digest = _approval_digest(request)

    client = {
        "type": "webauthn.get",
        "challenge": _b64u(bytes.fromhex(digest)),
        "origin": passkey["origin"],
    }
    tweak("client", client)
    client_bytes = [json.dumps(client, separators=(",", ":")).encode()]
    tweak("client_bytes", client_bytes)
    auth = bytearray(hashlib.sha256(passkey["rp_id"].encode()).digest() + b"\x05" + bytes(4))
    tweak("auth", auth)
    signature = keys["owner"].sign(
        bytes(auth) + hashlib.sha256(client_bytes[0]).digest(), ec.ECDSA(hashes.SHA256())
    )
    request["owner_assertion"] = {
        "authenticator_data": _b64u(bytes(auth)),
        "client_data_json": _b64u(client_bytes[0]),
        "signature": _b64u(signature),
    }
    tweak("request", request)

    receipt = copy.deepcopy(entry["receipt"]["payload"])
    receipt["approval_sha256"] = digest
    tweak("receipt", receipt)
    # The checkpoint the witness signs at this receipt.
    checkpoint = copy.deepcopy(entry["checkpoint"]["payload"])
    checkpoint.update(
        receiver=receiver_pub,
        count=receipt.get("sequence"),
        head=hashlib.sha256(_preimage("receiver-receipt/1", receipt)).hexdigest(),
    )
    tweak("checkpoint", checkpoint)

    built_entry = {
        "request": request,
        "receipt": _sign(keys["receiver"], "receiver-receipt/1", receipt),
        "checkpoint": _sign(keys["witness"], "witness-checkpoint/1", checkpoint),
    }
    tweak("entry", built_entry)
    filed = [ID_PREFIX + digest]
    tweak("filed", filed)
    built = {
        "resolver": store["resolver"],
        "signed_trust": signed_trust,
        "entries": {filed[0]: built_entry},
    }
    record = copy.deepcopy(record)
    record["references"][0].update(id=filed[0], digest=_jcs_sha256(request))
    tweak("reference", record["references"][0])
    return record, built, public["root"]


def _set(**fields):
    return lambda value: value.update(fields)


def _at(stage: str, change):
    return lambda s, value: change(value) if s == stage else None


def _all(*tweaks):
    def tweak(stage: str, value: object) -> None:
        for one in tweaks:
            one(stage, value)

    return tweak


def test_the_store_rebuilt_under_test_keys_is_confirmed() -> None:
    """The baseline for the cases below: without a change, every check passes."""
    record, store, root = _test_store()
    assert _assess(record, store, root)["verdict"] == "approval-confirmed-and-executed"


# A valid Ed25519 public key that plays no role in the rebuilt store.
OTHER_KEY = _ed25519()[1]


def _revoke_authority(trust: dict) -> None:
    # The approval's signer becomes an earlier authority that the trust has revoked.
    # OpenProof refuses a trust that lists its current authority as revoked.
    earlier = trust["authority"]
    trust.update(authority=OTHER_KEY, previous_authorities=[earlier], revoked_authorities=[earlier])


def _nested(levels: int) -> list:
    value: list = []
    for _ in range(levels - 1):
        value = [value]
    return value


def _flags(value: int):
    return lambda auth: auth.__setitem__(32, value)


def _repeat_origin(client_bytes: list) -> None:
    # Two `origin` members. The last one is the trusted origin, so a parser that keeps
    # the last value reads a client data that looks right.
    client = json.loads(client_bytes[0])
    members = [
        '"type":"webauthn.get"',
        '"challenge":"' + client["challenge"] + '"',
        '"origin":"http://localhost:1"',
        '"origin":"' + client["origin"] + '"',
    ]
    client_bytes[0] = ("{" + ",".join(members) + "}").encode()


def _pad_authenticator_data(request: dict) -> None:
    # 37 bytes encode to 50 characters, which standard Base64 pads with two more.
    text = request["owner_assertion"]["authenticator_data"]
    assert len(text) % 4 == 2
    request["owner_assertion"]["authenticator_data"] = text + "=="


def _set_unused_bits(request: dict) -> None:
    # 37 bytes of authenticator data leave four unused bits in the last character.
    # Setting one gives a second spelling of the same bytes.
    text = request["owner_assertion"]["authenticator_data"]
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    assert len(text) % 4 == 2
    respelled = text[:-1] + alphabet[alphabet.index(text[-1]) | 0x01]
    assert respelled != text and _unb64u(respelled) == _unb64u(text)
    request["owner_assertion"]["authenticator_data"] = respelled


def _remove_assertion(request: dict) -> None:
    del request["owner_assertion"]


def _remove_passkey(trust: dict) -> None:
    del trust["owner_passkey"]


def _from_sequence(value: int):
    return _at("trust", lambda trust: trust["owner_passkey"].update(from_sequence=value))


def _receipt_sequence(value: int):
    return _at("receipt", _set(sequence=value))


def _not_executed(entry: dict) -> None:
    entry.update(receipt=None, checkpoint=None)


def _file_under_another_id(filed: list) -> None:
    filed[0] = ID_PREFIX + "00" * 32


CONFIRMED = "approval-confirmed-and-executed"
TRUST_UNVERIFIED = "trust-unverified"
NOT_ATTRIBUTABLE = "approval-not-attributable"
CONTRADICTED = "execution-contradicted"
UNWITNESSED = "executed-unwitnessed"
# The verdict when OpenProof would not accept a signed object of each kind.
REFUSED = {
    "trust": TRUST_UNVERIFIED,
    "approval": NOT_ATTRIBUTABLE,
    "receipt": CONTRADICTED,
    "checkpoint": UNWITNESSED,
}


def _defect(name, check, verdict, tweak=None, signers=None, check_off=CONFIRMED):
    """One thing wrong, the check that catches it, the verdict, and the verdict once
    that check is turned off: the defect passes."""
    return (name, check, tweak, signers, verdict, check_off)


def _other_ed25519(role: str) -> dict:
    return {role: Ed25519PrivateKey.generate()}


def _longer(content: dict) -> None:
    content["content"] += " "


def _oversize(auth: bytearray) -> None:
    auth.extend(bytes(MAX_AUTHENTICATOR_DATA + 1 - len(auth)))


def _truncate(auth: bytearray) -> None:
    del auth[36:]


def _zero_rp_id(auth: bytearray) -> None:
    auth[:32] = bytes(32)


def _fourth_field(request: dict) -> None:
    request["owner_assertion"]["extra"] = ""


def _next_version(receipt: dict) -> None:
    receipt["document_version"] += 1


def _next_count(checkpoint: dict) -> None:
    checkpoint["count"] += 1


def _extra_member(value: dict) -> None:
    value["extra"] = ""


def _upper(value: dict, member: str) -> None:
    # The same bytes in a second spelling. A value made of digits alone would not
    # change, which for 32 random bytes has a chance below one in 10**12.
    assert value[member] != value[member].upper()
    value[member] = value[member].upper()


# Where a tweak finds each signed object after it is signed, and each struct before.
SIGNED_AT = {
    "trust": ("signed_trust", lambda signed: signed),
    "approval": ("request", lambda request: request["approval"]),
    "receipt": ("entry", lambda entry: entry["receipt"]),
    "checkpoint": ("entry", lambda entry: entry["checkpoint"]),
}
STRUCT_AT = {
    "trust": ("trust", lambda trust: trust),
    "passkey": ("trust", lambda trust: trust["owner_passkey"]),
    "approval": ("approval", lambda approval: approval),
    "request": ("request", lambda request: request),
    "receipt": ("receipt", lambda receipt: receipt),
    "checkpoint": ("checkpoint", lambda checkpoint: checkpoint),
}
# The role whose key signs each kind of object.
SIGNER_OF = {
    "trust": "root",
    "approval": "authority",
    "receipt": "receiver",
    "checkpoint": "witness",
}


def _signed(kind: str, change):
    """A tweak to the signed wrapper of one object, made after it is signed."""
    stage, find = SIGNED_AT[kind]
    return _at(stage, lambda value: change(find(value)))


def _in(struct: str, change):
    """A tweak to one struct, made before it is signed."""
    stage, find = STRUCT_AT[struct]
    return _at(stage, lambda value: change(find(value)))


def _knowing_keys(change):
    """A tweak that needs the public keys of the store: `change(stage, value, keys)`."""
    held: dict = {}

    def tweak(stage: str, value: object) -> None:
        if stage == "keys":
            held["keys"] = value
        change(stage, value, held["keys"])

    return tweak


def _signs_as(role: str):
    """A signer that is another role's key, so one key holds two roles."""
    return lambda generated: generated[role]


# The order of the Ed25519 base point.
ED25519_ORDER = 2**252 + 27742317777372353535851937790883648493


class _NeutralR:
    """Signs with a real key, but with the neutral element as R where Ed25519 takes a
    point derived from the message. S is then k * a, so the plain Ed25519 equation
    holds and the `cryptography` package verifies the signature. ed25519-dalek's
    `verify_strict` refuses it, because R is of small order.

    The four `signature-strict` defects rest on that behaviour of the package at the
    version this repository pins. If a later version refuses such a signature itself,
    they stop passing with the comparison off, and the comparison is then not needed."""

    def __init__(self, key: Ed25519PrivateKey) -> None:
        self._key = key

    def sign(self, message: bytes) -> bytes:
        seed_hash = hashlib.sha512(self._key.private_bytes_raw()).digest()
        scalar = int.from_bytes(seed_hash[:32], "little")
        scalar = (scalar & ((1 << 254) - 8)) | (1 << 254)
        r = (1).to_bytes(32, "little")
        public = self._key.public_key().public_bytes_raw()
        k = int.from_bytes(hashlib.sha512(r + public + message).digest(), "little")
        return r + (k * scalar % ED25519_ORDER).to_bytes(32, "little")


def _neutral_r(role: str):
    return {role: lambda generated: _NeutralR(generated[role])}


def _earlier(*keys: str):
    return _at("trust", _set(previous_authorities=list(keys)))


def _revoked(*keys: str):
    return _at("trust", _set(revoked_authorities=list(keys)))


def _list_own(member: str, role: str):
    """The trust lists one of its own role keys as an earlier or a revoked authority."""
    return _at("trust", lambda trust: trust.update({member: [trust[role]]}))


def _same_key(member: str, role: str):
    """The trust gives one role the key of another."""
    return _at("trust", lambda trust: trust.update({member: trust[role]}))


def _authority_as_receiver(stage: str, value: dict, keys: dict) -> None:
    # The approval and the checkpoint follow, so that only the role rule is broken.
    if stage in ("trust", "approval", "checkpoint"):
        value["receiver"] = keys["authority"]


def _root_as(member: str):
    def change(stage: str, value: dict, keys: dict) -> None:
        if stage == "trust":
            value[member] = [keys["root"]] if type(value[member]) is list else keys["root"]

    return _knowing_keys(change)


def _upper_root(keys: dict) -> None:
    _upper(keys, "root")


def _dormant_passkey(**members):
    """A trust whose passkey starts after this receipt, so that the request carries no
    assertion and nothing but the trust's own rules reads the passkey."""
    return _all(
        _from_sequence(5),
        _receipt_sequence(4),
        _at("request", _remove_assertion),
        _in("passkey", _set(**members)),
    )


def _document(name: str):
    return _all(_at("approval", _set(document=name)), _at("receipt", _set(document=name)))


def _content(text: str):
    """Another content, with the approval and the receipt naming its hash."""
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return _all(
        _at("approval", _set(content_sha256=digest)),
        _at("content", _set(content=text)),
        _at("receipt", _set(content_sha256=digest)),
    )


def _expected_version(version: int):
    return _all(
        _at("approval", _set(expected_version=version)),
        _at("receipt", _set(document_version=version + 1)),
    )


def _window(length: int):
    return _at("approval", lambda a: a.update(expires_at=a["not_before"] + length))


def _window_reversed(approval: dict) -> None:
    approval["not_before"] = approval["expires_at"] + 1


# 65 keys, one more than a trust may list. The first 64 are a full list.
MANY_KEYS = [_ed25519()[1] for _ in range(MAX_LISTED_AUTHORITIES + 1)]
# 32 bytes that are the encoding of no curve point: no x goes with y = 2.
NOT_A_POINT = "02" + "00" * 31
# The eight points of small order, in their usual encoding: the neutral element, the
# point of order 2, two of order 4 and four of order 8.
SMALL_ORDER = [
    "01" + "00" * 31,
    "ec" + "ff" * 30 + "7f",
    "00" * 32,
    "00" * 31 + "80",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
]
# A P-256 key in the compressed form, which OpenProof does not take, and 65 bytes that
# open like an uncompressed point and are not one.
COMPRESSED_P256 = (
    ec.generate_private_key(ec.SECP256R1())
    .public_key()
    .public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    .hex()
)
NOT_A_P256_POINT = "04" + "00" * 63 + "01"
# The longest host OpenProof takes: 253 characters, in labels of at most 63.
HOST_OF_253 = ".".join(["a" * 63] * 3 + ["a" * 53 + ".example"])
assert len(HOST_OF_253) == 253


ZEROS = "00" * 32
NO_ASSERTION = _at("request", _remove_assertion)
SINGLE_DEFECTS = [
    # Step 3: the record's digest of the request.
    _defect(
        "record cites another digest",
        "reference-digest",
        "approval-contradicted",
        _at("reference", _set(digest="sha256:" + ZEROS)),
    ),
    # Step 4: the trust and the approval.
    _defect(
        "trust signed by another root",
        "trust-signature",
        "trust-unverified",
        signers=_other_ed25519("root"),
    ),
    _defect(
        "entry filed under another id",
        "id-is-approval-digest",
        NOT_ATTRIBUTABLE,
        _at("filed", _file_under_another_id),
    ),
    _defect(
        "authority revoked",
        "authority-not-revoked",
        NOT_ATTRIBUTABLE,
        _at("trust", _revoke_authority),
    ),
    _defect(
        "authority not named",
        "authority-named",
        NOT_ATTRIBUTABLE,
        _at("trust", _set(authority=OTHER_KEY)),
    ),
    _defect(
        "approval signed by another key",
        "approval-signature",
        NOT_ATTRIBUTABLE,
        signers=_other_ed25519("authority"),
    ),
    _defect(
        "content does not hash to the approval",
        "content-hash",
        NOT_ATTRIBUTABLE,
        _at("content", _longer),
    ),
    _defect(
        "approval names another receiver",
        "approval-receiver",
        NOT_ATTRIBUTABLE,
        _at("approval", _set(receiver=OTHER_KEY)),
    ),
    # Step 4: when the owner's passkey assertion is required.
    _defect(
        "no assertion at from_sequence",
        "assertion-required",
        NOT_ATTRIBUTABLE,
        _all(_from_sequence(5), _receipt_sequence(5), NO_ASSERTION),
    ),
    _defect(
        "no assertion and no receipt",
        "assertion-required",
        NOT_ATTRIBUTABLE,
        _all(NO_ASSERTION, _at("entry", _not_executed)),
        check_off="approved-not-executed",
    ),
    _defect(
        "assertion before from_sequence",
        "assertion-unexpected",
        NOT_ATTRIBUTABLE,
        _all(_from_sequence(5), _receipt_sequence(4)),
    ),
    _defect(
        "assertion and no passkey in the trust",
        "assertion-unexpected",
        NOT_ATTRIBUTABLE,
        _at("trust", _remove_passkey),
    ),
    # Step 4: the assertion as stored.
    _defect(
        "assertion with a fourth field",
        "assertion-fields",
        NOT_ATTRIBUTABLE,
        _at("request", _fourth_field),
    ),
    _defect(
        "authenticator data padded",
        "assertion-encoding",
        NOT_ATTRIBUTABLE,
        _at("request", _pad_authenticator_data),
    ),
    _defect(
        "authenticator data with an unused bit set",
        "assertion-encoding",
        NOT_ATTRIBUTABLE,
        _at("request", _set_unused_bits),
    ),
    _defect(
        "authenticator data over 1024 bytes",
        "authenticator-data-size",
        NOT_ATTRIBUTABLE,
        _at("auth", _oversize),
    ),
    _defect(
        "client data over 2048 bytes",
        "client-data-size",
        NOT_ATTRIBUTABLE,
        _at("client", _set(other="x" * MAX_CLIENT_DATA_JSON)),
    ),
    # Step 4: the client data.
    _defect(
        "client data with two origins",
        "client-data-duplicate-key",
        NOT_ATTRIBUTABLE,
        _at("client_bytes", _repeat_origin),
    ),
    _defect(
        "client data nested past the depth limit",
        "client-data-depth",
        NOT_ATTRIBUTABLE,
        _at("client", _set(other=_nested(MAX_CLIENT_DATA_DEPTH))),
    ),
    _defect(
        "assertion type",
        "client-data-type",
        NOT_ATTRIBUTABLE,
        _at("client", _set(type="webauthn.create")),
    ),
    _defect(
        "assertion challenge",
        "client-data-challenge",
        NOT_ATTRIBUTABLE,
        _at("client", _set(challenge=_b64u(bytes(32)))),
    ),
    _defect(
        "assertion origin",
        "client-data-origin",
        NOT_ATTRIBUTABLE,
        _at("client", _set(origin="http://localhost:1")),
    ),
    _defect(
        "assertion cross-origin",
        "client-data-cross-origin",
        NOT_ATTRIBUTABLE,
        _at("client", _set(crossOrigin=True)),
    ),
    # Step 4: the authenticator data and the assertion signature.
    _defect(
        "authenticator data of 36 bytes",
        "authenticator-data-length",
        NOT_ATTRIBUTABLE,
        _at("auth", _truncate),
    ),
    _defect(
        "assertion relying party",
        "authenticator-data-rp-id",
        NOT_ATTRIBUTABLE,
        _at("auth", _zero_rp_id),
    ),
    _defect(
        "assertion without user presence",
        "authenticator-data-user-present",
        NOT_ATTRIBUTABLE,
        _at("auth", _flags(0x04)),
    ),
    _defect(
        "assertion without user verification",
        "authenticator-data-user-verified",
        NOT_ATTRIBUTABLE,
        _at("auth", _flags(0x01)),
    ),
    _defect(
        "assertion signed by another passkey",
        "assertion-signature",
        NOT_ATTRIBUTABLE,
        signers={"owner": ec.generate_private_key(ec.SECP256R1())},
    ),
    # Step 5: the receipt.
    _defect(
        "receipt signed by another key",
        "receipt-signature",
        CONTRADICTED,
        signers=_other_ed25519("receiver"),
    ),
    _defect("receipt kind", "receipt-kind", CONTRADICTED, _at("receipt", _set(kind="create"))),
    _defect(
        "receipt names another approval",
        "receipt-approval",
        CONTRADICTED,
        _at("receipt", _set(approval_sha256=ZEROS)),
    ),
    _defect(
        "receipt content hash",
        "receipt-content",
        CONTRADICTED,
        _at("receipt", _set(content_sha256=ZEROS)),
    ),
    _defect(
        "receipt document",
        "receipt-document",
        CONTRADICTED,
        _at("receipt", _set(document="other")),
    ),
    _defect("receipt version", "receipt-version", CONTRADICTED, _at("receipt", _next_version)),
    # Step 6: the checkpoint.
    _defect(
        "checkpoint signed by another key",
        "checkpoint-signature",
        UNWITNESSED,
        signers=_other_ed25519("witness"),
    ),
    _defect(
        "checkpoint names another receiver",
        "checkpoint-receiver",
        UNWITNESSED,
        _at("checkpoint", _set(receiver=OTHER_KEY)),
    ),
    _defect(
        "checkpoint short of the receipt",
        "checkpoint-count",
        UNWITNESSED,
        _at("checkpoint", _set(count=0)),
    ),
    _defect(
        "checkpoint later than the receipt",
        "checkpoint-count",
        UNWITNESSED,
        _at("checkpoint", _next_count),
    ),
    _defect(
        "checkpoint head is not this receipt",
        "checkpoint-head",
        UNWITNESSED,
        _at("checkpoint", _set(head=ZEROS)),
    ),
]

# Objects that carry a correct signature and that OpenProof's typed parse or `validate`
# refuses. Before these comparisons existed, each of them was confirmed.
SINGLE_DEFECTS += [
    # The typed parse: no member that the Rust struct does not have.
    *(
        _defect(
            f"{struct} with a member OpenProof does not define",
            f"{struct}-fields",
            verdict,
            _in(struct, _extra_member),
        )
        for struct, verdict in (
            ("trust", TRUST_UNVERIFIED),
            ("passkey", TRUST_UNVERIFIED),
            ("approval", NOT_ATTRIBUTABLE),
            ("request", NOT_ATTRIBUTABLE),
            ("receipt", CONTRADICTED),
            ("checkpoint", UNWITNESSED),
        )
    ),
    _defect(
        "trust with a passkey that is null",
        "trust-fields",
        TRUST_UNVERIFIED,
        _all(_at("trust", _set(owner_passkey=None)), NO_ASSERTION),
    ),
    _defect(
        "request with an assertion that is null",
        "request-fields",
        NOT_ATTRIBUTABLE,
        _all(_at("trust", _remove_passkey), _at("request", _set(owner_assertion=None))),
    ),
    # Every signed object: the wrapper, the spelling of the signature, and a strict R.
    *(
        _defect(
            f"signed {kind} with a third member",
            "signed-fields",
            verdict,
            _signed(kind, _extra_member),
        )
        for kind, verdict in REFUSED.items()
    ),
    *(
        _defect(
            f"{kind} signature in upper-case hex",
            "signature-hex",
            verdict,
            _signed(kind, lambda signed: _upper(signed, "signature")),
        )
        for kind, verdict in REFUSED.items()
    ),
    *(
        _defect(
            f"{kind} signature with an R of small order",
            "signature-strict",
            verdict,
            signers=_neutral_r(SIGNER_OF[kind]),
        )
        for kind, verdict in REFUSED.items()
    ),
    # Every key.
    _defect("root key in upper-case hex", "key-hex", TRUST_UNVERIFIED, _at("keys", _upper_root)),
    _defect(
        "earlier authority in upper-case hex",
        "key-hex",
        TRUST_UNVERIFIED,
        _earlier(OTHER_KEY.upper()),
    ),
    _defect(
        "earlier authority that is no curve point",
        "key-on-curve",
        TRUST_UNVERIFIED,
        _earlier(NOT_A_POINT),
    ),
    *(
        _defect(
            f"earlier authority of small order {encoding[:8]}..{encoding[-2:]}",
            "key-not-weak",
            TRUST_UNVERIFIED,
            _earlier(encoding),
        )
        for encoding in SMALL_ORDER
    ),
    # The trust.
    _defect(
        "trust of another protocol version",
        "trust-protocol-version",
        TRUST_UNVERIFIED,
        _at("trust", _set(version="openproof-witness/2")),
    ),
    _defect("trust at epoch 0", "trust-epoch", TRUST_UNVERIFIED, _at("trust", _set(epoch=0))),
    _defect(
        "trust at an epoch above the signed 64-bit range",
        "trust-epoch",
        TRUST_UNVERIFIED,
        _at("trust", _set(epoch=I64_MAX + 1)),
    ),
    _defect(
        "65 earlier authorities",
        "trust-authority-limit",
        TRUST_UNVERIFIED,
        _earlier(*MANY_KEYS),
    ),
    _defect(
        "65 revoked authorities",
        "trust-authority-limit",
        TRUST_UNVERIFIED,
        _revoked(*MANY_KEYS),
    ),
    _defect(
        "earlier authority listed twice",
        "trust-authority-unique",
        TRUST_UNVERIFIED,
        _earlier(OTHER_KEY, OTHER_KEY),
    ),
    _defect(
        "revoked authority listed twice",
        "trust-authority-unique",
        TRUST_UNVERIFIED,
        _revoked(OTHER_KEY, OTHER_KEY),
    ),
    # The current authority listed as revoked is refused by this comparison too, and
    # then by `authority-not-revoked`, so that case cannot be shown alone.
    _defect(
        "current authority listed as an earlier one",
        "trust-authority-overlap",
        TRUST_UNVERIFIED,
        _list_own("previous_authorities", "authority"),
    ),
    *(
        _defect(
            f"{role} key listed in {member}",
            "trust-role-reuse",
            TRUST_UNVERIFIED,
            _list_own(member, role),
        )
        for member in ("previous_authorities", "revoked_authorities")
        for role in ("receiver", "witness")
    ),
    _defect(
        "receiver and witness on one key",
        "trust-roles-differ",
        TRUST_UNVERIFIED,
        _same_key("witness", "receiver"),
        {"witness": _signs_as("receiver")},
    ),
    _defect(
        "authority and witness on one key",
        "trust-roles-differ",
        TRUST_UNVERIFIED,
        _same_key("witness", "authority"),
        {"witness": _signs_as("authority")},
    ),
    _defect(
        "authority and receiver on one key",
        "trust-roles-differ",
        TRUST_UNVERIFIED,
        _knowing_keys(_authority_as_receiver),
        {"receiver": _signs_as("authority")},
    ),
    _defect(
        "root listed as an earlier authority",
        "trust-root-separate",
        TRUST_UNVERIFIED,
        _root_as("previous_authorities"),
    ),
    _defect(
        "root listed as a revoked authority",
        "trust-root-separate",
        TRUST_UNVERIFIED,
        _root_as("revoked_authorities"),
    ),
    _defect(
        "root and witness on one key",
        "trust-root-separate",
        TRUST_UNVERIFIED,
        _root_as("witness"),
        {"witness": _signs_as("root")},
    ),
    # The owner's passkey as the trust states it.
    _defect(
        "passkey in upper-case hex",
        "passkey-key-hex",
        TRUST_UNVERIFIED,
        _in("passkey", lambda passkey: _upper(passkey, "public_key")),
    ),
    _defect(
        "passkey as a compressed point",
        "passkey-key-hex",
        TRUST_UNVERIFIED,
        _dormant_passkey(public_key=COMPRESSED_P256),
    ),
    _defect(
        "passkey that is no P-256 point",
        "passkey-key-point",
        TRUST_UNVERIFIED,
        _dormant_passkey(public_key=NOT_A_P256_POINT),
    ),
    *(
        _defect(
            f"passkey origin {origin}",
            "passkey-origin-exact",
            TRUST_UNVERIFIED,
            _dormant_passkey(origin=origin),
        )
        for origin in (
            "localhost:8765",
            "http://localhost",
            "http://example.com:8765",
            "https://localhost:8765/",
            "https://localhost:",
            "https://localhost:0",
            "https://localhost:08765",
            "https://localhost:65536",
            "https://Localhost:8765",
            "https://127.0.0.1:8765",
            "https://exa_mple.com",
            "https://a..example",
            "https://-a.example",
            "https://a-.example",
        )
    ),
    _defect(
        "passkey origin with a label of 64 characters",
        "passkey-origin-exact",
        TRUST_UNVERIFIED,
        _dormant_passkey(origin="https://" + "a" * 64 + ".example"),
    ),
    _defect(
        "passkey origin with a host of 254 characters",
        "passkey-origin-exact",
        TRUST_UNVERIFIED,
        _dormant_passkey(origin="https://" + HOST_OF_253 + "e"),
    ),
    *(
        _defect(
            f"passkey origin {origin} outside its relying party",
            "passkey-origin-in-rp-id",
            TRUST_UNVERIFIED,
            _dormant_passkey(origin=origin),
        )
        for origin in ("https://example.com:8765", "https://notlocalhost:8765")
    ),
    _defect(
        "passkey from sequence 0",
        "passkey-from-sequence",
        TRUST_UNVERIFIED,
        _from_sequence(0),
    ),
    _defect(
        "passkey from a sequence above the signed 64-bit range",
        "passkey-from-sequence",
        TRUST_UNVERIFIED,
        _all(_from_sequence(I64_MAX + 1), NO_ASSERTION),
    ),
    # The approval and the content.
    _defect(
        "approval of another protocol version",
        "approval-protocol-version",
        NOT_ATTRIBUTABLE,
        _at("approval", _set(version="openproof-witness/2")),
    ),
    # The receipt has the same rule for its document, so these entries have no receipt:
    # with the comparison off, the approval is taken as it is.
    *(
        _defect(
            f"approval for {label}",
            "approval-document-name",
            NOT_ATTRIBUTABLE,
            _all(_at("approval", _set(document=name)), _at("entry", _not_executed)),
            check_off="approved-not-executed",
        )
        for label, name in (
            ("a document with no name", ""),
            ("a document name with a space", "release notes"),
            ("a document name with a letter outside ASCII", "caf\u00e9"),
            ("a document name of 81 characters", "n" * 81),
        )
    ),
    _defect(
        "approval nonce in upper-case hex",
        "approval-nonce",
        NOT_ATTRIBUTABLE,
        _at("approval", _set(nonce="AB" * 32)),
    ),
    _defect(
        "approval nonce that is not hex",
        "approval-nonce",
        NOT_ATTRIBUTABLE,
        _at("approval", _set(nonce="zz" * 32)),
    ),
    _defect(
        "approval nonce of 31 bytes",
        "approval-nonce",
        NOT_ATTRIBUTABLE,
        _at("approval", _set(nonce="ab" * 31)),
    ),
    _defect(
        "approval that expires before it starts",
        "approval-window-order",
        NOT_ATTRIBUTABLE,
        _at("approval", _window_reversed),
    ),
    _defect(
        "approval window of 601 seconds",
        "approval-window-length",
        NOT_ATTRIBUTABLE,
        _window(MAX_APPROVAL_WINDOW + 1),
    ),
    _defect("empty content", "content-not-empty", NOT_ATTRIBUTABLE, _content("")),
    _defect(
        "content of 8193 bytes",
        "content-size",
        NOT_ATTRIBUTABLE,
        _content("x" * (MAX_CONTENT + 1)),
    ),
    _defect(
        "content of 4097 characters that is 8194 bytes",
        "content-size",
        NOT_ATTRIBUTABLE,
        _content("\u00e9" * (MAX_CONTENT // 2 + 1)),
    ),
    # The receipt. The sequence case removes the passkey, so that the request is
    # attributable without a receipt to place it and the verdict is the receipt's.
    _defect(
        "receipt of another protocol version",
        "receipt-protocol-version",
        CONTRADICTED,
        _at("receipt", _set(version="openproof-witness/2")),
    ),
    _defect(
        "update receipt with a reason",
        "receipt-reason",
        CONTRADICTED,
        _at("receipt", _set(reason="retried")),
    ),
    _defect(
        "receipt at sequence 0",
        "receipt-sequence",
        CONTRADICTED,
        _all(_at("trust", _remove_passkey), NO_ASSERTION, _receipt_sequence(0)),
    ),
    _defect(
        "receipt whose previous hash is in upper-case hex",
        "receipt-previous",
        CONTRADICTED,
        _at("receipt", _set(previous="AB" * 32)),
    ),
    _defect(
        "receipt whose previous hash is 31 bytes",
        "receipt-previous",
        CONTRADICTED,
        _at("receipt", _set(previous="00" * 31)),
    ),
    # The checkpoint.
    _defect(
        "checkpoint of another protocol version",
        "checkpoint-protocol-version",
        UNWITNESSED,
        _at("checkpoint", _set(version="openproof-witness/2")),
    ),
]
DEFECT_IDS = [case[0] for case in SINGLE_DEFECTS]
assert len(set(DEFECT_IDS)) == len(DEFECT_IDS)


@pytest.mark.parametrize(
    ("check", "tweak", "signers", "verdict"),
    [case[1:5] for case in SINGLE_DEFECTS],
    ids=DEFECT_IDS,
)
def test_each_check_fails_on_its_own_defect(check, tweak, signers, verdict) -> None:
    """The defect gets the verdict of its step, and the named check is the only one
    that fails."""
    record, store, root = _test_store(tweak or _no_change, signers)
    failed: list[str] = []
    assert _assess(record, store, root, failed=failed)["verdict"] == verdict
    assert failed == [check]


@pytest.mark.parametrize(
    ("check", "tweak", "signers", "verdict", "verdict_with_check_off"),
    [case[1:] for case in SINGLE_DEFECTS],
    ids=DEFECT_IDS,
)
def test_each_defect_passes_once_its_check_is_off(
    check, tweak, signers, verdict, verdict_with_check_off
) -> None:
    """The named check is the one that catches the defect: with it off, and every other
    check on, the defect is no longer reported."""
    record, store, root = _test_store(tweak or _no_change, signers)
    assert verdict != verdict_with_check_off
    assert _assess(record, store, root, skip=frozenset({check}))["verdict"] == (
        verdict_with_check_off
    )


# A request from before the passkey: the trust's passkey starts at sequence 5, the
# receipt is at sequence 4 and the request carries no assertion. OpenProof accepts this
# history (it is one of ACCEPTED_HISTORIES below). The receipt is what lifts the need
# for an assertion, so a receipt that OpenProof refuses, or one for another approval,
# must not lift it.
BEFORE_THE_PASSKEY = _all(_from_sequence(5), _receipt_sequence(4), NO_ASSERTION)

# The cases from review. Each is a receipt that the receiver signed and that does not
# place this request in the history: (the change to the receipt, the comparison that
# refuses it, and what is reported once that comparison is off: the verdict and the
# comparisons that fail then). The first five rows are rules of `Receipt::validate`.
# The last row is a receipt OpenProof accepts, for another approval.
RECEIPTS_THAT_PLACE_NO_REQUEST = [
    (
        "receipt at document version 0",
        _set(document_version=0),
        "receipt-version-not-zero",
        (CONTRADICTED, ["receipt-version"]),
    ),
    (
        "receipt for a document with no name",
        _set(document=""),
        "receipt-document-name",
        (CONTRADICTED, ["receipt-document"]),
    ),
    (
        "receipt for a document name with a space",
        _set(document="release notes"),
        "receipt-document-name",
        (CONTRADICTED, ["receipt-document"]),
    ),
    (
        "receipt content hash in upper-case hex",
        lambda receipt: _upper(receipt, "content_sha256"),
        "receipt-content-hash",
        (CONTRADICTED, ["receipt-content"]),
    ),
    (
        "receipt approval digest in upper-case hex",
        lambda receipt: _upper(receipt, "approval_sha256"),
        "receipt-approval-hash",
        (NOT_ATTRIBUTABLE, ["receipt-names-approval", "assertion-required"]),
    ),
    (
        "receipt approval digest that is not hex",
        _set(approval_sha256="zz" * 32),
        "receipt-approval-hash",
        (NOT_ATTRIBUTABLE, ["receipt-names-approval", "assertion-required"]),
    ),
    (
        "receipt for another approval",
        _set(approval_sha256="11" * 32),
        "receipt-names-approval",
        (CONTRADICTED, ["receipt-approval"]),
    ),
]
NO_REQUEST_IDS = [case[0] for case in RECEIPTS_THAT_PLACE_NO_REQUEST]


@pytest.mark.parametrize(
    ("change", "check", "with_check_off"),
    [case[1:] for case in RECEIPTS_THAT_PLACE_NO_REQUEST],
    ids=NO_REQUEST_IDS,
)
def test_a_receipt_that_places_no_request_does_not_lift_the_assertion(
    change, check, with_check_off
) -> None:
    """Every signature is correct. The named comparison refuses the receipt, or refuses
    to read its sequence number, so nothing says the request is from before the
    passkey: an assertion is required and there is none. With that one comparison off,
    the receipt's sequence number is read and the approval is reported as attributable,
    which is what this file reported before the review; step 5 then refuses the receipt.
    One rule is different: with the hash rule for `approval_sha256` off, the comparison
    with this approval's digest refuses the same receipts."""
    record, store, root = _test_store(_all(BEFORE_THE_PASSKEY, _at("receipt", change)))
    failed: list[str] = []
    result = _assess(record, store, root, failed=failed)
    assert (result["verdict"], result["approval_attributable"]) == (NOT_ATTRIBUTABLE, False)
    assert failed == [check, "assertion-required"]
    verdict_with_check_off, failed_with_check_off = with_check_off
    failed = []
    result = _assess(record, store, root, skip=frozenset({check}), failed=failed)
    assert result["verdict"] == verdict_with_check_off
    assert result["approval_attributable"] is (verdict_with_check_off == CONTRADICTED)
    assert failed == failed_with_check_off


@pytest.mark.parametrize(
    ("change", "check"),
    [case[1:3] for case in RECEIPTS_THAT_PLACE_NO_REQUEST[:-1]],
    ids=NO_REQUEST_IDS[:-1],
)
def test_a_receipt_openproof_refuses_is_refused_before_step_5(change, check) -> None:
    """The same receipts in the store where the request carries its assertion. The
    approval is attributable without the receipt. The receipt is refused by its own
    rule, and step 5 does not read it."""
    record, store, root = _test_store(_at("receipt", change))
    failed: list[str] = []
    result = _assess(record, store, root, failed=failed)
    assert (result["verdict"], result["approval_attributable"]) == (CONTRADICTED, True)
    assert failed == [check]


def test_a_receipt_for_another_approval_is_read_only_where_it_would_lift_the_assertion() -> None:
    """With the assertion required in any case, the comparison with this approval's
    digest is not made in step 4, and step 5 is the one that refuses the receipt. That
    is the single defect "receipt names another approval" above."""
    record, store, root = _test_store(_at("receipt", _set(approval_sha256="11" * 32)))
    failed: list[str] = []
    assert _assess(record, store, root, failed=failed)["verdict"] == CONTRADICTED
    assert failed == ["receipt-approval"]


# Comparisons that are not in SINGLE_DEFECTS. The cases above show each of them: the
# comparison refuses, and with it off the verdict is another one. They are not single
# defects, because two comparisons fail: this one, and then the need for an assertion.
SHOWN_BY_A_RECEIPT_THAT_PLACES_NO_REQUEST = {
    case[2] for case in RECEIPTS_THAT_PLACE_NO_REQUEST if case[3][0] == CONTRADICTED
}

# The two comparisons with no defect that only they catch.
#
# A DER signature for P-256 is at most 72 bytes, and both OpenProof and this file
# refuse any other encoding, so nothing longer than 80 bytes can pass with the limit
# off. The test after this one shows the limit on its own, by the name of the
# comparison that refuses.
#
# A receipt's `approval_sha256` that is not a hash cannot equal this approval's digest,
# so with the hash rule off the next comparison refuses the same receipts. The cases
# above show the rule by the name of the comparison that refuses.
NO_DEFECT_OF_ITS_OWN = {"assertion-signature-size", "receipt-approval-hash"}


def test_every_check_has_a_defect_that_only_it_catches() -> None:
    single = {case[1] for case in SINGLE_DEFECTS}
    assert not single & SHOWN_BY_A_RECEIPT_THAT_PLACES_NO_REQUEST
    assert single | SHOWN_BY_A_RECEIPT_THAT_PLACES_NO_REQUEST == set(CHECKS) - NO_DEFECT_OF_ITS_OWN
    assert NO_DEFECT_OF_ITS_OWN <= set(CHECKS)
    assert len(set(CHECKS)) == len(CHECKS)


def _resize_signature(size: int):
    """The owner's real assertion signature, cut or followed by zero bytes."""

    def change(request: dict) -> None:
        raw = _unb64u(request["owner_assertion"]["signature"])
        request["owner_assertion"]["signature"] = _b64u((raw + bytes(size))[:size])

    return _at("request", change)


def _empty(buffer: bytearray) -> None:
    del buffer[:]


def _no_client_data(client_bytes: list) -> None:
    client_bytes[0] = b""


SIZE_LIMITS = [
    ("signature of 80 bytes", _resize_signature(80), "assertion-signature"),
    ("signature of 81 bytes", _resize_signature(81), "assertion-signature-size"),
    ("signature of no bytes", _resize_signature(0), "assertion-signature-size"),
    ("authenticator data of no bytes", _at("auth", _empty), "authenticator-data-size"),
    ("client data of no bytes", _at("client_bytes", _no_client_data), "client-data-size"),
]


@pytest.mark.parametrize(
    ("tweak", "refused_by"),
    [case[1:] for case in SIZE_LIMITS],
    ids=[case[0] for case in SIZE_LIMITS],
)
def test_each_size_limit_of_the_assertion_is_seen_on_its_own(tweak, refused_by) -> None:
    """The limits that the single defects cannot show, each by the one comparison that
    refuses. A signature of 80 bytes passes the size limit and fails as a signature. One
    byte more, and the size limit refuses it before anything reads it as a signature."""
    record, store, root = _test_store(tweak)
    failed: list[str] = []
    assert _assess(record, store, root, failed=failed)["verdict"] == NOT_ATTRIBUTABLE
    assert failed == [refused_by]


def test_a_signed_receipt_at_sequence_zero_is_not_confirmed() -> None:
    """The case from review. The trust names a passkey from sequence 1. A receipt at
    sequence 0 would put the request before the passkey, so the request carries no
    assertion. The receiver signed the receipt and the witness signed a checkpoint with
    the same count: every signature is correct. OpenProof's `Receipt::validate` refuses
    sequence 0, so nothing places the request in the history and an assertion is
    required. With that one comparison off, this is what was confirmed before."""
    tweak = _all(_receipt_sequence(0), NO_ASSERTION)
    record, store, root = _test_store(tweak)
    failed: list[str] = []
    assert _assess(record, store, root, failed=failed)["verdict"] == NOT_ATTRIBUTABLE
    assert failed == ["receipt-sequence", "assertion-required"]
    off = frozenset({"receipt-sequence"})
    assert _assess(record, store, root, skip=off)["verdict"] == CONFIRMED


# Values at the edge of a rule, on the side OpenProof accepts. These guard the rules
# above against refusing more than OpenProof does.
ACCEPTED_AT_THE_LIMIT = [
    (
        "64 earlier and 64 revoked authorities",
        _all(_earlier(*MANY_KEYS[:64]), _revoked(*MANY_KEYS[:64])),
    ),
    ("trust at the last epoch", _at("trust", _set(epoch=I64_MAX))),
    ("passkey from the last sequence", _all(_from_sequence(I64_MAX), NO_ASSERTION)),
    (
        "passkey on a subdomain of its relying party",
        _dormant_passkey(rp_id="example.com", origin="https://app.example.com"),
    ),
    (
        "passkey on its relying party with a port",
        _dormant_passkey(rp_id="example.com", origin="https://example.com:65535"),
    ),
    (
        "passkey on a host of 253 characters",
        _dormant_passkey(rp_id=HOST_OF_253, origin="https://" + HOST_OF_253),
    ),
    ("document name of 80 characters", _document("n" * 80)),
    ("approval for the last version RFC 8785 can hold", _expected_version(2**53 - 1)),
    ("approval window of 600 seconds", _window(MAX_APPROVAL_WINDOW)),
    ("approval window of no seconds", _window(0)),
    ("content of 8192 bytes", _content("x" * MAX_CONTENT)),
]


@pytest.mark.parametrize(
    "tweak",
    [case[1] for case in ACCEPTED_AT_THE_LIMIT],
    ids=[case[0] for case in ACCEPTED_AT_THE_LIMIT],
)
def test_a_value_at_the_limit_of_a_rule_is_confirmed(tweak) -> None:
    record, store, root = _test_store(tweak)
    failed: list[str] = []
    assert _assess(record, store, root, failed=failed)["verdict"] == CONFIRMED
    assert failed == []


# Rules of OpenProof's `validate` that have no comparison of their own here, because a
# comparison that was already there leaves no value that breaks them. Each is seen
# refused, with the comparison that refuses it.
RULES_HELD_BY_ANOTHER_COMPARISON = [
    (
        "approval content hash in upper-case hex",
        _at("approval", lambda approval: _upper(approval, "content_sha256")),
        "content-hash",
    ),
    (
        "approval receiver in upper-case hex",
        _at("approval", lambda approval: _upper(approval, "receiver")),
        "approval-receiver",
    ),
    (
        "approval authority in upper-case hex",
        _at("approval", lambda approval: _upper(approval, "authority")),
        "authority-named",
    ),
    (
        "checkpoint head in upper-case hex",
        _at("checkpoint", lambda checkpoint: _upper(checkpoint, "head")),
        "checkpoint-head",
    ),
    (
        "checkpoint receiver in upper-case hex",
        _at("checkpoint", lambda checkpoint: _upper(checkpoint, "receiver")),
        "checkpoint-receiver",
    ),
    (
        "passkey relying party in upper case",
        _dormant_passkey(rp_id="LOCALHOST"),
        "passkey-origin-in-rp-id",
    ),
    (
        "passkey relying party that is an address",
        _dormant_passkey(rp_id="127.0.0.1", origin="https://127.0.0.1"),
        "passkey-origin-exact",
    ),
]


@pytest.mark.parametrize(
    ("tweak", "refused_by"),
    [case[1:] for case in RULES_HELD_BY_ANOTHER_COMPARISON],
    ids=[case[0] for case in RULES_HELD_BY_ANOTHER_COMPARISON],
)
def test_a_rule_without_its_own_comparison_is_held_by_another(tweak, refused_by) -> None:
    record, store, root = _test_store(tweak)
    failed: list[str] = []
    assert _assess(record, store, root, failed=failed)["verdict"] != CONFIRMED
    assert failed == [refused_by]


# For each JSON type, values of another type that the store can still be signed over.
# A number outside the unsigned 64-bit range has no OPEC-1 encoding, so no signature
# over it exists and `_signed_by` refuses it without a comparison.
WRONG_TYPE = {
    TEXT: (0, None, [""]),
    NUMBER: ("0", True, None),
    TEXTS: ("", [0], None),
    OBJECT: ("", None, [{}]),
}


def _field_cases():
    places = {struct: (f"{struct}-fields", _in) for struct in STRUCT_AT}
    cases = [(struct, struct, *place) for struct, place in places.items()]
    cases += [("signed", f"signed {kind}", "signed-fields", _signed) for kind in SIGNED_AT]
    for struct, where, check, place in cases:
        target = where.removeprefix("signed ")
        for member in FIELDS[struct]:
            yield f"{where} without {member}", check, place(target, lambda v, m=member: v.pop(m))
            for wrong in WRONG_TYPE[FIELDS[struct][member]]:
                label = f"{where} with {member} set to {json.dumps(wrong)}"
                yield label, check, place(target, lambda v, m=member, w=wrong: v.update({m: w}))


FIELD_CASES = list(_field_cases())


@pytest.mark.parametrize(
    ("refused_by", "tweak"),
    [case[1:] for case in FIELD_CASES],
    ids=[case[0] for case in FIELD_CASES],
)
def test_every_member_is_required_with_its_type(refused_by, tweak) -> None:
    """The typed parse, member by member: each one taken out, and each one given a
    value of another JSON type. The object is signed after the change. In every case
    the parse of that object is the one comparison that fails."""
    record, store, root = _test_store(tweak)
    failed: list[str] = []
    assert _assess(record, store, root, failed=failed)["verdict"] != CONFIRMED
    assert failed == [refused_by]


def test_a_request_with_a_number_rfc_8785_cannot_hold_stops_at_the_digest() -> None:
    """Why OpenProof's limit on `expected_version` has no comparison here. The limit is
    2**63 - 1. The `rfc8785` package refuses an integer above 2**53 - 1, so a request
    that breaks OpenProof's limit has no digest a record could cite. The store here is
    the committed one with that one number changed; its signatures no longer verify,
    and step 3 refuses it before any of them is read."""
    record = _load("01-approval-executed.json")
    store = _load("openproof-approvals.json")
    request = store["entries"][record["references"][0]["id"]]["request"]
    for version in (2**53, I64_MAX):
        request["approval"]["payload"]["expected_version"] = version
        failed: list[str] = []
        assert _assess(record, store, failed=failed)["verdict"] == "approval-contradicted"
        assert failed == ["reference-digest"]


def test_the_key_rule_refuses_every_point_of_small_order() -> None:
    for encoding in SMALL_ORDER:
        failed: list[str] = []
        assert not _public_key(encoding, _checker(frozenset(), failed))
        assert failed == ["key-not-weak"]
    for _ in range(64):
        assert _public_key(_ed25519()[1], _checker(frozenset()))


def test_a_store_that_names_a_member_twice_is_not_read() -> None:
    """Python's parser would keep the second `sequence`, and a parser that keeps the
    first would read another receipt. OpenProof's typed parse refuses the text."""
    text = (OP_DIR / "openproof-approvals.json").read_text(encoding="utf-8")
    member = '"sequence": 1,'
    assert text.count(member) == 1
    assert _parse(text) == _load("openproof-approvals.json")
    with pytest.raises(ValueError, match="names a member twice"):
        _parse(text.replace(member, '"sequence": 0, ' + member))


def test_the_reference_digest_check_is_the_one_that_catches_an_altered_store() -> None:
    """Step 3 on the committed case 02, where no test key is needed: with the digest
    check off, the next check to fail is the content hash."""
    record = _load("02-approval-altered-after-issue.json")
    store = _load("openproof-approvals-altered.json")
    assert _assess(record, store)["verdict"] == "approval-contradicted"
    verdict = _assess(record, store, skip=frozenset({"reference-digest"}))["verdict"]
    assert verdict == NOT_ATTRIBUTABLE
    both = frozenset({"reference-digest", "content-hash"})
    assert _assess(record, store, skip=both)["verdict"] == CONFIRMED


# The owner-passkey rule at its boundary. These are not defects: each is a history
# OpenProof accepts, and `_assess` confirms it.
ACCEPTED_HISTORIES = [
    (
        "assertion at from_sequence",
        _all(_from_sequence(5), _receipt_sequence(5)),
    ),
    (
        "assertion after from_sequence",
        _all(_from_sequence(5), _receipt_sequence(6)),
    ),
    (
        "no assertion before from_sequence",
        _all(_from_sequence(5), _receipt_sequence(4), _at("request", _remove_assertion)),
    ),
    (
        "no assertion and no passkey in the trust",
        _all(_at("trust", _remove_passkey), _at("request", _remove_assertion)),
    ),
]


@pytest.mark.parametrize(
    "tweak", [case[1] for case in ACCEPTED_HISTORIES], ids=[c[0] for c in ACCEPTED_HISTORIES]
)
def test_the_passkey_rule_accepts_what_openproof_accepts(tweak) -> None:
    record, store, root = _test_store(tweak)
    assert _assess(record, store, root)["verdict"] == CONFIRMED


def test_a_receipt_the_receiver_did_not_sign_gives_no_sequence_number() -> None:
    """What `_assess` reports when it cannot place a request in the history. The request
    was approved before the passkey and carries no assertion, which OpenProof accepts
    at sequence 4. With a receipt signed by another key, nothing says it is at sequence
    4, so an assertion is required and the approval is reported as not attributable.
    The same request with an assertion gets as far as the receipt and fails there."""
    before_passkey = _all(_from_sequence(5), _receipt_sequence(4))
    other_receiver = {"receiver": Ed25519PrivateKey.generate()}
    record, store, root = _test_store(
        _all(before_passkey, _at("request", _remove_assertion)), other_receiver
    )
    assert _assess(record, store, root)["verdict"] == NOT_ATTRIBUTABLE
    record, store, root = _test_store(before_passkey, other_receiver)
    assert _assess(record, store, root)["verdict"] == CONTRADICTED


MALFORMED_CLIENT_DATA = [
    ("not JSON", b"{"),
    ("a JSON array", b"[]"),
    ("not UTF-8", b'{"type":"webauthn.get","origin":"\xff"}'),
    ("a number that is not JSON", b'{"type":"webauthn.get","other":NaN}'),
    ("half of a surrogate pair", b'{"type":"webauthn.get","other":"\\ud800"}'),
    ("a number too large for a 64-bit float", b'{"type":"webauthn.get","other":1e400}'),
]


@pytest.mark.parametrize(
    "client_data",
    [case[1] for case in MALFORMED_CLIENT_DATA],
    ids=[case[0] for case in MALFORMED_CLIENT_DATA],
)
def test_client_data_that_is_not_one_json_object_is_not_attributable(client_data) -> None:
    """These fail closed in the parse, before any named check, so no check can be turned
    off to let them pass. The assertion signature is made over the bytes as given."""
    record, store, root = _test_store(
        _at("client_bytes", lambda holder: holder.__setitem__(0, client_data))
    )
    assert _assess(record, store, root)["verdict"] == NOT_ATTRIBUTABLE
    assert _assess(record, store, root, skip=frozenset(CHECKS))["verdict"] == NOT_ATTRIBUTABLE


def _with_member(text: bytes):
    """The owner's client data with one more member, `other`, written as given. The
    type, the challenge and the origin stay, and the assertion is signed over the new
    bytes, so the member is the only thing that can decide."""

    def change(holder: list) -> None:
        assert holder[0].endswith(b"}")
        holder[0] = holder[0][:-1] + b',"other":' + text + b"}"

    return _at("client_bytes", change)


# A number in the client data that OpenProof's parser refuses as out of range, and the
# band below it that this file refuses too (MAX_CLIENT_DATA_NUMBER).
NUMBERS_OUT_OF_RANGE = [
    ("1e400", b"1e400"),
    ("minus 1e400", b"-1e400"),
    ("a whole number of 400 digits", b"9" * 400),
    ("minus a whole number of 400 digits", b"-" + b"9" * 400),
    ("an exponent of 20 digits", b"1e99999999999999999999"),
    ("1e308, which OpenProof accepts", b"1e308"),
    ("a whole number of 309 digits, which OpenProof accepts", b"1" + b"0" * 308),
]
# Numbers OpenProof's parser accepts. A whole number above 64 bits is read as a float
# there and exactly here; neither rule reads the value.
NUMBERS_IN_RANGE = [
    ("9.99e307", b"9.99e307"),
    ("minus 9.99e307", b"-9.99e307"),
    ("a whole number of 308 digits", b"1" + b"0" * 307),
    ("2 to the power 64", b"18446744073709551616"),
    ("a number too small for a 64-bit float", b"1e-400"),
    ("zero with an exponent of 20 digits", b"0e99999999999999999999"),
]


@pytest.mark.parametrize(
    "text", [case[1] for case in NUMBERS_OUT_OF_RANGE], ids=[c[0] for c in NUMBERS_OUT_OF_RANGE]
)
def test_client_data_with_a_number_out_of_range_is_not_attributable(text) -> None:
    """The case from review: client data that is right in every member a rule reads,
    with one more member that holds such a number. It fails closed in the parse, so no
    comparison can be turned off to let it pass."""
    record, store, root = _test_store(_with_member(text))
    assert _assess(record, store, root)["verdict"] == NOT_ATTRIBUTABLE
    assert _assess(record, store, root, skip=frozenset(CHECKS))["verdict"] == NOT_ATTRIBUTABLE


@pytest.mark.parametrize(
    "text", [case[1] for case in NUMBERS_IN_RANGE], ids=[c[0] for c in NUMBERS_IN_RANGE]
)
def test_client_data_with_a_number_in_range_is_confirmed(text) -> None:
    record, store, root = _test_store(_with_member(text))
    failed: list[str] = []
    assert _assess(record, store, root, failed=failed)["verdict"] == CONFIRMED
    assert failed == []
