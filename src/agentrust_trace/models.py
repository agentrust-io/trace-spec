from __future__ import annotations

from typing import Annotated, Any, Literal
from functools import partial

from agentrust_trace._patterns import _PYTHON_PATTERNS, _require_pattern
from agentrust_trace.semantics import _require_platform_measurement_binding

from pydantic import (
    BaseModel,
    AfterValidator,
    BeforeValidator,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    model_serializer,
    model_validator,
)

_DIGEST_RE = r"^sha(256:[0-9a-f]{64}|384:[0-9a-f]{96})$"

# Section 3.1.5: a TPM layer key. Mirrored in schema/trace-claim.json and its copy,
# and run through the same adapted pattern the schema validator uses.
_TPM_LAYER_RE = r"^pcr:([0-9]|1[0-9]|2[0-3])$"

# A workload identity, not a namespace. A SPIFFE ID names a trust domain *and* a
# workload path within it, and a DID names a method and an identifier within that
# method, so neither is complete at its prefix: `spiffe://example.org` names a trust
# domain and no workload, and `did:` names nothing at all. The method name is held to
# lowercase because DID Core section 3.1 fixes `method-char` to `%x61-7A / DIGIT` and
# requires every DID to conform to that ABNF; the method-specific identifier is not
# constrained here, so `did:key:z6Mk...` keeps its case. Mirrored verbatim in
# `schema/trace-claim.json` and its copy, and held there by
# `tests/test_the_schema_and_the_models_agree.py`.
_SUBJECT_RE = r"^(spiffe://[^/]+/.+|did:[a-z0-9]+:.+)$"
# ISO 8601 duration, spelled out by alternation rather than with a negative
# lookahead so that the same pattern string can be used here and in the JSON
# Schema: pydantic's default regex engine (Rust) has no look-around, so a
# lookahead form builds in JSON Schema and raises here, and the two files would
# have to disagree. What the alternation buys: at least one component ("P" and
# "PT" alone are rejected), components in order, and the week form standalone.
_DURATION_TIME = r"(\d+H(\d+M)?(\d+S)?|\d+M(\d+S)?|\d+S)"
_DURATION_DATE = r"(\d+Y(\d+M)?(\d+D)?|\d+M(\d+D)?|\d+D)"
_DURATION_RE = rf"^P(\d+W|{_DURATION_DATE}(T{_DURATION_TIME})?|T{_DURATION_TIME})$"
# Base64url without padding, in its canonical spelling where the length leaves
# unused bits. An 86-character value is a 64-byte signature (Ed25519 or ES256):
# its final character carries 2 signed bits and 4 unused ones, which RFC 4648
# section 3.5 requires to be zero, so that character is one of A, Q, g, w. Other
# lengths are matched as before. The same string as `schema/trace-claim.json` and
# `_patterns._ECMA_PATTERNS`, held there by
# `tests/test_the_schema_and_the_models_agree.py` and
# `tests/test_schema_regex_semantics.py`.
_SIGNATURE_RE = r"^(?:[A-Za-z0-9_-]{1,85}|[A-Za-z0-9_-]{85}[AQgw]|[A-Za-z0-9_-]{87,})$"

# The JCS safe-integer range, RFC 8785 Appendix B note 1, raised to a MUST by spec
# section 3.2.2. Mirrored here because these models are the other artifact a producer
# builds against, and a model that accepts what the schema rejects sends the failure
# downstream to whichever canonicalizer the producer happens to be using.
JCS_SAFE_INTEGER = 9007199254740991


def _json_integer(value: Any) -> Any:
    """Decide an integer as JSON does: by its value, not by Python's type or its spelling.

    ``isinstance(True, int)`` is a Python fact and not a JSON one. JSON Schema's
    ``"type": "integer"`` does not match a boolean, so ``schema/trace-claim.json``
    rejects ``{"slsa_level": true}`` and these models accepted it, coercing it to
    ``1``. The record was then a claim of SLSA build level 1, assembled out of a
    boolean, that no other implementation would have validated.

    The two fields that did not have this hole, ``iat`` and ``origin.ingested_at``,
    were safe by accident rather than by design: their lower bound is above 1, so
    the coerced value failed the range check afterwards. ``appraisal.timestamp``
    allows 1 and turned ``true`` into 1 January 1970.

    A string had the same hole: pydantic's lax mode read ``"1785000000"`` as the
    integer 1785000000, which the schema rejects as a string. It is refused here.

    A number is the other direction (spec section 3.2.2). ``1785000000.0`` and
    ``1.785e9`` parse to a Python ``float`` and are the integer 1785000000: JSON
    has one number type, JSON Schema 2020-12 matches ``integer`` to any number with
    a zero fractional part, and RFC 8785 writes the value back out as
    ``1785000000``, so the signature cannot tell the spellings apart. Such a float
    is converted to the ``int`` it stands for, so each member's bounds judge the
    value, and a record dumped from the model carries the plain integer. A float
    that is not a whole number is not an integer.
    """
    if isinstance(value, bool):
        raise ValueError(
            "expected an integer, got a boolean. JSON Schema type 'integer' does "
            "not match true or false, so a record carrying one is rejected by "
            "schema/trace-claim.json and by any implementation validating against it."
        )
    if isinstance(value, (str, bytes, bytearray)):
        raise ValueError(
            f"expected an integer, got a {type(value).__name__}. JSON Schema type "
            "'integer' does not match a string, even one that spells a number, so a "
            "record carrying one is rejected by schema/trace-claim.json."
        )
    if isinstance(value, float):
        if not value.is_integer():
            raise ValueError(
                f"expected an integer value, got {value!r}, which is not a whole number"
            )
        return int(value)
    return value


#: An integer as JSON means it, rather than as Python's type hierarchy means it.
JsonInt = Annotated[int, BeforeValidator(_json_integer)]

DigestStr = Annotated[
    str, Field(pattern=_DIGEST_RE),
    AfterValidator(partial(_require_pattern, pattern=_DIGEST_RE)),
]


class _TraceModel(BaseModel):
    """A model whose serialization is a TRACE record, not a Python object dump.

    Pydantic writes every unset optional as an explicit ``null``. The schema permits
    ``null`` for no named field, so ``TrustRecord.model_validate(record).model_dump()``
    produced a record that `validate_json` rejects with "None is not of type 'string'",
    and whose signature no longer verifies, because the added members change the RFC 8785
    canonical bytes the signature is taken over.

    That is the round trip ``sign_record``'s own docstring points a caller at: pass the
    record to ``TrustRecord.model_validate()`` to confirm structural validity before
    writing. A caller who then wrote the model out wrote a broken record, and neither the
    validator nor the signature check runs at the moment the damage is done.

    Absent optional members are therefore omitted rather than nulled.

    Only *declared* fields are dropped. `JWK` sets ``extra="allow"`` and the schema's
    ``canonicalizableValue`` permits a null there, so ``cnf.jwk`` may legitimately carry
    one as data. A first version of this filtered the whole serialized dict and removed
    it, which is the same defect this exists to fix, moved one level down: the round trip
    stopped being identity and the signature stopped verifying, for a record the schema
    accepts. An extra member keeps whatever value it was given.
    """

    @model_serializer(mode="wrap")
    def _omit_absent_optionals(
        self, handler: SerializerFunctionWrapHandler
    ) -> dict[str, Any]:
        extras = self.__pydantic_extra__ or {}
        return {
            key: value
            for key, value in handler(self).items()
            if value is not None or key in extras
        }


class ModelInfo(_TraceModel):
    model_config = ConfigDict(extra="forbid")

    provider: str
    model_id: str
    version: str | None = None
    weights_digest: DigestStr | None = None
    aibom_uri: str | None = None


class RuntimeInfo(_TraceModel):
    model_config = ConfigDict(extra="forbid")

    platform: Literal[
        "intel-tdx",
        "amd-sev-snp",
        # Azure confidential VM: AMD SEV-SNP behind a Hyper-V paravisor. The SNP
        # report is read from the vTPM (the guest does not control REPORT_DATA),
        # so the runtime binding rides a vTPM AK-signed quote rather than the SNP
        # report_data. Distinct from amd-sev-snp so a consumer keying on
        # runtime.platform knows the binding is vTPM-rooted, not direct-silicon.
        "azure-cvm-sev-snp",
        "nvidia-h100",
        "nvidia-blackwell",
        "aws-nitro",
        "arm-cca",
        "google-confidential-space",
        "tpm2",
        # Development / non-attested mode. Distinct from tpm2 so a dev-mode
        # record can never be mistaken for hardware-backed evidence by a
        # consumer that only inspects runtime.platform.
        "software-only",
    ]
    measurement: DigestStr
    rim_uri: str | None = None
    nonce: str | None = None
    firmware_version: str | None = None


class PolicyInfo(_TraceModel):
    model_config = ConfigDict(extra="forbid")

    bundle_hash: DigestStr
    enforcement_mode: Literal["enforce", "advisory", "silent", "declared"]
    """How the policy named by ``bundle_hash`` related to this execution.

    The first three all assert that **something evaluated the policy**:
    ``enforce`` blocked on deny, ``advisory`` logged and allowed, and ``silent``
    allowed even on deny while suppressing operational log lines. The audit
    chain still records every would-have-denied decision in ``silent`` mode.
    ``declared`` asserts less than any of them: the policy is named and bound
    into the signed record, and nothing evaluated it.

    That case is not hypothetical, it is the common one. An agent framework has
    no policy engine, so a record produced by observing a LangChain or LlamaIndex
    run has a policy the operator declares and no evaluation of it anywhere. With
    only three values, such a record had to overstate: ``advisory`` claims an
    evaluation that did not happen. The adapters refused to default the field and
    documented the overstatement, which is honest and leaves every framework
    record marginally untrue.

    ``declared`` is deliberately the weakest value and is never a default. A
    producer that evaluates policy must not use it, and a consumer must not read
    it as evidence that any rule was checked. It says only: this is the policy
    this deployment says it was operating under.
    """
    version: str | None = None
    policy_uri: str | None = None


class ToolTranscript(_TraceModel):
    model_config = ConfigDict(extra="forbid")

    hash: DigestStr
    call_count: Annotated[JsonInt, Field(ge=0, le=JCS_SAFE_INTEGER)] | None = None
    transcript_uri: str | None = None


class Delegation(_TraceModel):
    """A2A profile: links this record to the record of the delegating hop.

    Present when this execution acted on authority delegated by another agent.
    ``parent_record_hash`` is the digest of the parent hop's Trust Record and
    ``credential_id`` names the delegation credential this hop acted under, so a
    chain of records forms an offline-verifiable delegation DAG. Absent on a
    root (non-delegated) execution.
    """

    model_config = ConfigDict(extra="forbid")

    parent_record_hash: DigestStr
    credential_id: Annotated[str, Field(min_length=1)]


class Origin(_TraceModel):
    """Where the evidence in this record came from, when that is not this runtime.

    Absent means the record was produced by the runtime whose execution it
    describes, which is the case a consumer assumes and the case every hardware
    profile is. Present means something else assembled the record from evidence
    it did not itself measure, and it names what.

    This exists because ``runtime.platform: "software-only"`` alone is ambiguous.
    It is the honest value for a dev-mode record *and* for a record transcribed
    from a third-party control plane's log, and those are not the same claim: the
    first is unattested because nothing attested it, the second is unattested
    because the party that asserted it also wrote the log. A consumer deciding
    how much weight to give a record needs to tell them apart, and it cannot from
    ``platform`` alone.

    ``kind`` is closed rather than free text, because the whole value of the field
    is that a verifier can key on it.

    - ``self``: the runtime produced its own record. Equivalent to omitting the
      block; allowed so a producer can state it rather than leave it inferred.
    - ``third-party-control-plane``: assembled from another vendor's runtime
      governance output. The evidence is asserted by the system that produced it,
      with no root outside that system.
    - ``log-import``: assembled from a log or export whose producer is not a
      control plane (a SIEM export, an audit trail, a batch job).

    Neither non-self kind can carry a hardware root, so a record with one of them
    and a hardware ``runtime.platform`` is a contradiction and is rejected.
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal["self", "third-party-control-plane", "log-import"]
    producer: Annotated[str, Field(min_length=1)]
    source_event_id: Annotated[str, Field(min_length=1)] | None = None
    ingested_at: Annotated[JsonInt, Field(ge=1700000000, le=JCS_SAFE_INTEGER)] | None = None


class Reference(_TraceModel):
    """A fact outside this record that the record points at. Spec section 3.1.2.

    ``origin`` records where evidence *came from* and can lower assurance.
    ``references`` records what a record *points at* and cannot. Before this
    block existed, a record that needed to name something external had to use
    ``origin`` and take ``runtime.platform: "software-only"`` with it, which said
    something untrue about how the evidence was obtained.

    An entry is a pointer, not evidence. What the signature attests is that this
    record points there, not the truth of what it points at. The pointer is
    produced inside the boundary that produced the record; the target is not.
    Two consequences the spec states as MUST NOT are verifier behaviour and so
    are not expressible here: a verifier does not reject a record because an
    entry cannot be resolved, and it does not treat a resolved entry as attested
    evidence. Both live in the conformance suite. This model fixes the shape.

    ``rel`` is open, unlike ``Origin.kind``. Section 3.1.1 says of ``kind`` that it
    is closed "because the value of the field is that a verifier can key on it";
    section 3.1.2 deliberately does not say that of ``rel``, and calls its values a
    registry. Closing it here would make every new relation a schema change and a
    spec change at once. The registered values are named in the schema description
    and in docs/schema.md, and are documented rather than enforced.

    ``resolver`` names the party obliged to resolve ``id``. The specification
    requires a producer that cannot name one to omit the entry rather than emit a
    self-asserted resolver, and whether an identifier is self-asserted is not
    decidable from the record, so the constraint here is presence and not value.

    ``retention`` states an undertaking that nothing in the specification
    enforces. It is validated as an ISO 8601 duration and nothing more.
    """

    model_config = ConfigDict(extra="forbid")

    rel: Annotated[str, Field(min_length=1)]
    id: Annotated[str, Field(min_length=1)]
    resolver: Annotated[str, Field(min_length=1)]
    retention: Annotated[
        str, Field(pattern=_DURATION_RE),
        AfterValidator(partial(_require_pattern, pattern=_DURATION_RE)),
    ] | None = None
    digest: DigestStr | None = None


class ClosureEntry(_TraceModel):
    """One content-addressed input of the deterministic function. Spec section 3.1.4.

    The shape section 3.1.2 gives a reference, without ``rel`` or ``retention``:
    every entry stands in the same relation to the claim, so nothing distinguishes
    them. ``digest`` is required where a reference's is optional, because an entry
    a verifier cannot check against the digest the producer signed pins nothing,
    and pinning is the whole of what an entry does.
    """

    model_config = ConfigDict(extra="forbid")

    id: Annotated[str, Field(min_length=1)]
    digest: DigestStr
    resolver: Annotated[str, Field(min_length=1)]


class Reproducibility(_TraceModel):
    """The claim that a named deterministic function of the run re-executes, over a
    pinned input closure, to a transcript with the stated RFC 8785 digest. Spec
    section 3.1.4.

    The function is the producer's coordination logic: the code that decided what
    ran, in what order, on what inputs. It is not the workload's side effects and
    not the model calls, which are not deterministic; the boundary is drawn around
    every non-deterministic interaction, each recorded and pinned in the closure as
    an input like any other.

    Producer-side. The block is the claim; the result of re-running it is an
    appraisal, under ``Appraisal.method``. A record carrying it earns no assurance
    from it: re-executability is not attestation and does not become it, so
    ``runtime.platform`` is untouched, exactly as ``references`` leaves it.

    A closure that omits anything which can change the transcript makes the claim
    malformed rather than weak. That is detected at re-execution, as a read beyond
    the closure, and not here: the model fixes the shape.
    """

    model_config = ConfigDict(extra="forbid")

    function: Annotated[str, Field(min_length=1)]
    code_identity: DigestStr
    code_resolver: Annotated[str, Field(min_length=1)] | None = None
    input_closure: list[ClosureEntry]
    transcript_digest: DigestStr


class BuildProvenance(_TraceModel):
    model_config = ConfigDict(extra="forbid")

    slsa_level: Annotated[JsonInt, Field(ge=0, le=3)]
    builder: str | None = None
    digest: DigestStr
    provenance_uri: str | None = None
    # Absent means surface: the shallowest depth, so an existing record keeps its
    # meaning rather than becoming unverifiable at a depth nobody claimed.
    provenance_depth: Literal["surface", "builder", "transitive"] | None = None


class ReExecution(_TraceModel):
    """The result of re-running a record's reproducibility claim. Spec section 3.1.4.

    Attributed to the party that re-ran the function, named as ``Appraisal.verifier``.
    In a record signed only by its producer, that attribution is the producer's report.
    ``outcome`` is the one of three that occurred, and two of them carry what
    makes them readable: ``diverged`` carries ``observed_digest``, because
    divergence localises nothing by itself and the two transcripts have to be
    comparable by a third party; ``not-attempted`` carries ``reason``, because a
    named absence and a generic one are different findings, and the finding is
    lost the moment the reason is. ``not-attempted`` is never reported as either
    of the others: absent is not pass, and absent is not failure.

    ``verifier_code_identity`` is the verifier naming its own build. Self-asserted,
    no weight singly; a correlation key across results, since two verifiers at
    different implementations disagreeing over one closure is verifier drift.
    """

    model_config = ConfigDict(extra="forbid")

    outcome: Literal["reproduced", "diverged", "not-attempted"]
    observed_digest: DigestStr | None = None
    reason: Annotated[str, Field(min_length=1)] | None = None
    verifier_code_identity: DigestStr | None = None

    @model_validator(mode="after")
    def _outcome_carries_what_makes_it_readable(self) -> ReExecution:
        if self.outcome == "diverged" and self.observed_digest is None:
            raise ValueError(
                "outcome 'diverged' requires observed_digest: without the verifier's "
                "digest nobody can compare the two transcripts, and the divergence "
                "localises nothing"
            )
        if self.outcome == "not-attempted" and self.reason is None:
            raise ValueError(
                "outcome 'not-attempted' requires reason: an inability to check is "
                "reported with its cause, and a generic absence is a different finding"
            )
        return self


class PlatformMeasurementLayer(_TraceModel):
    """One layer's outcome in a platform-measurement appraisal. Spec section 3.1.5.

    ``not-established`` carries ``reason``, because the three reasons are
    different findings: a layer that holds nothing, a layer measured and never
    shown to be appraised, and evidence that does not describe one boot. An
    ``established`` layer carries no reason.
    """

    model_config = ConfigDict(extra="forbid")

    outcome: Literal["established", "not-established"]
    reason: Literal[
        "layer-not-measured", "measured-not-appraised", "evidence-spans-multiple-boots"
    ] | None = None

    @model_validator(mode="after")
    def _not_established_names_its_reason(self) -> PlatformMeasurementLayer:
        if "reason" in self.model_fields_set and self.reason is None:
            # The schema refuses an explicit null; so does the model, so the two agree.
            raise ValueError("reason is absent or one of the three reasons; null is neither")
        if (self.outcome == "not-established") != (self.reason is not None):
            raise ValueError(
                "a layer carries reason exactly when its outcome is 'not-established'; "
                f"got outcome={self.outcome!r} and reason={self.reason!r}"
            )
        return self


class PlatformMeasurement(_TraceModel):
    """Per-layer appraisal of ``runtime.measurement``. Spec section 3.1.5.

    A member of ``Appraisal`` in its own right, not an ``Appraisal.method``
    value, so it can sit next to a re-execution result. ``measurement`` must
    equal ``runtime.measurement``; ``TrustRecord`` holds that, since it spans
    two members of the record. A result naming no layer establishes nothing.
    """

    model_config = ConfigDict(extra="forbid")

    measurement: DigestStr
    layers: Annotated[dict[str, PlatformMeasurementLayer], Field(min_length=1)]


class Appraisal(_TraceModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["affirming", "warning", "contraindicated", "none"]
    verifier: str
    policy_ref: str | None = None
    timestamp: Annotated[JsonInt, Field(ge=-JCS_SAFE_INTEGER, le=JCS_SAFE_INTEGER)] | None = None
    # What this verifier ran, not what the issuer claimed.
    provenance_depth_verified: Literal["surface", "builder", "transitive"] | None = None
    # Closed, for the reason `Origin.kind` is: a verifier keys on it. `status` is
    # untouched by it; the re-execution outcome is not folded into the EAR set.
    method: Literal["re-execution"] | None = None
    re_execution: ReExecution | None = None
    # Not a method value: it can sit next to a re-execution result. Section 3.1.5.
    platform_measurement: PlatformMeasurement | None = None

    @model_validator(mode="after")
    def _a_written_result_is_an_appraisal(self) -> Appraisal:
        """Section 3.1.5, rule 5: a verifier that writes a per-layer result has
        performed an appraisal, so ``status`` is not ``none``."""
        if self.platform_measurement is not None and self.status == "none":
            raise ValueError(
                "appraisal.status is 'none' while appraisal.platform_measurement is "
                "present: a written result is an appraisal"
            )
        return self

    @model_validator(mode="after")
    def _re_execution_present_exactly_when_the_method_says_so(self) -> Appraisal:
        """Section 3.1.4: ``re_execution`` is present when ``method`` is
        ``re-execution`` and absent otherwise. A result under no method is a
        result a verifier cannot key on; a method with no result reports nothing.
        """
        if (self.method == "re-execution") != (self.re_execution is not None):
            raise ValueError(
                "appraisal.re_execution must be present exactly when appraisal.method "
                f"is 're-execution'; got method={self.method!r} and "
                f"re_execution={'present' if self.re_execution is not None else 'absent'}"
            )
        return self


# Private/secret JWK members (RFC 7517 §4, RFC 7518 §6). A cnf.jwk is a public
# proof-of-possession key and must never carry these.
_JWK_PRIVATE_PARAMS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})


def _is_canonicalizable_value(value: Any) -> bool:
    """Mirrors ``canonicalizableValue`` (``schema/trace-claim.json``): the shape an
    unnamed JWK member must have, recursively, to be something section 3.2.2 can
    canonicalize without ambiguity. The schema's ``integer`` branch has no
    ``number`` counterpart, but JSON Schema decides ``"type": "integer"`` by value
    and not by a language's number type (spec section 3.2.2, "What counts as an
    integer"): ``jsonschema`` itself accepts a whole-valued float such as ``1.0``
    there, and only a value with a nonzero fractional part, or one a double cannot
    represent exactly as a JSON number (``NaN``, an infinity), fails every branch.
    A first version of this rejected every ``float`` outright, which is stricter
    than the schema it mirrors and would have refused ``1.0`` where the schema
    admits it -- the same disagreement in the opposite direction from the one this
    function exists to close. An integer-valued float is therefore folded into the
    same range check as a Python ``int``, matching ``_json_integer`` above and
    ``_integer_value`` in ``sign.py``, which this schema range mirrors for the
    named integer fields.

    ``bool`` is checked first: it is an ``int`` subclass in Python and not a number
    in JSON, and the schema's ``boolean`` alternative already admits it.

    A string holding an unpaired UTF-16 surrogate passes the schema's own ``string``
    branch -- JSON Schema has no practical way to exclude one -- and is deliberately
    left passing here too, for the same reason: rejecting it would make this
    function stricter than the schema it mirrors, the exact disagreement the
    whole-float case above was written to close, just in the other direction. The
    schema and this function agree a surrogate is a canonicalizable string; what
    fails, predictably and by design, is canonicalizing it. `_canonical_bytes` in
    `sign.py` raises `rfc8785.CanonicalizationError` for exactly this value, the
    same documented refusal every other value JCS has no form for gets, not an
    uncaught exception -- so there is nothing to pre-empt here that the signing
    path does not already refuse on its own.

    The value is walked with an explicit stack, not by recursion: a member nested a
    few hundred levels deep, in a record of a couple of kilobytes, would otherwise
    raise ``RecursionError`` out of ``TrustRecord.model_validate`` instead of an answer.
    """
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, bool) or item is None or isinstance(item, str):
            continue
        if isinstance(item, int):
            if not -JCS_SAFE_INTEGER <= item <= JCS_SAFE_INTEGER:
                return False
        elif isinstance(item, float):
            if not (item.is_integer() and -JCS_SAFE_INTEGER <= item <= JCS_SAFE_INTEGER):
                return False
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict):
            stack.extend(item.values())
        else:
            return False
    return True


class JWK(_TraceModel):
    # JWK params vary by key type (EC, OKP, RSA): allow unknown members per RFC 7517
    model_config = ConfigDict(extra="allow")

    kty: str
    crv: str | None = None
    x: str | None = None
    y: str | None = None
    n: str | None = None
    e: str | None = None
    kid: str | None = None

    @model_validator(mode="after")
    def _require_key_material(self) -> JWK:
        """A confirmation key without key material binds nothing (RFC 7518 §6)."""
        required_by_kty = {
            "OKP": ("crv", "x"),
            "EC": ("crv", "x", "y"),
            "RSA": ("n", "e"),
        }
        required = required_by_kty.get(self.kty, ())
        missing = [name for name in required if getattr(self, name) is None]
        if missing:
            raise ValueError(
                f"jwk with kty={self.kty!r} must carry key material: missing {', '.join(missing)}"
            )
        # extra="allow" would otherwise silently store private key material. A cnf.jwk
        # is a public confirmation key, so reject any private/secret member.
        private = sorted(_JWK_PRIVATE_PARAMS.intersection(self.model_extra or {}))
        if private:
            raise ValueError(
                f"jwk must not contain private key material: found {', '.join(private)}. "
                "cnf.jwk is a public proof-of-possession key."
            )
        # extra="allow" admits any Python value RFC 7517 lets a JWK carry under an
        # unnamed member; the schema holds that member to canonicalizableValue
        # (no `number`, integers held to the safe-integer domain). A model that
        # accepted what the schema rejects would send the failure downstream to
        # whichever canonicalizer the producer happens to be using, as the
        # JCS_SAFE_INTEGER comment above states for the named integer fields.
        uncanonicalizable = sorted(
            key
            for key, value in (self.model_extra or {}).items()
            if not _is_canonicalizable_value(value)
        )
        if uncanonicalizable:
            raise ValueError(
                f"jwk member(s) {', '.join(uncanonicalizable)} are not canonicalizable: "
                "RFC 8785 §3.2.2.3 float serialization is not canonical and no field in "
                "this specification is typed `number`, and an integer must stay within "
                f"the safe-integer domain (-{JCS_SAFE_INTEGER} to {JCS_SAFE_INTEGER})."
            )
        return self


class ConfirmationKey(_TraceModel):
    model_config = ConfigDict(extra="forbid")

    jwk: JWK


class TrustRecord(_TraceModel):
    """TRACE v0.2 Trust Record: a signed governance record for an AI agent execution.

    It can carry hardware attestation evidence; the SDK does not verify that evidence.
    """

    model_config = ConfigDict(extra="forbid")

    eat_profile: Literal["tag:agentrust-io.com,2026:trace-v0.2"]
    iat: Annotated[JsonInt, Field(ge=1700000000, le=JCS_SAFE_INTEGER)]
    subject: Annotated[
        str, Field(pattern=_SUBJECT_RE),
        AfterValidator(partial(_require_pattern, pattern=_SUBJECT_RE)),
    ]
    model: ModelInfo
    runtime: RuntimeInfo
    policy: PolicyInfo
    data_class: str
    tool_transcript: ToolTranscript | None = None
    delegation: Delegation | None = None
    origin: Origin | None = None
    references: list[Reference] | None = None
    reproducibility: Reproducibility | None = None
    build_provenance: BuildProvenance
    appraisal: Appraisal
    transparency: Annotated[str, Field(min_length=1)] | None = None
    """SCITT receipt URI resolving to the inclusion proof on the transparency log.

    Optional in the model, and required by conformance at **Level 2**, where
    `TR-ANC` runs (`agentrust-trace-tests`). A Level 0 or Level 1 record is not
    anchored, so it has no receipt to name, and the model must be able to
    represent that. Enforcing a non-empty value here regardless of level made the
    model stricter than both the conformance suite and `schema/trace-claim.json`,
    which sets no minimum length.

    Use `None` for an unanchored record rather than an empty string: `""` is not a
    URI, and a field that looks populated but resolves to nothing is worse than an
    absent one.
    """
    cnf: ConfirmationKey
    signature: Annotated[
        str, Field(pattern=_SIGNATURE_RE),
        AfterValidator(partial(_require_pattern, pattern=_SIGNATURE_RE)),
    ] | None = None
    """Optional embedded signature (base64url, no padding) by the cnf key over the
    canonical JSON form of the record with only this field absent. Every Trust Record must
    be signature-bound per spec section 3.2.2; enveloped profiles carry the signature
    outside the record instead of in this field.

    An 86-character value is the base64url encoding of a 64-byte signature (Ed25519 or
    ES256) and must be canonically encoded per RFC 4648 section 3.5: the final
    character's unused bits must be zero, so it must end in A, Q, g, or w."""

    @model_validator(mode="after")
    def _origin_cannot_claim_hardware(self) -> TrustRecord:
        """A record assembled from someone else's evidence cannot carry a hardware root.

        A hardware ``runtime.platform`` asserts that this runtime produced a quote
        rooted in silicon. An importer holding a vendor's log has no quote to
        present, so the combination is not a stricter claim, it is an untrue one,
        and it is exactly the shape an adapter would produce by copying a hardware
        example and editing the fields it understood.
        """
        if self.origin is None or self.origin.kind == "self":
            return self
        if self.runtime.platform != "software-only":
            raise ValueError(
                f"origin.kind={self.origin.kind!r} cannot carry "
                f"runtime.platform={self.runtime.platform!r}: evidence assembled from "
                "another party's output has no hardware root, so the platform must be "
                "'software-only'"
            )
        return self

    @model_validator(mode="after")
    def _platform_measurement_is_about_this_record(self) -> TrustRecord:
        """Section 3.1.5: the per-layer result is about ``runtime.measurement``.

        A result about another measurement is not about this record. On a TPM a
        layer is named ``pcr:`` and the register number in decimal without
        leading zeros, so two verifiers name the same register the same way.
        """
        pm = self.appraisal.platform_measurement
        if pm is None:
            return self
        _require_platform_measurement_binding(self.runtime.measurement, pm.measurement)
        if self.runtime.platform == "tpm2":
            bad = sorted(k for k in pm.layers if not _PYTHON_PATTERNS[_TPM_LAYER_RE].search(k))
            if bad:
                raise ValueError(
                    "on tpm2 a layer is named pcr: and a register number from 0 to "
                    f"23 in decimal without leading zeros; got {bad}"
                )
        return self
