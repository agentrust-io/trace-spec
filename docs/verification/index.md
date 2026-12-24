# Verification Protocol

This page explains how to check a TRACE record you have received: that it really came from the issuer you trust, that nobody changed it, and what else you must check before relying on what it says. It is for engineers who build or run a verifier (the program that does these checks). You get the five basic steps first, then the extra checks for revoked keys, hardware evidence, build history, public logs and per-action receipts.

A TRACE verifier authenticates a signed record and evaluates the evidence required by the recipient's policy. Offline verification needs the relevant artifacts and trust inputs already available. It cannot infer missing hardware, revocation, or transparency evidence from the record's assertions.

## Five-step verification

This is an implementation guide to [section 3.3 of the specification](https://trace.agentrust-io.com/spec/trace-v0.2/index.md), which remains authoritative. For a runnable Python example, use [verify a trust record](https://trace.agentrust-io.com/docs/tutorials/verifying-a-trust-record/index.md).

### Step 1: Parse the envelope

Check that the record has the expected shape before trusting anything in it. Validate the complete standalone record against the canonical schema and supported EAT profile. A cMCP `RuntimeClaim` is a different envelope and requires its runtime-specific verifier.

### Step 2: Resolve the public key

Decide which public key should have signed this record, using your own list of trusted issuers. Obtain an approved issuer key through the recipient's own trust configuration. The incoming `cnf.jwk` cannot establish its own authority. The trusted key and signed confirmation key must match under the signature profile.

### Step 3: Verify the signature

Confirm the signature matches that key, which shows the record was not changed after signing. Use `agentrust_trace.verify_record(record, public_key_or_jwk=trusted_key)`. It checks the standalone schema, supported profile, key binding, and Ed25519 signature, with configured freshness, nonce, and revocation inputs. It rejects missing trust input by default. The signature covers every field except `signature`, including `cnf` and any `transparency` value, using RFC 8785 canonicalization.

The result's `trusted_key_source` names the source of the key used for that signature check. `caller` means a key was supplied; it does not prove that the caller obtained the key independently of this record. With `allow_embedded_key=True` and no supplied key, the result reports `record` and is an internal-consistency diagnostic only. Do not report that diagnostic as authenticated origin or a [section 3.3](https://trace.agentrust-io.com/spec/trace-v0.2/#33-verification) verification pass. A caller seeking that pass must establish trust in the supplied key outside the incoming record.

A signature checked against an independently trusted key proves a statement came from that key. It does not establish the truth of every claim in that statement.

### Step 4: Check the EAT profile

The `eat_profile` value names which version of the TRACE format the record follows (EAT, the Entity Attestation Token of RFC 9711, is the IETF format TRACE builds on). Accept only versions your verifier actually understands.

[Section 3.3](https://trace.agentrust-io.com/spec/trace-v0.2/#33-verification) requires a nonempty `accepted_profiles` set containing only profiles whose schemas and verification semantics the verifier implements. Reject an unsupported member anywhere in that declaration, even if the record names a supported profile. Also reject a record whose `eat_profile` is outside the declared set.

A successful verification result records both the verified `profile` and the complete `accepted_profiles` set configured at verification time. Retaining only the record's profile loses which other profiles the verifier claimed to support. These fields belong to the verifier's result; they do not alter the signed record.

The current SDK accepts only `tag:agentrust-io.com,2026:trace-v0.2` and rejects the superseded v0.1 identifier. `verify_record` enforces these checks and returns `result.profile` and `result.accepted_profiles`. Obligations 1 and 4 of [#116](https://github.com/agentrust-io/trace-spec/issues/116), emitter version declarations and downgrade disclosure, remain deferred.

### Step 5: Appraise the claims

To appraise is to check each claim against outside evidence, instead of taking the record's word for it. Resolve and verify the evidence your policy requires: hardware reports, expected measurements, policy and transcript artifacts, build provenance, revocation state, and transparency proofs. The record's `appraisal.status` is itself a signed claim, not an independent appraisal performed by `verify_record`.

`verify_record` rejects a signed `appraisal.platform_measurement.measurement` that differs from `runtime.measurement`. This checks that the appraisal claim is about this record; it does not independently appraise the platform evidence.

| Claimed status    | Interpretation                                                                               |
| ----------------- | -------------------------------------------------------------------------------------------- |
| `affirming`       | The issuer reports a successful appraisal; verify its authority, evidence, scope, and policy |
| `warning`         | The issuer reports conditions that need recipient policy handling                            |
| `contraindicated` | The issuer reports failed appraisal                                                          |
| `none`            | No appraisal is claimed                                                                      |

The recipient decides whether the checks performed satisfy the operation's requirements. A non-software platform name or `affirming` string alone is insufficient.

### Resolving cited objects

Some fields in a record are links to documents kept elsewhere, such as the policy, the expected hardware values and the model's bill of materials. `verify_record` can try to fetch each one with a function you supply and report whether it got the bytes, but it never treats a fetched document as proof that the document was in force.

Technical detail: the `citation_resolver` contract

A record cites objects it does not carry: `appraisal.policy_ref`, `runtime.rim_uri` and `model.aibom_uri` are URIs, and the schema checks only that each parses as one. Whether the object behind a URI can still be obtained is a fact about the world at verification time, so `verify_record` records it rather than assuming it. Pass `citation_resolver`, a function from URI to bytes that you supply, and the result's `citations` field reports one row per surface: `resolved`, with the SHA-256 over exactly the bytes the resolver returned and their count; `unresolvable`, with the cause and the exception's class name when the resolver raised or the returned value's type name when it returned something other than bytes; or `not_attempted`, when no resolver was supplied, the record does not carry the field, or the surface is deferred. The resolver is called only after the signature verifies and after every check that can raise, so a record that fails verification drives no resolution. `transparency` is deferred: its resolution is coordinated in [agentrust-io/trace-tests#92](https://github.com/agentrust-io/trace-tests/issues/92) and stays with the open question in section 7 of the specification.

Three things this does not do. It does not read `references[]`: [§3.1.2](https://trace.agentrust-io.com/spec/trace-v0.2/index.md) rule 3 says a verifier MUST NOT reject a record because an entry in `references` cannot be resolved, and MUST NOT treat a resolved reference as attested evidence; the block is a pointer this check does not follow. It does not take the resolver from the record: a record that names its own checker can name one that agrees with it, so the resolver is yours or there is none. And it does not appraise: `resolved` says bytes were produced and hashed, not that the object was in force or that it binds the record, and no row changes the revocation outcome, the thumbprint, or whether verification raises. Which `appraisal.status` an unresolvable citation carries is the question [#190](https://github.com/agentrust-io/trace-spec/issues/190) holds open, alongside the revocation outcomes in the section below. [`examples/citation-resolution/`](https://github.com/agentrust-io/trace-spec/tree/main/examples/citation-resolution/) carries the conformance vectors, with the cited bytes in hand so every vector is offline.

## Checking revocation status

A key is revoked when its owner declares it can no longer be trusted, for example because it was stolen. A signature check cannot see that by itself, so a verifier also needs a revocation list, a live lookup, or a signed bundle of revocation statements it downloaded earlier.

Signature verification alone cannot discover a later key revocation. Offline appraisal requires cached revocation evidence as well as the record and trusted key. Report which evidence was checked and whether it remains current.

[§3.2.3 of the spec](https://trace.agentrust-io.com/spec/trace-v0.2/index.md) closes that gap without giving up offline verification. Two things are worth knowing before reading the code below.

**The boundary is a log entry ID, not a time.** The intuitive rule is to reject a record from a revoked key when its `iat` falls after the compromise. A compromised record-signing key also signs `iat`, so whoever holds it backdates the record and the rule passes. §3.2.3 anchors to the SCITT inclusion entry ID instead, because entry IDs are monotonic and bound to the Merkle structure, so ordering survives the compromise of the signing key in a way a timestamp does not. In §3.2.3's words, a record from a revoked key is valid *"if and only if its SCITT inclusion entry ID is less than or equal to `last_valid_entry_id`"*, on the log named in the statement.

**Offline is a state you report, not a check you skip.** Revocation statements are anchored in the same transparency log as the records they govern, and verifiers cache a signed bundle carrying `valid_until`. A verifier offline says what it checked against, "verified against revocation bundle valid at T", rather than reporting an affirming appraisal it did not earn. §3.2.3 states that an expired bundle *"MUST report the record as unverified for revocation rather than as verified"*, and that a verifier with no bundle *"MUST report that it performed no revocation check"*.

A record with no usable inclusion entry ID has no anchor to place it before or after the compromise, so §3.2.3 falls back to binary revocation for it: *"a verifier MUST reject every record signed by the revoked key"*. That fallback is what `verify_record()` implements for both the store and the bundle, and it is the correct behaviour for deployments carrying no receipts.

`verify_record()` takes a `revocation` store to do this. Pass a container of revoked identifiers, or a callable that performs a live lookup:

```
from agentrust_trace import jwk_thumbprint, verify_record

# A revocation list the caller already holds.
verify_record(record, trusted_jwk, revocation={"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"})

# Or a live CRL / status endpoint / SCITT lookup.
def is_revoked(key_id: str) -> bool:
    return httpx.get(f"https://crl.example.org/keys/{key_id}").json()["revoked"]

verify_record(record, trusted_jwk, revocation=is_revoked)
```

Keys are identified by their RFC 7638 JWK Thumbprint (`jwk_thumbprint(jwk)`) or by `kid`; a match on either rejects the record. The check reads the **trusted** key, not `record["cnf"]["jwk"]`: the embedded key is attacker-controlled until the signature verifies, so keying the lookup on it would let a revoked issuer present an unlisted thumbprint.

Both failure modes raise `ValueError`, including a store that cannot answer:

| Outcome                               | Result                                                                                                                |
| ------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| Key listed as revoked                 | Rejected                                                                                                              |
| Store raises (endpoint down, timeout) | Rejected; an unavailable source is not evidence a key is unrevoked                                                    |
| Key absent from the store             | Verification continues; the result reports `verified` with `source: "store"` and no horizon, because a store has none |
| No `revocation` passed and no bundle  | Verification continues; the result reports `no_check_performed`                                                       |

The last row is the honest default. Omitting the store is a legitimate mode, since air-gapped audit of archived records has no other option, but the result means "this record was validly signed by this key", not "this key is still trusted", and the result says so rather than leaving it implied.

`verify_record()` can also read a signed revocation bundle, a file of revocation statements you download ahead of time so you can check revocation while offline.

Technical detail: revocation bundles

`verify_record()` also consumes the bundle format §3.2.3 publishes. Pass `revocation_bundle`, a `TraceRevocationBundle/1.0` object, and `trusted_bundle_keys`, the JWKs whose signatures the caller accepts on a bundle:

```
result = verify_record(
    record, trusted_jwk,
    revocation_bundle=bundle, trusted_bundle_keys=[bundle_signer_jwk],
    max_bundle_age_seconds=86400, now=verification_time,
)
result.revocation.outcome    # "verified" | "unverified_for_revocation" | "no_check_performed"
result.revocation.cause      # why a supplied bundle could not ground "verified", or None
result.revocation.evidence   # what a second verifier needs to reach the same outcome
```

The three outcomes are §3.2.3's own words, and none of them is an appraisal: where a verifier records an unresolvable check in the record itself is the question [#190](https://github.com/agentrust-io/trace-spec/issues/190) holds open. A bundle is evidence only while both age bounds hold, the issuer's `valid_until` and the caller's `max_bundle_age_seconds` measured from `issued_at`; the tighter bound governs, and an expired outcome names which one tripped. `now` pins the verification moment so the outcome reproduces from retained facts. A bundle that is malformed, signed by a key not in `trusted_bundle_keys`, signed with an algorithm this build cannot verify, dated in the future, or expired under either bound yields `unverified_for_revocation` with the cause named; it does not raise, because inability to check is not evidence of a defect. A statement on the bundle's log naming the trusted key raises, under the fallback above, and it is read before the time checks: the bounds say what the bundle's silence is worth, and an authenticated statement has no expiry of its own. [`examples/revocation-bundle/`](https://github.com/agentrust-io/trace-spec/tree/main/examples/revocation-bundle/) carries the conformance vectors.

What neither path does yet is entry-ID-scoped revocation. Both answer "is this key revoked", which is the §3.2.3 fallback, so a key revoked after a long run of legitimate records currently invalidates all of them rather than the ones logged after `last_valid_entry_id`. Carrying the entry ID through `verify_record()` is implementation work tracked in the issue that produced §3.2.3. The bundle path also verifies the bundle signature only, not each statement's own signature against the §3.2.1 hierarchy; that check needs the hierarchy, and it is stated here rather than implied.

## Verifying hardware-rooted records

A hardware-rooted record carries a signed report from the processor it ran on. Checking it means confirming the report is genuine, recent, describes the software you expected, and is tied to the key that signed the record.

Hardware appraisal supports Level 1; Level 2 adds transparency anchoring. Verify the report or quote signature and accepted trust chain, its freshness and platform policy, the independently approved measurement, and its binding to the record-signing key. The producing profile defines that binding.

`verify_record` does not perform these hardware checks. Comparing a record's digest to an unauthenticated reference or reading `affirming` is not a substitute. See [attestation platforms](https://trace.agentrust-io.com/docs/platforms/index.md) and the producing runtime's verifier.

## Verifying build provenance depth

Build provenance is the record of how a piece of software was built and from what inputs. Depth says how far back the check went: `surface` checks only the finished file, `builder` also checks the build service's signed statement, and `transitive` also checks every input that went into the build. A verifier writes down the depth it really reached; when evidence is missing it may stop at a lower depth, but when evidence shows the record is wrong, the check fails.

The normative rules are defined by [§3.3.1 of the specification](https://trace.agentrust-io.com/spec/trace-v0.2/index.md). `build_provenance.provenance_depth` declares how far down the supply chain the issuer claims to have walked. A verifier records what it actually checked in `appraisal.provenance_depth_verified`, which is a statement about the verifier, not about the record.

| Claimed depth         | Verifier checks                                                                                                                                                                                                               | May downgrade to, evidence does not resolve                                                                                             | Fails, evidence resolves and contradicts                                                                                |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `surface` (or absent) | Confirm `digest` matches the workload artifact and `builder` resolves to the configured trusted-builder set.                                                                                                                  | Already the floor.                                                                                                                      | `digest` does not match the artifact the verifier independently holds, or `builder` is outside the trusted-builder set. |
| `builder`             | All of surface, plus fetch `provenance_uri`, verify the SLSA attestation signature, check the attestation `subject` matches `digest`, and check the attestation `builder.id` matches `builder`.                               | `surface`, when `provenance_uri` is absent or unreachable, or its signature does not resolve.                                           | The attestation resolves and its `subject` does not match `digest`, or its `builder.id` does not match `builder`.       |
| `transitive`          | All of builder, plus enumerate the SLSA `materials` / `resolvedDependencies` and confirm every entry has a verifiable publisher attestation (npm OIDC, PyPI Trusted Publisher, Sigstore Rekor entry, or platform equivalent). | `builder`, when an input carries no publisher attestation or the attestation declares no inputs at all; or `surface` per the row above. | An input's publisher attestation resolves and was signed under an issuer outside the configured trusted set.            |

The two right-hand columns are disjoint, and which one applies turns on whether the evidence resolved, not on how serious the finding is.

**Evidence that does not resolve** leaves a check unrun. The verifier may stop at the depth below, then records that lower depth in `appraisal.provenance_depth_verified`, and does not report the missing evidence as a failure of the record. A record is not defective because someone else's transparency log is unreachable, and a verifier that rejects on this is failing records for the weather.

**Evidence that resolves and contradicts the record** fails the appraisal. A verifier does not downgrade to escape it. Downgrading there would record a narrower claim that is true while suppressing a wider one that is false: the record would pass as `builder` on evidence that positively refutes it at `transitive`, and the appraisal would say nothing about why.

A verifier does not record `provenance_depth_verified` at a depth higher than it executed. Downgrading is how a verifier stays honest when evidence does not resolve; claiming depth it did not run is what the field exists to prevent. This last rule cannot be expressed in JSON Schema: the record is byte-identical whether the verifier walked the chain or merely says it did. The conformance vectors in [`examples/build-provenance-depth/`](https://github.com/agentrust-io/trace-spec/tree/main/examples/build-provenance-depth) hold it instead, against a verifier's own output, and encode the split above vector by vector.

Records that omit `provenance_depth` are treated as `surface`. This keeps every record issued before this field existed valid and correctly interpreted.

### Profile floors

Deployment profiles select the minimum acceptable verified depth. Every floor below is a choice this specification makes for deployments that describe themselves as operating under the named regime, rather than a requirement derived from that regime. Neither regulation discussed in the next section requires a verification depth at all.

| Profile                                            | Floor                                                                     |
| -------------------------------------------------- | ------------------------------------------------------------------------- |
| Default, SLSA L0 to L1                             | `surface`                                                                 |
| SLSA L2 and above                                  | `builder`                                                                 |
| FIPS-aligned, EU AI Act Article 6 high-risk, HIPAA | `transitive`                                                              |
| cMCP reference profile                             | `builder`, with `transitive` recommended where ecosystem coverage permits |

A verifier whose configured floor is not met by `provenance_depth_verified` sets `appraisal.status` to `contraindicated`.

### Regulatory context for the profile floors (informative)

The floors above name the EU AI Act. This section records what that Regulation actually requires, together with the Cyber Resilience Act, which is the instrument most often reached for in its place. Verification at any depth is not evidence of compliance with either of them, and neither is a floor that is met.

In short, neither the EU AI Act nor the Cyber Resilience Act requires a verification depth, and meeting a floor here is not evidence of compliance with either.

Technical detail: what the two Regulations say, article by article

**Regulation (EU) 2024/1689.** Annex IV is the technical documentation schedule whose elements Article 11(1) requires the technical documentation to contain at a minimum. It is not a classification annex, since high-risk classification runs through Article 6 with Annexes I and III, and neither Article 11 nor Annex IV imposes a verification obligation of the kind `provenance_depth_verified` records. Article 12 does not impose one either, since it requires that a high-risk system technically allow the automatic recording of events over its lifetime, which is a capability requirement about logging rather than a statement about provenance or build inputs. Two adjacent provisions are sometimes read as supplying one, and neither does. Article 25(4), as amended by Regulation (EU) 2026/1744, requires the provider of a high-risk AI system and a third party supplying an AI system, AI model, tools, services, components or processes used or integrated in it to specify by written agreement the information, capabilities, technical access and other assistance the provider needs, and it does not apply to third parties making tools, services, processes or components other than general-purpose AI models publicly available under a free and open-source licence. Article 15(5) requires technical solutions addressing, where appropriate, data poisoning, model poisoning, adversarial examples, confidentiality attacks and model flaws, which is stated as an outcome rather than as a depth of supply-chain verification. Articles 11, 12, 15 and 25 sit in Sections 2 and 3 of Chapter III, whose application Regulation (EU) 2026/1744 moved to 2 December 2027 for systems high-risk under Article 6(2) and Annex III, and to 2 August 2028 for systems high-risk under Article 6(1) and Annex I. Article 111(2), as replaced by the same Regulation, applies the AI Act to operators of high-risk systems, other than the systems referred to in Article 111(1), that have been placed on the market or put into service before that date of application, only if, as from that date, those systems are subject to significant changes in their designs, and in any case requires providers and deployers of high-risk systems intended to be used by public authorities to take the necessary steps to comply by 2 August 2030. The reading that one unit lawfully placed on the market or put into service carries the other units of the same type and model is recital 39 of Regulation (EU) 2026/1744 rather than operative text.

**Regulation (EU) 2024/2847.** Annex I Part II point 1 requires manufacturers to identify and document vulnerabilities and components, including by drawing up a software bill of materials in a commonly used and machine-readable format covering at the very least the top-level dependencies of the product. That is a component inventory obligation, so it does not by itself establish `builder` or `transitive` verification, both of which are claims about provenance rather than about composition. Its Annex I obligations apply from 11 December 2027, with the reporting obligations in Article 14 applying from 11 September 2026.

### Why depth is recorded rather than assumed

A SLSA attestation produced by a trusted builder is signature-valid even when a maintainer's CI token has been stolen and used to publish a poisoned build input. Surface verification accepts that record. Transitive verification rejects it, because the poisoned input's publisher attestation does not chain back to the legitimate maintainer. Without a recorded depth, two conformant verifiers reach opposite conclusions on the same record and neither says why, which is the federation gap [section 1](https://trace.agentrust-io.com/spec/trace-v0.2/index.md) names.

That case is a failure and not a downgrade, and it is the sharpest reason the two are kept apart. The poisoned input's attestation resolved: the verifier holds it and can see the issuer is outside the trusted set. A verifier permitted to call that "transitive coverage unavailable" would record `builder`, accept, and report exactly what a verifier that never looked reports: which would make the depth field cover for the attack it was added to expose.

### `transitive` is a floor on effort, not a comparable claim

Until evidence resolution is standardized, two verifiers can both honestly record `transitive` over different material sets. Nothing above specifies which inputs must be enumerated or where a publisher attestation must be looked up, so the value states how far a verifier walked, not what ground it covered. `builder` has no such gap, because `provenance_uri` names its own evidence. A consumer comparing `transitive` across verifiers is therefore comparing effort; it does not license the inference that the same dependencies were checked. Specifying a transitive coverage URI is left to a follow-up.

[Build provenance depth](https://trace.agentrust-io.com/docs/build-provenance-depth/index.md) is the informative companion to this section: it states what each depth does not assure.

## CLI verification

The reference SDK exposes a Python API; it does not install an `agentrust-trace` command. Follow the [complete verification script](https://trace.agentrust-io.com/docs/tutorials/verifying-a-trust-record/index.md) to load a saved record and independently trusted public key. Hardware appraisal requires a provider-specific verifier and evidence inputs.

## SCITT-anchored records

SCITT is an IETF design for append-only transparency logs. A record anchored there has been added to a public list that cannot be quietly edited, and the log returns a receipt proving it.

A `transparency` URI names a claimed log entry. It does not establish inclusion by itself. Retrieve the receipt, verify its binding to the record, and verify the inclusion proof against an independently trusted log or checkpoint. See [anchoring to the registry](https://trace.agentrust-io.com/docs/tutorials/anchoring-to-the-registry/index.md) for the reference format and sequence.

An authenticated inclusion proof establishes inclusion under that checkpoint. It does not establish the truth of the record's claims, complete logging, or future log availability.

To check a record after its freshness window has passed, the anchor's time can bound a separate, historical replay of the freshness comparison; see [Verifying a record after the freshness window](https://trace.agentrust-io.com/docs/verifying-after-the-freshness-window/index.md).

## Action receipts and embodied workflows

An action receipt is a small signed note about one action, such as a robot controller accepting or refusing a command. "Embodied" means an agent that acts in the physical world.

Some deployments attach per-action receipts below the session layer. For example, an embodied-agent controller can sign a receipt that says a specific call was accepted, rejected, aborted, or handed off to another authority. These receipts extend the audit chain; they do not replace Trust Record verification.

Keep the verification results separate:

| Evidence layer           | What to verify                                                                                       | What not to infer                                                                 |
| ------------------------ | ---------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| Session evidence         | TRACE signature, freshness, policy hash, runtime measurement, transcript hash                        | Complete physical-world state                                                     |
| Action issuance evidence | Canonical action digest, receipt signature, trusted issuer key, session or call binding, chain order | Successful physical completion                                                    |
| Outcome evidence         | Controller or monitor decision carried by the receipt payload                                        | Functional-safety certification unless the issuer and profile explicitly claim it |

For action receipts, a verifier should distinguish six common outcomes:

| Outcome                    | Meaning                                                                                                                                                                                                                                                                                                |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `receipt_valid_accepted`   | The receipt is well-formed, trusted, bound to the call, and reports acceptance.                                                                                                                                                                                                                        |
| `receipt_valid_rejected`   | The receipt is well-formed, trusted, bound to the call, and reports controller or policy rejection. This is valid negative evidence.                                                                                                                                                                   |
| `receipt_missing_required` | The profile required a receipt, and none was present for the consequential action, with no valid `GapDisclosure` occupying its position in the chain. Silent absence, treated as presumptively adversarial (spec section 3.3.4).                                                                       |
| `receipt_gap_disclosed`    | Required receipts are absent, and a valid `GapDisclosure` occupies their position in the chain: the emitter reported the loss and sealed the report into the chain. Emitter-attested negative evidence, distinct from silence; whether it is accepted is a verifier policy input (spec section 3.3.4). |
| `receipt_invalid`          | The receipt is present but fails signature, digest, freshness, ordering, or call-binding checks against a key the verifier holds.                                                                                                                                                                      |
| `receipt_unverified`       | The receipt names an issuer key the verifier has not pinned, and nothing else failed. Per section 3.3.2 of the spec this is unverified, not invalid: the receipt confers no trust and proves no wrongdoing, surfaced with an advisory rather than a failure.                                           |

The key boundary is that a valid rejection is not malformed evidence. It is evidence that the downstream authority declined the action. A valid acceptance also remains action-level evidence; it does not prove the requested physical or business outcome completed unless a stricter profile defines and trusts that external outcome claim.

## What verification proves

| Claim verified                                 | What it means                                                                                      |
| ---------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| Signature valid against a trusted key          | That key signed the authenticated record bytes                                                     |
| Independently appraised hardware/key binding   | The accepted evidence binds this key to the environment under the producing profile                |
| Policy artifact matches its hash               | The supplied artifact matches the signed commitment; execution needs separate evidence             |
| Transcript artifact matches its hash           | The supplied transcript matches the commitment; completeness is not established by the hash alone  |
| Receipt valid against a trusted log/checkpoint | The bound record was included under that checkpoint; availability and completeness remain separate |

## What verification does NOT prove

Verification establishes the checks actually performed against the supplied evidence and trust inputs. It does not:

- Prove the signing key is still trusted; offline verification cannot prove non-revocation, so pass a `revocation` store
- Prove the agent's internal reasoning was sound
- Prove the policy was correctly authored for the intent
- Prove tool call *contents* (only the hash of the transcript is in v0.1)
- Prove how the artifact was built past the depth recorded in `appraisal.provenance_depth_verified`; [Build provenance depth](https://trace.agentrust-io.com/docs/build-provenance-depth/index.md) states what each stopping point leaves unknown
- Prove physical completion or functional-safety compliance for externally consequential actions
- Replace ongoing monitoring

See [Limitations](https://trace.agentrust-io.com/LIMITATIONS/index.md) for the full list.
