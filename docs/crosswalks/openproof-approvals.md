# OpenProof Approvals Cross-walk

OpenProof records what a document owner approved for an AI agent to change, and the receipt its receiver signs when the change is applied. This page shows how an OpenProof approval links to the TRACE record of the agent run that acted under it, so a reader can find the approval, check who signed it, and check what was executed under it. Neither specification changes.

> **Non-normative.** This document is informative only. Nothing here changes TRACE v0.2 schema fields, wire formats, required claims, or conformance requirements. "TRACE" means the Trust Record defined in [`spec/trace-v0.2.md`](../../spec/trace-v0.2.md). "OpenProof" means [antagoninc/openproof](https://github.com/antagoninc/openproof) at commit `d85c24a`, version 0.9.0 of its `openproof-witness` binary.

---

## Purpose

An agent that changes a document under an owner's approval produces two records. OpenProof holds the approval and what the receiver did with it. TRACE holds what ran, where, and under which policy. A relying party reading the Trust Record needs to find the approval and check it.

TRACE already has the slot. The `references` block (spec section 3.1.2) registers `rel: "approval-outcome"` for "an attributable human approval attached to a step-up or defer decision". This cross-walk shows an OpenProof approval filling it, as [`chap-review-decisions.md`](chap-review-decisions.md) does for a CHAP decision.

### Why `approval-outcome` and not `authorized-intent`

An OpenProof approval is decided before the receiver applies the change. On timing alone it could also be read as `authorized-intent`, "an authorization decided before execution". The registry separates the two by the question each answers: `authorized-intent` covers what was asked, and `approval-outcome` covers who approved. An OpenProof approval answers the second question. It does not state what an agent may do. It is the owner's decision on one change that already exists: the exact content by its hash, for one document at one version, in a window of at most ten minutes. The receiver applies a change only under a matching approval, so each change waits for that decision. That wait is the step-up, and the approval is its outcome. Where the trust names a passkey, an approval that the receiver applies at or after the passkey's `from_sequence` carries the owner's signature over the approval digest, made with user verification. An approval applied before `from_sequence` carries none. The CHAP mapping has the same shape: a draft waits in review, and `decide.approve` releases it.

Two limits on that reading. Without a passkey in the trust, and for an approval applied before the passkey's `from_sequence`, the approval is attributable to the authority key and to no act of a person, so the reference then shows less than the name `approval-outcome` suggests. And the wait is the OpenProof receiver's rule, outside the Trust Record: no record in these fixtures carries a TRACE policy decision of `step_up` or `defer`.

## What an OpenProof approval is

OpenProof has four roles: an owner who approves, an authority key that signs approvals, a receiver that applies changes, and a witness that keeps an ordered history of the receiver's receipts. A root key signs a *trust* object that names the authority, receiver and witness keys and, when one is set up, the owner's passkey.

- **Approval.** A signed object that names the document, the expected current version, the SHA-256 of the exact new content, the receiver, a validity window and a nonce. The authority key signs it with Ed25519.
- **Request.** What the receiver is given: the signed approval, the exact content, and, when the trust names a passkey, the owner's WebAuthn assertion over the approval digest.
- **Receipt.** What the receiver signs when it applies a change. It names the approval digest, the document, the new version, the content hash and its own sequence number.
- **Checkpoint.** What the witness signs over the receiver's history: the receiver, the count of receipts and the head hash.

OpenProof signs every object with Ed25519 over its own canonical binary form, OPEC-1, behind a domain-separation prefix such as `OpenProof/v1/document-approval/1`. The *approval digest* is the SHA-256 of those signing bytes.

## Field mapping

| TRACE `references` field | Value for an OpenProof approval | Notes |
|---|---|---|
| `rel` | `approval-outcome` | Registered value. Do not use an OpenProof-specific `rel`; the producer belongs in `resolver`. |
| `id` | `openproof/approval/<approval digest>` | Derived from the approval's own signing bytes. Step 4 below rejects an entry filed under the id of a different approval. |
| `resolver` | the owner's evidence store, as a URI | The party obliged to keep the entry resolvable. |
| `retention` | the store's retention undertaking | Optional. Nothing in either specification enforces it. |
| `digest` | `sha256:` over the RFC 8785 form of the request | The request is the signed approval, the exact content and, when there is one, the owner's assertion, so the digest covers all of them. |

OpenProof itself defines the approval, request, receipt, checkpoint and trust. How a resolver stores them for lookup by `id` is not defined by OpenProof: the fixtures use one JSON object per store, holding the signed trust and, per `id`, the request, the receipt and the checkpoint. Treat that layout as this cross-walk's, not as an OpenProof format.

## Canonicalization

Two canonical forms are in play, and they do different jobs. OPEC-1 is what OpenProof signs, and the `id` is derived from it. RFC 8785 is what the TRACE `digest` covers, computed over the request as stored. The producer and the fixture test both compute it with the `rfc8785` package, so these fixtures measure no agreement between two RFC 8785 implementations, unlike the CHAP fixtures. Every number in the requests here is a non-negative integer below 2^53, and every string is ASCII; the fixture test checks the numbers. A producer whose approved content is non-ASCII text depends on its RFC 8785 implementation agreeing with the verifier's on that text.

## Verifier obligations for this profile

Given a Trust Record, access to the store named in `resolver`, and an OpenProof root key obtained separately from that store:

1. Verify the Trust Record as usual. This step does not touch the reference, and an unresolvable reference is not a reason to reject the record (section 3.1.2, rule 3).
2. Resolve `id` to an entry. If there is none, report the approval as unconfirmed.
3. Recompute the RFC 8785 SHA-256 of the entry's request and compare it with `digest`. A mismatch means the store no longer holds what the record pointed at.
4. Verify the trust under the root key, which must be none of the keys the trust names. In this step and the next two, to verify a signed object is to do what OpenProof does, which is more than checking the signature: see [A signed object as OpenProof accepts it](#a-signed-object-as-openproof-accepts-it). Then check that `id` is the approval digest, that the approval is signed by an authority the trust names and has not revoked, that the content is from 1 to 8192 bytes and hashes to the approved `content_sha256`, and that the approval names the trust's receiver. Then apply OpenProof's owner-passkey rule, which depends on where the request sits in the receiver's history:
    - The trust names a passkey, and the entry's receipt has a sequence number at or after the passkey's `from_sequence`. The receipt is one that OpenProof accepts from the trust's receiver, by every rule of its `validate`, and that names this approval. The request must carry an assertion: a WebAuthn ES256 signature over the approval digest, made with user presence and user verification, for that passkey's relying party and origin.
    - The sequence number of such a receipt is before `from_sequence`, or the trust names no passkey. The request must carry no assertion.
    - The entry has no receipt, or has one that OpenProof would not accept from the receiver, or has one that names another approval. Nothing then places the request in the history. If the trust names a passkey, an assertion is required, because the receiver admits a new request under a passkey only with one. This is stricter than OpenProof for one input: an approval from before the passkey that was never executed is reported as not attributable.
5. If the entry has a receipt, verify it under the trust's receiver key and check that it names this approval, this document, the next version and the same content hash. No receipt means approved but not executed, and the verifier stops here.
6. Only if the entry has a receipt: verify the checkpoint under the trust's witness key, and check that it names the same receiver, that its count equals the receipt's sequence number, and that its head is the SHA-256 of the receipt's signing bytes. This profile keeps with each entry the checkpoint the witness signed at that receipt. A later checkpoint cannot be tied to the receipt without the receipts between them, so this profile reports it as not witnessed.

### What the fixture test shows

Steps 2, 3 and 4 each have a committed fixture that fails exactly that step: `04`, `02` and `05`. Case `03` takes the no-receipt branch of step 5, where step 6 does not run.

The fixture test gives each of its 78 comparisons a name. It rebuilds case `01` under keys it generates at run time, makes one change and signs again: 130 single defects, each reported with the verdict of its step. For each defect it records which comparisons fail and expects only the one named for it. It then turns off that comparison, leaves the others on, and expects the defect to pass. So each comparison is seen to fail, and seen to be the one that catches its defect. Six comparisons are not among the single defects, and are shown another way. Four of them decide whether a receipt places a request in the history: three rules of the receipt's `validate`, and the rule that the receipt names this approval. The test shows them with a request from before the passkey, which carries no assertion: with a receipt that OpenProof refuses, or a receipt for another approval, the approval is reported as not attributable, and with that one comparison off it is reported as attributable and step 5 refuses the receipt. Two comparisons fail in those cases, the one named and then the need for an assertion, so they are not single defects. The other two have no defect that only they catch: the 80-byte limit on the assertion signature (see below), and the rule that a receipt's `approval_sha256` is a hash, because a value that is not a hash cannot equal this approval's digest. Four more rebuilt histories are ones OpenProof accepts at the edge of the passkey rule: an assertion at `from_sequence` and after it, none before it, and none when the trust names no passkey. Six kinds of malformed client data fail in the parse, before any named comparison, and so do seven numbers that are out of range (see below).

These tests run the Python in the fixture test, which the author of this cross-walk wrote. They do not run OpenProof's Rust or Go verifier, which this repository does not hold. They show that the test's checks do what this page says. That the test agrees with OpenProof rests on a reading of `passkey.rs`, `verifier.rs` and the two `lib.rs` files at the pinned commit, and on the five committed cases, whose OpenProof objects came from the OpenProof binary. The separate opt-in comparison described below adds a pinned Go history-verifier run for cases 01 and 02 only; cases 03 to 05 have no complete history for that API.

### The passkey assertion as stored

The assertion check follows `verify_assertion` in OpenProof's `passkey.rs`:

- The assertion has exactly three fields. Each is base64url with no padding and no unused bit set in its last character.
- The authenticator data is at most 1024 bytes, the client data at most 2048, and the signature at most 80.
- The client data is UTF-8 JSON holding one object. A top-level member that appears twice is refused, because a parser that keeps the last value reads different client data from a parser that keeps the first.
- The type is `webauthn.get`, the challenge is the approval digest, the origin is the trust's, and `crossOrigin` is absent or false.
- The authenticator data is at least 37 bytes, opens with the SHA-256 of the relying party id, and has the user-present and user-verified flags set.

One thing here is stricter than OpenProof: client data nested more than 8 levels deep is refused, where OpenProof's JSON parser has a limit of 128. Python's parser has no limit that matters at this size, so the lower one is there to keep depth from making this check accept client data OpenProof refuses. For the same reason a string holding half of a surrogate pair is refused: OpenProof's parser refuses it, and Python's alone would not. So is a number that is too large: OpenProof's parser refuses a number that is infinite as a 64-bit float, such as `1e400` or a whole number of 400 digits, where Python's reads the first as infinity and the second exactly. The test refuses a number from 1e308 up in size. That is a little below the largest 64-bit float, so that rounding at the edge cannot make this check accept what OpenProof refuses, and it is stricter than OpenProof in that narrow band. A rule reads no number in the client data, so this matters only for a member that no rule reads.

Each of the three size limits is a comparison of its own. Two of them have a single defect. The third cannot: a P-256 signature in DER is at most 72 bytes, and both OpenProof and the test refuse any other encoding, so nothing longer than 80 bytes passes with the limit off. The test shows that limit by the name of the comparison that refuses: the owner's signature followed by zero bytes passes the limit at 80 bytes and fails as a signature, and at 81 bytes the limit refuses it. An empty field is shown the same way.

### A signed object as OpenProof accepts it

OpenProof does not accept an object on its signature alone. Its `verify_signature` takes an object that came through a typed parse, runs the object's `validate`, and only then checks the signature. So a receipt at sequence 0 with a correct receiver signature is not a receipt to OpenProof. The fixture test applies those rules, as read from the source at the pinned commit, to the trust, the approval, the receipt and the checkpoint:

- **The parse.** Each object has exactly the members of its Rust struct, each of its JSON type, and every number is an unsigned 64-bit integer. An optional member is absent or an object, never `null`. The store is read with a parser that refuses an object that names a member twice.
- **The signature and the key.** A signature is 64 bytes and a key 32 bytes, each in lowercase hex. The key names a curve point, and not one of small order. The R of the signature is not of small order either. These two rules are what ed25519-dalek's `verify_strict` and OpenProof's `public_key` add to the Ed25519 check of the `cryptography` package, which accepts both at the version this repository pins. OpenProof's Python reference adds the same two checks to that package.
- **The trust.** The version is `openproof-witness/1`. The epoch is from 1 to 2^63 - 1. Each of the two authority lists has at most 64 keys, none twice, and does not hold the current authority. No listed key is the receiver's or the witness's. The authority, the receiver and the witness are three different keys.
- **The passkey in the trust.** The key is an uncompressed P-256 point in lowercase hex. The origin is exactly `http://localhost:PORT` or `https://HOST[:PORT]`, and its host is the relying party id or a name under it. `from_sequence` is from 1 to 2^63 - 1.
- **The approval.** The version. A document name of 1 to 80 ASCII letters, digits, hyphens and underscores. A nonce of 32 bytes in lowercase hex. A window that does not end before it starts and is at most 600 seconds long.
- **The receipt.** The version. The kind `update`, with a document name by the approval's rule, a document version that is not 0 and an empty reason. A sequence number that is not 0. A previous hash, an approval digest and a content hash, each 32 bytes in lowercase hex.
- **The checkpoint.** The version.

Some rules of `validate` have no comparison of their own, because a comparison of steps 3 to 6 leaves no value that breaks them. The approval's `content_sha256` and the checkpoint's head must each equal a digest the verifier computes. The approval's receiver and authority and the checkpoint's receiver must each equal a key of the trust. A relying party id that is not a DNS name has no exact origin inside it. The test shows each of these refused, with the comparison that refuses it.

The receipt is not handled that way. Step 5 requires its document, its version and its two digests to match the approval, and so refuses a receipt that breaks one of those rules. But step 4 reads the receipt's sequence number before step 5 runs. So every rule of the receipt's `validate` is compared when the receipt is first read, and a receipt that OpenProof refuses gives no sequence number.

Three places where this is not OpenProof's rule:

- OpenProof has a second kind of receipt, `gap`, which records a break in the history and names no approval. It is never the receipt of a request, and this profile refuses any kind but `update`.
- OpenProof accepts an `expected_version` below 2^63 - 1. The approval is under the record's RFC 8785 digest, which has no form for an integer above 2^53 - 1, so step 3 refuses a request from that value up. This is stricter than OpenProof.
- OpenProof refuses an input over 1 MiB and JSON nested more than 128 levels deep. The test has no such limits, and the committed stores are far below both.

The test also gives each member of each object a missing value and a value of another JSON type, 184 cases, and expects the parse of that object to be the one comparison that fails. Eleven more cases sit at the edge of a rule on the side OpenProof accepts, such as 64 listed authorities, a window of 600 seconds and content of 8192 bytes, and are confirmed.

## Boundary

Composed this way, a Trust Record and an OpenProof store establish that the record points at a specific request, that the request is unchanged, that a key the owner's root trusts signed the approval, that the owner's passkey signed its digest where OpenProof's rule requires that, and, when a receipt is present, that the receiver signed for executing that approval with that content. They do not establish:

- **That the approval was checked before the action ran.** A Trust Record is issued per execution, so it cannot carry a commitment someone needs to check beforehand (section 3.1.2). In OpenProof the receiver is the component that enforces the approval: it applies a change only under a matching approval and signs a receipt that names it. The record then points back at the approval the run acted under.
- **That nothing else executed.** A receipt shows the receiver signed for this execution. That the receiver applies a change only for the exact content, version and receiver approved, once, before the approval expires, is OpenProof's guarantee G1, which holds under conditions its README states: a passkey on a key no host process can read, and a receiver under its own account. The fixtures meet neither condition (see the last bullet), and they do not exercise the refusal side. Case `03` is a second approval of the same version that the receiver refused because the first had executed, and all the store shows of it is the absence of a receipt.
- **That the witness's history is complete or unforked.** Step 6 shows that the witness key signed a checkpoint whose head is this receipt. It does not replay the receipts before it, and it does not compare the checkpoint with one the relying party pinned separately, as OpenProof's own assessment does. Detecting omission, reordering or a fork is OpenProof's separate Go verifier, run over an exported history. The verdict `approval-confirmed-and-executed` and the finding `witnessed` mean no more than step 6 checks.
- **That the approval was used inside its validity window, that the trust had not expired, or that the nonce was used once.** Step 4 checks that the window is well formed. Steps 4 and 5 do not compare a time with it or with the trust's expiry, and they do not replay the history. No step reads `observed_at`: OpenProof's assessment refuses a receipt observed after its checkpoint, and a checkpoint observed in the future, and step 6 does not.
- **Who the person is.** The passkey assertion shows the holder of an enrolled authenticator approved with user verification. Binding that authenticator to a named person is outside both specifications.
- **Independence of the roles.** The fixtures were produced with the receiver and witness on one computer under one host account, and the passkey is a software P-256 key standing in for a platform authenticator.

A resolved approval is not attested evidence in TRACE's sense, and it does not change whether the Trust Record verifies (section 3.1.2, rule 3).

## Conformance fixtures

Five records and two stores in [`examples/openproof-approval-outcome/`](https://github.com/agentrust-io/trace-spec/tree/main/examples/openproof-approval-outcome/): an approval executed and witnessed, the same approval altered in the store after the record was issued, an approval that was never executed, an unresolvable reference, and an approval signed by a key the owner's trust does not name. The approvals, receipt, checkpoint and trust come from the OpenProof binary, all but case `05`'s approval from one OpenProof home; the generator makes the Trust Records, the passkey assertions, the store layout and the altered store. [`tests/test_openproof_approval_outcome_fixtures.py`](https://github.com/agentrust-io/trace-spec/blob/main/tests/test_openproof_approval_outcome_fixtures.py) re-verifies them in CI with this repository's own dependencies, including OpenProof's Ed25519 signatures over OPEC-1 and the passkey assertions of cases `01` and `03`. The generator is [`integrations/trace/generate_examples.py`](https://github.com/antagoninc/openproof/blob/d85c24a1ec9228de7c4876904f260a0093312b70/integrations/trace/generate_examples.py) in the OpenProof repository, which needs the OpenProof binary and is not run here.

### Optional upstream comparison

The [fixture README](../../examples/openproof-approval-outcome/README.md#pinned-upstream-comparison-opt-in)
describes a separate pinned Go-verifier run. It compares full-history acceptance
for fixtures 01 and 02 and explicitly records fixtures 03 to 05 as not comparable
to that API. It does not turn the Python fixture suite into five upstream
verdicts, or establish independent trust/checkpoint anchoring.

## References

- TRACE v0.2 specification, section 3.1.2 (`references`): [`spec/trace-v0.2.md`](../../spec/trace-v0.2.md)
- OpenProof repository: <https://github.com/antagoninc/openproof>
- OpenProof guarantees G1 to G3 and their conditions: <https://github.com/antagoninc/openproof#what-openproof-guarantees>
- `verify_signature`, `signing_bytes`, `public_key` and the typed `parse`: <https://github.com/antagoninc/openproof/blob/d85c24a1ec9228de7c4876904f260a0093312b70/crates/openproof-core/src/lib.rs>
- OPEC-1 encoding, in OpenProof's Python reference: <https://github.com/antagoninc/openproof/blob/d85c24a1ec9228de7c4876904f260a0093312b70/reference/python/openproof_ref.py>
- Signing domains `document-approval/1`, `receiver-receipt/1` and `witness-checkpoint/1`, and each object's `validate`: <https://github.com/antagoninc/openproof/blob/d85c24a1ec9228de7c4876904f260a0093312b70/crates/openproof-witness/src/lib.rs>; `witness-trust/1`: <https://github.com/antagoninc/openproof/blob/d85c24a1ec9228de7c4876904f260a0093312b70/crates/openproof-witness/src/verifier.rs>
- Owner passkey and `from_sequence`: <https://github.com/antagoninc/openproof/blob/d85c24a1ec9228de7c4876904f260a0093312b70/crates/openproof-witness/src/passkey.rs>
- Web Authentication Level 2, assertion signature: <https://www.w3.org/TR/webauthn-2/#sctn-op-get-assertion>
- RFC 8785, JSON Canonicalization Scheme: <https://www.rfc-editor.org/rfc/rfc8785>
