# The `references` relation registry

A Trust Record can point at facts kept somewhere else, such as a human approval or a test result. Each pointer carries a label, `rel`, that says what kind of thing it points at. This page lists the agreed labels, what each one points at, and how to propose a new one. It is for people building tools that write or read these pointers.

Informative. The registered values of `references[].rel` (§3.1.2), what each one's
referenced object is, what a verifier may conclude from a resolved one, and how a name
is added.

## What registration does, and does not do

`rel` is open. The schema constrains it to a non-empty string, the reference model does
the same, and §3.1.2 calls its values a registry; an unregistered value validates, signs
and verifies. §3.1.1 closes the neighbouring `origin.kind` "because the value of the
field is that a verifier can key on it", and §3.1.2 deliberately does not say that of
`rel`.

A registered value adds one thing: a shared definition of the referenced object,
precise enough that two implementations resolve the same thing and compute the same
`digest` over it. What a verifier may conclude from a resolved reference is set by the
four rules of §3.1.2, which are normative and the same for every relation, registered or
not. Rule 3 is the one this document is bounded by:

> A verifier MUST NOT reject a record because an entry in `references` cannot be resolved, and MUST NOT treat a resolved reference as attested evidence. (§3.1.2, rule 3)

A registration cannot add to those rules; a proposal that needs to is a change to
§3.1.2.

What a registered value therefore cannot carry: a requirement on a verifier, an effect
on whether the record verifies, or a promotion of the target's content into evidence. A
proposal that needs any of those is a change to the normative text of §3.1.2 and follows
[CONTRIBUTING.md](../CONTRIBUTING.md#spec-changes-normative-text), sponsor included. The
two limits §3.1.2 states for the whole block hold for every entry here as well: a
reference cannot carry compliance evidence, and cannot carry a pre-execution commitment.

The registry is enforced without being normative:
`tests/test_references_block.py::test_the_registered_rel_values_stay_documented_in_all_three_places`
fails if `rel` is closed again, and if a registered value stops being named in the
schema description, in `docs/schema.md`, or in this document.

## Registered values

The seven labels agreed so far, what each one points at, and where it is defined:

| `rel` | Referenced object | Defined in | Example |
|---|---|---|---|
| `authorized-intent` | An authorization decided before execution, held in another system | §3.1.2; one mapping in [`crosswalks/nkemba-institutional-reconstruction.md`](crosswalks/nkemba-institutional-reconstruction.md) | [WCM renewal decision](../examples/wcm-renewal-decision/README.md) |
| `approval-outcome` | An attributable human approval attached to a step-up or defer decision | §3.1.2; the CHAP mapping in [`crosswalks/chap-review-decisions.md`](crosswalks/chap-review-decisions.md) | [`examples/chap-approval-outcome/`](../examples/chap-approval-outcome/) |
| `behavior-trace` | A behavioural record of what the agent did, of which this record is the environment evidence | §3.1.2; a draft format in [`rfcs/behavior-trace.md`](rfcs/behavior-trace.md), and the referenced object proposed in [`rfcs/behavior-trace-binding.md`](rfcs/behavior-trace-binding.md) | none committed |
| `condition-appraisal` | An independent check's finding on whether a stated condition is established by a stated subject | This document, below | [`examples/condition-appraisal/`](../examples/condition-appraisal/) |
| `observed-effect` | A signed record of the state change an observer outside the agent saw over one interval | This document, below | [`examples/observed-effect/`](../examples/observed-effect/) |
| `applicability-assessment` | An assessor's statement of whether a stated legal provision applies to a stated party, held in another system | This document, below | [`examples/applicability-assessment/`](../examples/applicability-assessment/) |
| `position-commitment` | A commitment to a position in an externally ordered sequence, taken before the digest of this record exists | This document, below | [`examples/position-commitment/`](../examples/position-commitment/) |

The first three were registered by the change that introduced the block (#197) and
their referenced objects are defined to the extent the documents cited define them.
Tightening one is a change to make here, on the same terms as adding a name.

## `condition-appraisal`

### Meaning

The record points at what an independent check found when it held a stated subject
against a stated condition. The check is anything whose finding a party is willing to
sign: a test suite run over a deliverable, a schema validation over a document, a
contract check over an interface, a reviewer's verdict over a change. The three values
registered before it cover what was asked (`authorized-intent`), who approved
(`approval-outcome`) and what the agent did (`behavior-trace`); this is the fourth
question a relying party asks, what a check found. §3.3.3 already names that layer for
embodied workflows, as "Controller, monitor, human-review, or safety-system
observations". A software deliverable has the same layer, and this relation is that
layer with the embodiment removed.

Two neighbours it is not. The `appraisal` in the name is the checker's appraisal of the
subject; it is not the verifier's appraisal of the record, which the record carries in
its own `appraisal` member and which no reference reaches. And a human reviewer's
verdict is a `condition-appraisal` only when it states whether the subject meets named
criteria and decides nothing about execution; the decision that lets a step-up or defer
proceed is `approval-outcome`, whatever the reviewer also found.

### The referenced object

A signed, content-addressed statement. Its wire format belongs to the issuer, not to
this specification; what registration fixes is the set of facts it carries and how the
reference's `digest` is taken over it, so that two implementations resolve the same
object and check the same bytes.

| Fact | Carried as | Why it is required |
|---|---|---|
| The condition | An identifier and a digest over the canonical bytes of the criteria the subject was held against | A finding with no stated condition is an opinion; two appraisals of one subject under different conditions are incomparable, and the digest is what says so |
| The subject | An identifier and a digest over the canonical bytes of the deliverable, or of a manifest that names its parts by digest | Binds the finding to exactly the thing checked, so a later version of the deliverable cannot inherit it |
| The issuer | An identifier for the party that performed the check, and a reference to its verification key | §3.3.2's `issuer` and `issuer_key_id`, with the binding to a call replaced by the bindings above |
| The outcome | A value in the issuer's own closed vocabulary, which the object names, with any detail the issuer chooses | The finding itself. The vocabulary is the issuer's because the semantics of a check are the issuer's; this specification does not define what `pass` means for a test suite it did not write |
| When | The time the issuer signed | Separates the finding from the record's `iat` |
| The signature | The issuer's signature over the RFC 8785 canonical form of the object with the signature member absent | §3.3.2 step 1, applied to this object |

The reference's `digest` is over the RFC 8785 canonical form of the complete object,
signature included, as the resolver retains it. `id` is the object's identifier within
the resolver's system and `resolver` is the party obliged to keep it resolvable, as for
every entry.

The committed example, [`examples/condition-appraisal/`](../examples/condition-appraisal/),
shows one concrete shape for these facts; a producer whose checker emits another shape
that carries them is within this definition.

### What a verifier may conclude

Three findings, each separable from the others, and a relying party reports all three
rather than folding them:

1. **Whether the reference resolves.** If not, the appraisal is unconfirmed. That is a
   different answer from "no appraisal", and under rule 3 of §3.1.2 it is never a reason
   to reject the record.
2. **Whether the resolved bytes are the cited bytes.** A digest match establishes
   identity. A mismatch establishes that what the resolver holds is not what the record
   cited, which is a finding about the store, not about the record.
3. **Whether the object verifies under its named issuer's key**, when the relying party
   holds that key. The rule §3.3.2 gives receipts applies unchanged: an issuer key the
   verifier does not hold makes the object unverified, not invalid.

That is the whole of it, and all three are findings about the object. None reaches the
record: it verifies the same whether the reference resolves, matches, or verifies, and
nothing in the object becomes attested evidence. The outcome inside the object is
reported as the issuer stated it and promotes in neither direction. A `pass` is not
attested evidence that the condition held: the record attests that it points at the
finding, and the finding is the issuer's. A `fail` is not a finding against the record:
the record verifies exactly as it would citing a `pass`, and the example set holds a pass
and a fail side by side to keep that so.

What this relation is not. It is not re-execution. A check that is a deterministic
function over a pinned closure, a test suite over a deliverable and a suite, a schema
validation over a document and a schema, could in principle have its outcome
established by the verifier re-running it, under the same `reproduced`, `diverged` and
`not-attempted` outcomes §3.1.4 gives for coordination logic. That is an
appraisal the verifier performs, never something the reference establishes, and it is a
separate proposal from this registration. Nor is it compliance evidence: §3.1.2
says of the whole block that a record pointing at a check attests that it points there,
and nothing about whether an obligation was met.

## `observed-effect`

### Meaning

The record points at what an observer the agent does not control saw change while the
agent ran: the state before an interval, the state after it, the paths the observation
covered, and the authority under which change was permitted. The four values registered
before it cover what was asked (`authorized-intent`), who approved (`approval-outcome`),
what the agent did (`behavior-trace`) and what a check found (`condition-appraisal`);
this is the question a relying party asks after all four, what actually changed.

Two neighbours it is not. A `behavior-trace` is a record of the agent's actions. In the
draft format in [`rfcs/behavior-trace.md`](rfcs/behavior-trace.md) each action is written
and signed by an edge the agent passes through, such as a tool gateway or an egress
proxy, never by the agent. Even so, it records the requests that crossed those edges,
not what they changed: a state change can happen that no action in it accounts for,
through an edge nobody instrumented or outside the run, or fail to happen where an action
claims it did. An `observed-effect` is taken over the state itself, from outside the
party it describes. And it is not a
`condition-appraisal`: it states what changed and within what scope, and it holds the
change against no criteria. A check over an observed interval, such as whether a write
fell outside the permitted paths, is a `condition-appraisal` whose subject is the
interval.

### The referenced object

A signed, content-addressed statement. The committed example uses an in-toto Statement
in a DSSE envelope whose `predicateType` is
`https://probityai.github.io/agent-evidence-vectors/predicate/v1/observed-effect`, and
the wire format is the issuer's; what registration fixes is the set of facts the object
carries and how the reference's `digest` is taken over it.

| Fact | Carried as | Why it is required |
|---|---|---|
| The interval | The state root before, the state root after, and the times the interval opened and was sealed | Without both roots there is no change to point at, only a claim that one happened |
| The scope | The paths the observation covered, and any part of them it could not see | A change observed over part of a system says nothing about the rest; an unstated scope reads as total |
| The authority | A digest over the policy or grant under which change was permitted | Binds the change to the permission it ran under, so a later grant cannot be read back onto it |
| The observer | An identifier for the party that observed, and a reference to its verification key | §3.3.2's `issuer` and `issuer_key_id`, with the binding to a call replaced by the bindings above |
| The subject | A digest equal to the after-state root | Makes the object identify a state, not only describe one |
| The signature | The observer's signature over the object | §3.3.2 step 1, applied to this object; the committed example signs the DSSE pre-authentication encoding of the statement |

The reference's `digest` is over the RFC 8785 canonical form of the complete object,
signature included, as the resolver retains it. `id` is the object's identifier within
the resolver's system and `resolver` is the party obliged to keep it resolvable, as for
every entry.

The committed example, [`examples/observed-effect/`](../examples/observed-effect/),
resolves two statements copied byte for byte from a published conformance corpus for
that predicate type, so a second implementation already verifies the objects it cites.
A producer whose observer emits another shape that carries these facts is within this
definition.

### What a verifier may conclude

The same three findings as for `condition-appraisal`, each separable, all three
reported:

1. **Whether the reference resolves.** If not, the observation is unresolved, which is a
   different answer from "nothing changed", and under rule 3 of §3.1.2 it is never a
   reason to reject the record.
2. **Whether the resolved bytes are the cited bytes.** A digest match establishes
   identity; a mismatch is a finding about the store.
3. **Whether the object verifies under its named observer's key**, when the relying
   party holds that key. An observer key the verifier does not hold makes the object
   unverified, not invalid.

All three are findings about the object and none reaches the record. What the object
reports is carried as the observer stated it and promotes in neither direction: an
interval in which the observer and the observed party agree is not attested evidence
that the agent's report was true, and one in which they disagree is not a finding
against the record. The example set holds an agreeing and a disagreeing interval side
by side, and the two records verify identically.

## `applicability-assessment`

### Meaning

The record points at an assessor's statement of whether a stated legal provision
applies to a stated party. When an auditor examines a Trust Record for a compliance
review, whether the record is relevant to a legal duty turns on facts the record itself
does not carry: the party's legal role, the jurisdiction, and the provision. Under
Regulation (EU) 2024/1689 (the EU AI Act), the same record can be presented beside a
provider's assessment of the logging-capability duty in Article 12(1) through Article
16(a), beside a deployer's assessment of the log-retention duty in Article 26(6), or
beside an assessment that neither applies because the system is not high-risk. Those
assessments belong in an external object that the record points at rather than in the
signed execution facts. One assessment typically serves every record from a deployment;
a revised assessment is a new object with a new digest.

Two neighbours it is not. It is not `condition-appraisal`: a `condition-appraisal`
reports whether a deliverable or subject digest met stated technical or review criteria
in the checker's own vocabulary, whereas an auditor reading applicability assessments
across assessors has to key on party role, jurisdiction, and provision as named facts.
And it is not compliance evidence: §3.1.2 states for the whole `references` block that a
pointer cannot carry compliance evidence, and pointing at an applicability assessment
attests only that the record points at that statement, never that a legal obligation
applies in law or was met.

### The referenced object

A signed, content-addressed statement. Its wire format belongs to the issuer, not to
this specification; what registration fixes is the set of facts it carries and how the
reference's `digest` is taken over it, so that two implementations resolve the same
object and check the same bytes.

| Fact | Carried as | Why it is required |
|---|---|---|
| The party | An identifier for the party assessed and its role in the instrument's own term (such as `provider`, `deployer`, `controller`, or `processor`) | Legal obligations attach to a party in a specific role, which is often not the workload `subject` |
| The jurisdiction | An ISO 3166 code, or `EU` for Union law | Scopes the legal system under which the provision is read |
| The provision | The instrument's official identifier (ELI or CELEX where one exists), the article, and the date of the text read | Identifies the exact legal duty assessed and the version of the text in force when read, since application dates and articles can be amended over time |
| The basis | The provisions the outcome rests on, such as the scope article, the classification rule, and any amending provision | Makes explicit which rules connect the party and system to the stated outcome |
| The outcome | A value in a closed vocabulary that the object names (for example `applies`, `does-not-apply`, or `undetermined`), and an optional date from which the assessor states the provision applies | States the assessor's conclusion and any deferred application date without embedding legal conclusions into the Trust Record |
| The issuer | An identifier for the party that performed the assessment, and a reference to its verification key | §3.3.2's `issuer` and `issuer_key_id`, with the binding to a call replaced by the bindings above |
| When | The time the issuer signed | Separates the assessment timestamp from the record's `iat` |
| The signature | The issuer's signature over the RFC 8785 canonical form of the object with the signature member absent | §3.3.2 step 1, applied to this object |

The reference's `digest` is over the RFC 8785 canonical form of the complete object,
signature included, as the resolver retains it. `id` is the object's identifier within
the resolver's system and `resolver` is the party obliged to keep it resolvable, as for
every entry.

The committed example,
[`examples/applicability-assessment/`](../examples/applicability-assessment/), shows one
concrete shape for these facts across `applies`, `does-not-apply`, and `undetermined`
outcomes; a producer whose assessor emits another shape that carries them is within this
definition.

### What a verifier may conclude

The same three findings as for `condition-appraisal`, each separable, all three
reported:

1. **Whether the reference resolves.** If not, the assessment is unresolved, which is a
   different answer from "no assessment", and under rule 3 of §3.1.2 it is never a
   reason to reject the record.
2. **Whether the resolved bytes are the cited bytes.** A digest match establishes
   identity; a mismatch establishes that what the resolver holds is not what the record
   cited, which is a finding about the store, not about the record.
3. **Whether the object verifies under its named issuer's key**, when the relying party
   holds that key. An issuer key the verifier does not hold makes the object unverified,
   not invalid.

All three are findings about the object and none reaches the record. An `applies`
outcome is the assessor's claim and nothing more: it is not attested evidence that the
provision applies in law, and it is never evidence that the duty was met. Likewise, a
`does-not-apply` or `undetermined` outcome is reported as the assessor stated it and is
not a finding for or against the record. The example set holds `applies`,
`does-not-apply`, and `undetermined` objects side by side, and the records citing them
verify identically.

## `position-commitment`

### Meaning

The record points at a position it took in an externally ordered sequence before its
own digest existed. The construction that prompted the registration (#321): an enclave
allocates a slot before the record's digest exists, signs the slot record, and the
not-before is an ordered sequence the producer does not operate. The slot record
travels inside a proof the holder carries. Nothing is held anywhere for a verifier to
fetch, so what the relation lets a relying party establish is when the position was
taken relative to the sequence, which a timestamp inside the record cannot show
because the producer writes it.

Two neighbours it is not. It is not a transparency-log inclusion: an inclusion proof
shows a record was logged after it existed, and this commitment is taken before. And
it is not `origin`: the position says nothing about where the record's evidence came
from.

### The referenced object

A proof the holder carries, not an object a resolver retains. Its wire format belongs
to the sequence and the committing party; what registration fixes is what it must
carry.

| Fact | Carried as | Why it is required |
|---|---|---|
| The position | The commitment that is the entry's `id` | Recomputing it from the proof is the check |
| The sequence | An identifier for the externally ordered sequence and the position within it | The not-before comes from a sequence the producer does not operate |
| The record binding | This record's digest, committed by the proof | Without it the same proof passes for any record that carries it |
| The committing party | An identifier and a reference to its verification key, where the slot record is signed | Lets a relying party check who allocated the slot |

This record's digest is the §3.1.3 preimage applied to this record: the RFC 8785
canonical form of the complete record as published, `signature` member included.

No resolver undertakes to retain the proof, which is why the entry names none. That
removes the retention undertaking, not the need for the bytes: recomputing later still
needs the proof, so a holder who wants the entry checked keeps the proof bytes, and a
verifier handed none treats the entry as absent.

The committed example, [`examples/position-commitment/`](../examples/position-commitment/),
shows one concrete shape for these facts: a single proof object whose slot digest is
the `id`, and a binding the committer signs once the record exists, which commits the
slot and this record's digest. A producer whose sequence or committer emits another
shape that carries these facts is within this definition -- including one that splits
the position and the record binding across more than one proof object, each taken at
its own time, as long as a verifier can still recompute all four facts from what the
holder carries. The example set does not exercise that split; it is one illustrative,
independently specified construction, not a description of any one producer's
deployed system.

### What a verifier may conclude

Under v0.2, nothing beyond any other pointer. Recomputation is not a check v0.2
defines, rule 3 of §3.1.2 governs, and `resolver` is still required, so a producer
that retains nothing must omit the entry. The registration is useful under v0.2 only
so that two implementations mean the same thing by the name.

Under the v0.3 draft, an entry carrying `validation: "recompute"` has four outcomes,
each reported separately:

1. **The verifier does not hold the proof.** The entry is absent. That is not a
   finding against the record.
2. **The verifier holds the proof but cannot recompute from it** (§3.1.2 rule 3):
   malformed, truncated, or in a format the verifier does not implement. Nothing was
   recomputed, so this is reported distinctly from both the absence above and the
   contradictions below -- the holder did present something, which a relying party
   needs to be able to tell apart from presenting nothing.
3. **The recomputation agrees and the proof commits this record's digest.** The
   proof is consistent with this record. Whether the position was taken for this
   record, and where it sits in the sequence, rests on trust the relying party
   supplies itself: a committer key and a copy of the sequence it holds independently
   of the proof. The committed example resolves that independence the simplest way, a
   key and a sequence copy the relying party holds outright, but the registration does
   not require that shape: a committer key established through a verified attestation,
   or an ordering taken from attested proofs rather than a relying-party-held sequence
   copy, resolves the same independence if a verifier can check the attestation itself.
   A proof checked under a key it carries for itself, with no independent attestation
   or held copy to check it against, establishes consistency, not an independently
   established ordering. This holds regardless of
   whether that key is independently trusted: an independently held sequence that
   disagrees with the slot is a contradiction (outcome 4) whether or not the
   committer key is also independently held, because the sequence value and the key's
   trust are two separate facts the relying party holds on its own.
4. **The recomputation runs and disagrees, or the proof commits another record's
   digest.** A contradiction against the entry, never reported as an absence, and never
   downgraded to the lesser outcome above because the committer key happened not to
   be independently trusted.

The example set holds most of these apart: a proof that establishes the position
under an independently held key and sequence, the same proof carried by another
record, no proof held, a proof altered to an earlier position, and a proof whose only
committer key is the one it carries. The records' signatures verify in every case. A
held-but-unusable proof and a sequence mismatch under a self-supplied key are exercised
by the test suite rather than by a committed record.

The consistency outcome (3 above) is the property the producer gave up by omitting the
entry under v0.2: telling a backdate from a late commit by a contradiction inside the
record, rather than bounding the commit by rule.

## Adding a name

A registration is a non-breaking spec change of the informative kind under
[GOVERNANCE.md](../GOVERNANCE.md#review-periods-by-change-class): an open issue, a
minimum of five business days for comment, Maintainer review. It adds no requirement:
the list in §3.1.2 grows by a name and every rule there stays as it was, so the sponsor
rule of [CONTRIBUTING.md](../CONTRIBUTING.md#spec-changes-normative-text) does not apply.
A proposal that does add a requirement is a normative change and follows that rule.

1. **Open an issue.** State the relation's name, the referenced object as the table
   above does for `condition-appraisal`, in facts rather than in a wire format, and what
   a verifier may conclude from a resolved one. The answer to the last is rule 3 of
   §3.1.2 and nothing more; if it is more, the proposal is not a registration. An
   unregistered `rel` is legal, so a relation one producer emits for its own reader needs
   no name; register when a second implementation has to resolve the same object.
2. **Open the PR.** It touches the list in §3.1.2 of `spec/trace-v0.2.md`; the `rel`
   description in `schema/trace-claim.json` and its packaged copy under
   `src/agentrust_trace/schema/`, with `schema/trace-claim-v0.3-draft.json` regenerated
   by `scripts/gen_v03_draft_schema.py`; the `rel` row in `docs/schema.md`; and this
   document, with a section like the one above. `tests/test_references_block.py` checks
   that the last three name every registered value: add the name to its `registered`
   tuple and its case table.
3. **Commit an example with recomputable digests.** A set under `examples/<rel>/` whose
   records verify, whose reference digests recompute from the referenced objects
   committed beside them, and whose cases include an unresolvable reference and an
   altered target, so that rule 3 of §3.1.2 is shown rather than asserted. A test under
   `tests/` recomputes every outcome from the committed bytes, and the set is named in
   `tests/test_adequacy_all_sets.py` so that nothing on disk goes ungraded.
4. **Record it in `CHANGELOG.md`** under Added, naming the issue and stating that the
   change is informative.
