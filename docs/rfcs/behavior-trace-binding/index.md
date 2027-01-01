# RFC Proposal: binding a behavior trace to a Trust Record

How a run's behavior trace and the Trust Records issued during it point at each other, so a verifier can check that they describe the same run and the same tool calls.

**Status:** Submitted as a candidate Draft Specification under `GOVERNANCE.md` ("Pre-Draft"). It has not been designated a Pre-Draft by the Project Lead, and binds nothing. A design for review: no schema, code or vectors yet (section 12). **Scope:** A seal for a finished run and the run digest it gives; sessions, and the block an edge writes when it issues a record; the `behavior-trace` reference a Trust Record carries; how the trace's tool calls relate to `tool_transcript`; a trace appraisal with its outcomes; and two levels a relying party can act on. It changes nothing about whether a Trust Record verifies. **Depends on:** `docs/rfcs/behavior-trace.md` (the blocks), §3.1.2 (`references`) and §3.1.3 (the digest of a record) of `spec/trace-v0.2.md`, and `docs/references-registry.md`.

## 1. Why

`references` has a `behavior-trace` relation, and the registry lists it with no committed definition of what it points at. `docs/rfcs/behavior-trace.md` section 7 says what is missing: "A Trust Record's `references` entry needs an identifier and a digest for the whole run, which this draft does not define yet." Until it is defined, a run's trace and its Trust Record are two separate records. A verifier given both cannot tell whether they describe the same run, or whether the record's `tool_transcript.call_count` matches the tool calls the trace shows.

## 2. What a design has to deal with

Four facts about the records as they are today shape the design.

1. **The record is issued before the run ends.** cMCP issues its Trust Record when its session closes. The wrapper writes `run_end` after that, once the agent has stopped. A record can therefore never carry a digest of the finished run: only of what its issuer had recorded by then.
1. **`run_id` does not identify a run on its own.** It is the digest of `run_start`, and runs whose `run_start` blocks are identical share it (`docs/rfcs/behavior-trace.md` section 7).
1. **The end of a chain other than the wrapper's cannot be checked.** Blocks of other edges "have no order relative to `run_end` beyond their links" (`docs/rfcs/behavior-trace.md` section 3). A block that a heartbeat or a `parents` link names cannot be removed unnoticed, but the blocks of the `cmcp` chain after the last one anything names can be: the run still verifies without them.
1. **The gateway keeps two ledgers of the same calls.** In cMCP, `tool_transcript.hash` is the tip of the gateway's audit chain and `call_count` counts that chain's entries of type `tool_call`. A gateway that also writes behavior-trace blocks, as the tool edge planned for cMCP does, writes them to a separate chain, and nothing links an audit entry to its block. The two also count differently: cMCP's `call_count` leaves out an upstream fault and an egress refusal, which are audit entries of their own types, while an edge that signs its `tool_call` block before forwarding has already written one for such a call.

A block's digest is SHA-256 over the RFC 8785 form of the whole block, signature included (`block_digest`), so any construction built from block digests covers the signatures too.

## 3. Sealing a run

`run_end` gains two optional members:

| Member    | Meaning                                                                                                                                                                                                    |
| --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `heads`   | Edge name to the digest of that edge's last block, for every edge other than `wrapper` that has blocks in the run.                                                                                         |
| `records` | One entry for each Trust Record issued during the run: `record`, the record's digest (below); and `head`, the digest of the `session_end` block the record's `behavior-trace` reference names (section 5). |

A record's digest is `sha256:` and the hex of SHA-256 over the RFC 8785 form of the record as signed and published, signature included:

- **An embedded-signature profile:** the complete record with its `signature` member, exactly as §3.1.3 computes `parent_record_hash`.
- **A profile with a JSON envelope, such as cMCP's RuntimeClaim:** the whole signed envelope, the record and its signature together; for cMCP, the same bytes its `prev_claim_hash` digests. This departs from §3.1.3, which digests the record inside an envelope and so leaves the signature out. Here the digest covers the signature, as it does for every block.

Only `sha256:` is used, as for block digests; §3.1.3's `sha384:` alternative is not. A verifier computes a `records` digest by this section, not by §3.1.3.

A `run_end` with `heads` is a **seal**, and the run is **sealed**. `heads` works as the `peers` of a last heartbeat, with a stronger rule: each must name its edge's last block before the seal. The seal's digest is the **run digest**. Each head commits to its edge's whole chain through `prev`, the wrapper's chain ends in the seal itself, and every block digest covers its signature. So the run digest covers every block up to each head, the order within each chain, and every signature. The only blocks it does not cover are the heartbeats an edge may write after the seal (below), which carry nothing but that the edge saw it. The order of blocks in a file does not affect it, and it needs no canonical form beyond the one every block already has.

The wrapper writes the seal last: it stops the agent, waits for each edge to stop writing and to issue its records, reads each edge's last block and each record, and signs `run_end`. The wait has a bound the wrapper sets. If an edge has not issued a record for a session by then, the wrapper seals without it, and the session's calls are in no listed record (`calls_not_covered`, section 7).

A verifier checking a sealed run adds two codes to `docs/rfcs/behavior-trace.md` section 4:

| Code               | When                                                                                                                                                                                                                                                                                                                                                                                         |
| ------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `head_mismatch`    | A head names no block of its edge; an edge other than `wrapper` has blocks and no head; a head names an edge with no blocks; or a `records` entry's `head` names no block of the run, or one that is not a `session_end`.                                                                                                                                                                    |
| `block_after_seal` | A block of an edge comes after that edge's head in its chain, other than one heartbeat whose body is exactly `{"peers": {"wrapper": <the seal's digest>}}`. That heartbeat records that the edge saw the end, as `docs/rfcs/behavior-trace.md` section 3 already allows; it holds no `ext`, so two copies of a sealed run can differ only in whether an edge says it saw the seal, and when. |

Both reject the run, as `block_after_end` does. `head_mismatch` is what makes fact 3 checkable: a chain cut short no longer ends where the seal says it does.

A `run_end` without `heads` verifies exactly as today. That run has no run digest; section 7 reports it as `unsealed`. A run with no `run_end` is `truncated` and is not sealed either. Neither gets a digest of a snapshot instead: a digest of whatever blocks one copy holds names that copy, not the run.

## 4. Sessions and the blocks an issuing edge writes

An edge that issues Trust Records writes three things the other edges do not.

**`session` on every `tool_call`.** An identifier the edge picks, unique within the run, naming what one record's `call_count` counts over. In cMCP an operator reset opens a successor under a new `session_id` on the same audit chain, and the claim issued at close counts the calls on both sides of the reset, so the edge keeps one `session` across a reset rather than following cMCP's `session_id`.

**A `call_end` block for each call, written once the gateway's audit entry for the call exists.** Its members:

| Member    | Meaning                                                                                                                                                                                                                                                        |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `call`    | The digest of the call's `tool_call` block.                                                                                                                                                                                                                    |
| `counted` | Whether the gateway's `call_count` counts this call. In cMCP, false for an upstream fault and an egress refusal.                                                                                                                                               |
| `audit`   | Optional: the digest of the gateway's audit entry for the call. For cMCP, the chain-linked `entry_hash`, which covers the previous entry. A digest of the entry alone, which holds a tool name, a data class and a decision, could be guessed from the digest. |

The `tool_call` block cannot carry these: an edge that signs it before forwarding, and refuses the call if it cannot, writes it before the audit entry exists. In cMCP the entry for an allowed call is written after the upstream answers.

**A `session_end` block for each record, written before the record is signed and after every call of its session has its `call_end`.** This needs a gateway to sign its record only once the calls still running at close have finished or been ended, each with its audit entry, so a call in flight at close is counted, or marked not counted, before the session ends. cMCP does: at close it stops admitting calls, waits for those running (cancelling any still running at its deadline), and checks that each has its terminal audit entry before it signs. Its members are `session`, the session the record counts over, and `record_key`, the RFC 7638 thumbprint of the key that signs the record (as `kid` is for a block). The record's reference names this block (section 5). Because every `session_end` states the key, a record's key is always stated at the block it names, and a change of key needs nothing more than the next `session_end` stating the new one.

A verifier checking a run adds two codes to `docs/rfcs/behavior-trace.md` section 4, and both reject the run:

| Code               | When                                                                                                                                                                                                                                                                                    |
| ------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `session_invalid`  | An edge that has a `session_end` block has a `tool_call` with no `session`; a `tool_call` or a second `session_end` names a session that already has a `session_end` earlier in that edge's chain; or a `tool_call` of a session has no `call_end` before that session's `session_end`. |
| `call_end_invalid` | A `call_end` names no earlier `tool_call` of its edge, or names one another `call_end` already names.                                                                                                                                                                                   |

These rules lean on an edge chaining only onto blocks it wrote. `EdgeChain` in `agentrust_trace.edge` keeps its place in memory, so if another holder of the block key wrote a block at that place, the edge's next block forks the chain and the run is `rejected`. An edge that read its place back from the blocks file could chain over such a block instead.

## 5. The reference in a Trust Record

A Trust Record whose issuer is an edge of a run points at it with one `references` entry:

| Member      | Value                                                                                                                  |
| ----------- | ---------------------------------------------------------------------------------------------------------------------- |
| `rel`       | `behavior-trace`                                                                                                       |
| `id`        | The run's `run_id`.                                                                                                    |
| `digest`    | The digest of the `session_end` block the issuing edge wrote for this record.                                          |
| `resolver`  | The party that keeps the run's blocks, as §3.1.2 defines it. A producer that cannot name one omits the entry (rule 4). |
| `retention` | Optional, as §3.1.2.                                                                                                   |

This is what the registry's "referenced object" becomes for `behavior-trace`: **the issuing edge's chain in the run named by `id`, up to the record's `session_end`**, whose digest is the digest of that block. It is what the issuer holds at issue time (fact 1), and it identifies the run even where `run_id` alone does not (fact 2): a different chain, or the same chain under other keys, cannot end in the same block. The record names its `session_end` and not simply the edge's last block, because the edge may write a heartbeat, a `call_end` or another session's call between the two.

The seal's `records` points the other way. Together they bind in both directions: the record names a point in the run, and the sealed run names the record. Neither half changes any of the four rules of §3.1.2. In particular a record whose trace cannot be found, or does not match, verifies exactly as it would without the entry (rule 3).

## 6. Tool calls and `tool_transcript`

**Count.** A record's **calls** are the `tool_call` blocks of its edge before the `session_end` it names that carry that block's `session`, leaving out each call a `call_end` at or before that `session_end` marks as not counted. Its `tool_transcript.call_count` equals the number of its calls. Every block this reads is in the chain the record's own `digest` commits to, so the count needs neither the seal nor the run's other records, and nothing written after the `session_end` changes it.

This needs two things of a producer: one `tool_call` block for each call it decides, with a `call_end` marking those its `call_count` leaves out, and no `tool_call` block for a call that neither its `call_count` nor its audit records. In cMCP a call refused at the health check, for a stale attestation or for catalog drift, has no audit entry, and the edge writes no block for it.

**Transcript.** `tool_transcript.hash` commits to a transcript the trace does not hold, so the count is all a verifier can check from the trace alone. A transcript is **admitted** only if it is the one `tool_transcript.hash` commits to: one handed over that is not proves nothing about the record, so the check is not made, and it is no finding. With an admitted transcript, the verifier checks that the `audit` values of the `call_end` blocks of a record's calls, in the chain order of those `call_end` blocks, are the digests of the transcript's `tool_call` entries in order. The check is made only when a transcript is admitted and each of the record's calls has a `call_end` with `audit` at or before its `session_end`. Its signer committed to both sides, the transcript through `tool_transcript.hash` and the `audit` values through the chain the record names, so a failed check is a finding of the record. Calls can finish in another order than they started, so a producer writes each `call_end` in the order of the audit entries, not of the `tool_call` blocks.

## 7. Trace appraisal

A trace appraisal is a separate result, reported beside the Trust Record's own and never changing it. Input: one Trust Record with the key that verified it, the blocks of one run with the keys trusted for each edge, and optionally the transcript. The relying party supplies the edge keys, from its own configuration or a task contract it trusts, never from the run file or the trace's producers: otherwise a trace written by the gateway's own operator is `consistent` with that gateway's record, one party agreeing with itself. `consistent` never raises a record's assurance. Output: an outcome, a sorted list of findings, and the list of checks that were made, one for each finding below.

The first matching row decides the outcome:

| Outcome          | When                                                                                                                            |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `not_referenced` | The record has no `behavior-trace` entry.                                                                                       |
| `unavailable`    | It has one, and no blocks were given, or the blocks are of a run none of its entries names (no entry's `id` is their `run_id`). |
| `invalid`        | The blocks are `rejected` by `docs/rfcs/behavior-trace.md` section 4, with the codes of sections 3 and 4 above.                 |
| `mismatch`       | One or more findings below.                                                                                                     |
| `unsealed`       | No findings, and the run is not sealed.                                                                                         |
| `incomplete`     | No findings, the run is sealed, and a check other than the transcript's was not made.                                           |
| `consistent`     | No findings, the run is sealed, and every check other than the transcript's was made.                                           |

Findings, and who can cause each:

| Finding                | Of         | When                                                                                                                                                                                                                               | Not checked when                                                                                                                       |
| ---------------------- | ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `reference_ambiguous`  | the record | The entries naming this run do not all carry the same `digest` (a missing `digest` differs from any). Entries with one `digest` and different resolvers, two parties keeping the run, are one reference.                           |                                                                                                                                        |
| `head_not_session_end` | the record | The block the entry's `digest` names is not a `session_end`.                                                                                                                                                                       | The entry has no `digest`, or the blocks given do not hold that block.                                                                 |
| `record_key_differs`   | the record | The named `session_end`'s `record_key` is not the thumbprint of the key that verified the record.                                                                                                                                  | As above.                                                                                                                              |
| `call_count_differs`   | the record | The record's `call_count` is not the number of its calls (section 6).                                                                                                                                                              | As above, or the record has no `call_count`.                                                                                           |
| `transcript_differs`   | the record | An admitted transcript's `tool_call` entries do not match the `audit` values (section 6).                                                                                                                                          | As above, or no transcript is admitted (none given, or it is not the one `tool_transcript.hash` commits to), or a call has no `audit`. |
| `head_not_in_run`      | the trace  | The entry's `digest` names no block of the run.                                                                                                                                                                                    | The run is not sealed, or the entry has no `digest`.                                                                                   |
| `record_not_named`     | the trace  | No `records` entry holds this record's digest, or the entry that does names a `head` other than the record's `digest`.                                                                                                             | The run is not sealed.                                                                                                                 |
| `calls_not_covered`    | the trace  | A `tool_call` block of the issuing edge (the edge of the block the record names), other than one its `call_end` marks as not counted, is not among the calls (section 6) of the `session_end` some `records` entry's `head` names. | The run is not sealed, or does not hold the block the record names.                                                                    |

With `reference_ambiguous` the record names no single block, so no check that reads the entry's `digest` is made.

**A finding of the record** means the record contradicts itself or the chain its own `digest` names, and its signer committed to both. Once the run verifies, these checks read nothing after the named `session_end`, so neither the seal, a later block, nor which copy of the run was handed over can cause one. They need no seal, so they are made on an unsealed copy too: a wrong count there is `mismatch`, and a count that fits is still `unsealed`.

**A finding of the trace** means the trace's signers, or the copy handed over, disagree with the record. The appraisal cannot say which side is wrong. An honest record gets one when the wrapper's seal is wrong, when another sealed run on the same `run_start` is handed over in its place, or when a session of the same edge ended without a record.

**Coverage is the seal's claim.** For the run's other records, `calls_not_covered` takes the seal's word: that a record with digest `record` exists, and that it counts the calls of the `session_end` its `head` names. An appraisal verifies the one record it is given. Each other record is checked by its own appraisal: `record_not_named` ties its digest to its `head`, and `call_count_differs` checks its count against that `session_end`'s calls. When every record the seal lists is appraised `consistent`, every counted call of their edges is in a verified record; one record's appraisal establishes this only for its own calls.

**When it cannot decide, it does not say `consistent`.** A missing trace or the blocks of another run are `unavailable`, a run with no seal is `unsealed`, and a check that cannot be made is left out of the checks made rather than passed. In an unsealed run, a head the blocks do not hold is not a finding: an unsealed copy may simply be missing blocks.

Deviation signals (`docs/rfcs/deviation-signals.md`) are computed from the run as before and reported on their own. A signal is not a finding here and does not change the outcome.

## 8. Acting on the appraisal

§3.1.2 rule 3 binds the verifier: a record verifies the same whatever its references resolve to. A relying party may still choose to act on the appraisal, as its own policy, outside Trust Record verification. It is never on by default: the caller turns it on, as TR-POL-003 takes its resolver from the caller. Two levels:

- **`refuse_on_record`** refuses a record only on a finding of the record. Nobody but the record's signer can cause one, so whoever holds the trace cannot get a record refused by withholding it, breaking it, handing over the wrong run, or writing blocks after the record's `session_end`.
- **`require_consistent`** refuses any outcome but `consistent`. It is for uses that accept that whoever holds the trace, or a session that ended without a record, can block a record. A refusal that only this level makes is not a finding against the record.

What `refuse_on_record` gives up:

- It does not refuse on a finding of the trace: a record the seal does not list, a second record over the same `session_end` where the seal lists only the first, or a record naming a block the sealed run does not hold.
- It does not refuse when a check was not made: a record with no `call_count`, a reference with no `digest`, a named block the copy does not hold, or a transcript that is not the one the record commits to.
- It checks a record against the session its `session_end` names, which the record's signer chose. It cannot tell whether that is the session the record was about.
- Whoever holds the edge's block key, the wrapper included where a run file hands it out, can write a `session_end` stating another key and so give that key's record a block to name.

## 9. What `consistent` does not establish

- That the record or the trace is true. Both are signed statements by their producers; `consistent` says they agree.
- That the run did nothing the edges did not see. A seal makes the end of each chain checkable, not what never crossed an edge.
- Anything about calls a transcript was not given for, beyond their count.
- That the other records the seal lists exist or count what it says. `calls_not_covered` takes that from the seal (section 7); each of them is checked by its own appraisal.

## 10. Alternatives considered

- **A digest over all block digests in a fixed order**, with no seal. It names a run, but leaves fact 3 open and needs an ordering rule.
- **A Merkle root over the blocks.** It would allow proving one block is in a run without sharing the others. Blocks carry only keyed commitments, so sharing a whole run reveals little; it can be added later as a second digest.
- **The record carries the run digest.** Impossible under fact 1 without making the gateway wait for the wrapper, which couples the two and still fails when the wrapper dies first.
- **Counting by intervals between records' heads, from the seal.** It needs the seal and the run's other records, a session that ended without a record shifts every later count, and it cannot count overlapping sessions.
- **The session and the key in `ext` on a heartbeat.** `ext` is what an edge asserts, and the count and the key check depend on these members, so a block kind of its own lets the schema require them.
- **Leaving faults and egress refusals out of the trace, or counting them in `call_count`.** The first is impossible for an edge that signs before forwarding, since the fault or refusal comes after. The second changes what an existing claim member counts.
- **The same key for the record and the blocks.** It would tie the gateway's key to the run file's block key and complicate rotation. `record_key` binds them per record instead.
- **The trace replaces the audit chain**, so `tool_transcript.hash` would be the edge's head. One ledger instead of two, but it changes what an existing claim member means: a breaking change, for a later claim profile, which would retire `audit`.
- **The appraisal changes acceptance.** That would contradict §3.1.2 rule 3, and needs a normative change to §3.1.2 with a sponsor.

## 11. Open questions for review

1. **Groups.** A multi-agent run is a group of runs joined by delegation blocks, and a digest for a whole group is not proposed here. One direction: the parent's seal lists the run digest of each child run, so the root's run digest covers the tree, and a child not yet sealed when the parent seals is reported as unsealed.
1. **Other envelopes.** A record's digest is defined for a record with an embedded signature and for a JSON envelope. A JWS or COSE envelope is not a JSON object, and which bytes its digest covers is left to that profile.

## 12. If accepted

In order: the schema (`heads` and `records` on `run_end`, `session` on `tool_call`, the `call_end` and `session_end` kinds) and both verifiers (`agentrust_trace.behavior` and `verifyRun`) with vectors for each new code; the appraisal and the two levels in both, with vectors for each outcome and finding (for the transcript, three: an admitted transcript that matches; one that is not the committed transcript, where the check is not made and `refuse_on_record` does not refuse; and an admitted one whose entries contradict the `call_end` blocks, which is `transcript_differs`; for coverage, four: two sessions of one edge, each with its record and both listed, where each record's appraisal is `consistent`; the same with only the first record given, still `consistent`, with the second session's calls covered by the seal's claim; a `records` entry whose `head` is not a `session_end`, which rejects the run with `head_mismatch` (`invalid`); and an entry naming the given record's `head` with a `record` digest that is not the given record's, which is `record_not_named`); the registry's definition for `behavior-trace`; then producers, a gateway that writes `session`, `call_end`, `session_end` and the reference, and a wrapper that writes the seal.
