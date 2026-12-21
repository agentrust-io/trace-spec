# RFC Proposal: binding a behavior trace to a Trust Record

How a run's behavior trace and the Trust Records issued during it point at each other, so a verifier can check that they describe the same run and the same tool calls.

**Status:** Submitted as a candidate Draft Specification under `GOVERNANCE.md` ("Pre-Draft"). It has not been designated a Pre-Draft by the Project Lead, and binds nothing. A design for review: no schema, code or vectors yet (section 10).
**Scope:** A seal for a finished run and the run digest it gives; the `behavior-trace` reference a Trust Record carries; how the trace's tool calls relate to `tool_transcript`; and a trace appraisal with its outcomes. It changes nothing about whether a Trust Record verifies.
**Depends on:** `docs/rfcs/behavior-trace.md` (the blocks), §3.1.2 (`references`) and §3.1.3 (the digest of a record) of `spec/trace-v0.2.md`, and `docs/references-registry.md`.

## 1. Why

`references` has a `behavior-trace` relation, and the registry lists it with no committed definition of what it points at. `docs/rfcs/behavior-trace.md` section 7 says what is missing: "A Trust Record's `references` entry needs an identifier and a digest for the whole run, which this draft does not define yet." Until it is defined, a run's trace and its Trust Record are two separate records. A verifier given both cannot tell whether they describe the same run, or whether the record's `tool_transcript.call_count` matches the tool calls the trace shows.

## 2. What a design has to deal with

Four facts about the records as they are today shape the design.

1. **The record is issued before the run ends.** cMCP issues its Trust Record when its session closes. The wrapper writes `run_end` after that, once the agent has stopped. A record can therefore never carry a digest of the finished run: only of what its issuer had recorded by then.
2. **`run_id` does not identify a run on its own.** It is the digest of `run_start`, and runs whose `run_start` blocks are identical share it (`docs/rfcs/behavior-trace.md` section 7).
3. **The end of a chain other than the wrapper's cannot be checked.** Blocks of other edges "have no order relative to `run_end` beyond their links" (`docs/rfcs/behavior-trace.md` section 3). A block that a heartbeat or a `parents` link names cannot be removed unnoticed, but the blocks of the `cmcp` chain after the last one anything names can be: the run still verifies without them.
4. **The gateway keeps two ledgers of the same calls.** In cMCP, `tool_transcript.hash` is the tip of the gateway's audit chain and `call_count` counts that chain's tool-call entries. A gateway that also writes behavior-trace blocks, as cMCP's proposed tool edge does, writes them to a separate chain, and nothing links an audit entry to its block.

A block's digest is SHA-256 over the RFC 8785 form of the whole block, signature included (`block_digest`), so any construction built from block digests covers the signatures too.

## 3. Sealing a run

`run_end` gains two optional members:

| Member | Meaning |
|---|---|
| `heads` | Edge name to the digest of that edge's last block, for every edge other than `wrapper` that has blocks in the run. |
| `records` | One entry for each Trust Record issued during the run: `record`, the record's digest, computed as §3.1.3 computes `parent_record_hash` (over the complete record as published, signature included, in its RFC 8785 form); and `head`, the block digest the record's `behavior-trace` reference names (section 4). |

A `run_end` with `heads` is a **seal**, and the run is **sealed**. `heads` works as the `peers` of a last heartbeat, with a stronger rule: each must name its edge's last block. The seal's digest is the **run digest**. Each head commits to its edge's whole chain through `prev`, the wrapper's chain ends in the seal itself, and every block digest covers its signature. So the run digest covers every block of the run, the order within each chain, and every signature. The order of blocks in a file does not affect it, and it needs no canonical form beyond the one every block already has.

The wrapper writes the seal last: it stops the agent, waits for each edge to stop writing and to issue its records, reads each edge's last block and each record, and signs `run_end`.

A verifier checking a sealed run adds two codes to `docs/rfcs/behavior-trace.md` section 4:

| Code | When |
|---|---|
| `head_mismatch` | A head names no block of its edge; an edge other than `wrapper` has blocks and no head; a head names an edge with no blocks; or a `records` entry's `head` names no block of the run. |
| `block_after_seal` | A block of an edge comes after that edge's head in its chain, and is not a heartbeat whose `peers` name the seal. Such a heartbeat records that the edge saw the end, as `docs/rfcs/behavior-trace.md` section 3 already allows, and is not covered by the run digest. |

Both reject the run, as `block_after_end` does. `head_mismatch` is what makes fact 3 checkable: a chain cut short no longer ends where the seal says it does.

A `run_end` without `heads` verifies exactly as today. That run has no run digest; section 6 reports it as `unsealed`. A run with no `run_end` is `truncated` and is not sealed either. Neither gets a digest of a snapshot instead: a digest of whatever blocks one copy holds names that copy, not the run.

## 4. The reference in a Trust Record

A Trust Record whose issuer is an edge of a run points at it with one `references` entry:

| Member | Value |
|---|---|
| `rel` | `behavior-trace` |
| `id` | The run's `run_id`. |
| `digest` | The digest of the issuing edge's last block when it issued the record. |
| `resolver` | The party that keeps the run's blocks, as §3.1.2 defines it. A producer that cannot name one omits the entry (rule 4). |
| `retention` | Optional, as §3.1.2. |

This is what the registry's "referenced object" becomes for `behavior-trace`: **the issuing edge's chain in the run named by `id`, as it stood when the record was issued**, whose digest is the digest of its last block. It is the most the issuer holds at issue time (fact 1), and it identifies the run even where `run_id` alone does not (fact 2): a different chain, or the same chain under other keys, cannot end in the same block.

The seal's `records` points the other way. Together they bind in both directions: the record names a point in the run, and the sealed run names the record. Neither half changes any of the four rules of §3.1.2. In particular a record whose trace cannot be found, or does not match, verifies exactly as it would without the entry (rule 3).

## 5. Tool calls and `tool_transcript`

**Count.** A run may have several records from the same edge, one per session, and the seal's `records` lists each with its head. Order an edge's records by the position of their head in its chain. A record's **interval** is the edge's `tool_call` blocks after the previous record's head (from the start of the chain, for the first), up to and including its own head. Records that name the same head share one interval: one of them counts its calls, and every other has a `call_count` of 0, so for such a record either count fits. Intervals come from the seal, so a verifier needs only the record it is appraising, not the run's others. The record's `tool_transcript.call_count` equals the number of `tool_call` blocks in its interval, whatever their `decision`, because `call_count` counts every tool-call entry whatever the policy decided. Every `tool_call` block of that edge falls in some record's interval. Section 6 reports each rule that does not hold.

This needs one thing of a producer: one `tool_call` block for each call the transcript counts, refusals and faults included.

**Transcript.** `tool_transcript.hash` commits to a transcript the trace does not hold, so the count is all a verifier can check from the trace alone. A `tool_call` block may carry an optional `audit` member: the digest of the transcript entry for that call. A verifier that also holds the transcript checks that the `audit` values of a record's interval, in chain order, are the digests of the transcript's tool-call entries in order, and that the transcript is the one `tool_transcript.hash` commits to. Without the transcript, that check is not made, and the appraisal reports that it was not.

## 6. Trace appraisal

A trace appraisal is a separate result, reported beside the Trust Record's own and never changing it. Input: one Trust Record, the blocks of one run with the keys trusted for each edge, and optionally the transcript. Output: an outcome, a sorted list of findings, and whether the transcript was checked.

The first matching row decides the outcome:

| Outcome | When |
|---|---|
| `not_referenced` | The record has no `behavior-trace` entry. |
| `unavailable` | It has one, and no blocks were given. |
| `invalid` | The blocks are `rejected` by `docs/rfcs/behavior-trace.md` section 4, sealed-run codes included. |
| `mismatch` | One or more findings below. |
| `unsealed` | No findings, and the run is not sealed. The checks that need the seal were not made. |
| `consistent` | No findings, and the run is sealed. |

Findings:

| Finding | When |
|---|---|
| `run_differs` | No `behavior-trace` entry's `id` is this run's `run_id`. |
| `reference_ambiguous` | More than one entry names this run. |
| `head_not_in_run` | The entry's `digest` names no block of the run. |
| `record_not_named` | The run is sealed and no `records` entry holds this record's digest, or the entry that does names a `head` other than the record's `digest`. |
| `call_count_differs` | The run is sealed and the record's `call_count` does not fit its interval as section 5 says. |
| `calls_not_covered` | The run is sealed and a `tool_call` block of the issuing edge falls in no record's interval. |
| `transcript_differs` | The run is sealed, a transcript was given, and the check in section 5 fails. |

**When it cannot decide, it does not say `consistent`.** Only `consistent` is a positive result. A missing trace is `unavailable`, a run with no seal is `unsealed` (the interval checks need the seal's `records`, so they are not made), and a check that needs input it was not given is left out of the findings rather than passed. In an unsealed run, a head the blocks do not hold is still `head_not_in_run`: the record names a block the trace given does not have, whatever the reason.

Deviation signals (`docs/rfcs/deviation-signals.md`) are computed from the run as before and reported on their own. A signal is not a finding here and does not change the outcome.

## 7. What `consistent` does not establish

- That the record or the trace is true. Both are signed statements by their producers; `consistent` says they agree.
- That the run did nothing the edges did not see. A seal makes the end of each chain checkable, not what never crossed an edge.
- Anything about calls a transcript was not given for, beyond their count.

## 8. Alternatives considered

- **A digest over all block digests in a fixed order**, with no seal. It names a run, but leaves fact 3 open and needs an ordering rule.
- **A Merkle root over the blocks.** It would allow proving one block is in a run without sharing the others. Blocks carry only keyed commitments, so sharing a whole run reveals little; it can be added later as a second digest.
- **The record carries the run digest.** Impossible under fact 1 without making the gateway wait for the wrapper, which couples the two and still fails when the wrapper dies first.
- **The trace replaces the audit chain**, so `tool_transcript.hash` would be the edge's head. One ledger instead of two, but it changes what an existing claim member means: a breaking change, for later.
- **The appraisal changes acceptance.** That would contradict §3.1.2 rule 3, and needs a normative change to §3.1.2 with a sponsor.

## 9. Open questions for review

1. **Requiring a trace.** Should verifiers offer a relying party an option to refuse a record whose appraisal is not `consistent`? It would sit outside Trust Record verification, as a policy the relying party chooses. Whether that is compatible with the intent of §3.1.2 rule 3 is the question.
2. **Concurrent sessions.** Intervals assume one edge's sessions do not overlap within a run, which holds for the producers that exist. Overlapping sessions would need each `tool_call` block to name its session.
3. **Which key.** The design binds the record to a chain by digest, not by key. Should a verifier also require the key that signed the record and the key pinned for the issuing edge to be the same, or listed together?
4. **`audit` now, or one ledger later.** The `audit` member keeps two ledgers in step. Merging them is cleaner and breaking.
5. **Groups.** A multi-agent run is a group of runs joined by delegation blocks. A digest for a whole group is not proposed here.

## 10. If accepted

In order: the schema (`heads`, `records`, `audit`) and both verifiers (`agentrust_trace.behavior` and `verifyRun`) with vectors for each new code; the appraisal in both, with vectors for each outcome and finding; the registry's definition for `behavior-trace`; then producers, a gateway that writes the reference and `audit` members, and a wrapper that writes the seal.
