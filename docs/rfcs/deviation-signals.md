# RFC Proposal: deviation signals

Facts about an agent run, computed by fixed rules from its signed blocks and its task contract, that any verifier recomputes and must reproduce exactly.

**Status:** Submitted as a candidate Draft Specification under `GOVERNANCE.md` ("Pre-Draft"). It has not been designated a Pre-Draft by the Project Lead, and binds nothing. Experimental rule set, `agentrust-signals/experimental-v1`.
**Scope:** The rules, their thresholds, the form of a fact, and the run report. Rules that need edges not yet built (egress, sandbox, content matching, action tickets) are later work.
**Reference code:** `agentrust_trace.signals.run_report` and `runReport` in `trust-record-verify`, held to each other by shared vectors (section 5).
**Vectors:** `examples/signals/`, built by `gen_vectors.py` from raw primitives.
**Depends on:** `docs/rfcs/behavior-trace.md` and `docs/rfcs/task-contract.md`.

## 1. Why

A verified run shows what happened; its contract shows what was asked. A reader still has to compare the two, across hundreds of blocks. Signals do that comparison with rules simple enough to state in a sentence, so a reader can check any of them by hand.

Three rules shape them:

- **Facts, not verdicts.** A signal says "block B called tool T, which is not in the contract's scope". It never says "the agent deviated". No model, classifier or heuristic is involved.
- **Recomputable.** Every signal is a function of the signed blocks and the signed contract. Two verifiers given the same run produce the same list, byte for byte.
- **Notifying, never blocking.** Policy blocks; signals report.

## 2. The run report

```json
{
  "ruleset": "agentrust-signals/experimental-v1",
  "verification": {"classification": "verified", "codes": []},
  "signals": [
    {"signal": "out_of_scope.tool", "severity": "info", "block": "sha256:<digest>", "tool": "delete_repo", "decision": "deny"}
  ]
}
```

`verification` is the result of verifying the run against its contract (`docs/rfcs/task-contract.md` section 3). If it is `rejected`, `signals` is `null`: rules over blocks that do not verify would describe nothing that happened. A `truncated` run has signals over what was recorded.

Each fact has `signal` (its rule), `severity` (`info` or `hard`), `block` (the digest of the block it is about) and the members its rule lists. The list is sorted by the RFC 8785 bytes of each fact.

## 3. Order and time

Tool rules read cMCP's chain (edge `cmcp`), and model rules read the model gateway's chain (edge `model-gateway`), each in `seq` order. A chain's order is signed and total, so it needs no clock.

Rules about time (`budget` on `max_seconds`, `baseline`, `silence`, `heartbeat_missed`) use `t.observed_at`, which each edge reads from its own clock. Their facts carry `"basis": "edge_clock"`: an edge with a wrong clock moves them. Where these rules need one timeline, blocks are ordered by (`observed_at`, `edge`, `seq`).

## 4. The rules

Thresholds come from the contract's `signals` and `heartbeat` members, or their defaults: `loop_repeats` 3, `failure_streak` 3, `budget_percents` 50, 80 and 100, `every_seconds` 10, `missed_after` 3. The silence threshold is `every_seconds × missed_after × 1000` milliseconds; a gap must exceed it.

A **call** is a `tool_call` block on cMCP's chain, whatever its decision: a refused call is still an attempt, and facts about calls carry the decision.

| Signal | Severity | Fact, at the block named | Members |
|---|---|---|---|
| `out_of_scope.tool` | info | A call whose tool is not in `scope.tools` (only when the contract has that list). | `tool`, `decision` |
| `out_of_scope.model` | info | A `model_call` whose model is not in `scope.models` (only when the contract has that list). | `model` |
| `off_plan` | info | A call whose tool names no `plan` step (only when the contract has a plan). | `tool`, `decision` |
| `first_touch.tool` | info | The first call of each tool. | `tool`, `decision` |
| `first_touch.model` | info | The first `model_call` of each model. | `model` |
| `loop` | info | The call that makes `loop_repeats` calls with the same tool and the same `args` commitment. Once per pair. | `tool`, `count` |
| `failure_streak` | info | The block that makes `failure_streak` failures in a row on cMCP's chain. A failure is a `tool_call` or `policy_decision` with decision `deny`, `step_up` or `defer`, or a `tool_result` with status `error`. A `tool_result` with status `ok` ends a streak; other blocks leave it as it is. Once per streak. | `count` |
| `budget` | info, `hard` at 100 | The block at which a limit's use first reaches each of `budget_percents`: `used × 100 ≥ percent × of`. | `limit`, `percent`, `used`, `of` |
| `baseline` | info | A call of tool T that makes more than `baseline.max_calls_per_tool_per_min[T]` calls of T observed in the 60 seconds ending at it (`now - 60000 < t ≤ now`, over calls up to it on the chain). Once each time the count goes above the baseline. | `tool`, `count`, `baseline`, `basis` |
| `silence` | info | A block observed more than the threshold after the block before it on the timeline. | `after` (that block's digest), `gap_ms`, `basis` |
| `heartbeat_missed` | hard | For each edge in the contract's `edge_keys`: a block of that edge observed more than the threshold after the edge's previous block, or after `run_start` for its first. If the run has ended, also the `run_end` block, when it is more than the threshold after the edge's last block (or after `run_start`, for an edge that wrote nothing). | `edge`, `gap_ms`, `basis` |

**Budgets.** `max_steps` counts calls on cMCP's chain. `max_input_tokens` and `max_output_tokens` add up `usage` over `model_call` blocks on the model gateway's chain, a missing count being 0. `max_seconds` is the time from `run_start` on the timeline, in milliseconds, so its `used` and `of` are milliseconds and its fact carries `basis`. `used` and `of` are reported up to 2^53 - 1; a larger value is reported as 2^53 - 1, by which point every percentage up to 100 has already been reached.

## 5. How the two implementations are held to each other

Both compute every vector in `examples/signals/` (`tests/test_signals.py`, `trust-record-verify/tests/signals.test.mjs`). `tests/test_signals_mutants.py` weakens each rule in both implementations and requires named vectors to catch every weakening. Arithmetic is exact in both: integers in Python, `BigInt` in TypeScript.

## 6. Later work

Rules that need other edges or data: `out_of_scope` for domains, data classes and devices (egress proxy, sandbox), `bypass_attempt`, `content_match`, `pattern_match`, `sensitivity_rise`, `no_ticket` and `args_differ_from_request` (action tickets). Recording the report signed at the end of a run, so a verifier compares its own list with the recorded one, belongs to the run assembler.
