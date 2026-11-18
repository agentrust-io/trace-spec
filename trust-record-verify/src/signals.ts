/**
 * Deviation signals (docs/rfcs/deviation-signals.md).
 *
 * Experimental. Implements the same rules as agentrust_trace.signals; the
 * signal vectors hold the two to each other. Arithmetic is exact (BigInt), as
 * Python's integers are.
 */

import { blockDigest } from "./behavior.js";
import { verifyContractedRun, type ContractedRunResult, type VerifyContractedRunOptions } from "./contract.js";
import { canonicalize } from "./jcs.js";

export const SIGNAL_RULESET = "agentrust-signals/experimental-v1";

/** Every rule and its fixed severity. `budget` is `hard` at 100% and above. */
export const SIGNAL_SEVERITY: Readonly<Record<string, "info" | "hard">> = Object.freeze({
  "out_of_scope.tool": "info",
  "out_of_scope.model": "info",
  off_plan: "info",
  "first_touch.tool": "info",
  "first_touch.model": "info",
  loop: "info",
  failure_streak: "info",
  budget: "info",
  baseline: "info",
  silence: "info",
  heartbeat_missed: "hard",
});

export type Fact = Readonly<Record<string, unknown>>;

export interface RunReport {
  readonly ruleset: string;
  readonly verification: ContractedRunResult;
  /** Sorted facts, or null when the run is rejected. */
  readonly signals: readonly Fact[] | null;
}

const MAX_SAFE = 2n ** 53n - 1n;
const REFUSED = new Set(["deny", "step_up", "defer"]);
const WINDOW_MS = 60_000n;
const CLOCK = "edge_clock";

type Block = {
  edge: string;
  seq: number;
  kind: string;
  t: { observed_at: number };
  body: Record<string, any>;
};
type Entry = [Block, string];
type Contract = Record<string, any>;

function cap(value: bigint): number {
  return Number(value > MAX_SAFE ? MAX_SAFE : value);
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) {
      return (a[i] as number) - (b[i] as number);
    }
  }
  return a.length - b.length;
}

/**
 * Verify a run against its contract and compute its signals. `signals` is null
 * when the run is rejected: signals over blocks that do not verify would
 * describe nothing that happened.
 */
export async function runReport(
  blocks: unknown,
  contract: unknown,
  options: VerifyContractedRunOptions = {},
): Promise<RunReport> {
  const verification = await verifyContractedRun(blocks, contract, options);
  const signals =
    verification.classification === "rejected" ? null : await computeSignals(blocks as Block[], contract as Contract);
  return { ruleset: SIGNAL_RULESET, verification, signals };
}

async function computeSignals(blocks: Block[], contract: Contract): Promise<Fact[]> {
  const digests = await Promise.all(blocks.map((b) => blockDigest(b)));
  const entries: Entry[] = blocks.map((b, i) => [b, digests[i] as string]);
  const chains = new Map<string, Entry[]>();
  for (const entry of [...entries].sort((x, y) => x[0].seq - y[0].seq)) {
    chains.set(entry[0].edge, [...(chains.get(entry[0].edge) ?? []), entry]);
  }
  const knobs = { loop_repeats: 3, failure_streak: 3, budget_percents: [50, 80, 100], ...(contract.signals ?? {}) };
  const beat = { every_seconds: 10, every_blocks: 10, missed_after: 3, ...(contract.heartbeat ?? {}) };
  const facts: Fact[] = [];
  const fact = (signal: string, d: string, members: Record<string, unknown>): void => {
    facts.push({ signal, severity: SIGNAL_SEVERITY[signal], block: d, ...members });
  };

  const tools = chains.get("cmcp") ?? [];
  const calls = tools.filter(([b]) => b.kind === "tool_call");
  const models = (chains.get("model-gateway") ?? []).filter(([b]) => b.kind === "model_call");
  const scope = contract.scope ?? {};

  // Scope and plan: every call the agent attempted, with the decision it got.
  if (Object.hasOwn(scope, "tools")) {
    for (const [b, d] of calls) {
      if (!scope.tools.includes(b.body.tool)) {
        fact("out_of_scope.tool", d, { tool: b.body.tool, decision: b.body.decision });
      }
    }
  }
  if (Object.hasOwn(scope, "models")) {
    for (const [b, d] of models) {
      if (!scope.models.includes(b.body.model)) {
        fact("out_of_scope.model", d, { model: b.body.model });
      }
    }
  }
  if (Object.hasOwn(contract, "plan")) {
    const planned = new Set(contract.plan.map((step: { tool: string }) => step.tool));
    for (const [b, d] of calls) {
      if (!planned.has(b.body.tool)) {
        fact("off_plan", d, { tool: b.body.tool, decision: b.body.decision });
      }
    }
  }

  const seenTools = new Set<string>();
  for (const [b, d] of calls) {
    if (!seenTools.has(b.body.tool)) {
      seenTools.add(b.body.tool);
      fact("first_touch.tool", d, { tool: b.body.tool, decision: b.body.decision });
    }
  }
  const seenModels = new Set<string>();
  for (const [b, d] of models) {
    if (!seenModels.has(b.body.model)) {
      seenModels.add(b.body.model);
      fact("first_touch.model", d, { model: b.body.model });
    }
  }

  // The same tool with the same arguments (equal commitments within a run).
  const repeats = new Map<string, number>();
  for (const [b, d] of calls) {
    const key = JSON.stringify([b.body.tool, b.body.args]);
    const count = (repeats.get(key) ?? 0) + 1;
    repeats.set(key, count);
    if (count === knobs.loop_repeats) {
      fact("loop", d, { tool: b.body.tool, count });
    }
  }

  // Consecutive failures on cMCP's chain.
  let streak = 0;
  for (const [b, d] of tools) {
    const failed =
      ((b.kind === "tool_call" || b.kind === "policy_decision") && REFUSED.has(b.body.decision)) ||
      (b.kind === "tool_result" && b.body.status === "error");
    if (failed) {
      streak += 1;
      if (streak === knobs.failure_streak) {
        fact("failure_streak", d, { count: streak });
      }
    } else if (b.kind === "tool_result") {
      streak = 0;
    }
  }

  // Budgets: each percentage of each limit, at the block that reaches it.
  const timeline = [...entries].sort(
    (x, y) =>
      x[0].t.observed_at - y[0].t.observed_at ||
      (x[0].edge < y[0].edge ? -1 : x[0].edge > y[0].edge ? 1 : 0) ||
      x[0].seq - y[0].seq,
  );
  const start = blocks.find((b) => b.kind === "run_start") as Block;
  const startMs = BigInt(start.t.observed_at);
  const limits = contract.limits ?? {};
  const percents = [...knobs.budget_percents].sort((a: number, b: number) => a - b);

  const budget = (
    limit: string,
    of: bigint,
    scale: bigint,
    usage: [string, bigint][],
    extra: Record<string, unknown> = {},
  ): void => {
    const pending = [...percents];
    for (const [d, used] of usage) {
      while (pending.length > 0 && used * 100n >= BigInt(pending[0] as number) * of * scale) {
        const percent = pending.shift() as number;
        facts.push({
          signal: "budget",
          severity: percent >= 100 ? "hard" : "info",
          block: d,
          limit,
          percent,
          used: cap(used),
          of: cap(of * scale),
          ...extra,
        });
      }
    }
  };

  if (Object.hasOwn(limits, "max_steps")) {
    budget("max_steps", BigInt(limits.max_steps), 1n, calls.map(([, d], i) => [d, BigInt(i + 1)]));
  }
  for (const [limit, member] of [
    ["max_input_tokens", "input_tokens"],
    ["max_output_tokens", "output_tokens"],
  ] as const) {
    if (Object.hasOwn(limits, limit)) {
      let total = 0n;
      const usage: [string, bigint][] = [];
      for (const [b, d] of models) {
        total += BigInt(b.body.usage?.[member] ?? 0);
        usage.push([d, total]);
      }
      budget(limit, BigInt(limits[limit]), 1n, usage);
    }
  }
  if (Object.hasOwn(limits, "max_seconds")) {
    const elapsed: [string, bigint][] = timeline.map(([b, d]) => [d, BigInt(b.t.observed_at) - startMs]);
    budget("max_seconds", BigInt(limits.max_seconds), 1000n, elapsed, { basis: CLOCK });
  }

  // Baseline: calls to one tool within any 60 s, by cMCP's clock.
  const baseline: Record<string, number> = contract.baseline?.max_calls_per_tool_per_min ?? {};
  for (const tool of Object.keys(baseline)) {
    const most = baseline[tool] as number;
    const times: bigint[] = [];
    let over = false;
    for (const [b, d] of calls) {
      if (b.body.tool !== tool) {
        continue;
      }
      const now = BigInt(b.t.observed_at);
      times.push(now);
      const count = times.filter((t) => now - WINDOW_MS < t && t <= now).length;
      if (count > most && !over) {
        fact("baseline", d, { tool, count, baseline: most, basis: CLOCK });
      }
      over = count > most;
    }
  }

  // Silence and heartbeats: gaps longer than missed_after heartbeat intervals.
  const threshold = BigInt(beat.every_seconds) * BigInt(beat.missed_after) * 1000n;
  for (let i = 1; i < timeline.length; i++) {
    const [b1, d1] = timeline[i - 1] as Entry;
    const [b2, d2] = timeline[i] as Entry;
    const gap = BigInt(b2.t.observed_at) - BigInt(b1.t.observed_at);
    if (gap > threshold) {
      fact("silence", d2, { after: d1, gap_ms: Number(gap), basis: CLOCK });
    }
  }
  const end = (chains.get("wrapper") ?? []).find(([b]) => b.kind === "run_end");
  const edges = Object.keys(contract.edge_keys).sort();
  for (const edge of edges) {
    let last = startMs;
    for (const [b, d] of chains.get(edge) ?? []) {
      const now = BigInt(b.t.observed_at);
      if (now - last > threshold) {
        fact("heartbeat_missed", d, { edge, gap_ms: Number(now - last), basis: CLOCK });
      }
      last = now;
    }
    if (end !== undefined && edge !== "wrapper") {
      const gap = BigInt(end[0].t.observed_at) - last;
      if (gap > threshold) {
        fact("heartbeat_missed", end[1], { edge, gap_ms: Number(gap), basis: CLOCK });
      }
    }
  }

  const keyed = facts.map((f) => [canonicalize(f), f] as const);
  keyed.sort((x, y) => compareBytes(x[0], y[0]));
  return keyed.map(([, f]) => f);
}
