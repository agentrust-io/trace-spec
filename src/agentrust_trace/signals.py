"""Deviation signals (docs/rfcs/deviation-signals.md).

Experimental. Each signal is a fixed rule over a verified run and its task
contract, producing facts ("block B called tool T, which is outside the
contract's scope"), never judgements. A verifier recomputes them and must get
exactly the same list.

Bad configuration raises ValueError, as in agentrust_trace.contract.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from agentrust_trace.behavior import MAX_BLOCKS, _jcs, block_digest
from agentrust_trace.contract import verify_contracted_run

RULESET = "agentrust-signals/experimental-v1"

#: Thresholds a contract's ``signals`` member may override.
DEFAULTS: dict[str, Any] = {
    "loop_repeats": 3, "failure_streak": 3, "budget_percents": [50, 80, 100],
}
#: The heartbeat defaults of the trust design (a contract's ``heartbeat`` overrides them).
HEARTBEAT_DEFAULTS: dict[str, int] = {"every_seconds": 10, "every_blocks": 10, "missed_after": 3}

#: Every rule and its fixed severity. ``budget`` is ``hard`` at 100% and above.
SEVERITY: dict[str, str] = {
    "out_of_scope.tool": "info",
    "out_of_scope.model": "info",
    "off_plan": "info",
    "first_touch.tool": "info",
    "first_touch.model": "info",
    "loop": "info",
    "failure_streak": "info",
    "budget": "info",
    "baseline": "info",
    "silence": "info",
    "heartbeat_missed": "hard",
}

_MAX_SAFE = 2**53 - 1
_REFUSED = frozenset({"deny", "step_up", "defer"})
_WINDOW_MS = 60_000
_CLOCK = "edge_clock"


def run_report(
    blocks: Any,
    contract: Any,
    *,
    trusted_requesters: Any = None,
    max_blocks: int | None = MAX_BLOCKS,
) -> dict[str, Any]:
    """Verify a run against its contract and compute its signals.

    Returns ``{"ruleset", "verification", "signals"}``. ``verification`` is what
    verify_contracted_run returns. ``signals`` is the sorted list of facts, or
    None when the run is rejected: signals over blocks that do not verify would
    describe nothing that happened.
    """
    verification = verify_contracted_run(
        blocks, contract, trusted_requesters=trusted_requesters, max_blocks=max_blocks
    )
    signals = None if verification["classification"] == "rejected" else _signals(blocks, contract)
    return {"ruleset": RULESET, "verification": verification, "signals": signals}


def _signals(blocks: list[dict[str, Any]], contract: dict[str, Any]) -> list[dict[str, Any]]:
    """The facts for a run that verify_contracted_run did not reject."""
    digests = [block_digest(b) for b in blocks]
    chains: dict[str, list[tuple[dict[str, Any], str]]] = defaultdict(list)
    for block, d in sorted(zip(blocks, digests, strict=True), key=lambda bd: bd[0]["seq"]):
        chains[block["edge"]].append((block, d))
    knobs = {**DEFAULTS, **contract.get("signals", {})}
    beat = {**HEARTBEAT_DEFAULTS, **contract.get("heartbeat", {})}
    facts: list[dict[str, Any]] = []

    def fact(signal: str, d: str, **members: Any) -> None:
        facts.append({"signal": signal, "severity": SEVERITY[signal], "block": d, **members})

    tools = chains.get("cmcp", [])
    calls = [(b, d) for b, d in tools if b["kind"] == "tool_call"]
    models = [(b, d) for b, d in chains.get("model-gateway", []) if b["kind"] == "model_call"]
    scope = contract.get("scope", {})

    # Scope and plan: every call the agent attempted, with the decision it got.
    if "tools" in scope:
        for b, d in calls:
            if b["body"]["tool"] not in scope["tools"]:
                fact("out_of_scope.tool", d, tool=b["body"]["tool"], decision=b["body"]["decision"])
    if "models" in scope:
        for b, d in models:
            if b["body"]["model"] not in scope["models"]:
                fact("out_of_scope.model", d, model=b["body"]["model"])
    if "plan" in contract:
        planned = {step["tool"] for step in contract["plan"]}
        for b, d in calls:
            if b["body"]["tool"] not in planned:
                fact("off_plan", d, tool=b["body"]["tool"], decision=b["body"]["decision"])

    seen_tools: set[str] = set()
    for b, d in calls:
        if b["body"]["tool"] not in seen_tools:
            seen_tools.add(b["body"]["tool"])
            fact("first_touch.tool", d, tool=b["body"]["tool"], decision=b["body"]["decision"])
    seen_models: set[str] = set()
    for b, d in models:
        if b["body"]["model"] not in seen_models:
            seen_models.add(b["body"]["model"])
            fact("first_touch.model", d, model=b["body"]["model"])

    # The same tool with the same arguments (equal commitments within a run).
    repeats: dict[tuple[str, str], int] = defaultdict(int)
    for b, d in calls:
        key = (b["body"]["tool"], b["body"]["args"])
        repeats[key] += 1
        if repeats[key] == knobs["loop_repeats"]:
            fact("loop", d, tool=key[0], count=repeats[key])

    # Consecutive failures on cMCP's chain: a refused call or response, or an
    # error result. An ok result ends the streak; an allowed call waits for its result.
    streak = 0
    for b, d in tools:
        body = b["body"]
        failed = (
            (b["kind"] in ("tool_call", "policy_decision") and body["decision"] in _REFUSED)
            or (b["kind"] == "tool_result" and body["status"] == "error")
        )
        if failed:
            streak += 1
            if streak == knobs["failure_streak"]:
                fact("failure_streak", d, count=streak)
        elif b["kind"] == "tool_result":
            streak = 0

    # Budgets: each percentage of each limit, at the block that reaches it.
    timeline = sorted(
        zip(blocks, digests, strict=True),
        key=lambda bd: (bd[0]["t"]["observed_at"], bd[0]["edge"], bd[0]["seq"]),
    )
    start = next(b for b in blocks if b["kind"] == "run_start")
    start_ms = start["t"]["observed_at"]
    limits = contract.get("limits", {})
    percents = sorted(knobs["budget_percents"])

    def budget(limit: str, of: int, scale: int, usage: list[tuple[str, int]], **extra: Any) -> None:
        pending = list(percents)
        for d, used in usage:
            while pending and used * 100 >= pending[0] * of * scale:
                percent = pending.pop(0)
                facts.append({
                    "signal": "budget", "severity": "hard" if percent >= 100 else "info",
                    "block": d, "limit": limit, "percent": percent,
                    "used": min(used, _MAX_SAFE), "of": min(of * scale, _MAX_SAFE), **extra,
                })

    if "max_steps" in limits:
        budget("max_steps", limits["max_steps"], 1, [(d, i) for i, (_, d) in enumerate(calls, 1)])
    tokens = (("max_input_tokens", "input_tokens"), ("max_output_tokens", "output_tokens"))
    for limit, member in tokens:
        if limit in limits:
            total, usage = 0, []
            for b, d in models:
                total += b["body"].get("usage", {}).get(member, 0)
                usage.append((d, total))
            budget(limit, limits[limit], 1, usage)
    if "max_seconds" in limits:
        elapsed = [(d, b["t"]["observed_at"] - start_ms) for b, d in timeline]
        budget("max_seconds", limits["max_seconds"], 1000, elapsed, basis=_CLOCK)

    # Baseline: calls to one tool within any 60 s, by cMCP's clock. One fact
    # each time the count goes above the baseline.
    for tool, most in contract.get("baseline", {}).get("max_calls_per_tool_per_min", {}).items():
        times: list[int] = []
        over = False
        for b, d in calls:
            if b["body"]["tool"] != tool:
                continue
            now = b["t"]["observed_at"]
            times.append(now)
            count = sum(1 for t in times if now - _WINDOW_MS < t <= now)
            if count > most and not over:
                fact("baseline", d, tool=tool, count=count, baseline=most, basis=_CLOCK)
            over = count > most

    # Silence and heartbeats: gaps longer than missed_after heartbeat intervals.
    threshold = beat["every_seconds"] * beat["missed_after"] * 1000
    for (b1, d1), (b2, d2) in zip(timeline, timeline[1:], strict=False):
        gap = b2["t"]["observed_at"] - b1["t"]["observed_at"]
        if gap > threshold:
            fact("silence", d2, after=d1, gap_ms=gap, basis=_CLOCK)
    end = next(((b, d) for b, d in chains["wrapper"] if b["kind"] == "run_end"), None)
    for edge in sorted(contract["edge_keys"]):
        last = start_ms
        for b, d in chains.get(edge, []):
            gap = b["t"]["observed_at"] - last
            if gap > threshold:
                fact("heartbeat_missed", d, edge=edge, gap_ms=gap, basis=_CLOCK)
            last = b["t"]["observed_at"]
        if end is not None and edge != "wrapper":
            gap = end[0]["t"]["observed_at"] - last
            if gap > threshold:
                fact("heartbeat_missed", end[1], edge=edge, gap_ms=gap, basis=_CLOCK)

    return sorted(facts, key=_jcs)
