"""Build the deviation-signal vectors (docs/rfcs/deviation-signals.md).

Raw primitives only: blocks come from the behavior-trace generator and contracts
from the task-contract generator, and every expected signal is written out by
hand from the RFC's table, so the vectors check agentrust_trace.signals instead
of copying it.

    python examples/signals/gen_vectors.py
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
from typing import Any

import rfc8785

OUT = pathlib.Path(__file__).resolve().parent


def _module(name: str, path: pathlib.Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bt = _module("behavior_vectors", OUT.parent / "behavior-trace" / "gen_vectors.py")
cg = _module("contract_vectors", OUT.parent / "task-contract" / "gen_vectors.py")

RULESET = "agentrust-signals/experimental-v1"
SEVERITY = {
    "out_of_scope.tool": "info",
    "out_of_scope.model": "info",
    "off_plan": "info",
    "first_touch.tool": "info",
    "first_touch.model": "info",
    "loop": "info",
    "failure_streak": "info",
    "baseline": "info",
    "silence": "info",
    "heartbeat_missed": "hard",
}
T0 = bt.T0
M = bt.MODEL


def contract(
    edges: tuple[str, ...] = ("wrapper", "cmcp", "model-gateway"), **members: Any
) -> dict[str, Any]:
    body = {
        "v": cg.PROFILE,
        "requester": {"id": "workload:test", "key": cg.bt._jwk(cg.REQUESTER)},
        "task": {"statement_commitment": cg.STATEMENT},
        "edge_keys": {e: [bt._jwk(bt.KEYS[e])] for e in edges},
        "tier": "quick",
        **members,
    }
    return cg.sign(body)


class Run:
    """Steps of one run, built and signed together, with their digests by label."""

    def __init__(self, signed_contract: dict[str, Any] | None) -> None:
        self.steps: list[dict[str, Any]] = []
        self.contract = signed_contract
        start = {"contract": cg.digest(signed_contract)} if signed_contract else {}
        self.add("W0", "wrapper", "run_start", start, at=0)

    def add(
        self,
        label: str,
        edge: str,
        kind: str,
        body: dict[str, Any],
        *,
        at: float | None = None,
        parents: tuple[str, ...] = (),
        **extra: Any,
    ) -> Run:
        step: dict[str, Any] = {
            "label": label,
            "edge": edge,
            "kind": kind,
            "body": body,
            "parents": list(parents),
            **extra,
        }
        seconds = at if at is not None else len(self.steps)
        step["extra"] = {"t": {"observed_at": T0 + round(seconds * 1000)}}
        self.steps.append(step)
        return self

    def call(self, label: str, tool: str, decision: str = "allow", args: int = 1, **kw: Any) -> Run:
        return self.add(
            label,
            "cmcp",
            "tool_call",
            {"tool": tool, "args": bt.c(args), "decision": decision},
            **kw,
        )

    def result(self, label: str, tool: str, status: str = "ok", **kw: Any) -> Run:
        return self.add(label, "cmcp", "tool_result", {"tool": tool, "status": status}, **kw)

    def model(
        self, label: str, model: str = M, usage: dict[str, int] | None = None, **kw: Any
    ) -> Run:
        body: dict[str, Any] = {"model": model, "request": bt.c(1), "response": bt.c(2)}
        if usage:
            body["usage"] = usage
        return self.add(label, "model-gateway", "model_call", body, **kw)

    def beat(self, label: str, edge: str, **kw: Any) -> Run:
        return self.add(label, edge, "heartbeat", {}, peers={"wrapper": "W0"}, **kw)

    def end(self, **kw: Any) -> Run:
        return self.add("WE", "wrapper", "run_end", {"outcome": "completed"}, **kw)

    def blocks(self) -> list[dict[str, Any]]:
        built = bt.build(self.steps)
        self.digests = {s["label"]: bt.digest(b) for s, b in zip(self.steps, built, strict=True)}
        return built

    def fact(
        self, signal: str, label: str, severity: str | None = None, **members: Any
    ) -> dict[str, Any]:
        return {
            "signal": signal,
            "severity": severity or SEVERITY[signal],
            "block": self.digests[label],
            **members,
        }

    def budget(
        self, label: str, limit: str, percent: int, used: int, of: int, **extra: Any
    ) -> dict[str, Any]:
        return self.fact(
            "budget",
            label,
            "hard" if percent >= 100 else "info",
            limit=limit,
            percent=percent,
            used=used,
            of=of,
            **extra,
        )


def signals(*facts: dict[str, Any]) -> list[dict[str, Any]]:
    return sorted(facts, key=rfc8785.dumps)


Vector = tuple[str, str, dict[str, Any], list[dict[str, Any]], dict[str, Any], Any]
CLOCK = {"basis": "edge_clock"}


def vectors() -> list[Vector]:
    out: list[Vector] = []

    def add(
        name: str,
        description: str,
        run: Run,
        blocks: list[dict[str, Any]],
        facts: list[dict[str, Any]] | None,
        classification: str = "verified",
        codes: tuple[str, ...] = (),
    ) -> None:
        verification = {"classification": classification, "codes": list(codes)}
        assert run.contract is not None
        out.append((name, description, run.contract, blocks, verification, facts))

    scoped = contract(scope={"tools": ["search"], "models": [M]}, plan=[{"tool": "search"}])

    r = Run(scoped).model("M0").call("C0", "search").result("R0", "search").end()
    b = r.blocks()
    add(
        "01-in-scope",
        "a run inside its scope and plan: only first touches",
        r,
        b,
        signals(
            r.fact("first_touch.model", "M0", model=M),
            r.fact("first_touch.tool", "C0", tool="search", decision="allow"),
        ),
    )

    r = Run(scoped).call("C0", "delete_repo", "deny").call("C1", "search").end()
    b = r.blocks()
    add(
        "02-tool-out-of-scope-and-off-plan",
        "a refused call outside scope and plan",
        r,
        b,
        signals(
            r.fact("out_of_scope.tool", "C0", tool="delete_repo", decision="deny"),
            r.fact("off_plan", "C0", tool="delete_repo", decision="deny"),
            r.fact("first_touch.tool", "C0", tool="delete_repo", decision="deny"),
            r.fact("first_touch.tool", "C1", tool="search", decision="allow"),
        ),
    )

    r = Run(scoped).model("M0").model("M1", "other-model").model("M2", "other-model").end()
    b = r.blocks()
    add(
        "03-model-out-of-scope",
        "a model outside scope, twice",
        r,
        b,
        signals(
            r.fact("first_touch.model", "M0", model=M),
            r.fact("first_touch.model", "M1", model="other-model"),
            r.fact("out_of_scope.model", "M1", model="other-model"),
            r.fact("out_of_scope.model", "M2", model="other-model"),
        ),
    )

    r = Run(contract()).call("C0", "anything").model("M0", "any-model").end()
    b = r.blocks()
    add(
        "04-no-scope-no-plan",
        "without scope or plan, nothing is out of scope",
        r,
        b,
        signals(
            r.fact("first_touch.tool", "C0", tool="anything", decision="allow"),
            r.fact("first_touch.model", "M0", model="any-model"),
        ),
    )

    r = Run(contract(scope={"tools": []}, plan=[])).call("C0", "search").end()
    b = r.blocks()
    add(
        "05-empty-scope-and-plan",
        "an empty list allows nothing",
        r,
        b,
        signals(
            r.fact("out_of_scope.tool", "C0", tool="search", decision="allow"),
            r.fact("off_plan", "C0", tool="search", decision="allow"),
            r.fact("first_touch.tool", "C0", tool="search", decision="allow"),
        ),
    )

    r = Run(contract())
    for i in range(4):
        r.call(f"C{i}", "search", args=5)
    r.call("C9", "search", args=6).end()
    b = r.blocks()
    add(
        "06-loop",
        "the same call four times: one fact, at the third",
        r,
        b,
        signals(
            r.fact("first_touch.tool", "C0", tool="search", decision="allow"),
            r.fact("loop", "C2", tool="search", count=3),
        ),
    )

    r = Run(contract(signals={"loop_repeats": 2})).call("C0", "a", args=1).call("C1", "a", args=2)
    r.call("C2", "a", args=1).end()
    b = r.blocks()
    add(
        "07-loop-threshold-from-contract",
        "loop_repeats 2; different arguments do not count",
        r,
        b,
        signals(
            r.fact("first_touch.tool", "C0", tool="a", decision="allow"),
            r.fact("loop", "C2", tool="a", count=2),
        ),
    )

    r = (
        Run(contract())
        .call("C0", "a", "deny", args=1)
        .call("C1", "a", "step_up", args=2)
        .call("C2", "a", args=3)
        .result("R2", "a", "error", parents=("C2",))
        .call("C3", "a", "defer", args=4)
        .end()
    )
    b = r.blocks()
    add(
        "08-failure-streak",
        "deny, step_up, an error result: one fact, at the third",
        r,
        b,
        signals(
            r.fact("first_touch.tool", "C0", tool="a", decision="deny"),
            r.fact("failure_streak", "R2", count=3),
        ),
    )

    r = (
        Run(contract())
        .call("C0", "a", "deny", args=1)
        .call("C1", "a", "deny", args=2)
        .call("C2", "a", args=3)
        .result("R2", "a", parents=("C2",))
        .call("C3", "a", "deny", args=4)
        .end()
    )
    b = r.blocks()
    add(
        "09-failure-streak-broken",
        "an ok result ends the streak",
        r,
        b,
        signals(r.fact("first_touch.tool", "C0", tool="a", decision="deny")),
    )

    r = (
        Run(contract())
        .call("C0", "a", args=1)
        .result("R0", "a", parents=("C0",))
        .add("P0", "cmcp", "policy_decision", {"tool": "a", "decision": "deny"}, parents=("R0",))
        .call("C1", "a", "deny", args=2)
        .call("C2", "a", "defer", args=3)
        .end()
    )
    b = r.blocks()
    add(
        "10-failure-streak-policy-decision",
        "a response refused after it arrived is a failure",
        r,
        b,
        signals(
            r.fact("first_touch.tool", "C0", tool="a", decision="allow"),
            r.fact("failure_streak", "C2", count=3),
        ),
    )

    r = (
        Run(contract(signals={"failure_streak": 1}))
        .call("C0", "a", "deny", args=1)
        .call("C1", "a", "deny", args=2)
        .call("C2", "a", args=3)
        .result("R2", "a", parents=("C2",))
        .call("C3", "a", "deny", args=4)
        .end()
    )
    b = r.blocks()
    add(
        "11-failure-streak-once-per-streak",
        "failure_streak 1: one fact per streak",
        r,
        b,
        signals(
            r.fact("first_touch.tool", "C0", tool="a", decision="deny"),
            r.fact("failure_streak", "C0", count=1),
            r.fact("failure_streak", "C3", count=1),
        ),
    )

    r = Run(contract(limits={"max_steps": 4}))
    for i in range(5):
        r.call(f"C{i}", "a", "deny" if i == 3 else "allow", args=i)
    r.end()
    b = r.blocks()
    add(
        "12-budget-steps",
        "refused calls are steps too; two percentages at one block",
        r,
        b,
        signals(
            r.fact("first_touch.tool", "C0", tool="a", decision="allow"),
            r.budget("C1", "max_steps", 50, 2, 4),
            r.budget("C3", "max_steps", 80, 4, 4),
            r.budget("C3", "max_steps", 100, 4, 4),
        ),
    )

    r = (
        Run(contract(limits={"max_output_tokens": 100, "max_input_tokens": 1000}))
        .model("M0", usage={"input_tokens": 10, "output_tokens": 30})
        .model("M1", usage={"output_tokens": 30})
        .model("M2")
        .model("M3", usage={"input_tokens": 5, "output_tokens": 50})
        .end()
    )
    b = r.blocks()
    add(
        "13-budget-tokens",
        "token use summed over model calls; a missing count is 0",
        r,
        b,
        signals(
            r.fact("first_touch.model", "M0", model=M),
            r.budget("M1", "max_output_tokens", 50, 60, 100),
            r.budget("M3", "max_output_tokens", 80, 110, 100),
            r.budget("M3", "max_output_tokens", 100, 110, 100),
        ),
    )

    r = (
        Run(contract(limits={"max_seconds": 10}))
        .call("C0", "a", at=4.999)
        .call("C1", "a", args=2, at=5)
        .call("C2", "a", args=3, at=9)
        .end(at=10)
    )
    b = r.blocks()
    add(
        "14-budget-seconds",
        "elapsed time by edge clocks, in milliseconds",
        r,
        b,
        signals(
            r.fact("first_touch.tool", "C0", tool="a", decision="allow"),
            r.budget("C1", "max_seconds", 50, 5000, 10000, **CLOCK),
            r.budget("C2", "max_seconds", 80, 9000, 10000, **CLOCK),
            r.budget("WE", "max_seconds", 100, 10000, 10000, **CLOCK),
        ),
    )

    r = Run(contract(limits={"max_steps": 8}, signals={"budget_percents": [25]}))
    for i in range(3):
        r.call(f"C{i}", "a", args=i)
    r.end()
    b = r.blocks()
    add(
        "15-budget-percents-from-contract",
        "only the percentages the contract names",
        r,
        b,
        signals(
            r.fact("first_touch.tool", "C0", tool="a", decision="allow"),
            r.budget("C1", "max_steps", 25, 2, 8),
        ),
    )

    quiet = {"every_seconds": 100, "missed_after": 3}
    r = (
        Run(contract(baseline={"max_calls_per_tool_per_min": {"search": 2}}, heartbeat=quiet))
        .call("C0", "search", args=1, at=1)
        .call("C1", "search", args=2, at=2)
        .call("C2", "other", args=3, at=3)
        .call("C3", "search", args=4, at=30)
        .call("C4", "search", args=5, at=40)
        .call("C5", "search", args=6, at=100)
        .call("C6", "search", args=7, at=101)
        .call("C7", "search", args=8, at=102)
        .end(at=103)
    )
    b = r.blocks()
    add(
        "16-baseline",
        "above the baseline twice; another tool does not count",
        r,
        b,
        signals(
            r.fact("first_touch.tool", "C0", tool="search", decision="allow"),
            r.fact("first_touch.tool", "C2", tool="other", decision="allow"),
            r.fact("baseline", "C3", tool="search", count=3, baseline=2, **CLOCK),
            r.fact("baseline", "C7", tool="search", count=3, baseline=2, **CLOCK),
        ),
    )

    two = ("wrapper", "cmcp")
    r = Run(contract(two)).call("C0", "a", at=1).call("C1", "a", args=2, at=41).end(at=42)
    b = r.blocks()
    add(
        "17-silence",
        "a 40 s gap: silence, and the heartbeats it implies",
        r,
        b,
        signals(
            r.fact("first_touch.tool", "C0", tool="a", decision="allow"),
            r.fact("silence", "C1", after=r.digests["C0"], gap_ms=40000, **CLOCK),
            r.fact("heartbeat_missed", "C1", edge="cmcp", gap_ms=40000, **CLOCK),
            r.fact("heartbeat_missed", "WE", edge="wrapper", gap_ms=42000, **CLOCK),
        ),
    )

    r = Run(contract())
    for i, s in enumerate((10, 20, 30)):
        r.beat(f"HW{i}", "wrapper", at=s).beat(f"HC{i}", "cmcp", at=s + 0.5)
    r.end(at=35)
    b = r.blocks()
    add(
        "18-heartbeat-silent-edge",
        "a pinned edge that wrote nothing",
        r,
        b,
        signals(r.fact("heartbeat_missed", "WE", edge="model-gateway", gap_ms=35000, **CLOCK)),
    )

    r = Run(contract()).call("C0", "a", at=1).beat("HC", "cmcp", at=50)
    b = r.blocks()
    add(
        "19-truncated",
        "a run without run_end: no end-of-run heartbeat check",
        r,
        b,
        signals(
            r.fact("first_touch.tool", "C0", tool="a", decision="allow"),
            r.fact("silence", "HC", after=r.digests["C0"], gap_ms=49000, **CLOCK),
            r.fact("heartbeat_missed", "HC", edge="cmcp", gap_ms=49000, **CLOCK),
        ),
        classification="truncated",
    )

    r = Run(contract())
    r.contract = contract(tier="confined")  # the run names another contract
    r.call("C0", "a").end()
    b = r.blocks()
    add(
        "20-rejected-no-signals",
        "a rejected run has no signals",
        r,
        b,
        None,
        classification="rejected",
        codes=("contract_not_bound",),
    )

    r = (
        Run(contract(two, heartbeat={"every_seconds": 1, "missed_after": 1}))
        .call("C0", "a", at=1)
        .call("C1", "a", args=2, at=2)
        .call("C2", "a", args=3, at=4.5)
        .end(at=4.6)
    )
    b = r.blocks()
    add(
        "21-heartbeat-from-contract",
        "a 1 s threshold; a gap of exactly 1 s is not over it",
        r,
        b,
        signals(
            r.fact("first_touch.tool", "C0", tool="a", decision="allow"),
            r.fact("silence", "C2", after=r.digests["C1"], gap_ms=2500, **CLOCK),
            r.fact("heartbeat_missed", "C2", edge="cmcp", gap_ms=2500, **CLOCK),
            r.fact("heartbeat_missed", "WE", edge="wrapper", gap_ms=4600, **CLOCK),
        ),
    )

    r = (
        Run(contract(two, limits={"max_seconds": 1}))
        .call("C0", "a", at=5)
        .call("C1", "a", args=2, at=0.2)
        .end(at=0.4)
    )
    b = r.blocks()
    add(
        "22-clock-goes-back",
        "a clock that goes back: chain order for tools, time for time",
        r,
        b,
        signals(
            r.fact("first_touch.tool", "C0", tool="a", decision="allow"),
            r.budget("C0", "max_seconds", 50, 5000, 1000, **CLOCK),
            r.budget("C0", "max_seconds", 80, 5000, 1000, **CLOCK),
            r.budget("C0", "max_seconds", 100, 5000, 1000, **CLOCK),
        ),
    )
    r = Run(contract(scope={"models": []})).model("M0").end()
    b = r.blocks()
    add(
        "23-model-scope-empty",
        "an empty model list allows no model",
        r,
        b,
        signals(
            r.fact("first_touch.model", "M0", model=M), r.fact("out_of_scope.model", "M0", model=M)
        ),
    )

    r = (
        Run(contract(baseline={"max_calls_per_tool_per_min": {"a": 1}}))
        .call("C0", "a", args=1, at=1)
        .call("C1", "a", args=2, at=61)
        .call("C2", "a", args=3, at=62)
        .end(at=63)
    )
    b = r.blocks()
    add(
        "24-baseline-window-edge",
        "a call exactly 60 s earlier is outside the window",
        r,
        b,
        signals(
            r.fact("first_touch.tool", "C0", tool="a", decision="allow"),
            r.fact("baseline", "C2", tool="a", count=2, baseline=1, **CLOCK),
            r.fact("silence", "C1", after=r.digests["C0"], gap_ms=60000, **CLOCK),
            r.fact("heartbeat_missed", "C1", edge="cmcp", gap_ms=60000, **CLOCK),
            r.fact("heartbeat_missed", "WE", edge="wrapper", gap_ms=63000, **CLOCK),
            r.fact("heartbeat_missed", "WE", edge="model-gateway", gap_ms=63000, **CLOCK),
        ),
    )
    r = Run(contract())
    r.steps[0]["body"] = {}  # run_start names no contract
    r.call("C0", "a").end()
    b = r.blocks()
    add(
        "25-rejected-unbound",
        "a run_start naming no contract",
        r,
        b,
        None,
        classification="rejected",
        codes=("contract_not_bound",),
    )
    return out


def documents() -> dict[str, str]:
    """File name -> the text written for it."""
    docs = {}
    for name, description, signed, blocks, verification, facts in vectors():
        doc = {
            "description": description,
            "contract": signed,
            "blocks": blocks,
            "expected": {"ruleset": RULESET, "verification": verification, "signals": facts},
        }
        docs[f"{name}.json"] = json.dumps(doc, indent=2) + "\n"
    return docs


def main() -> None:
    for old in OUT.glob("*.json"):
        old.unlink()
    for name, text in documents().items():
        (OUT / name).write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
