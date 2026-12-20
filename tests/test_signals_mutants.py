"""Near-miss mutants of every deviation-signal rule, in both implementations.

Each mutant reads one rule the way a plausible implementation might, and the
named vectors must be among those that catch it. As in
tests/test_behavior_trace_mutants.py: the unmutated code must pass first, every
rewrite must hit exactly one site, and a sanity mutant must be killed.
"""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import types
from typing import Any

import pytest

from tests.test_trust_record_verify_citations_and_platform import PACKAGE, _ensure_built

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src" / "agentrust_trace" / "signals.py"
VECTORS = sorted((ROOT / "examples" / "signals").glob("*.json"))

# name: (python old, python new, typescript old, typescript new, vectors that must catch it)
MUTANTS: dict[str, tuple[str, str, str, str, list[str]]] = {
    "refused calls left out of scope": (
        'if b["body"]["tool"] not in scope["tools"]:',
        'if b["body"]["tool"] not in scope["tools"] and b["body"]["decision"] != "deny":',
        "if (!scope.tools.includes(b.body.tool)) {",
        'if (!scope.tools.includes(b.body.tool) && b.body.decision !== "deny") {',
        ["02-tool-out-of-scope-and-off-plan"]),
    "model scope not checked": (
        'if b["body"]["model"] not in scope["models"]:', "if False:",
        "if (!scope.models.includes(b.body.model)) {", "if (false) {",
        ["03-model-out-of-scope", "23-model-scope-empty"]),
    "plan not checked": (
        'if b["body"]["tool"] not in planned:', "if False:",
        "if (!planned.has(b.body.tool)) {", "if (false) {",
        ["02-tool-out-of-scope-and-off-plan", "05-empty-scope-and-plan"]),
    "every call is a first touch": (
        'if b["body"]["tool"] not in seen_tools:', "if True:",
        "if (!seenTools.has(b.body.tool)) {", "if (true) {",
        ["06-loop", "16-baseline"]),
    "a loop fires on every repeat": (
        'if repeats[key] == knobs["loop_repeats"]:', 'if repeats[key] >= knobs["loop_repeats"]:',
        "if (count === knobs.loop_repeats) {", "if (count >= knobs.loop_repeats) {",
        ["06-loop"]),
    "a loop ignores the arguments": (
        'key = (b["body"]["tool"], b["body"]["args"])', 'key = (b["body"]["tool"], "")',
        "const key = JSON.stringify([b.body.tool, b.body.args]);",
        "const key = JSON.stringify([b.body.tool]);",
        ["07-loop-threshold-from-contract"]),
    "an ok result does not end a streak": (
        'elif b["kind"] == "tool_result":', "elif False:",
        'else if (b.kind === "tool_result") {', "else if (false) {",
        ["09-failure-streak-broken"]),
    "an allowed call ends a streak": (
        'elif b["kind"] == "tool_result":', 'elif b["kind"] in ("tool_result", "tool_call"):',
        'else if (b.kind === "tool_result") {',
        'else if (b.kind === "tool_result" || b.kind === "tool_call") {',
        ["08-failure-streak"]),
    "a refused response is not a failure": (
        '(b["kind"] in ("tool_call", "policy_decision") and', '(b["kind"] in ("tool_call",) and',
        '((b.kind === "tool_call" || b.kind === "policy_decision") &&',
        '((b.kind === "tool_call") &&',
        ["10-failure-streak-policy-decision"]),
    "a streak fires on every failure": (
        'if streak == knobs["failure_streak"]:', 'if streak >= knobs["failure_streak"]:',
        "if (streak === knobs.failure_streak) {", "if (streak >= knobs.failure_streak) {",
        ["08-failure-streak", "11-failure-streak-once-per-streak"]),
    "a budget needs more than the percentage": (
        "while pending and used * 100 >= pending[0] * of * scale:",
        "while pending and used * 100 > pending[0] * of * scale:",
        "used * 100n >= BigInt(pending[0]) * of * scale",
        "used * 100n > BigInt(pending[0]) * of * scale",
        ["12-budget-steps", "14-budget-seconds"]),
    "one percentage per block": (
        "while pending and used * 100", "if pending and used * 100",
        "while (pending.length > 0 &&", "if (pending.length > 0 &&",
        ["12-budget-steps", "13-budget-tokens"]),
    "a budget is hard below 100": (
        '"hard" if percent >= 100 else "info"', '"hard" if percent >= 80 else "info"',
        'percent >= 100 ? "hard" : "info"', 'percent >= 80 ? "hard" : "info"',
        ["12-budget-steps", "13-budget-tokens"]),
    "refused calls are not steps": (
        "[(d, i) for i, (_, d) in enumerate(calls, 1)]",
        '[(d, i) for i, (_, d) in enumerate([c for c in calls'
        ' if c[0]["body"]["decision"] != "deny"], 1)]',
        "calls.map(([, d], i) => [d, BigInt(i + 1)])",
        'calls.filter(([b]) => b.body.decision !== "deny").map(([, d], i) => [d, BigInt(i + 1)])',
        ["12-budget-steps"]),
    "the baseline window includes its start": (
        "if now - _WINDOW_MS < t <= now", "if now - _WINDOW_MS <= t <= now",
        "now - WINDOW_MS < t", "now - WINDOW_MS <= t",
        ["24-baseline-window-edge"]),
    "a baseline fires on every call above it": (
        "if count > most and not over:", "if count > most:",
        "if (count > most && !over) {", "if (count > most) {",
        ["16-baseline"]),
    "silence not reported": (
        'fact("silence", d2, after=d1, gap_ms=gap, basis=_CLOCK)', "pass",
        'fact("silence", d2, { after: d1, gap_ms: Number(gap), basis: CLOCK });', ";",
        ["17-silence", "19-truncated"]),
    "a gap equal to the threshold is over it": (
        'beat["missed_after"] * 1000\n', 'beat["missed_after"] * 1000 - 1\n',
        "BigInt(beat.missed_after) * 1000n;", "BigInt(beat.missed_after) * 1000n - 1n;",
        ["21-heartbeat-from-contract"]),
    "a pinned edge that wrote nothing is ignored": (
        'for edge in sorted(contract["edge_keys"]):', "for edge in sorted(chains):",
        "const edges = Object.keys(contract.edge_keys).sort();",
        "const edges = [...chains.keys()].sort();",
        ["18-heartbeat-silent-edge"]),
    "no heartbeat check at the end": (
        'if end is not None and edge != "wrapper":', "if False:",
        'if (end !== undefined && edge !== "wrapper") {', "if (false) {",
        ["18-heartbeat-silent-edge", "24-baseline-window-edge"]),
    "a rejected run gets signals": (
        'signals = None if verification["classification"] == "rejected" else _signals(',
        "signals = None if False else _signals(",
        'verification.classification === "rejected" ? null',
        "false ? null",
        ["20-rejected-no-signals", "25-rejected-unbound"]),
}

# Breaks the rules outright. If this is not killed, the runner measures nothing.
SANITY = ("return sorted(facts, key=_jcs)", "return []",
          "return keyed.map(([, f]) => f);", "return [];")


def _vectors() -> list[tuple[str, dict[str, Any]]]:
    return [(p.stem, json.loads(p.read_text(encoding="utf-8"))) for p in VECTORS]


def _apply(source: str, old: str, new: str) -> str:
    assert source.count(old) == 1, f"mutant site must occur exactly once: {old!r}"
    mutated = source.replace(old, new)
    assert mutated != source
    return mutated


def _python_failing(source: str) -> set[str]:
    module = types.ModuleType("signals_mutant")
    module.__file__ = str(SOURCE)
    exec(compile(source, str(SOURCE), "exec"), module.__dict__)  # noqa: S102
    failing = set()
    for name, v in _vectors():
        try:
            if module.run_report(v["blocks"], v["contract"]) != v["expected"]:
                failing.add(name)
        except Exception:
            failing.add(name)
    return failing


PY_SOURCE = SOURCE.read_text(encoding="utf-8")


def test_python_baseline_passes_every_vector() -> None:
    assert _python_failing(PY_SOURCE) == set()


def test_python_sanity_mutant_is_killed() -> None:
    assert _python_failing(_apply(PY_SOURCE, SANITY[0], SANITY[1]))


@pytest.mark.parametrize("name", list(MUTANTS))
def test_python_mutant_is_killed(name: str) -> None:
    old, new, _, _, killers = MUTANTS[name]
    failing = _python_failing(_apply(PY_SOURCE, old, new))
    assert set(killers) <= failing, f"{name}: caught by {sorted(failing)}"


@pytest.fixture(scope="module")
def typescript_failing(tmp_path_factory: pytest.TempPathFactory) -> dict[str, list[str]]:
    _ensure_built()
    dist = PACKAGE / "dist"
    source = (dist / "signals.js").read_text(encoding="utf-8")
    variants = {"baseline": source, "sanity": _apply(source, SANITY[2], SANITY[3])}
    for name, (_, _, old, new, _) in MUTANTS.items():
        variants[name] = _apply(source, old, new)
    work = tmp_path_factory.mktemp("ts-signal-mutants")
    dirs = {}
    for i, (name, text) in enumerate(variants.items()):
        copy = work / f"m{i}"
        shutil.copytree(dist, copy)
        (copy / "signals.js").write_text(text, encoding="utf-8")
        dirs[name] = str(copy / "index.js")
    script = (
        'import { readFileSync, readdirSync } from "node:fs";'
        'import { join } from "node:path";'
        'import { pathToFileURL } from "node:url";'
        "const [dirsPath, vectorDir] = process.argv.slice(1);"
        "const dirs = JSON.parse(readFileSync(dirsPath, 'utf8'));"
        "const vectors = readdirSync(vectorDir).filter((f) => f.endsWith('.json')).sort()"
        "  .map((f) => [f.slice(0, -5), JSON.parse(readFileSync(join(vectorDir, f), 'utf8'))]);"
        "const out = {};"
        "for (const [name, index] of Object.entries(dirs)) {"
        "  const { runReport } = await import(pathToFileURL(index).href);"
        "  out[name] = [];"
        "  for (const [vname, v] of vectors) {"
        "    let got;"
        "    try { got = await runReport(v.blocks, v.contract); } catch { got = null; }"
        "    if (JSON.stringify(got) !== JSON.stringify(v.expected)) out[name].push(vname);"
        "  }"
        "}"
        "process.stdout.write(JSON.stringify(out));"
    )
    (work / "dirs.json").write_text(json.dumps(dirs), encoding="utf-8")
    done = subprocess.run(
        ["node", "--input-type=module", "-e", script, str(work / "dirs.json"),
         str(VECTORS[0].parent)],
        capture_output=True, text=True, encoding="utf-8", check=True,
    )
    result: dict[str, list[str]] = json.loads(done.stdout)
    return result


def test_typescript_baseline_passes_every_vector(typescript_failing: dict[str, list[str]]) -> None:
    assert typescript_failing["baseline"] == []


def test_typescript_sanity_mutant_is_killed(typescript_failing: dict[str, list[str]]) -> None:
    assert typescript_failing["sanity"]


@pytest.mark.parametrize("name", list(MUTANTS))
def test_typescript_mutant_is_killed(name: str, typescript_failing: dict[str, list[str]]) -> None:
    killers = MUTANTS[name][4]
    failing = set(typescript_failing[name])
    assert set(killers) <= failing, f"{name}: caught by {sorted(failing)}"
