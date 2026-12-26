"""Near-miss mutants of every task-contract rule, in both implementations.

Each mutant weakens one rule the way a careful reviewer might have written it
instead. The named vectors must be among those that catch it. As in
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
SOURCE = ROOT / "src" / "agentrust_trace" / "contract.py"
VECTORS = sorted((ROOT / "examples" / "task-contract").glob("*.json"))

# name: (python old, python new, typescript old, typescript new, vectors that must catch it)
MUTANTS: dict[str, tuple[str, str, str, str, list[str]]] = {
    "schema not checked": (
        "if not _validator().is_valid(contract):", "if not isinstance(contract, dict):",
        "if (!validateContract(contract)) {", "if (!isPlainObject(contract)) {",
        ["05-schema-unknown-member", "08-schema-limit-zero"]),
    "contract edge keys not checked": (
        '_pinned_index(contract["edge_keys"])', "pass",
        "await pinnedIndex(contract.edge_keys);", "void 0;",
        ["36-schema-edge-key-noncanonical", "37-schema-later-edge-key-noncanonical"]),
    "only first key of each contract edge checked": (
        '_pinned_index(contract["edge_keys"])',
        '_pinned_index({edge: keys[:1] for edge, keys in contract["edge_keys"].items()})',
        "await pinnedIndex(contract.edge_keys);",
        "await pinnedIndex(Object.fromEntries(Object.entries(contract.edge_keys)"
        ".map(([edge, keys]) => [edge, keys.slice(0, 1)])));",
        ["37-schema-later-edge-key-noncanonical"]),
    "kid not compared": (
        'if contract["sig"]["kid"] != jwk_thumbprint(jwk):', "if False:",
        "if (c.sig.kid === kid) {", "if (true) {",
        ["17-signature-kid-not-requester"]),
    "signature not checked": (
        "_pubkey_from_jwk(jwk).verify(raw, signed)", "pass",
        "ok = raw !== null && (await verifyEd25519(key, raw, signed));", "ok = raw !== null;",
        ["15-signature-body-changed", "16-signature-other-key"]),
    "trust not checked": (
        "if trusted is not None and jwk_thumbprint(jwk) not in trusted:", "if False:",
        "if (trusted !== null && !trusted.has(kid)) {", "if (false) {",
        ["19-requester-not-trusted", "29-requester-trust-list-empty"]),
    "an empty trust list trusts everyone": (
        "if trusted_requesters is None:", "if not trusted_requesters:",
        "if (trusted === undefined || trusted === null) {",
        "if (trusted === undefined || trusted === null || trusted.length === 0) {",
        ["29-requester-trust-list-empty"]),
    "binding not checked": (
        'if start["body"].get("contract") != contract_digest(contract):', "if False:",
        'if (own(start.body, "contract") !== (await contractDigest(contract))) {', "if (false) {",
        ["20-not-bound-missing", "21-not-bound-other"]),
    "a run naming no contract is accepted": (
        'if start["body"].get("contract") != contract_digest(contract):',
        'if start["body"].get("contract", contract_digest(contract)) != contract_digest(contract):',
        'if (own(start.body, "contract") !== (await contractDigest(contract))) {',
        'if ((own(start.body, "contract") ?? (await contractDigest(contract)))'
        " !== (await contractDigest(contract))) {",
        ["20-not-bound-missing"]),
    "manifest not checked": (
        'if "manifest" in contract and start["body"].get("manifest") != contract["manifest"]:',
        "if False:",
        'if (Object.hasOwn(c, "manifest") && own(start.body, "manifest")'
        ' !== own(c, "manifest")) {',
        "if (false) {",
        ["22-manifest-mismatch", "28-manifest-missing"]),
    "a run naming no manifest is accepted": (
        'and start["body"].get("manifest") != contract["manifest"]:',
        'and start["body"].get("manifest", contract["manifest"]) != contract["manifest"]:',
        'own(start.body, "manifest") !== own(c, "manifest")) {',
        'own(start.body, "manifest") !== undefined'
        ' && own(start.body, "manifest") !== own(c, "manifest")) {',
        ["28-manifest-missing"]),
    "binding judged on a forged run": (
        'if not codes.intersection(BLOCK_CODES) and "run_start_invalid" not in codes:',
        'if "run_start_invalid" not in codes:',
        'if (!blockFault && !codes.has("run_start_invalid")) {',
        'if (!codes.has("run_start_invalid")) {',
        ["27-block-invalid-binding-unchecked"]),
    "edge keys pinned for every edge": (
        'run = verify_run(blocks, contract["edge_keys"], max_blocks=max_blocks)',
        "run = verify_run(blocks, {e: sum(contract['edge_keys'].values(), [])"
        " for e in contract['edge_keys']}, max_blocks=max_blocks)",
        "const run = await verifyRun(blocks, c.edge_keys, { maxBlocks: maxBlocks });",
        "const run = await verifyRun(blocks, Object.fromEntries(Object.keys(c.edge_keys)"
        ".map((e) => [e, Object.values(c.edge_keys).flat()])), { maxBlocks: maxBlocks });",
        ["24-edge-keys-swapped"]),
}

# Breaks the verifier outright. If this is not killed, the runner measures nothing.
SANITY = (
    '    if codes:\n        return {"classification": "rejected", "codes": sorted(codes)}\n'
    "    return run",
    "    return run",
    "if (codes.size > 0) {\n"
    '        return { classification: "rejected", codes: [...codes].sort() };\n'
    "    }\n    return run;",
    "return run;",
)


def _vectors() -> list[tuple[str, dict[str, Any]]]:
    return [(p.stem, json.loads(p.read_text(encoding="utf-8"))) for p in VECTORS]


def _apply(source: str, old: str, new: str) -> str:
    assert source.count(old) == 1, f"mutant site must occur exactly once: {old!r}"
    mutated = source.replace(old, new)
    assert mutated != source
    return mutated


def _python_failing(source: str) -> set[str]:
    module = types.ModuleType("contract_mutant")
    module.__file__ = str(SOURCE)  # the schema is found next to this checkout
    exec(compile(source, str(SOURCE), "exec"), module.__dict__)  # noqa: S102
    failing = set()
    for name, v in _vectors():
        try:
            got = module.verify_contracted_run(
                v["blocks"], v["contract"], trusted_requesters=v["trusted_requesters"]
            )
            if got != v["expected"]:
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
    source = (dist / "contract.js").read_text(encoding="utf-8")
    variants = {"baseline": source, "sanity": _apply(source, SANITY[2], SANITY[3])}
    for name, (_, _, old, new, _) in MUTANTS.items():
        variants[name] = _apply(source, old, new)
    work = tmp_path_factory.mktemp("ts-contract-mutants")
    dirs = {}
    for i, (name, text) in enumerate(variants.items()):
        copy = work / f"m{i}"
        shutil.copytree(dist, copy)
        (copy / "contract.js").write_text(text, encoding="utf-8")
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
        "  const { verifyContractedRun } = await import(pathToFileURL(index).href);"
        "  out[name] = [];"
        "  for (const [vname, v] of vectors) {"
        "    let got;"
        "    try { got = await verifyContractedRun(v.blocks, v.contract,"
        "      { trustedRequesters: v.trusted_requesters }); } catch { got = null; }"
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
