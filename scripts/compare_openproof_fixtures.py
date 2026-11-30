"""Opt-in comparison with OpenProof's pinned, unmodified Go history verifier.

This is a fixture experiment, not a production verifier. The Go API cannot
appraise an approval without a complete receipt history. Such rows are reported
as not comparable, never as a verifier pass or rejection.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile

UPSTREAM_COMMIT = "d85c24a1ec9228de7c4876904f260a0093312b70"
ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "examples/openproof-approval-outcome"
EXPECTED_GO = {
    "01-approval-executed.json": "accepted",
    "02-approval-altered-after-issue.json": "rejected",
    "03-approved-not-executed.json": "not-comparable-no-receipt",
    "04-reference-unresolvable.json": "not-comparable-unresolvable",
    "05-approval-outside-trust.json": "not-comparable-no-receipt",
}


def command(args: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, timeout=300, **kwargs)


def require_clean_pin(checkout: Path) -> None:
    head = command(["git", "-C", str(checkout), "rev-parse", "HEAD"], check=True)
    if head.stdout.strip() != UPSTREAM_COMMIT:
        raise ValueError(f"OpenProof checkout must be at {UPSTREAM_COMMIT}")
    dirty = command(
        ["git", "-C", str(checkout), "status", "--porcelain", "--untracked-files=all", "--ignored"],
        check=True,
    )
    if dirty.stdout.strip():
        raise ValueError("OpenProof checkout must have no modified, untracked or ignored files")


def load_assessor():
    spec = importlib.util.spec_from_file_location(
        "openproof_fixture_assessor", ROOT / "tests/test_openproof_approval_outcome_fixtures.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("Cannot load the Python fixture assessor")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def compare_entry(binary: Path, record: dict, store: dict, directory: Path) -> dict:
    reference, = record["references"]
    entry = store["entries"].get(reference["id"])
    if entry is None:
        return {"outcome": "not-comparable-unresolvable"}
    if entry.get("receipt") is None:
        return {"outcome": "not-comparable-no-receipt"}
    # Pass committed objects unchanged. In these fixtures the receipt is the
    # first event, so a single entry supplies the complete history from genesis.
    checkpoint = entry["checkpoint"]
    package = {
        "version": "openproof-witness/1",
        "requests": [entry["request"]],
        "receipts": [entry["receipt"]],
        "checkpoint": checkpoint,
    }
    values = [store["signed_trust"]["payload"], checkpoint, package]
    paths = [directory / name for name in ("trust.json", "checkpoint.json", "package.json")]
    for path, value in zip(paths, values, strict=True):
        path.write_text(json.dumps(value), encoding="utf-8")
    # Explicit historical replay time, not a current freshness claim.
    replay_time = checkpoint["payload"]["observed_at"]
    result = command([str(binary), "verify", *map(str, paths), str(replay_time)])
    if result.returncode == 0:
        assessment = json.loads(result.stdout)
        if assessment != {
            "status": "receiver_confirmed_and_witnessed",
            "complete_history": True,
            "document_version_continuity_verified": True,
            "verification_scope": "independent_implementation_stateless",
            "physical_effects_proven": False,
        }:
            raise RuntimeError(f"Unexpected upstream assessment: {assessment}")
        outcome = "accepted"
    elif result.returncode == 1 and result.stderr.strip() == "verification_failed":
        assessment = None
        outcome = "rejected"
    else:
        raise RuntimeError(f"Upstream execution failed: {result.returncode}: {result.stderr}")
    return {"outcome": outcome, "replay_time": replay_time, "assessment": assessment}


def compare(checkout: Path, go: str) -> dict:
    require_clean_pin(checkout)
    assessor = load_assessor()
    expected = json.loads((FIXTURES / "expected.json").read_text(encoding="utf-8"))
    if set(expected["cases"]) != set(EXPECTED_GO):
        raise ValueError("Fixture cases changed; review comparison coverage")
    rows = []
    with tempfile.TemporaryDirectory(prefix="openproof-compare-") as temporary:
        directory = Path(temporary)
        binary = directory / "openproof-go-verify"
        command(
            [go, "build", "-mod=readonly", "-o", str(binary), "."],
            cwd=checkout / "reference/go-witness", check=True,
        )
        require_clean_pin(checkout)
        for name, declared in expected["cases"].items():
            record = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
            store = json.loads((FIXTURES / declared["store"]).read_text(encoding="utf-8"))
            python = assessor._assess(record, store)
            if python != {key: declared[key] for key in python}:
                raise ValueError(f"Python assessment differs from expected.json: {name}")
            upstream = compare_entry(binary, record, store, directory)
            if upstream["outcome"] != EXPECTED_GO[name]:
                raise ValueError(f"Unexpected upstream outcome for {name}: {upstream}")
            rows.append({"fixture": name, "python": python, "upstream": upstream})
        binary_sha256 = hashlib.sha256(binary.read_bytes()).hexdigest()
    return {
        "upstream_commit": UPSTREAM_COMMIT,
        "go_version": command([go, "version"], check=True).stdout.strip(),
        "binary_sha256": binary_sha256,
        "scope": "stateless historical history verification; supplied trust and checkpoint",
        "cases": rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openproof-checkout", type=Path, required=True)
    parser.add_argument("--go", default="go", help="Go compiler executable")
    args = parser.parse_args()
    print(json.dumps(compare(args.openproof_checkout.resolve(), args.go), indent=2))


if __name__ == "__main__":
    main()
