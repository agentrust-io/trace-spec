"""Keep absent evidence and execution errors distinct from verifier decisions."""

import importlib.util
import json
from pathlib import Path
import subprocess

import pytest

SPEC = importlib.util.spec_from_file_location(
    "openproof_comparison",
    Path(__file__).resolve().parents[1] / "scripts/compare_openproof_fixtures.py",
)
assert SPEC is not None and SPEC.loader is not None
comparison = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(comparison)


def case(name):
    expected = json.loads((comparison.FIXTURES / "expected.json").read_text())
    return (
        json.loads((comparison.FIXTURES / name).read_text()),
        json.loads((comparison.FIXTURES / expected["cases"][name]["store"]).read_text()),
    )


@pytest.mark.parametrize("name", list(comparison.EXPECTED_GO)[2:])
def test_incomplete_evidence_never_calls_verifier(name, monkeypatch, tmp_path):
    def forbidden(*args, **kwargs):
        pytest.fail("Incomplete evidence must not be reported as a verifier decision")

    monkeypatch.setattr(comparison, "command", forbidden)
    row = comparison.compare_entry(Path("unused"), *case(name), tmp_path)
    assert row == {"outcome": comparison.EXPECTED_GO[name]}


@pytest.mark.parametrize(
    "returncode,stdout,stderr",
    [(127, "", "not found"), (-9, "", ""), (1, "", "unexpected failure"), (0, "{}", "")],
)
def test_execution_failure_is_not_rejection(returncode, stdout, stderr, monkeypatch, tmp_path):
    monkeypatch.setattr(
        comparison, "command",
        lambda *a, **k: subprocess.CompletedProcess([], returncode, stdout, stderr),
    )
    with pytest.raises(RuntimeError):
        comparison.compare_entry(Path("unused"), *case("01-approval-executed.json"), tmp_path)


def test_only_upstream_failure_marker_is_a_rejection(monkeypatch, tmp_path):
    monkeypatch.setattr(
        comparison, "command",
        lambda *a, **k: subprocess.CompletedProcess([], 1, "", "verification_failed\n"),
    )
    record, store = case("02-approval-altered-after-issue.json")
    row = comparison.compare_entry(Path("unused"), record, store, tmp_path)
    assert row["outcome"] == "rejected"
    entry = store["entries"][record["references"][0]["id"]]
    package = json.loads((tmp_path / "package.json").read_text())
    assert package["requests"] == [entry["request"]]
    assert package["receipts"] == [entry["receipt"]]
    assert package["checkpoint"] == entry["checkpoint"]
    assert row["replay_time"] == entry["checkpoint"]["payload"]["observed_at"]


@pytest.mark.parametrize("head,dirty", [("wrong", ""), (comparison.UPSTREAM_COMMIT, " M file")])
def test_wrong_or_modified_upstream_is_refused(head, dirty, monkeypatch, tmp_path):
    outputs = iter([head, dirty])
    monkeypatch.setattr(
        comparison, "command",
        lambda *a, **k: subprocess.CompletedProcess([], 0, next(outputs), ""),
    )
    with pytest.raises(ValueError):
        comparison.require_clean_pin(tmp_path)
