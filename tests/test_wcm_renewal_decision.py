"""Replay the local WCM reference and exercise the README check on changed copies."""

import json
import re
import subprocess
import sys
from base64 import urlsafe_b64decode
from datetime import datetime, timedelta
from hashlib import sha256
from pathlib import Path

import pytest
import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "wcm-renewal-decision"


def _digest(data: bytes) -> str:
    return "sha256:" + sha256(data).hexdigest()


def test_reference_resolves_to_the_signed_decision() -> None:
    schema = json.loads((ROOT / "schema/trace-claim.json").read_bytes())
    fragment = json.loads((EXAMPLE / "references.json").read_bytes())
    assert set(fragment) == {"references"}
    Draft202012Validator(schema["properties"]["references"]).validate(fragment["references"])
    (ref,) = fragment["references"]
    binding = json.loads((EXAMPLE / "reference-bindings.json").read_bytes())
    assert ref["rel"] == binding["rel"] == "authorized-intent"
    assert ref["resolver"] == "wcm-demo-archive-operator"
    assert binding["offline_target"] == "renewal-decision.json"
    raw = (EXAMPLE / binding["offline_target"]).read_bytes()
    assert _digest(raw) == binding["exact_file_sha256"]

    # For this fixture's ASCII strings and booleans, a second encoder reproduces
    # the WCM bytes after omitting null members in the decision and each check.
    decision = json.loads(raw)
    if decision["evidence_expires_at"] is None:
        del decision["evidence_expires_at"]
    for check in decision["checks"]:
        if check["detail"] is None:
            del check["detail"]
    assert _digest(rfc8785.dumps(decision)) == binding["digest"] == ref["digest"]
    signature = urlsafe_b64decode(decision.pop("signature_b64url") + "==")
    payload = rfc8785.dumps(decision)
    assert _digest(payload) == binding["id"] == ref["id"]
    assert len({ref["id"], ref["digest"], binding["exact_file_sha256"]}) == 3

    pins = json.loads((EXAMPLE / "trust-pins.json").read_bytes())
    assert decision["public_key_b64url"] == pins["broker_public_key_b64url"]
    key = urlsafe_b64decode(pins["broker_public_key_b64url"] + "=")
    assert _digest(key) == pins["broker_key_fingerprint"]
    Ed25519PublicKey.from_public_bytes(key).verify(signature, payload)
    assert decision["renewed"] is True
    issued = datetime.fromisoformat(decision["issued_at"])
    assert datetime.fromisoformat(decision["expires_at"]) - issued == timedelta(seconds=60)


@pytest.mark.parametrize(("case", "error"), [
    ("matching", None),
    ("unknown-id", "Reference unresolved"),
    ("reformatted", "File bytes differ"),
    ("file-hash-as-digest", "Decision digest mismatch"),
    ("digest-as-id", "Signing payload ID mismatch"),
    ("other-key", "InvalidSignature"),
])
def test_readme_check(tmp_path: Path, case: str, error: str | None) -> None:
    page = (EXAMPLE / "README.md").read_text(encoding="utf-8")
    (code,) = re.findall(r"^python3 - <<'PY'\n(.*?)^PY$", page, re.M | re.S)
    binding = json.loads((EXAMPLE / "reference-bindings.json").read_bytes())
    fragment = json.loads((EXAMPLE / "references.json").read_bytes())
    pins = json.loads((EXAMPLE / "trust-pins.json").read_bytes())
    raw = (EXAMPLE / "renewal-decision.json").read_bytes()
    (ref,) = fragment["references"]
    if case == "unknown-id":
        ref["id"] = "unknown"
    elif case == "reformatted":
        raw += b"\n"
    elif case == "file-hash-as-digest":
        ref["digest"] = binding["exact_file_sha256"]
    elif case == "digest-as-id":
        ref["id"] = binding["id"] = ref["digest"]
    elif case == "other-key":
        pins["broker_public_key_b64url"] = pins["manifest_signers"][0]["public_key_b64url"]
    (tmp_path / "references.json").write_text(json.dumps(fragment), encoding="utf-8")
    (tmp_path / "reference-bindings.json").write_text(json.dumps(binding), encoding="utf-8")
    (tmp_path / "trust-pins.json").write_text(json.dumps(pins), encoding="utf-8")
    (tmp_path / "renewal-decision.json").write_bytes(raw)
    run = subprocess.run(
        [sys.executable, "-"], input=code, cwd=tmp_path, capture_output=True, text=True, timeout=30
    )
    if error is None:
        assert run.returncode == 0, run.stderr
        assert "Signature verifies under the demo key." in run.stdout
    else:
        assert run.returncode != 0
        assert error in run.stderr
