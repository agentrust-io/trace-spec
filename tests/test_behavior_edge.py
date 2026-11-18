"""agentrust_trace.edge: chains written at an edge verify as one run."""

from __future__ import annotations

import base64
import json
import pathlib
import re
import threading
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentrust_trace import behavior, edge, key_to_jwk
from agentrust_trace.edge import (
    Committer,
    EdgeChain,
    JsonlSink,
    new_commitment_key,
    read_jsonl,
    start_run,
)

C = "hmac-sha256:" + "a" * 64


class Recorder(list):
    def __call__(self, block):
        self.append(block)


def _keys():
    return {edge: Ed25519PrivateKey.generate() for edge in ("wrapper", "cmcp", "model-gateway")}


def _pinned(keys):
    return {edge: [key_to_jwk(key)] for edge, key in keys.items()}


def _run(keys, sink):
    wrapper = start_run(keys["wrapper"], contract="sha256:" + "1" * 64, sink=sink)
    cmcp = EdgeChain("cmcp", keys["cmcp"], run_id=wrapper.run_id, sink=sink)
    model = EdgeChain("model-gateway", keys["model-gateway"], run_id=wrapper.run_id, sink=sink)
    return wrapper, cmcp, model


def test_three_edges_write_one_verified_run():
    keys, sink = _keys(), Recorder()
    wrapper, cmcp, model = _run(keys, sink)
    asked = model.append("model_call", {"model": "claude-x", "request": C, "response": C})
    call = cmcp.append(
        "tool_call", {"tool": "search", "args": C, "decision": "allow"},
        parents=[behavior.block_digest(asked)], duration_ms=12,
    )
    cmcp.append("tool_result", {"tool": "search", "status": "ok", "result": C},
                parents=[behavior.block_digest(call)])
    cmcp.heartbeat({"wrapper": wrapper.tip, "model-gateway": model.tip})
    wrapper.append("run_end", {"outcome": "completed"})
    result = behavior.verify_run(list(sink), _pinned(keys))
    assert result == {"classification": "verified", "codes": []}
    assert behavior.verify_run(list(sink[:-1]), _pinned(keys))["classification"] == "truncated"


def test_run_id_is_the_run_start_digest_and_first_prev_links_to_it():
    keys, sink = _keys(), Recorder()
    wrapper, cmcp, _ = _run(keys, sink)
    assert wrapper.run_id == behavior.block_digest(sink[0])
    first = cmcp.append("tool_call", {"tool": "t", "args": C, "decision": "allow"})
    assert first["prev"] == wrapper.run_id and first["seq"] == 0


def test_a_refused_block_leaves_the_chain_and_the_sink_untouched():
    keys, sink = _keys(), Recorder()
    _, cmcp, _ = _run(keys, sink)
    before = len(sink)
    with pytest.raises(ValueError, match="tool_call block refused"):
        cmcp.append("tool_call", {"tool": "t", "args": "plain text", "decision": "allow"})
    with pytest.raises(ValueError, match="refused"):
        cmcp.append("tool_call", {"tool": "t", "args": C, "decision": "maybe"})
    assert len(sink) == before and cmcp.tip is None
    assert cmcp.append("tool_call", {"tool": "t", "args": C, "decision": "allow"})["seq"] == 0


def test_a_failing_sink_does_not_advance_the_chain():
    keys = _keys()
    wrapper = start_run(keys["wrapper"])

    def broken(_block):
        raise OSError("disk full")

    cmcp = EdgeChain("cmcp", keys["cmcp"], run_id=wrapper.run_id, sink=broken)
    with pytest.raises(OSError):
        cmcp.append("tool_call", {"tool": "t", "args": C, "decision": "allow"})
    assert cmcp.tip is None


def test_nothing_follows_run_end():
    keys, sink = _keys(), Recorder()
    wrapper, _, _ = _run(keys, sink)
    wrapper.append("run_end", {"outcome": "completed"})
    with pytest.raises(ValueError, match="nothing follows run_end"):
        wrapper.append("heartbeat", {"peers": {}})


@pytest.mark.parametrize(
    "build, message",
    [
        (lambda k: EdgeChain("nowhere", k, run_id="sha256:" + "0" * 64), "edge must be"),
        (lambda k: EdgeChain("cmcp", k, run_id=None), "only the wrapper starts"),
        (lambda k: EdgeChain("cmcp", "not-a-key", run_id="sha256:" + "0" * 64), "Ed25519"),
    ],
)
def test_misconfigured_chains_are_refused(build, message):
    with pytest.raises(ValueError, match=message):
        build(Ed25519PrivateKey.generate())


def test_only_the_wrapper_writes_run_start_and_only_first():
    keys = _keys()
    wrapper = start_run(keys["wrapper"])
    with pytest.raises(ValueError, match="run_start is the wrapper's first block"):
        wrapper.append("run_start", {})
    cmcp = EdgeChain("cmcp", keys["cmcp"], run_id=wrapper.run_id)
    with pytest.raises(ValueError, match="run_start"):
        cmcp.append("run_start", {})


def test_concurrent_appends_keep_one_unbroken_chain():
    keys, sink = _keys(), Recorder()
    wrapper, cmcp, _ = _run(keys, sink)
    lock = threading.Lock()

    def locked_sink(block):
        with lock:
            sink.append(block)

    cmcp._sink = locked_sink

    def work(n):
        for _ in range(25):
            cmcp.append("tool_call", {"tool": f"t{n}", "args": C, "decision": "allow"})

    threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    wrapper.append("run_end", {"outcome": "completed"})
    seqs = sorted(b["seq"] for b in sink if b["edge"] == "cmcp")
    assert seqs == list(range(200))
    assert behavior.verify_run(list(sink), _pinned(keys))["classification"] == "verified"


def test_commitments():
    key = new_commitment_key()
    committer = Committer(key)
    a = committer.json({"q": "x", "n": 1})
    assert a == committer.json({"n": 1.0, "q": "x"})  # key order and number spelling aside
    assert a != committer.json({"q": "y", "n": 1})
    assert a != Committer(new_commitment_key()).json({"q": "x", "n": 1})
    assert committer.bytes(b"abc").startswith("hmac-sha256:") and len(committer.bytes(b"abc")) == 76
    for bad in (b"short", "a-string", None):
        with pytest.raises(ValueError):
            Committer(bad)
    with pytest.raises(ValueError, match="RFC 8785"):
        committer.json({"x": float("nan")})
    with pytest.raises(ValueError, match="bytes"):
        committer.bytes("text")


def test_jsonl_sink_round_trips_and_reads_strictly(tmp_path):
    keys = _keys()
    path = tmp_path / "run" / "blocks.jsonl"
    sink = JsonlSink(path)
    wrapper, cmcp, _ = _run(keys, sink)
    cmcp.append("tool_call", {"tool": "search", "args": C, "decision": "allow"})
    wrapper.append("run_end", {"outcome": "completed"})
    blocks = read_jsonl(path)
    assert behavior.verify_run(blocks, _pinned(keys))["classification"] == "verified"
    bad = tmp_path / "bad.jsonl"
    bad.write_text('{"a": 1, "a": 2}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        read_jsonl(bad)
    bad.write_text('{"a": NaN}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="non-standard"):
        read_jsonl(bad)


@pytest.mark.parametrize("bound", ["", 0, False, {}, "not-a-digest"])
def test_a_contract_that_is_given_is_never_dropped(bound):
    """Only None means unbound; anything else must be a digest or is refused."""
    with pytest.raises(ValueError, match="run_start block refused"):
        start_run(Ed25519PrivateKey.generate(), contract=bound)


@pytest.mark.parametrize("name", ["sink", "clock"])
def test_non_callable_hooks_are_refused(name):
    with pytest.raises(ValueError, match=f"{name} must be callable"):
        start_run(Ed25519PrivateKey.generate(), **{name: "not-callable"})


def test_a_clock_of_zero_is_used_not_replaced():
    sink = Recorder()
    # -1 is below the schema's floor; 0 is a real reading and must not be replaced.
    with pytest.raises(ValueError, match="refused"):
        start_run(Ed25519PrivateKey.generate(), sink=sink, clock=lambda: -1)
    chain = start_run(Ed25519PrivateKey.generate(), sink=sink, clock=lambda: 0)
    assert sink[-1]["t"]["observed_at"] == 0 and chain.run_id


@pytest.mark.parametrize("path", [None, 123, b"bytes", [1]])
def test_read_jsonl_refuses_a_non_path(path):
    with pytest.raises(ValueError, match="path must be"):
        read_jsonl(path)


def test_read_jsonl_turns_io_errors_into_value_errors(tmp_path):
    with pytest.raises(ValueError, match="cannot read"):
        read_jsonl(tmp_path / "missing.jsonl")
    with pytest.raises(ValueError, match="cannot read"):
        read_jsonl(tmp_path)


# ── Identifiers and run files ─────────────────────────────────────────────────


@pytest.mark.parametrize(
    "name, hashed",
    [
        ("search", False),
        ("mcp:server/tool@v1+x", False),
        ("claude-opus-5-5", False),
        ("écho", True),
        ("my tool", True),
        ("x" * 256, False),
        ("x" * 257, True),
        ("", True),
        ("sha256:" + "a" * 64, True),
        ("\ud800", True),  # a lone surrogate still hashes rather than raising
    ],
)
def test_identifier(name: str, hashed: bool) -> None:
    value, was_hashed = edge.identifier(name)
    assert was_hashed is hashed
    if hashed:
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", value)
    else:
        assert value == name


def test_a_hashed_identifier_passes_the_schema() -> None:
    chain = edge.start_run(Ed25519PrivateKey.generate())
    tool, _ = edge.identifier("écho")
    body = {"tool": tool, "args": C, "decision": "allow"}
    chain.append("tool_call", body, provenance={"/body/tool": "derived"})


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _run_file(tmp_path: pathlib.Path, **overrides: Any) -> pathlib.Path:
    doc = {
        "run_id": "sha256:" + "1" * 64,
        "edge_key": _b64(Ed25519PrivateKey.generate().private_bytes_raw()),
        "commitment_key": _b64(edge.new_commitment_key()),
        "blocks": str(tmp_path / "blocks.jsonl"),
        **overrides,
    }
    path = tmp_path / "run.json"
    path.write_text(json.dumps({k: v for k, v in doc.items() if v is not ...}), encoding="utf-8")
    return path


def test_load_run_file(tmp_path: pathlib.Path) -> None:
    run = edge.load_run_file(_run_file(tmp_path))
    assert run.run_id == "sha256:" + "1" * 64
    assert len(run.commitment_key) == 32 and run.blocks == tmp_path / "blocks.jsonl"
    chain = edge.EdgeChain("cmcp", run.edge_key, run_id=run.run_id)
    assert chain.run_id == run.run_id


@pytest.mark.parametrize(
    "overrides, message",
    [
        ({"run_id": "sha256:xyz"}, "run_id"),
        ({"run_id": 1}, "run_id"),
        ({"edge_key": "AAAA"}, "32-byte"),
        ({"edge_key": "AB"}, "canonical"),
        ({"edge_key": "A"}, "unpadded"),
        ({"edge_key": "AAA="}, "unpadded"),
        ({"edge_key": 7}, "unpadded"),
        ({"commitment_key": _b64(b"short")}, "at least 32"),
        ({"blocks": ""}, "path"),
        ({"blocks": None}, "path"),
        ({"blocks": ...}, "exactly"),
        ({"extra": 1}, "exactly"),
    ],
)
def test_load_run_file_refuses(
    tmp_path: pathlib.Path, overrides: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        edge.load_run_file(_run_file(tmp_path, **overrides))


@pytest.mark.parametrize(
    "text", ['{"run_id": "a", "run_id": "b"}', '{"x": NaN}', "not json", "[" * 100_000, "[]"]
)
def test_load_run_file_reads_strictly(tmp_path: pathlib.Path, text: str) -> None:
    path = tmp_path / "run.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError):
        edge.load_run_file(path)


def test_load_run_file_turns_read_errors_into_value_error(tmp_path: pathlib.Path) -> None:
    with pytest.raises(ValueError, match="cannot read"):
        edge.load_run_file(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_bytes(b"\xff\xfe")
    with pytest.raises(ValueError, match="cannot read"):
        edge.load_run_file(bad)


def test_a_sink_that_cannot_write_refuses_at_once(tmp_path: pathlib.Path) -> None:
    (tmp_path / "a-dir").mkdir()
    with pytest.raises(ValueError, match="cannot write blocks"):
        JsonlSink(tmp_path / "a-dir")
    (tmp_path / "a-file").write_text("")
    with pytest.raises(ValueError, match="cannot write blocks"):
        JsonlSink(tmp_path / "a-file" / "blocks.jsonl")
    with pytest.raises(ValueError, match="str or os.PathLike"):
        JsonlSink(7)  # type: ignore[arg-type]
    sink = JsonlSink(tmp_path / "new" / "blocks.jsonl")
    assert sink.path.exists() and sink.path.read_text() == ""
