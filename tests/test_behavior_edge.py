"""agentrust_trace.edge: chains written at an edge verify as one run."""

from __future__ import annotations

import base64
import errno
import json
import os
import pathlib
import re
import threading
import time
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
        ({"blocks": ...}, "must hold"),
        ({"extra": 1}, "must hold"),
        ({"content": ""}, "content must be a path"),
        ({"content": 3}, "content must be a path"),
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


# ── Live edges: heartbeats and shared tips ───────────────────────────────────


def test_run_file_carries_heartbeat_and_tips(tmp_path: pathlib.Path) -> None:
    path = _run_file(tmp_path, heartbeat={"every_seconds": 5, "every_blocks": 3},
                     tips=str(tmp_path / "tips"))
    run = edge.load_run_file(path)
    assert (run.every_seconds, run.every_blocks, run.tips) == (5, 3, tmp_path / "tips")
    plain = edge.load_run_file(_run_file(tmp_path))
    assert (plain.every_seconds, plain.every_blocks, plain.tips) == (10, 10, None)


@pytest.mark.parametrize(
    "overrides, message",
    [
        ({"heartbeat": {"every_seconds": 0}}, "every_seconds"),
        ({"heartbeat": {"every_blocks": True}}, "every_blocks"),
        ({"heartbeat": {"every_blocks": 2**53}}, "every_blocks"),
        ({"heartbeat": {"often": 1}}, "only every_seconds"),
        ({"heartbeat": []}, "only every_seconds"),
        ({"tips": ""}, "tips"),
        ({"tips": 3}, "tips"),
    ],
)
def test_run_file_refuses_bad_heartbeat_or_tips(
    tmp_path: pathlib.Path, overrides: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        edge.load_run_file(_run_file(tmp_path, **overrides))


D1, D2 = "sha256:" + "1" * 64, "sha256:" + "2" * 64


def test_tip_board_round_trip(tmp_path: pathlib.Path) -> None:
    board = edge.TipBoard(tmp_path / "tips")
    assert board.read() == {}
    board.publish("cmcp", D1)
    board.publish("cmcp", D2)
    board.publish("wrapper", D1)
    assert board.read() == {"cmcp": D2, "wrapper": D1}
    assert sorted(p.name for p in (tmp_path / "tips").iterdir()) == ["cmcp", "wrapper"]


def test_tip_board_ignores_what_is_not_a_tip(tmp_path: pathlib.Path) -> None:
    board = edge.TipBoard(tmp_path)
    (tmp_path / "cmcp").write_text("not a digest")
    (tmp_path / "sandbox").write_bytes(b"\xff")
    (tmp_path / "printer").write_text(D1)
    (tmp_path / "wrapper").mkdir()
    assert board.read() == {}


@pytest.mark.parametrize("edge_name, tip", [("printer", D1), ("cmcp", "sha256:xyz"), ("cmcp", 3)])
def test_tip_board_refuses_a_bad_publish(tmp_path: pathlib.Path, edge_name: str, tip: Any) -> None:
    with pytest.raises(ValueError, match="publish takes"):
        edge.TipBoard(tmp_path).publish(edge_name, tip)


def test_tip_board_refuses_a_directory_it_cannot_make(tmp_path: pathlib.Path) -> None:
    (tmp_path / "file").write_text("")
    with pytest.raises(ValueError, match="tips directory"):
        edge.TipBoard(tmp_path / "file" / "tips")
    with pytest.raises(ValueError, match="str or os.PathLike"):
        edge.TipBoard(3)  # type: ignore[arg-type]


def _live_run(tmp_path: pathlib.Path, **options: Any) -> tuple[Any, ...]:
    keys = {e: Ed25519PrivateKey.generate() for e in ("wrapper", "cmcp", "model-gateway")}
    blocks = Recorder()
    board = edge.TipBoard(tmp_path / "tips")
    wrapper = edge.LiveEdge(start_run(keys["wrapper"], sink=blocks), tips=board, timer=False)
    live = {
        e: edge.LiveEdge(EdgeChain(e, keys[e], run_id=wrapper.chain.run_id, sink=blocks),
                         tips=board, **options)
        for e in ("cmcp", "model-gateway")
    }
    return keys, blocks, board, wrapper, live


def _verify(keys: dict[str, Any], blocks: list[dict[str, Any]]) -> dict[str, Any]:
    return behavior.verify_run(list(blocks), {e: [key_to_jwk(k)] for e, k in keys.items()})


def test_a_heartbeat_follows_every_blocks_and_names_the_other_tips(tmp_path: pathlib.Path) -> None:
    keys, blocks, board, wrapper, live = _live_run(tmp_path, every_blocks=2, timer=False)
    model = live["model-gateway"].append("model_call", {"model": "m", "request": C, "response": C})
    live["cmcp"].append("tool_call", {"tool": "t", "args": C, "decision": "allow"})
    assert [b["kind"] for b in blocks if b["edge"] == "cmcp"] == ["tool_call"]
    live["cmcp"].append("tool_call", {"tool": "t", "args": C, "decision": "allow"})
    beat = blocks[-1]
    assert beat["kind"] == "heartbeat" and beat["edge"] == "cmcp"
    assert beat["body"]["peers"] == {
        "wrapper": wrapper.chain.tip, "model-gateway": behavior.block_digest(model),
    }
    assert board.read(run_id=wrapper.chain.run_id)["cmcp"] == behavior.block_digest(beat)
    wrapper.append("run_end", {"outcome": "completed"})
    assert _verify(keys, blocks)["classification"] == "verified"


def test_without_a_wrapper_tip_the_run_id_stands_in(tmp_path: pathlib.Path) -> None:
    key = Ed25519PrivateKey.generate()
    chain = EdgeChain("cmcp", key, run_id=D1, sink=Recorder())
    live = edge.LiveEdge(chain, tips=edge.TipBoard(tmp_path), timer=False)
    assert live.peers() == {"wrapper": D1}
    assert edge.LiveEdge(chain, timer=False).peers() == {"wrapper": D1}


def test_heartbeats_do_not_count_toward_every_blocks(tmp_path: pathlib.Path) -> None:
    _, blocks, _, _, live = _live_run(tmp_path, every_blocks=1, timer=False)
    for _ in range(3):
        live["cmcp"].append("tool_call", {"tool": "t", "args": C, "decision": "allow"})
    kinds = [b["kind"] for b in blocks if b["edge"] == "cmcp"]
    assert kinds == ["tool_call", "heartbeat"] * 3


def test_a_heartbeat_follows_every_seconds_of_quiet(tmp_path: pathlib.Path) -> None:
    keys, blocks, _, wrapper, live = _live_run(tmp_path, every_seconds=1)
    time.sleep(2.5)
    for e in live.values():
        e.close()
    beats = {e: sum(1 for b in blocks if b["edge"] == e and b["kind"] == "heartbeat")
             for e in live}
    assert all(n >= 3 for n in beats.values()), beats  # two on time, one at close
    wrapper.append("run_end", {"outcome": "completed"})
    assert _verify(keys, blocks)["classification"] == "verified"


def test_activity_postpones_the_timed_heartbeat(tmp_path: pathlib.Path) -> None:
    _, blocks, _, _, live = _live_run(tmp_path, every_seconds=1, every_blocks=1000)
    cmcp = live["cmcp"]
    for _ in range(6):
        cmcp.append("tool_call", {"tool": "t", "args": C, "decision": "allow"})
        time.sleep(0.3)
    cmcp.close()
    live["model-gateway"].close()
    kinds = [b["kind"] for b in blocks if b["edge"] == "cmcp"]
    # Only the one that announces the edge and the closing one.
    assert kinds == ["heartbeat"] + ["tool_call"] * 6 + ["heartbeat"]


def test_close_stops_the_timer_and_nothing_follows_the_end(tmp_path: pathlib.Path) -> None:
    _, blocks, _, wrapper, live = _live_run(tmp_path, every_seconds=1)
    for e in live.values():
        e.close()
    count = len(blocks)
    time.sleep(1.5)
    assert len(blocks) == count  # no timer left running
    wrapper.append("run_end", {"outcome": "completed"})
    assert wrapper.beat() is None
    wrapper.close()
    assert blocks[-1]["kind"] == "run_end"


def test_a_tip_that_cannot_be_shared_does_not_fail_the_block(
    tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture
) -> None:
    _, blocks, board, _, live = _live_run(tmp_path, timer=False)
    for scoped in board.directory.iterdir():
        for f in scoped.iterdir():
            f.unlink()
        scoped.rmdir()
    board.directory.rmdir()
    (tmp_path / "tips").write_text("now a file")
    block = live["cmcp"].append("tool_call", {"tool": "t", "args": C, "decision": "allow"})
    assert blocks[-1] == block
    assert "could not share the cmcp tip" in caplog.text


def test_live_edges_are_safe_across_threads(tmp_path: pathlib.Path) -> None:
    keys, blocks, _, wrapper, live = _live_run(tmp_path, every_seconds=1, every_blocks=7)

    def work(e: Any) -> None:
        for i in range(40):
            e.append("tool_call", {"tool": "t", "args": f"hmac-sha256:{i:064x}",
                                   "decision": "allow"})

    threads = [threading.Thread(target=work, args=(live["cmcp"],)) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for e in live.values():
        e.close()
    wrapper.append("run_end", {"outcome": "completed"})
    assert _verify(keys, blocks)["classification"] == "verified"


def test_open_edge_writes_where_the_run_file_says(tmp_path: pathlib.Path) -> None:
    run_file = _run_file(tmp_path, heartbeat={"every_seconds": 60, "every_blocks": 2},
                         tips=str(tmp_path / "tips"))
    run = edge.load_run_file(run_file)
    live = edge.open_edge(run, "cmcp", timer=False)
    live.append("tool_call", {"tool": "t", "args": C, "decision": "allow"})
    live.append("tool_call", {"tool": "t", "args": C, "decision": "allow"})
    written = read_jsonl(run.blocks)
    assert [b["kind"] for b in written] == ["tool_call", "tool_call", "heartbeat"]
    assert edge.TipBoard(run.tips).read(run_id=run.run_id) == {
        "cmcp": behavior.block_digest(written[-1]),
    }


@pytest.mark.parametrize(
    "kwargs, message",
    [
        ({"every_seconds": 0}, "every_seconds"),
        ({"every_blocks": True}, "every_blocks"),
        ({"tips": "a-dir"}, "TipBoard"),
    ],
)
def test_live_edge_refuses_bad_settings(kwargs: dict[str, Any], message: str) -> None:
    chain = EdgeChain("cmcp", Ed25519PrivateKey.generate(), run_id=D1)
    with pytest.raises(ValueError, match=message):
        edge.LiveEdge(chain, timer=False, **kwargs)
    with pytest.raises(ValueError, match="EdgeChain"):
        edge.LiveEdge("chain", timer=False)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="RunContext"):
        edge.open_edge("run", "cmcp")  # type: ignore[arg-type]


def test_a_heartbeat_appended_directly_does_not_count(tmp_path: pathlib.Path) -> None:
    _, blocks, _, wrapper, live = _live_run(tmp_path, every_blocks=2, timer=False)
    cmcp = live["cmcp"]
    cmcp.append("heartbeat", {"peers": {"wrapper": wrapper.chain.tip}})
    cmcp.append("tool_call", {"tool": "t", "args": C, "decision": "allow"})
    assert [b["kind"] for b in blocks if b["edge"] == "cmcp"] == ["heartbeat", "tool_call"]


def test_a_live_edge_announces_itself_when_it_opens(tmp_path: pathlib.Path) -> None:
    _, blocks, board, wrapper, live = _live_run(tmp_path, every_seconds=3600)
    first = [b for b in blocks if b["edge"] == "cmcp"]
    assert [b["kind"] for b in first] == ["heartbeat"]
    assert first[0]["body"]["peers"] == {"wrapper": wrapper.chain.tip}
    assert board.read(run_id=wrapper.chain.run_id)["cmcp"] == behavior.block_digest(first[0])
    for e in live.values():
        e.close()
    quiet = edge.LiveEdge(EdgeChain("sandbox", Ed25519PrivateKey.generate(), run_id=D1),
                          timer=False)
    assert quiet.chain.tip is None  # no timer, no announcement



# ── Kept content ─────────────────────────────────────────────────────────────

#: What only POSIX gives: a no-follow open, an owner and a file mode.
posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX file owner, mode and links")
COMMITMENT = "hmac-sha256:" + "a" * 64


def _kept(path: pathlib.Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines()]


def _readable(path: pathlib.Path) -> list[dict[str, Any]]:
    """The lines a reader takes: blank lines and lines that are not JSON skipped."""
    kept = []
    for line in path.read_text().splitlines():
        try:
            kept.append(json.loads(line))
        except ValueError:
            continue
    return kept


@posix_only
def test_content_is_kept_with_its_commitment_once_and_privately(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "content.jsonl"
    run = edge.load_run_file(_run_file(tmp_path, content=str(path)))
    assert run.content == path
    commit = edge.committer_for(run)
    first = commit.json({"location": "Paris"})
    assert commit.json({"location": "Paris"}) == first  # kept once
    second = commit.bytes(b"8.1 \xc2\xb0C")
    lines = _kept(path)
    assert [line["commitment"] for line in lines] == [first, second]
    data = [base64.urlsafe_b64decode(line["data"] + "=" * (-len(line["data"]) % 4))
            for line in lines]
    assert data == [b'{"location":"Paris"}', "8.1 °C".encode()]
    # Each line checks against its commitment under the run's key, and only that key.
    plain = edge.Committer(run.commitment_key)
    assert [plain.bytes(d) for d in data] == [first, second]
    assert edge.Committer(edge.new_commitment_key()).bytes(data[0]) != first
    assert path.stat().st_mode & 0o777 == 0o600
    assert not any("=" in line["data"] for line in lines)


def test_no_content_file_means_nothing_is_kept(tmp_path: pathlib.Path) -> None:
    run = edge.load_run_file(_run_file(tmp_path))
    assert run.content is None
    edge.committer_for(run).bytes(b"secret")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["run.json"]


def test_a_content_file_that_cannot_be_written_does_not_stop_the_edge(
    tmp_path: pathlib.Path, caplog: Any
) -> None:
    missing = tmp_path / "missing-dir" / "c.jsonl"
    run = edge.load_run_file(_run_file(tmp_path, content=str(missing)))
    commit = edge.committer_for(run)
    assert commit.bytes(b"x").startswith("hmac-sha256:")
    assert "could not keep content" in caplog.text


def test_a_failed_write_is_tried_again(tmp_path: pathlib.Path) -> None:
    """A value whose write failed is not taken as kept."""
    folder = tmp_path / "later"
    log = edge.ContentLog(folder / "c.jsonl")
    log.keep("hmac-sha256:" + "a" * 64, b"x")
    folder.mkdir()
    log.keep("hmac-sha256:" + "a" * 64, b"x")
    assert len(_kept(folder / "c.jsonl")) == 1


@posix_only
def test_an_existing_content_file_is_written_only_if_owner_only(tmp_path: pathlib.Path,
                                                                caplog: Any) -> None:
    path = tmp_path / "c.jsonl"
    path.write_text("")
    path.chmod(0o644)  # others may read it: refused, as opened
    edge.ContentLog(path).keep(COMMITMENT, b"secret")
    assert path.read_text() == "" and "not owner-only" in caplog.text
    path.chmod(0o600)  # the edge's own, owner-only: written
    edge.ContentLog(path).keep(COMMITMENT, b"secret")
    assert len(_kept(path)) == 1


@posix_only
def test_content_is_not_kept_through_a_hard_link(tmp_path: pathlib.Path, caplog: Any) -> None:
    target = tmp_path / "elsewhere.txt"
    target.write_text("")
    target.chmod(0o600)
    os.link(target, tmp_path / "c.jsonl")
    edge.ContentLog(tmp_path / "c.jsonl").keep(COMMITMENT, b"secret")
    assert target.read_text() == "" and "one link" in caplog.text


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
def test_a_fifo_in_place_of_the_content_file_does_not_block_the_edge(
    tmp_path: pathlib.Path, caplog: Any
) -> None:
    fifo = tmp_path / "c.jsonl"
    os.mkfifo(fifo, 0o600)
    done = threading.Event()
    threading.Thread(target=lambda: (edge.ContentLog(fifo).keep(COMMITMENT, b"x"), done.set()),
                     daemon=True).start()
    assert done.wait(5), "keeping content blocked on a FIFO"
    assert "could not keep content" in caplog.text


@pytest.mark.parametrize("fail", ["short", "enospc"])
def test_a_write_that_stops_part_way_loses_nothing(tmp_path: pathlib.Path, monkeypatch: Any,
                                                   fail: str) -> None:
    """Half the line reaches the file, then the write stops: the next write starts
    a new line, so the fragment is one unreadable line and the value is kept."""
    path = tmp_path / "c.jsonl"
    log = edge.ContentLog(path)
    log.keep("hmac-sha256:" + "b" * 64, b"before")
    real = os.write
    calls = []

    def half(fd: int, data: bytes) -> int:
        calls.append(data)
        if len(calls) == 1:
            written = real(fd, data[: len(data) // 2])
            if fail == "enospc":
                raise OSError(errno.ENOSPC, "No space left on device")
            return written
        return real(fd, data)

    monkeypatch.setattr(edge.os, "write", half)
    log.keep(COMMITMENT, b"value")
    log.keep(COMMITMENT, b"value")  # not taken as kept: written again
    assert calls[1].startswith(b"\n")
    assert [line["commitment"] for line in _readable(path)] == ["hmac-sha256:" + "b" * 64,
                                                                 COMMITMENT]
    log.keep("hmac-sha256:" + "c" * 64, b"after")  # a whole line before: no blank line
    assert not calls[2].startswith(b"\n")


def test_a_content_path_with_a_nul_does_not_stop_the_edge(caplog: Any) -> None:
    edge.ContentLog("c\x00.jsonl").keep(COMMITMENT, b"x")
    assert "could not keep content" in caplog.text


# ── What an edge states about itself ─────────────────────────────────────────


def test_an_edge_states_its_attestation_in_every_heartbeat(tmp_path: pathlib.Path) -> None:
    from agentrust_trace import behavior

    wrapper_key = Ed25519PrivateKey.generate()
    wrapper_blocks: list[dict[str, Any]] = []
    run_chain = edge.start_run(wrapper_key, sink=wrapper_blocks.append,
                               ext={edge.ATTESTATION: "none"})
    start = wrapper_blocks[0]
    assert start["body"]["ext"] == {"attestation": "none"}
    assert start["provenance"] == {"/body/ext/attestation": "asserted"}
    run = edge.load_run_file(_run_file(tmp_path, run_id=run_chain.run_id))
    blocks: list[dict[str, Any]] = []
    live = edge.open_edge(run, "cmcp", sink=blocks.append, timer=False,
                          ext={edge.ATTESTATION: "software-only", "dev_mode": True})
    live.beat()
    live.beat()
    beats = [b for b in blocks if b["kind"] == "heartbeat"]
    assert len(beats) == 2
    for beat in beats:
        assert beat["body"]["ext"] == {"attestation": "software-only", "dev_mode": True}
        assert beat["provenance"] == {"/body/ext/attestation": "asserted",
                                      "/body/ext/dev_mode": "asserted"}
    run_chain.append("run_end", {"outcome": "completed"})
    pinned = {"wrapper": [key_to_jwk(wrapper_key)], "cmcp": [key_to_jwk(run.edge_key)]}
    assert behavior.verify_run(wrapper_blocks + blocks, pinned) == {
        "classification": "verified", "codes": []}
    # The statement is signed: changing it breaks the block.
    beats[0]["body"]["ext"]["attestation"] = "tpm"
    assert "signature_invalid" in behavior.verify_run(wrapper_blocks + blocks, pinned)["codes"]


def test_without_ext_nothing_is_stated(tmp_path: pathlib.Path) -> None:
    run = edge.load_run_file(_run_file(tmp_path))
    blocks: list[dict[str, Any]] = []
    edge.open_edge(run, "cmcp", sink=blocks.append, timer=False).beat()
    assert "ext" not in blocks[0]["body"] and "provenance" not in blocks[0]


def test_an_edge_cannot_state_free_text(tmp_path: pathlib.Path) -> None:
    """Refused where it is given, not later in a heartbeat on the timer thread."""
    run = edge.load_run_file(_run_file(tmp_path))
    with pytest.raises(ValueError, match="must be an identifier"):
        edge.open_edge(run, "cmcp", sink=lambda _b: None, timer=False,
                       ext={edge.ATTESTATION: "trust me, it is attested"})


@pytest.mark.parametrize("ext", [
    {"a=b": True},  # not a name the schema allows
    {"": True},
    {"x" * 65: True},
    {"bad name": True},
    {1: True},
    {f"k{i}": True for i in range(33)},  # more than 32
    {"v": "two words"},
    {"v": "x" * 257},
    {"v": -1},
    {"v": 2**53},
    {"v": 1.5},
    {"v": None},
    {"v": ["a"]},
])
def test_ext_is_refused_by_the_schemas_rules(tmp_path: pathlib.Path, ext: dict[Any, Any]) -> None:
    run = edge.load_run_file(_run_file(tmp_path))
    with pytest.raises(ValueError):
        edge.open_edge(run, "cmcp", sink=lambda _b: None, timer=False, ext=ext)
    with pytest.raises(ValueError):
        edge.start_run(Ed25519PrivateKey.generate(), sink=lambda _b: None, ext=ext)
    live = edge.open_edge(run, "cmcp", sink=lambda _b: None, timer=False)
    with pytest.raises(ValueError):
        live.update_ext(ext)


def test_ext_takes_what_the_schema_takes(tmp_path: pathlib.Path) -> None:
    from agentrust_trace import behavior

    run = edge.load_run_file(_run_file(tmp_path))
    blocks: list[dict[str, Any]] = []
    ext = {"~": True, "a" * 64: 0, "id": "x" * 256, "c": "hmac-sha256:" + "0" * 64,
           "n": 2**53 - 1, **{f"k{i}": False for i in range(27)}}
    assert len(ext) == 32
    live = edge.open_edge(run, "cmcp", sink=blocks.append, timer=False, ext=ext)
    live.beat()
    assert blocks[0]["body"]["ext"] == ext
    assert behavior._validator().is_valid(blocks[0])


def test_a_refused_update_leaves_what_the_edge_states(tmp_path: pathlib.Path) -> None:
    run = edge.load_run_file(_run_file(tmp_path))
    blocks: list[dict[str, Any]] = []
    live = edge.open_edge(run, "cmcp", sink=blocks.append, timer=False,
                          ext={edge.ATTESTATION: "none"})
    with pytest.raises(ValueError):
        live.update_ext({"policy_bundle": "not an identifier"})
    with pytest.raises(ValueError, match="mapping"):
        live.update_ext([("policy_bundle", "x")])  # type: ignore[arg-type]
    live.beat()
    assert blocks[0]["body"]["ext"] == {"attestation": "none"}


@posix_only
def test_content_is_not_kept_through_a_planted_link(tmp_path: pathlib.Path, caplog: Any) -> None:
    target = tmp_path / "elsewhere.txt"
    target.write_text("")
    link = tmp_path / "c.jsonl"
    link.symlink_to(target)
    edge.ContentLog(link).keep("hmac-sha256:" + "a" * 64, b"secret")
    assert target.read_text() == ""
    assert "could not keep content" in caplog.text


@pytest.mark.parametrize(("peers", "ext"), [({}, 5), ({}, [1]), ({}, {1: True}),
                                            ({}, {"v": "two words"}), (5, None)])
def test_a_heartbeat_refuses_what_is_not_a_peer_map_or_ext(peers: Any, ext: Any) -> None:
    chain = edge.start_run(Ed25519PrivateKey.generate(), sink=lambda _b: None)
    with pytest.raises(ValueError):
        chain.heartbeat(peers, ext)


def test_an_update_is_checked_with_what_the_edge_already_states(tmp_path: pathlib.Path) -> None:
    """20 values and 20 more are 40, past the limit of 32: refused, unchanged."""
    run = edge.load_run_file(_run_file(tmp_path))
    blocks: list[dict[str, Any]] = []
    first = {f"a{i}": True for i in range(20)}
    live = edge.open_edge(run, "cmcp", sink=blocks.append, timer=False, ext=first)
    with pytest.raises(ValueError, match="at most 32"):
        live.update_ext({f"b{i}": True for i in range(20)})
    live.beat()
    assert blocks[0]["body"]["ext"] == first


def test_updates_at_once_are_not_lost(tmp_path: pathlib.Path, monkeypatch: Any) -> None:
    """Two updates whose checks overlap both land: each merges under the lock."""
    run = edge.load_run_file(_run_file(tmp_path))
    blocks: list[dict[str, Any]] = []
    live = edge.open_edge(run, "cmcp", sink=blocks.append, timer=False)
    real = edge._ext

    def slow(ext: Any) -> Any:
        time.sleep(0.05)  # widen the window between reading and storing
        return real(ext)

    monkeypatch.setattr(edge, "_ext", slow)
    threads = [threading.Thread(target=live.update_ext, args=({name: True},))
               for name in ("one", "two")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    live.beat()
    assert blocks[0]["body"]["ext"] == {"one": True, "two": True}


def test_what_an_edge_states_can_change_from_the_next_heartbeat(tmp_path: pathlib.Path) -> None:
    run = edge.load_run_file(_run_file(tmp_path))
    blocks: list[dict[str, Any]] = []
    first_bundle = {edge.ATTESTATION: "software-only", "policy_bundle": "sha256:" + "a" * 64}
    live = edge.open_edge(run, "cmcp", sink=blocks.append, timer=False, ext=first_bundle)
    live.beat()
    live.update_ext({"policy_bundle": "sha256:" + "b" * 64})
    live.beat()
    first, second = (b["body"]["ext"] for b in blocks)
    assert first == {"attestation": "software-only", "policy_bundle": "sha256:" + "a" * 64}
    assert second == {"attestation": "software-only", "policy_bundle": "sha256:" + "b" * 64}
    with pytest.raises(ValueError):
        live.update_ext({"policy_bundle": 1.5})
