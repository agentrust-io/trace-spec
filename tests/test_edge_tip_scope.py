"""A live edge must not read tips scoped to another run."""

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentrust_trace import behavior, key_to_jwk
from agentrust_trace.edge import EdgeChain, LiveEdge, TipBoard, start_run


def test_live_edge_ignores_legacy_stale_tip(tmp_path):
    board = TipBoard(tmp_path)
    board.publish("cmcp", "sha256:" + "a" * 64)
    blocks = []
    key = Ed25519PrivateKey.generate()
    wrapper = LiveEdge(start_run(key, sink=blocks.append), tips=board, timer=False)
    beat = wrapper.beat()
    assert beat["body"]["peers"] == {}
    wrapper.append("run_end", {"outcome": "completed"})
    result = behavior.verify_run(blocks, {"wrapper": [key_to_jwk(key)]})
    assert result["classification"] == "verified"


def test_interleaved_distinct_runs_use_separate_tip_namespaces(tmp_path):
    board = TipBoard(tmp_path)
    r1, r2 = "sha256:" + "1" * 64, "sha256:" + "2" * 64
    a, b = LiveEdge(EdgeChain("cmcp", Ed25519PrivateKey.generate(), run_id=r1),
                    tips=board, timer=False), LiveEdge(
        EdgeChain("model-gateway", Ed25519PrivateKey.generate(), run_id=r2),
        tips=board, timer=False)
    first = a.beat()
    other = b.beat()
    assert other["body"]["peers"] == {"wrapper": r2}
    assert a.peers() == {"wrapper": r1}
    assert board.read(run_id=r1) == {"cmcp": behavior.block_digest(first)}
    assert board.read(run_id=r2) == {"model-gateway": behavior.block_digest(other)}
