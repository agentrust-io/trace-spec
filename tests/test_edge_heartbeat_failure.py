"""Background heartbeat faults must be visible and retry-safe."""

import threading

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentrust_trace.edge import LiveEdge, start_run


def test_prewrite_heartbeat_failure_is_reported_and_retried(caplog):
    written = []
    chain = start_run(Ed25519PrivateKey.generate(), sink=written.append)
    heartbeat = chain.heartbeat
    completed = threading.Event()
    calls = 0

    def attempt(peers):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise ValueError("simulated prewrite fault")
        result = heartbeat(peers)
        completed.set()
        return result

    chain.heartbeat = attempt
    live = LiveEdge(chain, every_seconds=1)
    try:
        assert completed.wait(5), "heartbeat timer did not recover"
        assert live.last_heartbeat_error == "simulated prewrite fault"
        assert "background heartbeat failed" in caplog.text
        assert written[1]["seq"] == 1
    finally:
        live.close()


def test_uncertain_sink_failure_is_reported_without_retry(caplog):
    written = []
    called = threading.Event()

    def sink(block):
        written.append(block)
        if block["kind"] == "heartbeat":
            called.set()
            raise OSError("simulated postwrite fault")

    chain = start_run(Ed25519PrivateKey.generate(), sink=sink)
    live = LiveEdge(chain, every_seconds=1)
    assert called.wait(5)
    assert live._thread is not None
    live._thread.join(2)
    assert not live._thread.is_alive()
    assert live.last_heartbeat_error == "simulated postwrite fault"
    assert "background heartbeat failed" in caplog.text
    assert chain.delivery_uncertain
    with pytest.raises(ValueError, match="sink outcome uncertain"):
        live.close()
    assert [block["seq"] for block in written] == [0, 1]
