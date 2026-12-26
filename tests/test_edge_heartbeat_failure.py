"""Background heartbeat faults must be visible and retry-safe."""

import threading

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentrust_trace.edge import LiveEdge, SinkDeliveryUncertainError, start_run


def test_prewrite_heartbeat_failure_is_reported_and_retried(caplog):
    written = []
    chain = start_run(Ed25519PrivateKey.generate(), sink=written.append)
    heartbeat = chain.heartbeat
    completed = threading.Event()
    calls = 0

    def attempt(peers, *args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise ValueError("simulated prewrite fault")
        result = heartbeat(peers, *args, **kwargs)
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


@pytest.mark.parametrize("write_before_error", [False, True])
def test_uncertain_sink_failure_is_reported_without_retry(caplog, write_before_error):
    written = []
    called = threading.Event()

    def sink(block):
        if block["kind"] == "heartbeat":
            if write_before_error:
                written.append(block)
            called.set()
            raise OSError("simulated sink fault")
        written.append(block)

    chain = start_run(Ed25519PrivateKey.generate(), sink=sink)
    live = LiveEdge(chain, every_seconds=1)
    assert called.wait(5)
    assert live._thread is not None
    live._thread.join(2)
    assert not live._thread.is_alive()
    assert live.last_heartbeat_error == "simulated sink fault"
    assert "background heartbeat failed" in caplog.text
    assert chain.delivery_uncertain
    with pytest.raises(SinkDeliveryUncertainError, match="sink outcome uncertain"):
        live.close()
    assert [block["seq"] for block in written] == ([0, 1] if write_before_error else [0])


def test_persistent_non_sink_failure_waits_full_interval(monkeypatch):
    # A virtual clock and bounded waiter test the real loop without wall-clock
    # races: removing the backoff produces zero-delay retries.
    from agentrust_trace import edge

    now = 100.0
    calls = 0
    delays = []

    def monotonic():
        return now

    class Waiter:
        def wait(self, seconds):
            nonlocal now
            delays.append(seconds)
            if len(delays) == 3:
                return True
            now += seconds
            return False

    def fail(*args, **kwargs):
        nonlocal calls
        calls += 1
        raise OSError()

    monkeypatch.setattr(edge.time, "monotonic", monotonic)
    chain = start_run(Ed25519PrivateKey.generate())
    live = LiveEdge(chain, every_seconds=1, timer=False)
    monkeypatch.setattr(chain, "heartbeat", fail)
    monkeypatch.setattr(live, "_stop", Waiter())
    live._run()
    assert calls == 2
    assert delays == [1.0, 1.0, 1.0]
    assert live.last_heartbeat_error == "OSError"


def test_error_snapshot_does_not_wait_for_sink():
    entered = threading.Event()
    release = threading.Event()
    read = threading.Event()
    snapshot = []

    def sink(block):
        if block["kind"] == "heartbeat":
            entered.set()
            assert release.wait(5)
            raise OSError()

    chain = start_run(Ed25519PrivateKey.generate(), sink=sink)
    live = LiveEdge(chain, every_seconds=1)

    def observe():
        snapshot.append(live.last_heartbeat_error)
        read.set()

    observer = threading.Thread(target=observe, daemon=True)
    try:
        assert entered.wait(5)
        observer.start()
        assert read.wait(1), "error snapshot blocked behind the sink"
        assert snapshot == [None]
    finally:
        release.set()
        if observer.ident is not None:
            observer.join(5)
        assert live._thread is not None
        live._thread.join(5)
    assert not live._thread.is_alive()
    assert live.last_heartbeat_error == "OSError"
