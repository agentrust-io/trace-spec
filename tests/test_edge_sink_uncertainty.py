"""An uncertain sink write must not reuse an edge/sequence position."""

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentrust_trace.edge import SinkDeliveryUncertainError, start_run


@pytest.mark.parametrize("error_type", [OSError, RuntimeError])
@pytest.mark.parametrize("write_before_error", [False, True])
def test_uncertain_sink_write_stops_chain(write_before_error, error_type):
    written = []
    calls = 0

    def sink(block):
        nonlocal calls
        calls += 1
        if calls == 2:
            if write_before_error:
                written.append(block)
            raise error_type("simulated uncertain write")
        written.append(block)

    chain = start_run(Ed25519PrivateKey.generate(), sink=sink)
    confirmed = chain.tip
    with pytest.raises(error_type, match="simulated uncertain write"):
        chain.heartbeat({})
    # An arbitrary callable does not promise atomic writes. The last confirmed
    # tip remains stable; a retry must be refused before calling the sink.
    assert chain.tip == confirmed
    with pytest.raises(SinkDeliveryUncertainError, match="sink outcome uncertain"):
        chain.heartbeat({})
    with pytest.raises(SinkDeliveryUncertainError):
        chain.append("run_end", {"outcome": "completed"})
    assert issubclass(SinkDeliveryUncertainError, ValueError)
    assert calls == 2
    assert [block["seq"] for block in written] == ([0, 1] if write_before_error else [0])


def test_valid_write_and_input_refusal_do_not_poison_chain():
    written = []
    chain = start_run(Ed25519PrivateKey.generate(), sink=written.append)
    with pytest.raises(ValueError, match="block refused"):
        chain.heartbeat({"cmcp": "invalid digest"})
    assert chain.heartbeat({})["seq"] == 1
    assert chain.heartbeat({})["seq"] == 2
    assert [block["seq"] for block in written] == [0, 1, 2]
