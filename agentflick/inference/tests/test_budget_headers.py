"""The egress budget is a limit on what goes out on the wire: record headers are the sender's choice too."""

from __future__ import annotations

from agentflick.inference.engine import Engine
from agentflick.relay.config import load_config


def test_empty_records_use_up_the_budget():
    """A client with its own TLS stack can encode data in the type, version and number of empty records."""
    cfg = load_config()
    engine = Engine(cfg.flow, cfg.risk, cfg.gate)
    assert engine.admit("s", "sensitive_source") and engine.admit("s", "untrusted_content")  # clean first fetch: read-only
    engine.open("c", "s", "web.test", "untrusted_content")
    sent = 0
    while engine.record("c", "out", 0x16, 0, 1.0).decision != "cut":
        sent += 5
        assert sent <= cfg.gate.egress_budget_bytes
    assert sent > 0
