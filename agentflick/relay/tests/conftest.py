import pytest


@pytest.fixture(autouse=True)
def classic_gate(monkeypatch):
    """Relay tests exercise the classic gate (budget 0); the budgeted gate: agentflick/inference/tests/test_gate_budget.py."""
    monkeypatch.setenv("RELAY_GATE_EGRESS_BUDGET", "0")
