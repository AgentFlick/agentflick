"""Tests must not be affected by lab variables in the developer's shell, and use the lab's hosts."""

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _no_lab_identity_env(monkeypatch):
    for name in ("AGENT_A_TOKEN", "AGENT_B_TOKEN", "RELAY_AUTH_UNAUTHENTICATED"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("RELAY_ZONES", str(Path(__file__).with_name("lab") / "zones.yaml"))
